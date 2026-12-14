"""The local run waited on Azure one call at a time (147 s for 17 resources). Scanners now run concurrently and
share in-flight lookups, and re-runs reuse the same day's cost data instead of waiting out Cost Management."""

import asyncio
import json
import time
from datetime import date
from types import SimpleNamespace

from scanners.base.memo import memoised
from scripts.subscription_analysis import collector
from scripts.subscription_analysis.collector import AnalysisData, load_cost_cache, save_cost_cache


def test_concurrent_callers_share_one_call():
    calls = []

    async def fetch():
        calls.append(1)
        await asyncio.sleep(0.05)
        return {"plans": 1}

    async def main():
        context = SimpleNamespace(cache={})
        results = await asyncio.gather(*(memoised(context, "k", fetch) for _ in range(5)))
        return results, await memoised(context, "k", fetch)

    results, later = asyncio.run(main())
    assert calls == [1] and all(r == {"plans": 1} for r in results) and later == {"plans": 1}


def test_a_failed_call_is_retried_and_a_timed_out_caller_does_not_cancel_it():
    attempts = []

    async def flaky():
        attempts.append(1)
        await asyncio.sleep(0.05)
        if len(attempts) == 1:
            raise RuntimeError("throttled")
        return "ok"

    async def main():
        context = SimpleNamespace(cache={})
        try:
            await memoised(context, "k", flaky)
        except RuntimeError:
            pass
        impatient = asyncio.wait_for(memoised(context, "k", flaky), timeout=0.01)
        patient = memoised(context, "k", flaky)
        outcome = await asyncio.gather(impatient, patient, return_exceptions=True)
        return outcome, context.cache

    (impatient, patient), cache = asyncio.run(main())
    assert isinstance(impatient, asyncio.TimeoutError) and patient == "ok" and len(attempts) == 2
    assert cache["k"].result() == "ok"


def test_plain_cached_values_still_work():
    context = SimpleNamespace(cache={"k": None})

    async def never():
        raise AssertionError("must not run")

    assert asyncio.run(memoised(context, "k", never)) is None


def _data(warnings=()):
    data = AnalysisData(subscription={"id": "SUB-1"}, generated_at=None)
    data.cost = {"cost_basis": "AmortizedCost", "currency": "INR", "last30_by_resource": {"/x": {"cost": 1.0}}}
    data.warnings = list(warnings)
    return data


def test_cost_data_is_reused_the_same_day_within_six_hours(tmp_path):
    save_cost_cache(tmp_path, "SUB-1", _data())
    saved = load_cost_cache(tmp_path, "sub-1", "AmortizedCost")
    assert saved["cost"]["currency"] == "INR"
    assert load_cost_cache(tmp_path, "sub-1", "ActualCost") is None   # another basis is another dataset
    assert load_cost_cache(None, "sub-1", "AmortizedCost") is None

    path = next(tmp_path.iterdir())
    stale = json.loads(path.read_text(encoding="utf-8"))
    stale["saved_at"] = time.time() - (collector.COST_CACHE_HOURS + 1) * 3600
    path.write_text(json.dumps(stale), encoding="utf-8")
    assert load_cost_cache(tmp_path, "sub-1", "AmortizedCost") is None
    stale.update(saved_at=time.time(), day="2000-01-01")
    path.write_text(json.dumps(stale), encoding="utf-8")
    assert load_cost_cache(tmp_path, "sub-1", "AmortizedCost") is None
    assert date.today().isoformat() != "2000-01-01"


def test_incomplete_cost_data_is_not_cached(tmp_path):
    save_cost_cache(tmp_path, "SUB-1", _data(["cost query 'monthly actual' failed: 429"]))
    save_cost_cache(tmp_path, "SUB-2", _data(["budgets unavailable: 403"]))
    assert list(tmp_path.iterdir()) == []
