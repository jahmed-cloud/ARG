"""
Tests for the subscription analysis report generator, using findings from
mock-mode scanner runs plus small synthetic inventory/cost datasets.
"""

import asyncio
import json
from datetime import datetime, timezone

from scanners.base.base_scanner import ScanContext
from scripts.subscription_analysis.collector import AnalysisData, load_scanners, run_scanners
from scripts.subscription_analysis.knowledge import CRITIQUES, FINDING_CLASSIFICATION, classify
from scripts.subscription_analysis.report import (
    SUMMARY_FILE,
    display_names,
    read_summaries,
    resolve_report_folder,
    write_index,
    write_report,
)


def _analysis(config=None) -> AnalysisData:
    load_scanners()
    data = AnalysisData(
        subscription={"id": "sub-1", "name": "sub-demo", "tenant_id": "tenant-1"},
        generated_at=datetime(2026, 9, 24, tzinfo=timezone.utc),
        resources=[
            {"id": "/subscriptions/sub-1/resourceGroups/rg-web/providers/Microsoft.Web/serverfarms/asp-shared-1",
             "name": "asp-shared-1", "type": "Microsoft.Web/serverfarms", "location": "westeurope",
             "sku": {"name": "P3v2", "tier": "PremiumV2", "capacity": 1}, "createdTime": "2019-05-01T00:00:00Z",
             "tags": {"projectName": "App"}},
            {"id": "/subscriptions/sub-1/resourceGroups/rg-ai/providers/Microsoft.CognitiveServices/accounts/ai-1",
             "name": "ai-1", "type": "Microsoft.CognitiveServices/accounts", "location": "germanywestcentral",
             "kind": "AIServices", "createdTime": "2026-02-09T00:00:00Z", "tags": {}},
        ],
        resource_groups=[{"name": "rg-web", "location": "westeurope"}, {"name": "rg-ai", "location": "germanywestcentral"}],
        cost={
            "currency": "CHF", "usd_to_billing": 0.8,
            "window_12m": {"from": "2025-10-01", "to": "2026-09-24"},
            "monthly_by_service": [
                {"Cost": 4000.0, "BillingMonth": "2025-10-01T00:00:00", "ServiceName": "Azure DDOS Protection", "Currency": "CHF"},
                {"Cost": 3000.0, "BillingMonth": "2026-08-01T00:00:00", "ServiceName": "Foundry Models", "Currency": "CHF"},
                {"Cost": 2200.0, "BillingMonth": "2026-08-01T00:00:00", "ServiceName": "Azure DDOS Protection", "Currency": "CHF"},
            ],
            "last30_by_rg_service": [
                {"Cost": 2200.0, "CostUSD": 2750.0, "ResourceGroupName": "rg-net", "ServiceName": "Azure DDOS Protection", "Currency": "CHF"},
                {"Cost": 3000.0, "CostUSD": 3750.0, "ResourceGroupName": "rg-ai", "ServiceName": "Foundry Models", "Currency": "CHF"},
            ],
            "last30_by_resource": {
                "/subscriptions/sub-1/resourcegroups/rg-ai/providers/microsoft.cognitiveservices/accounts/ai-1":
                    {"cost": 3000.0, "cost_usd": 3750.0, "currency": "CHF", "meters": {"Azure OpenAI": 3000.0}},
            },
            "budgets": [{"name": "b1", "properties": {"amount": 2600, "timeGrain": "Monthly"}}],
        },
    )
    context = ScanContext(subscription_id="sub-1", tenant_id="tenant-1", scan_job_id="job")
    asyncio.run(run_scanners(context, None, config or {}, data))
    return data


def test_report_writes_expected_structure(tmp_path):
    data = _analysis()
    model = write_report(data, tmp_path)

    # three pages, no sub-folders to click through
    pages = sorted(p.name for p in tmp_path.glob("*.md"))
    assert pages == ["README.md", "ai-prompt.md", "appendix.md", "findings.md"]
    assert not [p for p in tmp_path.iterdir() if p.is_dir() and p.name != "raw"]
    for rel in ("raw/findings.json", "raw/inventory/resources.json", "raw/cost/monthly_by_service.json"):
        assert (tmp_path / rel).is_file(), rel

    readme = (tmp_path / "README.md").read_text(encoding="utf-8")
    assert "sub-demo" in readme and "Savings (estimated, per month)" in readme
    for section in ("\n## Actions\n", "\n## Cost\n", "\n## Design critique\n"):
        assert section in readme, section
    assert "Prioritised Action List" not in readme and "Report Structure" not in readme   # nothing repeated
    assert "exceeded in 2 of 2 months" in readme
    assert "Author: Junaid Ahmed" in readme and "(https://github.com/jahmed-cloud/ARG)" in readme
    assert "DDoS Network Protection plan" in readme.split("## Design critique")[1]
    assert "Recommended Target Architecture" not in readme   # generic, the same for every subscription
    findings = (tmp_path / "findings.md").read_text(encoding="utf-8")
    refs = [f["ref"] for f in model.findings]
    assert all(f"\n### {ref}\n" in findings for ref in refs)
    assert "[F-001](findings.md#f-001)" in readme   # the action table opens the detail
    assert model.savings_by_wave()[1] > 0
    assert model.to_billing(100.0) == 80.0


def test_every_finding_gets_a_reference_and_classification(tmp_path):
    data = _analysis()
    model = write_report(data, tmp_path)
    refs = [f["ref"] for f in model.findings]
    assert len(refs) == len(set(refs)) and refs[0] == "F-001"
    assert all(f["area"] and f["folder"] and f["wave"] for f in model.findings)


def test_knowledge_base_is_consistent():
    for finding_type, c in FINDING_CLASSIFICATION.items():
        assert c.critique is None or c.critique in CRITIQUES, finding_type
    assert classify("some_future_type", "network").folder == "networking"


def _summary(folder, sub_id, name):
    folder.mkdir(parents=True, exist_ok=True)
    (folder / SUMMARY_FILE).write_text(json.dumps({"subscription": {"id": sub_id, "name": name}}), encoding="utf-8")


def test_subscriptions_sharing_a_name_get_their_own_folder(tmp_path):
    a = {"id": "aaaaaaaa-1111-2222-3333-444444444444", "name": "Visual Studio Professional Subscription"}
    b = {"id": "bbbbbbbb-1111-2222-3333-444444444444", "name": "Visual Studio Professional Subscription"}
    _summary(tmp_path / "Visual_Studio_Professional_Subscription", a["id"], a["name"])

    assert resolve_report_folder(tmp_path, a).name == "Visual_Studio_Professional_Subscription"
    folder_b = resolve_report_folder(tmp_path, b)
    assert folder_b.name == "Visual_Studio_Professional_Subscription_bbbbbbbb"
    assert resolve_report_folder(tmp_path, b) == folder_b  # claimed before any summary.json is written
    _summary(folder_b, b["id"], b["name"])

    labels = display_names(read_summaries(tmp_path))
    assert labels == {"Visual_Studio_Professional_Subscription": "Visual Studio Professional Subscription (aaaaaaaa)",
                      "Visual_Studio_Professional_Subscription_bbbbbbbb": "Visual Studio Professional Subscription (bbbbbbbb)"}
    index = write_index(tmp_path).read_text(encoding="utf-8")
    assert "(aaaaaaaa)" in index and "(bbbbbbbb)" in index


def test_index_prices_usd_savings_when_the_report_has_no_rate(tmp_path):
    folder = tmp_path / "sub-x"
    (folder / "raw" / "cost").mkdir(parents=True)
    (folder / "raw" / "cost" / "usd_to_billing.json").write_text("null", encoding="utf-8")
    (folder / "raw" / "cost" / "monthly_actual.json").write_text(json.dumps(
        [{"Cost": 80.0, "CostUSD": 100.0, "Currency": "EUR"}]), encoding="utf-8")
    (folder / "summary.json").write_text(json.dumps({
        "subscription": {"id": "dddddddd-1111-2222-3333-444444444444", "name": "sub-x"}, "currency": "EUR",
        "cost_30d": 10.0, "per_usd": None, "savings_usd": {"wave_1": 100.0, "wave_2": 50.0},
        "savings_billing": {"wave_1": None, "wave_2": None}}), encoding="utf-8")

    summary = read_summaries(tmp_path)[0]
    assert summary["per_usd"] == 0.8 and summary["savings_billing"] == {"wave_1": 80.0, "wave_2": 40.0}
    assert "| 120 EUR |" in write_index(tmp_path).read_text(encoding="utf-8")


def test_billing_rate_falls_back_to_the_12_month_rows():
    from scripts.subscription_analysis.collector import billing_rate

    throttled = {"last30_by_rg_service": [{"Cost": 50.0, "Currency": "EUR"}],   # re-queried without CostUSD
                 "monthly_by_service": [{"Cost": 90.0, "CostUSD": 100.0, "Currency": "EUR"}]}
    assert billing_rate(throttled) == 0.9
    assert billing_rate({"last30_by_rg_service": [{"Cost": 5.0, "Currency": "USD"}]}) == 1.0
    assert billing_rate({"last30_by_rg_service": [{"Cost": 5.0, "Currency": "EUR"}]}) is None


def test_unique_names_keep_the_plain_folder(tmp_path):
    sub = {"id": "cccccccc-1111-2222-3333-444444444444", "name": "cp-example"}
    assert resolve_report_folder(tmp_path, sub).name == "cp-example"
    assert display_names([{"folder": "cp-example", "subscription": sub}]) == {"cp-example": "cp-example"}


def test_lumpy_saas_spend_is_explained_and_not_used_as_run_rate(tmp_path):
    data = _analysis()
    data.cost.update({
        "window_12m": {"from": "2025-10-01", "to": "2026-09-25"},
        "monthly_by_service": [
            {"Cost": -25000.0, "BillingMonth": "2025-12-01T00:00:00", "ServiceName": "SaaS", "Currency": "CHF"},
            {"Cost": 150000.0, "BillingMonth": "2026-08-01T00:00:00", "ServiceName": "SaaS", "Currency": "CHF"},
        ],
        "last30_by_rg_service": [{"Cost": 150000.0, "CostUSD": 185000.0, "ResourceGroupName": "rsg-example",
                                  "ServiceName": "SaaS", "Currency": "CHF"}],
    })
    model = write_report(data, tmp_path)
    readme = (tmp_path / "README.md").read_text(encoding="utf-8")
    assert "possibly partial" not in readme
    assert "last full month" in readme and "credits/refunds of -25,000 CHF (2025-12)" in readme
    assert "not a monthly run-rate" in readme
    assert model.lumpy and model.run_rate == model.total_12m / 12
    cost = readme.split("\n## Cost\n")[1]
    assert "Status quo (12-month average; spend is lumpy)" in cost
    assert 'y-axis "CHF" -' in cost


def test_steady_spend_uses_last_30_days(tmp_path):
    model = write_report(_analysis(), tmp_path)
    assert not model.lumpy and model.run_rate == model.total_30


def test_young_subscription_ramping_up_is_not_lumpy(tmp_path):
    data = _analysis()
    for r in data.resources:
        r["createdTime"] = "2026-07-15T00:00:00Z"
    data.cost["monthly_by_service"] = [
        {"Cost": 100.0, "BillingMonth": "2026-07-01T00:00:00", "ServiceName": "VMs", "Currency": "CHF"},
        {"Cost": 5000.0, "BillingMonth": "2026-08-01T00:00:00", "ServiceName": "VMs", "Currency": "CHF"},
    ]
    assert not write_report(data, tmp_path).lumpy


def test_report_explains_why_cost_and_references_per_finding(tmp_path):
    data = _analysis({"defender_recommendations": True})
    write_report(data, tmp_path)
    readme = (tmp_path / "README.md").read_text(encoding="utf-8")
    assert "Cost of implementing waves 1 + 2 (estimate)" in readme and "SP (" in readme
    assert readme.count("generic estimate") == 1   # said once, not on every row
    assert "| Cost to implement |" in readme
    assert "Not included:** 2 Defender for Cloud plan-enablement recommendation(s)" in readme
    security = (tmp_path / "findings.md").read_text(encoding="utf-8").split("\n## Security and identity\n")[1]
    assert "Microsoft Defender for Storage plan should be enabled" not in security.split("are not listed:")[0]
    for heading in ("**Why it is needed**", "**When it is not needed**", "**Cost of implementation (estimate)**",
                    "**References**"):
        assert heading in security
    assert "encryptionAtHost=true" in security and "15 September 2028" in security
    gap = readme.split("\n## Actions\n")[1].split("\n## Cost\n")[0]
    assert "| Cost to implement | Learn more |" in gap and "](https://learn.microsoft.com/" in gap
    assert "| Net / month |" in readme.split("\n### Savings\n")[1]
    findings = json.loads((tmp_path / "raw" / "findings.json").read_text(encoding="utf-8"))
    assert all("implementation" in f for f in findings)


def test_provider_section_shows_what_is_used_and_counts_the_rest(tmp_path):
    from scanners.base.providers import build_analysis

    data = _analysis()
    providers = [{"namespace": f"Microsoft.Svc{i:02d}", "registrationState": "NotRegistered",
                  "registrationPolicy": "RegistrationRequired"} for i in range(60)]
    providers += [{"namespace": "Microsoft.Web", "registrationState": "Registered", "registrationPolicy": "RegistrationRequired"},
                  {"namespace": "Microsoft.Batch", "registrationState": "Registered", "registrationPolicy": "RegistrationRequired"},
                  {"namespace": "Microsoft.Security", "registrationState": "Registered", "registrationPolicy": "RegistrationRequired"}]
    data.resource_providers = build_analysis("sub-1", providers, {"microsoft.web/serverfarms": 1}, [], [])
    write_report(data, tmp_path)
    section = (tmp_path / "appendix.md").read_text(encoding="utf-8").split("### Resource providers")[1]
    assert "| Not registered | 60 |" in section and "Microsoft.Svc59" not in section   # counted, not listed
    assert "for information (1):** Microsoft.Batch" in section          # niche, registered, unused
    assert "| Microsoft.Web | In use |" in section
    assert "| Microsoft.Security |" not in section                       # governance baseline: counted only


def test_defender_is_a_summary_with_portal_links_unless_imported(tmp_path):
    data = _analysis()
    data.defender = {"recommendations": [
        {"recommendation": "Install missing OS / package updates", "severity": "High", "resources": 4,
         "link": "https://portal.azure.com/#view/Microsoft_Azure_Security/x"},
        {"recommendation": "Storage accounts should prevent shared key access", "severity": "Medium", "resources": 2,
         "link": "https://portal.azure.com/#view/Microsoft_Azure_Security/y"}],
        "plan_upsells_left_out": 3, "portal": "https://portal.azure.com/#view/Microsoft_Azure_Security/z",
        "by_severity": {"High": 1, "Medium": 1}}
    write_report(data, tmp_path)
    readme = (tmp_path / "README.md").read_text(encoding="utf-8")
    assert "**Defender for Cloud:** 2 open recommendation(s) - 1 high, 1 medium" in readme
    assert "Not included:** 3 Defender for Cloud plan-enablement recommendation(s)" in readme
    security = (tmp_path / "findings.md").read_text(encoding="utf-8")
    assert "### Defender for Cloud summary" in security
    assert "(findings.md#defender-for-cloud-summary)" in readme
    assert "[Install missing OS / package updates](https://portal.azure.com/" in security
    assert not any(f["title"].startswith("Defender:") for f in data.findings)


def test_report_charts_are_coloured(tmp_path):
    """Severity pie in the severity colours, cost by service as a pie, the cost trend in Azure blue."""
    from scripts.subscription_analysis.report import BAR_COLOUR, SEVERITY_COLOURS

    write_report(_analysis(), tmp_path)
    readme = (tmp_path / "README.md").read_text(encoding="utf-8")
    severity = readme.split("pie showData title Actionable findings by severity")
    assert len(severity) == 2
    init = severity[0].rsplit("```mermaid", 1)[1]
    assert '"theme": "base"' in init and sum(colour in init for colour in SEVERITY_COLOURS.values()) >= 2
    assert "pie showData title 12-month cost by service (CHF)" in readme
    assert '"Azure DDOS Protection" : 6200' in readme and '"Foundry Models" : 3000' in readme
    trend = readme.split("xychart-beta")[0].rsplit("```mermaid", 1)[1]
    assert f'"plotColorPalette": "{BAR_COLOUR}"' in trend


def test_pie_leaves_out_empty_slices_and_single_slice_charts():
    from scripts.subscription_analysis.report import _pie

    assert _pie("x", [("A", 3, "#111111"), ("B", 0, "#222222")]) == []      # one slice says nothing
    lines = _pie('Quote "test"', [("A \"a\"", 3, "#111111"), ("B", 0, "#222222"), ("C", 1.5, "#333333")])
    assert lines[0] == "```mermaid" and '"pie1": "#111111"' in lines[1] and '"pie2": "#333333"' in lines[1]
    assert '  "A \'a\'" : 3' in lines and '  "C" : 1.5' in lines and not any('"B"' in x for x in lines)
    small_first = _pie("x", [("Critical", 1, "#A4262C"), ("Low", 9, "#0078D4")])   # mermaid colours largest first
    assert '"pie1": "#0078D4"' in small_first[1] and small_first[3] == '  "Low" : 9'
