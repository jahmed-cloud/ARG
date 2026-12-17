"""CVE check (scripts/subscription_analysis/cve.py): NVD affected versions and CISA KEV matched to the Compute
inventory - offline fixtures, no network."""

from datetime import date

import pytest

from scripts.subscription_analysis import cve

COMPUTE = {
    "machines": [
        {"id": "/vm/win-old", "name": "win-old", "kind": "vm", "subscription": "sub-a", "family": "Windows Server",
         "os": "Windows Server 2016", "osReported": "Windows Server 2016 Datacenter 10.0.14393.7699", "osType": "Windows",
         "running": True, "exposed": True, "sql": [], "patches": None, "packages": None},
        {"id": "/vm/win-new", "name": "win-new", "kind": "arc", "subscription": "sub-a", "family": "Windows Server",
         "os": "Windows Server 2016", "osReported": "Windows Server 2016 Standard 10.0.14393.9700", "osType": "windows",
         "running": True, "exposed": False,
         "sql": [{"id": "/sql/one", "name": "win-new_MSSQLSERVER", "product": "SQL Server 2016", "edition": "Standard",
                  "build": "13.0.6435.1"}],
         "patches": None, "packages": None},
        {"id": "/vm/web", "name": "web", "kind": "vm", "subscription": "sub-b", "family": "Ubuntu", "os": "Ubuntu 22.04 LTS",
         "osReported": "ubuntu 22.04", "osType": "Linux", "running": True, "exposed": True, "sql": [],
         "patches": {"names": ["openssl 3.0.2-0ubuntu1.20"]}, "packages": None},
        {"id": "/vm/fw", "name": "fw", "kind": "vm", "subscription": "sub-c", "family": "Network appliance",
         "os": "PAN-OS 11.1.0", "osReported": "PAN-OS 11.1.0", "osType": "Linux", "running": True, "exposed": True,
         "sql": [], "patches": None, "packages": None},
    ],
    "sql": [],
    "apps": [{"id": "/app/php", "name": "portal", "subscription": "sub-b", "stack": "PHP", "version": "8.3",
              "runtime": "PHP 8.3", "exposure": "Public app endpoint"},
             {"id": "/app/php85", "name": "tool", "subscription": "sub-b", "stack": "PHP", "version": "8.5",
              "runtime": "PHP 8.5", "exposure": ""}],
}


def match(criteria, **bounds):
    return {"vulnerable": True, "criteria": criteria, **bounds}


def record(*matches, description="A flaw.", status="Analyzed"):
    return {"id": "CVE-X", "vulnStatus": status, "published": "2026-10-21T00:00:00", "descriptions":
            [{"lang": "en", "value": description}], "metrics": {"cvssMetricV40": [{"cvssData": {"baseScore": 9.2,
                                                                                               "baseSeverity": "CRITICAL"}}]},
            "configurations": [{"nodes": [{"cpeMatch": list(matches)}]}] if matches else []}


def facts():
    return cve.inventory_facts(COMPUTE)


def test_versions_and_ranges():
    assert cve.version_tuple("v11.1.0") == (11, 1, 0) and cve.version_tuple("20-lts") == (20,)
    assert cve.version_tuple("10.0.14393.7699") == (10, 0, 14393, 7699) and cve.version_tuple("") == ()
    r = {"versionStartIncluding": "8.3.0", "versionEndExcluding": "8.3.20"}
    assert cve.in_range((8, 3, 19), r) and not cve.in_range((8, 3, 20), r) and not cve.in_range((8, 4, 1), r)
    assert cve.branch_overlaps((8, 3), r) and not cve.branch_overlaps((8, 5), r)
    assert cve.branch_overlaps((8, 2), {"versionEndExcluding": "8.2.35"})


def test_inventory_facts_name_os_builds_firmware_sql_runtimes_and_pending_packages():
    by = {(f["id"], f["key"]): f for f in facts()}
    win = by[("/vm/win-old", "windows")]
    assert win["version"] == "10.0.14393.7699" and win["exact"] == "full" and win["cpeProducts"] == ["windows_server_2016"]
    assert by[("/sql/one", "sql_server")]["cpeProducts"] == ["sql_server_2016"]
    assert by[("/vm/web", "ubuntu")]["version"] == "22.04" and ("/vm/web", "linux_kernel") in by
    assert by[("/vm/web", "openssl")]["source"] == "security update pending"
    assert by[("/vm/fw", "panos")]["version"] == "11.1.0" and by[("/vm/fw", "panos")]["exact"] == "full"
    assert by[("/app/php", "php")]["exact"] == "branch" and by[("/app/php", "php")]["exposed"] is True


def test_php_cve_marks_affected_branches_and_leaves_patched_ones_out():
    rec = record(match("cpe:2.3:a:php:php:*:*:*:*:*:*:*:*", versionStartIncluding="8.3.0", versionEndExcluding="8.3.20"),
                 match("cpe:2.3:a:php:php:*:*:*:*:*:*:*:*", versionStartIncluding="8.4.0", versionEndExcluding="8.4.10"))
    res = cve.check("cve-2099-0101", rec, facts(), {"vulnerabilities": [{"cveID": "CVE-2099-0101",
                                                                           "dateAdded": "2026-01-15"}]})
    assert res["cve"] == "CVE-2099-0101" and res["kev"]["dateAdded"] == "2026-01-15" and res["severity"] == "CRITICAL"
    by = {r["name"]: r for r in res["results"]}
    assert by["portal"]["verdict"] == cve.POTENTIAL and by["portal"]["fixed"] == "8.3.20"
    assert by["portal"]["action"] == "Run php -v in Kudu SSH" and by["tool"]["verdict"] == cve.NOT_AFFECTED
    assert res["counts"] == {cve.IMPACTED: 0, cve.POTENTIAL: 1, cve.NOT_AFFECTED: 1}


def test_windows_build_is_compared_exactly_and_firmware_by_its_version():
    rec = record(match("cpe:2.3:o:microsoft:windows_server_2016:*:*:*:*:*:*:*:*", versionEndExcluding="10.0.14393.9612"),
                 match("cpe:2.3:o:paloaltonetworks:pan-os:*:*:*:*:*:*:*:*", versionStartIncluding="11.1.0",
                       versionEndExcluding="11.1.3"))
    by = {r["name"]: r for r in cve.check("CVE-1", rec, facts())["results"]}
    assert by["win-old"]["verdict"] == cve.IMPACTED and by["win-old"]["fixed"] == "10.0.14393.9612"
    assert by["win-new"]["verdict"] == cve.NOT_AFFECTED
    assert by["fw"]["verdict"] == cve.IMPACTED and by["fw"]["kind"] == "Azure VM"
    assert [r["name"] for r in cve.check("CVE-1", rec, facts())["results"]][0] == "fw"   # impacted, internet-facing


def test_pending_package_update_and_os_releases_are_potential():
    rec = record(match("cpe:2.3:a:openssl:openssl:*:*:*:*:*:*:*:*", versionStartIncluding="3.0.0",
                       versionEndExcluding="3.0.15"),
                 match("cpe:2.3:o:canonical:ubuntu_linux:22.04:*:*:*:lts:*:*:*"),
                 match("cpe:2.3:a:microsoft:sql_server_2016:*:*:*:*:*:*:x64:*", versionEndExcluding="13.0.6450.1"))
    by = {(r["name"], r["label"].split()[0]): r for r in cve.check("CVE-2", rec, facts())["results"]}
    assert by[("web", "openssl")]["verdict"] == cve.POTENTIAL and by[("web", "openssl")]["action"] == "Install pending updates"
    assert by[("web", "Ubuntu")]["verdict"] == cve.POTENTIAL
    assert by[("win-new_MSSQLSERVER", "SQL")]["verdict"] == cve.IMPACTED


def test_unanalysed_cve_falls_back_to_the_products_its_description_names():
    res = cve.check("CVE-3", record(description="A use-after-free in PHP allows remote code execution.",
                                    status="Awaiting Analysis"), facts())
    assert res["note"].startswith("NVD has not analysed") and {r["name"] for r in res["results"]} == {"portal", "tool"}
    assert cve.check("CVE-4", None, facts())["found"] is False


def test_kev_lists_recent_exploited_cves_for_products_in_the_estate():
    kev = {"catalogVersion": "2026.10.21", "vulnerabilities": [
        {"cveID": "CVE-A", "vendorProject": "Microsoft", "product": "Windows", "dateAdded": "2026-10-13",
         "dueDate": "2026-11-03", "knownRansomwareCampaignUse": "Unknown", "vulnerabilityName": "Win flaw"},
        {"cveID": "CVE-B", "vendorProject": "Palo Alto Networks", "product": "PAN-OS", "dateAdded": "2026-09-01"},
        {"cveID": "CVE-C", "vendorProject": "Plex", "product": "Media Server", "dateAdded": "2026-10-20"},
        {"cveID": "CVE-D", "vendorProject": "Microsoft", "product": "Windows", "dateAdded": "2025-01-01"}]}
    out = cve.kev_in_estate(kev, facts(), days=90, today=date(2026, 10, 22))
    assert [r["cve"] for r in out["rows"]] == ["CVE-A", "CVE-B"] and out["total"] == 4
    assert out["rows"][0]["resources"] == 2 and out["rows"][0]["exposed"] == 1
    assert out["rows"][1]["kinds"] == ["Azure VM"]


def test_sources_are_cached_and_a_failure_is_not_retried_at_once(tmp_path, monkeypatch):
    calls = []

    def fetch():
        calls.append(1)
        return {"ok": len(calls)}
    assert cve._cached("unit-a", 3600, fetch, tmp_path) == {"ok": 1}
    assert cve._cached("unit-a", 3600, fetch, tmp_path) == {"ok": 1} and len(calls) == 1
    cve._MEMORY.clear()
    assert cve._cached("unit-a", 3600, fetch, tmp_path) == {"ok": 1}        # from the file

    def broken():
        raise OSError("dns")
    with pytest.raises(RuntimeError):
        cve._cached("unit-b", 3600, broken, None)
    with pytest.raises(RuntimeError, match="retried"):
        cve._cached("unit-b", 3600, fetch, None)
    with pytest.raises(ValueError):
        cve.fetch_cve("not-a-cve")


IMAGES = {"machines": [], "sql": [], "apps": [
    {"id": "/app/off", "name": "closed", "subscription": "sub-b", "stack": "PHP", "version": "8.3", "runtime": "PHP 8.3",
     "exposure": "Public access off", "state": "Stopped"},
    {"id": "/app/portal", "name": "portal", "subscription": "sub-b", "stack": "PHP", "version": "8.3",
     "runtime": "PHP 8.3", "exposure": "Public app endpoint", "internet": True,
     "urls": ["https://portal.example.com", "https://portal.azurewebsites.net"]}],
    "images": [
    {"id": "/ca/cms", "name": "cms / wordpress", "kind": "Container App", "subscription": "sub-c",
     "image": "wordpress:6.5-php8.3", "repository": "library/wordpress", "tag": "6.5-php8.3", "exposed": True,
     "url": "https://cms.example.io", "packages": []},
    {"id": "/ca/cms", "name": "cms / php-worker", "kind": "Container App", "subscription": "sub-c",
     "image": "php:8.3.12-fpm", "repository": "library/php", "tag": "8.3.12-fpm", "exposed": False, "packages": []},
    {"id": "/aci/api", "name": "api", "kind": "Container Instance", "subscription": "sub-c",
     "image": "acr.azurecr.io/team/api:1.0", "repository": "team/api", "tag": "1.0", "exposed": False,
     "packages": ["php8.2-common", "openssl"]}]}


def test_container_images_are_checked_by_tag_and_by_their_defender_packages():
    rec = record(match("cpe:2.3:a:php:php:*:*:*:*:*:*:*:*", versionStartIncluding="8.3.0", versionEndExcluding="8.3.20"))
    res = cve.check("CVE-2099-0101", rec, cve.inventory_facts(IMAGES))
    by = {r["name"]: r for r in res["results"]}
    assert by["cms / wordpress"]["verdict"] == cve.POTENTIAL and by["cms / wordpress"]["reason"].startswith("Floating tag")
    assert by["cms / wordpress"]["urls"] == ["https://cms.example.io"] and by["cms / wordpress"]["exposed"]
    assert by["cms / php-worker"]["verdict"] == cve.IMPACTED                    # 8.3.12 pinned, fixed in 8.3.20
    assert by["api"]["verdict"] == cve.POTENTIAL and by["api"]["source"] == "outdated package (Defender)"
    assert by["portal"]["urls"][0] == "https://portal.example.com" and by["portal"]["exposed"]
    assert by["closed"]["exposed"] is False                     # 'Public access off' is not internet-facing
    assert by["portal"]["running"] and not by["closed"]["running"]                # a stopped slot is not running
    assert [r["name"] for r in res["results"]][:2] == ["cms / php-worker", "cms / wordpress"]


def test_image_tags_name_the_product_and_how_exact_its_version_is():
    assert cve.image_products("library/php", "8.3-apache") == [("php", "8.3", "php:8.3-apache")]
    assert cve.image_products("library/wordpress", "6.5-php8.3")[1] == ("php", "8.3", "PHP 8.3 in wordpress:6.5-php8.3")
    assert cve.image_products("grafana/grafana-enterprise", "13.0")[0][:2] == ("grafana", "13.0")
    assert cve.image_products("team/web", "deadbeef" * 5) == []
    assert [cve.tag_exactness(v) for v in ("8.3.12", "8.3", "")] == ["full", "branch", "none"]


def test_every_result_says_why_and_what_to_do_in_a_few_words():
    rec = record(match("cpe:2.3:o:microsoft:windows_server_2016:*:*:*:*:*:*:*:*", versionEndExcluding="10.0.14393.9612"),
                 match("cpe:2.3:a:php:php:*:*:*:*:*:*:*:*", versionStartIncluding="8.3.0", versionEndExcluding="8.3.20"))
    rows = cve.check("CVE-5", rec, facts())["results"]
    assert rows and all(len(r["reason"].split()) <= 8 for r in rows)
    assert all(r["action"] for r in rows if r["verdict"] != cve.NOT_AFFECTED)
    assert all(not r["action"] for r in rows if r["verdict"] == cve.NOT_AFFECTED)
    by = {r["name"]: r for r in rows}
    assert by["win-old"]["action"] == "Install the latest cumulative update"


def test_windows_server_2012_r2_release_is_matched_not_read_as_a_version():
    compute = {"machines": [
        {"id": f"/vm/{n}", "name": n, "kind": "vm", "subscription": "s", "family": "Windows Server", "os": os_,
         "osReported": f"{os_} Datacenter {build}", "osType": "Windows", "running": True, "exposed": False, "sql": []}
        for n, os_, build in (("r2", "Windows Server 2012 R2", "6.3.9600.20000"),
                              ("base", "Windows Server 2012", "6.2.9200.20000"))]}
    rec = record(match("cpe:2.3:o:microsoft:windows_server_2012:r2:*:*:*:*:*:*:*"))
    by = {r["name"]: r for r in cve.check("CVE-6", rec, cve.inventory_facts(compute))["results"]}
    assert by["r2"]["verdict"] == cve.POTENTIAL and by["base"]["verdict"] == cve.NOT_AFFECTED


def test_unknown_linux_kernel_uses_update_manager_to_say_what_to_do():
    def linux(name, patches=None, running=True):
        return {"id": f"/vm/{name}", "name": name, "kind": "vm", "subscription": "s", "family": "Ubuntu",
                "os": "Ubuntu 24.04 LTS", "osReported": "ubuntu 24.04", "osType": "Linux", "running": running,
                "exposed": True, "sql": [], "patches": patches, "packages": None}
    compute = {"machines": [
        linux("never"), linux("off", running=False),
        linux("pending", {"assessed": "2026-12-02T10:00:00Z", "security": 3, "critical": 1, "reboot": False}),
        linux("reboot", {"assessed": "2026-12-02T10:00:00Z", "security": 0, "critical": 0, "reboot": True}),
        linux("clean", {"assessed": "2026-12-02T10:00:00Z", "security": 0, "critical": 0, "reboot": False})]}
    rec = record(match("cpe:2.3:o:linux:linux_kernel:*:*:*:*:*:*:*:*", versionStartIncluding="6.1",
                       versionEndExcluding="6.6.50"))
    by = {r["name"]: r for r in cve.check("CVE-7", rec, cve.inventory_facts(compute))["results"]}
    assert all(r["verdict"] == cve.POTENTIAL for r in by.values())
    assert by["never"]["action"] == "Turn on Update Manager assessment"
    assert by["off"]["action"] == "Patch before the next start"
    assert by["pending"]["reason"] == "4 security update(s) pending"
    assert by["reboot"]["action"] == "Reboot to load the fix"
    assert by["clean"]["action"] == "Confirm with uname -r" and "2026-12-02" in by["clean"]["reason"]
    rec = record(match("cpe:2.3:o:linux:linux_kernel:*:*:*:*:*:*:*:*", versionStartIncluding="5.10",
                       versionEndExcluding="5.10.200"),
                 match("cpe:2.3:o:linux:linux_kernel:*:*:*:*:*:*:*:*", versionStartIncluding="6.6",
                       versionEndExcluding="6.6.100"))
    rows = cve.check("CVE-8", rec, cve.inventory_facts(compute))["results"]
    assert all(r["fixed"] is None for r in rows)          # unknown kernel: no branch's fix is shown as its fix


def test_a_stale_copy_is_served_while_the_source_is_down(tmp_path, monkeypatch):
    monkeypatch.setattr(cve, "_MEMORY", {})
    monkeypatch.setattr(cve, "_FAILED", {})
    assert cve._cached("unit-c", 3600, lambda: {"v": 1}, tmp_path) == {"v": 1}
    assert not list(tmp_path.glob("*.tmp"))                                   # written atomically
    cve._MEMORY["unit-c"] = (0, {"v": 1})                                      # expired

    def broken():
        raise OSError("down")
    assert cve._cached("unit-c", 3600, broken, None) == {"v": 1}              # failure: stale memory copy
    assert cve._cached("unit-c", 3600, broken, None) == {"v": 1}              # inside the retry window too


def test_cache_dir_follows_app_service_and_the_override(monkeypatch, tmp_path):
    for name in ("CVE_CACHE_DIR", "WEBSITE_INSTANCE_ID"):
        monkeypatch.delenv(name, raising=False)
    assert cve.default_cache_dir() is None                                    # Docker: memory only
    monkeypatch.setenv("WEBSITE_INSTANCE_ID", "abc")
    monkeypatch.setenv("HOME", str(tmp_path))
    assert cve.default_cache_dir() == tmp_path / "data" / "arg" / "cve-cache"
    monkeypatch.setenv("CVE_CACHE_DIR", str(tmp_path / "x"))
    assert cve.default_cache_dir() == tmp_path / "x"


def test_nvd_key_is_sent_and_a_rate_limit_says_how_to_lift_it(monkeypatch):
    import httpx
    seen = {}

    class Reply:
        status_code = 403

        def raise_for_status(self):
            pass

    def fake_get(url, params=None, headers=None, timeout=None):
        seen["headers"] = headers
        return Reply()
    monkeypatch.setattr(httpx, "get", fake_get)
    monkeypatch.setattr(cve, "_MEMORY", {})
    monkeypatch.setattr(cve, "_FAILED", {})
    monkeypatch.delenv("NVD_API_KEY", raising=False)
    with pytest.raises(RuntimeError, match="set NVD_API_KEY"):
        cve.fetch_cve("CVE-2099-0001")
    monkeypatch.setattr(cve, "_FAILED", {})
    monkeypatch.setenv("NVD_API_KEY", "k")
    with pytest.raises(RuntimeError):
        cve.fetch_cve("CVE-2099-0001")
    assert seen["headers"] == {"apiKey": "k"}


SCANNED = {"machines": [
    {"id": "/vm/scanned", "name": "scanned", "kind": "vm", "subscription": "s", "family": "Ubuntu",
     "os": "Ubuntu 24.04 LTS", "osReported": "ubuntu 24.04", "osType": "Linux", "running": True, "exposed": True,
     "sql": [], "patches": None, "packages": None, "cves": {"count": 2, "ids": ["CVE-2099-0001", "CVE-2099-0002"]}},
    {"id": "/vm/kernel", "name": "kernel", "kind": "vm", "subscription": "s", "family": "Ubuntu",
     "os": "Ubuntu 24.04 LTS", "osReported": "ubuntu 24.04", "osType": "Linux", "running": True, "exposed": False,
     "sql": [], "packages": None, "cves": None,
     "patches": {"assessed": "2026-12-02T10:00:00Z", "security": 3, "critical": 0, "reboot": False,
                 "names": ["linux-image-6.8.0-1000-azure 6.8.0-1000.1", "curl 8.5.0-1ubuntu1"]}}]}


def test_defender_reported_cve_is_impacted_and_replaces_the_version_guesses():
    rec = record(match("cpe:2.3:o:linux:linux_kernel:*:*:*:*:*:*:*:*", versionEndExcluding="6.6.50"))
    res = cve.check("CVE-2099-0001", rec, cve.inventory_facts(SCANNED))
    rows = [r for r in res["results"] if r["id"] == "/vm/scanned"]
    assert len(rows) == 1 and rows[0]["verdict"] == cve.IMPACTED and rows[0]["source"] == cve.DEFENDER_SCAN
    other = cve.check("CVE-2099-0009", rec, cve.inventory_facts(SCANNED))       # not on Defender's list
    assert {r["verdict"] for r in other["results"] if r["id"] == "/vm/scanned"} == {cve.POTENTIAL}


def test_a_pending_kernel_package_is_named():
    rec = record(match("cpe:2.3:o:linux:linux_kernel:*:*:*:*:*:*:*:*", versionEndExcluding="6.6.50"))
    by = {r["name"]: r for r in cve.check("CVE-9", rec, cve.inventory_facts(SCANNED))["results"]}
    assert by["kernel"]["reason"] == "Kernel update pending" and by["kernel"]["action"] == "Install updates and reboot"


def test_next_steps_count_resources_per_verdict_and_action():
    rec = record(match("cpe:2.3:o:microsoft:windows_server_2016:*:*:*:*:*:*:*:*", versionEndExcluding="10.0.14393.9612"),
                 match("cpe:2.3:a:php:php:*:*:*:*:*:*:*:*", versionStartIncluding="8.3.0", versionEndExcluding="8.3.20"))
    steps = cve.check("CVE-10", rec, facts())["steps"]
    assert steps[0] == {"verdict": cve.IMPACTED, "action": "Install the latest cumulative update", "count": 1,
                        "exposed": 1}
    assert {"verdict": cve.POTENTIAL, "action": "Run php -v in Kudu SSH", "count": 1, "exposed": 1} in steps
    assert all(s["verdict"] != cve.NOT_AFFECTED for s in steps)


def test_kev_counts_defender_confirmations_even_for_products_not_mapped():
    kev = {"vulnerabilities": [{"cveID": "CVE-2099-0002", "vendorProject": "Example Corp", "product": "Example Archiver",
                                "dateAdded": "2026-12-01"}]}
    out = cve.kev_in_estate(kev, cve.inventory_facts(SCANNED), days=30, today=date(2026, 12, 3))
    assert out["rows"][0]["resources"] == 1 and out["rows"][0]["confirmed"] == 1 and out["rows"][0]["exposed"] == 1
