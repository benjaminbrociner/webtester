"""Tests for the web API, background jobs, history, reports, compare, allowlist and CLI."""
import importlib.machinery
import importlib.util
import json
import time

import pytest

from service import policy, reports
from yarl import URL


@pytest.fixture
def client(tmp_path, monkeypatch):
    monkeypatch.setenv("WEBTESTER_DB", str(tmp_path / "history.db"))
    monkeypatch.delenv("WEBTESTER_ALLOWED_TARGETS", raising=False)
    loader = importlib.machinery.SourceFileLoader("webinterface_under_test", "WebInterface")
    spec = importlib.util.spec_from_loader(loader.name, loader)
    module = importlib.util.module_from_spec(spec)
    loader.exec_module(module)
    return module.app.test_client()


def start(client, target, categories, **extra):
    body = {"target": target, "categories": categories, "consent": True, "osv_lookup": False, **extra}
    r = client.post("/api/scans", json=body)
    assert r.status_code == 202, r.json
    return r.json["scan"]["id"]


def wait(client, scan_id, timeout=120):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        scan = client.get(f"/api/scans/{scan_id}").json["scan"]
        if scan["status"] not in ("queued", "running"):
            return scan
        time.sleep(0.2)
    raise AssertionError("scan did not finish")


def test_validation_errors(client):
    ok = {"target": "127.0.0.1", "categories": ["A02"], "consent": True}
    assert client.post("/api/scans", json={**ok, "consent": False}).status_code == 400
    assert client.post("/api/scans", json={**ok, "categories": ["A99"]}).status_code == 400
    assert client.post("/api/scans", json={**ok, "target": "ftp://x"}).status_code == 400
    assert client.post("/api/scans", json={**ok, "headers": "not a header"}).status_code == 400
    assert client.post("/api/scans", json={**ok, "profile": "aggressive"}).status_code == 400
    assert client.post("/api/scans", data="not json").status_code == 400
    assert client.get("/api/scans/doesnotexist").status_code == 404


def test_allowlist(client, monkeypatch):
    monkeypatch.setenv("WEBTESTER_ALLOWED_TARGETS", "example.com,10.0.0.0/8")
    r = client.post("/api/scans", json={"target": "127.0.0.1", "categories": "all", "consent": True})
    assert r.status_code == 403
    policy.check_target_allowed(URL("http://10.1.2.3/"))
    with pytest.raises(PermissionError):
        policy.check_target_allowed(URL("http://evil.example.org/"))


def test_scan_history_reports_and_compare(client, vuln_url, safe_url):
    vuln_id = start(client, vuln_url, ["A02", "A06"], headers="Authorization: Bearer topsecret", cookies="sid=hunter2")
    safe_id = start(client, safe_url, ["A02", "A06"])
    vuln, safe = wait(client, vuln_id), wait(client, safe_id)
    assert vuln["status"] == safe["status"] == "completed"
    assert vuln["progress"] == {"A02": "done", "A06": "done"}
    assert vuln["summary"]["counts"]["medium"] > 0
    assert vuln["options"]["authenticated"] is True

    listed = client.get("/api/scans").json["scans"]
    assert {s["id"] for s in listed} >= {vuln_id, safe_id}
    assert all("results" not in s for s in listed)
    assert "topsecret" not in json.dumps(listed) and "hunter2" not in json.dumps(vuln)

    html = client.get(f"/api/scans/{vuln_id}/report?format=html")
    assert html.status_code == 200 and "attachment" in html.headers["Content-Disposition"]
    assert "<script>" not in html.get_data(as_text=True).split("</style>", 1)[-1].lower()
    sarif = json.loads(client.get(f"/api/scans/{vuln_id}/report?format=sarif").get_data(as_text=True))
    assert sarif["version"] == "2.1.0" and sarif["runs"][0]["results"]
    assert json.loads(client.get(f"/api/scans/{vuln_id}/report?format=json").get_data(as_text=True))["id"] == vuln_id

    diff = client.get(f"/api/compare?old={vuln_id}&new={safe_id}").json["diff"]
    assert diff["fixed"] and not any(i["title"] == "Missing Content-Security-Policy" for i in diff["new"])

    assert client.delete(f"/api/scans/{safe_id}").json["success"]
    assert client.get(f"/api/scans/{safe_id}").status_code == 404


def test_cancel(client, vuln_url):
    scan_id = start(client, vuln_url, "all", rate_limit=5)
    time.sleep(0.5)
    assert client.post(f"/api/scans/{scan_id}/cancel").status_code == 200
    scan = wait(client, scan_id)
    assert scan["status"] == "cancelled"
    assert "skipped" in scan["progress"].values()


def test_unreachable_scan_fails(client, unreachable_url):
    scan = wait(client, start(client, unreachable_url, ["A01", "A02"]))
    assert scan["status"] == "failed" and "unreachable" in scan["error"]


def test_diff_keys():
    def scan(*titles):
        return {"categories": ["A02"], "results": {"A02": {"error": False, "findings": [
            {"title": t, "severity": "low", "location": "http://x/"} for t in titles]}}}
    d = reports.diff(scan("old only", "both"), scan("both", "new only"))
    assert [i["title"] for i in d["fixed"]] == ["old only"]
    assert [i["title"] for i in d["new"]] == ["new only"]
    assert [i["title"] for i in d["unchanged"]] == ["both"]


def test_diff_keeps_same_title_findings_apart():
    """Two SQL injection points are two findings: fixing one of them shows up as fixed."""
    def scan(*params):
        return {"categories": ["A05"], "options": {"profile": "safe"}, "results": {"A05": {
            "error": False, "stats": {"skipped_checks": ["check_xxe"]},  # full-only check, skipped in both scans
            "findings": [{"title": "SQL injection (database error)", "severity": "high",
                          "location": f"http://x/item?{p}="} for p in params]}}}
    d = reports.diff(scan("id", "sort"), scan("id"))
    assert [i["location"] for i in d["fixed"]] == ["http://x/item?sort="]
    assert [i["location"] for i in d["unchanged"]] == ["http://x/item?id="]
    assert d["untested"] == []


def test_private_targets_refused_without_opt_in(client, vuln_url, monkeypatch):
    from scan import main
    monkeypatch.delenv("WEBTESTER_ALLOW_PRIVATE", raising=False)
    r = client.post("/api/scans", json={"target": vuln_url, "categories": ["A02"], "consent": True})
    assert r.status_code == 403 and "WEBTESTER_ALLOW_PRIVATE" in r.json["message"]
    r = client.post("/api/scans", json={"target": "http://169.254.169.254/latest/meta-data/",
                                        "categories": ["A02"], "consent": True, "allow_private": True})
    assert r.status_code == 403, "the web API cannot switch the guard off"
    assert main([vuln_url, "-c", "A02", "--no-osv"]) == 2
    assert main([vuln_url, "-c", "A02", "--no-osv", "--allow-private", "--fail-on", "none"]) == 0


def test_cli_exit_codes(vuln_url, safe_url, unreachable_url, tmp_path):
    from scan import main
    out = tmp_path / "report.sarif"
    assert main([vuln_url, "-c", "A02", "--no-osv", "--fail-on", "high", "--format", "sarif", "-o", str(out)]) == 1
    assert json.loads(out.read_text())["version"] == "2.1.0"
    assert main([safe_url, "-c", "A02", "--no-osv", "--fail-on", "medium"]) == 0
    assert main([unreachable_url, "-c", "A02"]) == 2
    assert main([vuln_url, "-c", "A99"]) == 2
