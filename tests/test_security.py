"""
Tests for the scanner's own safety and robustness: crawler scoping, credential
handling on redirects, the allowlist, large responses, malformed specs, the
web UI's Host/Origin guard, job queue handling and history retention.
"""
import asyncio
import importlib.machinery
import importlib.util
import json
import time

import pytest
from flask import Flask, Response, jsonify, request
from yarl import URL

from conftest import _serve
from scanners.base import BaseScanner, ScanContext, ScanOptions, UNSAFE_LINK, normalize_target
from service import policy
from service.jobs import JobManager
from service.storage import Storage

# ── a small site that exercises the crawler and redirect handling ──────────────
hits: dict[str, int] = {}
other = Flask("other")
site = Flask("site")


@other.route("/<path:p>")
def other_any(p):
    hits[f"other:/{p}"] = hits.get(f"other:/{p}", 0) + 1
    return jsonify({"cookie": request.headers.get("Cookie"), "authorization": request.headers.get("Authorization"),
                    "x_api_key": request.headers.get("X-Api-Key")})


@site.before_request
def count():
    hits[request.path] = hits.get(request.path, 0) + 1


@site.route("/")
def site_root():
    return (f'<html><body><a href="/page">page</a> <a href="{site.config["OTHER"]}/x">other port</a>'
            '<a href="/big">big</a></body></html>')


@site.route("/page")
def site_page():
    return "<html><body>a page</body></html>"


@site.route("/sitemap.xml")
def site_sitemap():
    base = site.config["SELF"]
    return Response(f"<urlset><url><loc>{base}/logout</loc></url><url><loc>{base}/deep?a=1&amp;b=2</loc></url></urlset>",
                    mimetype="application/xml")


@site.route("/logout")
def site_logout():
    return "<html><body>logged out</body></html>"


@site.route("/deep")
def site_deep():
    site.config["DEEP_ARGS"] = dict(request.args)
    return "<html><body>deep page</body></html>"


@site.route("/big")
def site_big():
    return "<html><body>" + ("<p>filler text</p>" * 25000) + '<a href="/tail-link">tail</a></body></html>'


@site.route("/tail-link")
def site_tail():
    return "<html><body>found at the end</body></html>"


@site.route("/whoami")
def site_whoami():
    return jsonify({"cookie": request.headers.get("Cookie"), "x_api_key": request.headers.get("X-Api-Key")})


@site.route("/redir-out")
def site_redir_out():
    return Response("", 302, {"Location": f"{site.config['OTHER']}/echo"})


@site.route("/openapi.json")
def site_openapi():
    return jsonify({"openapi": "3.0.0", "paths": {"/api/x": {"get": {"parameters": None}, "parameters": None}}})


@pytest.fixture(scope="module")
def sites():
    o_server, o_url = _serve(other)
    s_server, s_url = _serve(site)
    site.config.update(OTHER=o_url, SELF=s_url)
    yield s_url, o_url
    s_server.shutdown()
    o_server.shutdown()


class Fetcher(BaseScanner):
    """Runs one coroutine inside a real scan so fetch() and the crawl are available."""
    category, title = "T00", "Fetcher"

    def __init__(self, target, job, **kwargs):
        super().__init__(target, **kwargs)
        self.job, self.out = job, None

    def checks(self):
        return [self._run]

    async def _run(self):
        self.out = await self.job(self)
        return []


def run_with(target, job=None, **options):
    ctx = ScanContext(ScanOptions(**options))
    scanner = Fetcher(target, job or (lambda s: asyncio.sleep(0)), context=ctx)
    result = asyncio.run(scanner.run_scan())
    return scanner, ctx, result


# ── crawler ────────────────────────────────────────────────────────────────────
def test_crawler_scope_and_sitemap(sites):
    s_url, o_url = sites
    hits.clear()
    _, ctx, _ = run_with(s_url)
    paths = {u.path for u in ctx.sitemap.links}
    assert hits.get("/logout", 0) == 0, "logout listed in sitemap.xml must never be fetched"
    assert site.config["DEEP_ARGS"] == {"a": "1", "b": "2"}, "sitemap entities must be unescaped"
    assert hits.get("other:/x", 0) == 0 and "/x" not in paths, "links to another port are out of scope"
    assert "/tail-link" in paths, "links at the end of a large page must be found"
    assert ctx.sitemap.openapi_url is not None, "a malformed OpenAPI spec must not break the crawl"


def test_unsafe_link_filter_ignores_host_names():
    assert UNSAFE_LINK.search(URL("http://cancel-club.example/events").path_qs) is None
    assert UNSAFE_LINK.search(URL("http://shop.example/account/logout").path_qs)


# ── credentials & redirects ───────────────────────────────────────────────────
def test_credentials_only_sent_in_scope(sites):
    s_url, _ = sites

    async def job(s):
        return (await s.fetch("/whoami")).json(), (await s.fetch("/redir-out")).json()

    scanner, _, _ = run_with(s_url, job, headers={"X-Api-Key": "k-123"}, cookies="sid=s-456")
    mine, theirs = scanner.out
    assert mine == {"cookie": "sid=s-456", "x_api_key": "k-123"}
    assert theirs == {"cookie": None, "authorization": None, "x_api_key": None}


def test_allowlist_applies_to_redirects(sites):
    s_url, o_url = sites
    hits.clear()

    def only_site(url):
        if url.port != URL(s_url).port:
            raise PermissionError("not allowed")

    async def job(s):
        return await s.fetch("/redir-out")

    scanner, _, _ = run_with(s_url, job, target_check=only_site)
    assert scanner.out.status == 302 and hits.get("other:/echo", 0) == 0


def test_root_redirect_to_other_site_is_an_error(sites):
    s_url, o_url = sites
    _, _, result = run_with(f"{s_url}/redir-out")
    assert result["error"] and "redirects to another site" in result["message"]


def test_target_validation():
    with pytest.raises(ValueError):
        normalize_target("http://admin:secret@example.com/")
    with pytest.raises(ValueError):
        ScanOptions(rate_limit=1e-9)
    with pytest.raises(ValueError):
        ScanOptions(rate_limit=5000)


@pytest.mark.parametrize("entries, url, allowed", [
    ("example.com", "http://EXAMPLE.com./", True),
    ("*.example.com", "http://example.com/", False),
    ("*.example.com", "http://a.b.example.com/", True),
    ("2001:db8::/32", "http://[2001:db8::1]/", True),
    ("10.0.0.0/8", "http://10.0.0.1.evil.com/", False),
])
def test_allowlist_matching(monkeypatch, entries, url, allowed):
    monkeypatch.setenv("WEBTESTER_ALLOWED_TARGETS", entries)
    if allowed:
        policy.check_target_allowed(URL(url))
    else:
        with pytest.raises(PermissionError):
            policy.check_target_allowed(URL(url))


# ── credential scope ──────────────────────────────────────────────────────────
@pytest.mark.parametrize("target, url, sent", [
    ("https://example.com/", "https://example.com/account", True),
    ("https://example.com/", "http://example.com/", False),         # never downgraded to plain HTTP
    ("https://example.com/", "https://www.example.com/", False),    # www. variant is another origin
    ("https://example.com/", "https://example.com:8443/", False),   # another port
    ("https://example.com/", "https://other.example/", False),
    ("http://example.com/", "http://example.com/page", True),
    ("http://example.com/", "https://example.com/", True),          # the HTTPS upgrade is allowed
    ("http://example.com:8080/", "https://example.com/", False),
    ("http://example.com/", "http://example.com:8080/", False),
])
def test_credentials_only_for_exact_origin(target, url, sent):
    scanner = Fetcher(target, None, options=ScanOptions(headers={"Authorization": "Bearer t"}, cookies="sid=1"))
    assert scanner.sends_credentials(URL(url)) is sent


# ── non-public addresses ──────────────────────────────────────────────────────
@pytest.mark.parametrize("ip, blocked", [
    ("127.0.0.1", True), ("10.1.2.3", True), ("172.16.0.1", True), ("192.168.1.10", True),
    ("169.254.169.254", True), ("100.100.100.200", True), ("0.0.0.0", True), ("224.0.0.1", True),
    ("::1", True), ("fe80::1", True), ("fd00:ec2::254", True), ("::ffff:127.0.0.1", True),
    ("93.184.215.14", False), ("2606:4700:4700::1111", False),
])
def test_non_public_addresses(ip, blocked):
    assert policy.is_blocked_ip(ip) is blocked


def test_private_targets_need_an_opt_in(monkeypatch):
    monkeypatch.delenv("WEBTESTER_ALLOW_PRIVATE", raising=False)
    assert ScanOptions().allow_private is False
    for target in ("http://127.0.0.1/", "http://[::1]:8080/", "http://169.254.169.254/latest/meta-data/",
                   "http://localhost/"):  # a host name is checked by its resolved address
        with pytest.raises(PermissionError):
            policy.check_target_public(target)
    policy.check_target_public("http://127.0.0.1/", allow_private=True)
    monkeypatch.setenv("WEBTESTER_ALLOW_PRIVATE", "1")
    assert ScanOptions().allow_private is True


def test_scanner_refuses_non_public_addresses(sites):
    """Enforced on every connection: IP literals before sending, host names after DNS resolution."""
    s_url, _ = sites
    for target in (s_url, f"http://localhost:{URL(s_url).port}"):
        hits.clear()
        _, _, result = run_with(target, allow_private=False)
        assert result["error"] and "non-public" in result["message"], result.get("message")
        assert not hits, "no request may reach a private address"


def test_redirects_to_non_public_addresses_are_not_followed():
    scanner = Fetcher("https://example.com/", None, options=ScanOptions(allow_private=False))
    assert not scanner._may_follow(URL("http://169.254.169.254/latest/meta-data/"))
    assert not scanner._may_follow(URL("http://[::1]/"))
    assert scanner._may_follow(URL("https://93.184.215.14/"))
    lab = Fetcher("https://example.com/", None, options=ScanOptions(allow_private=True))
    assert lab._may_follow(URL("http://10.0.0.5/"))


# ── web UI guard ──────────────────────────────────────────────────────────────
@pytest.fixture
def client(tmp_path, monkeypatch):
    monkeypatch.setenv("WEBTESTER_DB", str(tmp_path / "history.db"))
    loader = importlib.machinery.SourceFileLoader("webinterface_security", "WebInterface")
    spec = importlib.util.spec_from_loader(loader.name, loader)
    module = importlib.util.module_from_spec(spec)
    loader.exec_module(module)
    return module.app.test_client()


def test_host_header_guard(client):
    assert client.get("/").status_code == 200
    assert client.get("/", headers={"Host": "attacker.example:5000"}).status_code == 403
    assert client.get("/api/scans", headers={"Host": "rebind.attacker.example"}).status_code == 403


def test_cross_origin_writes_refused(client):
    body = {"target": "127.0.0.1", "categories": ["A02"], "consent": True}
    r = client.post("/api/scans", json=body, headers={"Origin": "https://attacker.example"})
    assert r.status_code == 403
    assert client.post("/api/scans/abc/cancel", headers={"Origin": "null"}).status_code == 403
    assert client.delete("/api/scans/abc", headers={"Origin": "http://localhost"}).status_code == 404


def test_security_headers(client):
    r = client.get("/")
    assert "script-src 'self'" in r.headers["Content-Security-Policy"]
    assert r.headers["X-Content-Type-Options"] == "nosniff"


# ── jobs & storage ────────────────────────────────────────────────────────────
def wait_for(manager, scan_id, states, timeout=60):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        scan = manager.get(scan_id)
        if scan["status"] in states:
            return scan
        time.sleep(0.1)
    raise AssertionError(f"scan never reached {states}")


def test_cancel_queued_and_delete_running(tmp_path, vuln_url):
    manager = JobManager(Storage(str(tmp_path / "h.db")), max_workers=1)
    slow = ScanOptions(rate_limit=2, osv_lookup=False)
    running = manager.start(vuln_url, "all", slow)
    queued = manager.start(vuln_url, ["A02"], ScanOptions(osv_lookup=False))
    wait_for(manager, running["id"], {"running"})
    assert manager.cancel(queued["id"]) is True
    assert manager.get(queued["id"])["status"] == "cancelled"
    assert manager.delete(running["id"]) is True
    time.sleep(1.0)
    assert manager.storage.get(running["id"]) is None, "a deleted scan must not be saved again"


def test_results_param_and_restart(tmp_path):
    path = str(tmp_path / "h.db")
    storage = Storage(path)
    storage.save({"id": "abc123abc123", "target": "http://x/", "categories": ["A02"], "options": {},
                  "status": "running", "created": "2026-01-01T00:00:00Z", "finished": None,
                  "progress": {"A02": "running"}, "current": "A02", "summary": {}, "error": None, "results": {}})
    JobManager(Storage(path), max_workers=0)
    scan = Storage(path).get("abc123abc123")
    assert scan["status"] == "failed" and scan["progress"]["A02"] == "skipped"


def test_history_retention_and_permissions(tmp_path):
    import os
    import stat
    path = tmp_path / "h.db"
    storage = Storage(str(path))
    assert stat.S_IMODE(os.stat(path).st_mode) == 0o600
    for i in range(5):
        storage.save({"id": f"{i:012d}", "target": "http://x/", "categories": [], "options": {},
                      "status": "completed", "created": f"2026-01-0{i + 1}T00:00:00Z", "finished": None,
                      "progress": {}, "current": None, "summary": {}, "error": None, "results": {}})
    assert storage.prune(2) == 3
    assert [s["id"] for s in storage.list()] == ["000000000004", "000000000003"]


def test_progress_polling_without_results(client, vuln_url):
    r = client.post("/api/scans", json={"target": vuln_url, "categories": ["A09"], "consent": True})
    scan_id = r.json["scan"]["id"]
    for _ in range(300):
        scan = client.get(f"/api/scans/{scan_id}?results=0").json["scan"]
        if scan["status"] not in ("queued", "running"):
            break
        time.sleep(0.1)
    assert "results" not in scan
    assert client.get(f"/api/scans/{scan_id}").json["scan"]["results"]["A09"]
    assert json.loads(client.get(f"/api/scans/{scan_id}/report?format=json").get_data(as_text=True))["id"] == scan_id
