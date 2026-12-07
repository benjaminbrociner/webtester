"""
Regression tests for all ten scanners against the two practice sites:
the vulnerable site must produce the planted findings, the hardened
catch-all site must produce no medium-or-worse false positives.
"""
import pytest

EXPECTED_ON_VULN = {
    "A01": ["Exposed Sensitive File: Environment", "Exposed Sensitive File: Git", "Admin Page Reachable"],
    "A02": ["Werkzeug Debug Console", "GraphQL Introspection", "Directory Listing", "phpinfo",
            "Missing Content-Security-Policy", "Session Cookie 'PHPSESSID' Missing HttpOnly"],
    "A03": ["jQuery 1.12.4", "Bootstrap 3.3.7", "/package.json"],
    "A04": ["HTTPS not available"],
    "A05": ["SQL injection", "Reflected cross-site scripting", "OS command injection",
            "Server-side template injection", "CRLF"],
    "A06": ["API response exposes sensitive fields", "hidden form field 'price'", "localStorage", "CSRF"],
    "A07": ["alg: none", "with GET", "Session ID in URL"],
    "A08": ["Serialized object", "Subresource Integrity", "Unpinned CDN", ".gitlab-ci.yml"],
    "A09": ["No security.txt", "No CSP violation reporting"],
    "A10": ["Stack trace in error response"],
}

# Checks that submit forms only run in the full profile.
EXPECTED_ON_VULN_FULL = {
    "A07": ["brute-force"],
}

# Findings that are genuinely true on the plain-HTTP hardened site.
ALLOWED_ON_SAFE = {"HTTPS not available"}


@pytest.mark.parametrize("category", sorted(EXPECTED_ON_VULN))
def test_finds_planted_issues(scan, vuln_url, category):
    result = scan(category, vuln_url, osv_lookup=False)
    assert not result["error"], result.get("message")
    titles = " | ".join(f["title"] for f in result["findings"])
    for expected in EXPECTED_ON_VULN[category]:
        assert expected in titles, f"{category}: expected a finding containing {expected!r}, got: {titles}"


@pytest.mark.parametrize("category", sorted(EXPECTED_ON_VULN_FULL))
def test_finds_planted_issues_in_full_profile(scan, vuln_url, category):
    result = scan(category, vuln_url, profile="full", osv_lookup=False)
    titles = " | ".join(f["title"] for f in result["findings"])
    for expected in EXPECTED_ON_VULN_FULL[category]:
        assert expected in titles, f"{category}: expected a finding containing {expected!r}, got: {titles}"


@pytest.mark.parametrize("category", sorted(EXPECTED_ON_VULN))
def test_no_false_positives_on_hardened_site(scan, safe_url, category):
    result = scan(category, safe_url, osv_lookup=False)
    serious = [f["title"] for f in result["findings"]
               if f["severity"] in ("critical", "high", "medium") and f["title"] not in ALLOWED_ON_SAFE]
    assert serious == []


@pytest.mark.parametrize("category", sorted(EXPECTED_ON_VULN))
def test_findings_are_complete(scan, vuln_url, category):
    for f in scan(category, vuln_url, osv_lookup=False)["findings"]:
        assert set(f) >= {"title", "severity", "detail", "explanation", "cwe", "confidence", "location",
                          "evidence", "remediation"}
        if f["severity"] != "info":
            assert f["cwe"] and f["cwe"].startswith("CWE-"), f["title"]
            assert f["remediation"], f["title"]
            assert f["location"] and f["evidence"], f"{category}: {f['title']} has no location / evidence"


@pytest.mark.parametrize("category", sorted(EXPECTED_ON_VULN))
def test_unreachable_target(scan, unreachable_url, category):
    result = scan(category, unreachable_url)
    assert result["error"] and result["risk_level"] == "INFO"


@pytest.mark.parametrize("category", ["A01", "A05", "A10"])
def test_passive_profile_sends_no_attack_traffic(scan, vuln_url, category):
    """These categories are fully active: in passive mode none of their checks may run."""
    result = scan(category, vuln_url, profile="passive", osv_lookup=False)
    assert [f for f in result["findings"] if f["severity"] != "info"] == []
    assert result["stats"]["skipped_checks"]


# ── regression tests: one page of tests/targets.py's "edge" app per past false positive / negative ──

@pytest.fixture(scope="module")
def edge_url():
    import threading

    from werkzeug.serving import make_server

    import targets
    server = make_server("127.0.0.1", 0, targets.edge, threaded=True)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{server.server_port}"
    server.shutdown()


def _titles(result):
    assert not result["error"], result.get("message")
    return [f["title"] for f in result["findings"]]


def test_a06_recognises_cms_csrf_field_names(scan, edge_url):
    findings = [f for f in scan("A06", edge_url + "/wp-form")["findings"] if f["title"] == "POST form without CSRF token"]
    assert [f["location"] for f in findings] == [edge_url + "/no-token"]  # _wpnonce, form[_token], form_token accepted


def test_a06_csrf_ignores_non_session_cookies(scan, edge_url):
    assert "POST form without CSRF token" not in _titles(scan("A06", edge_url + "/cf-cookie"))


def test_a02_anti_csrf_cookies_need_no_httponly(scan, edge_url):
    titles = _titles(scan("A02", edge_url + "/csrf-cookie", profile="passive"))
    assert "Session Cookie 'sessionid' Missing HttpOnly" in titles
    assert not [t for t in titles if "HttpOnly" in t and ("csrftoken" in t or "XSRF-TOKEN" in t)]


def test_a06_secret_metadata_is_not_sensitive(scan, edge_url):
    from scanners.a06_insecure_design import A06InsecureDesignScanner as A06
    assert "API response exposes sensitive fields" not in _titles(scan("A06", edge_url + "/api-meta"))
    for key in ("password_updated_at", "passwordChangedAt", "password_required", "avatar_hash", "commit_hash"):
        assert not A06.is_sensitive_key(key), key
    for key in ("password", "password_hash", "passwordHash", "passwd", "client_secret", "api_key", "ssn", "card_number"):
        assert A06.is_sensitive_key(key), key


def test_a08_vendor_scripts_without_sri_are_low(scan, edge_url):
    sri = {f["location"]: f["severity"] for f in scan("A08", edge_url + "/sri-vendors")["findings"]
           if "Subresource Integrity" in f["title"]}
    assert sri["https://cdn.jsdelivr.net/npm/lodash@4.17.21/lodash.min.js"] == "medium"
    vendors = {u: s for u, s in sri.items() if "lodash" not in u}
    assert len(vendors) == 3 and set(vendors.values()) == {"low"}


def test_a03_generator_reported_once(scan, edge_url):
    gen = [f for f in scan("A03", edge_url + "/gen", profile="passive")["findings"]
           if f["title"].startswith("Generator disclosed")]
    assert len(gen) == 1 and "3 page(s)" in gen[0]["detail"]


def test_a10_stack_trace_in_json_on_target_page(scan, edge_url):
    """Express-style JSON "stack" on the target page itself, found passively."""
    titles = _titles(scan("A10", edge_url + "/json-trace", profile="passive"))
    assert "Stack trace in error response (Node.js)" in titles


def test_a10_stack_trace_in_json_error_body(scan, edge_url):
    findings = scan("A10", edge_url + "/a10-api")["findings"]
    assert any(f["title"] == "Stack trace in error response (Java)" and f["location"].endswith("/api/items")
               for f in findings), [f["title"] for f in findings]


def test_a10_probes_follow_the_targets_redirect(scan, edge_url):
    findings = scan("A10", edge_url + "/a10-moved")["findings"]
    assert any(f["title"].startswith("Stack trace") and f["location"].endswith("/a10-final") for f in findings)


def test_a02_csp_without_script_policy(scan, edge_url):
    titles = _titles(scan("A02", edge_url + "/csp-frame-only", profile="passive"))
    assert "CSP does not restrict scripts" in titles and "Missing Content-Security-Policy" not in titles


def test_a02_directory_listing_of_crawled_parent(scan, edge_url):
    assert "Directory Listing Enabled: /files2/docs/" in _titles(scan("A02", edge_url + "/dl-page"))


def test_a07_basic_auth_on_linked_page(scan, edge_url):
    findings = scan("A07", edge_url + "/basic-page", profile="passive")["findings"]
    assert any(f["title"] == "HTTP Basic authentication over plain HTTP" and f["location"].endswith("/private/")
               for f in findings)


def test_a09_missing_csp_is_not_double_reported(scan, vuln_url, edge_url):
    csp = [f for f in scan("A09", vuln_url, profile="passive")["findings"] if f["title"] == "No CSP violation reporting"]
    assert [f["severity"] for f in csp] == ["info"]  # A02 owns "Missing Content-Security-Policy"
    assert "No CSP violation reporting" not in _titles(scan("A09", edge_url + "/json-trace", profile="passive"))


def test_a07_brute_force_finding_is_tentative(scan, vuln_url):
    bf = [f for f in scan("A07", vuln_url, profile="full")["findings"] if "brute-force" in f["title"]]
    assert bf and bf[0]["confidence"] == "tentative"


# ── locations, secret redaction and profile boundaries ──

def test_a05_findings_identify_the_parameter(scan, vuln_url):
    """Every injection finding names its endpoint + parameter, so two vulnerable parameters stay two findings."""
    findings = [f for f in scan("A05", vuln_url, osv_lookup=False)["findings"] if f["severity"] != "info"]
    assert findings
    keys = [(f["title"], f["location"]) for f in findings]
    assert len(keys) == len(set(keys))
    for f in findings:
        assert "?" in f["location"] or "#post:" in f["location"], f["location"]
        assert f["evidence"].startswith(("GET ", "POST ")), f["evidence"]


SECRETS_ON_VULN = {
    "A02": ["abc123"],                                      # PHPSESSID cookie value
    "A06": ["5f4dcc3b5aa765d61d8327deb882cf99",             # password hash returned by /api/users
            "eyJ1c2VyIjoiYWxpY2UifQ"],                      # token written to localStorage
    "A07": ["eyJ1c2VyIjoiYWxpY2UifQ", "ABCDEF0123456789"],  # JWT claims, session ID in page text
    "A08": ["rO0ABXNyABFqYXZhLnV0aWwuSGFzaE1hcA=="],        # full serialized cookie value
}


@pytest.mark.parametrize("category", sorted(SECRETS_ON_VULN))
def test_findings_do_not_copy_secret_values(scan, vuln_url, category):
    result = scan(category, vuln_url, osv_lookup=False)
    assert result["findings"]
    text = repr(result["findings"])
    for secret in SECRETS_ON_VULN[category]:
        assert secret not in text, f"{category} copied the secret {secret!r} into a finding"


def test_safe_profile_submits_no_forms(vuln_url, monkeypatch):
    """safe sends no form submissions: A05 POST-form fuzzing, XXE and the A07 login test are full-only."""
    import asyncio

    from scanners import SCANNER_REGISTRY
    from scanners.base import BaseScanner, ScanContext, ScanOptions

    sent = []
    original = BaseScanner._send

    async def recording(self, method, url, *args, **kwargs):
        sent.append((self.category, method, url.path))
        return await original(self, method, url, *args, **kwargs)

    monkeypatch.setattr(BaseScanner, "_send", recording)

    def run(category, profile):
        ctx = ScanContext(ScanOptions(profile=profile, osv_lookup=False))
        asyncio.run(SCANNER_REGISTRY[category](vuln_url, context=ctx).run_scan())
        return ctx

    for category in ("A05", "A07"):
        run(category, "safe")
        assert not [s for s in sent if s[0] == category and s[1] == "POST"], f"{category} POSTed in safe"
    ctx = run("A10", "safe")
    form_actions = {f.action.path for f in ctx.sitemap.forms if f.method == "post"}
    api_paths = {e.url.path for e in ctx.sitemap.api} | {"/"}
    a10_posts = {path for cat, method, path in sent if cat == "A10" and method == "POST"}
    assert not (a10_posts & (form_actions - api_paths)), "A10 submitted a form in the safe profile"

    sent.clear()
    run("A07", "full")
    assert any(m == "POST" for _, m, _ in sent), "the full profile runs the login throttling test"
