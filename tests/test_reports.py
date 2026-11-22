"""Tests for service/reports.py: HTML escaping and safe links, SARIF locations, scan diff buckets."""
import json

from service import reports

HOSTILE = '"><script>alert(1)</script>'


def finding(title, severity="low", location="http://t/", **extra):
    return {"title": title, "severity": severity, "detail": f"detail {title}", "explanation": "",
            "cwe": None, "confidence": "firm", "location": location, "evidence": None,
            "remediation": None, **extra}


def result(*findings, error=False, message=None, reference="https://owasp.org/Top10/A02/", **stats):
    r = {"category": "A02", "title": "Security Misconfiguration", "reference": reference, "profile": "safe",
         "stats": {"skipped_checks": [], **stats}, "findings": list(findings), "error": error,
         "summary": message if error else "A02 scan: 1 low.", "risk_level": "INFO" if error else "LOW"}
    if error:
        r["message"] = message
    return r


def scan(results, *, profile="safe", status="completed", target="http://t/", progress=None, **extra):
    cats = sorted(set(results) | set(progress or {}))
    return {"id": "abc123", "target": target, "categories": cats, "status": status,
            "options": {"profile": profile, "max_pages": 25},
            "progress": progress or {c: ("failed" if r.get("error") else "done") for c, r in results.items()},
            "created": "2026-01-01T00:00:00Z", "finished": "2026-01-01T00:01:00Z",
            "summary": {"risk_level": "LOW", "counts": {}}, "results": results, "error": None, **extra}


# ── HTML ──────────────────────────────────────────────────────
def body_of(html):
    return html.split("</style>", 1)[1]


def test_html_escapes_hostile_strings():
    f = finding(HOSTILE, location=f"http://t/?q={HOSTILE}", evidence=HOSTILE, remediation=HOSTILE,
                explanation=HOSTILE, cwe=HOSTILE)
    f["detail"] = HOSTILE
    html = reports.to_html(scan({"A02": result(f)}, target=f"http://t/{HOSTILE}", error=HOSTILE))
    body = body_of(html)
    assert "<script>" not in body.lower()
    assert HOSTILE not in html
    assert "&quot;&gt;&lt;script&gt;" in body
    assert "&lt;script&gt;" in body
    assert "<script>" not in html.split("<style>", 1)[0].lower()  # <title>


def test_html_links_only_http_references():
    for bad in ("javascript:alert(1)", " JavaScript:alert(1)", "data:text/html,<b>x</b>", "//evil.example/"):
        body = body_of(reports.to_html(scan({"A02": result(finding("x"), reference=bad)})))
        assert "href" not in body, bad
        assert "javascript:alert" not in body.lower() or "Reference: " in body
        assert "<b>" not in body
    body = body_of(reports.to_html(scan({"A02": result(finding("x"), reference="https://owasp.org/Top10/A02/")})))
    assert '<a href="https://owasp.org/Top10/A02/"' in body


def test_html_error_badge_and_no_duplicate_message():
    html = body_of(reports.to_html(scan({"A02": result(error=True, message="Boom: target unreachable")},
                                        status="failed")))
    assert html.count("Boom: target unreachable") == 2  # category table + the error paragraph, no repeat as summary
    assert '<span class="sev error">ERROR</span>' in html


# ── SARIF ─────────────────────────────────────────────────────
def test_sarif_every_result_has_a_location():
    s = scan({"A02": result(finding("with location", location="http://t/page"),
                            finding("no location", location=None))}, target="http://t/")
    sarif = reports.to_sarif(s)
    json.dumps(sarif)
    results = sarif["runs"][0]["results"]
    assert len(results) == 2
    uris = [r["locations"][0]["physicalLocation"]["artifactLocation"]["uri"] for r in results]
    assert uris == ["http://t/page", "http://t/"]


def test_sarif_help_uri_is_http():
    sarif = reports.to_sarif(scan({"A02": result(finding("x"), reference="javascript:alert(1)")}))
    assert sarif["runs"][0]["tool"]["driver"]["rules"][0]["helpUri"].startswith("https://")


# ── diff ──────────────────────────────────────────────────────
def titles(items):
    return sorted(i["title"] for i in items)


def test_diff_buckets():
    old = scan({"A02": result(finding("old only"), finding("both"))})
    new = scan({"A02": result(finding("both"), finding("new only"))})
    d = reports.diff(old, new)
    assert titles(d["fixed"]) == ["old only"]
    assert titles(d["new"]) == ["new only"]
    assert titles(d["unchanged"]) == ["both"]
    assert d["untested"] == []


def test_diff_untested_when_category_failed_or_skipped():
    old = scan({"A01": result(finding("a01 issue")), "A02": result(finding("a02 issue"))})
    new = scan({"A02": result(error=True, message="crashed")}, progress={"A01": "skipped", "A02": "failed"},
               status="cancelled")
    d = reports.diff(old, new)
    assert d["fixed"] == []
    assert titles(d["untested"]) == ["a01 issue", "a02 issue"]
    assert all(i["reason"] for i in d["untested"])


def test_diff_untested_when_checks_incomplete():
    old = scan({"A02": result(finding("gone"))})
    skipped = scan({"A02": result(skipped_checks=["probe_paths"])})
    timed_out = scan({"A02": result(finding("Check timed out: probe_paths", "info", None))})
    failed = scan({"A02": result(finding("Check failed: probe_paths", "info", None))})
    for new in (skipped, timed_out, failed):
        d = reports.diff(old, new)
        assert d["fixed"] == [] and titles(d["untested"]) == ["gone"]


def test_diff_untested_when_profiles_differ():
    old = scan({"A02": result(finding("gone"), finding("kept"))}, profile="full")
    new = scan({"A02": result(finding("kept"), finding("fresh"))}, profile="safe")
    d = reports.diff(old, new)
    assert d["fixed"] == [] and titles(d["untested"]) == ["gone"]
    assert titles(d["unchanged"]) == ["kept"] and titles(d["new"]) == ["fresh"]
