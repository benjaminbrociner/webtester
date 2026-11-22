"""Unit tests for the shared engine in scanners/base.py."""
import asyncio

import pytest

from scanners.base import (BaseScanner, ScanContext, ScanOptions, normalize_target, parse_set_cookie, passive)


@pytest.mark.parametrize("raw, expected", [
    ("example.com", "http://example.com"),
    ("10.0.0.1:8080", "http://10.0.0.1:8080"),
    ("::1", "http://[::1]"),
    ("https://example.com:8443/app?x=1#frag", "https://example.com:8443/app?x=1"),
])
def test_normalize_target(raw, expected):
    assert str(normalize_target(raw)) == expected


@pytest.mark.parametrize("raw", ["", "ftp://example.com", "http://"])
def test_normalize_target_rejects(raw):
    with pytest.raises(ValueError):
        normalize_target(raw)


def test_parse_set_cookie_is_case_insensitive():
    c = parse_set_cookie("sid=abc; secure; HTTPONLY; SameSite=Lax; Path=/")
    assert (c.name, c.value, c.secure, c.httponly, c.samesite) == ("sid", "abc", True, True, "lax")


def test_options_validation():
    assert ScanOptions(profile="full").max_pages == 100
    with pytest.raises(ValueError):
        ScanOptions(profile="aggressive")
    with pytest.raises(ValueError):
        ScanOptions(headers={"X-Evil": "a\r\nInjected: 1"})
    public = ScanOptions(headers={"Authorization": "Bearer secret"}, cookies="sid=secret").public()
    assert public["authenticated"] and "secret" not in str(public)


class Probe(BaseScanner):
    category, title = "T00", "Probe"

    def checks(self):
        return [self._passive_check, self._active_check, self._broken_check]

    @passive
    async def _passive_check(self):
        return [self.finding("passive ran", "info", "")]

    async def _active_check(self):
        return [self.finding("active ran", "low", "")]

    async def _broken_check(self):
        raise RuntimeError("boom")


def titles(result):
    return {f["title"] for f in result["findings"]}


def test_failing_check_becomes_info_finding(vuln_url):
    result = asyncio.run(Probe(vuln_url).run_scan())
    assert {"passive ran", "active ran", "Check failed: broken_check"} <= titles(result)
    assert result["risk_level"] == "LOW"


def test_passive_profile_skips_active_checks(vuln_url):
    result = asyncio.run(Probe(vuln_url, options=ScanOptions(profile="passive")).run_scan())
    assert titles(result) == {"passive ran"}
    assert set(result["stats"]["skipped_checks"]) == {"active_check", "broken_check"}


def test_unreachable_target_is_an_error(unreachable_url):
    result = asyncio.run(Probe(unreachable_url).run_scan())
    assert result["error"] and "unreachable" in result["message"]


def test_crawler_builds_site_map(vuln_url):
    ctx = ScanContext()
    asyncio.run(Probe(vuln_url, context=ctx).run_scan())
    site = ctx.sitemap
    paths = {u.path for u in site.links}
    assert "/tools" in paths and "/ping" in paths
    assert "/logout" not in paths, "the crawler must never follow logout links"
    assert site.openapi_url is not None and site.graphql_url is not None
    assert any(e.url.path == "/api/products" and e.params == ["category"] for e in site.api)
    assert any(f.action.path == "/cart/add" and f.method == "post" for f in site.forms)


def test_catch_all_detection(safe_url):
    class NotFound(Probe):
        def checks(self):
            return [self._check]

        async def _check(self):
            r = await self.fetch("/.env")
            return [self.finding(f"catch_all={self.catch_all} exists={self.page_exists(r)}", "info", "")]

    result = asyncio.run(NotFound(safe_url).run_scan())
    assert titles(result) == {"catch_all=True exists=False"}


def test_rate_limit_spaces_requests(vuln_url):
    import time
    start = time.monotonic()
    asyncio.run(Probe(vuln_url, options=ScanOptions(rate_limit=20, max_pages=3)).run_scan())
    assert time.monotonic() - start >= 0.15  # ≥ 4 requests at 20/s
