"""
A10:2025 - Mishandling of Exceptional Conditions
================================================
Sends malformed input (invalid JSON, a broken Content-Type, an unknown HTTP method,
array-for-scalar parameters, an oversized value, a null byte, invalid UTF-8) to the target,
API endpoints from the shared crawl (OpenAPI/GraphQL/script refs, a few common API paths) and,
in the full profile only, harmless POST forms. Bodies are deliberately unparseable. It looks for
unhandled-exception signals: 5xx responses, stack traces and framework debug error pages. Passively: traces/debug pages on crawled pages (including the target
page) and soft-404 behaviour. Debug consoles at known paths and version banners belong to A02;
injection payloads belong to A05.
"""

from __future__ import annotations

import asyncio
import html
import json
import re
from functools import cached_property

from yarl import URL

from scanners._common import scope_pages
from scanners.base import BaseScanner, Response, passive

# Stack-trace signatures, one per platform; matched against HTML-unescaped bodies and against the
# decoded string values of JSON bodies (Express "stack", Spring "trace" hold traces with escaped \n).
STACK_TRACES = tuple((name, re.compile(rx, re.M)) for name, rx in (
    ("Python", r'Traceback \(most recent call last\):|^\s*File "[^"\n]+", line \d+, in \S+'),
    ("Java", r"^\s*at (?:[\w$]+\.)+[\w$<>]+\((?:[\w$]+\.(?:java|kt|scala):\d+|Native Method|Unknown Source)\)"
             r'|Exception in thread "[^"\n]+" (?:[\w$]+\.)+\w+'),
    (".NET", r"^\s*at [\w.`<>\[\],]+\([^)\n]*\) in [^\n]+:line \d+|\bSystem\.(?:[\w]+\.)*\w+Exception: "),
    ("PHP", r"(?:Fatal error|Parse error|Warning|Notice)</b>:.+? in <b>[^<\n]+</b> on line <b>\d+</b>"
            r"|PHP (?:Fatal error|Parse error|Warning):\s+.+? in \S+\.php(?: on line |:)\d+"
            r"|Uncaught (?:[\w\\]+)?(?:Exception|Error)\b.*? in \S+\.php:\d+"
            r"|^Stack trace:\s*\n#0 \S+\.php\(\d+\): "),
    ("Node.js", r"(?:^|<br>)\s*at (?:[\w$.<>\[\] ]+ \()?(?:file://)?(?:/|[A-Za-z]:\\)[^\s()]+\.(?:js|mjs|cjs|ts):\d+:\d+\)?(?:$|<br>)"
                r"|\(node:internal/[\w/]+:\d+:\d+\)"),
    ("Ruby", r"[\w./-]+\.rb:\d+:in [`'][^`'\n]+'"),
    ("Go", r"^goroutine \d+ \[running\]:|^panic: .+\n+goroutine \d+"),
))

# Framework debug error pages; matched against the raw body.
DEBUG_PAGES = tuple((name, re.compile(rx)) for name, rx in (
    ("Django DEBUG page", r"You.re seeing this error because you have <code>DEBUG = True</code>"
                          r"|Using the URLconf defined in <code>"),
    ("Werkzeug debugger", r"The debugger caught an exception in your WSGI application|// Werkzeug Debugger</title>"),
    ("Laravel Ignition / Whoops", r'class="Whoops container"|window\.ignite\(|Illuminate\\(?:Database|Foundation|Routing)\\\w+'),
    ("Rails exception page", r"<title>Action Controller: Exception caught</title>"),
    ("ASP.NET error page", r"Server Error in '[^'\n]*' Application\."),
))

API_PATH = re.compile(r"^/(?:api|rest|graphql|v\d+)(?:/|$)|\.json$", re.I)
COMMON_API = ("/api", "/api/v1", "/api/login", "/api/search", "/api/order", "/api/orders", "/graphql")
# Endpoints that might act regardless of the (unparseable) body are never POSTed to.
UNSAFE_PATH = re.compile(r"logout|signout|delete|remove|destroy|checkout|payment|/pay\b|cart|purchase|transfer", re.I)
ERROR_ROUTES = ("/error", "/500")
INVALID_JSON = '{"wt": [1, '
MAX_ENDPOINTS = 6     # ×3 in the full profile
MAX_PARAM_URLS = 4    # ×3 in the full profile

KIND_RANK = {"debug": 3, "trace": 2, "5xx": 1}
MAX_JSON_STRINGS = 200   # string values collected from one JSON body


def json_strings(text: str) -> str:
    """The string values of a JSON document (decoded, so escaped newlines become real ones), joined by newlines."""
    try:
        data = json.loads(text)
    except (ValueError, TypeError, RecursionError):
        return ""
    out: list[str] = []
    stack = [(data, 0)]
    while stack and len(out) < MAX_JSON_STRINGS:
        value, depth = stack.pop()
        if isinstance(value, str):
            out.append(value)
        elif depth < 8 and isinstance(value, dict):
            stack.extend((v, depth + 1) for v in reversed(list(value.values())))
        elif depth < 8 and isinstance(value, list):
            stack.extend((v, depth + 1) for v in reversed(value))
    return "\n".join(out)


class A10ExceptionalConditionsScanner(BaseScanner):
    category = "A10"
    title = "Mishandling of Exceptional Conditions"
    reference = "https://owasp.org/Top10/2025/A10_2025-Mishandling_of_Exceptional_Conditions/"

    def checks(self):
        return [self._check_malformed_input, self._check_crawled_pages, self._check_soft_404]

    @cached_property
    def _root_traces(self) -> frozenset[str]:
        """Platforms whose stack-trace pattern already matches the normal target page (documentation)."""
        text = html.unescape(self.root.text)
        return frozenset(name for name, rx in STACK_TRACES if rx.search(text))

    # ── endpoint discovery ────────────────────────────────────
    async def _endpoints(self) -> list[URL]:
        """Same-site endpoints that receive the malformed-body probes, safest sources first."""
        site = self.site
        known = [ep.url for ep in site.api if ep.method in ("GET", "POST")]
        if self.full:  # submitting a form, even with an unparseable body, is left to the full profile
            known += [f.action for f in site.forms if f.method == "post" and not f.has_password()]
        known += [u.with_query(None) for u in site.links if API_PATH.search(u.path)]
        known = [u for u in dict.fromkeys(known) if not UNSAFE_PATH.search(u.path)]
        # Common API paths are guessed, so only those that exist are kept.
        guesses = [self.url(p) for p in COMMON_API if self.url(p) not in known and not UNSAFE_PATH.search(p)]
        probes = await asyncio.gather(*(self.fetch(u) for u in guesses))
        known += [u for u, r in zip(guesses, probes) if not self.looks_like_not_found(r)]
        return known[: self.cap(MAX_ENDPOINTS)]

    def _param_urls(self) -> list[tuple[URL, str]]:
        """(url, parameter) pairs taken from the target URL and crawled links with a query string."""
        seen, out = set(), []
        for u in [self.root.url, *self.site.links_with_params()]:
            if not u.query or UNSAFE_PATH.search(u.path):
                continue
            key = (u.path, tuple(sorted(u.query)))
            if key not in seen:
                seen.add(key)
                out.append((u, next(iter(u.query))))
        return out[: self.cap(MAX_PARAM_URLS)] or [(self.root.url, "id")]

    # ── probes ────────────────────────────────────────────────
    async def _probes(self) -> list[tuple[str, URL | str, dict]]:
        """(label, url, fetch kwargs) for every malformed-input request."""
        probes = []
        # The final URL after the site's own redirects (http→https, apex→www): POSTs to a redirecting
        # URL turn into GETs and lose their body.
        for target in dict.fromkeys([self.root.url.with_query(None), *await self._endpoints()]):
            probes += [
                ("invalid JSON body", target,
                 {"method": "POST", "data": INVALID_JSON, "headers": {"Content-Type": "application/json"}}),
                ("multipart Content-Type without boundary", target,
                 {"method": "POST", "data": "wt", "headers": {"Content-Type": "multipart/form-data"}}),
                ("unknown HTTP method WTPROBE", target, {"method": "WTPROBE"}),
            ]
        for url, name in self._param_urls():
            others = {k: v for k, v in url.query.items() if k != name}
            value = url.query.get(name, "1")
            probes += [
                (f"array for scalar ({name}[]=)", str(url.with_query({**others, f"{name}[]": value})), {}),
                (f"oversized {name} (4 KB)", str(url.with_query({**others, name: "A" * 4096})), {}),
                (f"null byte in {name}", str(url.with_query({**others, name: value + "\x00"})), {}),
                (f"invalid UTF-8 in {name}", str(url.with_query({**others, name: value})) + "%C0%AF", {"raw": True}),
            ]
        probes += [("error route", path, {}) for path in ERROR_ROUTES]
        return probes

    def _signal(self, resp: Response) -> tuple[str, str, str] | None:
        """(kind, name, evidence) for the strongest unhandled-exception signal in a response."""
        for name, rx in DEBUG_PAGES:
            if m := rx.search(resp.text):
                return "debug", name, m.group(0)
        texts = [html.unescape(resp.text) if resp.is_html else resp.text]
        if resp.is_json or resp.text.lstrip()[:1] in ("{", "["):
            texts.append(json_strings(resp.text))
        # The target page itself is the documentation baseline, so for it only error statuses count
        is_root = resp is self.root or (resp.method == "GET" and resp.url == self.root.url)
        error_status = resp.status >= 500 or (is_root and resp.status >= 400)
        for name, rx in STACK_TRACES:
            # A trace on a 2xx page that the normal page also shows is documentation, not a leak
            if not error_status and name in self._root_traces:
                continue
            for text in texts:
                if text and (m := rx.search(text)):
                    return "trace", name, m.group(0).strip()
        if resp.status in (500, 502):
            return "5xx", f"HTTP {resp.status}", ""
        return None

    async def _check_malformed_input(self) -> list[dict]:
        probes = await self._probes()
        responses = await asyncio.gather(*(self.fetch(url, use_cache=False, **kw) for _, url, kw in probes))
        hits: dict[str, dict] = {}  # endpoint path → strongest signal + triggering probes
        for (label, _, kw), resp in zip(probes, responses):
            sig = resp and self._signal(resp)
            if not sig:
                continue
            req = f"{kw.get('method', 'GET')} {resp.url}" + (f"  body: {kw['data']}" if "data" in kw else "")
            hit = hits.setdefault(resp.url.path, {"sig": sig, "resp": resp, "req": req, "labels": []})
            hit["labels"].append(label)
            if KIND_RANK[sig[0]] > KIND_RANK[hit["sig"][0]]:
                hit.update(sig=sig, resp=resp, req=req)
        return [self._report(path, h["sig"], h["resp"], h["labels"], h["req"]) for path, h in hits.items()]

    @passive
    async def _check_crawled_pages(self) -> list[dict]:
        """Stack traces or debug error pages that a normal visit to a crawled page already shows."""
        findings = []
        for page in scope_pages(self):  # including the target page: a debug 404 / trace there counts too
            sig = self._signal(page)
            if sig and sig[0] != "5xx":
                findings.append(self._report(page.url.path, sig, page, ["normal page visit"]))
        return findings

    def _report(self, path: str, sig: tuple[str, str, str], resp: Response, labels: list[str],
                request: str = "") -> dict:
        kind, name, snippet = sig
        detail = f"{path} → HTTP {resp.status} for: {', '.join(dict.fromkeys(labels))}"
        if snippet:
            detail += f". Evidence: {snippet[:120]!r}"
        common = {"location": resp.url, "evidence": self.evidence(resp, snippet or resp.text[:200], request)}
        if kind == "debug":
            return self.finding(
                f"Framework debug error page: {name}", "high", detail,
                "The application runs with its framework's debug error handler enabled, which exposes source code, "
                "configuration and sometimes an interactive console to anyone who triggers an error.",
                cwe=489, confidence="confirmed", **common,
                remediation="Disable debug mode in production (e.g. DEBUG=False, FLASK_DEBUG=0, APP_DEBUG=false) "
                            "and serve a generic error page.")
        if kind == "trace":
            return self.finding(
                f"Stack trace in error response ({name})", "medium", detail,
                "An unhandled exception is returned to the client with its stack trace, revealing code paths, "
                "file locations and libraries.",
                cwe=209, confidence="confirmed", **common,
                remediation="Catch exceptions in a global error handler, log the details server-side and return a "
                            "generic error message with a correlation ID.")
        return self.finding(
            "Unhandled error on malformed input", "low", detail,
            "Malformed input causes a server error instead of a 4xx response, which suggests missing input "
            "validation or exception handling.",
            cwe=755, confidence="firm", **common,
            remediation="Validate request bodies, parameters and methods and answer invalid input with a 400/405/415 "
                        "response instead of letting the exception reach the framework.")

    @passive
    async def _check_soft_404(self) -> list[dict]:
        if not self.catch_all:
            return []
        return [self.finding(
            "Soft 404: missing pages return HTTP 2xx", "low",
            f"A request for a random non-existent path on {self.base_url} returned HTTP {self._not_found[0]} "
            "with a normal page instead of 404.",
            "Error conditions are reported as success, which hides broken links from monitoring and makes automated "
            "detection of missing or removed resources unreliable.",
            cwe=394, confidence="confirmed", location=self.base_url,
            evidence=f"GET {self.base_url}/wt-<random>-notfound\n→ HTTP {self._not_found[0]}",
            remediation="Return HTTP 404 for unknown paths (for SPAs, only fall back to index.html for real "
                        "client-side routes).")]
