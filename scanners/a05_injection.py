"""
A05:2025 - Injection
====================
Black-box tests for injection where user input is reflected into an interpreter:
SQL (error-based, boolean-differential, time-differential), reflected XSS, OS
command, server-side template (SSTI), CRLF/HTTP header, NoSQL and LDAP, plus XXE
on endpoints that accept XML. Every finding is confirmed with a computed value or
a unique marker that is absent from the parameter's own benign baseline, so an
echo page cannot trigger it.

Path traversal and sensitive-file exposure belong to A01 and are not tested here;
open redirect is also A01. SQLi/XSS/command/template/CRLF/NoSQL/LDAP/XXE only.

The safe profile only sends GET requests (query parameters). Submitting POST forms with
payloads and the XXE POST can create or change data, so they only run in the full profile.
"""

from __future__ import annotations

import random
import re
from dataclasses import dataclass, field
from urllib.parse import urlencode

from scanners.base import BaseScanner, Response, full_only

# Interpreter-error signatures. Each is specific enough not to match prose.
SQL_ERROR = re.compile(
    r"(you have an error in your sql syntax|warning:\s*mysql_|unclosed quotation mark|"
    r"quoted string not properly terminated|sqlstate\[|pg_query\(\)|psql:\s|"
    r"sqlite3?\.(?:operational|programming)error|ORA-\d{5}|"
    r"microsoft (?:ole db|odbc).*(?:sql|error)|unterminated quoted string|"
    r"mysql_fetch|supplied argument is not a valid mysql)", re.I)
NOSQL_ERROR = re.compile(
    r"(MongoError|MongoServerError|BSONTypeError|E11000 duplicate|CastError|"
    r"unknown operator: \$|unknown top level operator|com\.mongodb)", re.I)
LDAP_ERROR = re.compile(
    r"(javax\.naming\.directory|LDAPException|invalid DN syntax|com\.sun\.jndi\.ldap|"
    r"supplied argument is not a valid ldap|ldap_search|protocol error.*ldap)", re.I)

# Common parameter / endpoint names used as a fallback when few are discovered.
FALLBACK_PARAMS = ("id", "q", "search", "query", "name", "page", "cat", "user")
# Known header-reflection sinks probed for CRLF beyond discovered parameters.
CRLF_SINKS = (("set-lang", "lang"), ("set-language", "lang"), ("locale", "lang"),
              ("redirect", "url"), ("", "lang"))
# POST form actions we refuse to touch (state-changing).
UNSAFE_ACTION = re.compile(
    r"(cart|checkout|payment|pay\b|order|logout|login|delete|remove|add|update|"
    r"create|subscribe|upload|register|signup)", re.I)
MAX_POINTS = 8


@dataclass
class Point:
    """One injection point: a parameter on an endpoint, with sibling params fixed."""
    method: str
    path: str
    param: str
    base: dict = field(default_factory=dict)
    sample: str = "1"

    @property
    def key(self) -> tuple:
        return (self.method, self.path, self.param)


class A05InjectionScanner(BaseScanner):
    category = "A05"
    title = "Injection"
    reference = "https://owasp.org/Top10/2025/A05_2025-Injection/"
    finding_defaults = {
        "SQL injection": (89, "Use parameterised queries / prepared statements for every database call; never build SQL from strings."),
        "Reflected cross-site scripting": (79, "HTML-encode output for its context (use the template engine's auto-escaping) and add a strict CSP."),
        "OS command injection": (78, "Avoid shell commands with user input; call programs with an argument list and validate input against an allowlist."),
        "Server-side template injection": (1336, "Never build templates from user input; pass user data only as template variables."),
        "CRLF / HTTP header injection": (113, "Reject or strip CR/LF characters from any value placed in a response header."),
        "NoSQL injection": (943, "Reject object/operator input where a scalar is expected and use typed query builders."),
        "LDAP injection": (90, "Escape LDAP filter special characters (RFC 4515) or use a safe query API."),
        "XML external entity (XXE)": (611, "Disable DTDs and external entity resolution in the XML parser."),
    }

    @property
    def max_points(self) -> int:
        return MAX_POINTS * 3 if self.full else MAX_POINTS

    def checks(self) -> list:
        return [
            self.check_sql_error,
            self.check_sql_boolean,
            self.check_sql_time,
            self.check_xss,
            self.check_command,
            self.check_ssti,
            self.check_crlf,
            self.check_nosql,
            self.check_ldap,
            self.check_xxe,
        ]

    # ── injection point discovery ─────────────────────────────
    @property
    def points(self) -> list[Point]:
        cached = getattr(self, "_points", None)
        if cached is not None:
            return cached
        seen: set[tuple] = set()
        pts: list[Point] = []

        def add(method: str, path: str, params: dict):
            for name, val in params.items():
                if not name:
                    continue
                p = Point(method, path, name, dict(params), str(val) if val else "1")
                if p.key not in seen:
                    seen.add(p.key)
                    pts.append(p)

        # 1. Parameters already in the target URL's query.
        if self.target_url.query:
            add("GET", self.target_url.path, dict(self.target_url.query))

        # 2. Parameters from crawled same-site links, GET forms and documented API query parameters.
        for u in self.site.links_with_params():
            add("GET", u.path, dict(u.query))
        for form in self.site.forms:
            if form.method == "get" and not form.has_password():
                add("GET", form.action.path, {i.get("name", ""): i.get("value", "") for i in form.inputs if i.get("name")})
        for ep in self.site.api:
            if ep.method == "GET" and ep.params:
                add("GET", ep.url.path, {name: "1" for name in ep.params})

        # 3. Fallback common names on the target path if few were found.
        if len(pts) < 4:
            add("GET", self.target_url.path, {n: "1" for n in FALLBACK_PARAMS})

        self._points = pts[:self.max_points]
        return self._points

    @property
    def post_points(self) -> list[Point]:
        """POST form fields. Submitting forms can change data, so only the full profile tests them."""
        cached = getattr(self, "_post_points", None)
        if cached is not None:
            return cached
        pts: list[Point] = []
        for form in self.site.forms if self.full else []:
            if form.method != "post" or form.has_password() or UNSAFE_ACTION.search(form.action.path):
                continue
            base = {i.get("name", ""): i.get("value", "") for i in form.inputs if i.get("name")}
            for name in base:
                pts.append(Point("POST", form.action.path, name, dict(base), str(base[name]) if base[name] else "1"))
        self._post_points = pts[:self.max_points]
        return self._post_points

    # ── request helpers ───────────────────────────────────────
    async def probe(self, pt: Point, payload: str, *, allow_redirects: bool = True,
                    timeout: float | None = None) -> Response | None:
        """Send one payload through a point, keeping sibling parameters at baseline."""
        if pt.method == "POST":
            data = {**pt.base, pt.param: payload}
            return await self.fetch(pt.path, method="POST", data=data,
                                    allow_redirects=allow_redirects, timeout=timeout)
        params = {**pt.base, pt.param: payload}
        return await self.fetch(pt.path, params=params,
                                allow_redirects=allow_redirects, timeout=timeout)

    async def baseline(self, pt: Point) -> Response | None:
        """Fetch the point with a benign value (shared via the base GET cache)."""
        if pt.method == "POST":
            data = {**pt.base, pt.param: pt.sample}
            return await self.fetch(pt.path, method="POST", data=data)
        params = {**pt.base, pt.param: pt.sample}
        return await self.fetch(pt.path, params=params)

    def loc(self, pt: Point) -> str:
        return f"{pt.method} {pt.path} (parameter '{pt.param}')"

    def location(self, pt: Point) -> str:
        """A URL that identifies the injection point (endpoint + parameter), so two vulnerable
        parameters are two distinct findings in reports and scan comparisons."""
        url = self.url(pt.path)
        if pt.method == "GET":
            return str(url.with_query({pt.param: ""}))
        return str(url.with_fragment(f"post:{pt.param}"))

    def proof(self, pt: Point, payload: str, r: Response | None, shown: str = "") -> str:
        """Request/response transcript for a finding: the exact request sent and the matching response part."""
        if pt.method == "POST":
            request = f"POST {self.url(pt.path)}  body: {urlencode({**pt.base, pt.param: payload})}"
        else:
            request = f"GET {self.url(pt.path, {**pt.base, pt.param: payload})}"
        return self.evidence(r, shown, request=request)

    def point_finding(self, pt: Point, payload: str, r: Response | None, shown: str,
                      title: str, severity: str, detail: str, explanation: str) -> dict:
        return self.finding(title, severity, detail, explanation, location=self.location(pt),
                            evidence=self.proof(pt, payload, r, shown))

    # ── SQL injection: error-based ────────────────────────────
    async def check_sql_error(self) -> list[dict]:
        out = []
        both = self.points + self.post_points
        for pt in both:
            base = await self.baseline(pt)
            if base is not None and SQL_ERROR.search(base.text):
                continue  # the normal page already contains the signature
            payload = pt.sample + "'"
            r = await self.probe(pt, payload)
            if r is None:
                continue
            m = SQL_ERROR.search(r.text)
            if m:
                out.append(self.point_finding(
                    pt, payload, r, context(r.text, m.start(), m.end()),
                    "SQL injection (database error)", "high",
                    f"{self.loc(pt)}: appending a single quote returned HTTP {r.status} with a "
                    f"SQL error not present in the baseline: {snippet(m.group(0))}",
                    "A quote in the value reaches the SQL interpreter and breaks the query, "
                    "so input is not parameterised. An attacker can read or alter the database."))
        return out

    # ── SQL injection: boolean differential ───────────────────
    async def check_sql_boolean(self) -> list[dict]:
        out = []
        for pt in self.points:
            true_r = await self.probe(pt, pt.sample + "' OR '1'='1")
            false_r = await self.probe(pt, pt.sample + "' AND '1'='2")
            if true_r is None or false_r is None or true_r.status != 200 or false_r.status != 200:
                continue
            # Strip the payloads so mere reflection of the two values is not a difference.
            t = strip(true_r.text, "' OR '1'='1", pt.sample)
            f = strip(false_r.text, "' AND '1'='2", pt.sample)
            if t == f:
                continue
            if ratio(t, f) < 0.9:
                out.append(self.point_finding(
                    pt, pt.sample + "' OR '1'='1", true_r,
                    f"true condition: {len(true_r.text)} bytes; false condition (AND '1'='2'): "
                    f"{len(false_r.text)} bytes",
                    "SQL injection (boolean blind)", "high",
                    f"{self.loc(pt)}: a true condition (OR '1'='1') and a false condition "
                    f"(AND '1'='2') produced materially different pages "
                    f"({len(true_r.text)} vs {len(false_r.text)} bytes) after removing the "
                    f"reflected input.",
                    "The page content tracks an injected boolean, so the value is evaluated "
                    "inside the SQL query. Data can be extracted one condition at a time."))
        return out

    # ── SQL injection: time differential ──────────────────────
    async def check_sql_time(self) -> list[dict]:
        out = []
        dialects = [
            ("MySQL", "{v}' AND SLEEP({n})-- -"),
            ("PostgreSQL", "{v}'||(SELECT pg_sleep({n}))||'"),
            ("SQL Server", "{v}';WAITFOR DELAY '0:0:{n}'-- -"),
        ]
        delay = 5
        for pt in self.points[:3]:
            for name, tmpl in dialects:
                ctrl = await self.probe(pt, tmpl.format(v=pt.sample, n=0), timeout=delay + 8)
                if ctrl is None:
                    continue
                test = await self.probe(pt, tmpl.format(v=pt.sample, n=delay), timeout=delay + 8)
                if test is None:  # timeout is inconclusive, never a finding
                    continue
                if test.elapsed - ctrl.elapsed >= delay - 1:
                    out.append(self.point_finding(
                        pt, tmpl.format(v=pt.sample, n=delay), test,
                        f"answered after {test.elapsed:.1f}s (0s-delay control: {ctrl.elapsed:.1f}s)",
                        "SQL injection (time blind)", "high",
                        f"{self.loc(pt)}: a {name} {delay}s sleep payload took "
                        f"{test.elapsed:.1f}s versus {ctrl.elapsed:.1f}s for the same payload "
                        f"with a 0s delay.",
                        "A controllable time delay confirms the value is executed by the "
                        "database even with no visible output."))
                    break  # one confirmed dialect per point is enough
        return out

    # ── reflected XSS ─────────────────────────────────────────
    async def check_xss(self) -> list[dict]:
        out = []
        for pt in self.points + self.post_points:
            marker = self.marker()
            payload = f'"><{marker}>'
            needle = f"<{marker}>"
            base = await self.baseline(pt)
            r = await self.probe(pt, payload)
            if r is None or not r.is_html or needle not in r.text:
                continue
            if base is not None and needle in base.text:
                continue
            at = r.text.index(needle)
            out.append(self.point_finding(
                pt, payload, r, context(r.text, at, at + len(needle)),
                "Reflected cross-site scripting", "high",
                f"{self.loc(pt)}: the value was reflected into the HTML with '<' and '>' "
                f"unescaped ({snippet(needle)} appeared verbatim), so a tag can be injected.",
                "Angle brackets survive into the response body unencoded, letting an attacker "
                "inject script that runs in a victim's browser."))
        return out

    # ── OS command injection ──────────────────────────────────
    async def check_command(self) -> list[dict]:
        out = []
        for pt in self.points:
            a, b = random.randint(300, 999), random.randint(300, 999)
            product = str(a * b)
            expr = f"$(({a}*{b}))"
            base = await self.baseline(pt)
            hit = None
            for payload in (expr, f"; echo {expr}", f"| echo {expr}"):
                r = await self.probe(pt, payload)
                if r is None:
                    continue
                if product in r.text and (base is None or product not in base.text):
                    hit = (payload, r)
                    break
            if hit:
                payload, r = hit
                at = r.text.index(product)
                out.append(self.point_finding(
                    pt, payload, r, context(r.text, at, at + len(product)),
                    "OS command injection", "critical",
                    f"{self.loc(pt)}: payload {snippet(payload)} made the response contain the "
                    f"shell-computed value {product} (= {a}*{b}), which is absent from the "
                    f"payload and baseline.",
                    "A shell arithmetic expansion was evaluated, so the value is passed to a "
                    "command interpreter. Arbitrary commands can be run on the server."))
        return out

    # ── server-side template injection ────────────────────────
    async def check_ssti(self) -> list[dict]:
        out = []
        syntaxes = ["{{{{{a}*{b}}}}}", "${{{a}*{b}}}", "#{{{a}*{b}}}", "<%= {a}*{b} %>"]
        for pt in self.points:
            base = await self.baseline(pt)
            hit = None
            for tmpl in syntaxes:
                a, b = random.randint(300, 999), random.randint(300, 999)
                product = str(a * b)
                payload = tmpl.format(a=a, b=b)
                r = await self.probe(pt, payload)
                if r is None:
                    continue
                if product in r.text and product not in payload and \
                        (base is None or product not in base.text):
                    hit = (payload, product, a, b, r)
                    break
            if hit:
                payload, product, a, b, r = hit
                at = r.text.index(product)
                out.append(self.point_finding(
                    pt, payload, r, context(r.text, at, at + len(product)),
                    "Server-side template injection", "critical",
                    f"{self.loc(pt)}: template expression {snippet(payload)} was evaluated to "
                    f"{product} (= {a}*{b}) in the response.",
                    "The value is rendered as a template expression, which commonly leads to "
                    "data disclosure or remote code execution depending on the engine."))
        return out

    # ── CRLF / HTTP header injection ──────────────────────────
    async def check_crlf(self) -> list[dict]:
        out = []
        targets = list(self.points)
        for path, param in CRLF_SINKS:
            targets.append(Point("GET", "/" + path if path else self.target_url.path,
                                 param, {}, "en"))
        checked: set[tuple] = set()
        for pt in targets:
            if pt.key in checked:
                continue
            checked.add(pt.key)
            marker = self.marker()
            payload = f"{pt.sample}\r\nX-Wtcrlf: {marker}"
            r = await self.probe(pt, payload, allow_redirects=False)
            if r is None:
                continue
            if any(marker in v for v in r.headers.values()):
                injected = next(f"{k}: {v}" for k, v in r.headers.items() if marker in v)
                out.append(self.point_finding(
                    pt, payload, r, f"response header {injected[:120]}",
                    "CRLF / HTTP header injection", "high",
                    f"{self.loc(pt)}: a value containing CR/LF caused the injected response "
                    f"header 'X-Wtcrlf: {marker}' to appear.",
                    "Carriage return and line feed in the value are written into the response "
                    "headers, enabling header injection, response splitting and cache poisoning."))
        return out

    # ── NoSQL injection (operator in the key) ─────────────────
    async def check_nosql(self) -> list[dict]:
        out = []
        for pt in self.points:
            if pt.method != "GET":
                continue
            base = await self.baseline(pt)
            if base is not None and NOSQL_ERROR.search(base.text):
                continue
            params = {**{k: v for k, v in pt.base.items() if k != pt.param},
                      f"{pt.param}[$ne]": pt.sample}
            r = await self.fetch(pt.path, params=params)
            if r is None:
                continue
            m = NOSQL_ERROR.search(r.text)
            if m:
                out.append(self.finding(
                    "NoSQL injection", "high",
                    f"{self.loc(pt)}: operator injection via {pt.param}[$ne] returned a NoSQL "
                    f"driver error: {snippet(m.group(0))}",
                    "A query operator reached the database driver, so the value is placed in a "
                    "NoSQL query without type enforcement. Query logic can be subverted.",
                    location=self.location(pt),
                    evidence=self.evidence(r, context(r.text, m.start(), m.end()),
                                           request=f"GET {self.url(pt.path, params)}")))
        return out

    # ── LDAP injection ────────────────────────────────────────
    async def check_ldap(self) -> list[dict]:
        out = []
        for pt in self.points:
            base = await self.baseline(pt)
            if base is not None and LDAP_ERROR.search(base.text):
                continue
            payload = pt.sample + "*)(uid=*"
            r = await self.probe(pt, payload)
            if r is None:
                continue
            m = LDAP_ERROR.search(r.text)
            if m:
                out.append(self.point_finding(
                    pt, payload, r, context(r.text, m.start(), m.end()),
                    "LDAP injection", "high",
                    f"{self.loc(pt)}: an LDAP filter metacharacter payload returned a directory "
                    f"error: {snippet(m.group(0))}",
                    "Filter metacharacters reach the LDAP interpreter, so the value is not "
                    "escaped before building the search filter."))
        return out

    # ── XXE on XML-accepting endpoints ────────────────────────
    @full_only  # an XML POST is processed like a real request
    async def check_xxe(self) -> list[dict]:
        out = []
        body = ('<?xml version="1.0"?>'
                '<!DOCTYPE r [<!ENTITY wt SYSTEM "file:///etc/passwd">]>'
                '<r>&wt;</r>')
        paths = {self.target_url.path, "/"}
        paths.update(pt.path for pt in self.post_points)
        for path in list(paths)[:4]:
            r = await self.fetch(path, method="POST", data=body.encode(),
                                 headers={"Content-Type": "application/xml"})
            if r is None:
                continue
            if m := re.search(r"root:x:0:0:", r.text):
                url = self.url(path)
                out.append(self.finding(
                    "XML external entity (XXE)", "critical",
                    f"POST {path}: an XML body declaring a SYSTEM entity for /etc/passwd caused "
                    f"the file contents to be returned (HTTP {r.status}).",
                    "The XML parser resolves external entities, allowing local file disclosure "
                    "and server-side request forgery.",
                    location=url, evidence=self.evidence(r, context(r.text, m.start(), m.end()),
                                                         request=f"POST {url}  body: {body}")))
        return out


# ── module helpers ────────────────────────────────────────────

def strip(text: str, *tokens: str) -> str:
    for t in tokens:
        if t:
            text = text.replace(t, "")
    return re.sub(r"\s+", " ", text)


def ratio(a: str, b: str) -> float:
    import difflib
    return difflib.SequenceMatcher(None, a, b, autojunk=False).ratio()


def context(text: str, start: int, end: int, width: int = 60) -> str:
    """The matched part of a response with a little surrounding text, on one line."""
    return " ".join(text[max(0, start - width):end + width].split())[:300]


def snippet(s: str) -> str:
    s = " ".join(s.split())
    return s[:120]
