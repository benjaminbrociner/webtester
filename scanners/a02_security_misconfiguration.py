"""
A02:2025 - Security Misconfiguration
====================================
Checks what the server's configuration exposes: security response headers and
cookie flags (on every crawled page), version banners, directory listing,
default install pages, diagnostic/debug pages at well-known paths, GraphQL
introspection and publicly readable API specifications.

Left to other categories: HSTS and HTTPS (A04), error-message leakage (A10),
sensitive files such as .env/.git (A01).
"""

import asyncio
import re

from scanners._common import is_session_cookie, redact_set_cookie, scope_pages
from scanners.base import BaseScanner, passive

VERSION = re.compile(r"\d+\.\d+")
BANNER_HEADERS = ("Server", "X-Powered-By", "X-AspNet-Version", "X-AspNetMvc-Version")  # X-Generator is A03's

LISTING = re.compile(r"<title>\s*Index of /|<h1>\s*Index of /|Directory listing for /|\[To Parent Directory\]", re.I)
LISTING_DIRS = ("/uploads/", "/files/", "/images/", "/img/", "/static/", "/assets/", "/backup/", "/css/", "/js/", "/media/")
MAX_LISTING_PARENTS = 10  # parent directories of crawled scripts/links probed (×3 in the full profile)

DEFAULT_PAGES = re.compile(
    r"Apache2 (?:Ubuntu|Debian) Default Page|Welcome to nginx!|Test Page for the (?:Apache|nginx) HTTP Server"
    r"|IIS Windows Server|Welcome to IIS|Apache Tomcat/\d", re.I)

# (path, content signature, severity, title, explanation, cwe)
DIAGNOSTIC_PAGES = [
    ("/debug", r"Werkzeug Debugger|__debugger__", "critical", "Werkzeug Debug Console Exposed",
     "The Werkzeug debugger allows arbitrary Python code execution on the server.", 489),
    ("/console", r"Werkzeug Debugger|__debugger__", "critical", "Werkzeug Debug Console Exposed",
     "The Werkzeug debugger allows arbitrary Python code execution on the server.", 489),
    ("/actuator/env", r'"propertySources"|"activeProfiles"', "high", "Spring Boot /actuator/env Exposed",
     "Environment properties often contain credentials and internal hostnames.", 215),
    ("/actuator/heapdump", r"JAVA PROFILE", "high", "Spring Boot Heap Dump Exposed",
     "A heap dump contains in-memory secrets such as session tokens and passwords.", 215),
    ("/actuator", r'"_links"\s*:', "low", "Spring Boot Actuator Index Exposed",
     "The actuator index lists management endpoints.", 215),
    ("/elmah.axd", r"Error Log for", "high", "ELMAH Error Log Exposed",
     "ELMAH logs include full exception details, request data and cookies.", 215),
    ("/trace.axd", r"Application Trace", "medium", "ASP.NET Trace Viewer Exposed",
     "The trace viewer reveals request details, session state and server variables.", 215),
    ("/_profiler/", r"Symfony Profiler", "high", "Symfony Profiler Exposed",
     "The profiler exposes request data, configuration and database queries.", 215),
    ("/phpinfo.php", r"PHP Version \d", "medium", "phpinfo() Page Exposed",
     "phpinfo() reveals PHP configuration, extensions, paths and environment variables.", 200),
    ("/info.php", r"PHP Version \d", "medium", "phpinfo() Page Exposed",
     "phpinfo() reveals PHP configuration, extensions, paths and environment variables.", 200),
    ("/server-status", r"Apache Server Status for", "medium", "Apache server-status Exposed",
     "server-status shows live client IPs and requested URLs.", 200),
    ("/server-info", r"Apache Server Information", "medium", "Apache server-info Exposed",
     "server-info reveals the full module list and configuration.", 200),
]

# header check → (title, severity, detail, explanation, remediation, cwe)
HEADER_ISSUES = {
    "csp": ("Missing Content-Security-Policy", "medium", "No Content-Security-Policy header.",
            "A CSP limits which scripts can run, which greatly reduces the impact of XSS.",
            "Add a Content-Security-Policy, starting with default-src 'self' and nonce-based script-src.", 693),
    "no-script-policy": ("CSP does not restrict scripts", "medium",
                         "Content-Security-Policy has neither script-src nor default-src.",
                         "Without a script-src or default-src directive the policy allows scripts from anywhere, "
                         "so it gives no protection against XSS.",
                         "Add default-src 'self' (or a nonce-based script-src) to the existing policy.", 693),
    "unsafe-inline": ("Weak CSP: script-src allows 'unsafe-inline'", "low", "script-src contains 'unsafe-inline' without nonces or hashes.",
                      "'unsafe-inline' lets injected inline scripts run, removing most of CSP's XSS protection.",
                      "Replace 'unsafe-inline' with nonces or hashes for the inline scripts you need.", 693),
    "wildcard": ("Weak CSP: wildcard script source", "low", "script-src allows '*'.",
                 "A '*' script source allows scripts from any host.",
                 "List the specific script origins instead of '*'.", 693),
    "framing": ("Clickjacking Protection Missing", "medium", "Neither X-Frame-Options nor CSP frame-ancestors is set.",
                "Other sites can embed this page in a frame and trick users into clicking.",
                "Send Content-Security-Policy: frame-ancestors 'self' (or X-Frame-Options: DENY).", 1021),
    "nosniff": ("Missing X-Content-Type-Options: nosniff", "low", "X-Content-Type-Options is not 'nosniff'.",
                "Browsers may MIME-sniff responses and execute uploaded content as script.",
                "Send X-Content-Type-Options: nosniff on every response.", 693),
    "referrer": ("Missing Referrer-Policy", "low", "No Referrer-Policy header.",
                 "Full URLs, including query strings, may leak to third-party sites through the Referer header.",
                 "Send Referrer-Policy: strict-origin-when-cross-origin.", 200),
    "permissions": ("Permissions-Policy Not Set", "info", "No Permissions-Policy header.",
                    "Optional hardening that disables browser features (camera, geolocation…) the site doesn't use.",
                    "Send a Permissions-Policy that disables unused features.", None),
}


def header_problems(headers) -> list[str]:
    problems = []
    csp = headers.get("Content-Security-Policy", "")
    if not csp:
        problems.append("csp")
    else:
        directives = {d.strip().split(" ")[0].lower(): d.strip() for d in csp.split(";") if d.strip()}
        if not {"script-src", "script-src-elem", "default-src"} & set(directives):
            problems.append("no-script-policy")
        script_src = directives.get("script-src") or directives.get("default-src", "")
        if "'unsafe-inline'" in script_src and not re.search(r"'nonce-|'sha(256|384|512)-", script_src):
            problems.append("unsafe-inline")
        if re.search(r"(^|\s)\*(\s|$)", script_src):
            problems.append("wildcard")
    if "X-Frame-Options" not in headers and "frame-ancestors" not in csp.lower():
        problems.append("framing")
    if headers.get("X-Content-Type-Options", "").lower() != "nosniff":
        problems.append("nosniff")
    if "Referrer-Policy" not in headers:
        problems.append("referrer")
    if "Permissions-Policy" not in headers:
        problems.append("permissions")
    return problems


def _urls(urls: list[str], limit: int = 5) -> str:
    shown = ", ".join(urls[:limit])
    return shown + (f" and {len(urls) - limit} more" if len(urls) > limit else "")


class A02SecurityMisconfigurationScanner(BaseScanner):
    category = "A02"
    title = "Security Misconfiguration"
    reference = "https://owasp.org/Top10/2025/A02_2025-Security_Misconfiguration/"

    def checks(self):
        return [self._check_security_headers, self._check_version_banners, self._check_cookie_flags,
                self._check_default_page, self._check_openapi_exposed, self._check_directory_listing,
                self._check_diagnostic_pages, self._check_graphql_introspection]

    @passive
    async def _check_security_headers(self):
        affected: dict[str, list[str]] = {}
        first_page = {}
        for page in scope_pages(self):
            if page.is_html:
                for problem in header_problems(page.headers):
                    affected.setdefault(problem, []).append(str(page.url))
                    first_page.setdefault(problem, page)
        findings = []
        for problem, urls in affected.items():
            title, severity, detail, explanation, remediation, cwe = HEADER_ISSUES[problem]
            page = first_page[problem]
            csp = page.headers.get("Content-Security-Policy", "")
            findings.append(self.finding(
                title, severity, f"{detail} Affected page(s): {_urls(urls)}.", explanation,
                cwe=cwe, confidence="confirmed", location=urls[0], remediation=remediation,
                evidence=self.evidence(page, f"Content-Security-Policy: {csp[:200]}" if csp and problem in (
                    "no-script-policy", "unsafe-inline", "wildcard") else detail)))
        return findings

    @passive
    async def _check_version_banners(self):
        findings = []
        for name in BANNER_HEADERS:
            values = {v for page in scope_pages(self) for v in page.headers.getall(name, []) if VERSION.search(v)}
            for value in sorted(values):
                findings.append(self.finding(
                    f"Version Disclosed in {name} Header", "low", f"{name}: {value[:120]}",
                    "Exact versions let attackers look up known vulnerabilities for this software.",
                    cwe=200, confidence="confirmed", location=self.root.url,
                    evidence=f"{name}: {value[:200]}",
                    remediation=f"Remove the version from the {name} header in the web server or framework config."))
        return findings

    @passive
    async def _check_cookie_flags(self):
        cookies = {}
        for page in scope_pages(self):
            for c in page.cookies:
                cookies.setdefault(c.name, (c, page))
        findings = []
        https = self.scheme == "https"
        for c, page in cookies.values():
            session_like = is_session_cookie(c.name)  # csrftoken / XSRF-TOKEN must stay JS-readable
            common = dict(cwe=None, confidence="confirmed", location=page.url,
                          evidence=redact_set_cookie(next((h for h in page.set_cookies
                                                           if h.startswith(c.name + "=")), c.name + "=")))
            if https and not c.secure:
                findings.append(self.finding(
                    f"Cookie '{c.name}' Missing Secure Flag", "medium" if session_like else "low",
                    f"Set-Cookie for '{c.name}' on an HTTPS site has no Secure attribute.",
                    "Without Secure the cookie is also sent over plain HTTP, where it can be intercepted.",
                    **{**common, "cwe": 614}, remediation="Add the Secure attribute to this cookie."))
            if session_like and not c.httponly:
                findings.append(self.finding(
                    f"Session Cookie '{c.name}' Missing HttpOnly", "medium",
                    f"Set-Cookie for '{c.name}' has no HttpOnly attribute.",
                    "JavaScript (including injected XSS payloads) can read the session token.",
                    **{**common, "cwe": 1004}, remediation="Add the HttpOnly attribute to session cookies."))
            if c.samesite is None:
                findings.append(self.finding(
                    f"Cookie '{c.name}' Missing SameSite", "low",
                    f"Set-Cookie for '{c.name}' has no SameSite attribute.",
                    "An explicit SameSite=Lax or Strict limits cross-site request forgery.",
                    **{**common, "cwe": 1275}, remediation="Set SameSite=Lax (or Strict) on this cookie."))
            elif c.samesite == "none" and not c.secure:
                findings.append(self.finding(
                    f"Cookie '{c.name}' Uses SameSite=None Without Secure", "low",
                    f"Set-Cookie for '{c.name}': SameSite=None without Secure.",
                    "Browsers reject or downgrade such cookies; SameSite=None requires Secure.",
                    **{**common, "cwe": 1275}, remediation="Add Secure, or use SameSite=Lax."))
        return findings

    @passive
    async def _check_default_page(self):
        m = DEFAULT_PAGES.search(self.root.text)
        if not m:
            return []
        return [self.finding(
            "Default Server Page Served", "low", f"{self.root.url} shows '{m.group(0)}'.",
            "A default install page suggests an unconfigured server and reveals the software in use.",
            cwe=1188, confidence="confirmed", location=self.root.url, evidence=self.evidence(self.root, m.group(0)),
            remediation="Replace the default page or disable the default virtual host.")]

    @passive
    async def _check_openapi_exposed(self):
        url = self.site.openapi_url
        if url is None:
            return []
        return [self.finding(
            "API Specification Publicly Readable", "info",
            f"{url} serves an OpenAPI/Swagger document describing {len(self.site.api)} endpoint(s).",
            "Public API docs are fine for public APIs, but for internal APIs they map the attack surface.",
            cwe=200, confidence="confirmed", location=url,
            remediation="If the API is not public, require authentication for the specification.")]

    def _listing_candidates(self) -> list[str]:
        """Well-known directories plus parent directories of crawled in-scope scripts and links."""
        parents: list[str] = []
        for u in [*self.site.scripts, *self.site.links]:
            if not self.in_scope(u):
                continue
            segments = u.path.split("/")[1:-1]  # drop the leading "" and the file / last segment
            for i in range(len(segments), 0, -1):
                parents.append("/" + "/".join(segments[:i]) + "/")
        fixed = list(LISTING_DIRS)
        extra = [p for p in dict.fromkeys(parents) if p not in fixed][: self.cap(MAX_LISTING_PARENTS)]
        return fixed + extra

    async def _check_directory_listing(self):
        paths = self._listing_candidates()
        responses = await asyncio.gather(*(self.fetch(p) for p in paths))
        findings = []
        for path, r in zip(paths, responses):
            if self.page_exists(r) and (m := LISTING.search(r.text)):
                findings.append(self.finding(
                    f"Directory Listing Enabled: {path}", "medium", f"{r.url} returns an auto-generated file index.",
                    "Directory listings reveal file names, backups and other content not meant to be browsed.",
                    cwe=548, confidence="confirmed", location=r.url, evidence=self.evidence(r, m.group(0)),
                    remediation="Disable directory indexes (Options -Indexes / autoindex off)."))
        return findings

    async def _check_diagnostic_pages(self):
        findings = []
        responses = await asyncio.gather(*(self.fetch(entry[0]) for entry in DIAGNOSTIC_PAGES))
        for (path, signature, severity, title, explanation, cwe), r in zip(DIAGNOSTIC_PAGES, responses):
            if self.page_exists(r) and (m := re.search(signature, r.text)):
                findings.append(self.finding(
                    title, severity, f"{r.url} is publicly reachable.", explanation,
                    cwe=cwe, confidence="confirmed", location=r.url, evidence=self.evidence(r, m.group(0)),
                    remediation="Disable this page in production or restrict it to an internal network."))
        return findings

    async def _check_graphql_introspection(self):
        url = self.site.graphql_url
        if url is None:
            return []
        r = await self.fetch(url, params={"query": "{__schema{queryType{name}}}"})
        data = r.json() if r is not None and r.status == 200 else None
        if not (isinstance(data, dict) and isinstance(data.get("data"), dict) and data["data"].get("__schema")):
            return []
        return [self.finding(
            "GraphQL Introspection Enabled", "medium",
            f"{url} answers schema introspection queries.",
            "Introspection reveals every type, field and mutation of the API, including ones not used by the UI.",
            cwe=200, confidence="confirmed", location=url, evidence=self.evidence(r, r.text[:200]),
            remediation="Disable introspection in production (most GraphQL servers have a setting for it).")]
