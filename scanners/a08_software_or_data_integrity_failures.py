"""
A08:2025 Software or Data Integrity Failures.

Checks, across every crawled page: Subresource Integrity on cross-origin scripts / stylesheets /
module preloads (low for vendors such as Google Tag Manager or Stripe.js that serve changing files and
cannot be used with SRI, medium for versioned CDN libraries), CDN URLs that are not pinned to an exact version (@latest, ranges, no version),
serialized objects (Java, .NET, PHP, Python pickle) in cookies, link parameters and hidden form
fields, and ASP.NET ViewState (info). Actively: exposed CI/CD and build configuration files.
Each distinct resource or value is reported once.
Left to other categories: security headers / CSP (A02), HSTS and TLS (A04), CORS and .git (A01),
cookie flags (A02), JWTs (A07), vulnerable library versions (A03).
"""
from __future__ import annotations

import asyncio
import base64
import binascii
import re
from functools import cached_property
from urllib.parse import unquote

from yarl import URL

from scanners._common import Resource, page_resources, scope_pages
from scanners.base import BaseScanner, Response, parse_html, passive

SRI_TOKEN = re.compile(r"sha(?:256|384|512)-[A-Za-z0-9+/_-]{20,}={0,2}")
EXACT_VERSION = re.compile(r"v?\d+\.\d+\.\d+(?:[-+][\w.-]+)?")
FLOATING_TAG = re.compile(r"@(latest|next|beta|canary|dev)(?=/|$)", re.I)

# Serialization formats recognised in client-visible values
PHP_SERIALIZED = re.compile(r'(?:O:\d+:"[\w\\]+":\d+:\{|a:\d+:\{(?:\}|[isbdNOa][:;]))')
BINARY_SERIALIZED = [
    (b"\xac\xed\x00\x05", "Java serialization stream (AC ED 00 05)"),
    (b"\x00\x01\x00\x00\x00\xff\xff\xff\xff", ".NET BinaryFormatter stream"),
]

# CI/CD and build files → content signature (multiline regex)
CI_FILES = {
    ".gitlab-ci.yml": r"^(?:stages|image|before_script|variables|include|workflow)\s*:|^\s+script\s*:",
    ".travis.yml": r"^(?:language|dist|before_install|install|script|jobs|matrix)\s*:",
    "Jenkinsfile": r"\bpipeline\s*\{|\bnode\s*(?:\([^)]*\))?\s*\{|\bstage\s*\(\s*['\"]",
    ".circleci/config.yml": r"^(?:jobs|workflows|orbs)\s*:",
    "bitbucket-pipelines.yml": r"^pipelines\s*:",
    "azure-pipelines.yml": r"^(?:trigger|pool|stages|jobs|steps)\s*:",
    ".github/workflows/ci.yml": r"^jobs\s*:[\s\S]*runs-on\s*:",
    ".github/workflows/main.yml": r"^jobs\s*:[\s\S]*runs-on\s*:",
    ".github/workflows/build.yml": r"^jobs\s*:[\s\S]*runs-on\s*:",
    ".github/workflows/deploy.yml": r"^jobs\s*:[\s\S]*runs-on\s*:",
    ".drone.yml": r"^kind\s*:\s*pipeline",
    "buildspec.yml": r"^phases\s*:",
    "cloudbuild.yaml": r"^steps\s*:[\s\S]*gcr\.io/cloud-builders",
    "Dockerfile": r"^FROM\s+\S+[\s\S]*^(?:RUN|COPY|ADD|CMD|ENTRYPOINT)\s",
    "docker-compose.yml": r"^services\s*:",
    "docker-compose.yaml": r"^services\s*:",
    "compose.yaml": r"^services\s*:",
    ".npmrc": r"^\s*(?:@[\w-]+:)?registry\s*=|_auth(?:Token)?\s*=|^always-auth\s*=",
}
# Vendors that serve evergreen (changing) files and document that SRI cannot be used with them:
# host → (vendor, path prefix or "" for any path). Their scripts are reported at low severity.
SRI_UNSUPPORTED = {
    "www.googletagmanager.com": ("Google Tag Manager / gtag.js", ""),
    "googletagmanager.com": ("Google Tag Manager / gtag.js", ""),
    "www.google-analytics.com": ("Google Analytics", ""),
    "google-analytics.com": ("Google Analytics", ""),
    "ssl.google-analytics.com": ("Google Analytics", ""),
    "www.google.com": ("Google reCAPTCHA", "/recaptcha/"),
    "www.recaptcha.net": ("Google reCAPTCHA", "/recaptcha/"),
    "www.gstatic.com": ("Google reCAPTCHA", "/recaptcha/"),
    "maps.googleapis.com": ("Google Maps JavaScript API", ""),
    "apis.google.com": ("Google APIs client", ""),
    "accounts.google.com": ("Google Identity Services", "/gsi/"),
    "pagead2.googlesyndication.com": ("Google AdSense", ""),
    "js.stripe.com": ("Stripe.js", ""),
    "connect.facebook.net": ("Meta Pixel / Facebook SDK", ""),
    "static.cloudflareinsights.com": ("Cloudflare Web Analytics", ""),
    "challenges.cloudflare.com": ("Cloudflare Turnstile", ""),
    "js.hcaptcha.com": ("hCaptcha", ""),
    "hcaptcha.com": ("hCaptcha", ""),
    "www.paypal.com": ("PayPal JavaScript SDK", "/sdk/"),
    "platform.twitter.com": ("X/Twitter widgets", ""),
    "static.hotjar.com": ("Hotjar", ""),
    "snap.licdn.com": ("LinkedIn Insight Tag", ""),
    "www.youtube.com": ("YouTube IFrame API", "/iframe_api"),
    "fonts.googleapis.com": ("Google Fonts CSS (varies per browser)", ""),
}
SECRET_ASSIGNMENT = re.compile(
    r"(?i)\b([\w.-]*(?:password|passwd|secret|token|api[_-]?key|access[_-]?key)[\w.-]*)[\"']?\s*[:=]\s*[\"']?"
    r"(?![$<{%])[^\s\"'#,}]{8,}")


def b64_bytes(value: str) -> bytes | None:
    """Decode standard or URL-safe base64; None if the value isn't plausibly base64."""
    if len(value) < 12 or not re.fullmatch(r"[A-Za-z0-9+/_-]+={0,2}", value):
        return None
    try:
        return base64.b64decode(value.replace("-", "+").replace("_", "/") + "=" * (-len(value) % 4), validate=True)
    except (binascii.Error, ValueError):
        return None


def serialized_format(value: str) -> str | None:
    """Name of the serialization format the value contains, if recognisable."""
    v = unquote(value).strip().strip('"')
    if PHP_SERIALIZED.match(v):
        return "PHP serialized data"
    if re.fullmatch(r"(?i)aced0005[0-9a-f]{8,}", v):
        return "Java serialization stream (hex AC ED 00 05)"
    data = b64_bytes(v)
    if data is None:
        return None
    for prefix, label in BINARY_SERIALIZED:
        if data.startswith(prefix):
            return label + ", base64-encoded"
    if data[:1] == b"\x80" and 2 <= data[1] <= 5 and data.rstrip().endswith(b"."):
        return f"Python pickle (protocol {data[1]}), base64-encoded"
    if PHP_SERIALIZED.match(data.decode("latin-1")):
        return "PHP serialized data, base64-encoded"
    return None


def unpinned_reason(url: URL) -> str | None:
    """Why a CDN URL does not pin an exact version, or None if it does (or the CDN is unknown)."""
    host, path = (url.host or "").lower(), url.path
    m = FLOATING_TAG.search(path)
    if m:
        return f"uses the floating '@{m.group(1)}' tag"
    if host == "code.jquery.com" and re.search(r"/jquery-(?:latest|git)(?:\.min)?\.js$", path):
        return "loads jquery-latest/jquery-git, which changes without notice"
    if host == "cdnjs.cloudflare.com" and path.startswith("/ajax/libs/"):
        parts = path.split("/")
        return None if len(parts) > 4 and parts[4][:1].isdigit() else "has no version segment in the path"
    if host in ("cdn.jsdelivr.net", "fastly.jsdelivr.net") and path.startswith("/gh/"):
        m = re.match(r"/gh/[^/]+/[^/@]+(?:@([^/]+))?", path)
    elif host in ("cdn.jsdelivr.net", "fastly.jsdelivr.net") and path.startswith("/npm/"):
        m = re.match(r"/npm/(?:@[^/]+/)?[^/@]+(?:@([^/]+))?", path)
    elif host == "unpkg.com":
        m = re.match(r"/(?:@[^/]+/)?[^/@]+(?:@([^/]+))?", path)
    else:
        return None
    version = m and m.group(1)
    if not version:
        return "specifies no version, so the CDN serves whatever release is newest"
    if not EXACT_VERSION.fullmatch(version):
        return f"uses the version range '@{version}', which floats to newer releases"
    return None


def sri_unsupported_vendor(url: URL) -> str | None:
    """Vendor name if the URL belongs to a service whose files change and cannot carry an SRI hash."""
    entry = SRI_UNSUPPORTED.get((url.host or "").lower())
    return entry[0] if entry and url.path.startswith(entry[1]) else None


class A08DataIntegrityFailuresScanner(BaseScanner):
    category = "A08"
    title = "Software or Data Integrity Failures"
    reference = "https://owasp.org/Top10/2025/A08_2025-Software_or_Data_Integrity_Failures/"

    def checks(self):
        return [self._subresource_integrity, self._unpinned_cdn, self._serialized_data, self._ci_files]

    # ── page resources ────────────────────────────────────────
    @cached_property
    def docs(self) -> list[tuple[Response, object]]:
        return [(page, parse_html(page.text, tags=("script", "link"))) for page in scope_pages(self) if page.is_html]

    @cached_property
    def cross_origin_resources(self) -> list[Resource]:
        """Distinct scripts / stylesheets / module preloads served from outside the scan scope, across all pages."""
        return [r for r in page_resources(self.docs) if not self.in_scope(r.url)]

    # ── checks ────────────────────────────────────────────────
    @passive
    async def _subresource_integrity(self):
        findings = []
        for res in self.cross_origin_resources:
            if any(SRI_TOKEN.fullmatch(t) for t in res.attrs.get("integrity", "").split()):
                continue
            vendor = sri_unsupported_vendor(res.url)
            if vendor:
                findings.append(self.finding(
                    f"Cross-origin {res.kind} without Subresource Integrity (vendor-managed)",
                    "low" if res.kind == "script" else "info",
                    f"{res.url} (included by {res.page.url.path}) is served by {vendor}, which updates the file in "
                    "place and documents that it cannot be used with an integrity hash.",
                    f"SRI is not possible here, so the page fully trusts {vendor}: if that service were compromised, "
                    "its code would run on this site. This is an accepted trade-off for such services, but it should "
                    "be a deliberate one.",
                    cwe=829, confidence="confirmed", location=res.url, evidence=self.evidence(res.page, res.tag),
                    remediation=f"Keep {vendor} only on pages that need it, load it from the vendor's official URL "
                                "and restrict script sources with a Content-Security-Policy allow-list."))
                continue
            findings.append(self.finding(
                f"Cross-origin {res.kind} without Subresource Integrity", "medium" if res.kind == "script" else "low",
                f"{res.url} (included by {res.page.url.path}) has no valid integrity=\"sha256/384/512-…\" attribute.",
                f"The browser uses whatever the other host serves for this {res.kind}. If that CDN or provider is "
                "compromised, the modified file runs on this site.",
                cwe=353, confidence="confirmed", location=res.url, evidence=self.evidence(res.page, res.tag),
                remediation=f"Add an integrity=\"sha384-…\" hash and crossorigin=\"anonymous\" to this {res.kind} "
                            "tag, or self-host the file."))
        return findings

    @passive
    async def _unpinned_cdn(self):
        findings = []
        for res in self.cross_origin_resources:
            reason = unpinned_reason(res.url)
            if reason:
                findings.append(self.finding(
                    f"Unpinned CDN {res.kind} version", "medium" if res.kind == "script" else "low",
                    f"{res.url} {reason}.",
                    "The file can change without any change on this site, so a new (or malicious) release is "
                    "picked up automatically and cannot be protected with an integrity hash.",
                    cwe=829, confidence="confirmed", location=res.url, evidence=self.evidence(res.page, res.tag),
                    remediation="Reference an exact version (e.g. lodash@4.17.21) and add an integrity hash for it."))
        return findings

    @passive
    async def _serialized_data(self):
        # (where, name) -> (value, location, response it was seen in; None for a link's own URL)
        candidates: dict[tuple[str, str], tuple[str, URL, Response | None]] = {}
        for page in scope_pages(self):
            for c in page.cookies:
                candidates.setdefault(("Cookie", c.name), (c.value, page.url, page))
        for link in self.site.links:
            for k, v in link.query.items():
                candidates.setdefault((f"Query parameter in link {link.path}", k), (v, link, None))
        viewstate = None
        for form in self.site.forms:
            page = next((p for p in scope_pages(self) if p.url == form.page), self.root)
            hidden = {i.get("name", ""): i.get("value", "") for i in form.inputs
                      if i.get("type", "").lower() == "hidden" and i.get("name")}
            if "__VIEWSTATE" in hidden and viewstate is None:
                viewstate = (page, hidden)
            for k, v in hidden.items():
                if k != "__VIEWSTATE":
                    candidates.setdefault((f"Hidden form field on {form.page.path}", k), (v, page.url, page))

        findings = []
        for (where, name), (value, location, page) in candidates.items():
            fmt = serialized_format(value)
            if fmt:
                # the format prefix is proof enough; the rest of the value may be a live session object
                shown = f"{value[:24]!r}{'…' if len(value) > 24 else ''}"
                findings.append(self.finding(
                    f"Serialized object in client-controlled data: {name}", "high",
                    f"{where} '{name}' = {shown} → {fmt}.",
                    "The application sends a serialized object to the client and very likely deserializes it when it "
                    "comes back. Attackers can replace it with a crafted object, which in Java, .NET, PHP and Python "
                    "commonly leads to remote code execution.",
                    cwe=502, confidence="firm", location=location,
                    evidence=self.evidence(page, f"{name}={shown}") if page else f"<a href=\"{location}\">",
                    remediation="Do not round-trip native serialized objects through the client; use a data-only "
                                "format such as JSON, signed with an HMAC, or keep the state server-side."))
        if viewstate:
            page, hidden = viewstate
            raw = b64_bytes(unquote(hidden["__VIEWSTATE"])) or b""
            notes = ["readable (not encrypted)" if raw.startswith(b"\xff\x01") else "not plainly readable",
                     "__VIEWSTATEGENERATOR present" if "__VIEWSTATEGENERATOR" in hidden else "no __VIEWSTATEGENERATOR"]
            findings.append(self.finding(
                "ASP.NET ViewState in page", "info",
                f"Hidden field __VIEWSTATE ({len(hidden['__VIEWSTATE'])} chars) on {page.url}: " + ", ".join(notes) + ".",
                "ViewState is a serialized object round-tripped through the browser. It is safe only while MAC "
                "validation is enabled and the machine key is secret, which cannot be verified from outside.",
                cwe=502, confidence="tentative", location=page.url,
                evidence=self.evidence(page, f"__VIEWSTATE={hidden['__VIEWSTATE'][:60]}…"),
                remediation="Keep ViewState MAC validation enabled, use a unique secret machine key, and enable "
                            "ViewState encryption if it holds sensitive data."))
        return findings

    async def _ci_files(self):
        paths = list(CI_FILES)
        responses = await asyncio.gather(*(self.fetch("/" + p) for p in paths))
        findings = []
        for path, resp in zip(paths, responses):
            m = self.page_exists(resp) and not resp.is_html and re.search(CI_FILES[path], resp.text, re.M)
            if not m:
                continue
            secrets_found = sorted({a.group(1) for a in SECRET_ASSIGNMENT.finditer(resp.text)})
            detail = f"{resp.url} returned HTTP {resp.status} with a {path} build/pipeline definition ({len(resp.text)} bytes)."
            if secrets_found:
                detail += " It assigns literal values to: " + ", ".join(secrets_found[:8]) + "."
            findings.append(self.finding(
                f"Exposed CI/CD or build file: /{path}", "high" if secrets_found else "medium", detail,
                "Build and deployment definitions reveal how the application is built, tested and shipped (scripts, "
                "images, registries, sometimes credentials), helping attackers target the pipeline.",
                cwe=538, confidence="confirmed", location=resp.url, evidence=self.evidence(resp, m.group(0)),
                remediation=f"Remove /{path} from the web root (or block it in the server config)"
                            + (" and rotate the credentials it contains." if secrets_found else ".")))
        return findings
