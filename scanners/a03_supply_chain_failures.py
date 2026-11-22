"""
A03:2025 Software Supply Chain Failures.

Checks: known-vulnerable front-end libraries identified by version (from script/style URLs
and from banner comments in same-origin scripts), exposed dependency manifests / lock files,
CMS/generator version disclosure, and an inventory of third-party script origins (info).
Library versions are also looked up in the OSV.dev vulnerability database (only the npm package
names and versions are sent) unless ScanOptions.osv_lookup is off; the built-in table is the fallback.
Left to other categories: Subresource Integrity and unpinned CDN URLs (A08), Server /
X-Powered-By banners (A02), .git / .env and other sensitive files (A01).
"""
from __future__ import annotations

import asyncio
import itertools
import re
from functools import cached_property

import aiohttp

from scanners._common import Resource, page_resources, scope_pages
from scanners.base import BaseScanner, parse_html, passive

OSV_URL = "https://api.osv.dev/v1/querybatch"


async def osv_query(packages: list[tuple[str, str]]) -> dict[tuple[str, str], list[str]] | None:
    """Look up npm packages in OSV.dev. Returns {(name, version): [vuln ids]} or None if unavailable.

    Uses its own session with normal TLS verification; never sends anything about the target.
    """
    if not packages:
        return {}
    body = {"queries": [{"package": {"name": n, "ecosystem": "npm"}, "version": v} for n, v in packages]}
    try:
        async with aiohttp.ClientSession(timeout=aiohttp.ClientTimeout(total=10)) as session:
            async with session.post(OSV_URL, json=body) as r:
                if r.status != 200:
                    return None
                data = await r.json()
    except (aiohttp.ClientError, asyncio.TimeoutError, ValueError):
        return None
    results = data.get("results", []) if isinstance(data, dict) else []
    return {pkg: [v.get("id", "") for v in (res or {}).get("vulns", []) if v.get("id")]
            for pkg, res in zip(packages, results)}

# Library id (npm package name) → (display name, URL patterns, banner pattern or None).
# URL patterns must capture the version; banners are matched in the first bytes of a script and in
# every preserved /*! … */ or //! comment (bundles concatenate many libraries).
_SEP = r"(?:\.min)?(?:\.js)?[-@/]v?(\d+\.\d+(?:\.\d+)?)(?![\d])"
LIBRARIES = {
    "jquery": ("jQuery", [rf"(?<![\w.-])jquery{_SEP}"],
               r"jQuery (?:JavaScript Library )?v(\d+\.\d+\.\d+)"),
    "jquery-ui": ("jQuery UI", [rf"(?<![\w.-])jquery-?ui{_SEP}", r"code\.jquery\.com/ui/(\d+\.\d+\.\d+)/"],
                  r"jQuery UI - v(\d+\.\d+\.\d+)"),
    "bootstrap": ("Bootstrap", [rf"(?<![\w.-])(?:twitter-)?bootstrap{_SEP}"], r"Bootstrap v(\d+\.\d+\.\d+) \("),
    "angular": ("AngularJS", [rf"(?<![\w.@-])(?:angularjs|angular\.js|angular){_SEP}"], r"AngularJS v(\d+\.\d+\.\d+)"),
    "lodash": ("Lodash", [rf"(?<![\w.-])lodash{_SEP}"], None),
    "moment": ("Moment.js", [rf"(?<![\w.-])moment{_SEP}"], r"moment\.js[\s\S]{0,40}?version\s*:\s*(\d+\.\d+\.\d+)"),
    "handlebars": ("Handlebars", [rf"(?<![\w.-])handlebars{_SEP}"], r"(?i)handlebars v(\d+\.\d+\.\d+)"),
    "dompurify": ("DOMPurify", [rf"(?i)(?<![\w.-])dompurify{_SEP}"], r"DOMPurify (\d+\.\d+\.\d+)"),
}

# (library, affected from (inclusive, None = any), fixed in, severity, advisory)
VULNERABILITIES = [
    ("jquery", None, "3.0.0", "medium", "CVE-2015-9251: cross-domain AJAX responses executed as script"),
    ("jquery", None, "3.4.0", "medium", "CVE-2019-11358: prototype pollution in jQuery.extend"),
    ("jquery", None, "3.5.0", "medium", "CVE-2020-11022 / CVE-2020-11023: XSS when passing HTML to DOM methods"),
    ("jquery-ui", None, "1.13.0", "medium", "CVE-2021-41182 / 41183 / 41184: XSS in several widget options"),
    ("jquery-ui", None, "1.13.2", "medium", "CVE-2022-31160: XSS in checkboxradio labels"),
    ("bootstrap", None, "3.4.0", "medium", "CVE-2018-14040 / 14041 / 14042: XSS in data-* attributes"),
    ("bootstrap", "4.0.0", "4.1.2", "medium", "CVE-2018-14040 / 14041 / 14042: XSS in data-* attributes"),
    ("bootstrap", None, "3.4.1", "medium", "CVE-2019-8331: XSS in tooltip/popover data-template"),
    ("bootstrap", "4.0.0", "4.3.1", "medium", "CVE-2019-8331: XSS in tooltip/popover data-template"),
    ("angular", "1.0.0", "2.0.0", "medium", "AngularJS 1.x reached end-of-life in December 2021 and gets no security fixes"),
    ("lodash", None, "4.17.12", "medium", "CVE-2019-10744: prototype pollution in defaultsDeep"),
    ("lodash", None, "4.17.21", "medium", "CVE-2021-23337: command injection via template"),
    ("moment", None, "2.29.4", "low", "CVE-2022-31129: ReDoS when parsing user-supplied dates"),
    ("handlebars", None, "4.7.7", "medium", "CVE-2021-23369 / CVE-2021-23383: code execution when compiling untrusted templates"),
    ("dompurify", None, "2.0.17", "medium", "CVE-2020-26870: sanitizer bypass (mutation XSS)"),
]


BANNER_START = re.compile(r"/\*!|//!")
MAX_BANNER_COMMENTS = 50   # preserved comments inspected per script beyond the first 3000 characters
MAX_LISTED_PAGES = 5


def vtuple(version: str) -> tuple[int, ...]:
    nums = [int(n) for n in re.findall(r"\d+", version)[:3]]
    return tuple(nums + [0] * (3 - len(nums)))


def advisories(lib: str, version: str) -> list[tuple[str, str]]:
    """[(severity, advisory)] for every known issue affecting lib@version."""
    v = vtuple(version)
    return [(sev, adv) for name, start, fixed, sev, adv in VULNERABILITIES
            if name == lib and (start is None or v >= vtuple(start)) and v < vtuple(fixed)]


def _json_has(*keys):
    return lambda r: isinstance(d := r.json(), dict) and any(k in d for k in keys)


def _text_has(pattern):
    rx = re.compile(pattern, re.M)
    return lambda r: not r.is_html and bool(rx.search(r.text))


# path → content check; a manifest is only reported when the check confirms the format
MANIFESTS = {
    "package.json": _json_has("dependencies", "devDependencies", "name"),
    "package-lock.json": _json_has("lockfileVersion"),
    "npm-shrinkwrap.json": _json_has("lockfileVersion"),
    "yarn.lock": _text_has(r"^# yarn lockfile v\d|^__metadata:"),
    "pnpm-lock.yaml": _text_has(r"^lockfileVersion:"),
    "bower.json": _json_has("dependencies", "devDependencies"),
    "composer.json": _json_has("require", "require-dev"),
    "composer.lock": _json_has("content-hash"),
    "requirements.txt": _text_has(r"^[A-Za-z0-9_.\[\]-]+\s*(?:==|>=|~=)\s*\d"),
    "Pipfile": _text_has(r"^\[packages\]"),
    "Pipfile.lock": _json_has("_meta"),
    "Gemfile": _text_has(r"^gem ['\"][\w-]+['\"]"),
    "Gemfile.lock": _text_has(r"^GEM\s*\n\s+remote:"),
    "go.mod": _text_has(r"^module \S+\s*\n[\s\S]*^go \d+\.\d+"),
    "go.sum": _text_has(r"^\S+ v\d+\.\d+\.\d+\S* h1:"),
    "pom.xml": _text_has(r"<project[\s>][\s\S]*<artifactId>"),
}


def declared_versions(path: str, data) -> dict[str, str]:
    """Package → version declared in an npm/composer manifest or lock file."""
    if not isinstance(data, dict):
        return {}
    if path.endswith("lock.json") or path == "npm-shrinkwrap.json":
        pkgs = data.get("packages") or data.get("dependencies") or {}
        return {k.rpartition("node_modules/")[2]: v.get("version", "") for k, v in pkgs.items()
                if k and isinstance(v, dict)}
    if path == "composer.lock":
        return {p.get("name", "?"): p.get("version", "") for p in data.get("packages", []) if isinstance(p, dict)}
    deps = {}
    for key in ("dependencies", "devDependencies", "require", "require-dev"):
        if isinstance(data.get(key), dict):
            deps.update(data[key])
    return {k: str(v) for k, v in deps.items()}


class A03SoftwareSupplyChainFailuresScanner(BaseScanner):
    category = "A03"
    title = "Software Supply Chain Failures"
    reference = "https://owasp.org/Top10/2025/A03_2025-Software_Supply_Chain_Failures/"
    max_banner_scripts = 10   # same-site scripts read for banners (×3 in the full profile)

    def checks(self):
        return [self._vulnerable_libraries, self._exposed_manifests, self._generator, self._third_party_origins]

    # ── page resources ────────────────────────────────────────
    @cached_property
    def parsed_pages(self):
        """[(page Response, parsed HTML)] for every crawled in-scope HTML page."""
        return [(p, parse_html(p.text)) for p in scope_pages(self) if p.is_html]

    @cached_property
    def resources(self) -> list[Resource]:
        """Scripts, module preloads and stylesheets referenced by the crawled pages."""
        return page_resources(self.parsed_pages)

    # ── checks ────────────────────────────────────────────────
    @passive
    async def _vulnerable_libraries(self):
        found: dict[tuple[str, str], tuple[str, str]] = {}   # (lib, version) → (evidence, location)
        unidentified = []
        for res in self.resources:
            url = res.url
            hit, where = False, f"{url.host}{url.path}"
            for lib, (_, patterns, _) in LIBRARIES.items():
                for pat in patterns:
                    m = re.search(pat, where, re.I)
                    if m:
                        found.setdefault((lib, m.group(1)), (f"URL {url}", str(url)))
                        hit = True
            if not hit and res.kind == "script" and self.in_scope(url) and url.path.endswith((".js", ".mjs")):
                unidentified.append(url)

        def scan_banner(text: str, where: str, location: str):
            # The file header, plus every preserved license comment anywhere in the body (bounded).
            chunks = [text[:3000]] + [text[m.start():m.start() + 400] for m in
                                      itertools.islice(BANNER_START.finditer(text, 3000), MAX_BANNER_COMMENTS)]
            for chunk in chunks:
                for lib, (_, _, banner) in LIBRARIES.items():
                    m = banner and re.search(banner, chunk)
                    if m:
                        found.setdefault((lib, m.group(1)), (f"banner in {where}: {m.group(0)[:80]!r}", location))

        for page, doc in self.parsed_pages:
            for i, script in enumerate(doc.inline_scripts):
                scan_banner(script, f"inline script #{i + 1} on {page.url}", str(page.url))
        scripts = list(dict.fromkeys(unidentified))[: self.cap(self.max_banner_scripts)]
        for url, resp in zip(scripts, await asyncio.gather(*(self.fetch(u) for u in scripts))):
            if resp is not None and resp.status == 200 and not resp.is_html:
                scan_banner(resp.text, str(url), str(url))

        findings = []
        osv = await osv_query(list(found)) if self.options.osv_lookup else {}
        if osv is None:
            findings.append(self.finding(
                "OSV lookup unavailable", "info",
                "Could not reach api.osv.dev; library versions were checked against the built-in table only.",
                cwe=None, confidence="confirmed"))
            osv = {}
        for (lib, version), (evidence, location) in found.items():
            issues = advisories(lib, version)
            osv_ids = osv.get((lib, version), [])
            if not issues and not osv_ids:
                continue
            name = LIBRARIES[lib][0]
            severity = "medium" if osv_ids or any(s == "medium" for s, _ in issues) else "low"
            detail = f"{name} {version} detected via {evidence}."
            if issues:
                detail += " Known issues: " + "; ".join(a for _, a in issues) + "."
            if osv_ids:
                shown = ", ".join(osv_ids[:12]) + (f" and {len(osv_ids) - 12} more" if len(osv_ids) > 12 else "")
                detail += f" OSV.dev lists {len(osv_ids)} advisories: {shown}."
            findings.append(self.finding(
                f"Vulnerable JavaScript library: {name} {version}", severity, detail,
                f"This {name} version has publicly documented vulnerabilities. Attackers routinely look for "
                "these versions because exploits are public.",
                cwe=1395, confidence="firm", location=location, evidence=evidence,
                remediation=f"Upgrade {name} to the latest release (npm package '{lib}') and remove old copies from the site."))
        return findings

    async def _exposed_manifests(self):
        paths = list(MANIFESTS)
        responses = await asyncio.gather(*(self.fetch("/" + p) for p in paths))
        findings = []
        for path, resp in zip(paths, responses):
            if not (self.page_exists(resp) and MANIFESTS[path](resp)):
                continue
            detail = f"{resp.url} returned HTTP {resp.status} with a valid {path} ({len(resp.text)} bytes)."
            deps = declared_versions(path, resp.json())
            if deps:
                listed = ", ".join(f"{k} {v}" for k, v in list(deps.items())[:10])
                detail += f" Declares {len(deps)} package(s), e.g. {listed}."
                vulnerable = [f"{k} {v} ({', '.join(a.split(':')[0] for _, a in advisories(k, v))})"
                              for k, v in deps.items()
                              if k in LIBRARIES and re.fullmatch(r"\d+\.\d+\.\d+", v) and advisories(k, v)]
                if vulnerable:
                    detail += " Known-vulnerable pinned versions: " + ", ".join(vulnerable) + "."
            findings.append(self.finding(
                f"Exposed dependency manifest: /{path}", "medium", detail,
                "The file lists the application's third-party packages and versions, letting attackers match them "
                "against known vulnerabilities. It also suggests the project directory is web-served.",
                cwe=538, confidence="confirmed", location=resp.url, evidence=self.evidence(resp, resp.text[:200]),
                remediation=f"Remove {path} from the web root or block it in the web server configuration."))
        return findings

    @passive
    async def _generator(self):
        # value → {source kind → [page URLs]}; one finding per value, however many pages repeat it
        values: dict[str, dict[str, list[str]]] = {}
        for page, doc in self.parsed_pages:
            for t, a in doc.tags:
                if t == "meta" and a.get("name", "").lower() == "generator" and a.get("content", "").strip():
                    values.setdefault(a["content"].strip()[:120], {}).setdefault(
                        '<meta name="generator">', []).append(str(page.url))
            for v in page.headers.getall("X-Generator", []):
                if v.strip():
                    values.setdefault(v.strip()[:120], {}).setdefault("X-Generator header", []).append(str(page.url))
        findings = []
        for value, kinds in values.items():
            versioned = bool(re.search(r"\d+\.\d+", value))
            parts = []
            for kind, urls in kinds.items():
                urls = list(dict.fromkeys(urls))
                shown = ", ".join(urls[:MAX_LISTED_PAGES])
                more = f" and {len(urls) - MAX_LISTED_PAGES} more" if len(urls) > MAX_LISTED_PAGES else ""
                parts.append(f"{kind} on {len(urls)} page(s): {shown}{more}")
            first = next(iter(kinds.values()))[0]
            findings.append(self.finding(
                f"Generator disclosed: {value}", "low" if versioned else "info",
                f"{value!r} announced by " + "; ".join(parts) + ".",
                "The site announces the CMS/framework" + (" and its exact version" if versioned else "")
                + ", which makes it easy to look up matching known vulnerabilities.",
                cwe=200, confidence="confirmed", location=first,
                evidence=" | ".join(f"{kind}: {value}" for kind in kinds),
                remediation="Keep the platform patched and remove the generator meta tag / X-Generator header."))
        return findings

    @passive
    async def _third_party_origins(self):
        origins = sorted({str(r.url.origin()) for r in self.resources if r.kind == "script" and not self.in_scope(r.url)})
        if not origins:
            return []
        return [self.finding(
            f"Scripts loaded from {len(origins)} third-party origin(s)", "info",
            "Script origins: " + ", ".join(origins),
            "Every external script origin runs code with full access to the page, so each one is part of the "
            "site's supply chain.",
            cwe=829, confidence="confirmed", location=self.root.url,
            remediation="Review that each origin is still needed and trusted; self-host or pin with SRI where possible.")]
