"""
Shared scanner infrastructure
=============================
Every OWASP scanner subclasses ``BaseScanner``. The base class owns:

* target normalisation (scheme, IPv6 brackets, redirect-adopted origin)
* scan options: profile (passive / safe / full), auth headers & cookies, rate limit, crawl size
* one aiohttp session per scanner with bounded concurrency, rate limiting and a GET cache
* a reachability probe (an unreachable target is an error, never a clean scan)
* a "not found" baseline so catch-all / SPA servers don't produce false positives
* a same-site crawler (shared by all scanners in a job) that builds a ``SiteMap``
  of pages, links, forms, scripts and API endpoints (OpenAPI / GraphQL / script refs)
* running checks concurrently with a per-check time budget, skipping active checks
  in the passive profile and form-submitting checks outside the full profile
* the finding format and the overall risk calculation

Subclasses set ``category`` / ``title`` / ``reference`` and implement ``checks()``,
returning bound coroutine methods. Checks that only read pages already fetched by
the crawler are decorated with ``@passive``; checks that submit forms (and so may
create or change data) are decorated with ``@full_only``. Each check returns a list of findings
built with ``self.finding(...)``.
"""

from __future__ import annotations

import asyncio
import difflib
import errno
import html as html_lib
import ipaddress
import json
import re
import secrets
import socket
import time
from dataclasses import dataclass, field
from html.parser import HTMLParser
from typing import Any, Awaitable, Callable, Iterable

import aiohttp
import aiohttp.abc
from multidict import CIMultiDictProxy
from yarl import URL

from service.policy import ALLOW_PRIVATE_ENV, is_blocked_ip, ip_literal, private_allowed_by_env

SEVERITIES = ("critical", "high", "medium", "low", "info")
SEVERITY_RANK = {s: i for i, s in enumerate(reversed(SEVERITIES))}  # info=0 … critical=4
CONFIDENCES = ("confirmed", "firm", "tentative")
PROFILES = ("passive", "safe", "full")


# ──────────────────────────────────────────────────────────────
# Target normalisation
# ──────────────────────────────────────────────────────────────

def normalize_target(raw: str) -> URL:
    """Turn user input (IP, host, host:port, or URL) into an absolute http(s) URL.

    Raises ValueError for anything that isn't a usable http(s) target.
    """
    target = (raw or "").strip()
    if not target:
        raise ValueError("No target provided.")

    if "://" not in target:
        try:
            if ipaddress.ip_address(target).version == 6:
                target = f"[{target}]"
        except ValueError:
            pass
        target = f"http://{target}"

    try:
        url = URL(target)
    except (ValueError, TypeError) as exc:
        raise ValueError(f"Invalid target: {exc}") from exc

    if url.scheme not in ("http", "https"):
        raise ValueError("Only http:// and https:// targets are supported.")
    if not url.host:
        raise ValueError("Target has no host name.")
    if url.user or url.password:
        raise ValueError("Credentials in the URL are not supported; use the Headers or Cookie scan options.")
    if not url.path:
        url = url.with_path("/")
    return url.with_fragment(None)


def same_site(a: str, b: str) -> bool:
    a, b = (a or "").lower(), (b or "").lower()
    return a == b or a == f"www.{b}" or b == f"www.{a}"


# ──────────────────────────────────────────────────────────────
# Options & shared context
# ──────────────────────────────────────────────────────────────

@dataclass
class ScanOptions:
    profile: str = "safe"                                  # passive | safe | full
    headers: dict[str, str] = field(default_factory=dict)  # e.g. {"Authorization": "Bearer …"}
    cookies: str = ""                                      # raw Cookie header value
    max_pages: int | None = None                           # crawl budget (None = profile default)
    rate_limit: float = 0.0                                # max requests/second, 0 = unlimited
    osv_lookup: bool = True                                # A03: query osv.dev for library CVEs
    # Allow loopback / private / link-local targets (local labs). None = WEBTESTER_ALLOW_PRIVATE env var.
    allow_private: bool | None = None
    # Called with every URL before a redirect is followed; raise PermissionError to refuse (allowlist).
    target_check: Callable[[URL], None] | None = field(default=None, repr=False, compare=False)

    def __post_init__(self):
        if self.allow_private is None:
            self.allow_private = private_allowed_by_env()
        if self.profile not in PROFILES:
            raise ValueError(f"Unknown profile {self.profile!r}; use one of {', '.join(PROFILES)}.")
        if self.rate_limit != 0 and not 0.1 <= self.rate_limit <= 1000:
            raise ValueError("rate_limit must be 0 (no limit) or between 0.1 and 1000 requests/second.")
        if self.max_pages is None:
            self.max_pages = 100 if self.profile == "full" else 25
        self.max_pages = max(1, min(int(self.max_pages), 500))
        for k, v in self.headers.items():
            if not re.fullmatch(r"[!#$%&'*+\-.^_`|~0-9A-Za-z]+", k) or "\n" in v or "\r" in v:
                raise ValueError(f"Invalid header: {k!r}")
        if "\n" in self.cookies or "\r" in self.cookies:
            raise ValueError("Invalid cookie value.")

    @property
    def authenticated(self) -> bool:
        return bool(self.cookies) or any(k.lower() == "authorization" for k in self.headers)

    def public(self) -> dict:
        """Options safe to store or display (auth values redacted)."""
        return {"profile": self.profile, "max_pages": self.max_pages, "rate_limit": self.rate_limit,
                "osv_lookup": self.osv_lookup, "authenticated": self.authenticated,
                "allow_private": self.allow_private,
                "auth_headers": sorted(self.headers), "cookies": bool(self.cookies)}


class PublicOnlyResolver(aiohttp.abc.AbstractResolver):
    """DNS resolver that drops non-public addresses, so a host name that resolves (or is
    rebound) to 127.0.0.1, 10.x, 169.254.169.254 … can never be connected to."""

    def __init__(self):
        self._inner = aiohttp.ThreadedResolver()

    async def resolve(self, host: str, port: int = 0, family: socket.AddressFamily = socket.AF_INET):
        results = await self._inner.resolve(host, port, family)
        public = [r for r in results if not is_blocked_ip(r["host"])]
        if not public:  # errno + message so aiohttp's connection error shows the reason
            raise OSError(errno.EACCES, f"{host} resolves only to non-public addresses (blocked; set "
                                        f"{ALLOW_PRIVATE_ENV}=1 to scan local lab targets)")
        return public

    async def close(self) -> None:
        await self._inner.close()


class RateLimiter:
    """Spaces requests evenly; shared by every scanner in a job."""

    def __init__(self, rate: float):
        self.interval = 1.0 / rate if rate > 0 else 0.0
        self._next = 0.0
        self._lock: asyncio.Lock | None = None
        self._loop = None

    async def wait(self) -> None:
        if not self.interval:
            return
        loop = asyncio.get_running_loop()
        if self._loop is not loop:
            self._loop, self._lock = loop, asyncio.Lock()
        async with self._lock:
            now = time.monotonic()
            if self._next > now:
                await asyncio.sleep(self._next - now)
            self._next = max(now, self._next) + self.interval


class ScanContext:
    """State shared by all scanners in one job: options, rate limiter and the crawl."""

    def __init__(self, options: ScanOptions | None = None):
        self.options = options or ScanOptions()
        self.limiter = RateLimiter(self.options.rate_limit)
        self.sitemap: SiteMap | None = None
        self.sitemap_origin: str | None = None
        self.not_found: dict[str, tuple[int, str] | None] = {}  # origin → not-found baseline
        self.cache: dict[tuple, asyncio.Future] = {}             # GET responses shared by all scanners
        self.cache_loop: asyncio.AbstractEventLoop | None = None


# ──────────────────────────────────────────────────────────────
# Response / cookie / HTML helpers
# ──────────────────────────────────────────────────────────────

@dataclass
class Response:
    status: int
    url: URL
    headers: CIMultiDictProxy
    text: str
    elapsed: float
    set_cookies: list[str] = field(default_factory=list)   # raw Set-Cookie values from every hop
    history: list[tuple[int, str]] = field(default_factory=list)  # redirects followed: (status, url)
    method: str = "GET"

    @property
    def content_type(self) -> str:
        return self.headers.get("Content-Type", "").split(";")[0].strip().lower()

    @property
    def is_html(self) -> bool:
        return "html" in self.content_type or (
            not self.content_type and self.text.lstrip()[:15].lower().startswith(("<!doctype", "<html"))
        )

    @property
    def is_json(self) -> bool:
        return "json" in self.content_type

    def json(self) -> Any | None:
        try:
            return json.loads(self.text)
        except (ValueError, TypeError):
            return None

    @property
    def cookies(self) -> list["Cookie"]:
        return [c for c in (parse_set_cookie(h) for h in self.set_cookies) if c]


@dataclass
class Cookie:
    name: str
    value: str
    attrs: dict[str, str]  # lower-cased attribute names; flag attributes map to ""

    @property
    def secure(self) -> bool:
        return "secure" in self.attrs

    @property
    def httponly(self) -> bool:
        return "httponly" in self.attrs

    @property
    def samesite(self) -> str | None:
        v = self.attrs.get("samesite")
        return v.lower() if v is not None else None


def parse_set_cookie(header: str) -> Cookie | None:
    """Parse one raw Set-Cookie header value (attribute names are case-insensitive)."""
    parts = [p.strip() for p in header.split(";")]
    if not parts or "=" not in parts[0]:
        return None
    name, _, value = parts[0].partition("=")
    attrs: dict[str, str] = {}
    for p in parts[1:]:
        if not p:
            continue
        k, _, v = p.partition("=")
        attrs[k.strip().lower()] = v.strip()
    return Cookie(name.strip(), value.strip(), attrs)


class _FormFields:
    inputs: list[dict[str, str]]

    def field_names(self) -> list[str]:
        return [i.get("name", "") for i in self.inputs if i.get("name")]

    def has_password(self) -> bool:
        return any(i.get("type", "").lower() == "password" for i in self.inputs)


@dataclass
class Form(_FormFields):
    action: str
    method: str
    inputs: list[dict[str, str]]


class _TagParser(HTMLParser):
    def __init__(self, wanted: set[str]):
        super().__init__(convert_charrefs=True)
        self.wanted = wanted
        self.tags: list[tuple[str, dict[str, str]]] = []
        self.forms: list[Form] = []
        self.inline_scripts: list[str] = []
        self._in_script = False
        self._script_buf: list[str] = []
        self._form: Form | None = None

    def handle_starttag(self, tag, attrs):
        a = {k.lower(): (v if v is not None else "") for k, v in attrs}
        if tag in self.wanted:
            self.tags.append((tag, a))
        if tag == "form":
            self._form = Form(a.get("action", ""), (a.get("method") or "get").lower(), [])
            self.forms.append(self._form)
        elif tag in ("input", "select", "textarea", "button") and self._form is not None:
            self._form.inputs.append({"_tag": tag, **a})
        elif tag == "script" and "src" not in a:
            self._in_script, self._script_buf = True, []

    def handle_endtag(self, tag):
        if tag == "form":
            self._form = None
        elif tag == "script" and self._in_script:
            self._in_script = False
            self.inline_scripts.append("".join(self._script_buf))

    def handle_data(self, data):
        if self._in_script:
            self._script_buf.append(data)


def parse_html(html: str, tags: Iterable[str] = ("script", "link", "meta", "a", "iframe", "img")) -> _TagParser:
    """Parse HTML once; returns an object with .tags, .forms, .inline_scripts."""
    p = _TagParser(set(tags))
    try:
        p.feed(html)
        p.close()
    except Exception:  # html.parser is lenient, but never let a weird page kill a check
        pass
    return p


def _normalize_body(text: str, path: str) -> str:
    """Strip request-specific echoes so two 'not found' pages compare equal."""
    for variant in {path, path.lstrip("/"), str(URL.build(path=path, encoded=False))}:
        if variant:
            text = text.replace(variant, "")
    text = re.sub(r"\s+", " ", re.sub(r"\d+", "0", text))
    return text if len(text) <= 5000 else text[:2500] + text[-2500:]


def resolve(base: URL, href: str) -> URL | None:
    """Resolve an href against a page URL; None for javascript:/mailto:/data: and junk."""
    href = (href or "").strip()
    if not href or href.startswith(("#", "javascript:", "mailto:", "tel:", "data:")):
        return None
    try:
        u = base.join(URL(href))
    except (ValueError, TypeError):
        return None
    if u.scheme not in ("http", "https") or not u.host:
        return None
    return u.with_fragment(None)


# ──────────────────────────────────────────────────────────────
# Site map (crawler output)
# ──────────────────────────────────────────────────────────────

@dataclass
class PageForm(_FormFields):
    page: URL          # page the form was found on
    action: URL        # resolved submit URL
    method: str        # "get" / "post"
    inputs: list[dict[str, str]]


@dataclass
class ApiEndpoint:
    method: str        # GET / POST …
    url: URL
    params: list[str]  # documented query parameter names
    source: str        # "openapi" | "script" | "link" | "graphql"


@dataclass
class SiteMap:
    pages: list[Response] = field(default_factory=list)       # fetched same-site HTML pages (root first)
    links: list[URL] = field(default_factory=list)            # same-site links seen (deduped, unsafe ones dropped)
    forms: list[PageForm] = field(default_factory=list)
    scripts: list[URL] = field(default_factory=list)          # same-site script URLs
    third_party_scripts: list[URL] = field(default_factory=list)
    api: list[ApiEndpoint] = field(default_factory=list)
    openapi_url: URL | None = None
    graphql_url: URL | None = None

    def links_with_params(self) -> list[URL]:
        return [u for u in self.links if u.query]

    def summary(self) -> dict:
        return {"pages": len(self.pages), "links": len(self.links), "forms": len(self.forms),
                "scripts": len(self.scripts), "api_endpoints": len(self.api),
                "openapi": str(self.openapi_url) if self.openapi_url else None,
                "graphql": str(self.graphql_url) if self.graphql_url else None}


SKIP_EXT = re.compile(r"\.(png|jpe?g|gif|svg|ico|webp|bmp|pdf|zip|gz|tgz|rar|7z|mp[34]|avi|mov|webm|woff2?|ttf|"
                      r"eot|otf|css|js|mjs|map|exe|dmg|iso|docx?|xlsx?|pptx?|csv|xml|txt)$", re.I)
UNSAFE_LINK = re.compile(r"log-?out|sign-?out|log-?off|delete|remove|destroy|unsubscribe|deactivate|"
                         r"/reset|revoke|cancel", re.I)
OPENAPI_PATHS = ("/openapi.json", "/swagger.json", "/v3/api-docs", "/v2/api-docs", "/api-docs",
                 "/swagger/v1/swagger.json", "/api/openapi.json", "/api/swagger.json")
GRAPHQL_PATHS = ("/graphql", "/api/graphql", "/graphql/v1")
MAX_REDIRECTS = 10
CACHE_LIMIT = 3000  # cached GET responses per job; later requests are sent uncached
SCRIPT_API_REF = re.compile(r"""["'`](/(?:api|rest|v\d)/[A-Za-z0-9_\-./]{1,80})["'`]""")


# ──────────────────────────────────────────────────────────────
# Base scanner
# ──────────────────────────────────────────────────────────────

CheckFn = Callable[[], Awaitable[list[dict]]]


def passive(fn):
    """Mark a check as passive: it only inspects responses a normal visitor would get."""
    fn.passive = True
    return fn


def full_only(fn):
    """Mark a check that submits forms or otherwise may create or change data: full profile only."""
    fn.full_only = True
    return fn


class BaseScanner:
    category = "A00"
    title = "Unnamed"
    reference = "https://owasp.org/Top10/"
    max_concurrency = 8       # simultaneous requests per scan
    request_timeout = 10      # seconds per request
    check_timeout = 150       # seconds per check before it is cancelled
    max_body = 2_000_000      # bytes read per response
    user_agent = "WebTester-OWASP-Scanner/3.0"
    # Optional {title prefix: (CWE number, remediation)} applied to findings that don't set their own
    finding_defaults: dict[str, tuple[int | None, str]] = {}

    def __init__(self, target: str, options: ScanOptions | None = None, context: ScanContext | None = None):
        self.target_url: URL = normalize_target(target)
        self.ctx = context or ScanContext(options)
        self.options = self.ctx.options
        self._set_origin(self.target_url)
        self._session: aiohttp.ClientSession | None = None
        self._sem: asyncio.Semaphore | None = None
        self._own_cache_keys: set[tuple] = set()
        self._check_tasks: list[asyncio.Task] = []
        self._nf_memo: dict[tuple, bool] = {}
        self.root: Response | None = None
        self.request_count = 0
        self.failed_requests = 0
        self.skipped_checks: list[str] = []
        self.last_error = ""

    def _set_origin(self, url: URL) -> None:
        self.scheme = url.scheme
        self.host = url.host or ""
        self.port = url.port
        self.base_url = str(url.origin()).rstrip("/")

    # ── profile helpers ───────────────────────────────────────
    @property
    def profile(self) -> str:
        return self.options.profile

    @property
    def full(self) -> bool:
        return self.options.profile == "full"

    @property
    def site(self) -> SiteMap:
        return self.ctx.sitemap or SiteMap(pages=[self.root] if self.root else [])

    def cap(self, n: int) -> int:
        """A per-check limit, tripled in the full profile."""
        return n * 3 if self.full else n

    def in_scope(self, url: URL) -> bool:
        """Same site (www-insensitive) and same port (80/443 are treated as one site)."""
        if not same_site(url.host or "", self.host):
            return False
        return url.port == self.port or (url.port in (80, 443) and self.port in (80, 443))

    @property
    def _not_found(self) -> tuple[int, str] | None:
        return self.ctx.not_found.get(self.base_url)

    # ── subclass API ──────────────────────────────────────────
    def checks(self) -> list[CheckFn]:
        raise NotImplementedError

    # ── entry point ───────────────────────────────────────────
    async def run_scan(self) -> dict:
        started = time.monotonic()
        connector = aiohttp.TCPConnector(ssl=False, limit=self.max_concurrency,
                                         resolver=None if self.options.allow_private else PublicOnlyResolver())
        async with aiohttp.ClientSession(
            connector=connector, headers={"User-Agent": self.user_agent},
            cookie_jar=aiohttp.DummyCookieJar(),  # only the user-supplied cookies are ever sent
        ) as session:
            self._session = session
            self._sem = asyncio.Semaphore(self.max_concurrency)
            try:
                findings = await self._scan()
            finally:  # stop this scanner's in-flight requests before its session closes
                cache = self.ctx.cache
                own = [cache[k] for k in self._own_cache_keys if k in cache and not cache[k].done()]
                pending = [t for t in self._check_tasks if not t.done()] + own
                for t in pending:
                    t.cancel()
                await asyncio.gather(*pending, return_exceptions=True)
                for k in self._own_cache_keys:  # never leave cancelled entries for later scanners
                    if k in cache and cache[k].cancelled():
                        del cache[k]
        if isinstance(findings, str):
            return self.result([], error=findings)
        return self.result(findings, duration=time.monotonic() - started)

    async def _scan(self) -> list[dict] | str:
        """Reachability, not-found baseline, crawl and checks. Returns findings, or an error message."""
        root = await self.fetch(str(self.target_url))
        if root is None:
            return f"Target {self.target_url} is unreachable: {self.last_error or 'no response'}"
        if not self.in_scope(root.url):
            return (f"Target {self.target_url} redirects to another site ({root.url.origin()}). "
                    "Scan that address directly, or supply a session cookie if it is a login redirect.")
        self._set_origin(root.url)  # follow the site's own http→https / apex→www redirect
        self.root = root

        if self.base_url not in self.ctx.not_found:
            for _ in range(2):  # one retry: without a baseline, catch-all sites cause false positives
                nf = await self.fetch(f"/wt-{secrets.token_hex(8)}-notfound", use_cache=False)
                if nf is not None:
                    self.ctx.not_found[self.base_url] = (nf.status, _normalize_body(nf.text, nf.url.path))
                    break
            else:
                self.ctx.not_found[self.base_url] = None

        if self.ctx.sitemap is None or self.ctx.sitemap_origin != self.base_url:
            self.ctx.sitemap = await self._crawl()
            self.ctx.sitemap_origin = self.base_url
        return await self._run_checks()

    async def _run_checks(self) -> list[dict]:
        fns = self.checks()
        skip = [f for f in fns if (self.profile == "passive" and not getattr(f, "passive", False))
                or (self.profile != "full" and getattr(f, "full_only", False))]
        self.skipped_checks = [f.__name__.lstrip("_") for f in skip]
        fns = [f for f in fns if f not in skip]
        tasks = {asyncio.create_task(fn()): fn.__name__.lstrip("_") for fn in fns}
        self._check_tasks = list(tasks)
        findings: list[dict] = []
        if tasks:
            done, pending = await asyncio.wait(tasks, timeout=self.check_timeout)
            for task in pending:
                task.cancel()
                findings.append(self.finding(
                    f"Check timed out: {tasks[task]}", "info",
                    f"The check did not finish within {self.check_timeout}s and was skipped; its results are incomplete."))
            for task in done:
                exc = task.exception()
                if exc is not None:
                    findings.append(self.finding(
                        f"Check failed: {tasks[task]}", "info",
                        f"Internal error while running this check: {type(exc).__name__}: {exc}"))
                else:
                    findings.extend(task.result() or [])
            if pending:
                await asyncio.gather(*pending, return_exceptions=True)

        for f in findings:  # fill CWE / remediation from the scanner's defaults table
            for prefix, (cwe, remediation) in self.finding_defaults.items():
                if f["title"].startswith(prefix):
                    f["cwe"] = f["cwe"] or (f"CWE-{cwe}" if cwe else None)
                    f["remediation"] = f["remediation"] or remediation or None
                    break

        seen, unique = set(), []
        for f in findings:
            key = (f["title"], f["detail"])
            if key not in seen:
                seen.add(key)
                unique.append(f)
        unique.sort(key=lambda f: -SEVERITY_RANK.get(f["severity"], 0))
        return unique

    # ── crawler ───────────────────────────────────────────────
    async def _crawl(self) -> SiteMap:
        """Breadth-first same-site crawl from the target page, plus sitemap.xml and API discovery."""
        sm = SiteMap(pages=[self.root])
        seen_links: set[str] = set()
        fetched_shapes: set[tuple] = {self._shape(self.root.url)}
        queue: list[URL] = []

        def harvest(page: Response) -> None:
            if not page.is_html:
                return
            doc = parse_html(page.text, tags=("a", "link", "script", "iframe", "area"))
            for tag, attrs in doc.tags:
                href = attrs.get("src") if tag in ("script", "iframe") else attrs.get("href")
                u = resolve(page.url, href or "")
                if u is None:
                    continue
                if tag == "script":
                    (sm.scripts if self.in_scope(u) else sm.third_party_scripts).append(u)
                    continue
                if tag == "link" or not self.in_scope(u) or UNSAFE_LINK.search(u.path_qs):
                    continue
                if str(u) not in seen_links:
                    seen_links.add(str(u))
                    sm.links.append(u)
                    shape = self._shape(u)
                    if shape not in fetched_shapes and not SKIP_EXT.search(u.path):
                        fetched_shapes.add(shape)
                        queue.append(u)
            for f in doc.forms:
                action = resolve(page.url, f.action) if f.action else page.url
                if action is not None and self.in_scope(action) and not UNSAFE_LINK.search(action.path_qs):
                    sm.forms.append(PageForm(page.url, action, f.method, f.inputs))
            for script in doc.inline_scripts:
                for ref in SCRIPT_API_REF.findall(script):
                    sm.api.append(ApiEndpoint("GET", self.url(ref), [], "script"))

        harvest(self.root)
        sitemap = await self.fetch("/sitemap.xml")
        if self.page_exists(sitemap):
            for loc in re.findall(r"<loc>\s*([^<\s]+)\s*</loc>", sitemap.text)[:100]:
                u = resolve(self.root.url, html_lib.unescape(loc))
                if (u and self.in_scope(u) and not UNSAFE_LINK.search(u.path_qs) and not SKIP_EXT.search(u.path)
                        and self._shape(u) not in fetched_shapes):
                    fetched_shapes.add(self._shape(u))
                    queue.append(u)

        while queue and len(sm.pages) < self.options.max_pages:
            batch, queue = queue[: self.max_concurrency], queue[self.max_concurrency:]
            batch = batch[: self.options.max_pages - len(sm.pages)]
            for page in await asyncio.gather(*(self.fetch(u) for u in batch)):
                if self.page_exists(page) and page.is_html and self.in_scope(page.url):
                    sm.pages.append(page)
                    harvest(page)

        if self.profile != "passive":
            await self._discover_api(sm)
        sm.scripts = list(dict.fromkeys(sm.scripts))
        sm.third_party_scripts = list(dict.fromkeys(sm.third_party_scripts))
        unique: dict[tuple, ApiEndpoint] = {}
        for ep in sm.api:
            unique.setdefault((ep.method, str(ep.url)), ep)
        sm.api = list(unique.values())
        return sm

    async def _discover_api(self, sm: SiteMap) -> None:
        for path in OPENAPI_PATHS:
            r = await self.fetch(path)
            spec = r.json() if self.page_exists(r) else None
            if isinstance(spec, dict) and isinstance(spec.get("paths"), dict):
                sm.openapi_url = r.url
                try:
                    sm.api.extend(self._endpoints_from_openapi(spec))
                except (TypeError, ValueError, AttributeError):  # malformed spec: keep what the crawl found
                    pass
                break
        for path in GRAPHQL_PATHS:
            r = await self.fetch(path, params={"query": "{__typename}"})
            data = r.json() if r is not None and r.status == 200 else None
            if isinstance(data, dict) and isinstance(data.get("data"), dict) and "__typename" in data["data"]:
                sm.graphql_url = r.url.with_query(None)
                sm.api.append(ApiEndpoint("POST", sm.graphql_url, [], "graphql"))
                break

    def _endpoints_from_openapi(self, spec: dict) -> list[ApiEndpoint]:
        prefix = ""
        servers = spec.get("servers")
        if isinstance(servers, list) and servers and isinstance(servers[0], dict):
            server = URL(str(servers[0].get("url", "")))
            if not server.is_absolute() or self.in_scope(server):
                prefix = server.path.rstrip("/")
        elif isinstance(spec.get("basePath"), str):
            prefix = spec["basePath"].rstrip("/")
        out = []
        for path, ops in list(spec["paths"].items())[:200]:
            if not isinstance(ops, dict):
                continue
            concrete = re.sub(r"\{[^}]+\}", "1", f"{prefix}{path}")
            for method, op in ops.items():
                if method.lower() not in ("get", "post", "put", "patch", "delete") or not isinstance(op, dict):
                    continue
                declared = [p for p in (op.get("parameters"), ops.get("parameters")) if isinstance(p, list)]
                params = [p["name"] for group in declared for p in group
                          if isinstance(p, dict) and p.get("in") == "query" and isinstance(p.get("name"), str)]
                out.append(ApiEndpoint(method.upper(), self.url(concrete), params, "openapi"))
        return out

    @staticmethod
    def _shape(u: URL) -> tuple:
        """Pages that differ only in parameter values (?id=1 vs ?id=2) are crawled once."""
        return (u.host, u.path.rstrip("/"), tuple(sorted(u.query.keys())))

    # ── HTTP ──────────────────────────────────────────────────
    def url(self, path: str = "/", params: dict | None = None, raw: bool = False) -> URL:
        """Build a URL on the scan origin.

        ``path`` may be absolute (http…) or a path. ``params`` are merged into any
        existing query and properly encoded. ``raw=True`` sends the path exactly as
        written (no ../ normalisation, no re-encoding).
        """
        if path.startswith(("http://", "https://")):
            u = URL(path, encoded=raw)
        else:
            u = URL(self.base_url + "/" + path.lstrip("/"), encoded=raw)
        if params:
            u = u.update_query(params)
        return u

    async def fetch(
        self,
        path: str | URL = "/",
        *,
        method: str = "GET",
        params: dict | None = None,
        data: Any = None,
        json_body: Any = None,
        headers: dict | None = None,
        allow_redirects: bool = True,
        timeout: float | None = None,
        raw: bool = False,
        use_cache: bool | None = None,
    ) -> Response | None:
        """Send one request. Returns None (and counts a failure) on any network error."""
        url = path if isinstance(path, URL) else self.url(path, params, raw)
        if isinstance(path, URL) and params:
            url = url.update_query(params)
        cacheable = method in ("GET", "HEAD") and data is None and json_body is None and not headers
        if use_cache is None:
            use_cache = cacheable
        if not use_cache:
            return await self._request(method, url, data, json_body, headers, allow_redirects, timeout)
        loop = asyncio.get_running_loop()
        if self.ctx.cache_loop is not loop:  # a context reused on a new event loop starts with an empty cache
            self.ctx.cache.clear()
            self.ctx.cache_loop = loop
        key = (method, str(url), allow_redirects, timeout)
        task = self.ctx.cache.get(key)
        if task is None or task.cancelled():
            if len(self.ctx.cache) >= CACHE_LIMIT:
                return await self._request(method, url, None, None, None, allow_redirects, timeout)
            task = asyncio.ensure_future(self._request(method, url, None, None, None, allow_redirects, timeout))
            self.ctx.cache[key] = task
            self._own_cache_keys.add(key)
        return await asyncio.shield(task)

    def _auth_headers(self) -> dict[str, str]:
        headers = dict(self.options.headers)
        if self.options.cookies:
            headers["Cookie"] = self.options.cookies
        return headers

    def blocked_address(self, url: URL) -> bool:
        """True if ``url`` names a non-public IP literal and private targets are not allowed.
        (Host names are checked after DNS resolution by PublicOnlyResolver.)"""
        literal = ip_literal(url.host or "")
        return bool(literal) and not self.options.allow_private and is_blocked_ip(literal)

    def sends_credentials(self, url: URL) -> bool:
        """User-supplied headers and cookies go only to the target origin: same scheme, host and port.

        The one exception is the HTTPS upgrade of a plain-HTTP target on the default ports
        (http://host → https://host). Credentials are never sent over plain HTTP to an HTTPS target,
        nor to the www./apex variant or another port of the site.
        """
        if (url.host or "").lower() != self.host.lower():
            return False
        if url.scheme == self.scheme and url.port == self.port:
            return True
        return self.scheme == "http" and self.port == 80 and url.scheme == "https" and url.port == 443

    def _may_follow(self, url: URL) -> bool:
        if self.blocked_address(url):
            return False
        if self.options.target_check is None:
            return True
        try:
            self.options.target_check(url)
            return True
        except PermissionError:
            return False

    async def _request(self, method, url, data, json_body, headers, allow_redirects, timeout) -> Response | None:
        """Send a request, following redirects by hand so every hop is checked.

        User-supplied credentials go only to the target origin (see sends_credentials), and
        redirects to hosts the allowlist refuses or to non-public IP literals are not followed
        (the redirect response is returned instead).
        """
        start = time.monotonic()
        history: list[tuple[int, str]] = []
        cookies: list[str] = []
        for _ in range(MAX_REDIRECTS + 1):
            resp = await self._send(method, url, data, json_body, headers, timeout)
            if resp is None:
                return None
            cookies += resp.set_cookies
            location = resp.headers.get("Location")
            if not allow_redirects or resp.status not in (301, 302, 303, 307, 308) or not location:
                break
            nxt = resolve(resp.url, location)
            if nxt is None or not self._may_follow(nxt):
                break
            history.append((resp.status, str(resp.url)))
            if resp.status == 303 or (resp.status in (301, 302) and method == "POST"):
                method, data, json_body = "GET", None, None  # what browsers do
            url = nxt
        resp.history, resp.set_cookies, resp.elapsed = history, cookies, time.monotonic() - start
        return resp

    async def _send(self, method, url, data, json_body, headers, timeout) -> Response | None:
        """One HTTP exchange, no redirects. Returns None (and counts a failure) on network errors."""
        assert self._session is not None and self._sem is not None, "fetch() used outside run_scan()"
        if self.blocked_address(url):
            self.failed_requests += 1
            self.last_error = (f"{url.host} is a non-public address (blocked; set {ALLOW_PRIVATE_ENV}=1 "
                               "to scan local lab targets)")
            return None
        send_headers = {**(self._auth_headers() if self.sends_credentials(url) else {}), **(headers or {})}
        async with self._sem:
            await self.ctx.limiter.wait()
            self.request_count += 1
            start = time.monotonic()
            try:
                async with self._session.request(
                    method, url, data=data, json=json_body, headers=send_headers, allow_redirects=False,
                    timeout=aiohttp.ClientTimeout(total=timeout or self.request_timeout),
                ) as r:
                    chunks, size = [], 0
                    async for chunk in r.content.iter_chunked(65536):
                        chunks.append(chunk)
                        size += len(chunk)
                        if size >= self.max_body:
                            break
                    body = b"".join(chunks)[: self.max_body]
                    try:
                        encoding = r.get_encoding()
                    except Exception:
                        encoding = "utf-8"
                    try:
                        text = body.decode(encoding, errors="replace")
                    except LookupError:
                        text = body.decode("utf-8", errors="replace")
                    return Response(status=r.status, url=r.url, headers=r.headers, text=text,
                                    elapsed=time.monotonic() - start,
                                    set_cookies=r.headers.getall("Set-Cookie", []), method=method)
            except (aiohttp.ClientError, asyncio.TimeoutError, OSError, ValueError, UnicodeError) as exc:
                self.failed_requests += 1
                self.last_error = f"{type(exc).__name__}: {exc}" if str(exc) else type(exc).__name__
                return None

    # ── "does this page really exist?" ────────────────────────
    def looks_like_not_found(self, resp: Response | None) -> bool:
        """True if resp is missing, a 404/410, or indistinguishable from the site's not-found page."""
        if resp is None or resp.status in (404, 410):
            return True
        if self._not_found is None:
            return False
        nf_status, nf_body = self._not_found
        if resp.status != nf_status:
            return False
        key = (str(resp.url), resp.status, len(resp.text))
        if key not in self._nf_memo:
            body = _normalize_body(resp.text, resp.url.path)
            if not body and not nf_body:
                same = True
            elif min(len(body), len(nf_body)) < 0.8 * max(len(body), len(nf_body)):
                same = False  # very different lengths can't be > 90 % similar
            else:
                sm = difflib.SequenceMatcher(None, body, nf_body, autojunk=False)
                same = sm.real_quick_ratio() > 0.9 and sm.quick_ratio() > 0.9 and sm.ratio() > 0.9
            self._nf_memo[key] = same
        return self._nf_memo[key]

    def page_exists(self, resp: Response | None) -> bool:
        """2xx response that is not the catch-all / soft-404 page."""
        return resp is not None and 200 <= resp.status < 300 and not self.looks_like_not_found(resp)

    @property
    def catch_all(self) -> bool:
        """True if the server answers unknown paths with 2xx (SPA / soft-404)."""
        return self._not_found is not None and 200 <= self._not_found[0] < 300

    # ── findings & results ────────────────────────────────────
    @staticmethod
    def marker() -> str:
        """A unique token that will not appear on a page by chance."""
        return "wt" + secrets.token_hex(5)

    @staticmethod
    def evidence(resp: Response | None, snippet: str = "", request: str = "") -> str:
        """Short request/response transcript for a finding."""
        if resp is None:
            return request
        lines = [request or f"{resp.method} {resp.url}", f"→ HTTP {resp.status} {resp.content_type}".rstrip()]
        if snippet:
            lines.append(snippet if len(snippet) <= 300 else snippet[:300] + "…")
        return "\n".join(lines)

    @staticmethod
    def finding(title: str, severity: str, detail: str, explanation: str = "", *,
                cwe: int | None = None, confidence: str = "firm", location: str | URL | None = None,
                evidence: str = "", remediation: str = "") -> dict:
        severity = severity.lower()
        if severity not in SEVERITIES:
            raise ValueError(f"unknown severity {severity!r}")
        if confidence not in CONFIDENCES:
            raise ValueError(f"unknown confidence {confidence!r}")
        return {"title": title, "severity": severity, "detail": detail, "explanation": explanation,
                "cwe": f"CWE-{cwe}" if cwe else None, "confidence": confidence,
                "location": str(location) if location else None,
                "evidence": evidence[:1500] if evidence else None,
                "remediation": remediation or None}

    @staticmethod
    def calculate_risk(findings: list[dict]) -> str:
        top = max((SEVERITY_RANK.get(f.get("severity", "info"), 0) for f in findings), default=0)
        return SEVERITIES[len(SEVERITIES) - 1 - top].upper()

    def result(self, findings: list[dict], error: str | None = None, duration: float = 0.0) -> dict:
        stats = {"requests": self.request_count, "failed_requests": self.failed_requests,
                 "seconds": round(duration, 2), "skipped_checks": self.skipped_checks}
        if self.ctx.sitemap is not None:
            stats["site"] = self.ctx.sitemap.summary()
        base = {"category": self.category, "title": self.title, "reference": self.reference,
                "profile": self.profile, "stats": stats}
        if error:
            return {**base, "findings": [], "error": True, "message": error, "summary": error, "risk_level": "INFO"}
        counts = {s: sum(1 for f in findings if f["severity"] == s) for s in SEVERITIES}
        issues = [f"{n} {s}" for s, n in counts.items() if n and s != "info"]
        summary = (f"{self.category} scan of {self.base_url}: "
                   + (", ".join(issues) if issues else "no issues found")
                   + (f" ({counts['info']} informational)" if counts["info"] else "")
                   + f". {self.request_count} requests sent")
        if self.failed_requests:
            summary += f", {self.failed_requests} failed — results may be incomplete"
        if self.skipped_checks:
            summary += f". {len(self.skipped_checks)} check(s) not part of the {self.profile} profile were skipped"
        return {**base, "findings": findings, "error": False, "summary": summary + ".",
                "risk_level": self.calculate_risk(findings)}
