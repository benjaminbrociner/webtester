"""
A07:2025 - Identification and Authentication Failures
=====================================================
Finds password forms on the crawled pages (and, outside the passive profile, a few common
login/register paths) and checks how they send credentials, runs ONE bounded brute-force
throttling test with random, non-existent usernames, reads password-length hints on
registration forms, and looks for session IDs in URLs, weak JWTs (alg none, no exp) and Basic
auth over HTTP. For authenticated scans it reports whether the supplied session appears valid.
The throttling test submits the login form, so it only runs in the full profile.
Cookie flags are A02, HTTPS/HSTS is A04; MFA, lockout and session lifetime cannot be observed
from outside.
"""

from __future__ import annotations

import asyncio
import base64
import difflib
import json
import re

from yarl import URL

from ._common import REDACTED, scope_pages
from .base import BaseScanner, PageForm, Response, _normalize_body, full_only, parse_html, passive, resolve

LOGIN_PATHS = ("/login", "/signin", "/sign-in", "/auth/login", "/user/login", "/account/login", "/users/sign_in")
REGISTER_PATHS = ("/register", "/signup", "/sign-up", "/account/register", "/users/sign_up")
REGISTER_PATH = re.compile(r"regist|sign-?up|sign_up|join|create-?account", re.I)
LOGIN_PATH = re.compile(r"log-?in|sign-?in|sign_in|auth", re.I)
BRUTE_ATTEMPTS = 8
MAX_LINK_PROBES = 10  # crawled links that were not HTML pages, checked for Basic auth (×3 in the full profile)
INCONCLUSIVE = {400, 403, 404, 405, 419, 422}  # endpoint refused the request itself (e.g. CSRF/session check)
SESSION_IN_URL = re.compile(r"[;?&](jsessionid|phpsessid|sid)=([A-Za-z0-9%._-]{8,})", re.I)
JWT = re.compile(r"\beyJ[A-Za-z0-9_-]{4,}\.eyJ[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]*")


def redact_session_ids(text: str) -> str:
    """Replace the session ID values in a URL or snippet with REDACTED (the parameter names stay)."""
    return SESSION_IN_URL.sub(lambda m: m.group(0)[: m.start(2) - m.start(0)] + REDACTED, text)


def _b64json(part: str):
    try:
        return json.loads(base64.urlsafe_b64decode(part + "=" * (-len(part) % 4)))
    except (ValueError, TypeError):
        return None


class A07AuthenticationFailuresScanner(BaseScanner):
    category = "A07"
    title = "Identification and Authentication Failures"
    reference = "https://owasp.org/Top10/2025/A07_2025-Authentication_Failures/"

    def __init__(self, target: str, **kwargs):
        super().__init__(target, **kwargs)
        self._pages_task: asyncio.Future | None = None

    def checks(self) -> list:
        return [self._check_form_transport, self._check_brute_force, self._check_password_policy,
                self._check_session_id_in_url, self._check_jwt, self._check_basic_auth, self._check_session]

    # ── pages: shared crawl + (outside passive) common login/register paths ──
    async def _auth_pages(self) -> tuple[list[Response], list[Response]]:
        """(every in-scope response seen, existing HTML pages)."""
        if self._pages_task is None:
            self._pages_task = asyncio.ensure_future(self._load_pages())
        return await asyncio.shield(self._pages_task)

    async def _load_pages(self):
        crawled = scope_pages(self)  # the crawler already dropped missing / soft-404 pages
        probed: list[Response] = []
        if self.profile != "passive":  # guessed paths are an active probe
            seen_urls = {str(p.url) for p in crawled}
            urls = [u for u in (self.url(p) for p in LOGIN_PATHS + REGISTER_PATHS) if str(u) not in seen_urls]
            probed = [r for r in await asyncio.gather(*(self.fetch(u) for u in urls)) if r and self.in_scope(r.url)]
        pages, seen = [], set()
        for r in crawled + [r for r in probed if self.page_exists(r)]:
            if str(r.url) not in seen and r.is_html:
                seen.add(str(r.url))
                pages.append(r)
        return crawled + probed, pages

    async def _password_forms(self) -> list[tuple[Response, PageForm, bool]]:
        """(page, form, is_registration) for unique forms with a password field.

        Forms on crawled pages come from the shared crawl; only the guessed login/register
        pages (outside the passive profile) are parsed here.
        """
        _, pages = await self._auth_pages()
        by_url = {str(p.url): p for p in pages}
        forms = [f for f in self.site.forms if str(f.page) in by_url]
        crawled = {str(f.page) for f in self.site.forms} | {str(p.url) for p in scope_pages(self)}
        for resp in pages:
            if str(resp.url) in crawled:
                continue
            for f in parse_html(resp.text, tags=()).forms:
                action = resolve(resp.url, f.action) if f.action.strip() else resp.url
                if action is not None:
                    forms.append(PageForm(resp.url, action, f.method, f.inputs))
        seen, out = set(), []
        for form in forms:
            key = (str(form.action), form.method)
            if not form.has_password() or key in seen:
                continue
            seen.add(key)
            page = by_url[str(form.page)]
            pw = [i for i in form.inputs if i.get("type", "").lower() == "password"]
            is_reg = (bool(REGISTER_PATH.search(page.url.path)) or len(pw) > 1
                      or any(i.get("autocomplete", "").lower() == "new-password" for i in pw))
            out.append((page, form, is_reg))
        return out

    @staticmethod
    def _explicit_http_action(page: Response, action: URL) -> bool:
        """True if the page hard-codes an absolute http:// URL as this form's action (not a relative one)."""
        if action.origin() != page.url.origin():
            return True
        rx = r"""action\s*=\s*["']?\s*http://[^"'\s>]*""" + re.escape(action.raw_path) + r"""(?=[?#"'\s>])"""
        return bool(re.search(rx, page.text, re.I))

    # ── 1. credential transport ───────────────────────────────
    @passive
    async def _check_form_transport(self) -> list[dict]:
        forms = await self._password_forms()
        if not forms:
            where = "the crawled pages" + (" or common login/register paths" if self.profile != "passive" else "")
            return [self.finding(
                "No login form found", "info", f"No form with a password field on {where}.",
                "Login-form checks (transport, throttling, password policy) were skipped.",
                confidence="tentative", location=self.base_url,
                remediation="If the site has a login, add its URL as the scan target so the login form is checked.")]
        findings = []
        for page, form, _ in forms:
            action = form.action
            where = f"form on {page.url.path} → {form.method.upper()} {action}"
            ev = self.evidence(page, f'<form method="{form.method}" action="{action}"> with a password field')
            if form.method == "get":
                findings.append(self.finding(
                    "Password form submits credentials with GET", "medium", where,
                    "The password is placed in the URL, where it is kept in browser history, server and proxy "
                    "logs and Referer headers.",
                    cwe=598, confidence="confirmed", location=page.url, evidence=ev,
                    remediation='Change the form to method="post" and make the login endpoint reject GET.'))
            if action.scheme == "http" and (page.url.scheme == "https" or self._explicit_http_action(page, action)):
                findings.append(self.finding(
                    "Password form posts to an http:// URL",
                    "high" if page.url.scheme == "https" else "medium", where,
                    "The form action is hard-coded to plain HTTP, so credentials are sent unencrypted even if the "
                    "site is later served over HTTPS.",
                    cwe=523, confidence="confirmed", location=page.url, evidence=ev,
                    remediation="Use a relative or https:// form action and serve the login only over HTTPS."))
            elif page.url.scheme == "http":
                findings.append(self.finding(
                    "Password form served over plain HTTP", "low", where,
                    "Credentials typed into this form travel unencrypted. The missing HTTPS itself is reported "
                    "under A04.",
                    cwe=319, confidence="confirmed", location=page.url, evidence=ev,
                    remediation="Serve the login page and its form action over HTTPS and redirect HTTP to HTTPS."))
        return findings

    # ── 2. brute-force throttling (one endpoint, ≤ 8 POSTs) ───
    @full_only  # submits the login form: failed-login counters and logs change
    async def _check_brute_force(self) -> list[dict]:
        candidates = [f for _, f, reg in await self._password_forms()
                      if f.method == "post" and not reg and self.in_scope(f.action)]
        if not candidates:
            return []
        form = candidates[0]
        action = form.action
        user = self.marker()
        data = {}
        for inp in form.inputs:
            name, typ = inp.get("name"), inp.get("type", "text").lower()
            if not name or inp["_tag"] not in ("input", "textarea"):
                continue
            if typ == "password":
                data[name] = self.marker()
            elif typ == "hidden":
                data[name] = inp.get("value", "")
            elif typ in ("text", "email", ""):
                data[name] = f"{user}@example.invalid" if typ == "email" else user

        first, first_body, r = None, "", None
        for _ in range(BRUTE_ATTEMPTS):
            r = await self.fetch(action, method="POST", data=data, allow_redirects=False)
            if r is None:
                return []  # connection refused/reset: possibly blocked, cannot tell
            body = re.sub(r"\d+", "0", r.text.replace(user, ""))[:5000] + r.headers.get("Location", "")
            if r.status == 429 or "Retry-After" in r.headers:
                return []
            if first is None:
                if r.status in INCONCLUSIVE or r.status >= 500:
                    return [self.finding(
                        "Login throttling could not be tested", "info",
                        f"POST {action.path} answered {r.status} to a test login attempt.",
                        "The endpoint rejected the request itself (e.g. it needs a session or CSRF cookie), "
                        "so rate limiting could not be observed.",
                        confidence="firm", location=action, evidence=self.evidence(r, r.text[:120]),
                        remediation="Verify login rate limiting manually or with an authenticated test.")]
                first, first_body = r, body
                continue
            changed = (r.status != first.status
                       or difflib.SequenceMatcher(None, body, first_body, autojunk=False).ratio() < 0.9
                       or r.elapsed > first.elapsed * 3 + 1)
            if changed:
                return []
        return [self.finding(
            "No brute-force throttling on login", "medium",
            f"{BRUTE_ATTEMPTS} failed logins to POST {action.path} with a random non-existent username all "
            f"returned {first.status} with the same response; no 429, no Retry-After, no slowdown.",
            "Unlimited login attempts allow password guessing and credential stuffing.",
            # Throttling may only start after more attempts than this bounded test sends
            cwe=307, confidence="tentative", location=action,
            evidence=self.evidence(r, r.text[:120], request=f"POST {action} ×{BRUTE_ATTEMPTS} (random user {user})"),
            remediation="Rate-limit failed logins per account and per IP (HTTP 429 with Retry-After), add "
                        "progressive delays or CAPTCHA, and alert on credential-stuffing patterns.")]

    # ── 3. password policy hint ───────────────────────────────
    @passive
    async def _check_password_policy(self) -> list[dict]:
        findings = []
        for page, form, reg in await self._password_forms():
            if not reg:
                continue
            for inp in form.inputs:
                ml = inp.get("minlength", "").strip()
                if inp.get("type", "").lower() == "password" and ml.isdigit() and int(ml) < 8:
                    findings.append(self.finding(
                        "Registration form allows short passwords", "low",
                        f"{page.url.path}: password field '{inp.get('name', '')}' has minlength=\"{ml}\"",
                        "The form only asks for a very short password; the server-side rule may be equally weak.",
                        cwe=521, confidence="tentative", location=page.url,
                        evidence=self.evidence(page, f'<input type="password" name="{inp.get("name", "")}" minlength="{ml}">'),
                        remediation="Require at least 8 characters (NIST SP 800-63B) on the server, allow long "
                                    "passphrases and reject known-breached passwords."))
        return findings

    # ── 4. session IDs in URLs ────────────────────────────────
    @passive
    async def _check_session_id_in_url(self) -> list[dict]:
        responses, pages = await self._auth_pages()
        hits: dict[tuple[str, str], tuple[str, Response | None, str]] = {}

        def scan(text: str, where: str, loc: str, resp: Response | None = None) -> None:
            where = redact_session_ids(where)
            for m in SESSION_IN_URL.finditer(text):
                shown = redact_session_ids(text[max(0, m.start() - 40):m.end()])[-120:].strip()
                hits.setdefault((m.group(1).lower(), where), (shown, resp, redact_session_ids(loc)))

        for r in (r for r in responses if r.history):
            for u in [h for _, h in r.history[1:]] + [str(r.url)]:
                scan(u, f"redirect Location from {URL(r.history[0][1]).path}", u, r)
        for u in self.site.links:
            scan(str(u), "link", str(u))
        for form in self.site.forms:
            scan(str(form.action), f"form action on {form.page.path}", str(form.page))
        for resp in pages:
            scan(resp.text, f"page text of {resp.url.path}", str(resp.url), resp)

        return [self.finding(
            f"Session ID in URL ({name})", "medium", f"{where}: …{snippet}",
            "Session IDs in URLs leak through logs, history and Referer headers and enable session fixation.",
            cwe=598, confidence="firm", location=loc,
            evidence=(self.evidence(resp, snippet, request=f"{resp.method} {redact_session_ids(str(resp.url))}")
                      if resp else snippet),
            remediation="Keep the session ID in an HttpOnly cookie only and disable URL rewriting "
                        "(e.g. tracking-mode COOKIE / session.use_trans_sid=0).")
            for (name, where), (snippet, resp, loc) in hits.items()]

    # ── 5. JWT weaknesses ─────────────────────────────────────
    @passive
    async def _check_jwt(self) -> list[dict]:
        responses, pages = await self._auth_pages()
        tokens: dict[str, tuple[str, Response]] = {}
        for r in responses:
            for c in r.cookies:
                for t in JWT.findall(c.value):
                    tokens.setdefault(t, (f"cookie {c.name}", r))
        for resp in pages:
            for t in JWT.findall(resp.text):
                tokens.setdefault(t, (f"page {resp.url.path}", resp))

        findings = []
        for token, (where, resp) in tokens.items():
            head, payload = (_b64json(p) for p in token.split(".")[:2])
            if not (isinstance(head, dict) and "alg" in head and isinstance(payload, dict)):
                continue
            detail = f"{where}: header {json.dumps(head)[:60]}, claims {', '.join(payload)[:60] or '(none)'}"
            # the header proves the weakness; the claims and signature are the user's credential
            ev = self.evidence(resp, f"{token.split('.')[0]}.<claims {REDACTED}>.<signature {REDACTED}>")
            if str(head["alg"]).lower() == "none":
                findings.append(self.finding(
                    "Unsigned JWT (alg: none)", "high", detail,
                    "The token has no signature, so anyone can forge its claims. If the server accepts it, "
                    "authentication can be bypassed.",
                    cwe=347, confidence="confirmed", location=resp.url, evidence=ev,
                    remediation="Always sign tokens (e.g. RS256/ES256 or HS256 with a strong key) and configure "
                                "the verifier to reject alg 'none' and unexpected algorithms."))
            if "exp" not in payload:
                findings.append(self.finding(
                    "JWT without expiry (no exp claim)", "low", detail,
                    "A stolen token stays valid forever.",
                    cwe=613, confidence="confirmed", location=resp.url, evidence=ev,
                    remediation="Issue short-lived tokens with an exp claim and refresh them via a revocable "
                                "refresh token."))
        return findings

    # ── 6. Basic auth over HTTP ───────────────────────────────
    @passive
    async def _check_basic_auth(self) -> list[dict]:
        responses, _ = await self._auth_pages()
        if self.scheme == "http":
            # A Basic-auth area answers 401, so the crawler never kept it as a page; look at linked
            # same-site URLs that are not crawled pages (normal GETs, mostly already cached by the crawl).
            have = {r.url.path for r in responses}
            links = [u for u in self.site.links if self.in_scope(u) and u.path not in have]
            links = list({u.path: u for u in links}.values())[: self.cap(MAX_LINK_PROBES)]
            responses = responses + [r for r in await asyncio.gather(*(self.fetch(u) for u in links)) if r]
        hits = {r.url.path: (r, h) for r in responses if r.url.scheme == "http" and self.in_scope(r.url)
                for h in r.headers.getall("WWW-Authenticate", []) if re.search(r"(?:^|,)\s*basic\b", h, re.I)}
        return [self.finding(
            "HTTP Basic authentication over plain HTTP", "medium",
            f"{path}: WWW-Authenticate: {h[:80]}",
            "Basic auth sends the username and password base64-encoded (not encrypted) with every request.",
            cwe=523, confidence="confirmed", location=r.url, evidence=self.evidence(r, f"WWW-Authenticate: {h[:80]}"),
            remediation="Serve Basic-auth-protected resources only over HTTPS, or switch to a form or token login.")
            for path, (r, h) in hits.items()]

    # ── 7. does the supplied session work? ────────────────────
    @passive
    async def _check_session(self) -> list[dict]:
        """Authenticated scans only: compare the target page with and without the supplied credentials."""
        if not self.options.authenticated:
            return []
        blank = {k: "" for k in self.options.headers if k.lower() != "user-agent"}
        if self.options.cookies:
            blank["Cookie"] = ""
        anon = await self.fetch(self.root.url, headers=blank)
        login_pages = {str(f.page) for f in self.site.forms if f.has_password()}
        pages = scope_pages(self)
        beyond_login = [p for p in pages if not LOGIN_PATH.search(p.url.path) and str(p.url) not in login_pages]
        crawl = f"the crawl reached {len(pages)} page(s), {len(beyond_login)} without a login form"
        similarity = None  # only meaningful when both requests ended on the same URL and status
        if anon is not None and anon.status == self.root.status and anon.url == self.root.url:
            similarity = difflib.SequenceMatcher(None, _normalize_body(self.root.text, self.root.url.path),
                                                 _normalize_body(anon.text, anon.url.path), autojunk=False).ratio()
        if not beyond_login:
            title, conf = "Supplied session does not appear to be valid", "firm"
            detail = f"Only login pages were reachable with the supplied credentials; {crawl}."
            fix = "Log in again, copy a fresh session cookie or token into the scan settings and re-run the scan."
        elif anon is not None and (similarity is None or similarity < 0.95):
            title, conf = "Authenticated session appears valid", "firm"
            detail = (f"With credentials {self.root.url} → HTTP {self.root.status} ({len(self.root.text)} bytes); "
                      f"without → HTTP {anon.status} {anon.url} ({len(anon.text)} bytes"
                      + (f", {similarity:.0%} similar" if similarity is not None else "") + f"); {crawl}.")
            fix = "No action needed; the scan ran with a working session."
        else:
            title, conf = "Supplied session could not be confirmed", "tentative"
            detail = (f"{self.root.url} looks the same with and without the supplied credentials"
                      + (" (the unauthenticated request failed)" if anon is None else "") + f"; {crawl}.")
            fix = ("If authenticated pages exist, scan one of them as the target to confirm the session works; "
                   "otherwise refresh the cookie or token.")
        return [self.finding(
            title, "info", detail,
            "Authenticated scans are only meaningful if the supplied cookie or Authorization header is accepted.",
            confidence=conf, location=self.root.url,
            evidence=self.evidence(anon, request=f"GET {self.root.url} (credentials removed)") if anon else "",
            remediation=fix)]
