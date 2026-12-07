"""
A06:2025 - Insecure Design
==========================
Looks for design flaws that are visible from outside, on the pages found by the shared crawl
(authenticated, if a session was supplied): sensitive parameters in URLs, sensitive fields in API
JSON (OpenAPI GET endpoints, API links and a few common API paths), client-trusted hidden form
fields (price/role/is_admin), POST forms without CSRF protection, and secrets or tokens written to
localStorage/sessionStorage. Session IDs in URLs and login forms are A07, headers and cookie flags
are A02, HTTPS is A04, and injection is A05.
"""

from __future__ import annotations

import asyncio
import json
import re
from functools import cached_property

from yarl import URL

from ._common import REDACTED, is_session_cookie, redact_query, scope_pages
from .base import BaseScanner, Response, parse_html, passive

MAX_API = 15        # API GETs (×3 in the full profile)
MAX_SCRIPTS = 10    # same-site scripts read for storage writes (×3 in the full profile)
API_PATHS = ("/api/users", "/api/user", "/api/me", "/api/v1/users", "/api/accounts",
             "/api/customers", "/api/profile", "/api/orders", "/api/users/1")

# Parameter names that should never travel in a URL (session IDs are reported by A07)
SENSITIVE_PARAM = re.compile(
    r"(?:^|[_\-.])(?:password|passwd|pwd|pass|secret|token|api_?key|access_?key|private_?key|"
    r"ssn|card_?number|cc_?num(?:ber)?|cvv|cvc)$", re.I)
BENIGN_PARAM = re.compile(r"csrf|xsrf|page|cursor|next|continuation", re.I)
# JSON keys that an API should not return to clients (matched on the snake_case form of the key)
SENSITIVE_KEY = re.compile(
    r"^(?:password\w*|passwd|pwd|\w*_hash|hash|salt|ssn|social_security\w*|credit_?card\w*|"
    r"card_?number|cc_?num(?:ber)?|cvv|cvc|secret|\w+_secret|secret_\w+|private_?key|api_?key)$", re.I)
# …except metadata about a secret (password_updated_at, password_required) and hashes of public content
NOT_SENSITIVE_KEY = re.compile(
    r"_(?:at|set|changed|expires|expiry|updated|required|length|policy|hint|reset|enabled|strength)$"
    r"|^(?:content|file|commit|avatar|etag|image|photo|asset|git|block|tx|transaction|info|url|cache|build|"
    r"version|source|checksum|chunk|module|bundle)_?hash$", re.I)
TRUSTED_HIDDEN = re.compile(
    r"(?:^|_)(?:price|amount|total|cost|discount|role|roles|is_?admin|admin|permission|permissions|"
    r"privilege|access_?level|user_?level)$", re.I)
# Rails authenticity_token, ASP.NET __RequestVerificationToken, Laravel _token, Symfony form[_token],
# Drupal form_token, WordPress _wpnonce / *_nonce
CSRF_FIELD = re.compile(r"csrf|xsrf|authenticity_token|requestverificationtoken|(?:^|\[)_token\]?$|nonce$|form_token",
                        re.I)
STORAGE_WRITE = re.compile(
    r"\b(localStorage|sessionStorage)\s*(?:\.\s*setItem\s*\(\s*|\[\s*)['\"`]([^'\"`]{1,64})['\"`]"
    r"|\b(localStorage|sessionStorage)\s*\.\s*([A-Za-z_$][\w$]{0,63})\s*=(?!=)")
SECRET_STORAGE_KEY = re.compile(r"token|jwt|secret|passw|api_?key|bearer|credential|auth", re.I)


class A06InsecureDesignScanner(BaseScanner):
    category = "A06"
    title = "Insecure Design"
    reference = "https://owasp.org/Top10/2025/A06_2025-Insecure_Design/"

    def checks(self) -> list:
        return [self._check_url_parameters, self._check_api_data_exposure, self._check_hidden_fields,
                self._check_csrf_forms, self._check_browser_storage]

    @cached_property
    def _inline_scripts(self) -> list[tuple[Response, str]]:
        return [(page, s) for page in scope_pages(self) if page.is_html
                for s in parse_html(page.text, tags=()).inline_scripts]

    # ── 1. sensitive data in URLs ─────────────────────────────
    @passive
    async def _check_url_parameters(self) -> list[dict]:
        hits: dict[tuple[str, str], tuple[URL, Response | None]] = {}  # (param, where) -> (url, response)

        def sensitive(name: str) -> bool:
            return bool(SENSITIVE_PARAM.search(name)) and not BENIGN_PARAM.search(name)

        def scan(u: URL, where: str, resp: Response | None = None, names=None) -> None:
            for name in names if names is not None else u.query.keys():
                if sensitive(name):
                    hits.setdefault((name, where), (u, resp))

        def clean(u: URL) -> URL:  # the parameter values themselves are the secret: never report them
            return redact_query(u, [n for n in u.query if sensitive(n)])

        for u in self.site.links:
            scan(u, "link")
        for form in self.site.forms:
            scan(form.action, "form action")
            if form.method == "get" and not form.has_password():  # GET login forms are A07's
                scan(form.action, "GET form field", names=form.field_names())
        for page in scope_pages(self):
            if page.history:  # every URL we were redirected to, including the final one
                for u in [URL(hop) for _, hop in page.history[1:]] + [page.url]:
                    if self.in_scope(u):
                        scan(u, "redirect Location", page)

        return [self.finding(
            f"Sensitive parameter '{name}' sent in URL", "medium", f"{where}: {str(clean(u))[:120]}",
            "Values in URLs end up in browser history, server and proxy logs and Referer headers.",
            cwe=598, confidence="firm", location=clean(u),
            evidence=(self.evidence(resp, f"redirected to {clean(u)}", request=f"GET {clean(resp.url)}")
                      if resp else f"{where}: {clean(u)}"),
            remediation=f"Send '{name}' in a POST body or a request header instead of the query string, "
                        "and rotate any values that were already exposed.")
            for (name, where), (u, resp) in hits.items()]

    # ── 2. excessive data exposure in API JSON ────────────────
    async def _check_api_data_exposure(self) -> list[dict]:
        urls = [ep.url for ep in self.site.api if ep.method == "GET" and ep.source != "graphql"]
        urls += [u for u in self.site.links if u.path.startswith("/api/")]
        urls += [self.url(p) for p in API_PATHS]
        urls = list(dict.fromkeys(urls))[: self.cap(MAX_API)]
        findings = []
        for resp in await asyncio.gather(*(self.fetch(u) for u in urls)):
            if not (self.page_exists(resp) and resp.is_json):
                continue
            keys = self._sensitive_keys(resp.json())
            if not keys:
                continue
            findings.append(self.finding(
                "API response exposes sensitive fields", "high",
                f"{resp.url.path} returns non-empty {', '.join(sorted(keys))}",
                "The API returns credentials or sensitive personal data to the client.",
                cwe=213, confidence="confirmed", location=resp.url,
                evidence=self.evidence(resp, ", ".join(f"{json.dumps(k)}: <{REDACTED}>" for k in sorted(keys))),
                remediation="Serialize API responses through an allow-list of fields the client needs and never "
                            "return password hashes, secrets or payment data."))
        return findings

    @staticmethod
    def is_sensitive_key(key: str) -> bool:
        snake = re.sub(r"(?<=[a-z0-9])(?=[A-Z])", "_", key).lower()  # passwordUpdatedAt → password_updated_at
        return bool(SENSITIVE_KEY.match(snake)) and not NOT_SENSITIVE_KEY.search(snake)

    def _sensitive_keys(self, data, depth: int = 0) -> set[str]:
        found: set[str] = set()
        if depth > 6:
            return found
        items = data.items() if isinstance(data, dict) else enumerate(data) if isinstance(data, list) else ()
        for k, v in items:
            if isinstance(k, str) and self.is_sensitive_key(k) and isinstance(v, (str, int)) \
                    and not isinstance(v, bool) and str(v).strip():
                found.add(k)
            if isinstance(v, (dict, list)):
                found |= self._sensitive_keys(v, depth + 1)
        return found

    # ── 3. client-trusted hidden fields ───────────────────────
    @passive
    async def _check_hidden_fields(self) -> list[dict]:
        findings, seen = [], set()
        for form in self.site.forms:
            for inp in form.inputs:
                name = inp.get("name", "")
                if inp.get("type", "").lower() != "hidden" or not TRUSTED_HIDDEN.search(name) \
                        or (str(form.action), name) in seen:
                    continue
                seen.add((str(form.action), name))
                tag = f"<input type=hidden name={name} value={inp.get('value', '')[:40]!r}>"
                findings.append(self.finding(
                    f"Security-relevant value in hidden form field '{name}'", "medium",
                    f"{form.page.path}: {tag} in form posting to {form.action.path}",
                    "Hidden fields are fully controlled by the user. If the server trusts this value "
                    "(price, role, admin flag), it can be tampered with.",
                    cwe=472, confidence="tentative", location=form.page,
                    evidence=self.evidence(next((p for p in self.site.pages if p.url == form.page), None),
                                           f"{tag} in <form method={form.method} action={form.action.path}>",
                                           f"GET {form.page}"),
                    remediation=f"Derive '{name}' on the server (from the catalogue or the user's session) and "
                                "ignore any client-supplied value."))
        return findings

    # ── 4. POST forms without CSRF protection ─────────────────
    @passive
    async def _check_csrf_forms(self) -> list[dict]:
        # Only session-like cookies matter: a cross-site POST without them is anonymous
        # (e.g. Cloudflare's __cf_bm uses SameSite=None but authenticates nothing).
        weak = {c.name: page for page in scope_pages(self) for c in page.cookies
                if is_session_cookie(c.name) and c.samesite not in ("lax", "strict")}
        if not weak:  # no session cookies, or they already block cross-site POSTs
            return []
        cookie_names = ", ".join(sorted(weak))
        cookie_page = next(iter(weak.values()))
        findings, seen = [], set()
        for form in self.site.forms:
            if form.method != "post" or form.has_password() or str(form.action) in seen:
                continue
            seen.add(str(form.action))
            if not any(CSRF_FIELD.search(n) for n in form.field_names()):
                findings.append(self.finding(
                    "POST form without CSRF token", "medium",
                    f"{form.page.path}: form posting to {form.action.path} "
                    f"(fields: {', '.join(form.field_names())[:80]}); cookies without SameSite=Lax/Strict: "
                    f"{cookie_names}",
                    "Another site can submit this form in the user's browser with their cookies.",
                    cwe=352, confidence="firm", location=form.action,
                    evidence=self.evidence(cookie_page, "Set-Cookie: " + "; ".join(
                        f"{name}={REDACTED}" for name in sorted(weak))[:200]),
                    remediation="Add a per-session anti-CSRF token to the form and verify it on submit, and set "
                                "SameSite=Lax or Strict on session cookies."))
        return findings

    # ── 5. secrets written to browser storage ─────────────────
    @passive
    async def _check_browser_storage(self) -> list[dict]:
        sources: list[tuple[Response, str]] = list(self._inline_scripts)
        scripts = self.site.scripts[: self.cap(MAX_SCRIPTS)]
        for resp in await asyncio.gather(*(self.fetch(u) for u in scripts)):
            if self.page_exists(resp) and not resp.is_html:
                sources.append((resp, resp.text))

        hits: dict[tuple[str, str], tuple[Response, str]] = {}
        for resp, code in sources:
            for m in STORAGE_WRITE.finditer(code):
                store, key = (m.group(1), m.group(2)) if m.group(1) else (m.group(3), m.group(4))
                if SECRET_STORAGE_KEY.search(key):
                    # up to the key name only: the stored value may be a real token
                    hits.setdefault((store, key), (resp, code[m.start():m.end()].strip() + " …"))
        return [self.finding(
            f"Token or secret stored in {store} ('{key}')", "medium", f"{resp.url.path}: {snippet}",
            "Web storage is readable by any script on the origin, so a single XSS exposes the token.",
            cwe=922, confidence="firm", location=resp.url, evidence=self.evidence(resp, snippet),
            remediation="Keep session tokens in HttpOnly, Secure, SameSite cookies instead of web storage, "
                        "and keep long-lived secrets out of the browser.")
            for (store, key), (resp, snippet) in hits.items()]
