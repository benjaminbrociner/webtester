"""
Small helpers shared by several category scanners (kept out of base.py on purpose:
they encode category-specific judgement, not scan infrastructure).
"""
from __future__ import annotations

import re
from dataclasses import dataclass

from yarl import URL

from scanners.base import BaseScanner, Response, resolve

# Cookie names that look like a session / login cookie (A02 cookie flags, A06 CSRF exposure).
SESSION_COOKIE = re.compile(r"sess|sid|auth|token|jwt|log(?:ged_?)?in|remember|identity|aspnetcore|^wordpress_sec_", re.I)
# Double-submit anti-CSRF cookies must stay readable by JavaScript, so they are never "session" cookies.
ANTI_CSRF_COOKIE = re.compile(r"csrf|xsrf", re.I)


def is_session_cookie(name: str) -> bool:
    return bool(SESSION_COOKIE.search(name)) and not ANTI_CSRF_COOKIE.search(name)


# Secret values (cookies, tokens, session IDs) seen on the target are never copied into findings:
# reports and the history database are shared and stored, so evidence keeps names, never values.
REDACTED = "REDACTED"


def redact_set_cookie(header: str) -> str:
    """'sid=abc123; Path=/; HttpOnly' → 'sid=REDACTED; Path=/; HttpOnly' (name and attributes kept)."""
    pair, sep, attrs = header.partition(";")
    name = pair.partition("=")[0].strip()
    return f"{name}={REDACTED}{sep}{attrs}"


def redact_query(url: URL, names) -> URL:
    """The URL with the values of the given query parameters replaced by REDACTED."""
    names = set(names)
    if not names & set(url.query):
        return url
    return url.with_query([(k, REDACTED if k in names else v) for k, v in url.query.items()])


def scope_pages(scanner: BaseScanner) -> list[Response]:
    """Crawled pages that belong to the target (same site and port); other hosts are never analysed."""
    return [p for p in scanner.site.pages if p is not None and scanner.in_scope(p.url)]


@dataclass
class Resource:
    kind: str          # "script" | "stylesheet"
    url: URL
    attrs: dict
    page: Response     # first crawled page that includes it

    @property
    def tag(self) -> str:
        attrs = " ".join(f'{k}="{v[:80]}"' for k, v in self.attrs.items())
        return f"<{'link' if 'href' in self.attrs else 'script'} {attrs}>"


def page_resources(docs) -> list[Resource]:
    """Distinct external scripts, module preloads and stylesheets referenced by [(page, parsed HTML)]."""
    out: dict[str, Resource] = {}
    for page, doc in docs:
        for tag, attrs in doc.tags:
            rel = set(attrs.get("rel", "").lower().split())
            if tag == "script":
                kind, ref = "script", attrs.get("src")
            elif tag == "link" and rel & {"stylesheet", "modulepreload"}:
                kind, ref = ("script" if "modulepreload" in rel else "stylesheet"), attrs.get("href")
            else:
                continue
            url = resolve(page.url, ref or "")
            if url is not None:
                out.setdefault(str(url), Resource(kind, url, attrs, page))
    return list(out.values())
