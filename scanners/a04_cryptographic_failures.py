"""
A04:2025 - Cryptographic Failures
=================================
Checks transport security as seen from outside: HTTPS availability, HTTP→HTTPS
redirect, HSTS, certificate trust / hostname / expiry, acceptance of legacy
TLS 1.0/1.1, and mixed content (http:// scripts, styles, iframes, form actions)
on HTTPS pages. Cookie flags belong to A02 and login-form transport (any form with a
password field) to A07.
"""

from __future__ import annotations

import asyncio
import re
import socket
import ssl
import time

from yarl import URL

from scanners._common import scope_pages
from scanners.base import BaseScanner, Response, parse_html, passive
from service.policy import public_addresses

HSTS_MIN_AGE = 15_552_000  # 180 days
EXPIRY_WARN_DAYS = 30
LEGACY_TLS = (("TLS 1.0", ssl.TLSVersion.TLSv1), ("TLS 1.1", ssl.TLSVersion.TLSv1_1))

# OpenSSL X509_V_ERR_* codes → finding title
VERIFY_ERRORS = {
    9: "TLS certificate not yet valid",
    10: "Expired TLS certificate",
    18: "Self-signed TLS certificate",
    19: "Self-signed certificate in TLS chain",
    20: "TLS certificate issuer not trusted",
    21: "TLS certificate issuer not trusted",
    62: "TLS certificate hostname mismatch",
    64: "TLS certificate hostname mismatch",
}


class A04CryptographicFailuresScanner(BaseScanner):
    category = "A04"
    title = "Cryptographic Failures"
    reference = "https://owasp.org/Top10/2025/A04_2025-Cryptographic_Failures/"
    finding_defaults = {
        "HTTPS not available": (319, "Serve the site over HTTPS (e.g. free certificates from Let's Encrypt) and redirect HTTP to it."),
        "HTTPS redirects to plain HTTP": (319, "Remove the HTTPS→HTTP redirect and serve the site over HTTPS."),
        "HTTP does not redirect to HTTPS": (319, "Redirect every plain-HTTP request to HTTPS with a 301."),
        "Missing HSTS": (523, "Send Strict-Transport-Security: max-age=31536000; includeSubDomains on HTTPS responses."),
        "Invalid HSTS": (523, "Use a valid header such as Strict-Transport-Security: max-age=31536000."),
        "HSTS disabled": (523, "Set max-age to at least 15552000 (180 days)."),
        "Short HSTS": (523, "Raise max-age to at least 15552000 (180 days)."),
        "HSTS without includeSubDomains": (523, "Add includeSubDomains once every subdomain supports HTTPS."),
        "TLS certificate could not be checked": (None, ""),
        "TLS certificate expires": (298, "Renew the certificate and automate renewal (e.g. certbot / ACME)."),
        "TLS certificate": (295, "Install a certificate from a trusted CA that matches the host name and is within its validity period."),
        "Self-signed": (295, "Replace the self-signed certificate with one issued by a trusted CA."),
        "Expired TLS certificate": (298, "Renew the certificate and automate renewal (e.g. certbot / ACME)."),
        "Untrusted TLS certificate": (295, "Install a certificate chain issued by a trusted CA."),
        "Legacy": (327, "Disable TLS 1.0 and 1.1 in the server configuration; allow TLS 1.2 and 1.3 only."),
        "Mixed content": (319, "Load every script, stylesheet and iframe over HTTPS."),
        "Form submits to plain HTTP": (319, "Point form actions at HTTPS URLs."),
    }

    def __init__(self, target: str, **kwargs):
        super().__init__(target, **kwargs)
        self._https_task: asyncio.Future | None = None

    def checks(self):
        return [self._check_https, self._check_http_redirect, self._check_hsts,
                self._check_certificate, self._check_legacy_tls, self._check_mixed_content]

    # ── helpers ───────────────────────────────────────────────
    @property
    def tls_port(self) -> int:
        return (self.port or 443) if self.scheme == "https" else 443

    def _connect_address(self) -> str:
        """Address for the raw TCP/TLS probes: the host itself for lab scans, otherwise a vetted public IP
        (the same non-public-address rule the HTTP client enforces). Raises OSError if there is none."""
        if self.options.allow_private:
            return self.host
        addresses = public_addresses(self.host)
        if not addresses:
            raise OSError(f"{self.host} resolves only to non-public addresses (blocked)")
        return addresses[0]

    async def _port_open(self, port: int) -> bool:
        """TCP pre-check so a closed port is not counted as a failed (scan-degrading) request."""
        try:
            address = await asyncio.to_thread(self._connect_address)
            _, writer = await asyncio.wait_for(asyncio.open_connection(address, port), self.request_timeout)
        except (OSError, UnicodeError, asyncio.TimeoutError):
            return False
        writer.close()
        return True

    async def _load_https_page(self) -> Response | None:
        if self.scheme == "https":
            return self.root
        # Only a default-port HTTP site has a well-defined HTTPS counterpart (port 443);
        # http://host:8080 and https://host are different origins, often different applications.
        if self.port != 80 or not await self._port_open(443):
            return None
        return await self.fetch(URL.build(scheme="https", host=self.host, path="/"))

    async def _https_page(self) -> Response | None:
        """The site's HTTPS front page (redirects followed), or None if HTTPS is unreachable."""
        if self._https_task is None:
            self._https_task = asyncio.ensure_future(self._load_https_page())
        return await asyncio.shield(self._https_task)

    @property
    def tls_url(self) -> str:
        return f"https://{self.host}" + ("" if self.tls_port == 443 else f":{self.tls_port}") + "/"

    def _tls_connect(self, ctx: ssl.SSLContext) -> tuple[dict, str]:
        """Blocking TLS handshake; returns (peer certificate dict (empty when unverified), session summary)."""
        with socket.create_connection((self._connect_address(), self.tls_port), timeout=self.request_timeout) as sock:
            with ctx.wrap_socket(sock, server_hostname=self.host) as tls:
                cipher = tls.cipher()
                summary = f"{tls.version() or '?'}, cipher {cipher[0] if cipher else '?'}"
                return tls.getpeercert() or {}, summary

    def _handshake_request(self, label: str = "") -> str:
        return f"TLS handshake with {self.host}:{self.tls_port} (SNI {self.host}){label}"

    @staticmethod
    def _legacy_context(version: ssl.TLSVersion) -> ssl.SSLContext | None:
        """A client context limited to one TLS version, or None if local OpenSSL refuses to offer it."""
        try:
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            ctx.set_ciphers("ALL:@SECLEVEL=0")
            ctx.minimum_version = ctx.maximum_version = version
            # Generate a ClientHello in memory: proves the version can be offered, no network needed
            ctx.wrap_bio(ssl.MemoryBIO(), ssl.MemoryBIO()).do_handshake()
        except ssl.SSLWantReadError:
            return ctx
        except (ssl.SSLError, ValueError):
            return None
        return None

    # ── checks ────────────────────────────────────────────────
    @passive
    async def _check_https(self) -> list[dict]:
        page = await self._https_page()
        if page is None:
            if self.port == 80:
                detail = f"No TLS service answered at https://{self.host}/; the site is only reachable over plain HTTP."
                probe = f"GET https://{self.host}/ → no HTTPS response"
            else:
                open443 = await self._port_open(443)
                detail = (f"{self.base_url} is served over plain HTTP and does not redirect to HTTPS. Port 443 on this host "
                          + ("answers, but it is a different origin and was not assessed; scan it separately."
                             if open443 else "is closed."))
                probe = f"TCP connect {self.host}:443 → {'open (not assessed)' if open443 else 'closed'}"
            return [self.finding(
                "HTTPS not available", "high", detail,
                "Without HTTPS all traffic, including credentials and session cookies, travels unencrypted and can be "
                "read or modified by anyone on the network path.",
                confidence="confirmed", location=self.root.url, evidence=self.evidence(self.root) + "\n" + probe)]
        if page.url.scheme != "https":
            hops = " → ".join(f"{st} {u}" for st, u in page.history)
            return [self.finding(
                "HTTPS redirects to plain HTTP", "medium",
                f"{self.tls_url} redirects to {page.url}",
                "The site downgrades visitors from HTTPS to unencrypted HTTP, so the encrypted endpoint provides no protection.",
                location=self.tls_url, evidence=self.evidence(page, f"redirect chain: {hops}" if hops else "",
                                                               request=f"GET {self.tls_url}"))]
        return []

    @passive
    async def _check_http_redirect(self) -> list[dict]:
        if self.target_url.scheme == "http":
            http_url = self.target_url
        elif self.tls_port == 443 and await self._port_open(80):
            # Only the default HTTPS port has a well-defined plain-HTTP counterpart (port 80); for
            # https://host:8443, port 80 is a different origin, often a different application.
            http_url = URL.build(scheme="http", host=self.host, path="/")
        else:
            return []  # plain HTTP not offered at all
        resp = await self.fetch(http_url)
        if resp is None or resp.url.scheme == "https":
            return []  # plain HTTP not served, or it ends on HTTPS (301/302/303/307/308 all followed)
        https = await self._https_page()
        if https is None or https.url.scheme != "https":
            return []  # already reported by _check_https
        hops = " → ".join(f"{s} {u}" for s, u in resp.history)
        return [self.finding(
            "HTTP does not redirect to HTTPS", "medium",
            f"{http_url} ends at {resp.url} with HTTP {resp.status}" + (f" (via {hops})" if hops else ""),
            "HTTPS is available but plain HTTP still serves the site, so users who type the bare domain or follow "
            "old links stay on an unencrypted connection.",
            location=http_url, evidence=self.evidence(resp, f"redirect chain: {hops}" if hops else "no redirect to https://",
                                                      request=f"GET {http_url}"))]

    @passive
    async def _check_hsts(self) -> list[dict]:
        page = await self._https_page()
        if page is None or page.url.scheme != "https":
            return []
        hsts = page.headers.get("Strict-Transport-Security")
        where = f"Response from {page.url}"
        common = {"location": page.url, "confidence": "confirmed",
                  "evidence": self.evidence(page, f"Strict-Transport-Security: {hsts[:200]}" if hsts
                                            else "(no Strict-Transport-Security header)")}
        if not hsts:
            return [self.finding(
                "Missing HSTS header", "medium", f"{where} has no Strict-Transport-Security header.",
                "Without HSTS, browsers may still try plain HTTP first, which allows SSL-stripping attacks.", **common)]
        m = re.search(r"max-age\s*=\s*\"?(\d+)", hsts, re.I)
        if not m:
            return [self.finding(
                "Invalid HSTS header", "medium", f"{where}: Strict-Transport-Security: {hsts[:120]}",
                "The HSTS header has no valid max-age directive, so browsers ignore it.", **common)]
        age = int(m.group(1))
        findings = []
        if age == 0:
            findings.append(self.finding(
                "HSTS disabled (max-age=0)", "medium", f"{where}: Strict-Transport-Security: {hsts[:120]}",
                "max-age=0 tells browsers to forget the HSTS policy, leaving users open to SSL stripping.", **common))
        elif age < HSTS_MIN_AGE:
            findings.append(self.finding(
                "Short HSTS max-age", "low", f"{where}: max-age={age} (≈{age / 86400:.1f} days; recommended ≥ 180 days)",
                "A short HSTS lifetime lets the protection lapse between visits.", **common))
        if age and not re.search(r"includeSubDomains", hsts, re.I):
            findings.append(self.finding(
                "HSTS without includeSubDomains", "info", f"{where}: Strict-Transport-Security: {hsts[:120]}",
                "Subdomains are not covered by the HSTS policy; consider includeSubDomains once all subdomains support HTTPS.",
                **common))
        return findings

    @passive
    async def _check_certificate(self) -> list[dict]:
        if await self._https_page() is None:
            return []
        where = f"{self.host}:{self.tls_port}"
        request = self._handshake_request(" with certificate verification")
        try:
            cert, summary = await asyncio.to_thread(self._tls_connect, ssl.create_default_context())
        except ssl.SSLCertVerificationError as exc:
            title = VERIFY_ERRORS.get(exc.verify_code, "Untrusted TLS certificate")
            return [self.finding(
                title, "high", f"{where}: certificate verification failed: {exc.verify_message} (X509 error {exc.verify_code})",
                "Browsers reject this certificate with a warning; users who click through cannot tell a "
                "man-in-the-middle from the real site.",
                confidence="confirmed", location=self.tls_url,
                evidence=f"{request}\n→ SSLCertVerificationError: {exc.verify_message} (X509 error {exc.verify_code})")]
        except OSError as exc:  # includes ssl.SSLError and timeouts
            return [self.finding(
                "TLS certificate could not be checked", "info", f"{where}: {type(exc).__name__}: {exc}",
                "The TLS handshake for certificate inspection did not complete, so trust and expiry were not assessed.",
                location=self.tls_url, evidence=f"{request}\n→ {type(exc).__name__}: {exc}")]
        if "notAfter" not in cert:
            return []
        days = int((ssl.cert_time_to_seconds(cert["notAfter"]) - time.time()) // 86400)
        if days >= EXPIRY_WARN_DAYS:
            return []
        subject = ", ".join(f"{k}={v}" for rdn in cert.get("subject", ()) for k, v in rdn)
        return [self.finding(
            "TLS certificate expires soon", "medium" if days <= 7 else "low",
            f"{where}: certificate expires {cert['notAfter']} ({days} days left)",
            "Once the certificate expires, browsers block the site with a security error; renew it before then.",
            confidence="confirmed", location=self.tls_url,
            evidence=f"{request}\n→ {summary}; subject {subject or '?'}; notAfter {cert['notAfter']}")]

    async def _check_legacy_tls(self) -> list[dict]:
        if await self._https_page() is None:
            return []
        findings = []
        for name, version in LEGACY_TLS:
            ctx = self._legacy_context(version)
            if ctx is None:
                findings.append(self.finding(
                    f"{name} support could not be tested", "info",
                    f"The scanner's local OpenSSL ({ssl.OPENSSL_VERSION}) refuses to offer {name}.",
                    f"Whether {self.host} still accepts {name} is unknown; test it with a client that supports legacy protocols."))
                continue
            try:
                _, summary = await asyncio.to_thread(self._tls_connect, ctx)
            except OSError:
                continue  # handshake refused: the server does not accept this version
            findings.append(self.finding(
                f"Legacy {name} accepted", "medium",
                f"{self.host}:{self.tls_port} completed a handshake limited to {name}.",
                f"{name} is deprecated (RFC 8996) and relies on weak constructions; disable it and keep TLS 1.2+.",
                confidence="confirmed", location=self.tls_url,
                evidence=f"{self._handshake_request(f' offering only {name}')}\n→ handshake completed: {summary}"))
        return findings

    @passive
    async def _check_mixed_content(self) -> list[dict]:
        pages = [p for p in scope_pages(self) if p.url.scheme == "https" and p.is_html]
        if not pages:
            page = await self._https_page()
            pages = [page] if page is not None and page.url.scheme == "https" and page.is_html else []
        active, forms = {}, {}  # resource / action → first page it was seen on
        for page in pages:
            doc = parse_html(page.text, tags=("script", "link", "iframe"))
            for tag, attrs in doc.tags:
                if tag == "link" and "stylesheet" not in attrs.get("rel", "").lower():
                    continue
                src = attrs.get("href" if tag == "link" else "src", "").strip()
                if src.lower().startswith("http://"):
                    active.setdefault(f"<{tag}> {src[:120]}", page.url)
            for f in doc.forms:  # password forms are A07's ("Password form posts to an http:// URL")
                if f.action.strip().lower().startswith("http://") and not f.has_password():
                    forms.setdefault(f.action[:120], page.url)
        findings = []
        if active:
            first = next(iter(active.values()))
            findings.append(self.finding(
                "Mixed content: resources loaded over HTTP", "medium",
                f"{len(active)} active resource(s) loaded over plain HTTP: " + "; ".join(list(active)[:5]),
                "Scripts, stylesheets and iframes fetched over HTTP can be modified in transit and run with the "
                "page's privileges; browsers block them, which also breaks the page.",
                confidence="confirmed", location=first))
        if forms:
            findings.append(self.finding(
                "Form submits to plain HTTP", "medium",
                "Form(s) posting to: " + "; ".join(f"{a} (on {p})" for a, p in list(forms.items())[:5]),
                "Data entered on the HTTPS page is sent unencrypted when the form is submitted.",
                confidence="confirmed", location=next(iter(forms.values()))))
        return findings
