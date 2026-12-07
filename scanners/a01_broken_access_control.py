"""
A01:2025 - Broken Access Control
================================
Checks for parent-directory traversal at the web root, publicly readable
sensitive files (.env, .git, database dumps, config), administrative pages
served without authentication, and the HTTP methods the server exposes.

Every path-based finding requires a page that really exists (not the site's
catch-all / not-found page) AND content that matches the file type.
Left to other categories: server-status & debug pages (A02), CI/CD files (A08).
"""

import re

from scanners.base import BaseScanner, parse_html

# Root-level traversal probes, sent byte-for-byte (raw=True) so the client doesn't collapse them.
TRAVERSAL_PROBES = [("../", "dot-dot-slash"), ("..%2f", "URL-encoded"), ("..\\", "backslash"), ("%2e%2e/", "encoded dots")]
TRAVERSAL_EVIDENCE = re.compile(r"<title>\s*Index of /|root:x:0:0:|\[boot loader\]|; for 16-bit app support")

DUMP = re.compile(r"CREATE TABLE|INSERT INTO|-- MySQL dump|PostgreSQL database dump", re.I)
# (path, label, severity, content signature)
SENSITIVE_FILES = [
    (".env", "Environment Variables File", "critical", re.compile(r"^[A-Z][A-Z0-9_]*=\S", re.M)),
    (".git/config", "Git Repository Config", "critical", re.compile(r"^\[core\]", re.M)),
    ("backup.sql", "Database Backup", "critical", DUMP),
    ("database.sql", "Database Backup", "critical", DUMP),
    ("wp-config.php", "WordPress Configuration Source", "critical", re.compile(r"define\(\s*['\"]DB_PASSWORD")),
    ("config.json", "Application Configuration", "high",
     re.compile(r'^\s*\{[\s\S]*"(password|secret|api_?key|token|database)"', re.I)),
]

ADMIN_PATHS = ["/admin", "/administrator", "/wp-admin/", "/dashboard", "/api/admin", "/manager/html"]
ADMIN_CONTENT = re.compile(r"\b(admin(istration)?|dashboard|manage users|user management|control panel)\b", re.I)


class A01BrokenAccessControlScanner(BaseScanner):
    category = "A01"
    title = "Broken Access Control"
    reference = "https://owasp.org/Top10/2025/A01_2025-Broken_Access_Control/"
    finding_defaults = {
        "Path Traversal": (22, "Normalise paths and reject '..' sequences before touching the file system; serve files from an allowlist."),
        "Exposed Sensitive File": (538, "Remove the file from the web root or deny access to it in the web server configuration, then rotate any secrets it contained."),
        "Admin Page Reachable": (284, "Require authentication and an admin role on every administrative route, enforced server-side."),
        "Write Methods Advertised": (650, "Disable PUT/DELETE/PATCH where they are not needed, or require authentication for them."),
        "HTTP TRACE Method Enabled": (693, "Disable TRACE in the web server (e.g. TraceEnable off)."),
    }

    def checks(self):
        return [self._check_path_traversal, self._check_sensitive_files, self._check_admin_pages, self._check_http_methods]

    async def _check_path_traversal(self):
        findings = []
        for probe, label in TRAVERSAL_PROBES:
            r = await self.fetch(f"/{probe}", raw=True, allow_redirects=False)
            if not self.page_exists(r):
                continue
            m = TRAVERSAL_EVIDENCE.search(r.text)
            if m and not TRAVERSAL_EVIDENCE.search(self.root.text):
                url = f"{self.base_url}/{probe}"
                findings.append(self.finding(
                    f"Path Traversal at Web Root ({label})", "high",
                    f"GET {url} returned {r.status} containing '{m.group(0)}'.",
                    "The server resolves parent-directory sequences, exposing content outside the web root.",
                    location=url,
                    evidence=self.evidence(r, m.group(0), request=f"GET {url}")))
        return findings

    async def _check_sensitive_files(self):
        findings = []
        for path, label, severity, signature in SENSITIVE_FILES:
            r = await self.fetch(f"/{path}")
            if self.page_exists(r) and not r.is_html and signature.search(r.text):
                findings.append(self.finding(
                    f"Exposed Sensitive File: {label}", severity,
                    f"{r.url} is publicly readable ({len(r.text)} bytes; content matches a {label.lower()}).",
                    "This file can contain credentials, API keys or internal hostnames; block it at the web server.",
                    location=r.url,
                    # only the length is shown: the file's content is the secret
                    evidence=self.evidence(r, f"({len(r.text)} bytes, matches the {label.lower()} format)")))
        return findings

    async def _check_admin_pages(self):
        findings = []
        for path in ADMIN_PATHS:
            r = await self.fetch(path, allow_redirects=False)
            if not self.page_exists(r) or r.text == self.root.text:
                continue
            if any(f.has_password() for f in parse_html(r.text, tags=()).forms) or not ADMIN_CONTENT.search(r.text):
                continue  # a login page (or an unrelated page) is not a finding
            findings.append(self.finding(
                f"Admin Page Reachable Without Login: {path}", "high",
                f"{r.url} returned {r.status} with administrative content and no login form.",
                "Administrative functions appear to be served without authentication; verify manually.",
                location=r.url,
                evidence=self.evidence(r, ADMIN_CONTENT.search(r.text).group(0))))
        return findings

    async def _check_http_methods(self):
        """Read-only: OPTIONS shows advertised methods, TRACE is confirmed by its echo. Never sends PUT/DELETE."""
        findings = []
        r = await self.fetch("/", method="OPTIONS", allow_redirects=False)
        if r is not None and 200 <= r.status < 300:
            allow = r.headers.get("Allow", "")
            if {m.strip().upper() for m in allow.split(",")} & {"PUT", "DELETE", "PATCH"}:
                findings.append(self.finding(
                    "Write Methods Advertised on Root", "low", f"OPTIONS / returned Allow: {allow}",
                    "Confirm these methods require authentication; they were not exercised by this scan.",
                    location=r.url, evidence=self.evidence(r, f"Allow: {allow[:200]}")))
        r = await self.fetch("/", method="TRACE", allow_redirects=False)
        if r is not None and 200 <= r.status < 300 and r.text.upper().startswith("TRACE "):
            findings.append(self.finding(
                "HTTP TRACE Method Enabled", "low", f"TRACE / returned {r.status} and echoed the request.",
                "TRACE echoes request headers back; disable it on the web server.",
                location=r.url, evidence=self.evidence(r, r.text.split("\n", 1)[0][:120])))
        return findings
