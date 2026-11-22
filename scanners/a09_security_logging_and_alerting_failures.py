"""
A09:2025 - Security Logging & Alerting Failures
===============================================
Server-side logging and alerting cannot be observed from outside, so this scanner only
reports externally visible signals: CSP violation reporting, Reporting-Endpoints /
Report-To / NEL headers, an RFC 9116 security.txt, request-correlation headers, and
whether a few blatantly suspicious (but harmless) requests are filtered. Error pages,
stack traces and version banners belong to A02/A10, and a missing CSP is A02's (A09 only
asks whether an existing CSP reports violations).
"""

from __future__ import annotations

import asyncio
import re
from datetime import datetime, timezone

from scanners.base import BaseScanner, Response, passive

CSP_REPORTING = re.compile(r"(?:^|;)\s*(report-uri|report-to)\s+([^;]+)", re.I)
REPORTING_HEADERS = ("Reporting-Endpoints", "Report-To", "NEL")
CORRELATION_HEADERS = ("X-Request-ID", "X-Correlation-ID", "Request-Id", "X-Trace-Id", "Traceparent",
                       "X-Amzn-Trace-Id", "X-Amz-Request-Id", "X-Cloud-Trace-Context", "CF-Ray")
SECURITY_TXT_PATHS = ("/.well-known/security.txt", "/security.txt")

# Classic WAF smoke-test requests: they look like attacks but are inert (read-only GETs to the
# target page, no third-party hosts, nothing executable on the server).
SUSPICIOUS_REQUESTS = (
    ("scanner User-Agent", {"headers": {"User-Agent": "sqlmap/1.8 (wt-waf-test)"}}),
    ("path traversal string", {"params": {"file": "../../../../etc/passwd"}}),
    ("script tag in parameter", {"params": {"q": "<script>alert('wt-waf-test')</script>"}}),
)


class A09LoggingAlertingFailuresScanner(BaseScanner):
    category = "A09"
    title = "Security Logging & Alerting Failures"
    reference = "https://owasp.org/Top10/2025/A09_2025-Security_Logging_and_Alerting_Failures/"

    def checks(self):
        return [self._check_reporting, self._check_security_txt, self._check_correlation_ids,
                self._check_attack_filtering]

    def result(self, findings: list[dict], error: str | None = None, duration: float = 0.0) -> dict:
        res = super().result(findings, error, duration)
        if not error:
            res["summary"] += (" Server-side logging and alerting cannot be observed from outside; "
                               "only externally visible signals were checked.")
        return res

    @passive
    async def _check_reporting(self) -> list[dict]:
        h = self.root.headers
        loc = self.root.url
        findings = []
        csp_names = ("Content-Security-Policy", "Content-Security-Policy-Report-Only")
        csp_hits = [(name, m) for name in csp_names for m in CSP_REPORTING.finditer(h.get(name, ""))]
        has_csp = any(n in h for n in csp_names)
        if not self.root.is_html:
            pass  # CSP reporting only matters for documents; an API/JSON root says nothing about it
        elif not has_csp:
            findings.append(self.finding(
                "No CSP violation reporting", "info",
                f"{self.root.url} sets no Content-Security-Policy, so there is nothing to report violations "
                "(the missing CSP itself is reported under A02).",
                "With a CSP that has a report-to/report-uri directive, blocked script injections become visible to "
                "the site operator.",
                cwe=778, confidence="confirmed", location=loc,
                evidence=self.evidence(self.root, "no Content-Security-Policy header"),
                remediation="When adding a CSP, include a report-to directive (with a Reporting-Endpoints header) "
                            "and monitor the reports."))
        elif csp_hits:
            findings.append(self.finding(
                "CSP violation reporting configured", "info",
                "; ".join(f"{name}: {m.group(1)} {m.group(2).strip()[:80]}" for name, m in csp_hits),
                "Browsers report blocked scripts and other CSP violations, which can reveal injection attempts.",
                confidence="confirmed", location=loc,
                evidence=self.evidence(self.root, "; ".join(f"{n}: …{m.group(0).strip()}" for n, m in csp_hits)),
                remediation="Make sure the reporting endpoint is monitored and alerts on unusual violation volumes."))
        else:
            findings.append(self.finding(
                "No CSP violation reporting", "low",
                f"{self.root.url}: no report-uri or report-to directive in the Content-Security-Policy.",
                "Without CSP reporting, script-injection attempts blocked in visitors' browsers go unnoticed by the site operator.",
                cwe=778, confidence="confirmed", location=loc,
                evidence=self.evidence(self.root, "; ".join(f"{n}: {h[n][:200]}" for n in csp_names if n in h)),
                remediation="Add a report-to directive (with a Reporting-Endpoints header) or report-uri to the CSP "
                            "and feed the reports into your monitoring."))
        present = [f"{name}: {h[name][:100]}" for name in REPORTING_HEADERS if name in h]
        if present:
            findings.append(self.finding(
                "Browser reporting endpoints configured", "info", "; ".join(present),
                "The Reporting API / Network Error Logging lets the operator receive browser-side security and network error reports.",
                confidence="confirmed", location=loc, evidence=self.evidence(self.root, "; ".join(present)),
                remediation="Make sure the reports are collected and reviewed."))
        else:
            findings.append(self.finding(
                "No Reporting API or NEL headers", "info",
                f"{self.root.url} sends none of: {', '.join(REPORTING_HEADERS)}.",
                "These optional headers deliver browser-side security and network error reports to the operator.",
                cwe=778, confidence="confirmed", location=loc, evidence=self.evidence(self.root),
                remediation="Optionally send Reporting-Endpoints (and NEL) headers pointing to a collector you monitor."))
        return findings

    @passive  # RFC 9116 well-known URI, fetched like robots.txt / sitemap.xml
    async def _check_security_txt(self) -> list[dict]:
        last = None
        for path in SECURITY_TXT_PATHS:
            resp = last = await self.fetch(path)
            if self.page_exists(resp) and not resp.is_html and re.search(r"^\s*Contact\s*:", resp.text, re.I | re.M):
                return self._validate_security_txt(resp)
        return [self.finding(
            "No security.txt", "low",
            f"{self.base_url}/.well-known/security.txt is missing (or not a plain-text file with a Contact field).",
            "RFC 9116 security.txt tells researchers how to report vulnerabilities; without it, reports may never reach you.",
            cwe=1059, confidence="confirmed", location=f"{self.base_url}/.well-known/security.txt",
            evidence=self.evidence(last), remediation="Publish /.well-known/security.txt with at least Contact and "
                                                      "Expires fields (see securitytxt.org).")]

    def _validate_security_txt(self, resp: Response) -> list[dict]:
        contacts = re.findall(r"^\s*Contact\s*:\s*(\S+)", resp.text, re.I | re.M)
        expires = re.findall(r"^\s*Expires\s*:\s*(\S+)", resp.text, re.I | re.M)
        problems = []
        if not expires:
            problems.append("no Expires field (required by RFC 9116)")
        else:
            try:
                when = datetime.fromisoformat(re.sub(r"[Zz]$", "+00:00", expires[0]))
            except ValueError:
                problems.append(f"unparseable Expires value {expires[0][:40]!r}")
            else:
                if when.tzinfo is None:
                    when = when.replace(tzinfo=timezone.utc)
                if when <= datetime.now(timezone.utc):
                    problems.append(f"expired on {expires[0][:40]}")
        if resp.url.path != "/.well-known/security.txt":
            problems.append("served only at the legacy /security.txt location")
        if problems:
            return [self.finding(
                "security.txt is invalid or outdated", "low", f"{resp.url}: " + "; ".join(problems),
                "Researchers and tools may ignore an expired or malformed security.txt (RFC 9116).",
                cwe=1059, confidence="confirmed", location=resp.url, evidence=self.evidence(resp, resp.text[:200]),
                remediation="Serve it at /.well-known/security.txt with a future Expires date (ISO 8601) and "
                            "renew it before it expires.")]
        return [self.finding(
            "security.txt present", "info", f"{resp.url}: Contact {', '.join(contacts[:3])[:120]}; Expires {expires[0][:40]}",
            "A valid RFC 9116 security.txt gives researchers a reporting channel.",
            confidence="confirmed", location=resp.url, evidence=self.evidence(resp, resp.text[:200]),
            remediation="Renew the Expires date before it passes.")]

    @passive
    async def _check_correlation_ids(self) -> list[dict]:
        present = [f"{name}: {self.root.headers[name][:60]}" for name in CORRELATION_HEADERS if name in self.root.headers]
        if not present:
            return []
        return [self.finding(
            "Request-correlation header present", "info", "; ".join(present),
            "A per-request ID suggests requests are traced server-side, which helps correlate logs during incident response.",
            confidence="confirmed", location=self.root.url, evidence=self.evidence(self.root, "; ".join(present)),
            remediation="Log the ID with every request and error so incidents can be traced end to end.")]

    async def _check_attack_filtering(self) -> list[dict]:
        if self.root.status >= 400:
            return []  # no clean baseline to compare against
        responses = await asyncio.gather(*(self.fetch(self.root.url, use_cache=False, **kw)
                                           for _, kw in SUSPICIOUS_REQUESTS))
        results = [(label, r.status if r else None) for (label, _), r in zip(SUSPICIOUS_REQUESTS, responses)]
        transcript = "\n".join(f"{label}: GET {r.url if r else self.root.url} → "
                               + (f"HTTP {r.status}" if r else "no response")
                               for (label, _), r in zip(SUSPICIOUS_REQUESTS, responses))
        blocked = [f"{label} → {'connection dropped' if s is None else f'HTTP {s}'}"
                   for label, s in results if s is None or s >= 400]
        if blocked:
            return [self.finding(
                "Suspicious requests are filtered", "info",
                f"Baseline {self.root.url} → HTTP {self.root.status}; " + "; ".join(blocked),
                "Obvious attack patterns are rejected, indicating a WAF or application-level filtering that can also feed alerting.",
                confidence="firm", location=self.root.url, evidence=transcript,
                remediation="Make sure blocked requests are logged and raise alerts when they spike.")]
        return [self.finding(
            "No evidence of active request filtering", "low",
            f"Baseline {self.root.url} → HTTP {self.root.status}; "
            + "; ".join(f"{label} → HTTP {s}" for label, s in results),
            "Blatant attack patterns were answered like normal traffic. That does not prove attacks go unlogged, but "
            "there is no sign of a WAF or filtering that would block or flag them.",
            cwe=778, confidence="tentative", location=self.root.url, evidence=transcript,
            remediation="Log and alert on obvious attack patterns (scanner user agents, traversal and script payloads), "
                        "e.g. with a WAF or application-level detection feeding your SIEM.")]
