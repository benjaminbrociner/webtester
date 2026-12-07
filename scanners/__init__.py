"""
OWASP 2025 Top 10 scanner registry.

Every scanner subclasses ``scanners.base.BaseScanner`` and is run as
``await Scanner(target).run_scan()``, which returns::

    {
        "category": "A01", "title": str, "error": bool, "message"?: str,
        "findings": [{"title", "severity", "detail", "explanation"}, ...],
        "summary": str,
        "risk_level": "CRITICAL" | "HIGH" | "MEDIUM" | "LOW" | "INFO",
        "stats": {"requests": int, "failed_requests": int},
    }

Each finding belongs to exactly one category (see the ownership notes in each
scanner's docstring) so the same issue is never reported by several scanners.
"""
from scanners.a01_broken_access_control import A01BrokenAccessControlScanner
from scanners.a02_security_misconfiguration import A02SecurityMisconfigurationScanner
from scanners.a03_supply_chain_failures import A03SoftwareSupplyChainFailuresScanner
from scanners.a04_cryptographic_failures import A04CryptographicFailuresScanner
from scanners.a05_injection import A05InjectionScanner
from scanners.a06_insecure_design import A06InsecureDesignScanner
from scanners.a07_authentication_failures import A07AuthenticationFailuresScanner
from scanners.a08_software_or_data_integrity_failures import A08DataIntegrityFailuresScanner
from scanners.a09_security_logging_and_alerting_failures import A09LoggingAlertingFailuresScanner
from scanners.a10_mishandling_of_exceptional_conditions import A10ExceptionalConditionsScanner

SCANNER_REGISTRY = {
    "A01": A01BrokenAccessControlScanner,
    "A02": A02SecurityMisconfigurationScanner,
    "A03": A03SoftwareSupplyChainFailuresScanner,
    "A04": A04CryptographicFailuresScanner,
    "A05": A05InjectionScanner,
    "A06": A06InsecureDesignScanner,
    "A07": A07AuthenticationFailuresScanner,
    "A08": A08DataIntegrityFailuresScanner,
    "A09": A09LoggingAlertingFailuresScanner,
    "A10": A10ExceptionalConditionsScanner,
}

# Human-readable metadata for the UI
OWASP_METADATA = {
    "A01": {"title": "Broken Access Control", "icon": "🔓",
            "description": "Exposed sensitive files (.env, .git, database dumps), admin pages reachable "
                           "without login, web-root path traversal and advertised write / TRACE methods."},
    "A02": {"title": "Security Misconfiguration", "icon": "⚙️",
            "description": "Missing security headers, version banners, cookie flags, directory listing "
                           "and exposed default or diagnostic pages."},
    "A03": {"title": "Software Supply Chain Failures", "icon": "🔗",
            "description": "Known-vulnerable front-end libraries, exposed dependency manifests and lock "
                           "files, and the third-party origins the site loads code from."},
    "A04": {"title": "Cryptographic Failures", "icon": "🔐",
            "description": "HTTPS availability and redirect, HSTS, certificate validity and expiry, "
                           "legacy TLS protocol support and mixed content."},
    "A05": {"title": "Injection", "icon": "💉",
            "description": "SQL injection, reflected XSS, OS command injection, template injection (SSTI), "
                           "NoSQL operator injection, CRLF/header injection; POST forms and XXE in the full profile."},
    "A06": {"title": "Insecure Design", "icon": "🏗️",
            "description": "Sensitive data in URLs, excessive data exposure from APIs, client-trusted hidden "
                           "fields, missing CSRF protection and secrets kept in browser storage."},
    "A07": {"title": "Authentication Failures", "icon": "🔑",
            "description": "Login form transport, credentials over GET, brute-force throttling (full "
                           "profile), password policy hints, session IDs in URLs and weak JWTs."},
    "A08": {"title": "Software or Data Integrity Failures", "icon": "🛡️",
            "description": "Subresource Integrity on third-party code, unpinned CDN assets, serialized "
                           "objects in cookies and parameters, and exposed CI/CD configuration."},
    "A09": {"title": "Security Logging and Alerting Failures", "icon": "📋",
            "description": "Externally visible signals only: CSP/NEL violation reporting, security.txt "
                           "incident contact, request tracing and whether obvious attacks are blocked."},
    "A10": {"title": "Mishandling of Exceptional Conditions", "icon": "⚠️",
            "description": "Feeds malformed input (bad JSON, wrong types, oversized and invalid encodings) "
                           "and checks for unhandled exceptions, stack traces and debug pages."},
}
