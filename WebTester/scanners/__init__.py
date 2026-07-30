"""
OWASP 2025 Top 10 Scanner Registry
===================================
Each scanner class implements a comprehensive, detailed analysis for its
respective OWASP category. All scanners follow a unified interface:

    async def run_scan(self) -> dict:
        Returns {
            "category": str,
            "title": str,
            "findings": [ ... ],
            "summary": str,
            "risk_level": str  # CRITICAL | HIGH | MEDIUM | LOW | INFO
        }

Author: Principal Cybersecurity Expert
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
# ──────────────────────────────────────────────────────────────
# Placeholder scanner classes – each will be replaced with full implementations
# ──────────────────────────────────────────────────────────────

#class A01BrokenAccessControlScanner:
#    """A01:2025 - Broken Access Control"""
#    def __init__(self, target): self.target = target
#    async def run_scan(self): return {"category":"A01","title":"Broken Access Control","findings":[],"summary":"Scanner implementation pending — will be built next.","risk_level":"INFO"}

#class A02SecurityMisconfigurationScanner:
#    """A02:2025 - Security Misconfiguration"""
#    def __init__(self, target): self.target = target
#    async def run_scan(self): return {"category":"A02","title":"Security Misconfiguration","findings":[],"summary":"Scanner implementation pending — will be built next.","risk_level":"INFO"}

#class A03SoftwareSupplyChainFailuresScanner:
#    """A03:2025 - Software Supply Chain Failures"""
#    def __init__(self, target): self.target = target
#    async def run_scan(self): return {"category":"A03","title":"Software Supply Chain Failures","findings":[],"summary":"Scanner implementation pending — will be built next.","risk_level":"INFO"}

#class A04CryptographicFailuresScanner:
#    """A04:2025 - Cryptographic Failures"""
#    def __init__(self, target): self.target = target
#    async def run_scan(self): return {"category":"A04","title":"Cryptographic Failures","findings":[],"summary":"Scanner implementation pending — will be built next.","risk_level":"INFO"}

#class A05InjectionScanner:
#    """A05:2025 - Injection"""
#    def __init__(self, target): self.target = target
#    async def run_scan(self): return {"category":"A05","title":"Injection","findings":[],"summary":"Scanner implementation pending — will be built next.","risk_level":"INFO"}

#class A06InsecureDesignScanner:
#    """A06:2025 - Insecure Design"""
#    def __init__(self, target): self.target = target
#    async def run_scan(self): return {"category":"A06","title":"Insecure Design","findings":[],"summary":"Scanner implementation pending — will be built next.","risk_level":"INFO"}

#class A07AuthenticationFailuresScanner:
#    """A07:2025 - Authentication Failures"""
#    def __init__(self, target): self.target = target
#    async def run_scan(self): return {"category":"A07","title":"Authentication Failures","findings":[],"summary":"Scanner implementation pending — will be built next.","risk_level":"INFO"}

#class A08DataIntegrityFailuresScanner:
#    """A08:2025 - Software or Data Integrity Failures"""
#    def __init__(self, target): self.target = target
#    async def run_scan(self): return {"category":"A08","title":"Software or Data Integrity Failures","findings":[],"summary":"Scanner implementation pending — will be built next.","risk_level":"INFO"}

#class A09LoggingAlertingFailuresScanner:
#    """A09:2025 - Security Logging and Alerting Failures"""
#    def __init__(self, target): self.target = target
#    async def run_scan(self): return {"category":"A09","title":"Security Logging and Alerting Failures","findings":[],"summary":"Scanner implementation pending — will be built next.","risk_level":"INFO"}

#class A10ExceptionalConditionsScanner:
#    """A10:2025 - Mishandling of Exceptional Conditions"""
#    def __init__(self, target): self.target = target
#    async def run_scan(self): return {"category":"A10","title":"Mishandling of Exceptional Conditions","findings":[],"summary":"Scanner implementation pending — will be built next.","risk_level":"INFO"}


# ──────────────────────────────────────────────────────────────
# Registry  – maps OWASP ID → scanner class
# ──────────────────────────────────────────────────────────────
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
    "A01": {"title":"Broken Access Control",
            "icon":"🔓",
            "description":"Tests whether applications properly enforce access restrictions on user actions including path traversal, privilege escalation, IDOR, and unauthorized resource exposure."},
    "A02": {"title":"Security Misconfiguration",
            "icon":"⚙️",
            "description":"Identifies insecure configurations across the application stack including missing security headers, verbose errors, default credentials, and improper TLS settings."},
    "A03": {"title":"Software Supply Chain Failures",
            "icon":"🔗",
            "description":"Analyzes dependencies, third-party components, and build processes for known vulnerabilities, unsigned packages, outdated libraries, and supply chain attack vectors."},
    "A04": {"title":"Cryptographic Failures",
            "icon":"🔐",
            "description":"Evaluates cryptographic strength including TLS versions, cipher suites, certificate validity, weak algorithms, missing HSTS, and data protection in transit."},
    "A05": {"title":"Injection",
            "icon":"💉",
            "description":"Tests for SQL Injection (SQLi), Cross-Site Scripting (XSS), Command Injection, LDAP Injection, XXE, and Server-Side Template Injection (SSTI)."},
    "A06": {"title":"Insecure Design",
            "icon":"🏗️",
            "description":"Assesses application design patterns for security flaws including missing security controls, inadequate threat modeling, insecure API designs, and missing input validation."},
    "A07": {"title":"Authentication Failures",
            "icon":"🔑",
            "description":"Examines authentication mechanisms for weaknesses including session management, password policies, MFA support, credential exposure, brute-force resistance, and token security."},
    "A08": {"title":"Software or Data Integrity Failures",
            "icon":"🛡️",
            "description":"Verifies integrity protection mechanisms including code signing, update validation, checksum verification, anti-tampering controls, and secure deserialization."},
    "A09": {"title":"Security Logging and Alerting Failures",
            "icon":"📋",
            "description":"Evaluates logging infrastructure for completeness, real-time alerting capabilities, log integrity protection, audit trail coverage, and security event correlation."},
    "A10":{"title":"Mishandling of Exceptional Conditions",
           "icon":"⚠️",
           "description":"Tests how the application handles errors including verbose error messages, information disclosure, unhandled exceptions, resource exhaustion, and graceful degradation."},
}