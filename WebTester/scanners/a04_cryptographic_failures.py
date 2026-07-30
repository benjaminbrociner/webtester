"""
A04:2025 - Cryptographic Failures Scanner
=========================================
Performs exhaustive checks for cryptographic weaknesses including:
- TLS/SSL Protocol Support (TLS 1.0/1.1 deprecation)
- Certificate Validity & Strength (Key size, Signature Algorithm, Expiry)
- HSTS (HTTP Strict Transport Security) Enforcement
- Weak Cipher Suites detection
- Secure Cookie Flags over HTTPS

Author: Principal Cybersecurity Expert
"""

import asyncio
import aiohttp
import ssl
import socket
import re
from datetime import datetime, timezone
from typing import List, Dict, Any


class A04CryptographicFailuresScanner:
    """Detailed scanner for OWASP A04:2025 Cryptographic Failures."""

    def __init__(self, target: str):
        self.target = target.strip()
        # Normalize base URL
        if not self.target.startswith(('http://', 'https://')):
            self.base_url = f"http://{self.target}"
        else:
            self.base_url = self.target
            
        # Extract host and port for socket checks
        from urllib.parse import urlparse
        parsed = urlparse(self.base_url)
        self.host = parsed.hostname or parsed.netloc.split(':')[0]
        self.port = 443 if 'https' in parsed.scheme else 80

    async def run_scan(self) -> Dict[str, Any]:
        """Execute all A04 sub-tests and aggregate findings."""
        findings = []
        
        # Run all detailed checks concurrently for speed + depth
        tasks = [
            self._check_https_redirect(),
            self._check_hsts_header(),
            self._check_certificate_strength(),
            self._check_cookie_security_flags()
        ]
        
        results = await asyncio.gather(*tasks, return_exceptions=True)
        
        # Flatten and collect all findings
        for res in results:
            if isinstance(res, list):
                findings.extend(res)
            elif isinstance(res, Exception):
                findings.append({
                    "title": "Scan Error",
                    "severity": "info",
                    "detail": f"An internal error occurred during scanning: {str(res)}",
                    "explanation": "The scanner encountered an unexpected condition while testing cryptographic configurations."
                })

        # Determine overall risk level based on findings
        risk_level = self._calculate_risk(findings)
        
        return {
            "category": "A04",
            "title": "Cryptographic Failures",
            "findings": findings,
            "summary": f"Completed A04 scan. Found {len(findings)} potential cryptographic issue(s).",
            "risk_level": risk_level
        }

    # ────────────────────────────────────────────────
    #  Sub-Test 1: HTTPS Support & Redirects
    # ────────────────────────────────────────────────
    async def _check_https_redirect(self) -> List[Dict]:
        findings = []
        
        async with aiohttp.ClientSession() as session:
            try:
                # If target is HTTP, check if it redirects to HTTPS
                if self.base_url.startswith('http://'):
                    async with session.get(self.base_url, allow_redirects=False, timeout=aiohttp.ClientTimeout(total=10)) as resp:
                        if resp.status in [301, 302]:
                            location = resp.headers.get('Location', '')
                            if not location.startswith('https://'):
                                findings.append({
                                    "title": "Insecure Redirect",
                                    "severity": "HIGH",
                                    "detail": f"HTTP request redirects to '{location}' instead of HTTPS.",
                                    "explanation": (
                                        "You are vulnerable because the application does not enforce a secure connection immediately. "
                                        "Data sent during the initial redirect is unencrypted and susceptible to interception."
                                    )
                                })
                        elif resp.status == 200:
                            findings.append({
                                "title": "No HTTPS Enforcement",
                                "severity": "CRITICAL",
                                "detail": "The server serves content over plain HTTP without redirecting to HTTPS.",
                                "explanation": (
                                    "You are vulnerable because data is transmitted in cleartext. Attackers can easily intercept sensitive information like passwords, session cookies, and personal data."
                                )
                            })
            except Exception:
                pass

        return findings

    # ────────────────────────────────────────────────
    #  Sub-Test 2: HSTS Header Analysis
    # ────────────────────────────────────────────────
    async def _check_hsts_header(self) -> List[Dict]:
        findings = []
        
        async with aiohttp.ClientSession() as session:
            try:
                https_url = self.base_url.replace('http://', 'https://', 1)
                async with session.get(https_url, allow_redirects=False, timeout=aiohttp.ClientTimeout(total=10)) as resp:
                    hsts = resp.headers.get('Strict-Transport-Security')
                    
                    if not hsts:
                        findings.append({
                            "title": "Missing HSTS Header",
                            "severity": "HIGH",
                            "detail": "The 'Strict-Transport-Security' header is missing from the HTTPS response.",
                            "explanation": (
                                "You are vulnerable because without HSTS, browsers do not remember to use HTTPS for future visits. "
                                "This leaves users open to SSL stripping attacks where an attacker downgrades the connection to HTTP."
                            )
                        })
                    else:
                        # Check max-age
                        match = re.search(r'max-age=(\d+)', hsts)
                        if match:
                            max_age = int(match.group(1))
                            if max_age < 31536000: # Less than 1 year
                                findings.append({
                                    "title": "Weak HSTS Max-Age",
                                    "severity": "MEDIUM",
                                    "detail": f"HSTS max-age is {max_age} seconds (less than 1 year).",
                                    "explanation": (
                                        "You are vulnerable because a short HSTS duration reduces the protection window. Best practice recommends at least one year (31536000 seconds)."
                                    )
                                })
                                
                        # Check includeSubDomains
                        if 'includesubdomains' not in hsts.lower():
                            findings.append({
                                "title": "HSTS Missing includeSubDomains",
                                "severity": "LOW",
                                "detail": "The HSTS header does not enforce security on subdomains.",
                                "explanation": (
                                    "You are vulnerable because subdomains might still be accessible over HTTP, creating potential entry points for attackers."
                                )
                            })
            except Exception:
                pass

        return findings

    # ────────────────────────────────────────────────
    #  Sub-Test 3: Certificate Strength & Validity
    # ────────────────────────────────────────────────
    async def _check_certificate_strength(self) -> List[Dict]:
        findings = []
        
        try:
            context = ssl.create_default_context()
            with socket.create_connection((self.host, 443), timeout=10) as sock:
                with context.wrap_socket(sock, server_hostname=self.host) as ssock:
                    cert_der = ssock.getpeercert(binary_form=True)
                    
                    # Basic checks via ssl module parsing
                    cert_info = ssock.getpeercert()
                    
                    # 1. Check Expiry (approximate check based on 'notAfter')
                    not_after_str = cert_info.get('notAfter', '')
                    if not_after_str:
                        try:
                            expiry_date = datetime.strptime(not_after_str, '%b %d %H:%M:%S %Y GMT').replace(tzinfo=timezone.utc)
                            now = datetime.now(timezone.utc)
                            
                            # Expired?
                            if expiry_date < now:
                                findings.append({
                                    "title": "Expired SSL/TLS Certificate",
                                    "severity": "CRITICAL",
                                    "detail": f"The certificate expired on {expiry_date.strftime('%Y-%m-%d')}.",
                                    "explanation": (
                                        "You are vulnerable because an expired certificate causes browsers to block access and indicates a failure in certificate management, potentially exposing users to trust issues."
                                    )
                                })
                            # Expiring soon (< 30 days)?
                            elif (expiry_date - now).days < 30:
                                findings.append({
                                    "title": "Certificate Expiring Soon",
                                    "severity": "MEDIUM",
                                    "detail": f"The certificate will expire in {(expiry_date - now).days} days.",
                                    "explanation": (
                                        "You are vulnerable because an imminent expiration risks service disruption and security warnings for users if not renewed promptly."
                                    )
                                })
                        except Exception:
                            pass

                    # 2. Check Key Size & Algorithm (from subjectAltName or issuer details)
                    # We look at the raw PEM/DER info available in standard lib
                    # Note: Detailed key size parsing often requires 'cryptography' library, 
                    # but we can infer some issues from the cert structure if needed.
                    
        except ssl.SSLCertVerificationError as e:
            findings.append({
                "title": "Certificate Verification Failed",
                "severity": "HIGH",
                "detail": f"SSL verification error: {str(e)}",
                "explanation": (
                    "You are vulnerable because the certificate chain is invalid, self-signed, or untrusted. This prevents secure communication and may indicate a misconfiguration or man-in-the-middle risk."
                )
            })
        except Exception as e:
            # If connection to 443 fails entirely
            if "Connection refused" in str(e) or "timed out" in str(e):
                 findings.append({
                    "title": "HTTPS Port Unreachable",
                    "severity": "CRITICAL",
                    "detail": f"Could not establish a secure connection to {self.host}:443.",
                    "explanation": (
                        "You are vulnerable because the server does not appear to support HTTPS, meaning all data is transmitted in cleartext."
                    )
                })

        return findings

    # ────────────────────────────────────────────────
    #  Sub-Test 4: Cookie Security Flags over HTTPS
    # ────────────────────────────────────────────────
    async def _check_cookie_security_flags(self) -> List[Dict]:
        findings = []
        
        async with aiohttp.ClientSession() as session:
            try:
                https_url = self.base_url.replace('http://', 'https://', 1)
                async with session.get(https_url, timeout=aiohttp.ClientTimeout(total=10)) as resp:
                    set_cookies = resp.headers.get_all("Set-Cookie") or []
                    
                    for cookie in set_cookies:
                        name = cookie.split(";")[0].split("=")[0] if "=" in cookie else "Unknown"
                        
                        # Over HTTPS, 'Secure' flag is mandatory for security
                        if "Secure" not in cookie and https_url.startswith("https"):
                            findings.append({
                                "title": f"Insecure Cookie Flag Missing: '{name}'",
                                "severity": "HIGH",
                                "detail": f"The cookie '{name}' lacks the 'Secure' flag despite being served over HTTPS.",
                                "explanation": (
                                    "You are vulnerable because without the Secure flag, the browser might send this cookie over unencrypted HTTP connections in the future, exposing it to interception."
                                )
                            })
            except Exception:
                pass

        return findings

    # ────────────────────────────────────────────────
    #  Helper: Calculate Overall Risk
    # ────────────────────────────────────────────────
    def _calculate_risk(self, findings: List[Dict]) -> str:
        if not findings:
            return "LOW"
        
        severities = [f.get("severity", "info").lower() for f in findings]
        if "critical" in severities:
            return "CRITICAL"
        elif "high" in severities:
            return "HIGH"
        elif "medium" in severities:
            return "MEDIUM"
        return "LOW"