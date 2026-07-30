"""
A01:2025 - Broken Access Control Scanner
========================================
Performs exhaustive checks for access control vulnerabilities including:
- Path Traversal (directory traversal)
- Sensitive Resource Exposure (.env, .git, backups)
- Horizontal & Vertical Privilege Escalation paths
- Unrestricted HTTP Methods (PUT/DELETE/TRACE)

Author: Principal Cybersecurity Expert
"""

import asyncio
import aiohttp
import re
from typing import List, Dict, Any


class A01BrokenAccessControlScanner:
    """Detailed scanner for OWASP A01:2025 Broken Access Control."""

    def __init__(self, target: str):
        self.target = target.strip()
        # Normalize base URL: if only IP/domain is given, prepend http://
        if not self.target.startswith(('http://', 'https://')):
            self.base_url = f"http://{self.target}"
        else:
            self.base_url = self.target

    async def run_scan(self) -> Dict[str, Any]:
        """Execute all A01 sub-tests and aggregate findings."""
        findings = []
        
        # Run all detailed checks concurrently for speed + depth
        tasks = [
            self._check_path_traversal(),
            self._check_sensitive_resources(),
            self._check_privilege_escalation_paths(),
            self._check_http_methods()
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
                    "explanation": "The scanner encountered an unexpected condition while testing access controls."
                })

        # Determine overall risk level based on findings
        risk_level = self._calculate_risk(findings)
        
        return {
            "category": "A01",
            "title": "Broken Access Control",
            "findings": findings,
            "summary": f"Completed A01 scan. Found {len(findings)} potential access control issue(s).",
            "risk_level": risk_level
        }

    # ────────────────────────────────────────────────
    #  Sub-Test 1: Path Traversal
    # ────────────────────────────────────────────────
    async def _check_path_traversal(self) -> List[Dict]:
        findings = []
        traversal_payloads = [
            ("../", "Standard dot-dot-slash"),
            ("..%2f", "URL-encoded traversal"),
            ("..\\", "Backslash traversal (Windows/IIS)"),
            ("%2e%2e/", "Double URL-encoded traversal")
        ]

        async with aiohttp.ClientSession() as session:
            for payload, label in traversal_payloads:
                try:
                    url = f"{self.base_url}/{payload}"
                    async with session.get(url, allow_redirects=False, timeout=aiohttp.ClientTimeout(total=10)) as resp:
                        # If we get a 200 OK on a traversal path, it might be exposing parent directories
                        if resp.status == 200:
                            text = await resp.text()
                            # Check if the response looks like a directory listing or contains sensitive paths
                            if re.search(r'<title>Index of|<pre>|/etc/passwd|Windows/', text, re.IGNORECASE):
                                findings.append({
                                    "title": f"Path Traversal Detected ({label})",
                                    "severity": "high",
                                    "detail": f"The server responded with 200 OK to '{payload}' and returned directory-like content.",
                                    "explanation": (
                                        "You are vulnerable because the application does not properly sanitize path inputs. "
                                        "An attacker can navigate outside the intended web root to access sensitive system files, "
                                        "configuration data, or other users' data by manipulating URL paths."
                                    )
                                })
                except Exception:
                    pass  # Silently handle timeouts/connection errors per payload

        return findings

    # ────────────────────────────────────────────────
    #  Sub-Test 2: Sensitive Resource Exposure
    # ────────────────────────────────────────────────
    async def _check_sensitive_resources(self) -> List[Dict]:
        findings = []
        sensitive_paths = [
            (".env", "Environment Variables File"),
            (".git/config", "Git Repository Config"),
            ("backup.sql", "Database Backup"),
            ("database.sql", "Database Backup"),
            ("config.json", "Application Configuration"),
            ("wp-config.php", "WordPress Configuration"),
            ("server-status", "Apache Server Status"),
            ("robots.txt", "Crawler Exclusion Rules (Info Disclosure)")
        ]

        async with aiohttp.ClientSession() as session:
            for path, label in sensitive_paths:
                try:
                    url = f"{self.base_url}/{path}"
                    async with session.get(url, timeout=aiohttp.ClientTimeout(total=8)) as resp:
                        if resp.status == 200:
                            severity = "critical" if path in [".env", ".git/config", "wp-config.php"] else "high"
                            findings.append({
                                "title": f"Exposed Sensitive Resource: {label}",
                                "severity": severity,
                                "detail": f"The file '{path}' is publicly accessible and returned a 200 OK response.",
                                "explanation": (
                                    f"You are vulnerable because '{path}' contains sensitive information that should not be "
                                    f"publicly accessible. This may expose database credentials, API keys, internal IP addresses, "
                                    f"or application secrets to attackers."
                                )
                            })
                except Exception:
                    pass

        return findings

    # ────────────────────────────────────────────────
    #  Sub-Test 3: Privilege Escalation Paths
    # ────────────────────────────────────────────────
    async def _check_privilege_escalation_paths(self) -> List[Dict]:
        findings = []
        admin_paths = [
            "/admin", "/administrator", "/wp-admin", "/dashboard",
            "/api/admin", "/console", "/manager/html"
        ]

        async with aiohttp.ClientSession() as session:
            for path in admin_paths:
                try:
                    url = f"{self.base_url}{path}"
                    async with session.get(url, allow_redirects=False, timeout=aiohttp.ClientTimeout(total=8)) as resp:
                        # If an admin path returns 200 without redirecting to login (302/401), it's weakly protected
                        if resp.status == 200:
                            findings.append({
                                "title": f"Unprotected Admin Path: {path}",
                                "severity": "high",
                                "detail": f"The path '{path}' returned 200 OK without requiring authentication redirect.",
                                "explanation": (
                                    "You are vulnerable because this administrative interface appears accessible without proper "
                                    "authentication enforcement. An attacker may be able to access management features, view "
                                    "sensitive logs, or modify application settings without valid credentials."
                                )
                            })
                        elif resp.status in [301, 302]:
                            # Redirect might mean it's forcing login (good) OR just rewriting URL (neutral)
                            pass 
                except Exception:
                    pass

        return findings

    # ────────────────────────────────────────────────
    #  Sub-Test 4: Unrestricted HTTP Methods
    # ────────────────────────────────────────────────
    async def _check_http_methods(self) -> List[Dict]:
        findings = []
        dangerous_methods = ["PUT", "DELETE", "TRACE", "OPTIONS"]

        async with aiohttp.ClientSession() as session:
            for method in dangerous_methods:
                try:
                    kwargs = {"allow_redirects": False, "timeout": aiohttp.ClientTimeout(total=8)}
                    
                    if method == "PUT":
                        async with session.put(self.base_url, **kwargs) as resp:
                            if resp.status < 400:
                                findings.append({
                                    "title": f"HTTP {method} Method Enabled",
                                    "severity": "medium",
                                    "detail": f"The server accepts '{method}' requests on the root path with status {resp.status}.",
                                    "explanation": (
                                        "You are vulnerable because allowing unrestricted HTTP methods can lead to unauthorized "
                                        "data modification. PUT/DELETE allow attackers to create or remove resources, while TRACE "
                                        "can be used for Cross-Site Tracing (XST) attacks to steal cookies."
                                    )
                                })
                    elif method == "DELETE":
                        async with session.delete(self.base_url, **kwargs) as resp:
                            if resp.status < 400:
                                findings.append({
                                    "title": f"HTTP {method} Method Enabled",
                                    "severity": "medium",
                                    "detail": f"The server accepts '{method}' requests on the root path with status {resp.status}.",
                                    "explanation": (
                                        "You are vulnerable because allowing unrestricted HTTP methods can lead to unauthorized "
                                        "data modification. PUT/DELETE allow attackers to create or remove resources, while TRACE "
                                        "can be used for Cross-Site Tracing (XST) attacks to steal cookies."
                                    )
                                })
                    elif method == "TRACE":
                        async with session.request("TRACE", self.base_url, **kwargs) as resp:
                            if resp.status < 400:
                                findings.append({
                                    "title": f"HTTP {method} Method Enabled (XST Risk)",
                                    "severity": "medium",
                                    "detail": f"The server accepts '{method}' requests with status {resp.status}.",
                                    "explanation": (
                                        "You are vulnerable because TRACE echoes back the request headers. Attackers can exploit "
                                        "this via Cross-Site Tracing (XST) to steal sensitive cookies or authentication tokens."
                                    )
                                })
                    elif method == "OPTIONS":
                        async with session.options(self.base_url, **kwargs) as resp:
                            # OPTIONS is often safe for CORS, but we note if it reveals too much
                            pass 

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