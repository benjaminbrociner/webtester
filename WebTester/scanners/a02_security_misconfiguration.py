"""
A02:2025 - Security Misconfiguration Scanner
============================================
Performs exhaustive checks for security misconfigurations including:
- Missing or weak HTTP security headers (HSTS, CSP, X-Frame-Options, etc.)
- Server information disclosure (Server & X-Powered-By headers)
- Insecure cookie flags (Secure, HttpOnly, SameSite)
- Verbose error messages exposing stack traces or file paths
- Directory listing enabled on web roots
- Default pages and unnecessary services exposed

Author: Principal Cybersecurity Expert
"""

import asyncio
import aiohttp
import re
from typing import List, Dict, Any


class A02SecurityMisconfigurationScanner:
    """Detailed scanner for OWASP A02:2025 Security Misconfiguration."""

    def __init__(self, target: str):
        self.target = target.strip()
        # Normalize base URL: if only IP/domain is given, prepend http://
        if not self.target.startswith(('http://', 'https://')):
            self.base_url = f"http://{self.target}"
        else:
            self.base_url = self.target

    async def run_scan(self) -> Dict[str, Any]:
        """Execute all A02 sub-tests and aggregate findings."""
        findings = []
        
        # Run all detailed checks concurrently for speed + depth
        tasks = [
            self._check_security_headers(),
            self._check_server_info_disclosure(),
            self._check_cookie_security_flags(),
            self._check_verbose_error_pages(),
            self._check_directory_listing(),
            self._check_default_pages_and_services()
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
                    "explanation": "The scanner encountered an unexpected condition while testing misconfigurations."
                })

        # Determine overall risk level based on findings
        risk_level = self._calculate_risk(findings)
        
        return {
            "category": "A02",
            "title": "Security Misconfiguration",
            "findings": findings,
            "summary": f"Completed A02 scan. Found {len(findings)} potential misconfiguration(s).",
            "risk_level": risk_level
        }

    # ────────────────────────────────────────────────
    #  Sub-Test 1: Security Headers Analysis
    # ────────────────────────────────────────────────
    async def _check_security_headers(self) -> List[Dict]:
        findings = []
        required_headers = {
            "Strict-Transport-Security": (
                "HIGH", 
                "You are vulnerable because HSTS forces browsers to only use HTTPS. Without it, users can be downgraded to HTTP via man-in-the-middle attacks, exposing session cookies and data."
            ),
            "X-Frame-Options": (
                "MEDIUM", 
                "You are vulnerable because missing X-Frame-Options allows attackers to embed your site in iframes, enabling Clickjacking attacks where users unknowingly click hidden buttons."
            ),
            "Content-Security-Policy": (
                "HIGH", 
                "You are vulnerable because CSP restricts which resources the browser can load. Without it, your application is highly susceptible to Cross-Site Scripting (XSS) and data injection attacks."
            ),
            "X-Content-Type-Options": (
                "MEDIUM", 
                "You are vulnerable because without 'nosniff', browsers may MIME-sniff responses, allowing attackers to execute uploaded files (like images) as scripts."
            ),
            "Referrer-Policy": (
                "LOW", 
                "You are vulnerable because the Referrer header may leak sensitive URL parameters or internal paths to third-party sites when users click outbound links."
            )
        }

        async with aiohttp.ClientSession() as session:
            try:
                async with session.get(self.base_url, timeout=aiohttp.ClientTimeout(total=10)) as resp:
                    headers = {k.lower(): v for k, v in resp.headers.items()}
                    
                    for header_name, (severity, explanation) in required_headers.items():
                        if header_name.lower() not in headers:
                            findings.append({
                                "title": f"Missing Security Header: {header_name}",
                                "severity": severity,
                                "detail": f"The response does not include the '{header_name}' header.",
                                "explanation": explanation
                            })
            except Exception:
                pass

        return findings

    # ────────────────────────────────────────────────
    #  Sub-Test 2: Server Information Disclosure
    # ────────────────────────────────────────────────
    async def _check_server_info_disclosure(self) -> List[Dict]:
        findings = []
        
        async with aiohttp.ClientSession() as session:
            try:
                async with session.get(self.base_url, timeout=aiohttp.ClientTimeout(total=10)) as resp:
                    server_header = resp.headers.get("Server", "")
                    powered_by = resp.headers.get("X-Powered-By", "")
                    
                    if server_header and len(server_header) > 5:
                        findings.append({
                            "title": "Verbose Server Header Exposed",
                            "severity": "MEDIUM",
                            "detail": f"Server header reveals: '{server_header}'",
                            "explanation": (
                                "You are vulnerable because exposing the exact server software and version helps attackers identify known vulnerabilities specific to that version, narrowing their attack surface."
                            )
                        })
                        
                    if powered_by:
                        findings.append({
                            "title": "X-Powered-By Header Exposed",
                            "severity": "LOW",
                            "detail": f"Application framework revealed: '{powered_by}'",
                            "explanation": (
                                "You are vulnerable because disclosing the underlying technology stack (e.g., PHP, ASP.NET, Express) gives attackers valuable reconnaissance data to tailor their exploits."
                            )
                        })
            except Exception:
                pass

        return findings

    # ────────────────────────────────────────────────
    #  Sub-Test 3: Cookie Security Flags
    # ────────────────────────────────────────────────
    async def _check_cookie_security_flags(self) -> List[Dict]:
        findings = []
        
        async with aiohttp.ClientSession() as session:
            try:
                async with session.get(self.base_url, timeout=aiohttp.ClientTimeout(total=10)) as resp:
                    set_cookies = resp.headers.get_all("Set-Cookie") or []
                    
                    for cookie in set_cookies:
                        name = cookie.split(";")[0].split("=")[0] if "=" in cookie else "Unknown"
                        
                        missing_flags = []
                        if "Secure" not in cookie and self.base_url.startswith("https"):
                            missing_flags.append("Secure")
                        if "HttpOnly" not in cookie:
                            missing_flags.append("HttpOnly")
                        if "SameSite" not in cookie:
                            missing_flags.append("SameSite")
                            
                        if missing_flags:
                            findings.append({
                                "title": f"Insecure Cookie Flags for '{name}'",
                                "severity": "HIGH",
                                "detail": f"Cookie is missing flags: {', '.join(missing_flags)}",
                                "explanation": (
                                    "You are vulnerable because without 'Secure', cookies can be sent over unencrypted HTTP. Without 'HttpOnly', JavaScript can read the cookie (XSS risk). "
                                    "Without 'SameSite', the cookie is susceptible to Cross-Site Request Forgery (CSRF) attacks."
                                )
                            })
            except Exception:
                pass

        return findings

    # ────────────────────────────────────────────────
    #  Sub-Test 4: Verbose Error Pages
    # ────────────────────────────────────────────────
    async def _check_verbose_error_pages(self) -> List[Dict]:
        findings = []
        
        async with aiohttp.ClientSession() as session:
            try:
                error_url = f"{self.base_url}/nonexistent_page_12345"
                async with session.get(error_url, timeout=aiohttp.ClientTimeout(total=8)) as resp:
                    if resp.status in [404, 500]:
                        body = await resp.text()
                        
                        # If error page is unusually large (>1KB), it likely contains stack traces or debug info
                        if len(body) > 1024:
                            findings.append({
                                "title": "Verbose Error Page Detected",
                                "severity": "MEDIUM",
                                "detail": f"Error response for '{error_url}' is {len(body)} bytes, indicating detailed error output.",
                                "explanation": (
                                    "You are vulnerable because verbose error pages often expose stack traces, file paths, database versions, or internal IP addresses. "
                                    "Attackers use this information to map your infrastructure and identify exploitable components."
                                )
                            })
                            
                        # Check for common debug keywords in the body
                        debug_keywords = ["traceback", "stack trace", "error in", "line ", "file ", "exception"]
                        found_keywords = [kw for kw in debug_keywords if kw.lower() in body.lower()]
                        if found_keywords:
                            findings.append({
                                "title": "Debug Information Exposed in Errors",
                                "severity": "HIGH",
                                "detail": f"Error page contains debugging keywords: {', '.join(found_keywords)}",
                                "explanation": (
                                    "You are vulnerable because debug output is likely enabled in production. This leaks internal application logic, code structure, and potentially sensitive configuration details."
                                )
                            })
            except Exception:
                pass

        return findings

    # ────────────────────────────────────────────────
    #  Sub-Test 5: Directory Listing Enabled
    # ────────────────────────────────────────────────
    async def _check_directory_listing(self) -> List[Dict]:
        findings = []
        
        async with aiohttp.ClientSession() as session:
            try:
                # Probe a likely directory path without an index file
                dir_url = f"{self.base_url}/assets/"
                async with session.get(dir_url, timeout=aiohttp.ClientTimeout(total=8)) as resp:
                    if resp.status == 200:
                        body = await resp.text()
                        # Look for HTML list structures typical of directory listings
                        if re.search(r'<title>Index of|<pre>|href="[^"]*"', body, re.IGNORECASE):
                            findings.append({
                                "title": "Directory Listing Enabled",
                                "severity": "MEDIUM",
                                "detail": f"Directory indexing appears enabled at '{dir_url}'",
                                "explanation": (
                                    "You are vulnerable because directory listing exposes the file structure of your web application. Attackers can discover backup files, hidden scripts, configuration files, and other resources that should remain concealed."
                                )
                            })
            except Exception:
                pass

        return findings

    # ────────────────────────────────────────────────
    #  Sub-Test 6: Default Pages & Unnecessary Services
    # ────────────────────────────────────────────────
    async def _check_default_pages_and_services(self) -> List[Dict]:
        findings = []
        default_paths = [
            ("/phpinfo.php", "PHP Info Page"),
            ("/server-status", "Apache Server Status"),
            ("/admin/", "Default Admin Panel"),
            ("/login", "Default Login Page")
        ]

        async with aiohttp.ClientSession() as session:
            for path, label in default_paths:
                try:
                    url = f"{self.base_url}{path}"
                    async with session.get(url, timeout=aiohttp.ClientTimeout(total=6)) as resp:
                        if resp.status == 200:
                            severity = "HIGH" if "phpinfo" in path.lower() else "MEDIUM"
                            body = await resp.text()
                            
                            # Specific check for phpinfo which leaks massive amounts of info
                            if "phpinfo" in path.lower() and "PHP Version" in body:
                                findings.append({
                                    "title": f"Exposed Information Page: {label}",
                                    "severity": severity,
                                    "detail": f"The page '{path}' is publicly accessible and reveals detailed system information.",
                                    "explanation": (
                                        "You are vulnerable because this default page exposes critical server configuration details, environment variables, PHP settings, and loaded modules. Attackers use this data to identify specific version vulnerabilities."
                                    )
                                })
                            else:
                                findings.append({
                                    "title": f"Default Page Accessible: {label}",
                                    "severity": severity,
                                    "detail": f"The default path '{path}' returned a 200 OK response.",
                                    "explanation": (
                                        "You are vulnerable because default pages often use hardcoded credentials or lack proper access controls. Leaving them accessible provides attackers with easy entry points and reconnaissance data."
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