"""
A09:2025 - Security Logging and Alerting Failures Scanner
=========================================================
Performs exhaustive checks for logging and alerting weaknesses including:
- 1.Missing or insufficient HTTP response trace/correlation IDs
- 2.Verbose error pages that leak internal information (stack traces, paths)
- 3.Server version/banner disclosure in headers
- 4.404/500 responses leaking directory structure or framework info
- 5.Log injection attack surface via user-controlled input reflection
- 6.Audit trail indicators (missing request logging evidence)
- 7.Security event handling and alerting capability assessment
- 8.Check for missing security-relevant response headers
- 9.Test error handling under malformed requests
- 10.Evaluate whether sensitive data appears in logs (cookie/URL inspection)

Author: Principal Cybersecurity Expert
"""

import asyncio
import aiohttp
import ssl
import socket
import re
from datetime import datetime, timezone
from urllib.parse import urlparse, urljoin
from typing import List, Dict, Any


class A09LoggingAlertingFailuresScanner:
    """Detailed scanner for OWASP A09:2025 Security Logging and Alerting Failures."""

    def __init__(self, target: str):
        self.target = target.strip()
        # Normalize base URL
        if not self.target.startswith(('http://', 'https://')):
            self.base_url = f"http://{self.target}"
        else:
            self.base_url = self.target

        # Extract host and port for socket-level checks
        parsed = urlparse(self.base_url)
        self.host = parsed.hostname or parsed.netloc.split(':')[0]
        self.port = 443 if 'https' in parsed.scheme else 80
        self.scheme = parsed.scheme

        # Paths to probe during scanning
        self.probe_paths = [
            "/", "/index.html", "/about", "/contact", "/login",
            "/admin", "/api/v1/status", "/health", "/status",
            "/robots.txt", "/sitemap.xml", "/.env",
            "/wp-admin", "/phpinfo.php", "/server-status",
            "/debug", "/trace", "/console"
        ]

        # Suspicious query strings for log injection testing
        self.log_injection_payloads = [
            "<script>alert('XSS')</script>",
            "' OR 1=1 --",
            "\"; echo HACKED;",
            "%0A%0DLog-Entry-Injection",
            "{{7*7}}",
            "${7*7}",
            "../..etc/passwd"
        ]

        # Test user-agents to detect logging behavior differences
        self.test_user_agents = [
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36",
            "curl/7.88.1",
            "python-requests/2.31.0",
            "Nmap Scripting Engine",
            "<script>test</script>",
            "%0A%0DInjected-Header"
        ]

        # Headers to check for correlation / trace IDs
        self.trace_headers = [
            "X-Request-ID", "X-Correlation-ID", "X-Trace-ID",
            "X-B3-TraceId", "X-B3-SpanId", "X-Ms-Correlation-Id",
            "Traceparent", "X-Amzn-Trace-Id"
        ]

        # Security-relevant headers that indicate logging/monitoring support
        self.security_logging_headers = [
            "Server", "X-Powered-By", "X-AspNet-Version",
            "X-Request-ID", "Strict-Transport-Security",
            "Content-Security-Policy"
        ]

    async def run_scan(self) -> Dict[str, Any]:
        """Execute all A09 sub-tests and aggregate findings."""
        findings = []

        # Run all detailed checks concurrently for comprehensive coverage
        tasks = [
            self._check_trace_and_correlation_ids(),
            self._check_verbose_error_messages(),
            self._check_server_banner_disclosure(),
            self._check_404_response_information_leakage(),
            self._check_500_error_handling(),
            self._check_log_injection_surface(),
            self._check_audit_trail_indicators(),
            self._check_security_event_headers(),
            self._check_malformed_request_handling(),
            self._check_sensitive_data_exposure_in_responses()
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
                    "explanation": (
                        "The scanner encountered an unexpected condition while testing "
                        "security logging and alerting configurations."
                    )
                })

        # Determine overall risk level based on findings
        risk_level = self._calculate_risk(findings)

        return {
            "category": "A09",
            "title": "Security Logging and Alerting Failures",
            "findings": findings,
            "summary": (
                f"Completed A09 scan with {len(tasks)} sub-tests. "
                f"Found {len(findings)} potential logging/alerting issue(s)."
            ),
            "risk_level": risk_level
        }
    # ────────────────────────────────────────────────
    #  Sub-Test 1: Trace & Correlation ID Headers
    #  Checks whether the application generates unique request identifiers
    #  that enable log correlation across microservices and audit trails.
    # ────────────────────────────────────────────────
    async def _check_trace_and_correlation_ids(self) -> List[Dict]:
        findings = []

        async with aiohttp.ClientSession() as session:
            try:
                async with session.get(
                    self.base_url,
                    timeout=aiohttp.ClientTimeout(total=15)
                ) as resp:
                    # Collect all response headers present
                    response_header_names = [h.lower() for h in resp.headers.keys()]

                    # Check which trace/correlation headers are present
                    found_trace_headers = []
                    missing_trace_headers = []

                    for header in self.trace_headers:
                        if header.lower() in response_header_names:
                            value = resp.headers.get(header, "")
                            found_trace_headers.append((header, value))
                        else:
                            missing_trace_headers.append(header)

                    # Evaluate findings based on what was detected
                    if not found_trace_headers:
                        findings.append({
                            "title": "No Request Trace or Correlation IDs Detected",
                            "severity": "HIGH",
                            "detail": (
                                "The server response does not include any trace, correlation, "
                                "or request ID headers. Checked for: X-Request-ID, X-Correlation-ID, "
                                "X-Trace-ID, X-B3-TraceId, Traceparent, and others."
                            ),
                            "explanation": (
                                "You are vulnerable because without unique request identifiers, it is nearly "
                                "impossible to correlate log entries across servers, trace a single user's "
                                "request through the system, or reconstruct an attack timeline during incident "
                                "response. This significantly degrades the ability to detect and investigate security events."
                            )
                        })

                    # Check if found headers have static values (not unique per request)
                    if found_trace_headers:
                        # Make a second request to see if IDs change
                        async with session.get(
                            self.base_url,
                            timeout=aiohttp.ClientTimeout(total=15)
                        ) as resp2:
                            for header_name, first_value in found_trace_headers:
                                second_value = resp2.headers.get(header_name, "")

                                # If the value is identical across two separate requests, it may be static
                                if first_value == second_value and first_value:
                                    findings.append({
                                        "title": f"Static Trace Header Detected: {header_name}",
                                        "severity": "MEDIUM",
                                        "detail": (
                                            f"The header '{header_name}' returned the same value "
                                            f"'{first_value}' across two separate requests. This suggests "
                                            "it may be a static value rather than a unique per-request identifier."
                                        ),
                                        "explanation": (
                                            "You are vulnerable because trace IDs should be unique for each request "
                                            "(typically UUIDs or similar). A static value cannot effectively correlate "
                                            "logs and defeats the purpose of distributed tracing. Ensure your application "
                                            "generates a new identifier per request."
                                        )
                                    })

                    # Check if server accepts incoming trace headers (round-trip test)
                    for header in self.trace_headers[:3]:  # Test top 3 most common ones
                        try:
                            async with session.get(
                                self.base_url,
                                headers={header: "test-correlation-id-12345"},
                                timeout=aiohttp.ClientTimeout(total=10)
                            ) as resp3:
                                    response_value = resp3.headers.get(header, "")
                                    if not response_value and header.lower() not in [h.lower() for h in resp3.headers.keys()]:
                                        # Server did not echo or acknowledge the trace header
                                        pass  # Only report once below if none worked

                        except Exception:
                            continue

                    # Report positive findings when trace headers ARE present
                    if found_trace_headers and not missing_trace_headers[:5]:
                        findings.append({
                            "title": "Trace/Correlation Headers Present",
                            "severity": "info",
                            "detail": (
                                f"Detected {len(found_trace_headers)} trace/correlation header(s): "
                                + ", ".join([h[0] for h in found_trace_headers])
                            ),
                            "explanation": (
                                "The application includes request tracing headers, which support log correlation. "
                                "Verify that these IDs are consistently logged and used across all system components."
                            )
                        })

            except Exception as e:
                findings.append({
                    "title": "Trace Header Check Failed",
                    "severity": "info",
                    "detail": f"Could not complete trace header analysis: {str(e)}",
                    "explanation": (
                        "The scanner could not reach the target to analyze request tracing headers."
                    )
                })

        return findings

    # ────────────────────────────────────────────────
    #  Sub-Test 2: Verbose Error Messages & Stack Traces
    #  Checks whether error pages expose internal implementation details,
    #  file paths, framework names, or stack trace information.
    # ────────────────────────────────────────────────
    async def _check_verbose_error_messages(self) -> List[Dict]:
        findings = []

        async with aiohttp.ClientSession() as session:
            # Test non-existent paths to trigger 404 errors
            error_paths = [
                "/nonexistent-page-12345",
                "/this-path-does-not-exist-test",
                "/error/test/verbose/check"
            ]

            for path in error_paths:
                try:
                    full_url = urljoin(self.base_url, path)
                    async with session.get(
                        full_url,
                        timeout=aiohttp.ClientTimeout(total=10)
                    ) as resp:
                        body = await resp.text()

                        # Check for stack trace patterns in the response body
                        stack_trace_patterns = [
                            (r"Traceback\s*\(", "Python Traceback"),
                            (r"at\s+com\.", "Java Stack Trace"),
                            (r"at\s+org\.", "Java Stack Trace"),
                            (r"Exception\s*:", ".NET Exception"),
                            (r"System\.\w+\s*:", ".NET Framework Reference"),
                            (r"Stack\s*Trace", "Generic Stack Trace"),
                            (r"stacktrace", "Stack Trace (lowercase)"),
                            (r"\.py:\d+", "Python File:Line Reference"),
                            (r"\.java:\d+", "Java File:Line Reference"),
                            (r"\.cs:\d+", ".NET C# File:Line Reference"),
                            (r"at\s+\w+\.\w+\(", "JavaScript/Node.js Stack Frame"),
                        ]

                        detected_traces = []
                        for pattern, trace_type in stack_trace_patterns:
                            if re.search(pattern, body, re.IGNORECASE):
                                detected_traces.append(trace_type)

                        # Check for file path exposure
                        path_patterns = [
                            (r"/var/www/", "Linux Web Root Path"),
                            (r"/home/\w+/public_html", "cPanel/Home Directory Path"),
                            (r"C:\\\\", "Windows Drive Path"),
                            (r"/usr/local/", "Unix Installation Path"),
                            (r"file:///[^<>\s]+", "File URI Exposure"),
                        ]

                        detected_paths = []
                        for pattern, path_type in path_patterns:
                            if re.search(pattern, body):
                                detected_paths.append(path_type)

                        # Check for framework/technology disclosure in errors
                        framework_patterns = [
                            (r"WordPress", "WordPress CMS"),
                            (r"Django", "Django Framework"),
                            (r"Laravel", "Laravel Framework"),
                            (r"Spring", "Spring Framework"),
                            (r"Express", "Express.js Framework"),
                            (r"Flask", "Flask Framework"),
                            (r"Ruby on Rails", "Ruby on Rails"),
                            (r"ASP\.NET", "ASP.NET Framework"),
                        ]

                        detected_frameworks = []
                        for pattern, fw_name in framework_patterns:
                            if re.search(pattern, body, re.IGNORECASE):
                                detected_frameworks.append(fw_name)

                        # Check for database error messages
                        db_error_patterns = [
                            (r"MySQL", "MySQL Database Reference"),
                            (r"PostgreSQL", "PostgreSQL Database Reference"),
                            (r"Oracle", "Oracle Database Reference"),
                            (r"MongoDB", "MongoDB Reference"),
                            (r"SQLite", "SQLite Reference"),
                            (r"SQLServer", "SQL Server Reference"),
                        ]

                        detected_db = []
                        for pattern, db_name in db_error_patterns:
                            if re.search(pattern, body, re.IGNORECASE):
                                detected_db.append(db_name)

                        # Aggregate findings per path only if issues found
                        issues_found = False

                        if detected_traces:
                            issues_found = True
                            findings.append({
                                "title": f"Stack Trace Exposed at '{path}'",
                                "severity": "HIGH",
                                "detail": (
                                    f"The error response for path '{path}' contains stack trace information. "
                                    f"Detected: {', '.join(set(detected_traces))}."
                                ),
                                "explanation": (
                                    "You are vulnerable because exposing stack traces reveals internal application "
                                    "architecture, programming language, framework versions, and file paths to attackers. "
                                    "This information can be used to identify specific vulnerabilities in the deployed "
                                    "technologies and craft targeted attacks."
                                )
                            })

                        if detected_paths:
                            issues_found = True
                            findings.append({
                                "title": f"File Paths Exposed at '{path}'",
                                "severity": "MEDIUM",
                                "detail": (
                                    f"The error response for path '{path}' reveals internal file paths. "
                                    f"Detected: {', '.join(set(detected_paths))}."
                                ),
                                "explanation": (
                                    "You are vulnerable because exposing directory and file paths gives attackers insight "
                                    "into the server's operating system, web server configuration, and application structure. "
                                    "This aids in reconnaissance and can help identify path traversal vulnerabilities."
                                )
                            })

                        if detected_frameworks:
                            issues_found = True
                            findings.append({
                                "title": f"Framework Information Disclosed at '{path}'",
                                "severity": "LOW",
                                "detail": (
                                f"The error response for path '{path}' reveals framework information. "
                                f"Detected: {', '.join(set(detected_frameworks))}."
                            ),
                            "explanation": (
                                "You are vulnerable because disclosing the underlying web framework in error messages "
                                "helps attackers narrow down potential vulnerabilities to known issues for that specific "
                                "framework version. Error pages should display generic, user-friendly messages instead."
                            )
                        })

                        if detected_db:
                            issues_found = True
                            findings.append({
                                "title": f"Database Information Disclosed at '{path}'",
                                "severity": "HIGH",
                                "detail": (
                                    f"The error response for path '{path}' reveals database technology. "
                                    f"Detected: {', '.join(set(detected_db))}."
                                ),
                                "explanation": (
                                    "You are vulnerable because exposing the database type and version in error messages "
                                    "allows attackers to tailor injection attacks, exploit known database vulnerabilities, "
                                    "and understand data storage architecture. Database details should never appear in user-facing errors."
                                )
                            })

                        # Check if response body is excessively large for an error page
                        if resp.status >= 400 and len(body) > 5000:
                            findings.append({
                                "title": f"Excessively Verbose Error Response at '{path}'",
                                "severity": "MEDIUM",
                                "detail": (
                                    f"The error response body for path '{path}' is {len(body)} characters long. "
                                    "This unusually large error page likely contains debugging or diagnostic information."
                                ),
                                "explanation": (
                                    "You are vulnerable because excessively verbose error pages often include stack traces, "
                                    "configuration details, query parameters, and internal paths that should not be visible "
                                    "to end users. This increases the attack surface for information disclosure."
                                )
                            })
                except Exception:
                    continue
            

                # Check if debug mode is enabled by testing common debug endpoints
                debug_paths = ["/debug", "/__debug__/barystat/", "/actuator/env", "/api/debug"]
                for dbg_path in debug_paths:
                    try:
                        full_url = urljoin(self.base_url, dbg_path)
                        async with session.get(
                            full_url,
                            timeout=aiohttp.ClientTimeout(total=10)
                        ) as resp:
                            if resp.status == 200:
                                body = await resp.text()
                                # Check for debug-related content
                                debug_indicators = [
                                    (r"debug.*mode", "Debug Mode Indicator"),
                                    (r"configuration", "Configuration Exposure"),
                                    (r"environment\s*variable", "Environment Variable Disclosure"),
                                    (r"property.*name.*value", "Property Table Exposure"),
                                    (r"<pre>.*</pre>", "Preformatted Debug Output"),
                                ]

                                for pattern, indicator in debug_indicators:
                                    if re.search(pattern, body, re.IGNORECASE | re.DOTALL):
                                        findings.append({
                                            "title": f"Debug Endpoint Active at '{dbg_path}'",
                                            "severity": "HIGH",
                                            "detail": (
                                                f"The endpoint '{dbg_path}' returned a 200 OK response containing "
                                                f"{indicator}. Debug endpoints should be disabled in production."
                                            ),
                                            "explanation": (
                                                "You are vulnerable because debug endpoints expose runtime configuration, "
                                                "environment variables, internal settings, and sometimes credentials. "
                                                "These must be disabled or restricted behind authentication in production environments."
                                            )
                                        })
                                        break  # One finding per path is sufficient

                    except Exception:
                        continue

        return findings

    # ────────────────────────────────────────────────
    #  Sub-Test 3: Server Banner & Version Disclosure
    #  Checks whether the server exposes version numbers, technology stack,
    #  and internal identifiers via HTTP response headers.
    # ────────────────────────────────────────────────
    async def _check_server_banner_disclosure(self) -> List[Dict]:
        findings = []

        async with aiohttp.ClientSession() as session:
            try:
                async with session.get(
                    self.base_url,
                    timeout=aiohttp.ClientTimeout(total=15)
                ) as resp:
                    # 1. Check Server header
                    server_header = resp.headers.get("Server", "")
                    if server_header:
                        findings.append({
                            "title": "Server Header Present — Technology Disclosure",
                            "severity": "LOW",
                            "detail": f"The 'Server' header reveals: '{server_header}'",
                            "explanation": (
                                "You are vulnerable because the Server header discloses the web server software and version. "
                                "Attackers use this information to identify known vulnerabilities specific to that server version. "
                                "Best practice is to remove or genericize this header in production."
                            )
                        })

                        # Check for specific version numbers in the Server header
                        if re.search(r'\d+\.\d+', server_header):
                            findings.append({
                                "title": "Server Version Number Exposed",
                                "severity": "MEDIUM",
                                "detail": (
                                    f"The 'Server' header includes a version number within '{server_header}'. "
                                    "This provides precise identification of the software deployment."
                                ),
                                "explanation": (
                                    "You are vulnerable because an exact version number allows attackers to look up "
                                    "all known CVEs for that specific release. Removing the version or using a generic "
                                    "server name reduces this reconnaissance vector significantly."
                                )
                            })

                    # 2. Check X-Powered-By header
                    powered_by = resp.headers.get("X-Powered-By", "")
                    if powered_by:
                        findings.append({
                            "title": f"'X-Powered-By' Header Discloses Technology Stack — Value: '{powered_by}'",
                            "severity": "LOW",
                            "detail": (
                                "The X-Powered-By header reveals the underlying technology or framework used by the application."
                            ),
                            "explanation": (
                                "You are vulnerable because this header provides attackers with information about the "
                                "server-side technology stack. Combined with other findings, it helps build a complete "
                                "profile of the deployment environment for targeted attacks."
                            )
                        })

                    # 3. Check X-AspNet-Version header
                    aspnet_version = resp.headers.get("X-AspNet-Version", "")
                    if aspnet_version:
                        findings.append({
                            "title": f"ASP.NET Version Exposed — '{aspnet_version}'",
                            "severity": "MEDIUM",
                            "detail": (
                                "The 'X-AspNet-Version' header discloses the exact ASP.NET framework version in use."
                            ),
                            "explanation": (
                                "You are vulnerable because knowing the precise .NET version enables attackers to target "
                                "version-specific vulnerabilities. This header should be removed via web.config configuration."
                            )
                        })

                    # 4. Check X-AspNetMvc-Version header
                    aspnetmvc = resp.headers.get("X-AspNetMvc-Version", "")
                    if aspnetmvc:
                        findings.append({
                            "title": f"ASP.NET MVC Version Exposed — '{aspnetmvc}'",
                            "severity": "LOW",
                            "detail": (
                                "The 'X-AspNetMvc-Version' header reveals the MVC framework version."
                            ),
                            "explanation": (
                                "You are vulnerable because this additional version disclosure further refines the attacker's "
                                "understanding of the technology stack, enabling more precise vulnerability targeting."
                            )
                        })

                    # 5. Check for custom headers that might leak internal info
                    suspicious_custom_headers = [h for h in resp.headers.keys() 
                                                 if h.lower().startswith('x-') and 
                                                 not any(h.lower().startswith(p) for p in 
                                                         ['x-request-id', 'x-correlation-id', 'x-trace-id'])]

                    if len(suspicious_custom_headers) > 5:
                        findings.append({
                            "title": f"Excessive Custom X-Headers Detected ({len(suspicious_custom_headers)} found)",
                            "severity": "INFO",
                            "detail": (
                                f"The response contains {len(suspicious_custom_headers)} custom 'X-' headers. "
                                f"Some may leak internal application details: "
                                + ", ".join(suspicious_custom_headers[:10])
                                + ("..." if len(suspicious_custom_headers) > 10 else "")
                            ),
                            "explanation": (
                                "You are vulnerable because an excessive number of custom headers can inadvertently expose "
                                "internal routing information, load balancer details, or application-specific metadata that "
                                "should not be visible to external clients."
                            )
                        })

                    # 6. Check Content-Type charset declaration
                    content_type = resp.headers.get("Content-Type", "")
                    if content_type and 'charset' not in content_type.lower():
                        findings.append({
                            "title": "Missing Charset Declaration in Content-Type",
                            "severity": "INFO",
                            "detail": f"Content-Type header is '{content_type}' without a charset specification.",
                            "explanation": (
                                "While primarily an encoding concern, missing charset declarations can cause inconsistent "
                                "log parsing and may indicate incomplete response configuration that affects security monitoring accuracy."
                            )
                        })

            except Exception as e:
                findings.append({
                    "title": "Server Banner Check Failed",
                    "severity": "info",
                    "detail": f"Could not analyze server headers: {str(e)}",
                    "explanation": "The scanner could not reach the target to inspect banner disclosure."
                })

        return findings

    # ────────────────────────────────────────────────
    #  Sub-Test 4: 404 Response Information Leakage
    #  Analyzes 404 Not Found responses for directory listing, path disclosure,
    #  framework-specific error pages, and structural information leaks.
    # ────────────────────────────────────────────────
    async def _check_404_response_information_leakage(self) -> List[Dict]:
        findings = []

        test_paths = [
            "/nonexistent-xyz-123",
            "/missing-page-test-abc",
            "/does-not-exist-98765"
        ]

        async with aiohttp.ClientSession() as session:
            for path in test_paths:
                try:
                    full_url = urljoin(self.base_url, path)
                    async with session.get(
                        full_url,
                        timeout=aiohttp.ClientTimeout(total=10)
                    ) as resp:
                        body = await resp.text()

                        # Only analyze actual 404 responses (or 4xx errors)
                        if resp.status not in [404, 403, 410]:
                            continue

                        # Check for directory listing exposure
                        dir_listing_patterns = [
                            r"Index of /",
                            r"Directory Listing",
                            r"<title>Index of",
                            r"Directory of",
                            r"class=\"header\".*<h1>",
                        ]

                        is_dir_listing = any(
                            re.search(p, body, re.IGNORECASE) for p in dir_listing_patterns
                        )

                        if is_dir_listing:
                            findings.append({"title": f"Directory Listing Detected at '{path}'",
                                "severity": "HIGH",
                                "detail": (
                                    f"The response for path '{path}' appears to be a directory listing page. "
                                    "This indicates that directory browsing is enabled on the server."
                                ),
                                "explanation": (
                                    "You are vulnerable because directory listings expose file and folder names, "
                                    "which provides attackers with a map of the application structure. Sensitive files "
                                    "such as backups, configuration files, and logs may be discoverable and accessible. "
                                    "Directory browsing should be disabled in production."
                                )
                            })

                        # Check if 404 response body reveals internal paths
                        path_leak_patterns = [
                            (r"(?:/var/www|/home/\w+|/usr/local)", "Unix/Linux File System Path"),
                            (r"C:\\\\(?:inetpub|wwwroot|xampp|apache)", "Windows Web Server Path"),
                            (r"document\s*root", "Document Root Disclosure"),
                            (r"web\s*root", "Web Root Disclosure"),
                        ]

                        for pattern, leak_type in path_leak_patterns:
                            if re.search(pattern, body, re.IGNORECASE):
                                findings.append({
                                    "title": f"{leak_type} in 404 Response at '{path}'",
                                    "severity": "MEDIUM",
                                    "detail": (
                                        f"The 404 error page for '{path}' contains internal file system path information."
                                    ),
                                    "explanation": (
                                        "You are vulnerable because 404 responses that include server file paths reveal "
                                        "the operating system type, web server software location, and application deployment structure. "
                                        "This aids attackers in reconnaissance and vulnerability profiling."
                                    )
                                })
                                break  # One path leak finding per test path is enough

                        # Check for framework-specific 404 pages that reveal technology
                        framework_404_patterns = [
                            (r"Whitesource|Django", "Django Framework"),
                            (r"Flask", "Flask Framework"),
                            (r"Laravel.*Not Found", "Laravel Framework"),
                            (r"Spring.*Error", "Spring Framework"),
                            (r"WordPress.*not find", "WordPress CMS"),
                            (r"Drupal", "Drupal CMS"),
                            (r"Not Found.*Nginx", "Nginx Default Error Page"),
                            (r"It works!|Apache.*default", "Apache Default Page"),
                        ]

                        for pattern, fw_name in framework_404_patterns:
                            if re.search(pattern, body, re.IGNORECASE):
                                findings.append({
                                    "title": f"{fw_name} Identified via 404 Page at '{path}'",
                                    "severity": "LOW",
                                    "detail": (
                                        f"The 404 error page appears to be generated by {fw_name}, confirming the technology stack."
                                    ),
                                    "explanation": (
                                        "You are vulnerable because framework-specific default error pages confirm the underlying "
                                        "technology. Custom error pages should replace defaults in production to prevent this disclosure."
                                    )
                                })
                                break

                        # Check if response body is empty or minimal for 404s
                        if resp.status == 404 and len(body) < 10:
                            findings.append({
                                "title": f"Minimal 404 Response at '{path}'",
                                "severity": "INFO",
                                "detail": (
                                    f"The 404 response body is only {len(body)} characters. While this reduces information leakage, "
                                    "it may also indicate that error logging is not generating detailed diagnostic data."
                                ),
                                "explanation": (
                                    "While minimal responses are good for security, ensure that sufficient detail is being captured "
                                    "in server-side logs rather than suppressed entirely. Logging should be comprehensive even if user-facing messages are terse."
                                )
                            })

                        # Check Content-Length consistency across 404s
                        # (Different sizes for different non-existent paths may leak path existence info)
                except Exception:
                    continue

            # Cross-compare 404 response sizes to detect information leakage via timing/size
            try:
                response_sizes = []
                for path in test_paths:
                    full_url = urljoin(self.base_url, path)
                    async with session.get(
                        full_url,
                        timeout=aiohttp.ClientTimeout(total=10)
                    ) as resp:
                        if resp.status == 404:
                            response_sizes.append((path, len(await resp.text())))

                if len(response_sizes) >= 2:
                    sizes = [s[1] for s in response_sizes]
                    if max(sizes) != min(sizes):
                        findings.append({
                            "title": "Inconsistent 404 Response Sizes Detected",
                            "severity": "LOW",
                            "detail": (
                                f"404 responses vary in size across different non-existent paths. "
                                f"Sizes observed: {dict(response_sizes)}. This may indicate that the server "
                                "responds differently depending on whether a path partially exists."
                            ),
                            "explanation": (
                                "You are vulnerable because inconsistent 404 responses can leak information about URL structure. "
                                "Attackers can use response size differences to enumerate valid directories, files, or API endpoints "
                                "even when all return 404 status codes."
                            )
                        })
            except Exception:
                pass

        return findings

    # ────────────────────────────────────────────────
    #  Sub-Test 5: HTTP 500 Error Handling Analysis
    #  Tests how the application handles server-side errors and whether
    #  internal details are exposed in error responses.
    # ────────────────────────────────────────────────
    async def _check_500_error_handling(self) -> List[Dict]:
        findings = []

        async with aiohttp.ClientSession() as session:
            # Trigger potential server errors by sending malformed/unusual requests
            error_triggers = [
                {
                    "method": "GET",
                    "path": "/test-invalid-encoding-%ZZ%YY%%XX",
                    "description": "Invalid URL encoding"
                },
                {
                    "method": "POST",
                    "path": "/",
                    "data": '{"invalid json that is broken"',
                    "headers": {"Content-Type": "application/json"},
                    "description": "Malformed JSON body"
                },
                {
                    "method": "GET",
                    "path": "/api/v1/nonexistent-endpoint-test",
                    "description": "Non-existent API endpoint"
                },
            ]

            for trigger in error_triggers:
                try:
                    full_url = urljoin(self.base_url, trigger["path"])
                    kwargs = {
                        "timeout": aiohttp.ClientTimeout(total=10)
                    }

                    if "headers" in trigger:
                        kwargs["headers"] = trigger["headers"]

                    method = trigger.get("method", "GET")

                    if method == "POST":
                        async with session.post(
                            full_url,
                            data=trigger.get("data", ""),
                            **kwargs
                        ) as resp:
                            body = await resp.text()
                    else:
                        async with session.get(full_url, **kwargs) as resp:
                            body = await resp.text()

                    # Analyze 5xx responses specifically
                    if resp.status >= 500:
                        # Check for stack traces in 500 responses
                        if re.search(r"Traceback|stack.*trace|Exception|Error\s+at", body, re.IGNORECASE):
                            findings.append({
                                "title": f"Stack Trace in 5xx Response — Triggered by {trigger['description']}",
                                "severity": "CRITICAL",
                                "detail": (
                                    f"A server error response (HTTP {resp.status}) triggered by '{trigger['description']}' "
                                    f"contains stack trace or exception information. This was observed at path '{trigger['path']}'."
                                ),
                                "explanation": (
                                    "You are vulnerable because 5xx responses that include stack traces expose internal application "
                                    "details including code structure, framework versions, library names, and file paths. In production, "
                                    "server errors should return generic messages while full details are logged server-side only."
                                )
                            })

                        # Check for HTML content in API error responses
                        if trigger["path"].startswith("/api") and "<html" in body.lower():
                            findings.append({
                                "title": f"HTML Response from API Endpoint on Error",
                                "severity": "MEDIUM",
                                "detail": (
                                    f"The API endpoint '{trigger['path']}' returned HTML content instead of JSON during an error. "
                                    f"This suggests inconsistent error handling between success and failure paths."
                                ),
                                "explanation": (
                                    "You are vulnerable because inconsistent response formats between success and error states "
                                    "can break client-side error handling, expose different information in error pages, and indicate "
                                    "that logging/alerting systems may not properly parse API errors."
                                )
                            })

                        # Check Content-Length of 500 responses
                        if len(body) > 3000:
                            findings.append({
                                "title": f"Verbose 5xx Error Response — Triggered by {trigger['description']}",
                                "severity": "MEDIUM",
                                "detail": (
                                    f"The server error response body is {len(body)} characters long, suggesting detailed diagnostic information."
                                ),
                                "explanation": (
                                    "You are vulnerable because large error responses typically contain debugging details such as "
                                    "stack traces, query parameters, configuration values, and internal paths that should not be exposed to clients."
                                )
                            })

                    # Also check 4xx for overly verbose errors
                    elif resp.status >= 400:
                        if len(body) > 2000:
                            findings.append({
                                "title": f"Verbose Client Error Response — Triggered by {trigger['description']}",
                                "severity": "LOW",
                                "detail": (
                                    f"The client error response (HTTP {resp.status}) body is {len(body)} characters, which may include diagnostic details."
                                ),
                                "explanation": (
                                    "You are vulnerable because verbose client error responses can inadvertently reveal internal application state, "
                                    "request processing details, and configuration information that aids attacker reconnaissance."
                                )
                            })

                except aiohttp.ClientResponseError as e:
                    findings.append({
                        "title": f"Client Response Error — Triggered by {trigger['description']}",
                        "severity": "MEDIUM",
                        "detail": (
                            f"The request triggered a client response error at '{trigger['path']}': {str(e)}. "
                            "The server may not handle unusual requests gracefully."
                        ),
                        "explanation": (
                            "You are vulnerable because improper handling of edge-case requests can indicate inadequate error logging "
                            "and alerting. These conditions should be captured and monitored for potential attack indicators."
                        )
                    })
                except Exception:
                    continue

        return findings

    # ────────────────────────────────────────────────
    #  Sub-Test 6: Log Injection Attack Surface Assessment
    #  Tests whether user-controlled input is reflected in responses or headers,
    #  indicating potential log injection vulnerabilities.
    # ────────────────────────────────────────────────
    async def _check_log_injection_surface(self) -> List[Dict]:
        findings = []

        async with aiohttp.ClientSession() as session:
            # Test each injection payload in query parameters
            for payload in self.log_injection_payloads:
                try:
                    test_url = f"{self.base_url}/?test_param={payload}"
                    async with session.get(
                        test_url,
                        timeout=aiohttp.ClientTimeout(total=10)
                    ) as resp:
                        body = await resp.text()

                        # Check if the raw payload is reflected in the response body
                        if payload in body:
                            findings.append({
                                "title": f"User Input Reflected in Response — Potential Log Injection Surface",
                                "severity": "MEDIUM",
                                "detail": (
                                    f"The query parameter value '{payload}' was found reflected in the HTTP response body. "
                                    "This indicates that user input is being logged and may be visible to users who can access logs."
                                ),
                                "explanation": (
                                    "You are vulnerable because when user-controlled input appears both in logs and in responses, "
                                    "it creates a log injection attack surface. Attackers can inject crafted strings (such as CRLF sequences, "
                                    "script tags, or structured data delimiters) that may be misinterpreted by log parsers, SIEM systems, "
                                    "or monitoring dashboards — potentially enabling log forgery, alert suppression, or even cross-site scripting "
                                    "in admin log-viewing interfaces."
                                )
                            })
                            break  # One finding is sufficient for this check

                except Exception:
                    continue

            # Test User-Agent header injection surface
            for ua in self.test_user_agents[:3]:  # Test first 3 representative agents
                try:
                    async with session.get(
                        self.base_url,
                        headers={"User-Agent": ua},
                        timeout=aiohttp.ClientTimeout(total=10)
                    ) as resp:
                        body = await resp.text()

                        # Check if User-Agent content is reflected in response
                        if ua in body:
                            findings.append({"title": f"User-Agent Reflected in Response Body",
                            "severity": "MEDIUM",
                            "detail": (
                                f"The User-Agent header value was reflected in the response body. This suggests that "
                                "the application logs or displays client identification information."
                            ),
                            "explanation": (
                                "You are vulnerable because reflecting User-Agent data in responses indicates it is being processed and potentially logged. "
                                "Attackers can inject malicious content into the User-Agent header to manipulate log entries, trigger parsing errors in SIEM tools, "
                                "or inject CRLF sequences that create forged log lines."
                            )
                        })
                            break  # One finding for UA reflection is enough

                except Exception:
                    continue

            # Test Referrer header injection surface
            try:
                test_referrer = f"{self.base_url}?injected=<script>log-test</script>"
                async with session.get(
                    self.base_url,
                    headers={"Referer": test_referrer},
                    timeout=aiohttp.ClientTimeout(total=10)
                ) as resp:
                    body = await resp.text()

                    if "<script>log-test</script>" in body:
                        findings.append({
                            "title": "Referrer Header Content Reflected — Log Injection Risk",
                            "severity": "MEDIUM",
                            "detail": (
                                "Content from the Referer header was found reflected in the response. This indicates that "
                                "referrer information is being logged and potentially displayed."
                            ),
                            "explanation": (
                                "You are vulnerable because Referer headers often contain full URLs with query parameters that may include "
                                "sensitive data (tokens, session IDs, search terms). When this content is reflected or improperly sanitized in logs, "
                                "attackers can inject crafted referer values to manipulate logging systems and potentially embed XSS payloads "
                                "in log viewing interfaces."
                            )
                        })
            except Exception:
                pass

            # Test CRLF injection specifically in query parameters (critical for log forging)
            crlf_payloads = [
                "%0D%0ASet-Cookie:%20Injected=Cookied",
                "%0A%0DStatus:%20200%20OK",
                "%0D%0AX-Injected-Header:%20ForgedEntry"
            ]

            for crlf_payload in crlf_payloads:
                try:
                    test_url = f"{self.base_url}/?crlf_test={crlf_payload}"
                    async with session.get(
                        test_url,
                        timeout=aiohttp.ClientTimeout(total=10)
                    ) as resp:
                        # Check response headers for injected content
                        raw_headers = dict(resp.headers)

                        # Look for unusual header names that might indicate CRLF injection took effect
                        unusual_headers = [h for h in raw_headers.keys() 
                                          if any(keyword in h.lower() for keyword in 
                                                 ['injected', 'forged', 'set-cookie', 'status'])]

                        if unusual_headers:
                            findings.append({
                                "title": f"CRLF Injection Detected in Response Headers",
                                "severity": "HIGH",
                                "detail": (
                                    f"Sending a CRLF-encoded payload resulted in unexpected headers: {unusual_headers}. "
                                    "This suggests the server may be vulnerable to HTTP response splitting and log line injection."
                                ),
                                "explanation": (
                                    "You are vulnerable because CRLF characters (%0D%0A) that are not properly sanitized can allow attackers "
                                    "to inject new lines into HTTP headers and server logs. This enables log forging, where an attacker creates "
                                    "fake log entries to hide malicious activity, suppress security alerts, or mislead incident responders."
                                )
                            })
                            break

                        # Also check if the raw CRLF payload appears in body unencoded
                        decoded_payload = crlf_payload.replace("%0D", "\r").replace("%0A", "\n")
                        body = await resp.text()
                        if decoded_payload in body and "<" not in body:
                            findings.append({
                                "title": f"CRLF Characters Passed Through Unsanitized",
                                "severity": "MEDIUM",
                                "detail": (
                                    f"CRLF characters from the query parameter were passed through to the response unencoded. "
                                    "This indicates insufficient input sanitization."
                                ),
                                "explanation": (
                                    "You are vulnerable because unsanitized CRLF characters in user input can corrupt log entries, "
                                    "create multi-line log records where single lines are expected, and potentially enable injection attacks "
                                    "in both logging systems and any interfaces that display logged data."
                                )
                            })
                            break

                except Exception:
                    continue

            # Test for structured log format indicators in responses
            try:
                async with session.get(
                    self.base_url,
                    timeout=aiohttp.ClientTimeout(total=10)
                ) as resp:
                    body = await resp.text()

                    # Check if response contains JSON-like log structures (indicates logging framework exposure)
                    json_log_patterns = [
                        r'"timestamp"\s*:',
                        r'"level"\s*:.*"(?:INFO|WARN|ERROR|DEBUG)',
                        r'"message"\s*:',
                        r'"logger"\s*:',
                        r'"thread"\s*:',
                    ]

                    json_indicators = [p for p in json_log_patterns if re.search(p, body)]
                    if len(json_indicators) >= 2:
                        findings.append({
                            "title": "Structured Log Format Detected in Response",
                            "severity": "HIGH",
                            "detail": (
                                f"The HTTP response contains structured log formatting patterns ({len(json_indicators)} indicators found). "
                                "This suggests that logging framework output may be leaking into user-facing responses."
                            ),
                            "explanation": (
                                "You are vulnerable because when log-formatted data appears in HTTP responses, it indicates that the logging "
                                "subsystem is not properly isolated from response generation. This can expose timestamps, log levels, internal "
                                "component names, thread IDs, and potentially sensitive contextual data to external observers."
                            )
                        })
            except Exception:
                pass

        return findings

    # ────────────────────────────────────────────────
    #  Sub-Test 7: Audit Trail Indicators Assessment
    #  Evaluates whether the application provides evidence of comprehensive
    #  request logging, session tracking, and security event recording.
    # ────────────────────────────────────────────────
    async def _check_audit_trail_indicators(self) -> List[Dict]:
        findings = []

        async with aiohttp.ClientSession() as session:
            # 1. Check for Date/Last-Modified headers (indicates timestamp logging capability)
            try:
                async with session.get(
                    self.base_url,
                    timeout=aiohttp.ClientTimeout(total=10)
                ) as resp:
                    date_header = resp.headers.get("Date", "")
                    last_modified = resp.headers.get("Last-Modified", "")

                    if not date_header:
                        findings.append({
                            "title": "Missing Date Header in HTTP Response",
                            "severity": "LOW",
                            "detail": (
                                "The 'Date' header is absent from the HTTP response. While required by HTTP/1.1 specification, "
                                "its absence may indicate incomplete request/response timestamping."
                            ),
                            "explanation": (
                                "You are vulnerable because without reliable timestamps on responses, correlating events across "
                                "distributed systems becomes difficult. Accurate timing is essential for security audit trails and "
                                "incident timeline reconstruction."
                            )
                        })

                    # 2. Check ETag header presence (indicates content versioning)
                    etag = resp.headers.get("ETag", "")
                    if not etag:
                        findings.append({
                            "title": "Missing ETag Header — No Content Version Indicator",
                            "severity": "INFO",
                            "detail": "The response does not include an ETag header for content versioning.",
                            "explanation": (
                                "While not directly a logging issue, missing content versioning headers can make it harder to track "
                                "when page content changes — an important aspect of change detection in security monitoring."
                            )
                        })

            except Exception:
                pass

            # 3. Test if the server logs different HTTP methods (probing method diversity)
            test_methods = ["GET", "HEAD", "OPTIONS", "PUT", "DELETE", "PATCH"]
            method_responses = {}

            for method in test_methods:
                try:
                    async with session.request(
                        method,
                        self.base_url,
                        timeout=aiohttp.ClientTimeout(total=10)
                    ) as resp:
                        method_responses[method] = {
                            "status": resp.status,
                            "has_request_id": any(h.lower() in [k.lower() for k in resp.headers.keys()] 
                                                 for h in self.trace_headers)
                        }
                except Exception:
                    method_responses[method] = {"status": None, "error": True}

            # Check if unsupported methods return appropriate status codes with logging evidence
            unsupported_methods = []
            for method in ["PUT", "DELETE", "PATCH"]:
                if method in method_responses and method_responses[method]["status"] is not None:
                    status = method_responses[method]["status"]
                    if status == 405 or status == 403:
                        pass  # Properly handled
                    elif status == 200:
                        unsupported_methods.append(method)

            if unsupported_methods:
                findings.append({
                    "title": f"HTTP Methods Accepted Without Appropriate Logging Evidence — {', '.join(unsupported_methods)}",
                    "severity": "MEDIUM",
                    "detail": (
                        f"The server returns HTTP 200 for methods that may not be expected ({', '.join(unsupported_methods)}). "
                        "This suggests either overly permissive method handling or insufficient request logging for non-GET requests."
                    ),
                    "explanation": (
                        "You are vulnerable because when the application accepts unexpected HTTP methods without proper logging, "
                        "it creates blind spots in security monitoring. Write operations (PUT, DELETE, PATCH) should always be logged "
                        "with full request details to support audit trails and detect unauthorized data modifications."
                    )
                })

            # 4. Check for Cache-Control headers that may affect log accuracy
            try:
                async with session.get(
                    self.base_url,
                    timeout=aiohttp.ClientTimeout(total=10)
                ) as resp:
                    cache_control = resp.headers.get("Cache-Control", "")

                    if "no-store" not in cache_control.lower() and "private" not in cache_control.lower():
                        findings.append({
                            "title": "Cache-Control May Affect Log Accuracy for Sensitive Pages",
                            "severity": "LOW",
                            "detail": (
                                f"The Cache-Control header is '{cache_control}'. Without 'no-store' or 'private', "
                                "responses may be cached, potentially causing logged request counts to not match actual user interactions."
                            ),
                            "explanation": (
                                "You are vulnerable because when responses are cached by intermediate proxies or browsers, "
                                "the server-side logs will not record every user access. This creates gaps in the audit trail that "
                                "can obscure attack patterns and make forensic analysis incomplete."
                            )
                        })
            except Exception:
                pass

            # 5. Check if cookies contain session identifiers (indicates session tracking)
            try:
                async with session.get(
                    self.base_url,
                    timeout=aiohttp.ClientTimeout(total=10)
                ) as resp:
                    set_cookies = resp.headers.get_all("Set-Cookie") or []

                    session_cookie_indicators = [
                        "session", "sess", "sid", "jsessionid", "phpsessid", 
                        "asp.net_sessionid", "connect.sid"
                    ]

                    session_cookies_found = []
                    for cookie in set_cookies:
                        cookie_name = cookie.split(";")[0].split("=")[0].strip().lower()
                        if any(indicator in cookie_name for indicator in session_cookie_indicators):
                            session_cookies_found.append(cookie_name)

                    if not session_cookies_found and not set_cookies:
                        findings.append({
                            "title": "No Session Cookies Detected on Initial Request",
                            "severity": "INFO",
                            "detail": (
                                "The initial response did not include any Set-Cookie headers. While this may be expected for stateless APIs, "
                                "it indicates that session-based audit tracking may not be in place."
                            ),
                            "explanation": (
                                "You are vulnerable because without session identifiers, correlating multiple requests from the same user "
                                "becomes challenging. Session IDs enable comprehensive audit trails by linking all actions performed during a single user session."
                            )
                        })

            except Exception:
                pass

        return findings

    # ────────────────────────────────────────────────
    #  Sub-Test 8: Security-Relevant Response Headers Analysis
    #  Evaluates headers that indicate the presence of security monitoring,
    #  request validation, and event correlation infrastructure.
    # ────────────────────────────────────────────────
    async def _check_security_event_headers(self) -> List[Dict]:
        findings = []

        async with aiohttp.ClientSession() as session:
            try:
                async with session.get(
                    self.base_url,
                    timeout=aiohttp.ClientTimeout(total=15)
                ) as resp:
                    all_header_names_lower = [h.lower() for h in resp.headers.keys()]

                    # 1. Check for Content-Security-Policy (CSP) reporting indicators
                    csp = resp.headers.get("Content-Security-Policy", "")
                    csp_report_only = resp.headers.get("Content-Security-Policy-Report-Only", "")
                    report_to = resp.headers.get("Report-To", "")

                    if not csp and not csp_report_only:
                        findings.append({
                            "title": "No Content-Security-Policy Header Detected",
                            "severity": "MEDIUM",
                            "detail": (
                                "Neither 'Content-Security-Policy' nor 'Content-Security-Policy-Report-Only' headers were found. "
                                "CSP provides a reporting mechanism that feeds into security event logging."
                            ),
                            "explanation": (
                                "You are vulnerable because CSP violation reports provide automated, real-time alerts about script injection "
                                "attempts, inline style execution, and other policy violations. Without CSP reporting, these events may go "
                                "undetected in your security monitoring infrastructure."
                            )
                        })

                    if csp:
                        # Check if CSP includes a report-uri or report-to directive
                        if "report-uri" not in csp.lower() and "report-to" not in csp.lower():
                            findings.append({
                                "title": "CSP Present but Missing Reporting Directive",
                                "severity": "MEDIUM",
                                "detail": ("The Content-Security-Policy header is present but does not include a 'report-uri' or "
                                    "'report-to' directive. CSP violations will be enforced silently without generating security events."
                                ),
                                "explanation": (
                                    "You are vulnerable because without a reporting endpoint, CSP violations are handled by blocking the offending resource "
                                    "but no log entry or alert is generated. This means your security monitoring infrastructure receives no visibility into "
                                    "policy violations, making it impossible to detect and investigate potential injection attacks that trigger CSP blocks."
                                )
                            })

                    # 2. Check Report-To header for structured event reporting
                    if not report_to and (csp or csp_report_only):
                        findings.append({
                            "title": "Missing Report-To Header for Structured Security Event Reporting",
                            "severity": "LOW",
                            "detail": (
                                "The 'Report-To' header is absent. Modern browsers use this header to deliver structured reports "
                                "(CSP, NEL, Deprecation, etc.) to a designated endpoint."
                            ),
                            "explanation": (
                                "You are vulnerable because without Report-To configuration, the browser has no designated endpoint for delivering "
                                "structured security reports. This limits your ability to collect comprehensive security telemetry from client browsers."
                            )
                        })

                    # 3. Check Network Error Logging (NEL) header
                    nel_header = resp.headers.get("NEL", "")
                    if not nel_header:
                        findings.append({
                            "title": "Network Error Logging (NEL) Not Configured",
                            "severity": "INFO",
                            "detail": (
                                "The 'NEL' header is missing. Network Error Logging allows browsers to report connection failures, "
                                "timeouts, and other network-level issues to a server endpoint."
                            ),
                            "explanation": (
                                "You are vulnerable because without NEL, your security monitoring lacks visibility into client-side network errors "
                                "that may indicate DNS hijacking, TLS interception, man-in-the-middle attacks, or availability issues. "
                                "NEL provides an automated channel for collecting this telemetry from end users."
                            )
                        })

                    # 4. Check Permissions-Policy header (formerly Feature-Policy)
                    permissions_policy = resp.headers.get("Permissions-Policy", "")
                    feature_policy = resp.headers.get("Feature-Policy", "")
                    if not permissions_policy and not feature_policy:
                        findings.append({
                            "title": "No Permissions-Policy Header Detected",
                            "severity": "INFO",
                            "detail": (
                                "Neither 'Permissions-Policy' nor its predecessor 'Feature-Policy' header was found. "
                                "These headers control which browser features can be used and generate violation reports."
                            ),
                            "explanation": (
                                "You are vulnerable because without Permissions-Policy, browsers do not report when restricted features "
                                "(camera, microphone, geolocation, etc.) are accessed. Violation reports from these policies contribute to "
                                "the security event logging infrastructure and help detect unauthorized feature access."
                            )
                        })

                    # 5. Check Cross-Origin-Opener-Policy (COOP) for isolation reporting
                    coop = resp.headers.get("Cross-Origin-Opener-Policy", "")
                    if not coop:
                        findings.append({
                            "title": "Missing Cross-Origin-Opener-Policy — No Cross-Origin Isolation Reporting",
                            "severity": "INFO",
                            "detail": (
                                "The 'Cross-Origin-Opener-Policy' header is absent. This header helps isolate browsing contexts "
                                "and its absence may indicate limited cross-origin security event visibility."
                            ),
                            "explanation": (
                                "You are vulnerable because without COOP, the application cannot leverage browser-level isolation mechanisms "
                                "that generate security-relevant events. Cross-origin attacks may not be properly logged or alerted on."
                            )
                        })

                    # 6. Check X-Content-Type-Options (prevents MIME sniffing — affects log accuracy)
                    xcto = resp.headers.get("X-Content-Type-Options", "")
                    if xcto.lower() != "nosniff":
                        findings.append({
                            "title": "X-Content-Type-Options Not Set to 'nosniff'",
                            "severity": "LOW",
                            "detail": (
                                f"The header value is '{xcto}' or missing. Without 'nosniff', browsers may MIME-sniff responses, "
                                "potentially executing content that was logged as a different type."
                            ),
                            "explanation": (
                                "You are vulnerable because when MIME sniffing is allowed, the actual content type processed by the browser "
                                "may differ from what the server logs record. This discrepancy can cause security events to be misclassified "
                                "in logging and monitoring systems."
                            )
                        })

                    # 7. Check Referrer-Policy (affects what referrer data is logged)
                    referrer_policy = resp.headers.get("Referrer-Policy", "")
                    if not referrer_policy:
                        findings.append({
                            "title": "Missing Referrer-Policy Header — Uncontrolled Referrer Data in Logs",
                            "severity": "LOW",
                            "detail": (
                                "The 'Referrer-Policy' header is not set. Without it, browsers send full referrer URLs including query parameters "
                                "to external origins by default."
                            ),
                            "explanation": (
                                "You are vulnerable because uncontrolled referrer transmission means sensitive data (tokens, IDs, search terms) "
                                "in URLs may be logged and forwarded to third-party servers. This creates an expanded attack surface for log injection "
                                "and increases the amount of sensitive data in security logs that must be protected."
                            )
                        })

                    elif 'no-referrer' in referrer_policy.lower():
                        findings.append({
                            "title": "Referrer-Policy Set to 'no-referrer' — Limited Referrer Logging",
                            "severity": "INFO",
                            "detail": (
                                "While 'no-referrer' protects privacy, it also means no referrer data is available for logging and audit trails."
                            ),
                            "explanation": (
                                "You are vulnerable because without any referrer information, security logs lack context about how users navigated to pages. "
                                "This can make it harder to reconstruct attack paths and user journey timelines during incident investigation."
                            )
                        })

                    # 8. Evaluate overall header coverage score for logging infrastructure
                    critical_logging_headers = [
                        ("Date", bool(resp.headers.get("Date"))),
                        ("Server", bool(resp.headers.get("Server"))),
                        ("Content-Type", bool(resp.headers.get("Content-Type"))),
                        ("Cache-Control", bool(resp.headers.get("Cache-Control"))),
                        ("X-Request-ID or Trace Header", any(h.lower() in all_header_names_lower for h in self.trace_headers)),
                    ]

                    missing_count = sum(1 for _, present in critical_logging_headers if not present)
                    if missing_count >= 3:
                        findings.append({
                            "title": f"Weak Logging Infrastructure — {missing_count} of {len(critical_logging_headers)} Key Headers Missing",
                            "severity": "HIGH",
                            "detail": (
                                f"Missing headers: {', '.join(name for name, present in critical_logging_headers if not present)}. "
                                "A robust logging infrastructure is reflected by comprehensive response metadata."
                            ),
                            "explanation": (
                                "You are vulnerable because missing foundational HTTP headers indicate that the server may not be configured "
                                "for thorough request/response logging. This reduces the fidelity of security event data available for monitoring, "
                                "alerting, and forensic analysis."
                            )
                        })

            except Exception as e:
                findings.append({
                    "title": "Security Event Headers Check Failed",
                    "severity": "info",
                    "detail": f"Could not analyze security event headers: {str(e)}",
                    "explanation": "The scanner could not reach the target to inspect logging-related response headers."
                })

        return findings

    # ────────────────────────────────────────────────
    #  Sub-Test 9: Malformed Request Handling Assessment
    #  Tests how the application handles unusual, malformed, or edge-case
    #  requests — a key indicator of robust logging and alerting.
    # ────────────────────────────────────────────────
    async def _check_malformed_request_handling(self) -> List[Dict]:
        findings = []

        async with aiohttp.ClientSession() as session:
            # Test 1: Oversized headers
            try:
                large_header_value = "A" * 10000
                async with session.get(
                    self.base_url,
                    headers={"X-Large-Header": large_header_value},
                    timeout=aiohttp.ClientTimeout(total=10)
                ) as resp:
                    if resp.status == 400 or resp.status == 431:
                        pass  # Properly handled with appropriate status code
                    elif resp.status == 200:
                        findings.append({
                            "title": "Oversized Headers Accepted Without Rejection",
                            "severity": "MEDIUM",
                            "detail": (
                                f"The server accepted a request with a {len(large_header_value)}-character header value and returned HTTP 200. "
                                "Large headers should be validated and logged as anomalous."
                            ),
                            "explanation": (
                                "You are vulnerable because accepting unusually large headers without logging them as anomalies creates blind spots. "
                                "Attackers use oversized headers for buffer overflow attacks, log flooding, and denial-of-service conditions. "
                                "These events should trigger alerts in your monitoring infrastructure."
                            )
                        })
            except aiohttp.ClientResponseError:
                pass  # Server correctly rejected — no finding needed
            except Exception:
                pass

            # Test 2: Missing Content-Type on POST request
            try:
                async with session.post(
                    self.base_url,
                    data="test-body-content",
                    timeout=aiohttp.ClientTimeout(total=10)
                ) as resp:
                    body = await resp.text()

                    if resp.status == 200 and len(body) > 5000:
                        findings.append({
                            "title": "Verbose Response to POST Without Content-Type",
                            "severity": "LOW",
                            "detail": (
                                f"A POST request without an explicit Content-Type header returned a {len(body)}-character response. "
                                "This may indicate that the server processes ambiguous requests with detailed diagnostic output."
                            ),
                            "explanation": (
                                "You are vulnerable because verbose responses to malformed or ambiguous requests can expose internal processing details. "
                                "These edge cases should be logged comprehensively and handled with concise, consistent error messages."
                            )
                        })
            except Exception:
                pass

            # Test 3: Requests with unusual content types
            unusual_content_types = [
                "application/xml",
                "text/plain",
                "multipart/form-data; boundary=----TestBoundary12345",
                "image/png"
            ]

            for ct in unusual_content_types:
                try:
                    async with session.post(
                        self.base_url,
                        data="test-payload",
                        headers={"Content-Type": ct},
                        timeout=aiohttp.ClientTimeout(total=10)
                    ) as resp:
                        if resp.status == 415 or resp.status == 400:
                            pass  # Properly rejected with appropriate status
                        elif resp.status == 200:
                            body = await resp.text()

                            # Check if the response reveals how the content type was handled
                            if "content" in body.lower() and ("type" in body.lower() or "format" in body.lower()):
                                findings.append({
                                    "title": f"Content-Type Handling Details Revealed for '{ct}'",
                                    "severity": "LOW",
                                    "detail": (
                                        f"The server accepted an unusual Content-Type ('{ct}') and the response body references content type or format handling."
                                    ),
                                    "explanation": (
                                        "You are vulnerable because revealing how different content types are processed provides attackers with information "
                                        "about input validation logic. These processing decisions should be logged internally without exposing details to clients."
                                    )
                                })
                            break  # One finding for this pattern is sufficient

                except Exception:
                    continue

            # Test 4: Empty request body on endpoints that expect data
            try:
                async with session.post(
                    urljoin(self.base_url, "/login"),
                    data="",
                    headers={"Content-Type": "application/json"},
                    timeout=aiohttp.ClientTimeout(total=10)
                ) as resp:
                    if resp.status == 400 or resp.status == 422:
                        pass  # Proper validation response
                    elif resp.status == 500:
                        body = await resp.text()
                        findings.append({
                            "title": "Server Error on Empty Request Body at /login",
                            "severity": "HIGH",
                            "detail": (
                                f"Sending an empty request body to '/login' resulted in HTTP {resp.status}. "
                                f"The response body ({len(body)} chars) may contain diagnostic information."
                            ),
                            "explanation": (
                                "You are vulnerable because server errors triggered by edge-case inputs indicate that error handling is not graceful. "
                                "These conditions should return structured validation errors and be logged with full context for security monitoring."
                            )
                        })
            except Exception:
                pass

            # Test 5: Requests with duplicate headers
            try:
                async with session.get(
                    self.base_url,
                    headers=[("Accept", "text/html"), ("Accept", "application/json")],
                    timeout=aiohttp.ClientTimeout(total=10)
                ) as resp:
                    if resp.status == 400:
                        pass
                    elif resp.status == 200:
                        findings.append({
                            "title": "Duplicate Headers Accepted Without Validation",
                            "severity": "INFO",
                            "detail": (
                                "The server accepted a request with duplicate 'Accept' headers without returning an error. "
                                "This behavior should be logged as it may affect content negotiation."
                            ),
                            "explanation": (
                                "You are vulnerable because inconsistent handling of duplicate headers can lead to unpredictable behavior. "
                                "These edge cases contribute to the logging and alerting surface — they should be recorded for anomaly detection."
                            )
                        })
            except Exception:
                pass

        return findings

    # ────────────────────────────────────────────────
    #  Sub-Test 10: Sensitive Data Exposure in Responses
    #  Checks whether potentially sensitive data (IPs, paths, internal IDs)
    #  appears in response bodies or headers where it could be logged insecurely.
    # ────────────────────────────────────────────────
    async def _check_sensitive_data_exposure_in_responses(self) -> List[Dict]:
        findings = []

        async with aiohttp.ClientSession() as session:
            try:
                async with session.get(
                    self.base_url,
                    timeout=aiohttp.ClientTimeout(total=15)
                ) as resp:
                    body = await resp.text()
                    body_lower = body.lower()

                    # 1. Check for IP address exposure in response body
                    ip_pattern = r'\b(?:\d{1,3}\.){3}\d{1,3}\b'
                    found_ips = re.findall(ip_pattern, body)

                    # Filter out common non-sensitive IPs (like CDN ranges, well-known addresses)
                    internal_ip_patterns = [
                        r'^10\.', r'^172\.(?:1[6-9]|2\d|3[01])\.', r'^192\.168\.'
                    ]

                    sensitive_ips = []
                    for ip in found_ips:
                        if any(re.match(p, ip) for p in internal_ip_patterns):
                            sensitive_ips.append(ip)

                    if sensitive_ips:
                        findings.append({
                            "title": f"Internal IP Addresses Found in Response Body",
                            "severity": "MEDIUM",
                            "detail": (
                                f"The response body contains what appear to be internal/private IP addresses: "
                                f"{', '.join(set(sensitive_ips)[:5])}. These may indicate backend server exposure."
                            ),
                            "explanation": (
                                "You are vulnerable because exposing internal IP addresses in responses reveals network topology information. "
                                "When these IPs also appear in logs, they expand the sensitive data surface that must be protected and monitored. "
                                "Internal infrastructure details should not be visible to external clients."
                            )
                        })

                    # 2. Check for email address exposure (PII in logs)
                    email_pattern = r'\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Z|a-z]{2,}\b'
                    found_emails = re.findall(email_pattern, body)

                    if found_emails:
                        findings.append({
                            "title": f"Email Addresses Detected in Response — PII Logging Concern",
                            "severity": "LOW",
                            "detail": (
                                f"The response contains {len(found_emails)} email address(es): "
                                f"{', '.join(found_emails[:3])}. When these appear in logged responses, they constitute PII exposure."
                            ),
                            "explanation": (
                                "You are vulnerable because Personal Identifiable Information (PII) like email addresses that appear in HTTP responses "
                                "will also be captured in server logs, access logs, and proxy logs — increasing the sensitive data surface."
                            ),
                            "explanation": (
                                "You are vulnerable because Personal Identifiable Information (PII) like email addresses that appear in HTTP responses "
                                "will also be captured in server logs, access logs, and proxy logs. This increases the sensitive data surface that must "
                                "be protected. Ensure your logging infrastructure applies masking or redaction for PII fields, and that log retention "
                                "policies comply with relevant privacy regulations (GDPR, CCPA, etc.)."
                            )
                        })

                    # 3. Check for file path exposure in response body
                    file_path_patterns = [
                        (r'(?:/var/www|/home/\w+|/usr/local)', "Unix/Linux File System Path"),
                        (r'C:\\\\(?:inetpub|wwwroot|xampp|apache)', "Windows Web Server Path"),
                        (r'/tmp/', "Temporary Directory Reference"),
                        (r'file://[^\s<>"\']+',"File URI in Response"),
                    ]

                    for pattern, path_type in file_path_patterns:
                        if re.search(pattern, body):
                            findings.append({
                                "title": f"{path_type} Detected in Response Body",
                                "severity": "MEDIUM",
                                "detail": (
                                    f"The response body contains what appears to be a {path_type.lower()}. "
                                    "File paths logged alongside responses increase the sensitive data surface."
                                ),
                                "explanation": (
                                    "You are vulnerable because file system paths in responses reveal server configuration details. When these paths "
                                    "are also captured in logs, they contribute to information disclosure that can aid attackers in profiling your infrastructure. "
                                    "Ensure log sanitization removes or masks internal path references."
                                )
                            })
                            break  # One finding for file path exposure is sufficient

                    # 4. Check for version numbers in response body (framework/library versions)
                    version_patterns = [
                        (r'version\s*[=:]\s*[\d]+(?:\.[\d]+)*', "Generic Version Number"),
                        (r'jQuery.*v?([\d.]+)', "jQuery Version"),
                        (r'Bootstrap.*v?([\d.]+)', "Bootstrap Version"),
                        (r'React.*version\s*([\d.]+)', "React Version"),
                    ]

                    detected_versions = []
                    for pattern, ver_type in version_patterns:
                        if re.search(pattern, body, re.IGNORECASE):
                            detected_versions.append(ver_type)

                    if detected_versions:
                        findings.append({
                            "title": f"Library/Framework Versions Exposed in Response Body",
                            "severity": "LOW",
                            "detail": (
                                f"The response body reveals version information for: {', '.join(detected_versions)}. "
                                "Version details in responses are also captured in logs."
                            ),
                            "explanation": (
                                "You are vulnerable because exposing library and framework versions helps attackers identify known vulnerabilities. "
                                "When this data is logged, it adds to the information available for reconnaissance. Consider removing version numbers "
                                "from production builds and ensuring log parsers do not retain unnecessary version details."
                            )
                        })

                    # 5. Check for UUID/GUID exposure (internal identifiers)
                    uuid_pattern = r'[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}'
                    found_uuids = re.findall(uuid_pattern, body)

                    if len(found_uuids) > 3:
                        findings.append({
                            "title": f"Multiple UUID/GUID Values Detected in Response ({len(found_uuids)} found)",
                            "severity": "INFO",
                            "detail": (
                                f"The response contains {len(found_uuids)} UUID/GUID values. These may represent internal identifiers, "
                                "database keys, or session tokens that are logged with each request."
                            ),
                            "explanation": (
                                "You are vulnerable because a high volume of internal identifiers in responses suggests they are being included "
                                "in logged data without evaluation of sensitivity. Ensure that UUIDs and other internal IDs in logs are classified "
                                "appropriately and access-controlled within your logging infrastructure."
                            )
                        })

                    # 6. Check for password/credential-related strings in response body
                    credential_patterns = [
                        (r'(?:password|passwd|pwd)\s*[=:]', "Password Field Reference"),
                        (r'secret\s*(?:key|token)', "Secret Key/Token Reference"),
                        (r'api[_-]?key\s*[=:]', "API Key Reference"),
                        (r'auth(?:orization)?\s*[=:]', "Authorization Field Reference"),
                    ]

                    cred_indicators = []
                    for pattern, cred_type in credential_patterns:
                        if re.search(pattern, body_lower):
                            cred_indicators.append(cred_type)

                    if cred_indicators:
                        findings.append({
                            "title": f"Credential-Related Data Detected in Response Body",
                            "severity": "HIGH",
                            "detail": (
                                f"The response body contains references to credential-related data: {', '.join(cred_indicators)}. "
                                "If these values are logged, they may expose sensitive authentication information."
                            ),
                            "explanation": (
                                "You are vulnerable because credential-related fields in responses indicate that authentication data may be visible "
                                "in the response stream. When such data is captured in logs without proper masking, it creates a significant security risk. "
                                "Ensure your logging infrastructure applies redaction for any fields containing passwords, tokens, API keys, or secrets."
                            )
                        })

                    # 7. Check for database connection string patterns
                    db_conn_patterns = [
                        r'(?:mysql|postgresql|mongodb|sqlite)://',
                        r'Server=.*;Database=.*;User=.*;Password=',
                        r'jdbc:',
                        r'Data Source=.*;Initial Catalog=',
                    ]

                    for pattern in db_conn_patterns:
                        if re.search(pattern, body, re.IGNORECASE):
                            findings.append({
                                "title": f"Database Connection String Pattern Detected",
                                "severity": "CRITICAL",
                                "detail": (
                                    "The response body contains what appears to be a database connection string or configuration pattern. "
                                    "This may include credentials, server names, and database identifiers."
                                ),
                                "explanation": (
                                    "You are vulnerable because database connection strings often contain embedded credentials, server addresses, "
                                    "and database names. If this data is logged, it represents a critical exposure of sensitive infrastructure details. "
                                    "Connection strings should never appear in user-facing responses and must be masked or excluded from logs."
                                )
                            })
                            break

                    # 8. Check response headers for internal server/host references
                    for header_name in resp.headers.keys():
                        header_value = resp.headers.get(header_name, "")

                        # Check for internal hostnames/IPs in custom headers
                        if re.search(ip_pattern, header_value):
                            header_ips = re.findall(ip_pattern, header_value)
                            internal_header_ips = [ip for ip in header_ips 
                                                  if any(re.match(p, ip) for p in internal_ip_patterns)]

                            if internal_header_ips:
                                findings.append({
                                    "title": f"Internal IP Address in Response Header '{header_name}'",
                                    "severity": "MEDIUM",
                                    "detail": (
                                        f"The response header '{header_name}' contains internal IP address(es): "
                                        f"{', '.join(set(internal_header_ips))}. Internal network details should not be exposed."
                                    ),
                                    "explanation": (
                                        "You are vulnerable because internal IP addresses in HTTP headers reveal backend infrastructure topology. "
                                        "When these headers are logged, they contribute to the exposure of sensitive network configuration data. "
                                        "Remove or sanitize custom headers that contain internal addressing information."
                                    )
                                })
                                break  # One finding for header IP exposure is enough

            except Exception as e:
                findings.append({
                    "title": "Sensitive Data Exposure Check Failed",
                    "severity": "info",
                    "detail": f"Could not analyze response body for sensitive data: {str(e)}",
                    "explanation": "The scanner could not reach the target to inspect response content."
                })

        return findings

    # ────────────────────────────────────────────────
    #  Helper: Calculate Overall Risk Level
    #  Evaluates all findings and assigns an aggregate risk rating.
    # ────────────────────────────────────────────────
    def _calculate_risk(self, findings: List[Dict]) -> str:
        """
        Determine the overall risk level based on finding severities.

        Priority order: CRITICAL > HIGH > MEDIUM > LOW > INFO
        Returns the highest severity found across all sub-tests.
        If no substantive findings exist (only INFO), returns "LOW".
        """
        if not findings:
            return "LOW"

        # Normalize severity values to uppercase for consistent comparison
        severities = [f.get("severity", "info").upper() for f in findings]

        # Filter out informational-only entries for risk calculation
        substantive_severities = [s for s in severities if s not in ("INFO",)]

        if not substantive_severities:
            return "LOW"

        # Return the highest severity found
        if "CRITICAL" in substantive_severities:
            return "CRITICAL"
        elif "HIGH" in substantive_severities:
            return "HIGH"
        elif "MEDIUM" in substantive_severities:
            return "MEDIUM"
        else:
            return "LOW"