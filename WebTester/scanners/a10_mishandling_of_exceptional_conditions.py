"""
A10:2025 - Mishandling of Exceptional Conditions Scanner
========================================================
Performs exhaustive checks for how applications handle errors including:
- 1.Verbose / Stack-Trace Error Messages (Information Disclosure)
- 2.Default & Framework Error Pages
- 3.Custom vs Generic Error Responses
- 4.Error Handling on Non-Existent Routes (404, 500, 403, 405)
- 5.Exception Details in API/JSON Endpoints
- 6.HTTP Status Code Accuracy vs Response Body Content
- 7.Resource Exhaustion & Timeout Behavior
- 8.Debug / Trace Mode Exposure
- 9.Error Page Information Leakage (file paths, server version, framework)

Author: Principal Cybersecurity Expert
"""

import asyncio
import aiohttp
import re
from typing import List, Dict, Any


class A10ExceptionalConditionsScanner:
    """Detailed scanner for OWASP A10:2025 Mishandling of Exceptional Conditions."""

    def __init__(self, target: str):
        self.target = target.strip()
        # Normalize base URL: if only IP/domain is given, prepend http://
        if not self.target.startswith(('http://', 'https://')):
            self.base_url = f"http://{self.target}"
        else:
            self.base_url = self.target

    async def run_scan(self) -> Dict[str, Any]:
        """Execute all A10 sub-tests and aggregate findings."""
        findings = []

        # Run all detailed checks concurrently for speed + depth
        tasks = [
            self._check_verbose_error_messages(),
            self._check_stack_trace_exposure(),
            self._check_default_framework_pages(),
            self._check_nonexistent_routes(),
            self._check_http_status_code_accuracy(),
            self._check_debug_mode_exposure(),
            self._check_error_page_info_leakage(),
            self._check_resource_exhaustion_behavior()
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
                    "explanation": "The scanner encountered an unexpected condition while testing exceptional conditions."
                })

        # Determine overall risk level based on findings
        risk_level = self._calculate_risk(findings)

        return {
            "category": "A10",
            "title": "Mishandling of Exceptional Conditions",
            "findings": findings,
            "summary": f"Completed A10 scan. Found {len(findings)} potential exceptional condition issue(s).",
            "risk_level": risk_level
        }
        # ────────────────────────────────────────────────
    #  Sub-Test 1: Verbose Error Messages
    # ────────────────────────────────────────────────
    async def _check_verbose_error_messages(self) -> List[Dict]:
        """
        Tests whether the application returns overly verbose error messages
        that disclose internal implementation details, file paths, or server info.
        
        Sends requests to deliberately malformed endpoints and inspects responses
        for patterns indicative of verbose errors (full paths, version strings, etc.).
        """
        findings = []

        # Payloads designed to provoke error conditions
        error_provoking_paths = [
            "/nonexistent-page-that-should-trigger-error",
            "/?invalid_param=<script>alert('XSS')</script>",
            "/api/nonexistent-endpoint",
            "/page?id=9999999999",
            "/search?q=" + "A" * 500,
        ]

        verbose_patterns = [
            (r'[/\\](?:src|lib|app|var|www|home|usr|etc)[/\\]', "File System Path Disclosure"),
            (r'(?:java\.|python|php|node(?:js)?|ruby|asp\.)', "Runtime / Language Exposure"),
            (r'version\s*[\d.]+', "Version Information in Error Body"),
            (r'at\s+\w+\.\w+\(', "Method/Function Call Stack Pattern"),
        ]

        async with aiohttp.ClientSession() as session:
            for path in error_provoking_paths:
                try:
                    url = f"{self.base_url}{path}"
                    async with session.get(url, timeout=aiohttp.ClientTimeout(total=10)) as resp:
                        body = await resp.text()

                        # Only flag if the response is an error (4xx or 5xx) AND verbose
                        if resp.status >= 400:
                            for pattern, label in verbose_patterns:
                                if re.search(pattern, body, re.IGNORECASE):
                                    findings.append({
                                        "title": f"Verbose Error Message — {label}",
                                        "severity": "high",
                                        "detail": (
                                            f"When requesting '{path}' (HTTP {resp.status}), the error response body "
                                            f"contains patterns matching '{label}'. This suggests internal details are "
                                            f"being disclosed to end users."
                                        ),
                                        "explanation": (
                                            "You are vulnerable because verbose error messages reveal internal implementation "
                                            "details such as file system paths, programming language/runtime names, or version "
                                            "numbers. Attackers use this information to fingerprint the technology stack and "
                                            "craft targeted exploits."
                                        )
                                    })
                                    break  # One finding per path is sufficient

                except Exception:
                    pass

        return findings

    # ────────────────────────────────────────────────
    #  Sub-Test 2: Stack Trace Exposure
    # ────────────────────────────────────────────────
    async def _check_stack_trace_exposure(self) -> List[Dict]:
        """
        Actively probes the application for full stack traces in error responses.
        
        Checks for patterns common to Java, Python, PHP, Node.js, .NET, and Ruby
        stack traces which disclose call chains, file paths, line numbers, and class names.
        """
        findings = []

        # Stack trace signatures per technology
        stack_trace_signatures = [
            (r'Traceback\s+\(most recent call last\)', "Python"),
            (r'at\s+[\w.$]+\(.*?\.\d+\)', "Java/JVM"),
            (r'(?:Error|TypeError|ReferenceError)\s+:\s+.+\n\s+at\s+', "Node.js / JavaScript"),
            (r'Stack trace:', ".NET / ASP.NET"),
            (r'#\d+\s+(?:require|include)', "PHP"),
            (r'from\s+[^\s]+:\d+:in\s+', "Ruby on Rails"),
            (r'(?:Exception|Fatal error)\s+in\s+[^\s]+\s+on\s+line\s+\d+', "Generic Stack Trace Pattern"),
        ]

        # Trigger errors by requesting obviously bad URLs
        trigger_paths = [
            "/trigger-error-nonexistent",
            "/api/v1/nonexistent",
            "/?debug=1&error=true",
            "/page.html?id=<invalid>",
        ]

        async with aiohttp.ClientSession() as session:
            for path in trigger_paths:
                try:
                    url = f"{self.base_url}{path}"
                    async with session.get(url, timeout=aiohttp.ClientTimeout(total=10)) as resp:
                        body = await resp.text()

                        # Stack traces usually appear on 5xx errors but can leak into 4xx too
                        if resp.status >= 400:
                            for pattern, tech in stack_trace_signatures:
                                matches = re.search(pattern, body, re.IGNORECASE | re.MULTILINE)
                                if matches:
                                    findings.append({
                                        "title": f"Stack Trace Exposure — {tech}",
                                        "severity": "critical",
                                        "detail": (
                                            f"When requesting '{path}' (HTTP {resp.status}), a full stack trace was detected "
                                            f"in the response body matching the pattern for {tech}. This exposes internal call chains, "
                                            f"file paths, and line numbers."
                                        ),
                                        "explanation": (
                                            f"You are vulnerable because exposing raw stack traces to users reveals deep internal "
                                            f"details about your application architecture. Attackers can use this information to map "
                                            f"application logic, identify framework versions, discover file system structures, and "
                                            f"infer database schemas — all of which aid in crafting precise attacks."
                                        )
                                    })
                                    break  # One finding per path is sufficient

                except Exception:
                    pass

        return findings
        # ────────────────────────────────────────────────
    #  Sub-Test 3: Default & Framework Error Pages
    # ────────────────────────────────────────────────
    async def _check_default_framework_pages(self) -> List[Dict]:
        """
        Detects whether the application is serving default framework or server error pages.
        
        Default pages from Apache, Nginx, Tomcat, IIS, Express, Django, Flask, etc., indicate
        that custom error handling has not been configured — a sign of incomplete deployment
        and potential information leakage.
        """
        findings = []

        # Signatures of default framework/server pages
        default_page_signatures = [
            (r'Welcome to(?:\s+)?Nginx', "Nginx Default Page"),
            (r'It works\!', "Apache Default Page"),
            (r'TypeError:.*?Cannot GET', "Express.js Default Error"),
            (r'Django', "Django Framework Exposure"),
            (r'Flask', "Flask Framework Exposure"),
            (r'(?:HTTP Status |Report )?\d{3} - ', "Tomcat/JSP Default Error Page"),
            (r'<title>IIS Windows Server</title>', "IIS Default Page"),
            (r'Powered by(?: Laravel|Rails|Symfony)', "Framework Branding in Response"),
            (r'Default+Error+Page', "Generic Default Error Page"),
        ]

        async with aiohttp.ClientSession() as session:
            try:
                # Check root page first
                async with session.get(self.base_url, timeout=aiohttp.ClientTimeout(total=10)) as resp:
                    body = await resp.text()
                    for pattern, label in default_page_signatures:
                        if re.search(pattern, body, re.IGNORECASE):
                            findings.append({
                                "title": f"Default Framework Page Detected — {label}",
                                "severity": "medium",
                                "detail": (
                                    f"The root URL ({self.base_url}) appears to serve a default page from {label}. "
                                    f"This indicates that custom error handling or branding has not been configured."
                                ),
                                "explanation": (
                                    "You are vulnerable because default framework pages disclose the underlying technology stack "
                                    "to attackers. This information helps adversaries narrow down known vulnerabilities for your specific "
                                    "framework version and craft more targeted attacks."
                                )
                            })
                            break

                # Also check a deliberately bad route for default error pages
                async with session.get(
                    f"{self.base_url}/__nonexistent_trigger_for_error_page__",
                    timeout=aiohttp.ClientTimeout(total=10)
                ) as resp:
                    body = await resp.text()
                    if resp.status >= 400:
                        for pattern, label in default_page_signatures:
                            if re.search(pattern, body, re.IGNORECASE):
                                findings.append({
                                    "title": f"Default Error Page on Missing Route — {label}",
                                    "severity": "medium",
                                    "detail": (
                                        f"When requesting a non-existent path, the server returned an error page matching "
                                        f"'{label}'. Custom 404/500 pages should replace these defaults."
                                    ),
                                    "explanation": (
                                        "You are vulnerable because default error pages reveal framework and server information. "
                                        "Custom error pages not only improve user experience but also prevent technology stack disclosure."
                                    )
                                })
                                break

            except Exception:
                pass

        return findings

    # ────────────────────────────────────────────────
    #  Sub-Test 4: Non-Existent Routes (404/500 Behavior)
    # ────────────────────────────────────────────────
    async def _check_nonexistent_routes(self) -> List[Dict]:
        """
        Tests how the application handles requests to non-existent routes.
        
        Proper error handling should return appropriate HTTP status codes (404 for missing
        resources, 405 for wrong methods, etc.) without leaking internal details.
        """
        findings = []

        nonexistent_paths = [
            "/this-page-does-not-exist-xyz123",
            "/api/nonexistent-resource-id-999",
            "/static/missing-file.css",
            "/admin/hidden-panel",
        ]

        async with aiohttp.ClientSession() as session:
            for path in nonexistent_paths:
                try:
                    url = f"{self.base_url}{path}"
                    async with session.get(url, timeout=aiohttp.ClientTimeout(total=10)) as resp:
                        body = await resp.text()

                        # Check 1: Does the server return a proper 4xx status?
                        if resp.status == 200:
                            findings.append({
                                "title": f"Incorrect Status Code for Missing Route — {path}",
                                "severity": "high",
                                "detail": (
                                    f"The path '{path}' returned HTTP 200 OK instead of a 4xx error code. "
                                    f"This may indicate that the application is failing silently or routing unknown paths "
                                    f"to a default page without proper status codes."
                                ),
                                "explanation": (
                                    "You are vulnerable because returning 200 OK for non-existent resources can confuse clients, "
                                    "break API consumers, and indicate that the application is not properly validating requested paths. "
                                    "This behavior may also hide errors from monitoring systems."
                                )
                            })

                        # Check 2: Does a 4xx response still contain excessive body content?
                        elif resp.status >= 400 and len(body) > 2000:
                            findings.append({
                                "title": f"Overly Verbose 4xx Response — {path}",
                                "severity": "medium",
                                "detail": (
                                    f"The error response for '{path}' is unusually large ({len(body)} characters). "
                                    f"This may indicate that detailed error information, debug output, or stack traces are included."
                                ),
                                "explanation": (
                                    "You are vulnerable because excessively long error responses often contain internal details such as "
                                    "file paths, variable values, or framework debug information. Error pages should be concise and user-friendly."
                                )
                            })

                except Exception:
                    pass

        return findings
        # ────────────────────────────────────────────────
    #  Sub-Test 5: HTTP Status Code Accuracy vs Response Body Content
    # ────────────────────────────────────────────────
    async def _check_http_status_code_accuracy(self) -> List[Dict]:
        """
        Verifies that the HTTP status code matches the content of the response body.
        
        Mismatches (e.g., 200 OK with an error message, or 500 with empty body) indicate
        poor exception handling where errors are swallowed or incorrectly mapped to status codes.
        """
        findings = []

        test_paths = [
            "/",
            "/index.html",
            "/about",
            "/contact",
            "/api/status",
        ]

        # Patterns that suggest an error despite a success code
        error_body_patterns = [
            r'(?:error|exception|failed|failure|not\s+found)',
            r'<h[1-6][^>]*>\s*(?:Error|Exception|Failed)',
        ]

        async with aiohttp.ClientSession() as session:
            for path in test_paths:
                try:
                    url = f"{self.base_url}{path}"
                    async with session.get(url, timeout=aiohttp.ClientTimeout(total=10)) as resp:
                        body = await resp.text()

                        # 2xx response but body contains error language
                        if 200 <= resp.status < 300:
                            for pattern in error_body_patterns:
                                if re.search(pattern, body, re.IGNORECASE):
                                    findings.append({
                                        "title": f"Status Code / Body Mismatch — {path}",
                                        "severity": "medium",
                                        "detail": (
                                            f"The path '{path}' returned HTTP {resp.status} (success) but the response body "
                                            f"contains error-related language. This suggests exceptions are being caught and displayed "
                                            f"in the page without updating the HTTP status code."
                                        ),
                                        "explanation": (
                                            "You are vulnerable because mismatched status codes confuse clients, API consumers, "
                                            "and monitoring tools. When an application catches exceptions and displays them in the page "
                                            "but still returns a 200 OK, automated systems cannot detect failures, and attackers may infer "
                                            "that error handling is inconsistent or incomplete."
                                        )
                                    })
                                    break  # One finding per path is sufficient

                except Exception:
                    pass

        return findings

    # ────────────────────────────────────────────────
    #  Sub-Test 6: Debug / Trace Mode Exposure
    # ────────────────────────────────────────────────
    async def _check_debug_mode_exposure(self) -> List[Dict]:
        """
        Detects whether the application is running in debug or trace mode, which
        typically produces excessively detailed error output including variable values,
        query parameters, internal URLs, and configuration settings.

        Probes common debug-triggering URL patterns and inspects response headers
        and body content for debug-mode indicators.
        """
        findings = []

        # Headers that commonly indicate debug/trace mode is active
        debug_headers = [
            (r'X-Debug', "Debug Header Present"),
            (r'X-Powered-By', "Technology Stack Revealed via X-Powered-By"),
            (r'Server:\s*(?:Apache|Nginx|IIS|Tomcat)[/\d.]*', "Server Version Exposed in Headers"),
        ]

        # Body patterns that indicate debug mode is active
        debug_body_patterns = [
            (r'debug\s*=\s*(?:true|1|on)', "Debug Flag Set to True/On"),
            (r'(?:app_|APP_)DEBUG', "Application Debug Configuration Active"),
            (r'<pre[^>]*>.*?(?:Traceback|Exception|Error)', "Pre-formatted Error Output (Debug Style)"),
            (r'(?:"debug"\s*:\s*true|"isDebug"\s*:\s*true)', "JSON Debug Flag in Response"),
        ]

        # URL patterns that commonly trigger or reveal debug mode
        debug_trigger_paths = [
            "/?debug=true",
            "/?debug=1",
            "/__debug__",
            "/debug",
            "/trace",
        ]

        async with aiohttp.ClientSession() as session:
            # --- Check response headers on root URL ---
            try:
                async with session.get(self.base_url, timeout=aiohttp.ClientTimeout(total=10)) as resp:
                    body = await resp.text()

                    for header_pattern, label in debug_headers:
                        matched = False
                        for hdr_name, hdr_value in resp.headers.items():
                            combined = f"{hdr_name}: {hdr_value}"
                            if re.search(header_pattern, combined, re.IGNORECASE):
                                matched = True
                                break

                        if matched:
                            findings.append({
                                "title": f"Debug / Trace Indicator — {label}",
                                "severity": "medium",
                                "detail": (
                                    f"The response headers from the root URL contain indicators matching '{label}'. "
                                    f"This may reveal internal configuration or technology stack details."
                                ),
                                "explanation": (
                                    "You are vulnerable because debug-related headers expose information about the server "
                                    "technology, framework version, and operational mode. In production environments, these "
                                    "headers should be stripped to minimize information disclosure."
                                )
                            })

                    # Also check body for debug patterns on root
                    for pattern, label in debug_body_patterns:
                        if re.search(pattern, body, re.IGNORECASE | re.DOTALL):
                            findings.append({
                                "title": f"Debug Mode Active — {label}",
                                "severity": "high",
                                "detail": (
                                    f"The root page response body contains patterns indicating that debug mode is active: '{label}'. "
                                    f"This suggests the application may be running with verbose diagnostic output enabled."
                                ),
                                "explanation": (
                                    "You are vulnerable because when debug mode is enabled in production, error pages often include "
                                    "detailed diagnostic information such as variable dumps, SQL queries, file paths, and configuration "
                                    "values. This gives attackers a detailed map of the application internals."
                                )
                            })

            except Exception:
                pass

            # --- Probe debug-triggering URL patterns ---
            for path in debug_trigger_paths:
                try:
                    url = f"{self.base_url}{path}"
                    async with session.get(url, timeout=aiohttp.ClientTimeout(total=10)) as resp:
                        body = await resp.text()

                        # If a /debug or /__debug__ endpoint returns 200 with substantial content, it's likely exposed
                        if path in ["/__debug__", "/debug"] and resp.status == 200 and len(body) > 500:
                            findings.append({
                                "title": f"Debug Endpoint Exposed — {path}",
                                "severity": "critical",
                                "detail": (
                                    f"The debug endpoint '{path}' is publicly accessible and returned a substantial response "
                                    f"({len(body)} characters). Framework debug tools (e.g., Django Debug Toolbar, Flask-Debug, "
                                    f"Rails Development Assets) should not be reachable in production."
                                ),
                                "explanation": (
                                    "You are vulnerable because exposed debug endpoints often provide deep introspection into the "
                                    "application including request/response cycles, database queries, cache operations, template rendering "
                                    "times, and environment variables. Attackers can use this to reconstruct application logic, identify "
                                    "slow or inefficient code paths, and discover configuration secrets."
                                )
                            })

                        # Check if debug-triggering query strings produce noticeably different (larger) responses
                        elif path.startswith("/?debug") and resp.status == 200:
                            for pattern, label in debug_body_patterns:
                                if re.search(pattern, body, re.IGNORECASE | re.DOTALL):
                                    findings.append({
                                        "title": f"Debug Query Parameter Effective — {label}",
                                        "severity": "medium",
                                        "detail": (
                                            f"The query parameter '{path}' appears to activate debug output. The response contains "
                                            f"patterns matching '{label}', indicating that appending '?debug=true' changes the error behavior."
                                        ),
                                        "explanation": (
                                            "You are vulnerable because if debug parameters can be toggled by simply adding a query string, "
                                            "any user or attacker can activate verbose output. This means error handling behavior differs between "
                                            "debug and non-debug modes, and production may not have disabled this toggle."
                                        )
                                    })
                                    break

                except Exception:
                    pass

        return findings
        # ────────────────────────────────────────────────
    #  Sub-Test 7: Error Page Information Leakage
    # ────────────────────────────────────────────────
    async def _check_error_page_info_leakage(self) -> List[Dict]:
        """
        Examines error pages for leaked information including absolute file paths,
        database connection strings, internal IP addresses, framework names, and
        server software versions.

        This is distinct from stack traces — it looks at what contextual details
        appear even in 'cleaner' error responses that don't include full call stacks.
        """
        findings = []

        # Patterns for common information leakage in error pages
        info_leak_patterns = [
            (r'(?:/var/www|/home/[^\s]+|/usr/local|C:[\\/]Windows[\\/]|/Applications)', "Absolute File System Path"),
            (r'(?:mysql|postgres|mongodb|redis)://[\w.:]+', "Database Connection String / URI"),
            (r'\b(?:password|passwd|pwd)\s*[=:]\s*\S+', "Password Reference in Output"),
            (r'\b\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\b', "IP Address Disclosure"),
            (r'(?:jdbc|sqlite|oracle)://', "JDBC / Database Driver String"),
            (r'(?:"key"|api[_-]?key|secret)[\s"]*[:=]\s*["\']?[A-Za-z0-9]', "API Key / Secret Reference"),
            (r'(?:Laravel|Django|Flask|Express|Spring|Rails|Symfony)\s+[\d.]+', "Framework Version Disclosure"),
        ]

        # Trigger errors to inspect error page content
        trigger_paths = [
            "/nonexistent-error-page-check",
            "/api/invalid-resource-000",
            "/page?error_trigger=1",
        ]

        async with aiohttp.ClientSession() as session:
            for path in trigger_paths:
                try:
                    url = f"{self.base_url}{path}"
                    async with session.get(url, timeout=aiohttp.ClientTimeout(total=10)) as resp:
                        body = await resp.text()

                        if resp.status >= 400:
                            for pattern, label in info_leak_patterns:
                                match = re.search(pattern, body, re.IGNORECASE)
                                if match:
                                    findings.append({
                                        "title": f"Information Leakage in Error Page — {label}",
                                        "severity": "high",
                                        "detail": (
                                            f"When requesting '{path}' (HTTP {resp.status}), the error response contains "
                                            f"'{label}': \"{match.group(0)}\". This information should not be visible to end users."
                                        ),
                                        "explanation": (
                                            "You are vulnerable because error pages that leak internal details such as file paths, "
                                            "database URIs, IP addresses, or framework versions give attackers valuable reconnaissance data. "
                                            "This information helps adversaries build a detailed profile of your infrastructure and application architecture."
                                        )
                                    })

                except Exception:
                    pass

        return findings

    # ────────────────────────────────────────────────
    #  Sub-Test 8: Resource Exhaustion & Timeout Behavior
    # ────────────────────────────────────────────────
    async def _check_resource_exhaustion_behavior(self) -> List[Dict]:
        """
        Tests how the application handles requests that may trigger resource exhaustion.

        Sends deliberately heavy or unusual requests (very long query strings, large payloads,
        rapid repeated calls) and observes whether the server degrades gracefully or crashes
        with unhandled errors. Also checks for proper timeout handling.
        """
        findings = []

        # --- Test 1: Long URL / Query String Handling ---
        long_query_url = f"{self.base_url}/search?q={'A' * 2000}"
        try:
            async with aiohttp.ClientSession() as session:
                async with session.get(
                    long_query_url,
                    timeout=aiohttp.ClientTimeout(total=15)
                ) as resp:
                    body = await resp.text()

                    # If it returns 200 OK without any validation message, the app may not be sanitizing input length
                    if resp.status == 200 and len(body) < 100:
                        findings.append({
                            "title": "No Input Length Validation on Long Query String",
                            "severity": "medium",
                            "detail": (
                                f"A request with a 2000-character query parameter was accepted without any indication of input validation. "
                                f"The server returned HTTP {resp.status} with minimal response content."
                            ),
                            "explanation": (
                                "You are vulnerable because not validating input length can lead to resource exhaustion attacks, "
                                "buffer overflows, or denial-of-service conditions. The application should either truncate, reject, "
                                "or clearly handle unusually large inputs with appropriate error messages."
                            )
                        })

        except asyncio.TimeoutError:
            findings.append({
                "title": "Timeout on Long Query String — Possible Resource Exhaustion",
                "severity": "high",
                "detail": (
                    "The server timed out when processing a request with an extended query string. This suggests that the application "
                    "may not be efficiently handling large inputs and could be susceptible to resource exhaustion attacks."
                ),
                "explanation": (
                    "You are vulnerable because timeouts under load indicate that the application does not gracefully degrade or enforce "
                    "input limits. Attackers can exploit this by sending deliberately oversized requests to consume server resources, "
                    "potentially causing denial-of-service for other users."
                )
            })
        except Exception:
            pass

        # --- Test 2: Rapid Repeated Requests (connection handling) ---
        rapid_test_url = f"{self.base_url}/"
        timeout_count = 0
        error_responses = 0

        try:
            async with aiohttp.ClientSession() as session:
                rapid_tasks = []
                for _ in range(5):
                    rapid_tasks.append(session.get(rapid_test_url, timeout=aiohttp.ClientTimeout(total=8)))

                results = await asyncio.gather(*rapid_tasks, return_exceptions=True)

                for result in results:
                    if isinstance(result, Exception):
                        error_responses += 1
                    elif hasattr(result, 'status'):
                        if result.status >= 500:
                            error_responses += 1

                if error_responses >= 3:
                    findings.append({
                        "title": "Unstable Under Rapid Requests — Poor Concurrency Handling",
                        "severity": "high",
                        "detail": (
                            f"Out of 5 rapid requests to the root URL, {error_responses} resulted in errors or timeouts. "
                            f"This suggests that exception handling under concurrent load may be inadequate."
                        ),
                        "explanation": (
                            "You are vulnerable because applications that fail under concurrent requests often have shared resource conflicts, "
                            "connection pool exhaustion, or unhandled race conditions. These issues become critical during traffic spikes and can "
                            "lead to cascading failures where exceptions propagate without proper containment."
                        )
                    })

        except Exception:
            pass

        # --- Test 3: Invalid / Malformed HTTP Headers ---
        try:
            async with aiohttp.ClientSession() as session:
                custom_headers = {
                    "X-Custom-Header": "<script>alert('test')</script>",
                    "Accept": "*/*",
                    "User-Agent": "() { :;}; /bin/true"  # Shellshock-style payload in header
                }

                async with session.get(
                    self.base_url,
                    headers=custom_headers,
                    timeout=aiohttp.ClientTimeout(total=10)
                ) as resp:
                    body = await resp.text()

                    # If the server echoes back the header value without sanitization in an error context
                    if "<script>" in body and resp.status >= 400:
                        findings.append({
                            "title": "Unsanitized Header Values in Error Response",
                            "severity": "medium",
                            "detail": (
                                "Custom header values appear to be echoed back unsanitized within the error response body. "
                                "This indicates that exception handling may not be properly escaping user-supplied data."
                            ),
                            "explanation": (
                                "You are vulnerable because when headers containing special characters or script tags are reflected in error pages, "
                                "it suggests that the application's exception handler is not sanitizing all input sources. This can lead to "
                                "Cross-Site Scripting (XSS) vulnerabilities specifically within error page rendering."
                            )
                        })

        except Exception:
            pass

        return findings
    # ────────────────────────────────────────────────
    #  Helper: Calculate Overall Risk Level
    # ────────────────────────────────────────────────
    def _calculate_risk(self, findings: List[Dict]) -> str:
        """
        Determines the overall risk level based on all collected findings.

        Priority order: CRITICAL > HIGH > MEDIUM > LOW
        Returns 'LOW' if no findings were detected (clean scan).
        """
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