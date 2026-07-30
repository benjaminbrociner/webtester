"""
A06:2025 - Insecure Design Scanner
==================================
Performs exhaustive checks for insecure design vulnerabilities including:
- 1.Missing Threat Modeling indicators (security headers, session hardening)
- 2.Business Logic Flow weaknesses (workflow bypasses, missing step enforcement)
- 3.Race Condition susceptibility (concurrent request testing)
- 4.Insecure API Design patterns (missing rate limiting, excessive data exposure)
- 5.Data Lifecycle Protection gaps (sensitive data in URLs, client-side storage)
- 6.Missing Security Properties (confidentiality, integrity, availability controls)
- 7.Inadequate Input Validation at the design level (consistent sanitization)
- 8.User Journey / Workflow Analysis (authentication flow completeness)
- 9.Absence of Security User Stories (missing CSRF, missing anti-automation)
- 10.Business Function Integrity checks (state manipulation, parameter tampering)

Author: Principal Cybersecurity Expert
"""

import asyncio
import aiohttp
import re
import hashlib
from typing import List, Dict, Any


class A06InsecureDesignScanner:
    """Detailed scanner for OWASP A06:2025 Insecure Design."""

    def __init__(self, target: str):
        self.target = target.strip()
        # Normalize base URL: if only IP/domain is given, prepend http://
        if not self.target.startswith(('http://', 'https://')):
            self.base_url = f"http://{self.target}"
        else:
            self.base_url = self.target

    async def run_scan(self) -> Dict[str, Any]:
        """Execute all A06 sub-tests and aggregate findings."""
        findings = []

        # Run all detailed checks concurrently for thoroughness + depth
        tasks = [
            self._check_threat_modeling_indicators(),
            self._check_business_logic_flows(),
            self._check_race_condition_susceptibility(),
            self._check_api_design_security(),
            self._check_data_lifecycle_protection(),
            self._check_security_properties_completeness(),
            self._check_input_validation_consistency(),
            self._check_user_journey_workflow(),
            self._check_security_user_stories(),
            self._check_business_function_integrity()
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
                    "explanation": "The scanner encountered an unexpected condition while testing insecure design patterns."
                })

        # Determine overall risk level based on findings
        risk_level = self._calculate_risk(findings)

        return {
            "category": "A06",
            "title": "Insecure Design",
            "findings": findings,
            "summary": f"Completed A06 scan. Found {len(findings)} potential insecure design issue(s).",
            "risk_level": risk_level
        }

    # ────────────────────────────────────────────────
    #  Sub-Test 1: Threat Modeling Indicators
    #  Checks whether the application demonstrates evidence of
    #  threat modeling through security headers, session hardening,
    #  and defensive design patterns.
    # ────────────────────────────────────────────────
    async def _check_threat_modeling_indicators(self) -> List[Dict]:
        findings = []

        critical_headers = {
            "Content-Security-Policy": {
                "severity": "high",
                "label": "Content Security Policy (CSP)",
                "explanation": (
                    "You are vulnerable because the absence of a Content-Security-Policy header indicates "
                    "the application was designed without considering content injection threats. CSP is a "
                    "fundamental design control that mitigates XSS, data injection, and clickjacking attacks "
                    "by defining which resources the browser is allowed to load."
                )
            },
            "X-Content-Type-Options": {
                "severity": "medium",
                "label": "MIME Type Sniffing Protection",
                "explanation": (
                    "You are vulnerable because without 'nosniff' directive, browsers may perform MIME type "
                    "sniffing which can lead to interpretation of responses as executable content. This design "
                    "oversight allows attackers to exploit content type confusion vulnerabilities."
                )
            },
            "X-Frame-Options": {
                "severity": "medium",
                "label": "Clickjacking Protection",
                "explanation": (
                    "You are vulnerable because the application does not include clickjacking protection at "
                    "the design level. Without X-Frame-Options or CSP frame-ancestors, the application can be "
                    "embedded in malicious iframes enabling UI redressing attacks."
                )
            },
            "Referrer-Policy": {
                "severity": "medium",
                "label": "Referrer Information Control",
                "explanation": (
                    "You are vulnerable because the application does not control referrer information leakage. "
                    "Sensitive URL parameters, internal paths, or user identifiers may be exposed to third-party "
                    "sites through the Referer header."
                )
            },
            "Permissions-Policy": {
                "severity": "low",
                "label": "Browser Feature Permissions Control",
                "explanation": (
                    "You are vulnerable because the application does not restrict browser feature access at the "
                    "design level. Without Permissions-Policy, features like camera, microphone, geolocation, and "
                    "payment APIs remain unrestricted, increasing the attack surface."
                )
            }
        }

        session_hardening_indicators = {
            "SameSite": "Cookie SameSite attribute",
            "Secure": "Cookie Secure flag",
            "HttpOnly": "Cookie HttpOnly flag"
        }

        async with aiohttp.ClientSession() as session:
            try:
                async with session.get(
                    self.base_url,
                    allow_redirects=True,
                    timeout=aiohttp.ClientTimeout(total=15)
                ) as resp:
                    # ── Check critical security headers ──
                    for header, info in critical_headers.items():
                        if header not in resp.headers:
                            findings.append({
                                "title": f"Missing Threat Model Control: {info['label']}",
                                "severity": info["severity"],
                                "detail": (
                                    f"The response does not include the '{header}' header, indicating this security "
                                    f"control was not considered during application design."
                                ),
                                "explanation": info["explanation"]
                            })

                    # ── Check Set-Cookie attributes for session hardening ──
                    set_cookie = resp.headers.get("Set-Cookie", "")
                    if set_cookie:
                        for attr, label in session_hardening_indicators.items():
                            if attr not in set_cookie:
                                findings.append({
                                    "title": f"Weak Session Design: Missing {label}",
                                    "severity": "medium" if attr == "SameSite" else "high",
                                    "detail": (
                                        f"The Set-Cookie header does not include the '{attr}' attribute, indicating "
                                        f"inadequate session security design."
                                    ),
                                    "explanation": (
                                        f"You are vulnerable because session cookies without the {label} lack a critical "
                                        f"defense layer. This design omission increases risk of session hijacking, CSRF attacks, "
                                        f"and client-side script access to sensitive session data."
                                    )
                                })
                    else:
                        # No Set-Cookie at all — may indicate stateless or external auth (note it)
                        pass

                    # ── Check if response reveals server/version info ──
                    server_header = resp.headers.get("Server", "")
                    if server_header and re.search(r'\d+\.\d+', server_header):
                        findings.append({
                            "title": "Design Flaw: Server Version Disclosure",
                            "severity": "low",
                            "detail": (
                                f"The 'Server' header reveals detailed version information: '{server_header}'. "
                                f"This indicates the design does not account for information disclosure."
                            ),
                            "explanation": (
                                "You are vulnerable because exposing server software and version details provides attackers "
                                "with intelligence about known vulnerabilities. A well-designed application strips or genericizes "
                                "server identification headers to reduce reconnaissance value."
                            )
                        })

                    # ── Check for X-Powered-By header ──
                    powered_by = resp.headers.get("X-Powered-By", "")
                    if powered_by:
                        findings.append({
                            "title": "Design Flaw: Technology Stack Disclosure (X-Powered-By)",
                            "severity": "low",
                            "detail": (
                                f"The 'X-Powered-By' header reveals the underlying technology: '{powered_by}'. "
                                f"This design oversight exposes the application's tech stack."
                            ),
                            "explanation": (
                                "You are vulnerable because disclosing the technology stack helps attackers narrow down "
                                "applicable exploits and known vulnerabilities. Production designs should suppress this header."
                            )
                        })

            except Exception:
                pass

        return findings

    # ────────────────────────────────────────────────
    #  Sub-Test 2: Business Logic Flow Weaknesses
    #  Tests for workflow bypasses, missing step enforcement,
    #  and state manipulation vulnerabilities.
    # ────────────────────────────────────────────────
    async def _check_business_logic_flows(self) -> List[Dict]:
        findings = []

        # Common multi-step workflow paths that should enforce sequential access
        workflow_paths = [
            ("/checkout", "E-commerce checkout flow"),
            ("/payment", "Payment processing step"),
            ("/confirm", "Confirmation step"),
            ("/order/complete", "Order completion step"),
            ("/register/step2", "Multi-step registration"),
            ("/register/verify", "Registration verification"),
            ("/profile/update", "Profile update workflow"),
            ("/settings/save", "Settings save workflow")
        ]

        # Paths that typically require prior state (session/cart/auth)
        stateful_paths = [
            ("/cart", "Shopping cart"),
            ("/wishlist", "Wishlist"),
            ("/dashboard", "User dashboard"),
            ("/account", "Account page"),
            ("/profile", "Profile page")
        ]

        async with aiohttp.ClientSession() as session:
            # ── Check workflow paths for direct access (bypass potential) ──
            for path, label in workflow_paths:
                try:
                    url = f"{self.base_url}{path}"
                    async with session.get(
                        url,
                        allow_redirects=False,
                        timeout=aiohttp.ClientTimeout(total=10)
                    ) as resp:
                        # If a workflow step returns 200 without redirecting to login/previous step,
                        # it may be bypassable
                        if resp.status == 200:
                            text = await resp.text()
                            # Check if the page contains form elements (indicating an active workflow step)
                            has_form = bool(re.search(r'<form|action=', text, re.IGNORECASE))
                            if has_form:
                                findings.append({
                                    "title": f"Business Logic Risk: Direct Access to {label}",
                                    "severity": "medium",
                                    "detail": (
                                        f"The workflow step '{path}' ({label}) returned 200 OK with form content "
                                        f"without redirecting, suggesting the step may be accessible without completing "
                                        f"prior workflow stages."
                                    ),
                                    "explanation": (
                                        "You are vulnerable because this workflow step appears to allow direct access. "
                                        "In a properly designed flow, users should need to complete preceding steps before "
                                        "reaching this point. An attacker may bypass validation steps, skip approvals, or "
                                        "manipulate the intended sequence of operations."
                                    )
                                })
                        elif resp.status in [301, 302]:
                            # Redirect is generally good — enforces flow
                            pass

                except Exception:
                    continue

            # ── Check stateful paths for session enforcement ──
            for path, label in stateful_paths:
                try:
                    url = f"{self.base_url}{path}"
                    async with session.get(
                        url,
                        allow_redirects=False,
                        timeout=aiohttp.ClientTimeout(total=10)
                    ) as resp:
                        if resp.status == 200:
                            text = await resp.text()
                            # Check if the page shows personalized content without auth redirect
                            personalization_indicators = [
                                r'welcome|hello|dashboard|my\s+account|your\s+',
                                r'user(?:name|id)|profile|avatar',
                                r'order|purchase|transaction'
                            ]
                            for pattern in personalization_indicators:
                                if re.search(pattern, text, re.IGNORECASE):
                                    findings.append({
                                        "title": f"Business Logic Risk: Unauthenticated Personalized Content ({label})",
                                        "severity": "high",
                                        "detail": (
                                            f"The path '{path}' ({label}) returns personalized content with a 200 OK "
                                            f"response without redirecting to authentication, suggesting session state "
                                            f"is not properly enforced at the design level."
                                        ),
                                        "explanation": (
                                            "You are vulnerable because the application displays user-specific or session-dependent "
                                            "content without verifying authentication state. This indicates a design flaw where "
                                            "business logic does not enforce proper access gates before rendering personalized data."
                                        )
                                    })
                                    break  # One finding per path is sufficient

                except Exception:
                    continue

        return findings

    # ────────────────────────────────────────────────
    #  Sub-Test 3: Race Condition Susceptibility
    #  Tests whether the application shows signs of being vulnerable
    #  to race conditions through concurrent request handling.
    # ────────────────────────────────────────────────
    async def _check_race_condition_susceptibility(self) -> List[Dict]:
        findings = []

        # Paths commonly affected by race conditions
        race_condition_paths = [
            ("/api/cart/add", "Cart addition"),
            ("/cart/add", "Cart addition (web)"),
            ("/api/checkout", "Checkout processing"),
            ("/checkout/process", "Checkout processing (web)"),
            ("/api/payment", "Payment processing"),
            ("/payment/process", "Payment processing (web)"),
            ("/api/coupon/apply", "Coupon application"),
            ("/coupon/apply", "Coupon application (web)")
        ]

        async with aiohttp.ClientSession() as session:
            for path, label in race_condition_paths:
                try:
                    url = f"{self.base_url}{path}"

                    # Send 3 concurrent POST requests to test race condition handling
                    concurrent_tasks = [
                        session.post(
                            url,
                            data={"test_race": str(hashlib.md5(b"race_test").hexdigest()[:8])},
                            timeout=aiohttp.ClientTimeout(total=10)
                    ) for _ in range(3)]

                    responses = await asyncio.gather(*concurrent_tasks, return_exceptions=True)

                    # Analyze if all 3 concurrent requests got the same response status
                    statuses = []
                    for r in responses:
                        if isinstance(r, aiohttp.ClientResponse):
                            statuses.append(r.status)
                            await r.release()
                        elif isinstance(r, Exception):
                            pass  # Connection refused / timeout — path may not exist

                    if len(statuses) == 3:
                        # All three returned successfully — check for inconsistent responses
                        unique_statuses = set(statuses)
                        if len(unique_statuses) > 1:
                            findings.append({
                                "title": f"Race Condition Risk: Inconsistent Responses ({label})",
                                "severity": "high",
                                "detail": (
                                    f"Three concurrent POST requests to '{path}' returned different HTTP status codes: "
                                    f"{statuses}. This indicates the server may not handle concurrent state changes atomically."
                                ),
                                "explanation": (
                                    "You are vulnerable because inconsistent responses under concurrent access suggest "
                                    "the application does not properly serialize or lock shared resources. Attackers can exploit "
                                    "race conditions to duplicate one-time coupons, double-spend credits, bypass quantity limits, "
                                    "or manipulate financial transactions by sending overlapping requests."
                                )
                            })

                        # Check if all returned 200 OK — may indicate no idempotency protection
                        elif statuses == [200, 200, 200]:
                            findings.append({
                                "title": f"Race Condition Risk: No Idempotency Protection ({label})",
                                "severity": "medium",
                                "detail": (
                                    f"All three concurrent POST requests to '{path}' returned 200 OK. The endpoint may lack "
                                    f"idempotency controls or request deduplication mechanisms."
                                ),
                                "explanation": (
                                    "You are vulnerable because the endpoint processes identical concurrent requests without "
                                    "deduplication. In a well-designed system, repeated operations on state-changing endpoints "
                                    "should either return consistent results or reject duplicates via idempotency keys. Without this, "
                                    "attackers can exploit timing windows to cause unintended side effects."
                                )
                            })

                except Exception:
                    continue

        return findings
        # ────────────────────────────────────────────────
    #  Sub-Test 4: Insecure API Design Patterns
    #  Tests for missing rate limiting, excessive data exposure,
    #  verbose error responses, and API versioning issues.
    # ────────────────────────────────────────────────
    async def _check_api_design_security(self) -> List[Dict]:
        findings = []

        api_paths = [
            "/api", "/api/v1", "/api/v2", "/rest", "/graphql",
            "/api/users", "/api/auth", "/api/data"
        ]

        # Rate limiting test: send rapid requests to detect throttling
        rate_limit_test_count = 8

        async with aiohttp.ClientSession() as session:
            for path in api_paths:
                try:
                    url = f"{self.base_url}{path}"

                    # ── First request: check response characteristics ──
                    async with session.get(
                        url,
                        timeout=aiohttp.ClientTimeout(total=10)
                    ) as resp:
                        body = await resp.text()
                        content_type = resp.headers.get("Content-Type", "")

                        # Check if API returns JSON (common for APIs)
                        is_json_api = "application/json" in content_type.lower()

                        if resp.status == 200 and is_json_api:
                            # ── Excessive Data Exposure check ──
                            sensitive_patterns = [
                                (r'"(?:password|passwd|pwd)"', "Password field exposed"),
                                (r'"(?:ssn|social_security)"', "SSN/Social Security Number exposed"),
                                (r'"(?:credit_card|card_number|cc_num)"', "Credit card data exposed"),
                                (r'"(?:email)"', "Email address in API response"),
                                (r'"(?:internal_ip|server_ip|host)"', "Internal IP/hostname exposed"),
                                (r'"(?:role|permission|privilege)"', "Role/privilege data in response"),
                                (r'"(?:token|session_id|sid)"', "Session/token data in API payload"),
                            ]

                            for pattern, label in sensitive_patterns:
                                if re.search(pattern, body, re.IGNORECASE):
                                    findings.append({
                                        "title": f"API Design Flaw: Excessive Data Exposure ({label})",
                                        "severity": "high",
                                        "detail": (
                                            f"The API endpoint '{path}' returns JSON containing what appears to be {label.lower()}. "
                                            f"This suggests the design does not implement response filtering or data minimization."
                                        ),
                                        "explanation": (
                                            "You are vulnerable because the API returns more data than necessary. A well-designed API "
                                            "implements response schemas that exclude sensitive fields from client-facing payloads. "
                                            "Exposing internal data structures, credentials, or system identifiers increases the attack "
                                            "surface and may enable information disclosure attacks."
                                        )
                                    })

                        # ── Check for verbose error responses on API paths ──
                        if resp.status in [401, 403, 500]:
                            has_stack_trace = bool(re.search(
                                r'traceback|stack\s*trace|at\s+\w+\.py|error.*line|exception',
                                body, re.IGNORECASE
                            ))
                            if has_stack_trace:
                                findings.append({
                                    "title": f"API Design Flaw: Verbose Error Response ({path})",
                                    "severity": "medium",
                                    "detail": (
                                        f"The API endpoint '{path}' returns a verbose error containing stack trace or internal "
                                        f"debugging information."
                                    ),
                                    "explanation": (
                                        "You are vulnerable because the API design does not distinguish between development and "
                                        "production error responses. Exposing stack traces, file paths, or internal exception details "
                                        "provides attackers with reconnaissance data about the application architecture and technology stack."
                                    )
                                })

                except Exception:
                    continue

            # ── Rate Limiting Test on primary API endpoint ──
            api_root = f"{self.base_url}/api"
            try:
                rate_responses = []
                for i in range(rate_limit_test_count):
                    async with session.get(
                        api_root,
                        timeout=aiohttp.ClientTimeout(total=5)
                    ) as resp:
                        rate_responses.append(resp.status)

                # Check if any response was 429 (Too Many Requests) or 403 after initial successes
                has_429 = 429 in rate_responses
                has_403_late = False
                for idx, status in enumerate(rate_responses):
                    if status == 403 and idx > 2:
                        has_403_late = True
                        break

                if not has_429 and not has_403_late:
                    # All responses were successful — no rate limiting detected
                    all_success = all(s in [200, 301, 302] for s in rate_responses)
                    if all_success:
                        findings.append({
                            "title": "API Design Flaw: No Rate Limiting Detected",
                            "severity": "high",
                            "detail": (
                                f"Sent {rate_limit_test_count} rapid requests to the API root endpoint and received successful "
                                f"responses for all of them. The application does not appear to implement rate limiting or request "
                                f"throttling at the design level."
                            ),
                            "explanation": (
                                "You are vulnerable because without rate limiting, the API is susceptible to abuse including brute-force "
                                "attacks, resource exhaustion, denial of service, and automated scraping. A well-designed API implements "
                                "request throttling to protect against excessive usage patterns."
                            )
                        })

            except Exception:
                pass

        return findings

    # ────────────────────────────────────────────────
    #  Sub-Test 5: Data Lifecycle Protection Gaps
    #  Checks for sensitive data exposure in URLs, query parameters,
    #  client-side storage references, and URL fragments.
    # ────────────────────────────────────────────────
    async def _check_data_lifecycle_protection(self) -> List[Dict]:
        findings = []

        pages_to_check = ["/", "/login", "/register", "/profile", "/dashboard"]

        sensitive_param_patterns = [
            r'[?&](password|passwd|pwd)=',
            r'[?&](ssn|social_security)=',
            r'[?&](credit_card|card_number)=',
            r'[?&](token|session_id|sid)=',
            r'[?&](api_key|apikey|access_token)=',
            r'[?&](secret|private_key)=',
        ]

        client_storage_patterns = [
            (r'localStorage\.', 'localStorage usage detected'),
            (r'sessionStorage\.', 'sessionStorage usage detected'),
            (r'document\.cookie', 'Direct cookie manipulation via JavaScript'),
            (r'window\.name\b', 'window.name usage (potential data leakage)'),
        ]

        async with aiohttp.ClientSession() as session:
            for path in pages_to_check:
                try:
                    url = f"{self.base_url}{path}"
                    async with session.get(
                        url,
                        allow_redirects=True,
                        timeout=aiohttp.ClientTimeout(total=12)
                    ) as resp:
                        body = await resp.text()

                        # ── Check for sensitive data in URL after redirects ──
                        final_url = str(resp.url)
                        for pattern, _ in sensitive_param_patterns:
                            if re.search(pattern, final_url, re.IGNORECASE):
                                param_name = re.search(
                                    r'[?&](\w+)=', final_url, re.IGNORECASE
                                ).group(1)
                                findings.append({
                                    "title": f"Data Lifecycle Risk: Sensitive Data in URL ({param_name})",
                                    "severity": "high",
                                    "detail": (
                                        f"After following redirects to '{final_url}', the parameter '{param_name}' appears "
                                        f"in the query string. Sensitive data should not be transmitted via URL parameters."
                                    ),
                                    "explanation": (
                                        "You are vulnerable because sensitive information in URLs is logged by browsers, proxies, "
                                        "and web servers. It may also be exposed in browser history, referrer headers, and server logs. "
                                        "A well-designed application transmits sensitive data through request bodies or secure session state."
                                    )
                                })

                        # ── Check for client-side storage of potentially sensitive data ──
                        content_type = resp.headers.get("Content-Type", "")
                        if "text/html" in content_type.lower():
                            for pattern, label in client_storage_patterns:
                                if re.search(pattern, body):
                                    findings.append({
                                        "title": f"Data Lifecycle Risk: {label}",
                                        "severity": "medium",
                                        "detail": (
                                            f"The page at '{path}' uses client-side storage mechanisms that may store sensitive data. "
                                            f"This indicates the design should be reviewed for appropriate data classification."
                                        ),
                                        "explanation": (
                                            "You are vulnerable because client-side storage is accessible to JavaScript running in the "
                                            "browser context. If sensitive data (tokens, PII, session identifiers) is stored without "
                                            "proper encryption or access controls, it may be exposed to XSS attacks and other client-side threats."
                                        )
                                    })

                except Exception:
                    continue

        return findings

    # ────────────────────────────────────────────────
    #  Sub-Test 6: Security Properties Completeness
    #  Evaluates whether the application demonstrates evidence of
    #  confidentiality, integrity, and availability (CIA triad) controls.
    # ────────────────────────────────────────────────
    async def _check_security_properties_completeness(self) -> List[Dict]:
        findings = []

        async with aiohttp.ClientSession() as session:
            try:
                # ── Confidentiality checks ──
                # Check if HTTPS is enforced (when base_url uses http)
                if self.base_url.startswith("http://"):
                    https_url = self.base_url.replace("http://", "https://", 1)
                    try:
                        async with session.get(
                            https_url,
                            allow_redirects=False,
                            timeout=aiohttp.ClientTimeout(total=10),
                            ssl=True
                        ) as resp:
                            if resp.status >= 400:
                                findings.append({
                                    "title": "Security Property Gap: HTTPS Not Enforced",
                                    "severity": "critical",
                                    "detail": (
                                        f"The application is accessible over plain HTTP and the HTTPS endpoint returned status {resp.status}. "
                                        f"Confidentiality of data in transit may not be guaranteed."
                                    ),
                                    "explanation": (
                                        "You are vulnerable because the application does not enforce encrypted transport. Without HTTPS, "
                                        "all communications between client and server are transmitted in cleartext, exposing sensitive data "
                                        "to eavesdropping, man-in-the-middle attacks, and session hijacking."
                                    )
                                })
                    except Exception:
                        # Could not connect via HTTPS at all
                        findings.append({
                            "title": "Security Property Gap: HTTPS Unavailable",
                            "severity": "critical",
                            "detail": (
                                f"The application does not appear to support HTTPS connections. All data in transit is unencrypted."
                            ),
                            "explanation": (
                                "You are vulnerable because the absence of TLS/SSL encryption means all communications are exposed. "
                                "A fundamental design requirement for any security-conscious application is encrypted transport layer protection."
                            )
                        })

                # ── Integrity checks ──
                async with session.get(
                    self.base_url,
                    timeout=aiohttp.ClientTimeout(total=10)
                ) as resp:
                    # Check for integrity-related headers
                    has_integrity_header = "Integrity" in str(resp.headers)
                    csp_header = resp.headers.get("Content-Security-Policy", "")

                    # Check CSP for script-src 'nonce-' or 'strict-dynamic' (integrity indicators)
                    if csp_header:
                        has_nonce = "'nonce-" in csp_header
                        has_strict_dynamic = "'strict-dynamic'" in csp_header
                        has_unsafe_inline = "'unsafe-inline'" in csp_header

                        if not has_nonce and not has_strict_dynamic and has_unsafe_inline:
                            findings.append({
                                "title": "Security Property Gap: Weak Script Integrity Controls",
                                "severity": "medium",
                                "detail": (
                                    f"The Content-Security-Policy header includes 'unsafe-inline' without nonce or strict-dynamic. "
                                    f"This weakens script integrity enforcement."
                                ),
                                "explanation": (
                                    "You are vulnerable because allowing unsafe-inline scripts without cryptographic nonces means the "
                                    "application cannot effectively prevent injected script execution. A well-designed CSP uses nonces or "
                                    "hashes to ensure only authorized scripts execute, providing strong integrity guarantees."
                                )
                            })

                    # Check for Strict-Transport-Security (confidentiality + integrity)
                    hsts = resp.headers.get("Strict-Transport-Security", "")
                    if not hsts and self.base_url.startswith("https://"):
                        findings.append({
                            "title": "Security Property Gap: Missing HSTS Header",
                            "severity": "high",
                            "detail": (
                                "The application serves content over HTTPS but does not include the Strict-Transport-Security header. "
                                "Browsers will not enforce secure connections for future visits."
                            ),
                            "explanation": (
                                "You are vulnerable because without HSTS, users remain susceptible to SSL stripping attacks on their "
                                "first visit or after cookie expiration. A well-designed application includes HSTS with appropriate max-age "
                                "and includeSubDomains directives to enforce transport security."
                            )
                        })

                    # ── Availability checks ──
                    # Check for caching headers that could impact availability/freshness
                    cache_control = resp.headers.get("Cache-Control", "")
                    if not cache_control:
                        findings.append({
                            "title": "Security Property Gap: No Cache-Control Policy",
                            "severity": "low",
                            "detail": (
                                "The response does not include a Cache-Control header. This may lead to stale content being served "
                                "or sensitive data being cached inappropriately."
                            ),
                            "explanation": (
                                "You are vulnerable because without explicit cache directives, browsers and intermediate proxies make "
                                "their own caching decisions. Sensitive pages may be cached and served to other users, or dynamic content "
                                "may not refresh properly. A well-designed application sets appropriate Cache-Control headers per resource type."
                            )
                        })

            except Exception:
                pass

        return findings
    # ────────────────────────────────────────────────
    #  Sub-Test 7: Input Validation Consistency
    #  Tests whether the application applies consistent input validation
    #  across different entry points and response formats.
    # ────────────────────────────────────────────────
    async def _check_input_validation_consistency(self) -> List[Dict]:
        findings = []

        # Test payloads that probe for inconsistent sanitization behavior
        test_payloads = [
            ("<script>alert(1)</script>", "HTML/Script injection payload"),
            ("' OR '1'='1", "SQL-like quote payload"),
            ("%22%3E%3Csvg%20onload%3Dalert(1)%3E", "URL-encoded SVG event handler"),
            ("../../etc/passwd", "Path traversal probe"),
            ("\" onmouseover=\"alert(1)", "Attribute injection probe"),
        ]

        # Entry points to test for consistent handling
        entry_points = [
            ("/search?q=", "Search parameter"),
            ("/?q=", "Root query parameter"),
            ("/api/search?", "API search endpoint"),
            ("/filter?", "Filter parameter"),
        ]

        async with aiohttp.ClientSession() as session:
            for param_path, label in entry_points:
                try:
                    base_test_url = f"{self.base_url}{param_path}"

                    for payload, payload_label in test_payloads:
                        url = f"{base_test_url}{payload}"
                        async with session.get(
                            url,
                            timeout=aiohttp.ClientTimeout(total=10)
                        ) as resp:
                            body = await resp.text()

                            # Check if the raw payload reflects back unsanitized (inconsistent validation)
                            if payload in body and "<script>" in payload.lower():
                                findings.append({
                                    "title": f"Input Validation Inconsistency: Raw Reflection ({label})",
                                    "severity": "high",
                                    "detail": (
                                        f"The entry point '{param_path}' reflects the {payload_label} back unsanitized. "
                                        f"This suggests input validation is not consistently applied across all input vectors."
                                    ),
                                    "explanation": (
                                        "You are vulnerable because inconsistent input handling between different entry points "
                                        "indicates a design-level gap in the validation strategy. When some paths sanitize inputs "
                                        "and others do not, attackers can find alternative entry points that bypass protections, "
                                        "exploiting the inconsistency to inject malicious content."
                                    )
                                })

                            # Check if response status differs significantly for special characters
                            # (indicating inconsistent error handling)
                            if resp.status == 500:
                                has_debug_info = bool(re.search(
                                    r'traceback|exception|error.*occurred|null\s*reference|undefined',
                                    body, re.IGNORECASE
                                ))
                                if has_debug_info:
                                    findings.append({
                                        "title": f"Input Validation Inconsistency: Server Error on Special Input ({label})",
                                        "severity": "medium",
                                        "detail": (
                                            f"The entry point '{param_path}' returned a 500 error with debug information when "
                                            f"processing the {payload_label}. This indicates inconsistent input handling."
                                        ),
                                        "explanation": (
                                            "You are vulnerable because the application crashes or reveals internal state when "
                                            "certain inputs are provided through this entry point. A well-designed validation layer "
                                            "handles all unexpected inputs gracefully without exposing internal error details or crashing."
                                        )
                                    })

                except Exception:
                    continue

        return findings

    # ────────────────────────────────────────────────
    #  Sub-Test 8: User Journey / Workflow Analysis
    #  Analyzes the authentication and registration flows for design gaps,
    #  including password policy indicators, MFA support, and flow completeness.
    # ────────────────────────────────────────────────
    async def _check_user_journey_workflow(self) -> List[Dict]:
        findings = []

        auth_paths = [
            ("/login", "Login page"),
            ("/auth/login", "Auth login endpoint"),
            ("/signin", "Sign-in page"),
            ("/account/login", "Account login"),
        ]

        register_paths = [
            ("/register", "Registration page"),
            ("/signup", "Sign-up page"),
            ("/auth/register", "Auth registration endpoint"),
            ("/account/create", "Account creation"),
        ]

        password_reset_paths = [
            ("/forgot-password", "Password reset entry"),
            ("/reset-password", "Password reset"),
            ("/password/reset", "Password reset (alt)"),
            ("/auth/forgot", "Auth forgot password"),
        ]

        mfa_indicators = [
            r'two.?factor|2fa',
            r'multi.?factor|mfa',
            r'otp|one.time.password',
            r'verification.code|authenticator',
            r'totp|sms.verification',
        ]

        async with aiohttp.ClientSession() as session:
            # ── Analyze Login Pages ──
            for path, label in auth_paths:
                try:
                    url = f"{self.base_url}{path}"
                    async with session.get(
                        url,
                        timeout=aiohttp.ClientTimeout(total=10)
                    ) as resp:
                        body = await resp.text()

                        if resp.status == 200:
                            # Check for MFA indicators on login page
                            has_mfa_indicator = any(
                                re.search(pattern, body, re.IGNORECASE)
                                for pattern in mfa_indicators
                            )
                            if not has_mfa_indicator and re.search(r'<form|login|sign.?in', body, re.IGNORECASE):
                                findings.append({
                                    "title": f"User Journey Gap: No MFA Indicator ({label})",
                                    "severity": "medium",
                                    "detail": (
                                        f"The login page at '{path}' does not show any indication of multi-factor authentication "
                                        f"support. The design may not incorporate defense-in-depth for credential verification."
                                    ),
                                    "explanation": (
                                        "You are vulnerable because the absence of MFA indicators suggests the application relies "
                                        "solely on single-factor authentication. A well-designed security architecture incorporates "
                                        "multi-factor authentication as a standard control, significantly reducing the risk of "
                                        "credential compromise."
                                    )
                                })

                            # Check for brute force protection indicators
                            has_rate_limit_indicator = bool(re.search(
                                r'locked|too.many.attempts|throttl|max.?attempts|captcha',
                                body, re.IGNORECASE
                            ))
                            if not has_rate_limit_indicator and re.search(r'<form', body, re.IGNORECASE):
                                findings.append({
                                    "title": f"User Journey Gap: No Brute Force Protection Indicator ({label})",
                                    "severity": "medium",
                                    "detail": (
                                        f"The login form at '{path}' does not display any indication of brute force protection "
                                        f"(e.g., attempt limits, CAPTCHA, account lockout messaging)."
                                    ),
                                    "explanation": (
                                        "You are vulnerable because without visible or implemented brute force protections, the "
                                        "login mechanism may be susceptible to automated credential guessing attacks. A well-designed "
                                        "authentication flow includes rate limiting, progressive delays, or CAPTCHA challenges."
                                    )
                                })

                            # Check for 'Remember Me' functionality security
                            has_remember_me = bool(re.search(
                                r'remember.?me|keep.me.logged|stay.signed',
                                body, re.IGNORECASE
                            ))
                            if has_remember_me:
                                findings.append({
                                    "title": f"User Journey Note: 'Remember Me' Functionality Present ({label})",
                                    "severity": "info",
                                    "detail": (
                                        f"The login page at '{path}' includes a 'Remember Me' option. This feature should be "
                                        f"reviewed to ensure it uses secure, time-limited tokens rather than storing credentials."
                                    ),
                                    "explanation": (
                                        "You are vulnerable because 'Remember Me' implementations often store persistent tokens that "
                                        "can be as valuable as session cookies. If the design does not implement token rotation, expiration, "
                                        "and secure storage for remember-me tokens, they become a high-value attack target."
                                    )
                                })

                except Exception:
                    continue

            # ── Analyze Registration Pages ──
            for path, label in register_paths:
                try:
                    url = f"{self.base_url}{path}"
                    async with session.get(
                        url,
                        timeout=aiohttp.ClientTimeout(total=10)
                    ) as resp:
                        body = await resp.text()

                        if resp.status == 200 and re.search(r'<form|register|sign.?up', body, re.IGNORECASE):
                            # Check for password strength requirements display
                            has_password_requirements = bool(re.search(
                                r'password.*requirement|min.?length|uppercase|special.?character|complexity|strength.meter',
                                body, re.IGNORECASE
                            ))
                            if not has_password_requirements:
                                findings.append({
                                    "title": f"User Journey Gap: No Password Policy Visibility ({label})",
                                    "severity": "medium",
                                    "detail": (
                                        f"The registration page at '{path}' does not display password complexity requirements. "
                                        f"This suggests the design may not enforce or communicate strong password policies."
                                    ),
                                    "explanation": (
                                        "You are vulnerable because without visible password policy enforcement, users may create "
                                        "weak passwords that are easily compromised. A well-designed registration flow communicates "
                                        "requirements upfront and provides real-time feedback on password strength."
                                    )
                                })

                            # Check for email verification step indication
                            has_email_verification = bool(re.search(
                                r'verify.?email|check.your.inbox|confirmation.email|email.verification',
                                body, re.IGNORECASE
                            ))
                            if not has_email_verification:
                                findings.append({
                                    "title": f"User Journey Gap: No Email Verification Indication ({label})",
                                    "severity": "low",
                                    "detail": (
                                        f"The registration page at '{path}' does not indicate an email verification step. "
                                        f"This may suggest the design allows account creation without ownership confirmation."
                                    ),
                                    "explanation": (
                                        "You are vulnerable because allowing account creation without email verification enables "
                                        "attackers to register accounts with arbitrary email addresses, potentially enabling account "
                                        "takeover via password reset flows or phishing attacks targeting unverified accounts."
                                    )
                                })

                except Exception:
                    continue

            # ── Analyze Password Reset Paths ──
            for path, label in password_reset_paths:
                try:
                    url = f"{self.base_url}{path}"
                    async with session.get(
                        url,
                        timeout=aiohttp.ClientTimeout(total=10)
                    ) as resp:
                        body = await resp.text()

                        if resp.status == 200:
                            # Check for token-based reset vs question-based
                            has_token_indicator = bool(re.search(
                                r'token|link.expired|reset.link|check.your.email',
                                body, re.IGNORECASE
                            ))
                            has_security_questions = bool(re.search(
                                r'security.?question|answer.the.following',
                                body, re.IGNORECASE
                            ))

                            if has_security_questions and not has_token_indicator:
                                findings.append({
                                    "title": f"User Journey Gap: Security Questions Without Token Backup ({label})",
                                    "severity": "medium",
                                    "detail": (
                                        f"The password reset flow at '{path}' appears to rely on security questions without "
                                        f"token-based verification as a complementary mechanism."
                                    ),
                                    "explanation": (
                                        "You are vulnerable because security questions often have answers that are publicly discoverable "
                                        "or easily guessed (social media, public records). A well-designed reset flow combines token-based "
                                        "email verification with additional factors for stronger identity confirmation."
                                    )
                                })

                            # Check if the page reveals whether an email exists in the system
                            has_email_check = bool(re.search(
                                r'if.*exists|we.will.send|an.email.has|account.found|not.found',
                                body, re.IGNORECASE
                            ))
                            if not has_email_check:
                                findings.append({
                                    "title": f"User Journey Note: Account Enumeration Possible ({label})",
                                    "severity": "low",
                                    "detail": (
                                        f"The password reset page at '{path}' may reveal whether an email address is registered, "
                                        f"enabling account enumeration attacks."
                                    ),
                                    "explanation": (
                                        "You are vulnerable because differential responses for existing vs non-existing accounts allow "
                                        "attackers to enumerate valid usernames/emails. A well-designed flow returns identical responses "
                                        "regardless of whether the provided email is registered."
                                    )
                                })

                except Exception:
                    continue

        return findings
    # ────────────────────────────────────────────────
    #  Sub-Test 9: Security User Stories Coverage
    #  Checks for evidence that common security user stories were
    #  considered during design — CSRF protection, anti-automation,
    #  secure defaults, and privacy-by-design indicators.
    # ────────────────────────────────────────────────
    async def _check_security_user_stories(self) -> List[Dict]:
        findings = []

        csrf_indicators = [
            r'csrf|xsrf',
            r'name="_token"|name="__csrf"|name="csrf_token"',
            r'meta.*name.*csrf|meta.*name.*csrftoken',
            r'X-CSRFToken|X-XSRF-TOKEN|x-csrf-token',
        ]

        anti_automation_indicators = [
            r'captcha|recaptcha|hcaptcha|turnstile',
            r'bot.?detection|anti.?bot|automat',
            r'rate.?limit|throttl',
        ]

        privacy_indicators = [
            r'privacy.policy|gdpr|ccpa|data.protection',
            r'cookie.consent|accept.cookies|manage.cookies',
            r'do.not.track|dnt|tracking.preference',
        ]

        secure_default_checks = {
            "X-Default-Type": "Default MIME type control",
            "Cross-Origin-Opener-Policy": "Cross-origin isolation (COOP)",
            "Cross-Origin-Resource-Policy": "Cross-origin resource policy (CORP)",
            "Cross-Origin-Embedder-Policy": "Cross-origin embedder policy (COEP)",
        }

        async with aiohttp.ClientSession() as session:
            try:
                # ── Fetch the main page for comprehensive analysis ──
                async with session.get(
                    self.base_url,
                    timeout=aiohttp.ClientTimeout(total=15)
                ) as resp:
                    body = await resp.text()

                    # ── CSRF Protection Check ──
                    has_csrf_in_html = any(
                        re.search(pattern, body, re.IGNORECASE)
                        for pattern in csrf_indicators[:3]  # HTML-based indicators
                    )
                    has_csrf_header = any(
                        pattern.replace("X-", "").lower().replace("_", "-") in dict(resp.headers).keys()
                        for pattern in csrf_indicators[3:]
                    )

                    if not has_csrf_in_html and not has_csrf_header:
                        findings.append({
                            "title": "Security User Story Gap: No CSRF Protection Evidence",
                            "severity": "high",
                            "detail": (
                                "The application does not show evidence of Cross-Site Request Forgery (CSRF) protection. "
                                "No CSRF tokens were found in the HTML or response headers."
                            ),
                            "explanation": (
                                "You are vulnerable because without CSRF protections, state-changing operations (form submissions, "
                                "API calls) can be triggered by malicious sites through authenticated browser sessions. A well-designed "
                                "application implements anti-CSRF tokens on all mutating endpoints and uses SameSite cookie attributes "
                                "as a complementary defense."
                            )
                        })

                    # ── Anti-Automation Check ──
                    has_anti_automation = any(
                        re.search(pattern, body, re.IGNORECASE)
                        for pattern in anti_automation_indicators
                    )
                    if not has_anti_automation:
                        findings.append({
                            "title": "Security User Story Gap: No Anti-Automation Controls",
                            "severity": "medium",
                            "detail": (
                                "The application does not show evidence of bot detection or anti-automation controls. "
                                "This suggests the design may not account for automated attack vectors."
                            ),
                            "explanation": (
                                "You are vulnerable because without anti-automation measures, the application is susceptible to "
                                "credential stuffing, form spam, scraping, and automated abuse. A well-designed system incorporates "
                                "progressive challenges (CAPTCHA, device fingerprinting, behavioral analysis) to distinguish human "
                                "from machine interactions."
                            )
                        })

                    # ── Privacy-by-Design Check ──
                    has_privacy_controls = any(
                        re.search(pattern, body, re.IGNORECASE)
                        for pattern in privacy_indicators
                    )
                    if not has_privacy_controls:
                        findings.append({
                            "title": "Security User Story Gap: No Privacy-by-Design Evidence",
                            "severity": "low",
                            "detail": (
                                "The application does not display privacy policy references, cookie consent mechanisms, "
                                "or data protection notices. This suggests privacy considerations may not be integrated into the design."
                            ),
                            "explanation": (
                                "You are vulnerable because the absence of visible privacy controls indicates that data protection "
                                "and user consent may not be foundational design principles. Modern security design requires privacy-by-default, "
                                "including transparent data handling practices and user-controlled consent mechanisms."
                            )
                        })

                    # ── Secure Default Headers Check ──
                    for header, label in secure_default_checks.items():
                        if header not in resp.headers:
                            findings.append({
                                "title": f"Security User Story Gap: Missing {label}",
                                "severity": "low",
                                "detail": (
                                    f"The response does not include the '{header}' header. This modern security control was "
                                    f"not incorporated into the application design."
                                ),
                                "explanation": (
                                    f"You are vulnerable because {label} provides an additional layer of defense against cross-origin "
                                    f"attacks and resource sharing exploits. A comprehensively designed application implements these "
                                    f"headers to restrict how resources can be loaded and shared across origins."
                                )
                            })

            except Exception:
                pass

        return findings

    # ────────────────────────────────────────────────
    #  Sub-Test 10: Business Function Integrity
    #  Tests for state manipulation, parameter tampering, URL-based
    #  authorization, and direct object reference weaknesses.
    # ────────────────────────────────────────────────
    async def _check_business_function_integrity(self) -> List[Dict]:
        findings = []

        # Paths that commonly use numeric IDs (susceptible to IDOR / parameter tampering)
        id_based_paths = [
            ("/api/users/1", "User resource by ID"),
            ("/users/1", "User page by ID"),
            ("/api/orders/1", "Order resource by ID"),
            ("/orders/1", "Order detail by ID"),
            ("/api/accounts/1", "Account resource by ID"),
            ("/accounts/1", "Account detail by ID"),
            ("/profile/1", "Profile by ID"),
            ("/documents/1", "Document by ID"),
        ]

        # Paths that commonly use UUIDs or slugs (more secure design)
        uuid_based_paths = [
            "/api/users/",
            "/api/orders/",
            "/api/documents/",
        ]

        # State-changing endpoints to test for method enforcement
        state_change_paths = [
            ("/api/profile", "Profile update API"),
            ("/profile/edit", "Profile edit page"),
            ("/api/settings", "Settings update API"),
            ("/settings/update", "Settings update endpoint"),
            ("/api/account/change-email", "Email change API"),
            ("/account/update-email", "Email change endpoint"),
        ]

        async with aiohttp.ClientSession() as session:
            # ── Check ID-based paths for direct object reference patterns ──
            for path, label in id_based_paths:
                try:
                    url = f"{self.base_url}{path}"
                    async with session.get(
                        url,
                        timeout=aiohttp.ClientTimeout(total=10)
                    ) as resp:
                        body = await resp.text()

                        if resp.status == 200:
                            # Check if the response contains structured data (JSON or personal info)
                            content_type = resp.headers.get("Content-Type", "")

                            is_json = "application/json" in content_type.lower()
                            has_personal_data = bool(re.search(
                                r'"(?:name|email|phone|address|balance)"',
                                body, re.IGNORECASE
                            )) if is_json else bool(re.search(
                                r'name|email|phone|address|balance',
                                body, re.IGNORECASE
                            ))

                            if has_personal_data:
                                findings.append({
                                    "title": f"Business Integrity Risk: Direct Object Reference ({label})",
                                    "severity": "high",
                                    "detail": (
                                        f"The endpoint '{path}' uses a simple numeric ID and returns what appears to be personal or "
                                        f"sensitive data. This pattern is susceptible to Insecure Direct Object References (IDOR)."
                                    ),
                                    "explanation": (
                                        "You are vulnerable because using sequential numeric IDs as direct object references allows "
                                        "attackers to enumerate and access other users' resources by simply changing the ID parameter. "
                                        "A well-designed system uses unpredictable identifiers (UUIDs, hashed IDs) or implements explicit "
                                        "authorization checks that verify the requesting user has permission to access the referenced resource."
                                    )
                                })

                        elif resp.status == 404:
                            # Path doesn't exist — skip silently
                            pass

                except Exception:
                    continue

            # ── Check state-changing endpoints for method enforcement ──
            for path, label in state_change_paths:
                try:
                    url = f"{self.base_url}{path}"

                    # Test with OPTIONS to see allowed methods
                    async with session.options(
                        url,
                        timeout=aiohttp.ClientTimeout(total=10)
                    ) as resp:
                        allow_header = resp.headers.get("Allow", "")

                        if allow_header:
                            allowed_methods = [m.strip() for m in allow_header.split(",")]

                            # If GET is allowed on a state-changing endpoint, that's a design concern
                            if "GET" in allowed_methods and ("POST" in allowed_methods or "PUT" in allowed_methods or "PATCH" in allowed_methods):
                                findings.append({
                                    "title": f"Business Integrity Risk: GET Allowed on State-Changing Endpoint ({label})",
                                    "severity": "medium",
                                    "detail": (
                                        f"The endpoint '{path}' allows both GET and state-changing methods ({', '.join(m for m in allowed_methods if m in ['POST','PUT','PATCH','DELETE'])}). "
                                        f"This may indicate the design does not strictly separate read and write operations."
                                    ),
                                    "explanation": (
                                        "You are vulnerable because allowing GET on endpoints that also handle mutations can lead to "
                                        "unintended state changes through simple page loads, browser pre-fetching, or image tag injection. "
                                        "A well-designed API strictly separates read operations (GET) from write operations and may reject "
                                        "mutations via GET entirely."
                                    )
                                })

                            # If DELETE is allowed without additional protection indicators
                            if "DELETE" in allowed_methods:
                                findings.append({
                                    "title": f"Business Integrity Note: DELETE Method Available ({label})",
                                    "severity": "info",
                                    "detail": (
                                        f"The endpoint '{path}' allows the DELETE HTTP method. Ensure this operation requires "
                                        f"explicit confirmation and proper authorization at the application logic level."
                                    ),
                                    "explanation": (
                                        "You are vulnerable because DELETE operations are destructive and should be protected with "
                                        "additional safeguards such as soft-delete patterns, confirmation tokens, or elevated authorization. "
                                        "A well-designed system prevents accidental or unauthorized data deletion through multiple control layers."
                                    )
                                })

                except Exception:
                    continue

            # ── Check for URL parameter manipulation susceptibility ──
            param_manipulation_paths = [
                ("/?page=1", "Pagination parameter"),
                ("/?sort=name&order=asc", "Sorting parameters"),
                ("/?role=admin", "Role parameter in query string"),
                ("/?status=active", "Status parameter in query string"),
            ]

            for path, label in param_manipulation_paths:
                try:
                    url = f"{self.base_url}{path}"
                    async with session.get(
                        url,
                        timeout=aiohttp.ClientTimeout(total=10)
                    ) as resp:
                        body = await resp.text()

                        # If the parameter appears reflected in the response without sanitization context
                        if "role=admin" in path and re.search(r'admin|administrator|super.?user', body, re.IGNORECASE):
                            findings.append({
                                "title": f"Business Integrity Risk: Role Parameter Reflection ({label})",
                                "severity": "high",
                                "detail": (
                                    f"The query parameter 'role=admin' appears to influence the page content at '{path}'. "
                                    f"This suggests role may be determined client-side or via URL parameters rather than server-side session state."
                                ),
                                "explanation": (
                                    "You are vulnerable because when authorization decisions depend on URL parameters that users can modify, "
                                    "attackers can elevate their privileges by simply changing the parameter value. A well-designed system "
                                    "derives user roles from secure server-side session data or token claims, never from client-controllable inputs."
                                )
                            })

                except Exception:
                    continue

        return findings

    # ────────────────────────────────────────────────
    #  Helper: Calculate Overall Risk Level
    # ────────────────────────────────────────────────
    def _calculate_risk(self, findings: List[Dict]) -> str:
        """Determine the aggregate risk level from all findings."""
        if not findings:
            return "LOW"

        severities = [f.get("severity", "info").lower() for f in findings]

        # Weighted assessment — count critical and high findings
        critical_count = severities.count("critical")
        high_count = severities.count("high")
        medium_count = severities.count("medium")

        if critical_count >= 2:
            return "CRITICAL"
        elif critical_count == 1 and high_count >= 1:
            return "CRITICAL"
        elif high_count >= 3:
            return "HIGH"
        elif high_count >= 1:
            return "HIGH"
        elif medium_count >= 3:
            return "MEDIUM"
        elif medium_count >= 1:
            return "MEDIUM"
        return "LOW"

