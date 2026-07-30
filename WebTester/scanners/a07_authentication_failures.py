"""
A07:2025 - Authentication Failures Scanner
==========================================
Performs exhaustive checks for authentication mechanism weaknesses including:
- 1.Password policy & complexity indicator analysis
- 2.Multi-Factor Authentication (MFA) support evaluation
- 3.Session management security (cookie flags, timeout, rotation patterns)
- 4.Credential exposure in URLs, query strings, and server logs
- 5.Brute force & credential stuffing resistance testing
- 6.Authentication bypass vulnerability probing
- 7.Token security analysis (JWT/OAuth/Session token patterns)
- 8.Session fixation & hijacking indicator assessment
- 9.Authentication flow completeness (login → redirect → post-auth state)
- 10.Password reset & recovery mechanism security
- 11.Account lockout & progressive delay mechanisms
- 12.Secure logout & session termination verification

Author: Principal Cybersecurity Expert
"""

import asyncio
import aiohttp
import re
import hashlib
from typing import List, Dict, Any


class A07AuthenticationFailuresScanner:
    """Detailed scanner for OWASP A07:2025 Authentication Failures."""

    def __init__(self, target: str):
        self.target = target.strip()
        # Normalize base URL: if only IP/domain is given, prepend http://
        if not self.target.startswith(('http://', 'https://')):
            self.base_url = f"http://{self.target}"
        else:
            self.base_url = self.target

    async def run_scan(self) -> Dict[str, Any]:
        """Execute all A07 sub-tests and aggregate findings."""
        findings = []

        # Run all detailed checks concurrently for thoroughness + depth
        tasks = [
            self._check_password_policy_indicators(),
            self._check_mfa_support(),
            self._check_session_management_security(),
            self._check_credential_exposure(),
            self._check_brute_force_protection(),
            self._check_authentication_bypass(),
            self._check_token_security(),
            self._check_session_fixation_hijacking(),
            self._check_auth_flow_completeness(),
            self._check_password_reset_security(),
            self._check_account_lockout_mechanisms(),
            self._check_secure_logout_termination()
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
                    "explanation": "The scanner encountered an unexpected condition while testing authentication mechanisms."
                })

        # Determine overall risk level based on findings
        risk_level = self._calculate_risk(findings)

        return {
            "category": "A07",
            "title": "Authentication Failures",
            "findings": findings,
            "summary": f"Completed A07 scan. Found {len(findings)} potential authentication failure issue(s).",
            "risk_level": risk_level
        }

    # ────────────────────────────────────────────────
    #  Sub-Test 1: Password Policy & Complexity Indicators
    #  Analyzes registration and login pages for evidence of
    #  enforced password complexity, length requirements, and
    #  strength metering mechanisms.
    # ────────────────────────────────────────────────
    async def _check_password_policy_indicators(self) -> List[Dict]:
        findings = []

        auth_pages = [
            ("/login", "Login page"),
            ("/signin", "Sign-in page"),
            ("/auth/login", "Auth login endpoint"),
            ("/register", "Registration page"),
            ("/signup", "Sign-up page"),
            ("/auth/register", "Auth registration endpoint"),
        ]

        # Patterns that indicate strong password policy enforcement
        strength_indicators = {
            r'min.?length.*\d{2,}|at.least.\d{2,}.character': {
                "label": "Minimum Length Requirement (≥ displayed digits)",
                "present_severity": None,  # Good — no finding needed
                "absent_severity": "high"
            },
            r'uppercase|capital.?letter|[A-Z]': {
                "label": "Uppercase Character Requirement",
                "present_severity": None,
                "absent_severity": "medium"
            },
            r'lowercase|[a-z]': {
                "label": "Lowercase Character Requirement",
                "present_severity": None,
                "absent_severity": "medium"
            },
            r'number|digit|\d': {
                "label": "Numeric Character Requirement",
                "present_severity": None,
                "absent_severity": "medium"
            },
            r'special.?character|symbol|non.?alphanumeric|[!@#$%^&*]': {
                "label": "Special Character Requirement",
                "present_severity": None,
                "absent_severity": "medium"
            },
            r'password.?strength|strength.?meter|complexity.?indicator': {
                "label": "Real-time Password Strength Meter",
                "present_severity": None,
                "absent_severity": "low"
            },
        }

        # Patterns that indicate weak password policies
        weakness_indicators = {
            r'min.?length.*[1-6]\b|at.least.[1-6].character': {
                "label": "Insufficient Minimum Length (≤6 characters)",
                "severity": "high",
                "explanation": (
                    "You are vulnerable because a minimum password length of 6 or fewer characters is insufficient by modern standards. "
                    "NIST SP 800-63B recommends a minimum of 8 characters for memorized secrets, with 12+ preferred. Short passwords "
                    "can be brute-forced rapidly even with basic rate limiting."
                )
            },
            r'expire.?every|password.?expiration.*\d+.day|max.?age': {
                "label": "Frequent Password Expiration Policy",
                "severity": "low",
                "explanation": (
                    "You are vulnerable because overly frequent password expiration (e.g., every 30-90 days) leads to predictable "
                    "password patterns and user fatigue. NIST SP 800-63B now recommends against routine password expiration unless "
                    "there is evidence of compromise. This design choice may encourage weaker password selection."
                )
            },
            r'cannot.?reuse|history.*\d+.password|unique.from.last': {
                "label": "Password History Enforcement",
                "severity": None,  # Good practice — only flag if absent on registration pages
            }
        }

        async with aiohttp.ClientSession() as session:
            for path, label in auth_pages:
                try:
                    url = f"{self.base_url}{path}"
                    async with session.get(
                        url,
                        timeout=aiohttp.ClientTimeout(total=12)
                    ) as resp:
                        body = await resp.text()

                        if resp.status != 200:
                            continue

                        # Only analyze pages that actually contain password fields
                        has_password_field = bool(re.search(
                            r'<input.*type="password"|password.*field|passwd',
                            body, re.IGNORECASE
                        ))
                        if not has_password_field:
                            continue

                        is_registration_page = "register" in path.lower() or "signup" in path.lower()

                        # ── Check strength indicators (only meaningful on registration) ──
                        if is_registration_page:
                            for pattern, info in strength_indicators.items():
                                if not re.search(pattern, body, re.IGNORECASE):
                                    findings.append({
                                        "title": f"Password Policy Gap: Missing {info['label']}",
                                        "severity": info["absent_severity"],
                                        "detail": (
                                            f"The registration page at '{path}' does not display evidence of {info['label'].lower()}. "
                                            f"This suggests the password policy may not enforce or communicate this requirement."
                                        ),
                                        "explanation": (
                                            f"You are vulnerable because the absence of {info['label'].lower()} indicates weaker "
                                            f"password complexity enforcement. Users may create passwords that lack sufficient entropy, "
                                            f"making them susceptible to dictionary attacks, credential stuffing, and brute-force guessing."
                                        )
                                    })

                        # ── Check weakness indicators (applies to all auth pages) ──
                        for pattern, info in weakness_indicators.items():
                            if re.search(pattern, body, re.IGNORECASE) and info.get("severity"):
                                findings.append({
                                    "title": f"Password Policy Weakness: {info['label']}",
                                    "severity": info["severity"],
                                    "detail": (
                                        f"The page at '{path}' indicates {info['label'].lower()}. This policy choice may reduce "
                                        f"overall authentication security effectiveness."
                                    ),
                                    "explanation": info.get("explanation", "")
                                })

                except Exception:
                    continue

        return findings

    # ────────────────────────────────────────────────
    #  Sub-Test 2: Multi-Factor Authentication (MFA) Support
    #  Evaluates whether the application demonstrates MFA/TFA
    #  capabilities across authentication touchpoints.
    # ────────────────────────────────────────────────
    async def _check_mfa_support(self) -> List[Dict]:
        findings = []

        mfa_related_paths = [
            ("/login", "Primary login"),
            ("/auth/mfa", "MFA authentication endpoint"),
            ("/auth/2fa", "Two-factor auth endpoint"),
            ("/auth/totp", "TOTP setup endpoint"),
            ("/settings/security", "Security settings page"),
            ("/account/security", "Account security page"),
            ("/profile/security", "Profile security page"),
            ("/mfa/setup", "MFA setup page"),
            ("/2fa/enable", "Two-factor enable page"),
        ]

        # Comprehensive MFA indicator patterns
        mfa_patterns = {
            r'two.?factor|2fa': "Two-Factor Authentication (2FA)",
            r'multi.?factor|mfa': "Multi-Factor Authentication (MFA)",
            r'totp|time.?based.one.?time.password': "Time-based One-Time Password (TOTP)",
            r'sms.verification|phone.verification|text.code': "SMS/Phone Verification",
            r'email.verification|email.code|verify.by.email': "Email-Based Verification",
            r'authenticator.app|google.authenticator|microsoft.authenticator|authy': "Authenticator App Support",
            r'hardware.key|yubikey|fido|webauthn|biometric': "Hardware Key / Biometric Support",
            r'backup.code|recovery.code|scratch.code': "Backup/Recovery Codes",
        }

        async with aiohttp.ClientSession() as session:
            mfa_evidence_found = []
            login_page_checked = False

            for path, label in mfa_related_paths:
                try:
                    url = f"{self.base_url}{path}"
                    async with session.get(
                        url,
                        timeout=aiohttp.ClientTimeout(total=10)
                    ) as resp:
                        body = await resp.text()

                        if resp.status != 200:
                            continue

                        # Track which MFA patterns are found across all pages
                        for pattern, mfa_type in mfa_patterns.items():
                            if re.search(pattern, body, re.IGNORECASE):
                                if mfa_type not in mfa_evidence_found:
                                    mfa_evidence_found.append(mfa_type)

                        # Specifically flag the primary login page
                        if path == "/login" or (not login_page_checked and "login" in path.lower()):
                            login_page_checked = True
                            has_mfa_on_login = any(
                                re.search(p, body, re.IGNORECASE)
                                for p in mfa_patterns.keys()
                            )
                            if not has_mfa_on_login:
                                findings.append({
                                    "title": f"MFA Gap: No Multi-Factor Authentication Indicator on Login ({label})",
                                    "severity": "high",
                                    "detail": (
                                        f"The primary login page at '{path}' does not display any indication that multi-factor "
                                        f"authentication is supported. Users have no visibility into additional verification options."
                                    ),
                                    "explanation": (
                                        "You are vulnerable because the absence of MFA indicators on the login page suggests the "
                                        "application may rely solely on single-factor authentication. A well-designed authentication "
                                        "system prominently advertises MFA support, encouraging users to enable additional verification "
                                        "layers that significantly reduce credential compromise risk."
                                    )
                                })

                except Exception:
                    continue

            # ── Aggregate assessment of MFA coverage ──
            if len(mfa_evidence_found) == 0:
                findings.append({
                    "title": "Critical Authentication Gap: No MFA Evidence Anywhere",
                    "severity": "critical",
                    "detail": (
                        f"Scanned {len(mfa_related_paths)} authentication-related paths and found zero evidence of multi-factor "
                        f"authentication support. The application appears to rely exclusively on single-factor credentials."
                    ),
                    "explanation": (
                        "You are vulnerable because the complete absence of MFA means every authenticated session depends entirely "
                        "on password strength and secrecy. Credential theft, phishing, or brute-force success results in immediate "
                        "account compromise. NIST SP 800-63B strongly recommends multi-factor authentication for all user accounts."
                    )
                })
            elif len(mfa_evidence_found) <= 2:
                findings.append({
                    "title": f"MFA Coverage Gap: Limited Factor Types ({len(mfa_evidence_found)} detected)",
                    "severity": "medium",
                    "detail": (
                        f"Only {len(mfa_evidence_found)} MFA factor type(s) were detected across all authentication pages: "
                        f"{', '.join(mfa_evidence_found)}. A robust design offers multiple complementary factors."
                    ),
                    "explanation": (
                        "You are vulnerable because limited MFA options reduce user flexibility and may not provide defense-in-depth. "
                        "A well-designed system supports at least two independent factor types (e.g., something you know + something "
                        "you have) to accommodate different security requirements and user preferences."
                    )
                })

            # ── Check if hardware keys / WebAuthn are supported (highest tier MFA) ──
            has_phishing_resistant = any(
                t in mfa_evidence_found for t in [
                    "Hardware Key / Biometric Support",
                    "Time-based One-Time Password (TOTP)",
                ]
            )
            if not has_phishing_resistant:
                findings.append({
                    "title": "MFA Quality Gap: No Phishing-Resistant Authentication Factor",
                    "severity": "medium",
                    "detail": (
                        "The application does not appear to support phishing-resistant authentication factors such as hardware keys, "
                        "WebAuthn/FIDO2, or biometric verification."
                    ),
                    "explanation": (
                        "You are vulnerable because SMS-based and basic TOTP solutions can be phished. NIST SP 800-63B categorizes "
                        "hardware security keys and biometrics as 'phishing-resistant' authenticators. Without these options, users "
                        "remain susceptible to sophisticated phishing attacks that capture one-time codes in real time."
                    )
                })

        return findings

    # ────────────────────────────────────────────────
    #  Sub-Test 3: Session Management Security
    #  Evaluates session cookie configuration, timeout policies,
    #  secure flag usage, and session lifecycle controls.
    # ────────────────────────────────────────────────
    async def _check_session_management_security(self) -> List[Dict]:
        findings = []

        pages_to_check_cookies = ["/", "/login", "/dashboard", "/profile"]

        async with aiohttp.ClientSession() as session:
            all_set_cookies = []

            for path in pages_to_check_cookies:
                try:
                    url = f"{self.base_url}{path}"
                    async with session.get(
                        url,
                        allow_redirects=True,
                        timeout=aiohttp.ClientTimeout(total=12)
                    ) as resp:
                        set_cookie = resp.headers.get("Set-Cookie", "")
                        if set_cookie:
                            all_set_cookies.append((path, set_cookie))

                except Exception:
                    continue

            # ── Analyze each Set-Cookie header found ──
            for path, cookie_header in all_set_cookies:
                # Extract individual cookies if multiple are set
                cookies = [c.strip() for c in cookie_header.split(";") if "=" in c.split()[0]] if ";" in cookie_header else [cookie_header]

                # Parse the first cookie name for context
                cookie_name_match = re.match(r'([^=]+)=', cookie_header)
                cookie_name = cookie_name_match.group(1) if cookie_name_match else "unknown"

                # Identify session-like cookies
                is_session_cookie = bool(re.search(
                    r'session|sid|phpsessid|jsessionid|connect.sid|_session|csrf|auth',
                    cookie_name, re.IGNORECASE
                ))

                if not is_session_cookie:
                    continue

                # ── Check Secure flag ──
                has_secure = "Secure" in cookie_header or "secure" in cookie_header.lower()
                if not has_secure and self.base_url.startswith("https://"):
                    findings.append({
                        "title": f"Session Management Flaw: Missing Secure Flag ({cookie_name})",
                        "severity": "high",
                        "detail": (
                            f"The session cookie '{cookie_name}' set at '{path}' does not include the 'Secure' flag. "
                            f"This cookie may be transmitted over unencrypted connections."
                        ),
                        "explanation": (
                            "You are vulnerable because without the Secure flag, browsers may send this session cookie over plain HTTP, "
                            "exposing it to interception via man-in-the-middle attacks. Even when the site uses HTTPS, initial page loads "
                            "or internal redirects may transmit cookies in cleartext."
                        )
                    })

                # ── Check HttpOnly flag ──
                has_httponly = "HttpOnly" in cookie_header or "httponly" in cookie_header.lower()
                if not has_httponly:
                    findings.append({
                        "title": f"Session Management Flaw: Missing HttpOnly Flag ({cookie_name})",
                        "severity": "high",
                        "detail": (
                            f"The session cookie '{cookie_name}' set at '{path}' does not include the 'HttpOnly' flag. "
                            f"This cookie is accessible to client-side JavaScript."
                        ),
                        "explanation": (
                            "You are vulnerable because without the HttpOnly flag, any JavaScript running in the page context — including "
                            "malicious scripts injected via XSS attacks — can read and exfiltrate this session cookie. This is one of the "
                            "most critical session hardening controls."
                        )
                    })

                # ── Check SameSite attribute ──
                samesite_match = re.search(r'SameSite=(\w+)', cookie_header, re.IGNORECASE)
                if not samesite_match:
                    findings.append({
                        "title": f"Session Management Flaw: Missing SameSite Attribute ({cookie_name})",
                        "severity": "medium",
                        "detail": (
                            f"The session cookie '{cookie_name}' set at '{path}' does not include a 'SameSite' attribute. "
                            f"Browsers will apply their default behavior, which may allow cross-site sending."
                        ),
                        "explanation": (
                            "You are vulnerable because without an explicit SameSite directive, the cookie's cross-site behavior depends "
                            "on browser defaults that vary across implementations. Setting SameSite=Strict or SameSite=Lax provides a "
                            "critical defense layer against CSRF attacks by restricting when cookies are sent with cross-origin requests."
                        )
                    })
                elif samesite_match:
                    samesite_value = samesite_match.group(1).lower()
                    if samesite_value == "none" and ("Secure" not in cookie_header):
                        findings.append({
                            "title": f"Session Management Flaw: SameSite=None Without Secure ({cookie_name})",
                            "severity": "high",
                            "detail": (
                                f"The session cookie '{cookie_name}' is set with SameSite=None but lacks the Secure flag. "
                                f"Browsers require Secure when SameSite=None."
                            ),
                            "explanation": (
                                "You are vulnerable because modern browsers will reject cookies that have SameSite=None without the "
                                "Secure flag. This may cause unexpected authentication failures or fallback to less secure behavior."
                            )
                        })

                # ── Check for expiration / Max-Age ──
                has_expiration = bool(re.search(r'(?:expires=|Max-Age=\d+)', cookie_header, re.IGNORECASE))
                if not has_expiration:
                    findings.append({
                        "title": f"Session Management Flaw: No Expiration Set ({cookie_name})",
                        "severity": "medium",
                        "detail": (
                            f"The session cookie '{cookie_name}' set at '{path}' does not include an expiration time or Max-Age. "
                            f"This may be a session cookie that persists until browser close, or it may lack explicit lifetime control."
                        ),
                        "explanation": (
                            "You are vulnerable because without explicit expiration controls, session lifetime management depends entirely "
                            "on server-side timeout mechanisms. If the server fails to invalidate sessions properly, cookies may remain valid "
                            "indefinitely, increasing the window for session hijacking attacks."
                        )
                    })

                # ── Check Path scope ──
                path_match = re.search(r'Path=(\S+)', cookie_header, re.IGNORECASE)
                if not path_match:
                    findings.append({
                        "title": f"Session Management Note: No Explicit Path Scope ({cookie_name})",
                        "severity": "low",
                        "detail": (
                            f"The session cookie '{cookie_name}' does not specify an explicit Path attribute. It will default to the "
                            f"path of the page that set it or '/' depending on browser behavior."
                        ),
                        "explanation": (
                            "You are vulnerable because without an explicitly scoped path, the cookie may be sent to more endpoints than "
                            "necessary, increasing exposure. A well-designed session management strategy scopes cookies to the minimum "
                            "required path to limit their transmission surface."
                        )
                    })

            # ── Check if NO session cookies were found at all ──
            if not all_set_cookies:
                findings.append({
                    "title": "Session Management Gap: No Session Cookies Detected",
                    "severity": "medium",
                    "detail": (
                        "No Set-Cookie headers were observed across multiple pages. The application may use alternative session management "
                        "(e.g., token-based auth in headers/localStorage) or sessions are only set after authentication."
                    ),
                    "explanation": (
                        "You are vulnerable because the absence of traditional session cookies requires verification that an equally secure "
                        "alternative mechanism is in place. Token-based approaches must ensure tokens are stored securely, rotated regularly, "
                        "and transmitted over encrypted channels."
                    )
                })

        return findings

    # ────────────────────────────────────────────────
    #  Sub-Test 4: Credential Exposure Analysis
    #  Checks for credentials (passwords, tokens, API keys) being
    #  exposed in URLs, query strings, POST bodies without encryption,
    #  and server log patterns.
    # ────────────────────────────────────────────────
    async def _check_credential_exposure(self) -> List[Dict]:
        findings = []

        # Pages where credentials are commonly transmitted or exposed
        credential_pages = [
            ("/login", "Login page"),
            ("/signin", "Sign-in page"),
            ("/auth/login", "Auth login endpoint"),
            ("/register", "Registration page"),
            ("/signup", "Sign-up page"),
            ("/profile/edit", "Profile edit page"),
            ("/account/settings", "Account settings page"),
        ]

        # Patterns that indicate credentials in URL query strings
        url_credential_patterns = [
            (r'[?&]password=\S+', "password parameter in URL"),
            (r'[?&]passwd=\S+', "passwd parameter in URL"),
            (r'[?&]token=\S+', "token parameter in URL"),
            (r'[?&]auth_token=\S+', "auth_token parameter in URL"),
            (r'[?&]session_id=\S+', "session_id parameter in URL"),
            (r'[?&]api_key=\S+', "api_key parameter in URL"),
            (r'[?&]secret=\S+', "secret parameter in URL"),
        ]

        # Patterns that indicate credentials exposed in HTML/JS source
        html_credential_patterns = [
            (r'<input[^>]*type="text"[^>]*id=["\']?(?:password|passwd)',
            "Password field rendered as type='text' instead of type='password'"),
            (r'data-password\s*=\s*["\'][^"\']+["\']',
            "Password value embedded in HTML data attribute"),
            (r'var\s+\w*(?:password|passwd)\w*\s*=\s*["\'][^"\']+["\']',
            "Hardcoded password value in inline JavaScript"),
            (r'<script[^>]*src=["\'][^"\']*api.?key[^"\']*["\']',
            "API key reference in external script source URL"),
        ]

        async with aiohttp.ClientSession() as session:
            for path, label in credential_pages:
                try:
                    url = f"{self.base_url}{path}"
                    async with session.get(
                        url,
                        allow_redirects=True,
                        timeout=aiohttp.ClientTimeout(total=12)
                    ) as resp:
                        body = await resp.text()
                        final_url = str(resp.url)

                        # ── Check for credentials in the final URL after redirects ──
                        for pattern, description in url_credential_patterns:
                            match = re.search(pattern, final_url, re.IGNORECASE)
                            if match:
                                param_name = re.search(r'[?&](\w+)=', match.group(), re.IGNORECASE).group(1)
                                # Check if the value appears to be a real credential (not empty/placeholder)
                                value_match = re.search(r'[?&]\w+=(\S+)', match.group())
                                value = value_match.group(1) if value_match else ""

                                if value and value not in ['', 'null', 'undefined', '***']:
                                    findings.append({
                                        "title": f"Credential Exposure: {description} ({label})",
                                        "severity": "critical",
                                        "detail": (
                                            f"After following redirects, the final URL '{final_url}' contains what appears to be a "
                                            f"credential value for parameter '{param_name}'. Credentials should never be transmitted via URL."
                                        ),
                                        "explanation": (
                                            "You are vulnerable because credentials in URLs are logged by browsers, web servers, proxy "
                                            "servers, and load balancers. They appear in browser history, may be cached, and can leak "
                                            "through the Referer header when users click outbound links. A well-designed application transmits "
                                            "credentials exclusively through HTTPS POST request bodies or secure authentication headers."
                                        )
                                    })

                        # ── Check for credentials exposed in HTML/JS source ──
                        content_type = resp.headers.get("Content-Type", "")
                        if "text/html" in content_type.lower():
                            for pattern, description in html_credential_patterns:
                                if re.search(pattern, body, re.IGNORECASE):
                                    severity = "high" if "password" in description.lower() else "medium"
                                    findings.append({
                                        "title": f"Credential Exposure: {description} ({label})",
                                        "severity": severity,
                                        "detail": (
                                            f"The page source at '{path}' contains evidence of credential exposure. "
                                            f"This pattern was detected in the HTML/JavaScript content."
                                        ),
                                        "explanation": (
                                            "You are vulnerable because credentials visible in page source can be read by any script or "
                                            "extension running in the browser context. Hardcoded passwords, exposed API keys, and improperly "
                                            "typed input fields significantly increase the risk of credential leakage through XSS attacks, "
                                            "browser devtools inspection, or malicious browser extensions."
                                        )
                                    })

                        # ── Check if login form uses GET instead of POST ──
                        if "login" in path.lower() or "signin" in path.lower():
                            form_match = re.search(
                                r'<form[^>]*method\s*=\s*["\']?get["\']?',
                                body, re.IGNORECASE
                            )
                            if form_match:
                                findings.append({
                                    "title": f"Credential Exposure: Login Form Uses GET Method ({label})",
                                    "severity": "critical",
                                    "detail": (
                                        f"The login form at '{path}' uses the HTTP GET method. Credentials submitted via GET are appended "
                                        f"to the URL query string, making them visible in browser history and server logs."
                                    ),
                                    "explanation": (
                                        "You are vulnerable because GET requests append all form data to the URL. This means passwords and "
                                        "usernames are exposed in browser history bars, proxy logs, web server access logs, and any Referer "
                                        "headers sent to third-party sites. Authentication forms must use POST to keep credentials within the "
                                        "request body."
                                    )
                                })

                            # Check if form action points to HTTP instead of HTTPS
                            form_action_match = re.search(
                                r'<form[^>]*action\s*=\s*["\']?(http://[^"\'>]+)',
                                body, re.IGNORECASE
                            )
                            if form_action_match:
                                findings.append({
                                    "title": f"Credential Exposure: Form Submits Over Plain HTTP ({label})",
                                    "severity": "critical",
                                    "detail": (
                                        f"The login form at '{path}' has an action pointing to a plain HTTP URL: "
                                        f"'{form_action_match.group(1)}'. Credentials will be transmitted unencrypted."
                                    ),
                                    "explanation": (
                                        "You are vulnerable because credentials submitted over plain HTTP can be intercepted by anyone on "
                                        "the network path. Even if the login page loads via HTTPS, a form action pointing to HTTP means "
                                        "credentials traverse an unencrypted channel during submission."
                                    )
                                })

                except Exception:
                    continue

            # ── Check for credentials in response headers (uncommon but critical) ──
            try:
                async with session.get(
                    self.base_url,
                    timeout=aiohttp.ClientTimeout(total=10)
                ) as resp:
                    header_values = " ".join(str(v) for v in resp.headers.values())
                    if re.search(r'password|passwd|secret|api.?key', header_values, re.IGNORECASE):
                        findings.append({
                            "title": "Credential Exposure: Credential-Like Values in Response Headers",
                            "severity": "high",
                            "detail": (
                                "One or more response headers contain values that appear to include credential-like strings "
                                "(password, secret, api_key). This is an unusual pattern that warrants investigation."
                            ),
                            "explanation": (
                                "You are vulnerable because response headers are logged by many infrastructure components and can be "
                                "inspected by client-side scripts. Storing or transmitting credentials in custom headers without proper "
                                "encryption increases exposure surface area."
                            )
                        })
            except Exception:
                pass

        return findings

    # ────────────────────────────────────────────────
    #  Sub-Test 5: Brute Force & Credential Stuffing Protection
    #  Tests for evidence of rate limiting, progressive delays,
    #  CAPTCHA integration, and account lockout on authentication endpoints.
    # ────────────────────────────────────────────────
    async def _check_brute_force_protection(self) -> List[Dict]:
        findings = []

        auth_endpoints = [
            ("/login", "Login endpoint"),
            ("/auth/login", "Auth login API"),
            ("/signin", "Sign-in page"),
            ("/api/authenticate", "Authentication API"),
            ("/api/auth/login", "Auth login REST endpoint"),
        ]

        # Number of rapid requests to send for rate-limit detection
        burst_request_count = 10

        async with aiohttp.ClientSession() as session:
            for path, label in auth_endpoints:
                try:
                    url = f"{self.base_url}{path}"

                    # ── Phase 1: Send a burst of POST requests to detect rate limiting ──
                    post_responses = []
                    for i in range(burst_request_count):
                        try:
                            async with session.post(
                                url,
                                data={
                                    "username": f"test_bf_{i}_{hashlib.md5(str(i).encode()).hexdigest()[:6]}",
                                    "password": "TestPassword123!"
                                },
                                timeout=aiohttp.ClientTimeout(total=8)
                            ) as resp:
                                post_responses.append({
                                    "status": resp.status,
                                    "index": i,
                                    "content_length": int(resp.headers.get("Content-Length", 0))
                                })
                        except Exception:
                            post_responses.append({"status": -1, "index": i, "content_length": 0})

                    # ── Analyze response patterns for rate limiting evidence ──
                    statuses = [r["status"] for r in post_responses if r["status"] > 0]

                    if not statuses:
                        continue

                    has_429 = 429 in statuses
                    has_403_late = any(r["status"] == 403 and r["index"] >= 3 for r in post_responses)
                    has_503 = 503 in statuses

                    # Check if responses become progressively slower or start rejecting
                    early_statuses = [r["status"] for r in post_responses[:3] if r["status"] > 0]
                    late_statuses = [r["status"] for r in post_responses[-3:] if r["status"] > 0]

                    # If all requests succeeded identically — no rate limiting detected
                    all_identical = (len(set(statuses)) == 1 and statuses[0] in [200, 301, 302, 401])

                    if all_identical and not has_429 and not has_403_late:
                        findings.append({
                            "title": f"Brute Force Risk: No Rate Limiting Detected ({label})",
                            "severity": "high",
                            "detail": (
                                f"Sent {burst_request_count} rapid authentication requests to '{path}' and all received identical "
                                f"responses (status {statuses[0]}). The endpoint does not appear to implement request throttling or "
                                f"progressive delays."
                            ),
                            "explanation": (
                                "You are vulnerable because without rate limiting, an attacker can submit unlimited authentication "
                                "attempts at machine speed. This enables brute-force attacks against weak passwords and credential stuffing "
                                "attacks using breached password databases. A well-designed system implements progressive delays, account "
                                "lockout after N failed attempts, or CAPTCHA challenges."
                            )
                        })

                    elif has_429:
                        # Rate limiting is present — find when it kicked in
                        first_429_index = next(
                            (r["index"] for r in post_responses if r["status"] == 429), None
                        )
                        findings.append({
                            "title": f"Brute Force Protection: Rate Limiting Active ({label})",
                            "severity": "info",
                            "detail": (
                                f"The endpoint '{path}' returned HTTP 429 (Too Many Requests) starting at request #{first_429_index + 1}. "
                                f"This indicates rate limiting is in place."
                            ),
                            "explanation": (
                                "Rate limiting was detected, which is a positive control against brute-force attacks. However, the "
                                "effectiveness depends on the threshold and lockout duration configuration."
                            )
                        })

                    elif has_403_late:
                        findings.append({
                            "title": f"Brute Force Protection: Progressive Blocking Detected ({label})",
                            "severity": "info",
                            "detail": (
                                f"The endpoint '{path}' began returning HTTP 403 after several requests, suggesting progressive "
                                f"blocking or account lockout behavior."
                            ),
                            "explanation": (
                                "Progressive blocking was detected, which helps mitigate brute-force attacks. Verify that legitimate "
                                "users receive clear feedback when this occurs and can recover access easily."
                            )
                        })

                    # ── Phase 2: Check for CAPTCHA on the login page ──
                    try:
                        async with session.get(
                            url,
                            timeout=aiohttp.ClientTimeout(total=10)
                        ) as resp:
                            body = await resp.text()

                            has_captcha = bool(re.search(
                                r'captcha|recaptcha|hcaptcha|cloudflare.turnstile|google.recaptcha|data-sitekey',
                                body, re.IGNORECASE
                            ))

                            if not has_captcha and re.search(r'<form', body, re.IGNORECASE):
                                findings.append({
                                    "title": f"Brute Force Risk: No CAPTCHA on Login Form ({label})",
                                    "severity": "medium",
                                    "detail": (
                                        f"The login form at '{path}' does not include any visible CAPTCHA or bot challenge mechanism. "
                                        f"This may leave the endpoint vulnerable to automated attacks."
                                    ),
                                    "explanation": (
                                        "You are vulnerable because without a CAPTCHA or equivalent bot detection, automated tools can "
                                        "submit authentication requests at high volume. While rate limiting helps, CAPTCHA provides an "
                                        "additional layer that specifically targets non-human request patterns."
                                    )
                                })

                    except Exception:
                        pass

                except Exception:
                    continue

            # ── Check for 'Retry-After' header presence on any auth endpoint ──
            try:
                async with session.post(
                    f"{self.base_url}/login",
                    data={"username": "test_retry_check", "password": "test"},
                    timeout=aiohttp.ClientTimeout(total=8)
                ) as resp:
                    retry_after = resp.headers.get("Retry-After", "")
                    ratelimit_remaining = resp.headers.get("X-RateLimit-Remaining", "")
                    ratelimit_limit = resp.headers.get("X-RateLimit-Limit", "")

                    if not retry_after and not ratelimit_remaining and not ratelimit_limit:
                        findings.append({
                            "title": "Brute Force Risk: No Rate Limit Headers in Response",
                            "severity": "low",
                            "detail": (
                                "The authentication response does not include rate-limiting headers such as 'Retry-After', "
                                "'X-RateLimit-Remaining', or 'X-RateLimit-Limit'. While rate limiting may still be enforced server-side, "
                                "the absence of these headers prevents clients from proactively adjusting request behavior."
                            ),
                            "explanation": (
                                "You are vulnerable because without standard rate-limit headers, API consumers and browsers cannot "
                                "anticipate throttling. Including these headers is a design best practice that enables graceful client-side "
                                "handling of authentication rate limits."
                            )
                        })
            except Exception:
                pass

        return findings

    # ────────────────────────────────────────────────
    #  Sub-Test 6: Authentication Bypass Vulnerability Probing
    #  Tests for common authentication bypass patterns including
    #  URL manipulation, HTTP method switching, response code analysis,
    #  and direct resource access without session validation.
    # ────────────────────────────────────────────────
    async def _check_authentication_bypass(self) -> List[Dict]:
        findings = []

        # Protected resources that should require authentication
        protected_resources = [
            ("/dashboard", "Dashboard"),
            ("/profile", "User profile"),
            ("/account", "Account page"),
            ("/settings", "Settings page"),
            ("/api/user", "User API endpoint"),
            ("/api/profile", "Profile API endpoint"),
            ("/admin", "Admin panel"),
            ("/admin/dashboard", "Admin dashboard"),
            ("/console", "Management console"),
            ("/my-account", "My account page"),
        ]

        # Alternative URL patterns that might bypass auth (case variations, path tricks)
        bypass_test_variations = [
            lambda p: p.upper(),           # /DASHBOARD
            lambda p: p + "/",             # /dashboard/
            lambda p: p[:-1] if p.endswith("/") else p + "/",  # Toggle trailing slash
            lambda p: "/index" + p,        # /index/dashboard
        ]

        async with aiohttp.ClientSession() as session:
            for path, label in protected_resources:
                try:
                    url = f"{self.base_url}{path}"

                    # ── Primary GET request ──
                    primary_resp_status = None
                    primary_resp_body = ""

                    async with session.get(
                        url,
                        allow_redirects=False,
                        timeout=aiohttp.ClientTimeout(total=10)
                    ) as resp:
                        primary_resp_status = resp.status
                        primary_resp_body = await resp.text()

                    # ── Determine if the resource appears to require auth ──
                    is_protected = primary_resp_status in [301, 302, 401, 403]
                    has_personal_content = bool(re.search(
                        r'welcome|hello|dashboard|my\s+account|your\s+profile|user(?:name|id)|logout|sign.?out',
                        primary_resp_body, re.IGNORECASE
                    ))

                    if not is_protected and has_personal_content:
                        findings.append({
                            "title": f"Authentication Bypass Risk: Unprotected Personal Resource ({label})",
                            "severity": "high",
                            "detail": (
                                f"The resource '{path}' returned status {primary_resp_status} with personalized content, "
                                f"suggesting it may be accessible without authentication."
                            ),
                            "explanation": (
                                "You are vulnerable because this resource displays user-specific or session-dependent content "
                                "without redirecting to an authentication gate. An attacker can access personal data, account settings, "
                                "or administrative interfaces without valid credentials."
                            )
                        })

                    # ── Test HTTP method switching (GET vs POST bypass) ──
                    for test_method in ["POST", "PUT"]:
                        try:
                            method_kwargs = {
                                "allow_redirects": False,
                                "timeout": aiohttp.ClientTimeout(total=8)
                            }
                            if test_method == "POST":
                                async with session.post(url, data={}, **method_kwargs) as resp:
                                    if resp.status in [200, 301, 302] and primary_resp_status not in [200, 301, 302]:
                                        findings.append({
                                            "title": f"Authentication Bypass Risk: Method Switching ({label} - {test_method})",
                                            "severity": "medium",
                                            "detail": (
                                                f"The resource '{path}' returns status {resp.status} via {test_method} while GET returned "
                                                f"{primary_resp_status}. Different HTTP methods may have inconsistent authentication enforcement."
                                            ),
                                            "explanation": (
                                                "You are vulnerable because the application enforces authentication differently across HTTP methods. "
                                                "An attacker can bypass authentication checks by switching from GET to POST or PUT, accessing resources "
                                                "that should be uniformly protected regardless of request method."
                                            )
                                        })
                            elif test_method == "PUT":
                                async with session.put(url, data={}, **method_kwargs) as resp:
                                    if resp.status in [200, 301, 302] and primary_resp_status not in [200, 301, 302]:
                                        findings.append({
                                            "title": f"Authentication Bypass Risk: Method Switching ({label} - {test_method})",
                                            "severity": "medium",
                                            "detail": (
                                                f"The resource '{path}' returns status {resp.status} via {test_method} while GET returned "
                                                f"{primary_resp_status}. Different HTTP methods may have inconsistent authentication enforcement."
                                            ),
                                            "explanation": (
                                                "You are vulnerable because the application enforces authentication differently across HTTP methods. "
                                                "An attacker can bypass authentication checks by switching from GET to POST or PUT, accessing resources "
                                                "that should be uniformly protected regardless of request method."
                                            )
                                        })
                        except Exception:
                            continue

                    # ── Test URL path variations for auth consistency ──
                    for variation_fn in bypass_test_variations:
                        try:
                            varied_path = variation_fn(path)
                            if varied_path == path:
                                continue  # Skip if the variation produced the same path

                            varied_url = f"{self.base_url}{varied_path}"
                            async with session.get(
                                varied_url,
                                allow_redirects=False,
                                timeout=aiohttp.ClientTimeout(total=8)
                            ) as resp:
                                varied_body = await resp.text()

                                # If the variation returns 200 but primary redirects (or vice versa)
                                if resp.status == 200 and primary_resp_status in [301, 302, 401, 403]:
                                    has_content = bool(re.search(
                                        r'<html|<body|<div|dashboard|profile|account',
                                        varied_body, re.IGNORECASE
                                    ))
                                    if has_content:
                                        findings.append({
                                            "title": f"Authentication Bypass Risk: Path Variation Access ({label})",
                                            "severity": "high",
                                            "detail": (
                                                f"The URL variation '{varied_path}' returned 200 OK with content while the standard path "
                                                f"'{path}' returned {primary_resp_status}. Authentication may not be enforced consistently "
                                                f"across equivalent URL patterns."
                                            ),
                                            "explanation": (
                                                "You are vulnerable because different representations of the same resource have inconsistent "
                                                "authentication enforcement. Attackers can discover alternative URL paths that bypass authentication "
                                                "checks, gaining unauthorized access to protected resources."
                                            )
                                        })

                        except Exception:
                            continue

                    # ── Test Accept header manipulation ──
                    try:
                        custom_headers = {"Accept": "application/json"}
                        async with session.get(
                            url,
                            headers=custom_headers,
                            allow_redirects=False,
                            timeout=aiohttp.ClientTimeout(total=8)
                        ) as resp:
                            json_body = await resp.text()

                            if resp.status == 200 and primary_resp_status in [301, 302, 401, 403]:
                                # Requesting JSON bypassed the auth redirect/requirement
                                findings.append({
                                    "title": f"Authentication Bypass Risk: Accept Header Manipulation ({label})",
                                    "severity": "high",
                                    "detail": (
                                        f"Requesting '{path}' with 'Accept: application/json' returned 200 OK while the standard "
                                        f"request returned {primary_resp_status}. The authentication check may depend on the Accept header."
                                    ),
                                    "explanation": (
                                        "You are vulnerable because the application's authentication enforcement varies based on the "
                                        "Accept header. An attacker can bypass authentication by requesting JSON responses instead of HTML, "
                                        "potentially accessing protected data in machine-readable format without credentials."
                                    )
                                })
                    except Exception:
                        continue

                except Exception:
                    continue

        return findings

    # ────────────────────────────────────────────────
    #  Sub-Test 7: Token Security Analysis
    #  Evaluates JWT, OAuth, and session token patterns for
    #  proper configuration, secure transmission, and expiration controls.
    # ────────────────────────────────────────────────
    async def _check_token_security(self) -> List[Dict]:
        findings = []

        # Pages likely to contain or set tokens
        token_pages = ["/", "/login", "/auth/callback", "/api/auth/token"]

        # JWT detection pattern (header.payload.signature base64url format)
        jwt_pattern = re.compile(
            r'eyJ[A-Za-z0-9_-]*\.eyJ[A-Za-z0-9_-]*\.[A-Za-z0-9_-]*'
        )

        # OAuth token patterns
        oauth_patterns = {
            r'bearer\s+[A-Za-z0-9\-._~+/]+=*': "Bearer Token",
            r'access_token=[A-Za-z0-9\-._~+/]+=*': "Access Token in URL/Body",
            r'refresh_token=[A-Za-z0-9\-._~+/]+=*': "Refresh Token in URL/Body",
            r'authorization_code=[A-Za-z0-9\-._~+/]+=*': "Authorization Code",
        }

        async with aiohttp.ClientSession() as session:
            for path in token_pages:
                try:
                    url = f"{self.base_url}{path}"
                    async with session.get(
                        url,
                        timeout=aiohttp.ClientTimeout(total=12)
                    ) as resp:
                        body = await resp.text()

                        # ── Check for JWT tokens in response body ──
                        jwt_matches = jwt_pattern.findall(body)
                        if jwt_matches:
                            # Analyze the first JWT found
                            sample_jwt = jwt_matches[0]
                            parts = sample_jwt.split(".")

                            # Check if JWT appears to be used (not just a library reference)
                            is_in_script_context = bool(re.search(
                                r'<script[^>]*>.*eyJ[A-Za-z0-9_-]{10,}',
                                body.replace('\n', ''), re.IGNORECASE | re.DOTALL
                            ))

                            if is_in_script_context:
                                findings.append({
                                    "title": "Token Security Note: JWT Embedded in Page Source",
                                    "severity": "medium",
                                    "detail": (
                                        f"A JSON Web Token (JWT) was found embedded directly in the HTML/JavaScript source at '{path}'. "
                                        f"The token appears to be {len(sample_jwt)} characters long."
                                    ),
                                    "explanation": (
                                        "You are vulnerable because JWTs embedded in page source are accessible to any JavaScript running "
                                        "in the browser, including third-party scripts and potential XSS payloads. If the JWT contains "
                                        "sensitive claims or is used for authorization, its exposure increases the impact of script injection "
                                        "attacks. Consider transmitting tokens via secure HTTP-only cookies instead."
                                    )
                                })

                            # Check if the JWT signature part looks suspiciously short (< 32 chars)
                            if len(parts) == 3 and len(parts[2]) < 32:
                                findings.append({
                                    "title": "Token Security Risk: Short JWT Signature",
                                    "severity": "high",
                                    "detail": (
                                        f"The JWT found at '{path}' has a signature component of only {len(parts[2])} characters. "
                                        f"This may indicate a weak signing algorithm or key."
                                    ),
                                    "explanation": (
                                        "You are vulnerable because an unusually short JWT signature suggests the token may be signed with "
                                        "a weak algorithm (e.g., HS256 with a short key) or potentially no signature at all (none algorithm). "
                                        "Attackers can forge or tamper with JWT claims if the signing mechanism is insufficient."
                                    )
                                })

                        # ── Check for tokens in Set-Cookie headers ──
                        set_cookie = resp.headers.get("Set-Cookie", "")
                        if set_cookie:
                            cookie_has_token = bool(re.search(
                                r'(?:token|jwt|access_token|auth)=',
                                set_cookie, re.IGNORECASE
                            ))
                            if cookie_has_token:
                                # Check if the token cookie has Secure + HttpOnly
                                missing_flags = []
                                if "Secure" not in set_cookie:
                                    missing_flags.append("Secure")
                                if "HttpOnly" not in set_cookie:
                                    missing_flags.append("HttpOnly")

                                if missing_flags:
                                    findings.append({
                                        "title": f"Token Security Risk: Token Cookie Missing Flags",
                                        "severity": "high",
                                        "detail": (
                                            f"A token-related cookie was set at '{path}' but is missing the following security flags: "
                                            f"{', '.join(missing_flags)}."
                                        ),
                                        "explanation": (
                                            "You are vulnerable because authentication tokens stored in cookies without proper security "
                                            "flags are exposed to interception and client-side access. The Secure flag prevents transmission "
                                            "over unencrypted connections, while HttpOnly prevents JavaScript access — both critical for token protection."
                                        )
                                    })

                        # ── Check OAuth token patterns in body/URL ──
                        final_url = str(resp.url)
                        check_content = body + " " + final_url

                        for pattern, token_type in oauth_patterns.items():
                            if re.search(pattern, check_content, re.IGNORECASE):
                                # Check if the token appears in a URL query string (exposure risk)
                                if re.search(pattern, final_url, re.IGNORECASE):
                                    findings.append({
                                        "title": f"Token Security Risk: {token_type} Exposed in URL",
                                        "severity": "high",
                                        "detail": (
                                            f"A(n) {token_type} was found in the response URL at '{path}'. OAuth tokens should not be "
                                            f"transmitted via URL query parameters."
                                        ),
                                        "explanation": (
                                            "You are vulnerable because tokens in URLs are logged by browsers, servers, and proxies. They "
                                            "can leak through Referer headers when users navigate to external sites. OAuth 2.0 best practices "
                                            "recommend using the fragment (#) delimiter or POST parameters for token transmission."
                                        )
                                    })

                        # ── Check Authorization header usage in response (uncommon but notable) ──
                        auth_header = resp.headers.get("WWW-Authenticate", "")
                        if auth_header:
                            auth_scheme = auth_header.split()[0].lower() if auth_header else ""
                            if auth_scheme == "basic":
                                findings.append({
                                    "title": "Token Security Note: Basic Authentication Scheme Detected",
                                    "severity": "medium",
                                    "detail": (
                                        f"The response at '{path}' includes 'WWW-Authenticate: Basic'. Basic authentication transmits "
                                        f"credentials in base64 encoding, not encryption."
                                    ),
                                    "explanation": (
                                        "You are vulnerable because Basic Authentication encodes credentials in base64 rather than encrypting them. "
                                        "While HTTPS provides transport encryption, any intermediate point where TLS terminates exposes the "
                                        "decoded credentials. Modern designs prefer token-based or digest authentication schemes."
                                    )
                                })

                except Exception:
                    continue

            # ── Check for Authorization header patterns in API responses ──
            try:
                async with session.get(
                    f"{self.base_url}/api",
                    timeout=aiohttp.ClientTimeout(total=10)
                ) as resp:
                    # Check if the API endpoint returns token-related information
                    api_body = await resp.text()
                    has_token_config = bool(re.search(
                        r'token.?lifetime|token.?expiry|token.?ttl|expires_in',
                        api_body, re.IGNORECASE
                    ))

                    if not has_token_config and resp.status == 200:
                        findings.append({
                            "title": "Token Security Gap: No Token Lifetime Configuration Visible",
                            "severity": "low",
                            "detail": (
                                "The API endpoint does not expose token lifetime or expiration configuration. This may indicate that token "
                                "validity periods are not configurable or documented."
                            ),
                            "explanation": (
                                "You are vulnerable because without visible token lifecycle controls, it is difficult to assess whether tokens "
                                "have appropriate expiration windows. Overly long-lived tokens increase the impact window of token theft."
                            )
                        })
            except Exception:
                pass

        return findings

    # ────────────────────────────────────────────────
    #  Sub-Test 8: Session Fixation & Hijacking Indicators
    #  Tests for evidence that the application mitigates session fixation
    #  (session ID rotation after login) and hijacking risks.
    # ────────────────────────────────────────────────
    async def _check_session_fixation_hijacking(self) -> List[Dict]:
        findings = []

        async with aiohttp.ClientSession() as session:
            # ── Phase 1: Get a pre-authentication cookie (if any) ──
            pre_auth_cookie = None
            try:
                async with session.get(
                    self.base_url,
                    timeout=aiohttp.ClientTimeout(total=10)
                ) as resp:
                    set_cookie = resp.headers.get("Set-Cookie", "")
                    if set_cookie:
                        # Extract the session cookie name and value
                        cookie_match = re.match(r'([^=]+)=([^;]+)', set_cookie)
                        if cookie_match:
                            pre_auth_cookie = {
                                "name": cookie_match.group(1),
                                "value": cookie_match.group(2)
                            }
            except Exception:
                pass

            # ── Phase 2: Simulate a login POST and check for new session cookie ──
            login_paths = ["/login", "/auth/login", "/signin"]

            for login_path in login_paths:
                try:
                    login_url = f"{self.base_url}{login_path}"

                    # First GET the login page to capture its Set-Cookie
                    async with session.get(
                        login_url,
                        timeout=aiohttp.ClientTimeout(total=10)
                    ) as resp_get:
                        pre_login_cookie = resp_get.headers.get("Set-Cookie", "")

                    # Then POST credentials and check the response cookie
                    async with session.post(
                        login_url,
                        data={"username": "test_user", "password": "TestPass123!"},
                        timeout=aiohttp.ClientTimeout(total=10)
                    ) as resp_post:
                        post_login_cookie = resp_post.headers.get("Set-Cookie", "")

                        # If a new cookie is set after login, check if it's different from pre-login
                        if pre_login_cookie and post_login_cookie:
                            pre_name_match = re.match(r'([^=]+)=', pre_login_cookie)
                            post_name_match = re.match(r'([^=]+)=', post_login_cookie)

                            if pre_name_match and post_name_match:
                                pre_cookie_name = pre_name_match.group(1)
                                post_cookie_name = post_name_match.group(1)

                                # Check if session cookie name changed (rotation indicator)
                                if pre_cookie_name == post_cookie_name:
                                    pre_val_match = re.search(r'=([^;]+)', pre_login_cookie)
                                    post_val_match = re.search(r'=([^;]+)', post_login_cookie)

                                    if pre_val_match and post_val_match:
                                        pre_value = pre_val_match.group(1)
                                        post_value = post_val_match.group(1)

                                        # Same cookie name AND same value = no rotation (fixation risk)
                                        if pre_value == post_value:
                                            findings.append({
                                                "title": f"Session Fixation Risk: No Session ID Rotation After Login ({login_path})",
                                                "severity": "high",
                                                "detail": (
                                                    f"The session cookie '{pre_cookie_name}' retained the same value before and after "
                                                    f"authentication at '{login_path}'. The application does not appear to rotate the session ID."
                                                ),
                                                "explanation": (
                                                    "You are vulnerable because without session ID rotation upon successful authentication, an attacker "
                                                    "who knows or sets a pre-authentication session ID can hijack the post-login session. A well-designed system "
                                                    "generates a completely new session identifier after each login to invalidate any previously known session IDs."
                                                )
                                            })
                                        else:
                                            # Value changed — good practice (informational)
                                            pass
                                    else:
                                        findings.append({
                                            "title": f"Session Fixation Note: Unable to Verify Rotation ({login_path})",
                                            "severity": "info",
                                            "detail": (
                                                f"The session cookie '{pre_cookie_name}' was present before and after login, but the scanner could not "
                                                f"determine whether its value changed. Manual verification of session rotation is recommended."
                                            ),
                                            "explanation": (
                                                "Session ID rotation after authentication is a critical defense against session fixation attacks. Verify that your "
                                                "application generates a new session identifier upon successful login."
                                            )
                                        })
                                else:
                                    # Cookie name changed — likely good rotation behavior
                                    pass

                        # Check if the POST response redirects (good practice after auth)
                        if resp_post.status in [301, 302]:
                            location = resp_post.headers.get("Location", "")
                            if not location:
                                findings.append({
                                    "title": f"Session Security Note: Redirect Without Location Header ({login_path})",
                                    "severity": "low",
                                    "detail": (
                                        f"The login POST at '{login_path}' returned a redirect status ({resp_post.status}) but no "
                                        f"'Location' header was present. This may cause unpredictable post-authentication behavior."
                                    ),
                                    "explanation": (
                                        "You are vulnerable because a redirect response without a Location header leaves the client "
                                        "to determine where to navigate next, potentially causing inconsistent session initialization."
                                    )
                                })

                except Exception:
                    continue

            # ── Phase 3: Check for session cookie security flags on post-login cookies ──
            try:
                async with session.post(
                    f"{self.base_url}/login",
                    data={"username": "session_flag_test", "password": "Test123!"},
                    timeout=aiohttp.ClientTimeout(total=10)
                ) as resp:
                    post_cookie = resp.headers.get("Set-Cookie", "")

                    if post_cookie:
                        # Check for domain restriction
                        has_domain = bool(re.search(r'Domain=', post_cookie, re.IGNORECASE))
                        if not has_domain:
                            findings.append({
                                "title": "Session Hijacking Risk: No Domain Restriction on Session Cookie",
                                "severity": "medium",
                                "detail": (
                                    f"The session cookie set after login at '/login' does not include a 'Domain' attribute. "
                                    f"This may allow the cookie to be sent to subdomains or parent domains unnecessarily."
                                ),
                                "explanation": (
                                    "You are vulnerable because without an explicit Domain restriction, the session cookie may be "
                                    "transmitted across all subdomains of the host, increasing exposure. If a subdomain is compromised "
                                    "(e.g., via XSS), the session cookie could be sent to it and potentially stolen."
                                )
                            })

                        # Check for Path restriction
                        has_path = bool(re.search(r'Path=', post_cookie, re.IGNORECASE))
                        if not has_path:
                            findings.append({
                                "title": "Session Hijacking Note: No Explicit Path on Session Cookie",
                                "severity": "low",
                                "detail": (
                                    f"The session cookie set after login does not include an explicit 'Path' attribute. It will "
                                    f"default to the current path or '/' depending on browser behavior."
                                ),
                                "explanation": (
                                    "You are vulnerable because without a scoped Path, the session cookie may be sent with requests "
                                    "to endpoints that do not need it, increasing its exposure surface. A well-designed application "
                                    "scopes session cookies to the minimum required path."
                                )
                            })

            except Exception:
                pass

            # ── Phase 4: Check for session timeout indicators in HTML/JS ──
            try:
                async with session.get(
                    self.base_url,
                    timeout=aiohttp.ClientTimeout(total=10)
                ) as resp:
                    body = await resp.text()

                    has_timeout_indicator = bool(re.search(
                        r'session.?timeout|idle.?timeout|inactivity.?timeout|expire.*session|session.?will.?expire',
                        body, re.IGNORECASE
                    ))

                    if not has_timeout_indicator and re.search(r'<html|<body', body, re.IGNORECASE):
                        findings.append({
                            "title": "Session Hijacking Risk: No Session Timeout Indicator",
                            "severity": "medium",
                            "detail": (
                                "The application does not display any indication of session timeout or inactivity expiration. "
                                "Users receive no warning before their session may expire."
                            ),
                            "explanation": (
                                "You are vulnerable because without visible session timeout controls, users may be unaware that their "
                                "sessions will expire after a period of inactivity. This can lead to unexpected logout during sensitive "
                                "operations or, conversely, sessions remaining active indefinitely if no server-side timeout is enforced."
                            )
                        })

            except Exception:
                pass

        return findings

    # ────────────────────────────────────────────────
    #  Sub-Test 9: Authentication Flow Completeness
    #  Analyzes the complete login → redirect → post-authentication
    #  flow for security gaps including open redirects, unvalidated
    #  return URLs, and missing post-login state initialization.
    # ────────────────────────────────────────────────
    async def _check_auth_flow_completeness(self) -> List[Dict]:
        findings = []

        login_paths = ["/login", "/signin", "/auth/login"]

        async with aiohttp.ClientSession() as session:
            for path in login_paths:
                try:
                    url = f"{self.base_url}{path}"

                    # ── Check 1: Open Redirect vulnerability on login page ──
                    redirect_test_url = f"{url}?redirect=http://evil.example.com"
                    async with session.get(
                        redirect_test_url,
                        allow_redirects=False,
                        timeout=aiohttp.ClientTimeout(total=10)
                    ) as resp:
                        body = await resp.text()

                        # Check if the login page accepts a 'redirect' or 'returnUrl' parameter
                        has_redirect_param = bool(re.search(
                            r'redirect|return.?url|next|destination',
                            body, re.IGNORECASE
                        ))

                        if has_redirect_param:
                            # Test with a POST to see if it blindly follows the redirect parameter
                            test_redirect_url = f"{url}?redirect=http://evil.example.com&next=http://evil.example.com"
                            async with session.post(
                                test_redirect_url,
                                data={"username": "test", "password": "test"},
                                allow_redirects=False,
                                timeout=aiohttp.ClientTimeout(total=10)
                            ) as resp_post:
                                location = resp_post.headers.get("Location", "")

                                if location and "evil.example.com" in location:
                                    findings.append({
                                        "title": f"Authentication Flow Risk: Open Redirect Detected ({path})",
                                        "severity": "high",
                                        "detail": (
                                            f"The login endpoint at '{path}' appears to accept an unvalidated redirect parameter. "
                                            f"When provided with 'redirect=http://evil.example.com', the response Location header pointed to that external domain."
                                        ),
                                        "explanation": (
                                            "You are vulnerable because accepting arbitrary redirect URLs without validation enables open "
                                            "redirect attacks. An attacker can craft a login URL that redirects users to a malicious site "
                                            "after authentication, enabling credential phishing. A well-designed application validates that "
                                            "redirect targets are within the trusted domain or uses an allowlist of permitted destinations."
                                        )
                                    })

                                elif location and ("http://" in location or "https://" in location):
                                    # It redirects somewhere — check if it's external
                                    is_external = not any(
                                        loc in location.lower()
                                        for loc in [self.target.replace("http://", "").replace("https://", ""), "/"]
                                    )
                                    if is_external:
                                        findings.append({
                                            "title": f"Authentication Flow Note: Post-Login External Redirect ({path})",
                                            "severity": "info",
                                            "detail": (
                                                f"After a login POST at '{path}', the application redirects to an external URL: '{location}'. "
                                                f"Verify this is intentional and safe."
                                            ),
                                            "explanation": (
                                                "Post-authentication redirects to external domains should be carefully evaluated. If users are redirected outside "
                                                "the application after login, ensure this behavior is expected and does not expose session state."
                                            )
                                        })

                    # ── Check 2: Login page CSRF protection on the form ──
                    async with session.get(
                        url,
                        timeout=aiohttp.ClientTimeout(total=10)
                    ) as resp:
                        body = await resp.text()

                        has_csrf_token = bool(re.search(
                            r'csrf|xsrf|_token|authenticity.?token|request.?verification.?token',
                            body, re.IGNORECASE
                        ))

                        if not has_csrf_token and re.search(r'<form', body, re.IGNORECASE):
                            findings.append({
                                "title": f"Authentication Flow Gap: No CSRF Token on Login Form ({path})",
                                "severity": "high",
                                "detail": (
                                    f"The login form at '{path}' does not include a visible CSRF token. Authentication forms are "
                                    f"critical targets for cross-site request forgery attacks."
                                ),
                                "explanation": (
                                    "You are vulnerable because without CSRF protection on the login form, an attacker can craft a malicious "
                                    "page that submits credentials to your application on behalf of an authenticated user. While login forms "
                                    "are less commonly targeted than state-changing operations, CSRF on authentication endpoints can enable "
                                    "session fixation and forced logout attacks."
                                )
                            })

                    # ── Check 3: Verify login page itself requires no auth (should be publicly accessible) ──
                    async with session.get(
                        url,
                        allow_redirects=False,
                        timeout=aiohttp.ClientTimeout(total=10)
                    ) as resp:
                        if resp.status in [401, 403]:
                            findings.append({
                                "title": f"Authentication Flow Error: Login Page Requires Authentication ({path})",
                                "severity": "high",
                                "detail": (
                                    f"The login page at '{path}' returned HTTP {resp.status}, indicating it requires authentication. "
                                    f"This creates a circular dependency where users cannot reach the login page."
                                ),
                                "explanation": (
                                    "You are vulnerable because if the login page itself is behind an authentication gate, new users or "
                                    "logged-out users cannot access it. This design flaw may indicate misconfigured middleware that applies "
                                    "authentication requirements too broadly."
                                )
                            })

                except Exception:
                    continue

        return findings

    # ────────────────────────────────────────────────
    #  Sub-Test 10: Password Reset & Recovery Mechanism Security
    #  Evaluates the password reset flow for token security,
    #  link expiration indicators, and account enumeration resistance.
    # ────────────────────────────────────────────────
    async def _check_password_reset_security(self) -> List[Dict]:
        findings = []

        reset_paths = [
            ("/forgot-password", "Forgot password page"),
            ("/reset-password", "Reset password page"),
            ("/password/reset", "Password reset (alt path)"),
            ("/auth/forgot-password", "Auth forgot password endpoint"),
            ("/account/recover", "Account recovery page"),
        ]

        async with aiohttp.ClientSession() as session:
            for path, label in reset_paths:
                try:
                    url = f"{self.base_url}{path}"
                    async with session.get(
                        url,
                        timeout=aiohttp.ClientTimeout(total=12)
                    ) as resp:
                        body = await resp.text()

                        if resp.status != 200:
                            continue

                        # ── Check for token-based reset vs. security questions only ──
                        has_token_flow = bool(re.search(
                            r'token|reset.link|check.your.email|we.sent.a.link',
                            body, re.IGNORECASE
                        ))

                        has_security_questions = bool(re.search(
                            r'security.?question|answer.the.following|mother.s.maiden.name|first.pet',
                            body, re.IGNORECASE
                        ))

                        if has_security_questions and not has_token_flow:
                            findings.append({
                                "title": f"Password Reset Weakness: Security Questions Without Token ({label})",
                                "severity": "high",
                                "detail": (
                                    f"The password reset flow at '{path}' relies on security questions without evidence of token-based "
                                    f"email verification as a complementary mechanism."
                                ),
                                "explanation": (
                                    "You are vulnerable because security question answers are often publicly discoverable through social media, "
                                    "public records, or OSINT techniques. Common questions like 'mother's maiden name' or 'first pet' can be "
                                    "researched by attackers. A well-designed reset flow combines email-delivered tokens with additional factors."
                                )
                            })

                        # ── Check for link expiration indication ──
                        has_expiration_notice = bool(re.search(
                            r'expire|valid.for|expires.in|time.?limited|one.?time.use',
                            body, re.IGNORECASE
                        ))

                        if not has_expiration_notice and has_token_flow:
                            findings.append({
                                "title": f"Password Reset Gap: No Expiration Notice ({label})",
                                "severity": "medium",
                                "detail": (
                                    f"The password reset page at '{path}' does not indicate that reset links or tokens have an expiration. "
                                    f"Users are not informed about the time window for completing the reset."
                                ),
                                "explanation": (
                                    "You are vulnerable because without communicating token expiration, users may attempt to use expired "
                                    "reset links, leading to frustration and repeated reset requests. Additionally, if tokens do not expire "
                                    "(or have very long lifetimes), they remain valuable targets for interception over extended periods."
                                )
                            })

                        # ── Check for account enumeration resistance ──
                        has_ambiguous_messaging = bool(re.search(
                            r'if.*exists|should.you.find|we.will.notify|an.email.has.been|no.action.required',
                            body, re.IGNORECASE
                        ))

                        if not has_ambiguous_messaging and re.search(r'<form', body, re.IGNORECASE):
                            findings.append({
                                "title": f"Password Reset Risk: Account Enumeration Possible ({label})",
                                "severity": "medium",
                                "detail": (
                                    f"The password reset page at '{path}' may provide different responses for registered vs. unregistered "
                                    f"email addresses, enabling account enumeration."
                                ),
                                "explanation": (
                                    "You are vulnerable because if the application returns distinct messages or behaviors for existing versus "
                                    "non-existing accounts, attackers can enumerate valid email addresses in the system. A well-designed flow "
                                    "returns identical responses regardless of whether the provided email is registered."
                                )
                            })

                        # ── Check for password requirements on reset page ──
                        has_new_password_requirements = bool(re.search(
                            r'new.password|password.requirement|min.?length|complexity',
                            body, re.IGNORECASE
                        ))

                        if not has_new_password_requirements and re.search(r'<input.*type="password"', body, re.IGNORECASE):
                            findings.append({
                                "title": f"Password Reset Gap: No Password Requirements Displayed ({label})",
                                "severity": "low",
                                "detail": (
                                    f"The password reset page at '{path}' contains a password input field but does not display the "
                                    f"password complexity or length requirements."
                                ),
                                "explanation": (
                                    "You are vulnerable because users resetting passwords without visible requirements may create weak new "
                                    "passwords that fail validation, causing frustration and repeated attempts. Clear upfront communication of "
                                    "requirements improves user experience and password quality."
                                )
                            })

                except Exception:
                    continue

        return findings

    # ────────────────────────────────────────────────
    #  Sub-Test 11: Account Lockout & Progressive Delay Mechanisms
    #  Tests for evidence of account lockout policies, progressive
    #  delays after failed attempts, and lockout recovery mechanisms.
    # ────────────────────────────────────────────────
    async def _check_account_lockout_mechanisms(self) -> List[Dict]:
        findings = []

        login_paths = ["/login", "/auth/login", "/signin"]

        async with aiohttp.ClientSession() as session:
            for path in login_paths:
                try:
                    url = f"{self.base_url}{path}"

                    # ── Check 1: Look for lockout policy indicators on the page ──
                    async with session.get(
                        url,
                        timeout=aiohttp.ClientTimeout(total=10)
                    ) as resp:
                        body = await resp.text()

                        if resp.status != 200:
                            continue

                        has_lockout_indicator = bool(re.search(
                            r'locked|lock.?out|max.?attempts|too.many.failed|account.temporarily|try.again.in',
                            body, re.IGNORECASE
                        ))

                        has_progressive_delay = bool(re.search(
                            r'progressive|increasing.delay|wait.time.grows|slower.response',
                            body, re.IGNORECASE
                        ))

                        if not has_lockout_indicator and re.search(r'<form', body, re.IGNORECASE):
                            findings.append({
                                "title": f"Account Lockout Gap: No Lockout Policy Indicator ({path})",
                                "severity": "medium",
                                "detail": (
                                    f"The login page at '{path}' does not display any information about account lockout policies. "
                                    f"Users are not informed about consequences of repeated failed login attempts."
                                ),
                                "explanation": (
                                    "You are vulnerable because without communicating lockout policies, users may be unexpectedly locked out "
                                    "after entering incorrect passwords, leading to denial of service for legitimate users. Additionally, the "
                                    "absence of visible policy may indicate that no lockout mechanism is implemented at all."
                                )
                            })

                    # ── Check 2: Simulate multiple failed logins and observe response changes ──
                    failed_responses = []
                    for i in range(5):
                        try:
                            async with session.post(
                                url,
                                data={"username": "lockout_test_user", "password": f"WrongPassword{i}"},
                                allow_redirects=False,
                                timeout=aiohttp.ClientTimeout(total=8)
                            ) as resp:
                                body = await resp.text()
                                failed_responses.append({
                                    "status": resp.status,
                                    "index": i,
                                    "body_length": len(body),
                                    "has_error_msg": bool(re.search(
                                        r'incorrect|invalid|wrong|failed|error|mismatch',
                                        body, re.IGNORECASE
                                    ))
                                })
                        except Exception:
                            failed_responses.append({
                                "status": -1, "index": i, "body_length": 0, "has_error_msg": False
                            })

                    # Analyze if responses change after multiple failures (lockout indicator)
                    statuses = [r["status"] for r in failed_responses]
                    unique_statuses = set(statuses)

                    if len(unique_statuses) > 1:
                        # Response behavior changed — possible lockout triggered
                        last_response = failed_responses[-1]
                        findings.append({
                            "title": f"Account Lockout Detection: Behavior Change After Failed Attempts ({path})",
                            "severity": "info",
                            "detail": (
                                f"After 5 consecutive failed login attempts to '{path}', the response behavior changed. "
                                f"Status codes observed: {statuses}. The final response returned status {last_response['status']}. "
                                f"This suggests account lockout or progressive delay mechanisms may be active."
                            ),
                            "explanation": (
                                "A change in response behavior after repeated failures indicates that the application implements some form of "
                                "brute-force mitigation. Verify whether this is a temporary delay, permanent lockout requiring admin intervention, "
                                "or CAPTCHA challenge activation."
                            )
                        })

                    # Check if error messages differ between first and last failed attempt
                    first_has_error = failed_responses[0]["has_error_msg"] if failed_responses else False
                    last_has_error = failed_responses[-1]["has_error_msg"] if failed_responses else False

                    if first_has_error and not last_has_error:
                        findings.append({
                            "title": f"Account Lockout Risk: Error Message Suppression ({path})",
                            "severity": "low",
                            "detail": (
                                f"After multiple failed attempts at '{path}', the error message disappeared from the response. "
                                f"This may indicate lockout activation or generic messaging to prevent enumeration."
                            ),
                            "explanation": (
                                "Suppressing specific error messages after repeated failures is generally a positive security practice, as it "
                                "prevents attackers from distinguishing between invalid username and invalid password responses. Verify that this "
                                "behavior does not confuse legitimate users."
                            )
                        })

                    # Check if all 5 failed attempts returned the exact same status (no lockout)
                    if len(unique_statuses) == 1 and statuses[0] in [200, 301, 302]:
                        findings.append({
                            "title": f"Account Lockout Gap: No Lockout After Multiple Failures ({path})",
                            "severity": "high",
                            "detail": (
                                f"All 5 consecutive failed login attempts to '{path}' returned the same status code ({statuses[0]}). "
                                f"The application does not appear to enforce account lockout or progressive delays."
                            ),
                            "explanation": (
                                "You are vulnerable because without account lockout or progressive delay mechanisms, an attacker can continue "
                                "submitting password guesses indefinitely at full speed. A well-designed system locks the account after N failed "
                                "attempts (typically 5-10) or introduces increasing delays between allowed attempts."
                            )
                        })

                except Exception:
                    continue

            # ── Check for lockout recovery mechanism indicators ──
            try:
                async with session.get(
                    self.base_url,
                    timeout=aiohttp.ClientTimeout(total=10)
                ) as resp:
                    body = await resp.text()

                    has_recovery_info = bool(re.search(
                        r'unlock|recover.your.account|contact.support|reset.lockout|email.verification.to.unlock',
                        body, re.IGNORECASE
                    ))

                    if not has_recovery_info:
                        findings.append({
                            "title": "Account Lockout Gap: No Recovery Mechanism Information",
                            "severity": "low",
                            "detail": (
                                "The application does not display information about how users can recover from account lockout. "
                                "If accounts are locked, users may have no self-service recovery path."
                            ),
                            "explanation": (
                                "You are vulnerable because without a clear account unlock mechanism, legitimate users who exceed the failed "
                                "attempt threshold may be unable to regain access without contacting support. This creates a denial-of-service "
                                "risk where attackers can intentionally lock out accounts by submitting many bad passwords."
                            )
                        })
            except Exception:
                pass

        return findings

    # ────────────────────────────────────────────────
    #  Sub-Test 12: Secure Logout & Session Termination Verification
    #  Tests for proper logout functionality, session invalidation,
    #  post-logout redirect behavior, and back-button protection.
    # ────────────────────────────────────────────────
    async def _check_secure_logout_termination(self) -> List[Dict]:
        findings = []

        logout_paths = [
            ("/logout", "Standard logout endpoint"),
            ("/auth/logout", "Auth logout endpoint"),
            ("/signout", "Sign-out page"),
            ("/account/logout", "Account logout"),
            ("/api/auth/logout", "API logout endpoint"),
        ]

        async with aiohttp.ClientSession() as session:
            logout_found = False

            for path, label in logout_paths:
                try:
                    url = f"{self.base_url}{path}"

                    # ── Test 1: GET request to logout (should redirect or return success) ──
                    async with session.get(
                        url,
                        allow_redirects=False,
                        timeout=aiohttp.ClientTimeout(total=10)
                    ) as resp_get:
                        get_status = resp_get.status
                        get_location = resp_get.headers.get("Location", "")

                    # ── Test 2: POST request to logout (more common for session invalidation) ──
                    async with session.post(
                        url,
                        data={},
                        allow_redirects=False,
                        timeout=aiohttp.ClientTimeout(total=10)
                    ) as resp_post:
                        post_status = resp_post.status
                        post_location = resp_post.headers.get("Location", "")
                        post_body = await resp_post.text()

                    logout_found = True

                    # Check if logout redirects to login page or home (good practice)
                    combined_location = get_location or post_location
                    if combined_location:
                        # Check if logout redirects to a login page or home (good practice)
                        is_safe_redirect = bool(re.search(
                            r'/login|/signin|/home|/index|/$',
                            combined_location, re.IGNORECASE
                        ))

                        if not is_safe_redirect and "http" in combined_location:
                            # Redirects to an external URL after logout?
                            findings.append({
                                "title": f"Logout Security Risk: External Redirect After Logout ({label})",
                                "severity": "medium",
                                "detail": (
                                    f"After accessing the logout endpoint '{path}', the application redirects to an external URL: "
                                    f"'{combined_location}'. Post-logout redirects should remain within the trusted domain."
                                ),
                                "explanation": (
                                    "You are vulnerable because redirecting users to an external site immediately after logout can be exploited "
                                    "for phishing or session confusion attacks. A well-designed application redirects to a safe, internal page "
                                    "(like the login screen) to confirm termination of the session."
                                )
                            })

                    # ── Check for cookie invalidation in the logout response ──
                    set_cookie = resp_post.headers.get("Set-Cookie", "")
                    if not set_cookie:
                        findings.append({
                            "title": f"Logout Security Risk: No Cookie Invalidation Detected ({label})",
                            "severity": "high",
                            "detail": (
                                f"The logout endpoint '{path}' did not return a 'Set-Cookie' header in the POST response. "
                                f"This suggests session cookies may not be explicitly cleared or expired upon logout."
                            ),
                            "explanation": (
                                "You are vulnerable because without explicit cookie invalidation, session identifiers may remain valid in the "
                                "browser even after the user logs out. If the server-side session is destroyed but the client-side cookie persists, "
                                "subsequent requests may reuse stale session data or allow session fixation attacks."
                            )
                        })
                    else:
                        # Check if cookies are being expired (Max-Age=0 or expires in the past)
                        has_expiration = bool(re.search(
                            r'(?:Max-Age=0|expires=(?:Thu, 01 Jan 1970|Wed, 11 Jan 1970))',
                            set_cookie, re.IGNORECASE
                        ))
                        if not has_expiration:
                            findings.append({
                                "title": f"Logout Security Note: Cookie Expiration Not Explicit ({label})",
                                "severity": "low",
                                "detail": (
                                    f"The logout endpoint '{path}' sets a cookie but does not explicitly expire it with Max-Age=0 or a past date. "
                                    f"Verify that session cookies are properly cleared."
                                ),
                                "explanation": (
                                    "You are vulnerable because without explicit expiration directives, browsers may retain session cookies beyond "
                                    "the logout action. Properly terminating sessions requires setting the cookie's expiration to a past timestamp."
                                )
                            })

                    # ── Check for post-logout body content (confirmation message) ──
                    has_logout_confirmation = bool(re.search(
                        r'logged.?out|session.expired|you.have.been.sign.?out|goodbye',
                        post_body, re.IGNORECASE
                    ))

                    if not has_logout_confirmation and post_status == 200:
                        findings.append({
                            "title": f"Logout Security Gap: No Logout Confirmation Message ({label})",
                            "severity": "low",
                            "detail": (
                                f"The logout endpoint '{path}' returned a 200 OK response but the body does not contain any confirmation message. "
                                f"Users receive no visual feedback that their session has been terminated."
                            ),
                            "explanation": (
                                "You are vulnerable because without explicit logout confirmation, users may be uncertain whether their session was "
                                "properly ended. This ambiguity can lead to security risks if users assume they are logged out when they are not."
                            )
                        })

                except Exception:
                    continue

            # ── If no logout endpoint was found at all ──
            if not logout_found:
                findings.append({
                    "title": "Logout Security Gap: No Logout Endpoint Detected",
                    "severity": "high",
                    "detail": (
                        "Scanned multiple common logout paths (/logout, /auth/logout, /signout, etc.) and none returned a valid response. "
                        "The application may not implement a dedicated logout mechanism."
                    ),
                    "explanation": (
                        "You are vulnerable because without a proper logout endpoint, users cannot explicitly terminate their sessions. "
                        "This increases the risk of session hijacking on shared or public devices where users expect logging out to invalidate access."
                    )
                })

        return findings

    # ────────────────────────────────────────────────
    #  Helper: Calculate Overall Risk Level
    # ────────────────────────────────────────────────
    def _calculate_risk(self, findings: List[Dict]) -> str:
        """Determine the aggregate risk level from all authentication findings."""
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
     