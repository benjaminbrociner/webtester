"""
A08:2025 - Software or Data Integrity Failures Scanner
======================================================
Performs exhaustive checks for software and data integrity weaknesses including:
- 1. Subresource Integrity (SRI) verification on external scripts/styles
- 2. Secure deserialization patterns & unsafe deserialization indicators
- 3. Code signing & digital signature validation mechanisms
- 4. Update mechanism security (automatic updates, patch verification)
- 5. Checksum / hash verification for downloaded or transmitted data
- 6. Anti-tampering controls in application responses and assets
- 7. Third-party component integrity (CDN, external dependencies)
- 8. Backup & data integrity protection mechanisms
- 9. CI/CD pipeline security indicators & build artifact validation
- 10. Unsigned or unverified content delivery detection
- 11. Integrity of client-side assets (JavaScript, CSS, WebAssembly)
- 12. Data-at-rest and data-in-transit integrity verification

Author: Principal Cybersecurity Expert
"""

import asyncio
import aiohttp
import re
import hashlib
from typing import List, Dict, Any


class A08DataIntegrityFailuresScanner:
    """Detailed scanner for OWASP A08:2025 Software or Data Integrity Failures."""

    def __init__(self, target: str):
        self.target = target.strip()
        # Normalize base URL: if only IP/domain is given, prepend http://
        if not self.target.startswith(('http://', 'https://')):
            self.base_url = f"http://{self.target}"
        else:
            self.base_url = self.target

    async def run_scan(self) -> Dict[str, Any]:
        """Execute all A08 sub-tests and aggregate findings."""
        findings = []

        # Run all detailed checks concurrently for thoroughness + depth
        tasks = [
            self._check_subresource_integrity(),
            self._check_secure_deserialization(),
            self._check_code_signing_indicators(),
            self._check_update_mechanism_security(),
            self._check_checksum_verification(),
            self._check_anti_tampering_controls(),
            self._check_third_party_component_integrity(),
            self._check_backup_data_integrity(),
            self._check_cicd_pipeline_indicators(),
            self._check_unsigned_content_delivery(),
            self._check_client_side_asset_integrity(),
            self._check_data_integrity_in_transit()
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
                    "explanation": "The scanner encountered an unexpected condition while testing software or data integrity mechanisms."
                })

        # Determine overall risk level based on findings
        risk_level = self._calculate_risk(findings)

        return {
            "category": "A08",
            "title": "Software or Data Integrity Failures",
            "findings": findings,
            "summary": f"Completed A08 scan. Found {len(findings)} potential software/data integrity issue(s).",
            "risk_level": risk_level
        }

    # ────────────────────────────────────────────────
    #  Sub-Test 1: Subresource Integrity (SRI) Verification
    #  Checks whether externally loaded scripts and stylesheets
    #  include SRI hashes to prevent tampering of third-party content.
    # ────────────────────────────────────────────────
    async def _check_subresource_integrity(self) -> List[Dict]:
        findings = []

        pages_to_check = [
            self.base_url,
            f"{self.base_url}/",
            f"{self.base_url}/index.html",
            f"{self.base_url}/login",
            f"{self.base_url}/home"
        ]

        external_scripts_with_sri = 0
        external_scripts_without_sri = []
        external_styles_with_sri = 0
        external_styles_without_sri = []
        total_external_resources = 0

        async with aiohttp.ClientSession() as session:
            for page_url in pages_to_check:
                try:
                    async with session.get(page_url, timeout=aiohttp.ClientTimeout(total=15)) as resp:
                        if resp.status != 200:
                            continue
                        content_type = resp.headers.get('Content-Type', '')
                        if 'text/html' not in content_type:
                            continue

                        html = await resp.text()

                        # Find all external <script src="..."> tags
                        script_pattern = re.compile(
                            r'<script[^>]*src\s*=\s*["\']([^"\']+)["\'][^>]*integrity\s*=\s*["\'][^"\']+["\'][^>]*>',
                            re.IGNORECASE
                        )
                        script_no_sri_pattern = re.compile(
                            r'<script[^>]*src\s*=\s*["\']([^"\']+)["\'][^>]*>',
                            re.IGNORECASE
                        )

                        # Find all external <link rel="stylesheet" href="..."> tags
                        style_pattern = re.compile(
                            r'<link[^>]*rel\s*=\s*["\']stylesheet["\'][^>]*href\s*=\s*["\']([^"\']+)["\'][^>]*integrity\s*=\s*["\'][^"\']+["\'][^>]*>',
                            re.IGNORECASE
                        )
                        style_no_sri_pattern = re.compile(
                            r'<link[^>]*rel\s*=\s*["\']stylesheet["\'][^>]*href\s*=\s*["\']([^"\']+)["\'][^>]*>',
                            re.IGNORECASE
                        )

                        # Check scripts with SRI
                        scripts_with = script_pattern.findall(html)
                        external_scripts_with_sri += len(scripts_with)
                        total_external_resources += len(scripts_with)

                        # Check scripts without SRI (exclude those already counted with SRI)
                        all_scripts = script_no_sri_pattern.findall(html)
                        scripts_without = [s for s in all_scripts if s not in scripts_with]
                        external_scripts_without_sri.extend([(s, page_url) for s in scripts_without])

                        # Check stylesheets with SRI
                        styles_with = style_pattern.findall(html)
                        external_styles_with_sri += len(styles_with)
                        total_external_resources += len(styles_with)

                        # Check stylesheets without SRI
                        all_styles = style_no_sri_pattern.findall(html)
                        styles_without = [s for s in all_styles if s not in styles_with]
                        external_styles_without_sri.extend([(s, page_url) for s in styles_without])

                except Exception:
                    continue

        # Analyze results
        has_external_scripts = len(external_scripts_without_sri) > 0 or external_scripts_with_sri > 0
        has_external_styles = len(external_styles_without_sri) > 0 or external_styles_with_sri > 0

        if not has_external_scripts and not has_external_styles:
            findings.append({
                "title": "No External Resources Detected",
                "severity": "info",
                "detail": "The scanned pages do not load any external scripts or stylesheets.",
                "explanation": (
                    "You are vulnerable because while no SRI issues were found, the absence of external resources "
                    "means this check is inconclusive. If your application relies on inline scripts or dynamically loaded assets, "
                    "those may not be covered by integrity checks."
                )
            })

        if has_external_scripts:
            total_scripts = external_scripts_with_sri + len(external_scripts_without_sri)
            sri_coverage_pct = (external_scripts_with_sri / total_scripts * 100) if total_scripts > 0 else 0

            if sri_coverage_pct < 50:
                findings.append({
                    "title": "Low Subresource Integrity Coverage for Scripts",
                    "severity": "HIGH",
                    "detail": f"Only {external_scripts_with_sri}/{total_scripts} external scripts ({sri_coverage_pct:.0f}%) include SRI hashes.",
                    "explanation": (
                        "You are vulnerable because a majority of your externally loaded JavaScript files lack integrity verification. "
                        "Without SRI, an attacker who compromises the CDN or third-party host can inject malicious code that executes in your users' browsers. "
                        "This is a primary vector for supply chain attacks against web applications."
                    )
                })
            elif sri_coverage_pct < 100:
                findings.append({
                    "title": "Partial Subresource Integrity Coverage for Scripts",
                    "severity": "MEDIUM",
                    "detail": f"{external_scripts_with_sri}/{total_scripts} external scripts ({sri_coverage_pct:.0f}%) include SRI hashes. {len(external_scripts_without_sri)} script(s) lack integrity attributes.",
                    "explanation": (
                        "You are vulnerable because not all externally loaded scripts are protected by SRI. Each unprotected script represents a potential "
                        "attack surface where compromised third-party content could be modified in transit or at the source without detection."
                    )
                })

        if has_external_styles:
            total_styles = external_styles_with_sri + len(external_styles_without_sri)
            sri_coverage_pct = (external_styles_with_sri / total_styles * 100) if total_styles > 0 else 0

            if sri_coverage_pct < 50:
                findings.append({
                    "title": "Low Subresource Integrity Coverage for Stylesheets",
                    "severity": "MEDIUM",
                    "detail": f"Only {external_styles_with_sri}/{total_styles} external stylesheets ({sri_coverage_pct:.0f}%) include SRI hashes.",
                    "explanation": (
                        "You are vulnerable because most externally loaded CSS files lack integrity verification. While stylesheet tampering is less critical than script tampering, "
                        "it can still lead to UI redressing attacks, phishing vectors, and visual spoofing that deceive users."
                    )
                })

        # Check for crossorigin attribute alongside SRI
        async with aiohttp.ClientSession() as session:
            try:
                async with session.get(self.base_url, timeout=aiohttp.ClientTimeout(total=15)) as resp:
                    if resp.status == 200 and 'text/html' in resp.headers.get('Content-Type', ''):
                        html = await resp.text()
                        sri_without_crossorigin = re.findall(
                            r'<script[^>]*integrity\s*=\s*["\'][^"\']+["\'][^>]*(?!crossorigin)[^>]*>',
                            html, re.IGNORECASE
                        )
                        if sri_without_crossorigin and external_scripts_with_sri > 0:
                            findings.append({
                                "title": "SRI Without crossorigin Attribute",
                                "severity": "LOW",
                                "detail": f"Found {len(sri_without_crossorigin)} script(s) with SRI integrity but missing the 'crossorigin' attribute.",
                                "explanation": (
                                    "You are vulnerable because SRI requires the crossorigin attribute to function correctly in all browsers. Without it, "
                                    "some browsers may not enforce the integrity check, reducing the effectiveness of your SRI implementation."
                                )
                            })
            except Exception:
                pass

        return findings

    # ────────────────────────────────────────────────
    #  Sub-Test 2: Secure Deserialization Patterns
    #  Analyzes application responses and endpoints for indicators
    #  of unsafe deserialization practices that could lead to
    #  remote code execution (RCE) or object injection attacks.
    # ────────────────────────────────────────────────
    async def _check_secure_deserialization(self) -> List[Dict]:
        findings = []

        # Common endpoints that may involve deserialization
        deserialization_endpoints = [
            "/api/session", "/session", "/auth/token",
            "/api/user/profile", "/user/data",
            "/api/state", "/state", "/viewState",
            "/api/payload", "/payload", "/data/import",
            "/upload/process", "/api/webhook"
        ]

        # Patterns indicating deserialization in use
        deserialization_indicators = {
            r'java\.|__Java|serialized': "Java serialization detected",
            r'phpsessid|PHPSESSID|O:': "PHP object serialization detected",
            r'ViewState|__VIEWSTATE|EnableViewState': ".NET ViewState deserialization detected",
            r'pickle|marshal|shelve': "Python pickle/marshal deserialization detected",
            r'base64.*session|session.*base64': "Base64-encoded session data (possible serialized object)",
            r'application/x-java-serialized-object': "Java serialized object content-type in response",
            r'application/octet-stream': "Binary stream data (potential deserialization target)"
        }

        # Patterns indicating unsafe/insecure deserialization
        unsafe_indicators = {
            r'disable.*validation|no.?validation': "Deserialization without validation detected",
            r'insecure.?deserializ|unsafe.?object': "Explicitly marked as insecure/unsafe deserialization",
            r'whitelist|allowlist': "Allowlist-based deserialization (positive indicator)",
        }

        async with aiohttp.ClientSession() as session:
            for endpoint in deserialization_endpoints:
                try:
                    full_url = f"{self.base_url}{endpoint}"
                    async with session.get(full_url, timeout=aiohttp.ClientTimeout(total=10)) as resp:
                        if resp.status not in [200, 401, 403]:
                            continue

                        content_type = resp.headers.get('Content-Type', '')
                        body = await resp.text()

                        # Check response headers for deserialization clues
                        all_headers = ' '.join(resp.headers.values())
                        combined_text = f"{all_headers} {body}"

                        for pattern, description in deserialization_indicators.items():
                            if re.search(pattern, combined_text, re.IGNORECASE):
                                findings.append({
                                    "title": f"Deserialization Detected: {description}",
                                    "severity": "MEDIUM",
                                    "detail": f"Endpoint '{endpoint}' shows evidence of object deserialization. Pattern matched: '{pattern}'.",
                                    "explanation": (
                                        "You are vulnerable because deserialization of untrusted data is a common source of critical vulnerabilities. "
                                        "If the application does not implement integrity checks (such as cryptographic signatures or allowlists) on serialized objects, "
                                        "an attacker can craft malicious payloads that execute arbitrary code during deserialization. "
                                        "This has led to widespread RCE exploits in Java (Apache Commons Collections), .NET, PHP, and Python applications."
                                    )
                                })
                                break  # One finding per endpoint is sufficient

                except Exception:
                    continue

        # Check for common deserialization vulnerability markers in cookies
        async with aiohttp.ClientSession() as session:
            try:
                async with session.get(self.base_url, timeout=aiohttp.ClientTimeout(total=10)) as resp:
                    set_cookies = resp.headers.get_all("Set-Cookie") or []
                    for cookie in set_cookies:
                        # Check if cookie value looks like a serialized object (base64, hex, etc.)
                        name = cookie.split(";")[0].split("=")[0] if "=" in cookie else ""
                        value = cookie.split("=")[1].split(";")[0] if "=" in cookie else ""

                        if len(value) > 50 and re.match(r'^[A-Za-z0-9+/=]+$', value):
                            findings.append({
                                "title": f"Potentially Serialized Cookie: '{name}'",
                                "severity": "MEDIUM",
                                "detail": f"The cookie '{name}' contains a long base64-encoded value ({len(value)} chars) that may represent a serialized object.",
                                "explanation": (
                                    "You are vulnerable because cookies containing serialized objects can be tampered with by attackers. If the application deserializes "
                                    "this data without verifying its integrity or authenticity, it opens the door to object injection and potential remote code execution."
                                )
                            })
            except Exception:
                pass

        return findings
    #  Sub-Test 3: Code Signing & Digital Signature Indicators
    #  Checks for evidence of code signing mechanisms including
    #  Signed Exchange (SXG), Content-Security-Policy nonce usage,
    #  and integrity-related response headers.
    # ────────────────────────────────────────────────
    async def _check_code_signing_indicators(self) -> List[Dict]:
        findings = []

        async with aiohttp.ClientSession() as session:
            try:
                async with session.get(self.base_url, timeout=aiohttp.ClientTimeout(total=15)) as resp:
                    # 3a. Check for Signed Exchange (SXG) / HTTPbis headers
                    sig_count = resp.headers.get('Sig-Count')
                    sig_star = resp.headers.get('Sig-*')
                    if not sig_count and not sig_star:
                        findings.append({
                            "title": "No Code Signing Headers Detected",
                            "severity": "MEDIUM",
                            "detail": "The response does not include Signed Exchange (SXG) headers such as 'Sig-Count' or 'Sig-*'.",
                            "explanation": (
                                "You are vulnerable because without code signing indicators, there is no cryptographic assurance that the "
                                "content delivered to the client has not been altered in transit. Signed Exchanges provide a mechanism for "
                                "servers to cryptographically sign HTTP responses, ensuring integrity even when content passes through intermediaries."
                            )
                        })

                    # 3b. Check Content-Security-Policy for nonce / hash-based script enforcement
                    csp = resp.headers.get('Content-Security-Policy', '')
                    if csp:
                        # Check if CSP uses nonce- or hash-based script-src (strong integrity signal)
                        script_src_match = re.search(r'script-src[^;]*', csp, re.IGNORECASE)
                        if script_src_match:
                            script_src_directive = script_src_match.group(0)
                            has_nonce = 'nonce-' in script_src_directive
                            has_hash = '-hash' in script_src_directive  # covers sha256-, sha384-, sha512-

                            if not has_nonce and not has_hash:
                                findings.append({
                                    "title": "CSP script-src Without Nonce or Hash Enforcement",
                                    "severity": "MEDIUM",
                                    "detail": f"The CSP 'script-src' directive ({script_src_directive}) does not use nonce- or hash-based validation.",
                                    "explanation": (
                                        "You are vulnerable because without nonce or hash enforcement in script-src, the application cannot guarantee "
                                        "that inline scripts have not been tampered with. Nonce and hash mechanisms provide per-request integrity verification "
                                        "for inline JavaScript, complementing SRI for external resources."
                                    )
                                })
                        else:
                            findings.append({
                                "title": "Missing script-src in Content-Security-Policy",
                                "severity": "HIGH",
                                "detail": "A Content-Security-Policy header is present but does not define a 'script-src' directive.",
                                "explanation": (
                                    "You are vulnerable because without an explicit script-src directive, the browser applies its default policy which may allow "
                                    "all script sources. This weakens the integrity guarantees of your CSP and leaves inline and external scripts unprotected."
                                )
                            })
                    else:
                        findings.append({
                            "title": "Missing Content-Security-Policy Header",
                            "severity": "HIGH",
                            "detail": "The response does not include a Content-Security-Policy header.",
                            "explanation": (
                                "You are vulnerable because CSP is a critical integrity control that restricts the sources from which scripts, styles, and other resources "
                                "can be loaded. Without it, there is no browser-enforced policy to prevent injection of unauthorized content."
                            )
                        })

                    # 3c. Check for X-Content-Type-Options (prevents MIME sniffing — integrity-related)
                    xcto = resp.headers.get('X-Content-Type-Options', '')
                    if xcto.lower() != 'nosniff':
                        findings.append({
                            "title": "Missing or Incorrect X-Content-Type-Options Header",
                            "severity": "MEDIUM",
                            "detail": f"The 'X-Content-Type-Options' header is {'absent' if not xcto else f"set to '{xcto}' (expected 'nosniff')"}.",
                            "explanation": (
                                "You are vulnerable because without 'nosniff', browsers may perform MIME-type sniffing and interpret a resource as a different type than intended. "
                                "This can lead to integrity issues where, for example, a text file is executed as JavaScript."
                            )
                        })

                    # 3d. Check for X-Frame-Options (integrity of framing context)
                    xfo = resp.headers.get('X-Frame-Options', '')
                    csp_frame_ancestors = bool(re.search(r'frame-ancestors[^;]*', csp, re.IGNORECASE)) if csp else False
                    if not xfo and not csp_frame_ancestors:
                        findings.append({
                            "title": "No Frame Integrity Controls Detected",
                            "severity": "MEDIUM",
                            "detail": "Neither 'X-Frame-Options' nor CSP 'frame-ancestors' are present to control framing.",
                            "explanation": (
                                "You are vulnerable because without frame integrity controls, your pages can be embedded in iframes by untrusted sites. "
                                "This enables clickjacking attacks where the presentation layer is tampered with while the underlying content remains unchanged."
                            )
                        })

            except Exception:
                pass

        return findings

    # ────────────────────────────────────────────────
    #  Sub-Test 4: Update Mechanism Security
    #  Probes for automatic update endpoints, version headers,
    #  and indicators of whether updates are verified before application.
    # ────────────────────────────────────────────────
    async def _check_update_mechanism_security(self) -> List[Dict]:
        findings = []

        update_endpoints = [
            "/api/update", "/update/check", "/update/status",
            "/version", "/api/version", "/health", "/status",
            "/api/patch", "/release", "/changelog"
        ]

        version_found = False
        version_header_present = False
        update_endpoint_responsive = False
        version_value = None

        async with aiohttp.ClientSession() as session:
            # 4a. Check for Server / X-Powered-By / API-Version headers
            try:
                async with session.get(self.base_url, timeout=aiohttp.ClientTimeout(total=10)) as resp:
                    server_header = resp.headers.get('Server', '')
                    powered_by = resp.headers.get('X-Powered-By', '')
                    api_version = resp.headers.get('API-Version', '') or resp.headers.get('X-API-Version', '')

                    if api_version:
                        version_header_present = True
                        version_value = api_version
                    elif server_header and re.search(r'\d+\.\d+', server_header):
                        version_found = True
                        version_value = server_header
                    elif powered_by and re.search(r'\d+\.\d+', powered_by):
                        version_found = True
                        version_value = powered_by

                    # If technology is exposed without version, that's good for integrity tracking
                    if not version_header_present and (server_header or powered_by):
                        findings.append({
                            "title": "Technology Headers Exposed Without Version Information",
                            "severity": "LOW",
                            "detail": f"Server headers reveal technology ({server_header or powered_by}) but no specific version for integrity tracking.",
                            "explanation": (
                                "You are vulnerable because while the server discloses its technology stack, the absence of a version number makes it difficult "
                                "to verify whether known vulnerabilities have been patched. Version transparency is essential for maintaining software integrity."
                            )
                        })

            except Exception:
                pass

            # 4b. Probe update-related endpoints
            for endpoint in update_endpoints:
                try:
                    full_url = f"{self.base_url}{endpoint}"
                    async with session.get(full_url, timeout=aiohttp.ClientTimeout(total=10)) as resp:
                        if resp.status == 200:
                            update_endpoint_responsive = True
                            body = await resp.text()

                            # Check if response contains version information
                            version_patterns = [
                                r'"?version"?\s*[:=]\s*["\']?(\d+\.\d+(?:\.\d+)?)',
                                r'"?current[_-]?version"?\s*[:=]\s*["\']?(\d+\.\d+(?:\.\d+)?)',
                                r'"?build"?\s*[:=]\s*["\']?([\w.-]+)',
                            ]

                            for pattern in version_patterns:
                                match = re.search(pattern, body, re.IGNORECASE)
                                if match and not version_value:
                                    version_value = match.group(1)
                                    break

                            # Check if update response includes signature or hash verification
                            has_signature = bool(re.search(r'signatur|digest|hash|integrity|checksum', body, re.IGNORECASE))
                            has_auto_update = bool(re.search(r'auto.?update|automatic.*updat', body, re.IGNORECASE))

                            if has_auto_update and not has_signature:
                                findings.append({
                                    "title": f"Automatic Update Endpoint Without Integrity Verification at '{endpoint}'",
                                    "severity": "HIGH",
                                    "detail": f"The endpoint '{endpoint}' indicates automatic update capability but does not include signature or hash verification.",
                                    "explanation": (
                                        "You are vulnerable because automatic updates applied without cryptographic integrity checks can introduce tampered or malicious code. "
                                        "An attacker who intercepts the update channel could replace legitimate software with a compromised version, leading to supply chain attacks."
                                    )
                                })

                            if has_signature:
                                findings.append({
                                    "title": f"Update Integrity Verification Detected at '{endpoint}'",
                                    "severity": "info",
                                    "detail": f"The endpoint '{endpoint}' includes signature or hash verification in its update mechanism.",
                                    "explanation": (
                                        "This is a positive finding. The application appears to verify the integrity of updates using cryptographic signatures, hashes, or checksums."
                                    )
                                })

                        elif resp.status == 401 or resp.status == 403:
                            findings.append({
                                "title": f"Update Endpoint Authenticated at '{endpoint}'",
                                "severity": "info",
                                "detail": f"The endpoint '{endpoint}' requires authentication, which is a positive integrity control.",
                                "explanation": (
                                    "Authenticated update endpoints reduce the risk of unauthorized modification. However, the actual integrity verification mechanism "
                                    "(signatures, hashes) should still be validated."
                                )
                            })

                except Exception:
                    continue

            # 4c. If no update endpoint was found at all
            if not update_endpoint_responsive and not version_header_present:
                findings.append({
                    "title": "No Update Mechanism or Version Information Detected",
                    "severity": "MEDIUM",
                    "detail": "The application does not expose any update-related endpoints or version headers.",
                    "explanation": (
                        "You are vulnerable because the absence of visible update mechanisms makes it impossible to verify whether the software is current and free of known vulnerabilities. "
                        "Applications should expose version information and, ideally, signed update channels."
                    )
                })

        return findings

    # ────────────────────────────────────────────────
    #  Sub-Test 5: Checksum / Hash Verification
    #  Checks whether the application provides or verifies checksums
    #  for downloaded files, API payloads, and data transfers.
    # ────────────────────────────────────────────────
    async def _check_checksum_verification(self) -> List[Dict]:
        findings = []

        download_endpoints = [
            "/download", "/api/download", "/files/export",
            "/export/data", "/api/report", "/static/app.js",
            "/static/main.css", "/assets/bundle.js"
        ]

        checksum_headers_found = 0
        downloads_without_checksum = []

        async with aiohttp.ClientSession() as session:
            for endpoint in download_endpoints:
                try:
                    full_url = f"{self.base_url}{endpoint}"
                    async with session.get(full_url, timeout=aiohttp.ClientTimeout(total=10)) as resp:
                        if resp.status != 200:
                            continue

                        content_type = resp.headers.get('Content-Type', '')

                        # Check for integrity-related headers on downloadable resources
                        etag = resp.headers.get('ETag')
                        last_modified = resp.headers.get('Last-Modified')
                        content_length = resp.headers.get('Content-Length')
                        
                        # Check for ETag presence (strong integrity indicator)
                        if etag:
                            checksum_headers_found += 1
                            
                            # Verify ETag format — weak vs strong validators
                            is_weak_etag = etag.startswith('W/')
                            is_quoted = etag.startswith('"') and etag.endswith('"')
                            
                            if is_weak_etag:
                                findings.append({
                                    "title": f"Weak ETag Validator Detected at '{endpoint}'",
                                    "severity": "LOW",
                                    "detail": f"The resource at '{endpoint}' uses a weak ETag (W/ prefix): {etag}",
                                    "explanation": (
                                        "You are vulnerable because weak ETags (prefixed with W/) indicate that the server considers the resource "
                                        "equivalent but not byte-for-byte identical. For integrity-critical resources like JavaScript bundles, CSS files, "
                                        "or configuration data, strong validators (without the W/ prefix) should be used to guarantee exact content matching."
                                    )
                                })
                        else:
                            downloads_without_checksum.append({
                                "endpoint": endpoint,
                                "content_type": content_type,
                                "has_last_modified": last_modified is not None,
                                "content_length": content_length
                            })

                    # Check for Digest / Content-Digest headers (RFC 3230 / RFC 8941)
                    digest_header = resp.headers.get('Digest') or resp.headers.get('Content-Digest')
                    if digest_header:
                        checksum_headers_found += 1
                        
                        # Parse the digest algorithm used
                        sha256_present = 'SHA-256' in digest_header.upper()
                        sha512_present = 'SHA-512' in digest_header.upper()
                        md5_present = 'MD5' in digest_header.upper()
                        
                        if md5_present and not (sha256_present or sha512_present):
                            findings.append({
                                "title": f"MD5 Digest Used Without Stronger Algorithm at '{endpoint}'",
                                "severity": "MEDIUM",
                                "detail": f"The resource at '{endpoint}' uses MD5 for content digest: {digest_header}",
                                "explanation": (
                                    "You are vulnerable because MD5 is cryptographically broken and susceptible to collision attacks. An attacker can craft "
                                    "two different files with the same MD5 hash, undermining integrity verification. SHA-256 or SHA-512 should be used instead."
                                )
                            })

                    # Check for immutable hint (integrity optimization)
                    cache_control = resp.headers.get('Cache-Control', '')
                    if 'immutable' in cache_control.lower() and not etag:
                        findings.append({
                            "title": f"Immutable Cache Without ETag at '{endpoint}'",
                            "severity": "MEDIUM",
                            "detail": f"The resource at '{endpoint}' is marked as immutable but lacks an ETag for integrity verification.",
                            "explanation": (
                                "You are vulnerable because the 'immutable' cache directive tells browsers to never revalidate the resource. Without an ETag, "
                                "there is no mechanism to detect if the content has changed on the server, which could lead to stale or tampered content being served."
                            )
                        })

                except Exception:
                    continue

        # 5b. Check API responses for integrity verification in JSON payloads
        api_endpoints = ["/api/data", "/api/config", "/api/settings", "/api/manifest"]
        
        for endpoint in api_endpoints:
            try:
                full_url = f"{self.base_url}{endpoint}"
                async with session.get(full_url, timeout=aiohttp.ClientTimeout(total=10)) as resp:
                    if resp.status != 200:
                        continue
                    
                    content_type = resp.headers.get('Content-Type', '')
                    if 'application/json' not in content_type:
                        continue
                    
                    body = await resp.text()
                    
                    # Look for hash/checksum fields in JSON responses
                    json_integrity_patterns = [
                        r'"(checksum|hash|integrity|digest|signature)"\s*:',
                        r'"(sha256|sha512|md5|hmac)"\s*:',
                        r'"(content_hash|file_hash|data_signature)"\s*:'
                    ]
                    
                    for pattern in json_integrity_patterns:
                        if re.search(pattern, body, re.IGNORECASE):
                            findings.append({
                                "title": f"Integrity Metadata Found in API Response at '{endpoint}'",
                                "severity": "info",
                                "detail": f"The JSON response at '{endpoint}' includes integrity-related fields (checksum/hash/signature).",
                                "explanation": (
                                    "This is a positive finding. The application includes integrity verification data within its API responses, "
                                    "allowing clients to validate that received data has not been altered."
                                )
                            })
                            break

            except Exception:
                continue

        # 5c. Summarize checksum findings
        total_checked = len(downloads_without_checksum) + checksum_headers_found
        
        if downloads_without_checksum and checksum_headers_found == 0:
            findings.append({
                "title": "No Checksum or Hash Verification Headers Detected",
                "severity": "HIGH",
                "detail": f"Scanned {len(downloads_without_checksum)} downloadable resource(s) but found zero integrity verification headers (ETag, Digest, Content-Digest).",
                "explanation": (
                    "You are vulnerable because without checksum or hash verification headers, there is no mechanism to detect content tampering. "
                    "Each downloaded file could be modified in transit by a man-in-the-middle attacker without the client being able to verify its integrity. "
                    "ETag headers provide strong validators, while Digest/Content-Digest headers offer cryptographic hash verification."
                )
            })
        elif downloads_without_checksum and checksum_headers_found > 0:
            coverage_pct = (checksum_headers_found / total_checked * 100) if total_checked > 0 else 0
            findings.append({
                "title": f"Partial Checksum Coverage — {len(downloads_without_checksum)} Resource(s) Without Integrity Headers",
                "severity": "MEDIUM" if coverage_pct < 75 else "LOW",
                "detail": f"{checksum_headers_found}/{total_checked} resources ({coverage_pct:.0f}%) include integrity verification headers. {len(downloads_without_checksum)} resource(s) lack ETag or Digest.",
                "explanation": (
                    "You are vulnerable because not all downloadable resources are protected by integrity verification. Resources without ETags or Digests "
                    "cannot be validated for tampering, creating gaps in your data integrity assurance."
                )
            })

        return findings

    # ────────────────────────────────────────────────
    #  Sub-Test 6: Anti-Tampering Controls
    #  Examines application responses and assets for evidence of
    #  anti-tampering mechanisms including fingerprinting, integrity
    #  monitoring, content hashing in build artifacts, and runtime
    #  self-integrity checks.
    # ────────────────────────────────────────────────
    async def _check_anti_tampering_controls(self) -> List[Dict]:
        findings = []

        async with aiohttp.ClientSession() as session:
            try:
                async with session.get(self.base_url, timeout=aiohttp.ClientTimeout(total=15)) as resp:
                    if resp.status != 200:
                        return findings
                    
                    content_type = resp.headers.get('Content-Type', '')
                    
                    # 6a. Check for anti-tampering indicators in HTML responses
                    if 'text/html' in content_type:
                        html = await resp.text()
                        
                        # Check for build hash / fingerprint in asset URLs (content hashing)
                        fingerprinted_assets = re.findall(
                            r'(?:src|href)\s*=\s*["\'][^"\']*\.[a-f0-9]{8,}["\']',
                            html, re.IGNORECASE
                        )
                        
                        if len(fingerprinted_assets) >= 3:
                            findings.append({
                                "title": f"Content Hash Fingerprinting Detected ({len(fingerprinted_assets)} assets)",
                                "severity": "info",
                                "detail": f"Found {len(fingerprinted_assets)} asset references with content-hash fingerprints (e.g., bundle.a1b2c3d4.js).",
                                "explanation": (
                                    "This is a positive finding. Content hash fingerprinting embeds a hash of the file's contents into its filename, "
                                    "ensuring that any modification to the asset results in a different URL. This is a strong anti-tampering control used by modern build systems."
                                )
                            })
                        elif len(fingerprinted_assets) > 0:
                            findings.append({
                                "title": f"Partial Content Hash Fingerprinting ({len(fingerprinted_assets)} assets)",
                                "severity": "LOW",
                                "detail": f"Only {len(fingerprinted_assets)} asset(s) use content-hash fingerprinting. Other assets may be vulnerable to tampering.",
                                "explanation": (
                                    "You are partially protected because some assets use content hashing but others do not. Assets without fingerprints "
                                    "could be modified without the application detecting the change."
                                )
                            })
                        else:
                            findings.append({
                                "title": "No Content Hash Fingerprinting Detected",
                                "severity": "MEDIUM",
                                "detail": "Asset URLs do not include content-hash fingerprints (e.g., bundle.a1b2c3d4.js).",
                                "explanation": (
                                    "You are vulnerable because without content hash fingerprinting, asset files can be replaced or modified on the server "
                                    "without any indication. Combined with aggressive caching, this could serve stale or tampered content to users."
                                )
                            })

                        # Check for integrity monitoring scripts (e.g., Subresource Integrity, CSP reporting)
                        integrity_monitoring = re.search(
                            r'(?:integrity.monitor|tamper.detect|content.verify|asset.guard)',
                            html, re.IGNORECASE
                        )
                        
                        if integrity_monitoring:
                            findings.append({
                                "title": "Runtime Integrity Monitoring Detected",
                                "severity": "info",
                                "detail": "The application includes references to runtime integrity monitoring or tamper detection mechanisms.",
                                "explanation": (
                                    "This is a positive finding. Runtime integrity monitoring can detect modifications to application assets after deployment."
                                )
                            })

                        # Check for nonce-based inline script validation
                        nonces = re.findall(r'nonce\s*=\s*["\']([^"\']+)["\']', html)
                        if len(nonces) > 0:
                            unique_nonces = set(nonces)
                            findings.append({
                                "title": f"Nonce-Based Script Validation Active ({len(unique_nonces)} unique nonce(s))",
                                "severity": "info",
                                "detail": f"Found {len(nonces)} inline script/style element(s) with nonce attributes ({len(unique_nonces)} unique value(s)).",
                                "explanation": (
                                    "This is a positive finding. Nonce-based validation ensures that only server-approved inline scripts execute, preventing "
                                    "tampering of inline content by attackers who might inject or modify script blocks."
                                )
                            })

                    # 6b. Check for anti-tampering response headers
                    strict_transport_security = resp.headers.get('Strict-Transport-Security', '')
                    if 'max-age=' in strict_transport_security:
                        max_age_match = re.search(r'max-age=(\d+)', strict_transport_security)
                        if max_age_match:
                            max_age = int(max_age_match.group(1))
                            includes_subdomains = 'includesubdomains' in strict_transport_security.lower()
                            preload = 'preload' in strict_transport_security.lower()
                            
                            if max_age < 31536000:  # Less than 1 year
                                findings.append({
                                    "title": "Short HSTS Max-Age Reduces Integrity Protection",
                                    "severity": "MEDIUM",
                                    "detail": f"HSTS max-age is {max_age} seconds ({max_age/86400:.0f} days). Recommended minimum is 31536000 (1 year).",
                                    "explanation": (
                                        "You are vulnerable because a short HSTS max-age means browsers will forget the HTTPS-only policy sooner, "
                                        "leaving windows where downgrade attacks could tamper with content in transit."
                                    )
                                })

                    # 6c. Check for report-uri / report-to in CSP (integrity violation reporting)
                    csp = resp.headers.get('Content-Security-Policy', '')
                    if csp:
                        has_report_uri = 'report-uri' in csp.lower()
                        has_report_to = 'report-to' in csp.lower()
                        
                        if not has_report_uri and not has_report_to:
                            findings.append({
                                "title": "CSP Without Violation Reporting",
                                "severity": "MEDIUM",
                                "detail": "Content-Security-Policy is present but does not include report-uri or report-to directives.",
                                "explanation": (
                                    "You are vulnerable because without CSP violation reporting, integrity violations (blocked scripts, styles, etc.) "
                                    "are silently handled by the browser with no server-side visibility. This makes it difficult to detect and respond to tampering attempts."
                                )
                            })

            except Exception:
                pass

            # 6d. Check JavaScript files for self-integrity checks
            js_endpoints = ["/static/app.js", "/static/main.js", "/js/bundle.js", 
                          "/assets/app.js", "/build/main.js"]
            
            js_files_checked = 0
            js_with_self_checks = 0
            
            for endpoint in js_endpoints:
                try:
                    full_url = f"{self.base_url}{endpoint}"
                    async with session.get(full_url, timeout=aiohttp.ClientTimeout(total=10)) as resp:
                        if resp.status != 200:
                            continue
                        
                        content_type = resp.headers.get('Content-Type', '')
                        if 'javascript' not in content_type and 'text/javascript' not in content_type:
                            continue
                        
                        js_files_checked += 1
                        body = await resp.text()
                        
                        # Look for self-integrity check patterns in JavaScript
                        self_check_patterns = [
                            r'(?:self\.check|integrity\.verify|module\.hash)',
                            r'console\.log\s*\(\s*["\'](?:integrity|version|build)',
                            r'(?:__BUILD_HASH__|__VERSION__|APP_VERSION)\s*[=;]',
                            r'integrity.*fail|tamper.*detect',
                        ]
                        
                        for pattern in self_check_patterns:
                            if re.search(pattern, body, re.IGNORECASE):
                                js_with_self_checks += 1
                                break

                except Exception:
                    continue

            # Summarize JS self-integrity findings
            if js_files_checked > 0 and js_with_self_checks == 0:
                findings.append({
                    "title": f"No Self-Integrity Checks in JavaScript ({js_files_checked} file(s) scanned)",
                    "severity": "MEDIUM",
                    "detail": f"Scanned {js_files_checked} JavaScript file(s) but found no evidence of runtime self-integrity checks.",
                    "explanation": (
                        "You are vulnerable because without self-integrity checks in client-side code, there is no mechanism for the application "
                        "to detect if its own scripts have been modified after deployment. Runtime integrity verification can catch tampering "
                        "that occurs at the CDN, proxy, or server level."
                    )
                })

        return findings

    # ────────────────────────────────────────────────
    #  Sub-Test 7: Third-Party Component Integrity
    #  Analyzes CDN-hosted resources, third-party scripts, and
    #  external dependencies for integrity protection mechanisms.
    # ────────────────────────────────────────────────
    async def _check_third_party_component_integrity(self) -> List[Dict]:
        findings = []

        known_cdn_domains = [
            'cdn.jsdelivr.net', 'unpkg.com', 'cdnjs.cloudflare.com',
            'ajax.googleapis.com', 'code.jquery.com', 'netdna.bootstrapcdn.com',
            'cdn.sstatic.net', 'assets.cdnapis.co', 'fastly.jsdelivr.net'
        ]

        async with aiohttp.ClientSession() as session:
            pages_to_scan = [self.base_url, f"{self.base_url}/", 
                            f"{self.base_url}/index.html", f"{self.base_url}/login"]

            third_party_resources = []
            resources_with_sri = 0
            resources_without_sri = []
            cdn_resources = []

            for page_url in pages_to_scan:
                try:
                    async with session.get(page_url, timeout=aiohttp.ClientTimeout(total=15)) as resp:
                        if resp.status != 200:
                            continue

                        content_type = resp.headers.get('Content-Type', '')
                        if 'text/html' not in content_type:
                            continue

                        html = await resp.text()

                        # Extract all external script sources
                        all_script_srcs = re.findall(
                            r'<script[^>]*src\s*=\s*["\']([^"\']+)["\'][^>]*>',
                            html, re.IGNORECASE
                        )

                        for src in all_script_srcs:
                            # Determine if it's a third-party resource (different domain)
                            is_absolute = src.startswith('http://') or src.startswith('https://')
                            
                            if is_absolute:
                                src_domain = ''
                                try:
                                    from urllib.parse import urlparse
                                    parsed = urlparse(src)
                                    src_domain = parsed.netloc
                                except Exception:
                                    continue

                                resource_info = {
                                    'src': src,
                                    'domain': src_domain,
                                    'is_cdn': any(cdn in src_domain for cdn in known_cdn_domains),
                                    'has_sri': False,
                                    'page': page_url
                                }

                                # Check if this specific script tag has integrity attribute
                                tag_pattern = re.compile(
                                    rf'<script[^>]*src\s*=\s*["\']{re.escape(src)}["\'][^>]*>',
                                    re.IGNORECASE | re.DOTALL
                                )
                                matching_tag = tag_pattern.search(html)
                                if matching_tag and 'integrity' in matching_tag.group(0).lower():
                                    resource_info['has_sri'] = True

                                third_party_resources.append(resource_info)

                        # Extract all external stylesheet sources
                        all_style_hrefs = re.findall(
                            r'<link[^>]*rel\s*=\s*["\']stylesheet["\'][^>]*href\s*=\s*["\']([^"\']+)["\'][^>]*>',
                            html, re.IGNORECASE
                        )

                        for href in all_style_hrefs:
                            is_absolute = href.startswith('http://') or href.startswith('https://')
                            
                            if is_absolute:
                                src_domain = ''
                                try:
                                    from urllib.parse import urlparse
                                    parsed = urlparse(href)
                                    src_domain = parsed.netloc
                                except Exception:
                                    continue

                                resource_info = {
                                    'src': href,
                                    'domain': src_domain,
                                    'is_cdn': any(cdn in src_domain for cdn in known_cdn_domains),
                                    'has_sri': False,
                                    'page': page_url
                                }

                                tag_pattern = re.compile(
                                    rf'<link[^>]*href\s*=\s*["\']{re.escape(href)}["\'][^>]*>',
                                    re.IGNORECASE | re.DOTALL
                                )
                                matching_tag = tag_pattern.search(html)
                                if matching_tag and 'integrity' in matching_tag.group(0).lower():
                                    resource_info['has_sri'] = True

                                third_party_resources.append(resource_info)

                except Exception:
                    continue

            # Deduplicate by source URL
            unique_sources = {}
            for res in third_party_resources:
                if res['src'] not in unique_sources:
                    unique_sources[res['src']] = res

            deduped_resources = list(unique_sources.values())
            
            for res in deduped_resources:
                if res['has_sri']:
                    resources_with_sri += 1
                else:
                    resources_without_sri.append(res)
                
                if res['is_cdn']:
                    cdn_resources.append(res)

            # 7a. Analyze CDN-specific findings
            cdn_with_sri = sum(1 for r in cdn_resources if r['has_sri'])
            cdn_without_sri = [r for r in cdn_resources if not r['has_sri']]

            if cdn_resources:
                cdn_coverage = (cdn_with_sri / len(cdn_resources) * 100) if cdn_resources else 0
                
                if cdn_coverage < 50:
                    findings.append({
                        "title": f"CDN Resources Lack Integrity Protection ({len(cdn_without_sri)}/{len(cdn_resources)} without SRI)",
                        "severity": "HIGH",
                        "detail": f"{len(cdn_resources)} CDN-hosted resource(s) detected across domains: {', '.join(set(r['domain'] for r in cdn_resources))}. Only {cdn_with_sri} have SRI hashes.",
                        "explanation": (
                            "You are vulnerable because CDN-hosted resources without Subresource Integrity (SRI) hashes can be modified by attackers "
                            "who compromise the CDN, the package registry, or the network path. High-profile supply chain attacks (e.g., Event Stream npm package, "
                            "cdnjs compromises) demonstrate that third-party hosting is not inherently trustworthy."
                        )
                    })
                elif cdn_coverage < 100:
                    findings.append({
                        "title": f"Partial CDN Integrity Coverage ({cdn_without_sri.__len__()} resource(s) unprotected)",
                        "severity": "MEDIUM",
                        "detail": f"{cdn_with_sri}/{len(cdn_resources)} CDN resources include SRI. Unprotected: {', '.join(r['domain'] for r in cdn_without_sri[:5])}.",
                        "explanation": (
                            "You are partially protected because some CDN resources lack integrity verification. Each unprotected resource represents a potential "
                            "attack vector where compromised third-party content could be silently modified."
                        )
                    })

            # 7b. Analyze non-CDN third-party resources
            non_cdn_resources = [r for r in deduped_resources if not r['is_cdn']]
            non_cdn_without_sri = [r for r in non_cdn_resources if not r['has_sri']]

            if non_cdn_without_sri:
                findings.append({
                    "title": f"Third-Party Resources Without SRI ({len(non_cdn_without_sri)} resource(s))",
                    "severity": "MEDIUM",
                    "detail": f"Found {len(non_cdn_without_sri)} third-party resource(s) from non-CDN domains without integrity hashes. Domains: {', '.join(set(r['domain'] for r in non_cdn_without_sri[:10]))}.",
                    "explanation": (
                        "You are vulnerable because any externally hosted resource loaded without SRI can be tampered with. Even if you trust the hosting domain, "
                        "SRI provides cryptographic assurance that the content has not been altered."
                    )
                })

            # 7c. Check for mixed-content third-party resources (HTTP vs HTTPS)
            http_third_party = [r for r in deduped_resources if r['src'].startswith('http://')]
            
            if http_third_party:
                findings.append({
                    "title": f"Insecure Third-Party Resources ({len(http_third_party)} loaded over plain HTTP)",
                    "severity": "HIGH",
                    "detail": f"Third-party resources loaded without TLS encryption: {', '.join(r['src'][:80] for r in http_third_party[:5])}.",
                    "explanation": (
                        "You are vulnerable because third-party resources loaded over plain HTTP can be intercepted and modified by man-in-the-middle attackers. "
                        "All external resources should be loaded over HTTPS to ensure transport-layer integrity."
                    )
                })

            # 7d. Check for version-pinned URLs vs unpinned (latest) references
            unpinned_versions = []
            for res in deduped_resources:
                src = res['src']
                # Patterns like /@latest/, /dist/ without version, or no version segment at all
                if re.search(r'(@latest|/dist/[^/]*\.js$|/min\.js$)', src, re.IGNORECASE):
                    unpinned_versions.append(src)

            if unpinned_versions:
                findings.append({
                    "title": f"Unversioned Third-Party References ({len(unpinned_versions)} resource(s))",
                    "severity": "MEDIUM",
                    "detail": f"These resources use floating/latest references instead of pinned versions: {', '.join(u[:80] for u in unpinned_versions[:5])}.",
                    "explanation": (
                        "You are vulnerable because unversioned references can silently pull in new (potentially broken or malicious) versions. "
                        "Supply chain attacks often exploit this by injecting malicious code into the 'latest' version of a package."
                    )
                })

            # 7e. Positive finding if all third-party resources have SRI
            if deduped_resources and len(resources_without_sri) == 0:
                findings.append({
                    "title": "All Third-Party Resources Protected with SRI",
                    "severity": "info",
                    "detail": f"All {len(deduped_resources)} third-party resource(s) include Subresource Integrity hashes.",
                    "explanation": (
                        "This is a strong positive finding. Every externally loaded resource has integrity verification, significantly reducing supply chain risk."
                    )
                })

        return findings

    # ────────────────────────────────────────────────
    #  Sub-Test 8: Backup & Data Integrity Protection
    #  Probes for backup-related endpoints, data export mechanisms,
    #  and indicators of whether backed-up or exported data is
    #  protected with integrity verification.
    # ────────────────────────────────────────────────
    async def _check_backup_data_integrity(self) -> List[Dict]:
        findings = []

        backup_endpoints = [
            "/backup", "/api/backup", "/data/export",
            "/export", "/api/data/export", "/download/backup",
            "/api/snapshot", "/restore/status"
        ]

        export_endpoints = [
            "/export/csv", "/export/json", "/export/pdf",
            "/api/report/export", "/download/report"
        ]

        backup_endpoint_found = False
        export_endpoint_found = False
        integrity_protected_backups = 0

        async with aiohttp.ClientSession() as session:
            # 8a. Check backup-related endpoints
            for endpoint in backup_endpoints:
                try:
                    full_url = f"{self.base_url}{endpoint}"
                    async with session.get(full_url, timeout=aiohttp.ClientTimeout(total=10)) as resp:
                        if resp.status not in [200, 401, 403]:
                            continue

                        backup_endpoint_found = True
                        content_type = resp.headers.get('Content-Type', '')
                        
                        # Check for integrity indicators in backup responses
                        has_checksum_header = bool(resp.headers.get('ETag') or resp.headers.get('Digest'))
                        has_content_disposition = bool(resp.headers.get('Content-Disposition'))
                        
                        body = await resp.text() if resp.content_length and resp.content_length < 1_000_000 else ''

                        # Check response body for integrity-related content
                        integrity_keywords = [
                            'checksum', 'hash', 'signature', 'integrity', 
                            'verified', 'digest', 'sha256', 'md5'
                        ]
                        
                        body_has_integrity = any(
                            kw in body.lower() for kw in integrity_keywords
                        )

                        if has_checksum_header or body_has_integrity:
                            integrity_protected_backups += 1

                        # Check if backup requires authentication
                        if resp.status == 401 or resp.status == 403:
                            findings.append({
                                "title": f"Backup Endpoint Requires Authentication at '{endpoint}'",
                                "severity": "info",
                                "detail": f"The endpoint '{endpoint}' is protected by authentication.",
                                "explanation": (
                                    "This is a positive finding. Requiring authentication for backup access prevents unauthorized parties "
                                    "from downloading or inspecting backed-up data."
                                )
                            })

                        # Check if backup content type suggests compression/archival format
                        archival_types = ['application/zip', 'application/gzip', 
                                         'application/x-tar', 'application/octet-stream']
                        
                        is_archival = any(t in content_type for t in archival_types)
                        
                        if is_archival and not has_checksum_header:
                            findings.append({
                                "title": f"Archival Backup Without Integrity Header at '{endpoint}'",
                                "severity": "MEDIUM",
                                "detail": f"The backup endpoint returns {content_type} content but lacks ETag or Digest headers.",
                                "explanation": (
                                    "You are vulnerable because archival/backup files without integrity verification headers cannot be validated "
                                    "for tampering. Backup data is particularly sensitive as it often contains historical records and critical business data."
                                )
                            })

                except Exception:
                    continue

            # 8b. Check export endpoints for data integrity indicators
            for endpoint in export_endpoints:
                try:
                    full_url = f"{self.base_url}{endpoint}"
                    async with session.get(full_url, timeout=aiohttp.ClientTimeout(total=10)) as resp:
                        if resp.status != 200:
                            continue

                        export_endpoint_found = True
                        content_type = resp.headers.get('Content-Type', '')
                        
                        # Check for signed exports or integrity markers
                        body = await resp.text() if resp.content_length and resp.content_length < 500_000 else ''
                        
                        has_signature = bool(re.search(
                            r'(signature|signed|verified|integrity)', 
                            body, re.IGNORECASE
                        ))

                        if not has_signature:
                            findings.append({
                                "title": f"Data Export Without Integrity Indicators at '{endpoint}'",
                                "severity": "LOW",
                                "detail": f"The export endpoint '{endpoint}' does not include integrity verification markers.",
                                "explanation": (
                                    "You are vulnerable because exported data without integrity indicators could be modified after generation."
                                    "This is a positive finding. Requiring authentication for backup access prevents unauthorized parties "
                                    "from downloading or inspecting backed-up data."
                                )
                            })

                        # Check if backup content type suggests compression/archival format
                        archival_types = ['application/zip', 'application/gzip', 
                                         'application/x-tar', 'application/octet-stream']
                        
                        is_archival = any(t in content_type for t in archival_types)
                        
                        if is_archival and not has_checksum_header:
                            findings.append({
                                "title": f"Archival Backup Without Integrity Header at '{endpoint}'",
                                "severity": "MEDIUM",
                                "detail": f"The backup endpoint returns {content_type} content but lacks ETag or Digest headers.",
                                "explanation": (
                                    "You are vulnerable because archival/backup files without integrity verification headers cannot be validated "
                                    "for tampering. Backup data is particularly sensitive as it often contains historical records and critical business data."
                                )
                            })

                except Exception:
                    continue

            # 8b. Check export endpoints for data integrity indicators
            for endpoint in export_endpoints:
                try:
                    full_url = f"{self.base_url}{endpoint}"
                    async with session.get(full_url, timeout=aiohttp.ClientTimeout(total=10)) as resp:
                        if resp.status != 200:
                            continue

                        export_endpoint_found = True
                        content_type = resp.headers.get('Content-Type', '')
                        
                        # Check for signed exports or integrity markers
                        body = await resp.text() if resp.content_length and resp.content_length < 500_000 else ''
                        
                        has_signature = bool(re.search(
                            r'(signature|signed|verified|integrity)', 
                            body, re.IGNORECASE
                        ))

                        if not has_signature:
                            findings.append({
                                "title": f"Data Export Without Integrity Indicators at '{endpoint}'",
                                "severity": "LOW",
                                "detail": f"The export endpoint '{endpoint}' does not include integrity verification markers.",
                                "explanation": (
                                    "You are vulnerable because exported data without integrity indicators could be modified after generation. "
                                    "Exported reports and data files should include checksums or signatures to ensure recipients can verify authenticity."
                                )
                            })

                except Exception:
                    continue

            # 8c. Check for backup encryption indicators
            try:
                async with session.get(f"{self.base_url}/api/backup", timeout=aiohttp.ClientTimeout(total=10)) as resp:
                    if resp.status in [200, 401, 403]:
                        body = await resp.text() if resp.content_length and resp.content_length < 500_000 else ''
                        
                        encryption_indicators = [
                            'encrypted', 'encryption', 'aes-', 'tls', 'ssl', 
                            'cipher', 'key', 'certificate'
                        ]
                        
                        has_encryption = any(kw in body.lower() for kw in encryption_indicators)
                        
                        if not has_encryption and backup_endpoint_found:
                            findings.append({
                                "title": "Backup Endpoint Without Encryption Indicators",
                                "severity": "MEDIUM",
                                "detail": "The backup mechanism does not advertise encryption of backed-up data.",
                                "explanation": (
                                    "You are vulnerable because backups stored or transmitted without encryption are susceptible to both tampering and unauthorized access. "
                                    "Encryption provides confidentiality and, when combined with authenticated encryption modes (e.g., AES-GCM), also ensures integrity."
                                )
                            })
            except Exception:
                pass

            # 8d. Summary if no backup or export endpoints found at all
            if not backup_endpoint_found and not export_endpoint_found:
                findings.append({
                    "title": "No Backup or Data Export Endpoints Detected",
                    "severity": "info",
                    "detail": "The application does not expose any recognizable backup or data export endpoints.",
                    "explanation": (
                        "This may be inconclusive if backups are handled externally. However, applications that manage critical data should provide "
                        "integrity-protected backup and export mechanisms."
                    )
                })

        return findings

    # ────────────────────────────────────────────────
    #  Sub-Test 9: CI/CD Pipeline Security Indicators
    #  Examines the application for evidence of secure build and
    #  deployment practices including build metadata, artifact
    #  signing indicators, pipeline status endpoints, and version
    #  control integration markers.
    # ────────────────────────────────────────────────
    async def _check_cicd_pipeline_indicators(self) -> List[Dict]:
        findings = []

        ci_cd_endpoints = [
            "/api/build", "/build/info", "/build/status",
            "/pipeline/status", "/deploy/info", "/release/info",
            "/.well-known/build-metadata", "/api/deployments"
        ]

        async with aiohttp.ClientSession() as session:
            # 9a. Check for build metadata in response headers
            try:
                async with session.get(self.base_url, timeout=aiohttp.ClientTimeout(total=10)) as resp:
                    build_header = (resp.headers.get('X-Build-Revision') or 
                                   resp.headers.get('X-Git-Hash') or
                                   resp.headers.get('X-Build-Version') or
                                   resp.headers.get('X-Commit-Sha'))
                    
                    if build_header:
                        findings.append({
                            "title": f"Build Metadata Exposed in Headers",
                            "severity": "info",
                            "detail": f"The response includes build identification header(s): {build_header}",
                            "explanation": (
                                "This is a positive finding. Build metadata headers allow verification that the deployed version matches "
                                "the expected artifact from the CI/CD pipeline, supporting software integrity assurance."
                            )
                        })

                    # Check for X-Deployed-At or timestamp headers
                    deploy_time = (resp.headers.get('X-Deployed-At') or 
                                  resp.headers.get('X-Build-Time'))
                    
                    if deploy_time:
                        findings.append({
                            "title": f"Deployment Timestamp Available",
                            "severity": "info",
                            "detail": f"The response includes deployment timestamp: {deploy_time}",
                            "explanation": (
                                "This is a positive finding. Deployment timestamps help verify recency of the deployed code and can be used to detect "
                                "unexpected or unauthorized deployments."
                            )
                        })

            except Exception:
                pass

            # 9b. Probe CI/CD-specific endpoints
            cicd_found = False
            
            for endpoint in ci_cd_endpoints:
                try:
                    full_url = f"{self.base_url}{endpoint}"
                    async with session.get(full_url, timeout=aiohttp.ClientTimeout(total=10)) as resp:
                        if resp.status != 200:
                            continue

                        cicd_found = True
                        body = await resp.text()

                        # Check for artifact signing indicators in build info
                        signing_patterns = [
                            r'(artifact.*sign|sign.*artifact|code.?sign)',
                            r'(gpg|pgp).*sign',
                            r'cosign|sigstore|in-toto',
                            r'slsa|slf'  # Supply-chain Levels for Software Artifacts
                        ]

                        for pattern in signing_patterns:
                            if re.search(pattern, body, re.IGNORECASE):
                                findings.append({
                                    "title": f"Build Artifact Signing Detected at '{endpoint}'",
                                    "severity": "info",
                                    "detail": f"The endpoint reveals artifact signing mechanisms. Pattern matched: {pattern}",
                                    "explanation": (
                                        "This is a strong positive finding. Signed build artifacts ensure that deployed code has not been tampered with "
                                        "between the CI/CD pipeline and production. Frameworks like Sigstore, cosign, and SLSA provide verifiable supply chain integrity."
                                    )
                                })
                                break

                        # Check for dependency scanning in pipeline
                        dep_scan_patterns = [
                            r'(dependabot|snyk|npm audit|pip audit)',
                            r'(dependency.*scan|vulnerability.*scan)',
                            r'(trivy|grype|osv)'
                        ]

                        for pattern in dep_scan_patterns:
                            if re.search(pattern, body, re.IGNORECASE):
                                findings.append({
                                    "title": f"Dependency Vulnerability Scanning Detected at '{endpoint}'",
                                    "severity": "info",
                                    "detail": f"The build pipeline includes dependency scanning. Pattern matched: {pattern}",
                                    "explanation": (
                                        "This is a positive finding. Automated dependency scanning in the CI/CD pipeline helps catch known vulnerabilities "
                                        "before deployment, reducing the risk of introducing compromised components."
                                    )
                                })
                                break

                        # Check for immutable build artifacts
                        if re.search(r'(immutable|append.?only|write.?once)', body, re.IGNORECASE):
                            findings.append({
                                "title": f"Immutable Build Storage Detected at '{endpoint}'",
                                "severity": "info",
                                "detail": "The build system uses immutable storage for artifacts.",
                                "explanation": (
                                    "This is a positive finding. Immutable artifact storage prevents previously built artifacts from being modified, "
                                    "ensuring that the same source code always produces the same binary output."
                                )
                            })

                except Exception:
                    continue

            # 9c. Check for robots.txt or sitemap as indirect CI/CD indicators
            try:
                async with session.get(f"{self.base_url}/robots.txt", timeout=aiohttp.ClientTimeout(total=10)) as resp:
                    if resp.status == 200:
                        body = await resp.text()
                        
                        # Look for build-related paths in robots.txt
                        if re.search(r'(build|deploy|pipeline)', body, re.IGNORECASE):
                            findings.append({
                                "title": "Build/Deployment References Found in robots.txt",
                                "severity": "info",
                                "detail": "The robots.txt file references build or deployment-related paths.",
                                "explanation": (
                                    "This suggests the application has structured deployment processes, though this alone does not confirm integrity controls."
                                )
                            })
            except Exception:
                pass

            # 9d. Check HTML for version/build info embedded in page source
            try:
                async with session.get(self.base_url, timeout=aiohttp.ClientTimeout(total=10)) as resp:
                    if resp.status == 200 and 'text/html' in resp.headers.get('Content-Type', ''):
                        html = await resp.text()

                        # Look for meta tags or comments with build info
                        meta_build = re.findall(
                            r'<meta[^>]*name\s*=\s*["\'](?:build|version|revision|commit)["\'][^>]*content\s*=\s*["\']([^"\']+)["\']',
                            html, re.IGNORECASE
                        )

                        comment_build = re.findall(
                            r'<!--.*?(?:build|deploy|commit|sha)[^>]*?(\S+).*?-->',
                            html, re.IGNORECASE
                        )

                        if meta_build or comment_build:
                            all_build_refs = meta_build + comment_build
                            findings.append({
                                "title": f"Build Information Embedded in Page Source",
                                "severity": "info",
                                "detail": f"Found {len(all_build_refs)} build/version reference(s) in HTML metadata or comments.",
                                "explanation": (
                                    "This is a positive finding. Embedding build information in the page source allows clients and monitoring systems "
                                    "to verify which version of the application is currently deployed."
                                )
                            })

            except Exception:
                pass

            # 9e. If no CI/CD indicators found at all
            if not cicd_found and not any(f['severity'] == 'info' for f in findings):
                findings.append({
                    "title": "No CI/CD Pipeline Security Indicators Detected",
                    "severity": "MEDIUM",
                    "detail": "The application does not expose build metadata, artifact signing information, or pipeline status endpoints.",
                    "explanation": (
                        "You are vulnerable because without visible CI/CD integrity controls, there is no assurance that deployed code matches the "
                        "intended build output. Secure pipelines should provide verifiable build artifacts with cryptographic signatures."
                    )
                })

        return findings

    # ────────────────────────────────────────────────
    #  Sub-Test 10: Unsigned or Unverified Content Delivery
    #  Detects content served without any form of integrity verification,
    #  including unsigned scripts, unhashed assets, and responses lacking
    #  cryptographic assurance mechanisms.
    # ────────────────────────────────────────────────
    async def _check_unsigned_content_delivery(self) -> List[Dict]:
        findings = []

        async with aiohttp.ClientSession() as session:
            try:
                async with session.get(self.base_url, timeout=aiohttp.ClientTimeout(total=15)) as resp:
                    if resp.status != 200:
                        return findings

                    content_type = resp.headers.get('Content-Type', '')
                    
                    # 10a. Check for responses served without any integrity headers at all
                    has_etag = bool(resp.headers.get('ETag'))
                    has_digest = bool(resp.headers.get('Digest') or resp.headers.get('Content-Digest'))
                    has_csp = bool(resp.headers.get('Content-Security-Policy'))
                    has_last_modified = bool(resp.headers.get('Last-Modified'))

                    integrity_header_count = sum([has_etag, has_digest, has_csp])

                    if integrity_header_count == 0:
                        findings.append({
                            "title": "Response Served Without Any Integrity Headers",
                            "severity": "HIGH",
                            "detail": f"The response at the base URL lacks ETag, Digest, Content-Security-Policy, and other integrity-related headers.",
                            "explanation": (
                                "You are vulnerable because the complete absence of integrity verification headers means there is no mechanism — "
                                "neither server-side nor browser-enforced — to detect content tampering. Every layer from origin server to client "
                                "relies on implicit trust."
                            )
                        })
                    elif integrity_header_count == 1:
                        findings.append({
                            "title": "Minimal Integrity Protection (Single Header)",
                            "severity": "MEDIUM",
                            "detail": f"The response includes only one of the following: ETag={has_etag}, Digest={has_digest}, CSP={has_csp}. Defense-in-depth recommends multiple integrity controls.",
                            "explanation": (
                                "You are partially protected but rely on a single integrity mechanism. If that control is misconfigured or bypassed, "
                                "there is no fallback to detect tampering."
                            )
                        })

                    # 10b. Check for inline scripts without CSP nonce/hash protection
                    if 'text/html' in content_type:
                        html = await resp.text()
                        
                        inline_scripts = re.findall(
                            r'<script(?![^>]*src\s*=)[^>]*>(.*?)</script>',
                            html, re.IGNORECASE | re.DOTALL
                        )

                        # Filter out empty scripts and comment-only scripts
                        meaningful_inline = [
                            s.strip() for s in inline_scripts 
                            if s.strip() and not s.strip().startswith('//') and len(s.strip()) > 10
                        ]

                        csp = resp.headers.get('Content-Security-Policy', '')
                        has_nonce_in_csp = bool(re.search(r'script-src[^;]*nonce-', csp, re.IGNORECASE)) if csp else False
                        has_hash_in_csp = bool(re.search(r'script-src[^;]*sha\d+-', csp, re.IGNORECASE)) if csp else False

                        if meaningful_inline and not (has_nonce_in_csp or has_hash_in_csp):
                            findings.append({
                                "title": f"Inline Scripts Without CSP Protection ({len(meaningful_inline)} script(s))",
                                "severity": "HIGH",
                                "detail": f"Found {len(meaningful_inline)} inline JavaScript block(s) without nonce or hash enforcement in CSP.",
                                "explanation": (
                                    "You are vulnerable because inline scripts without CSP nonce/hash protection can be injected by attackers exploiting XSS. "
                                    "Even if the server is not compromised, any upstream vulnerability that allows script injection undermines content integrity."
                                )
                            })

                        # 10c. Check for eval() usage in inline scripts (integrity risk)
                        eval_usage = []
                        for i, script in enumerate(meaningful_inline):
                            if re.search(r'\beval\s*\(', script):
                                eval_usage.append(i + 1)

                        if eval_usage:
                            findings.append({
                                "title": f"eval() Detected in {len(eval_usage)} Inline Script(s)",
                                "severity": "MEDIUM",
                                "detail": f"The inline scripts at positions {eval_usage} use eval(), which dynamically executes strings as code.",
                                "explanation": (
                                    "You are vulnerable because eval() executes string content as JavaScript without compile-time integrity checks. "
                                    "If the string passed to eval() originates from user input, URL parameters, or network responses that have not been "
                                    "strictly validated, attackers can inject arbitrary code. This undermines all other integrity controls."
                                )
                            })

                        # 10d. Check for document.write() usage (integrity risk — overwrites content)
                        docwrite_usage = re.findall(r'\bdocument\.write\s*\(', html)
                        
                        if len(docwrite_usage) > 3:
                            findings.append({
                                "title": f"Excessive document.write() Usage ({len(docwrite_usage)} occurrences)",
                                "severity": "LOW",
                                "detail": f"The page uses document.write() {len(docwrite_usage)} times, dynamically writing content to the DOM.",
                                "explanation": (
                                    "You are vulnerable because document.write() overwrites or appends content at runtime. If the written content is derived "
                                    "from untrusted sources without integrity verification, it can introduce tampered or injected data into the page."
                                )
                            })

                    # 10e. Check for resources served with overly permissive CORS (integrity exposure)
                    cors_origin = resp.headers.get('Access-Control-Allow-Origin', '')
                    
                    if cors_origin == '*':
                        findings.append({
                            "title": "Wildcard CORS Origin on Primary Response",
                            "severity": "MEDIUM",
                            "detail": "The Access-Control-Allow-Origin header is set to '*' (wildcard), allowing any origin to access this resource.",
                            "explanation": (
                                "You are vulnerable because wildcard CORS allows any website to read your responses via cross-origin requests. "
                                "While CORS itself does not guarantee integrity, overly permissive settings increase the attack surface for data exfiltration "
                                "and cross-site tampering."
                            )
                        })

            except Exception:
                pass

            # 10f. Scan multiple resource types for unsigned content
            resource_types = [
                {"url": f"{self.base_url}/favicon.ico", "type": "Favicon"},
                {"url": f"{self.base_url}/manifest.json", "type": "Web Manifest"},
                {"url": f"{self.base_url}/service-worker.js", "type": "Service Worker"},
                {"url": f"{self.base_url}/sitemap.xml", "type": "Sitemap"},
            ]

            unsigned_resources = []
            
            for resource in resource_types:
                try:
                    async with session.get(resource["url"], timeout=aiohttp.ClientTimeout(total=10)) as resp:
                        if resp.status != 200:
                            continue

                        has_any_integrity = (
                            bool(resp.headers.get('ETag')) or
                            bool(resp.headers.get('Digest')) or
                            bool(resp.headers.get('Content-Security-Policy'))
                        )

                        if not has_any_integrity:
                            unsigned_resources.append(resource["type"])

                except Exception:
                    continue

            if unsigned_resources:
                findings.append({
                    "title": f"Unsigned Static Resources Detected ({len(unsigned_resources)} resource(s))",
                    "severity": "LOW",
                    "detail": f"The following static resources lack integrity headers: {', '.join(unsigned_resources)}.",
                    "explanation": (
                        "You are vulnerable because these commonly cached resources can be modified without detection. Service Workers, in particular, "
                        "should always include integrity verification since they control network behavior for the entire application."
                    )
                })

        return findings

    # ────────────────────────────────────────────────
    #  Sub-Test 11: Client-Side Asset Integrity
    #  Deep-inspects JavaScript, CSS, and WebAssembly files for
    #  integrity mechanisms including SRI attributes, content hashing,
    #  module integrity patterns, and tamper-evident build artifacts.
    # ────────────────────────────────────────────────
    async def _check_client_side_asset_integrity(self) -> List[Dict]:
        findings = []

        js_endpoints = [
            "/static/app.js", "/static/main.js", "/js/app.js",
            "/js/main.js", "/assets/app.js", "/build/bundle.js",
            "/dist/main.js", "/public/js/app.js"
        ]

        css_endpoints = [
            "/static/style.css", "/static/main.css", "/css/app.css",
            "/css/main.css", "/assets/style.css", "/build/styles.css",
            "/dist/main.css", "/public/css/app.css"
        ]

        wasm_endpoints = [
            "/static/app.wasm", "/wasm/app.wasm", 
            "/assets/app.wasm", "/build/app.wasm"
        ]

        async with aiohttp.ClientSession() as session:
            # 11a. Analyze JavaScript files for integrity patterns
            js_files_found = []
            
            for endpoint in js_endpoints:
                try:
                    full_url = f"{self.base_url}{endpoint}"
                    async with session.get(full_url, timeout=aiohttp.ClientTimeout(total=10)) as resp:
                        if resp.status != 200:
                            continue

                        content_type = resp.headers.get('Content-Type', '')
                        if 'javascript' not in content_type and 'text/javascript' not in content_type:
                            continue

                        js_files_found.append({
                            "endpoint": endpoint,
                            "content_length": resp.headers.get('Content-Length'),
                            "has_etag": bool(resp.headers.get('ETag')),
                            "last_modified": resp.headers.get('Last-Modified'),
                        })

                        body = await resp.text() if resp.content_length and resp.content_length < 2_000_000 else ''

                        # Check for module integrity patterns (ES modules with integrity)
                        if re.search(r'type\s*=\s*["\']module["\']', body):
                            findings.append({
                                "title": f"ES Module Detected at '{endpoint}'",
                                "severity": "info",
                                "detail": f"The JavaScript file at '{endpoint}' uses ES module syntax.",
                                "explanation": (
                                    "ES modules provide better scope isolation and can be combined with SRI for stronger integrity guarantees. "
                                    "However, the module itself should still include version or hash metadata."
                                )
                            })

                        # Check for embedded version/hash in source code
                        version_patterns = [
                            r'(?:VERSION|BUILD_HASH|COMMIT_SHA)\s*=\s*["\']([^"\']+)["\']',
                            r'__webpack_require__.*(?:hash|integrity)',
                            r'module\.exports\s*=.*(?:version|hash)',
                        ]

                        for pattern in version_patterns:
                            match = re.search(pattern, body, re.IGNORECASE)
                            if match:
                                findings.append({
                                    "title": f"Embedded Version/Hash Metadata at '{endpoint}'",
                                    "severity": "info",
                                    "detail": f"The JavaScript file contains embedded build metadata matching pattern: {pattern}",
                                    "explanation": (
                                        "This is a positive finding. Embedded version or hash metadata allows runtime verification that the loaded asset "
                                        "matches the expected build output."
                                    )
                                })
                                break

                        # Check for source map references (indirect integrity indicator)
                        sourcemap_ref = re.search(
                            r'sourceMappingURL\s*=\s*(.+)', body
                        )
                        
                        if sourcemap_ref:
                            findings.append({
                                "title": f"Source Map Reference Found at '{endpoint}'",
                                "severity": "info",
                                "detail": f"The file references a source map: {sourcemap_ref.group(1).strip()}",
                                "explanation": (
                                    "Source maps enable traceability back to original source files. While not an integrity control per se, "
                                    "they support verification that the deployed code matches development artifacts."
                                )
                            })

                        # Check for CSP nonce in generated JS (SSR indicator)
                        if re.search(r'nonce\s*[=:]\s*["\'][a-zA-Z0-9+/=]{16,}["\']', body):
                            findings.append({
                                "title": f"Server-Side Rendered Nonce Detected at '{endpoint}'",
                                "severity": "info",
                                "detail": "The JavaScript file contains a server-generated nonce value.",
                                "explanation": (
                                    "This is a positive finding. Server-rendered nonces indicate that the application generates per-request integrity tokens, "
                                    "providing strong protection against script injection."
                                )
                            })

                except Exception:
                    continue

            # 11b. Analyze CSS files for integrity patterns
            css_files_found = []
            
            for endpoint in css_endpoints:
                try:
                    full_url = f"{self.base_url}{endpoint}"
                    async with session.get(full_url, timeout=aiohttp.ClientTimeout(total=10)) as resp:
                        if resp.status != 200:
                            continue

                        content_type = resp.headers.get('Content-Type', '')
                        if 'text/css' not in content_type:
                            continue

                        css_files_found.append({
                            "endpoint": endpoint,
                            "has_etag": bool(resp.headers.get('ETag')),
                        })

                except Exception:
                    continue

            # 11c. Analyze WebAssembly files (critical integrity targets)
            wasm_found = False
            
            for endpoint in wasm_endpoints:
                try:
                    full_url = f"{self.base_url}{endpoint}"
                    async with session.get(full_url, timeout=aiohttp.ClientTimeout(total=10)) as resp:
                        if resp.status != 200:
                            continue

                        content_type = resp.headers.get('Content-Type', '')
                        
                        if 'wasm' in content_type or resp.status == 200:
                            wasm_found = True
                            
                            has_wasm_etag = bool(resp.headers.get('ETag'))
                            
                            # Check HTML for Wasm SRI
                            try:
                                async with session.get(self.base_url, timeout=aiohttp.ClientTimeout(total=10)) as html_resp:
                                    if html_resp.status == 200:
                                        html = await html_resp.text()
                                        
                                        wasm_tags = re.findall(
                                            r'<script[^>]*type\s*=\s*["\']module["\'][^>]*>',
                                            html, re.IGNORECASE
                                        )
                                        
                                        for tag in wasm_tags:
                                            if '.wasm' in tag and 'integrity' not in tag.lower():
                                                findings.append({
                                                    "title": f"WebAssembly Module Without SRI",
                                                    "severity": "HIGH",
                                                    "detail": f"A WebAssembly module is loaded without Subresource Integrity verification.",
                                                    "explanation": (
                                                        "You are vulnerable because WebAssembly modules execute with near-native performance and have broad system access. "
                                                        "Without SRI, a tampered .wasm file could execute arbitrary code with elevated privileges."
                                                    )
                                                })

                            except Exception:
                                pass

                            if not has_wasm_etag:
                                findings.append({
                                    "title": f"WebAssembly File Without ETag at '{endpoint}'",
                                    "severity": "MEDIUM",
                                    "detail": "The .wasm file lacks an ETag header for integrity validation.",
                                    "explanation": (
                                        "You are vulnerable because WebAssembly binaries without integrity headers cannot be validated for tampering. "
                                        "Given the power and trust model of Wasm, this is a significant concern."
                                    )
                                })

                except Exception:
                    continue

            # 11d. Summary findings based on what was found
            if not js_files_found and not css_files_found:
                findings.append({
                    "title": "No Client-Side Assets Detected at Standard Paths",
                    "severity": "info",
                    "detail": "The scanner did not find JavaScript or CSS files at commonly used paths.",
                    "explanation": (
                        "This may be inconclusive if your application uses non-standard asset paths, a CDN, or server-side rendering. "
                        "Consider verifying that asset integrity controls are in place through other means."
                    )
                })

            # 11e. Check for long-term caching without versioning (integrity risk)
            for js_file in js_files_found:
                try:
                    full_url = f"{self.base_url}{js_file['endpoint']}"
                    async with session.get(full_url, timeout=aiohttp.ClientTimeout(total=10)) as resp:
                        cache_control = resp.headers.get('Cache-Control', '')
                        
                        # Detect long-term caching (max-age >= 31536000 = 1 year)
                        max_age_match = re.search(r'max-age\s*=\s*(\d+)', cache_control)
                        
                        if max_age_match:
                            max_age = int(max_age_match.group(1))
                            
                            # Check if the filename contains a hash fingerprint
                            has_fingerprint = bool(re.search(
                                r'[a-f0-9]{8,}', js_file['endpoint']
                            ))

                            if max_age >= 31536000 and not has_fingerprint:
                                findings.append({
                                    "title": f"Long-Term Cached JavaScript Without Content Hash at '{js_file['endpoint']}'",
                                    "severity": "HIGH",
                                    "detail": f"The file is cached for {max_age} seconds ({max_age/31536000:.1f} years) but its filename does not include a content hash.",
                                    "explanation": (
                                        "You are vulnerable because long-term caching without content-hash fingerprinting means that if the file is updated on the server, "
                                        "users will continue receiving the old cached version indefinitely. Worse, an attacker who modifies the file could serve tampered content "
                                        "that browsers trust due to aggressive caching."
                                    )
                                })

                            elif max_age >= 31536000 and has_fingerprint:
                                findings.append({
                                    "title": f"Properly Fingerprinted Long-Term Cache at '{js_file['endpoint']}'",
                                    "severity": "info",
                                    "detail": f"The file uses content-hash fingerprinting with long-term caching (max-age={max_age}).",
                                    "explanation": (
                                        "This is a positive finding. Content-hash filenames combined with aggressive caching provide strong integrity guarantees — "
                                        "any change to the file produces a new URL, invalidating old caches automatically."
                                    )
                                })

                        # Check for stale cache patterns (no-cache vs no-store)
                        if 'no-store' in cache_control.lower() and js_file.get('has_etag'):
                            findings.append({
                                "title": f"Redundant ETag with no-store Cache at '{js_file['endpoint']}'",
                                "severity": "info",
                                "detail": "The resource uses both 'no-store' caching and an ETag header.",
                                "explanation": (
                                    "While not a vulnerability, this is noted for completeness. The ETag provides no benefit when the browser never caches the resource."
                                )
                            })

                except Exception:
                    continue

            # 11f. Check CSS files similarly for caching integrity issues
            for css_file in css_files_found:
                try:
                    full_url = f"{self.base_url}{css_file['endpoint']}"
                    async with session.get(full_url, timeout=aiohttp.ClientTimeout(total=10)) as resp:
                        cache_control = resp.headers.get('Cache-Control', '')
                        
                        max_age_match = re.search(r'max-age\s*=\s*(\d+)', cache_control)
                        
                        if max_age_match:
                            max_age = int(max_age_match.group(1))
                            
                            has_fingerprint = bool(re.search(
                                r'[a-f0-9]{8,}', css_file['endpoint']
                            ))

                            if max_age >= 31536000 and not has_fingerprint:
                                findings.append({
                                    "title": f"Long-Term Cached CSS Without Content Hash at '{css_file['endpoint']}'",
                                    "severity": "MEDIUM",
                                    "detail": f"The stylesheet is cached for {max_age} seconds but lacks a content-hash fingerprint.",
                                    "explanation": (
                                        "You are vulnerable because tampered or stale stylesheets can alter the visual presentation of your application, "
                                        "enabling UI redressing and phishing attacks."
                                    )
                                })

                except Exception:
                    continue

        return findings

    # ────────────────────────────────────────────────
    #  Sub-Test 12: Data Integrity In Transit
    #  Evaluates transport-layer integrity protections including
    #  TLS configuration, certificate validity, protocol downgrade
    #  resistance, and encrypted data exchange mechanisms.
    # ────────────────────────────────────────────────
    async def _check_data_integrity_in_transit(self) -> List[Dict]:
        findings = []

        async with aiohttp.ClientSession() as session:
            # 12a. Check if the base URL uses HTTPS
            parsed_scheme = ''
            try:
                from urllib.parse import urlparse
                parsed = urlparse(self.base_url)
                parsed_scheme = parsed.scheme
            except Exception:
                pass

            if parsed_scheme == 'http':
                # Check if server redirects to HTTPS
                https_url = self.base_url.replace('http://', 'https://', 1)
                
                try:
                    async with session.get(https_url, timeout=aiohttp.ClientTimeout(total=10), allow_redirects=False) as resp:
                        https_works = resp.status in [200, 301, 302]

                        if not https_works:
                            findings.append({
                                "title": "Application Served Over Plain HTTP Without HTTPS Alternative",
                                "severity": "CRITICAL",
                                "detail": f"The application at '{self.base_url}' is served over unencrypted HTTP and the HTTPS variant ({https_url}) did not respond.",
                                "explanation": (
                                    "You are critically vulnerable because all data in transit — including credentials, session tokens, and application content — "
                                    "is transmitted without encryption. Attackers on the network path can read, modify, or inject arbitrary data into every exchange. "
                                    "This is the most fundamental integrity failure."
                                )
                            })
                        else:
                            findings.append({
                                "title": "HTTP Primary with HTTPS Available",
                                "severity": "MEDIUM",
                                "detail": f"The application responds on both HTTP ({self.base_url}) and HTTPS ({https_url}). HTTP should redirect to HTTPS.",
                                "explanation": (
                                    "You are vulnerable because serving content over plain HTTP allows downgrade attacks. Even if HTTPS is available, users who access "
                                    "the HTTP URL expose their data in transit. The server should enforce HTTPS via 301 redirects or HSTS."
                                )
                            })

                except Exception:
                    findings.append({
                        "title": "Unable to Verify HTTPS Availability",
                        "severity": "MEDIUM",
                        "detail": f"The application is served over HTTP but the scanner could not verify if HTTPS ({https_url}) is available.",
                        "explanation": (
                            "You are potentially vulnerable. The inability to confirm HTTPS availability suggests either a misconfigured server or network issue."
                        )
                    })

            # 12b. Check HSTS enforcement for integrity in transit
            try:
                async with session.get(self.base_url, timeout=aiohttp.ClientTimeout(total=10)) as resp:
                    hsts = resp.headers.get('Strict-Transport-Security', '')

                    if parsed_scheme == 'https' and not hsts:
                        findings.append({
                            "title": "HTTPS Without HSTS — Downgrade Attack Possible",
                            "severity": "HIGH",
                            "detail": "The server responds over HTTPS but does not send the Strict-Transport-Security header.",
                            "explanation": (
                                "You are vulnerable because without HSTS, browsers will not remember to use HTTPS on subsequent visits. An attacker performing a "
                                "man-in-the-middle attack can strip the HTTPS upgrade during the initial connection, exposing all data in transit."
                            )
                        })

                    elif hsts:
                        # Parse HSTS directives
                        max_age_match = re.search(r'max-age\s*=\s*(\d+)', hsts)
                        includes_subdomains = 'includesubdomains' in hsts.lower()
                        preload = 'preload' in hsts.lower()

                        if max_age_match:
                            max_age = int(max_age_match.group(1))

                            # HSTS max-age recommendations
                            if max_age < 31536000:
                                findings.append({
                                    "title": f"HSTS Max-Age Below Recommended Minimum",
                                    "severity": "MEDIUM",
                                    "detail": f"HSTS max-age is {max_age} seconds ({max_age/86400:.0f} days). OWASP recommends at least 31536000 (1 year).",
                                    "explanation": (
                                        "You are vulnerable because a shorter HSTS max-age means browsers forget the HTTPS policy sooner, creating windows of exposure "
                                        "where downgrade attacks can compromise data integrity in transit."
                                    )
                                })

                            if not includes_subdomains:
                                findings.append({
                                    "title": "HSTS Without includeSubDomains Directive",
                                    "severity": "LOW",
                                    "detail": "The HSTS header does not include the 'includeSubDomains' directive.",
                                    "explanation": (
                                        "You are partially vulnerable because subdomains of your application will not inherit the HSTS policy. Each subdomain must "
                                        "independently send its own HSTS header, increasing the risk of inconsistent transport-layer integrity."
                                    )
                                })

                            if not preload:
                                findings.append({
                                    "title": "HSTS Without Preload Directive",
                                    "severity": "info",
                                    "detail": "The HSTS header does not include the 'preload' directive.",
                                    "explanation": (
                                        "While not a direct vulnerability, submitting your domain to the HSTS preload list ensures HTTPS is enforced even on the very first visit. "
                                        "Consider adding 'preload' and submitting to hstspreload.org."
                                    )
                                })

            except Exception:
                pass

            # 12c. Check for TLS-specific integrity headers
            try:
                async with session.get(self.base_url, timeout=aiohttp.ClientTimeout(total=10)) as resp:
                    # Check for Public-Key-Pins (deprecated but still relevant)
                    hpkp = resp.headers.get('Public-Key-Pins') or resp.headers.get('PublicKeyPins')

                    if hpkp:
                        findings.append({
                            "title": "HTTP Public Key Pinning (HPKP) Detected",
                            "severity": "info",
                            "detail": f"The server includes HPKP headers: {hpkp[:100]}...",
                            "explanation": (
                                "This is a positive finding. While HPKP has been deprecated in favor of Certificate Transparency, its presence indicates "
                                "the operator is actively concerned with certificate integrity."
                            )
                        })

                    # Check for Expect-CT (Certificate Transparency)
                    expect_ct = resp.headers.get('Expect-CT')

                    if expect_ct:
                        findings.append({
                            "title": "Certificate Transparency Enforcement Detected",
                            "severity": "info",
                            "detail": f"The server includes Expect-CT header: {expect_ct[:100]}...",
                            "explanation": (
                                "This is a positive finding. Certificate Transparency ensures that TLS certificates are publicly logged, making unauthorized "
                                "or misissued certificates detectable."
                            )
                        })

                    # Check for X-XSS-Protection as supplementary integrity control
                    x_xss = resp.headers.get('X-XSS-Protection', '')
                    
                    if not x_xss or x_xss == '0':
                        findings.append({
                            "title": "Missing or Disabled X-XSS-Protection Header",
                            "severity": "LOW",
                            "detail": f"The X-XSS-Protection header is {'absent' if not x_xss else 'disabled (set to 0)'}.",
                            "explanation": (
                                "You are vulnerable because while modern browsers rely on CSP for XSS protection, the X-XSS-Protection header provides an additional "
                                "layer of defense in older browsers. Combined with missing CSP, this weakens content integrity assurance."
                            )
                        })

            except Exception:
                pass

            # 12d. Check API endpoints for transport-layer integrity consistency
            api_endpoints = ["/api/data", "/api/user", "/api/auth", 
                           "/graphql", "/rest/api"]

            http_api_endpoints = []
            
            for endpoint in api_endpoints:
                try:
                    full_url = f"{self.base_url}{endpoint}"
                    
                    # If base is HTTPS, check if API also uses HTTPS
                    if parsed_scheme == 'https':
                        async with session.get(full_url, timeout=aiohttp.ClientTimeout(total=10)) as resp:
                            if resp.status in [200, 401, 403]:
                                # Check for mixed content warnings or HTTP redirects
                                location = resp.headers.get('Location', '')
                                
                                if location and location.startswith('http://'):
                                    http_api_endpoints.append({
                                        "endpoint": endpoint,
                                        "redirects_to": location
                                    })

                except Exception:
                    continue

            if http_api_endpoints:
                findings.append({
                    "title": f"API Endpoints Redirect to Insecure HTTP ({len(http_api_endpoints)} endpoint(s))",
                    "severity": "HIGH",
                    "detail": f"These API endpoints redirect to plain HTTP: {', '.join(e['endpoint'] for e in http_api_endpoints)}.",
                    "explanation": (
                        "You are vulnerable because API responses redirected to HTTP lose their transport-layer integrity protection. "
                        "All data exchanged over these endpoints — including authentication tokens and sensitive payloads — can be intercepted or modified."
                    )
                })

            # 12e. Check for secure cookie flags (integrity of session data in transit)
            try:
                async with session.get(self.base_url, timeout=aiohttp.ClientTimeout(total=10)) as resp:
                    set_cookies = resp.headers.get_all('Set-Cookie') or []

                    insecure_cookies = []
                    
                    for cookie in set_cookies:
                        cookie_name = cookie.split(';')[0].split('=')[0] if '=' in cookie else 'unknown'
                        
                        has_secure = 'secure' in cookie.lower()
                        has_httponly = 'httponly' in cookie.lower()
                        has_samesite = 'samesite' in cookie.lower()

                        if not has_secure:
                            insecure_cookies.append({
                                "name": cookie_name,
                                "missing_flags": []
                            })
                            
                            entry = insecure_cookies[-1]
                            
                            if not has_secure:
                                entry["missing_flags"].append("Secure")
                            if not has_httponly:
                                entry["missing_flags"].append("HttpOnly")
                            if not has_samesite:
                                entry["missing_flags"].append("SameSite")

                    # Report insecure cookie findings
                    if insecure_cookies:
                        for cookie_entry in insecure_cookies:
                            missing = ', '.join(cookie_entry['missing_flags'])
                            
                            severity = "HIGH" if 'Secure' in cookie_entry['missing_flags'] else "MEDIUM"
                            
                            findings.append({
                                "title": f"Insecure Cookie Flags on '{cookie_entry['name']}'",
                                "severity": severity,
                                "detail": f"The cookie '{cookie_entry['name']}' is missing the following flags: {missing}.",
                                "explanation": (
                                    "You are vulnerable because cookies without proper security flags expose session and application data to tampering. "
                                    "The 'Secure' flag ensures cookies are only sent over HTTPS, protecting them from interception. "
                                    "The 'HttpOnly' flag prevents JavaScript access, reducing XSS-based cookie theft. "
                                    "The 'SameSite' attribute protects against CSRF attacks that could modify session state."
                                )
                            })

                    # Check for cookie integrity — are cookies signed or encrypted?
                    for cookie in set_cookies:
                        cookie_name = cookie.split(';')[0].split('=')[0] if '=' in cookie else ''
                        
                        # Look for indicators of signed/encrypted cookies
                        signed_patterns = [
                            r'\.__Secure-',    # Google-style secure prefix
                            r'\.__Host-',      # Strict host-bound cookies
                            r'signature.*=',   # Explicit signature parameter
                            r'_ga_',           # Analytics (informational)
                        ]

                        for pattern in signed_patterns:
                            if re.search(pattern, cookie_name, re.IGNORECASE):
                                if '__Secure-' in cookie_name or '__Host-' in cookie_name:
                                    findings.append({
                                        "title": f"Cookie Prefix Security on '{cookie_name}'",
                                        "severity": "info",
                                        "detail": f"The cookie uses the {'__Secure' if '__Secure-' in cookie_name else '__Host-'} prefix, enforcing stricter security attributes.",
                                        "explanation": (
                                            "This is a positive finding. The __Secure- prefix requires the Secure flag, and __Host- additionally requires "
                                            "Path=/ and no Domain attribute, providing stronger guarantees for session integrity."
                                        )
                                    })
                                break

            except Exception:
                pass

            # 12f. Check WebSocket endpoints for transport integrity
            ws_endpoints = ["/ws", "/websocket", "/api/ws", "/socket"]
            
            for endpoint in ws_endpoints:
                try:
                    full_url = f"{self.base_url}{endpoint}"
                    
                    # Convert http->ws, https->wss
                    ws_scheme = 'wss' if parsed_scheme == 'https' else 'ws'
                    ws_url = full_url.replace(self.base_url.split('://')[0], ws_scheme)

                    # We can't do a full WebSocket handshake with aiohttp easily,
                    # so we check the HTTP upgrade response headers instead
                    async with session.get(
                        full_url, 
                        timeout=aiohttp.ClientTimeout(total=10),
                        headers={'Upgrade': 'websocket', 'Connection': 'Upgrade'}
                    ) as resp:
                        if resp.status in [101, 426]:  # Switching Protocols or Upgrade Required
                            findings.append({
                                "title": f"WebSocket Endpoint Detected at '{endpoint}'",
                                "severity": "info",
                                "detail": f"A WebSocket endpoint is available. Scheme used: {ws_scheme}://",
                                "explanation": (
                                    f"WebSocket connections should use {'WSS' if parsed_scheme == 'https' else 'WS'} to ensure transport-layer integrity. "
                                    f"The detected scheme is {'secure' if ws_scheme == 'wss' else 'NOT secure — consider upgrading to WSS'}."
                                )
                            })

                        elif resp.status == 200:
                            # Endpoint responds but doesn't do WebSocket upgrade — may be a health check
                            pass

                except Exception:
                    continue

            # 12g. Check for integrity of cross-origin resource sharing (CORS) configuration
            try:
                async with session.get(self.base_url, timeout=aiohttp.ClientTimeout(total=10)) as resp:
                    cors_origin = resp.headers.get('Access-Control-Allow-Origin', '')
                    cors_methods = resp.headers.get('Access-Control-Allow-Methods', '')
                    cors_headers = resp.headers.get('Access-Control-Allow-Headers', '')

                    if cors_origin and cors_origin != '*':
                        # Validate that CORS doesn't allow overly broad origins
                        origins_list = [o.strip() for o in cors_origin.split(',')]
                        
                        for origin in origins_list:
                            # Check if origin uses HTTPS
                            if origin.startswith('http://') and not origin == 'http://localhost':
                                findings.append({
                                    "title": f"CORS Allows Insecure Origin: {origin}",
                                    "severity": "MEDIUM",
                                    "detail": f"The CORS policy allows the non-HTTPS origin '{origin}'.",
                                    "explanation": (
                                        "You are vulnerable because allowing HTTP origins in CORS means cross-origin requests from those domains "
                                        "are not protected by transport-layer encryption, weakening data integrity guarantees."
                                    )
                                })

                    if cors_methods and '*' in cors_methods:
                        findings.append({
                            "title": "Wildcard CORS Methods Allowed",
                            "severity": "LOW",
                            "detail": "Access-Control-Allow-Methods is set to '*', permitting all HTTP methods.",
                            "explanation": (
                                "You are potentially vulnerable because allowing all HTTP methods via CORS increases the attack surface. "
                                "Only necessary methods (GET, POST, etc.) should be permitted."
                            )
                        })

            except Exception:
                pass

        return findings

    # ────────────────────────────────────────────────
    #  Risk Level Calculator
    #  Determines overall risk based on severity distribution
    #  across all collected findings.
    # ────────────────────────────────────────────────
    def _calculate_risk(self, findings: List[Dict]) -> str:
        """
        Calculate the aggregate risk level from all findings.
        
        Priority order: CRITICAL > HIGH > MEDIUM > LOW > INFO
        
        Returns one of: 'CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'INFO'
        """
        if not findings:
            return "INFO"

        severity_counts = {
            "critical": 0,
            "high": 0,
            "medium": 0,
            "low": 0,
            "info": 0
        }

        for finding in findings:
            sev = finding.get("severity", "info").lower()
            if sev in severity_counts:
                severity_counts[sev] += 1

        # Decision logic — weighted toward higher severities
        total_findings = len(findings)
        
        if severity_counts["critical"] > 0:
            return "CRITICAL"

        if severity_counts["high"] >= 3:
            return "HIGH"

        if severity_counts["high"] >= 1 and severity_counts["medium"] >= 2:
            return "HIGH"

        if severity_counts["high"] >= 1:
            return "MEDIUM"

        if severity_counts["medium"] >= 3:
            return "MEDIUM"

        if severity_counts["medium"] >= 1:
            return "LOW"

        # Only LOW and INFO findings
        return "INFO"