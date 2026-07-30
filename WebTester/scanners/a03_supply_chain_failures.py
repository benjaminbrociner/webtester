"""
A03:2025 - Software Supply Chain Failures Scanner
==================================================
Performs exhaustive checks for supply chain vulnerabilities including:
- Outdated or vulnerable client-side dependencies (JS/CSS libraries)
- Missing Subresource Integrity (SRI) on third-party scripts/styles
- Excessive reliance on unverified third-party domains
- Absence of a Software Bill of Materials (SBOM)
- Framework/Generator version disclosure

Author: Principal Cybersecurity Expert
"""

import asyncio
import aiohttp
import re
from bs4 import BeautifulSoup
from typing import List, Dict, Any


class A03SoftwareSupplyChainFailuresScanner:
    """Detailed scanner for OWASP A03:2025 Software Supply Chain Failures."""

    def __init__(self, target: str):
        self.target = target.strip()
        # Normalize base URL
        if not self.target.startswith(('http://', 'https://')):
            self.base_url = f"http://{self.target}"
        else:
            self.base_url = self.target

    async def run_scan(self) -> Dict[str, Any]:
        """Execute all A03 sub-tests and aggregate findings."""
        findings = []
        
        # Run all detailed checks concurrently for speed + depth
        tasks = [
            self._check_dependency_versions(),
            self._check_subresource_integrity(),
            self._check_third_party_domains(),
            self._check_sbom_availability(),
            self._check_framework_disclosure()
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
                    "explanation": "The scanner encountered an unexpected condition while testing supply chain security."
                })

        # Determine overall risk level based on findings
        risk_level = self._calculate_risk(findings)
        
        return {
            "category": "A03",
            "title": "Software Supply Chain Failures",
            "findings": findings,
            "summary": f"Completed A03 scan. Found {len(findings)} potential supply chain issue(s).",
            "risk_level": risk_level
        }

    # ────────────────────────────────────────────────
    #  Helper: Fetch HTML Content
    # ────────────────────────────────────────────────
    async def _fetch_html(self) -> str:
        """Fetch the main page HTML content."""
        async with aiohttp.ClientSession() as session:
            try:
                async with session.get(self.base_url, timeout=aiohttp.ClientTimeout(total=15)) as resp:
                    return await resp.text()
            except Exception:
                return ""

    # ────────────────────────────────────────────────
    #  Sub-Test 1: Dependency Version Analysis
    # ────────────────────────────────────────────────
    async def _check_dependency_versions(self) -> List[Dict]:
        findings = []
        html = await self._fetch_html()
        if not html: return findings

        soup = BeautifulSoup(html, 'html.parser')
        
        # Look for scripts and styles with version numbers in the filename
        # Pattern: name-1.2.3.js or name?v=1.2.3
        version_pattern = re.compile(r'(\d+\.\d+\.\d+)')
        
        detected_libs = []
        for tag in soup.find_all(['script', 'link']):
            src = tag.get('src') or tag.get('href')
            if not src: continue
            
            match = version_pattern.search(src)
            if match:
                lib_name = src.split('/')[-1].split('?')[0]
                detected_libs.append((lib_name, match.group(1)))

        # Check for known vulnerable/outdated patterns (Example checks)
        for name, ver in detected_libs:
            # Example: jQuery < 3.5 has known vulnerabilities
            if 'jquery' in name.lower() and ver.startswith('1.') or ver.startswith('2.'):
                findings.append({
                    "title": f"Outdated Library Detected: {name}",
                    "severity": "HIGH",
                    "detail": f"Found version {ver}. This major version is significantly outdated.",
                    "explanation": (
                        "You are vulnerable because older versions of client-side libraries often contain known security flaws. "
                        "Attackers can exploit these known vulnerabilities to execute Cross-Site Scripting (XSS) or other attacks."
                    )
                })

        return findings

    # ────────────────────────────────────────────────
    #  Sub-Test 2: Subresource Integrity (SRI) Check
    # ────────────────────────────────────────────────
    async def _check_subresource_integrity(self) -> List[Dict]:
        findings = []
        html = await self._fetch_html()
        if not html: return findings

        soup = BeautifulSoup(html, 'html.parser')
        
        # Identify the base domain to distinguish local vs external resources
        from urllib.parse import urlparse
        base_domain = urlparse(self.base_url).netloc
        
        missing_sri_count = 0
        total_external = 0
        
        for tag in soup.find_all(['script', 'link']):
            src = tag.get('src') or tag.get('href')
            if not src: continue
            
            # Check if it's an external resource (different domain)
            try:
                res_domain = urlparse(src).netloc
                if res_domain and res_domain != base_domain:
                    total_external += 1
                    # SRI requires 'integrity' attribute AND usually 'crossorigin'
                    if not tag.get('integrity'):
                        missing_sri_count += 1
            except Exception:
                pass

        if total_external > 0 and missing_sri_count > 0:
            findings.append({
                "title": f"Missing Subresource Integrity (SRI) on {missing_sri_count} External Resources",
                "severity": "HIGH",
                "detail": f"Out of {total_external} external scripts/styles, {missing_sri_count} lack SRI hashes.",
                "explanation": (
                    "You are vulnerable because without SRI hashes, the browser cannot verify that the third-party code hasn't been tampered with. "
                    "If a CDN or third-party provider is compromised, an attacker could inject malicious JavaScript into your page."
                )
            })

        return findings

    # ────────────────────────────────────────────────
    #  Sub-Test 3: Third-Party Domain Analysis
    # ────────────────────────────────────────────────
    async def _check_third_party_domains(self) -> List[Dict]:
        findings = []
        html = await self._fetch_html()
        if not html: return findings

        soup = BeautifulSoup(html, 'html.parser')
        from urllib.parse import urlparse
        
        base_domain = urlparse(self.base_url).netloc
        third_party_domains = set()
        
        # Scan all tags with src or href attributes
        for tag in soup.find_all(['script', 'link', 'img', 'iframe']):
            src = tag.get('src') or tag.get('href')
            if not src: continue
            
            try:
                res_domain = urlparse(src).netloc
                # If it has a domain and it's NOT the base domain, it's third-party
                if res_domain and res_domain != base_domain and not res_domain.startswith('.'):
                    third_party_domains.add(res_domain)
            except Exception:
                pass

        # Having too many third parties increases supply chain risk significantly
        if len(third_party_domains) > 5:
            findings.append({
                "title": f"High Third-Party Dependency Count ({len(third_party_domains)} domains)",
                "severity": "MEDIUM",
                "detail": f"The page loads resources from {len(third_party_domains)} distinct third-party domains.",
                "explanation": (
                    "You are vulnerable because each third-party domain represents an additional attack surface. "
                    "A compromise in any single one of these external providers could impact your application's security and availability."
                )
            })

        return findings

    # ────────────────────────────────────────────────
    #  Sub-Test 4: SBOM Availability Check
    # ────────────────────────────────────────────────
    async def _check_sbom_availability(self) -> List[Dict]:
        findings = []
        sbom_paths = ["/sbom", "/sbom.json", "/cyclonedx", "/spdx"]

        async with aiohttp.ClientSession() as session:
            for path in sbom_paths:
                try:
                    url = f"{self.base_url}{path}"
                    async with session.get(url, timeout=aiohttp.ClientTimeout(total=5)) as resp:
                        if resp.status == 200:
                            # If we found one, we can stop checking others to avoid duplicate findings
                            return [] 
                except Exception:
                    pass

        # If we get here, no SBOM was found
        findings.append({
            "title": "No Software Bill of Materials (SBOM) Found",
            "severity": "MEDIUM",
            "detail": "Standard SBOM endpoints returned 404 or were inaccessible.",
            "explanation": (
                "You are vulnerable because lacking an accessible SBOM makes it difficult to track dependencies and quickly identify components affected by new vulnerabilities (like Log4Shell). "
                "An SBOM provides transparency into the software supply chain."
            )
        })

        return findings

    # ────────────────────────────────────────────────
    #  Sub-Test 5: Framework/Generator Disclosure
    # ────────────────────────────────────────────────
    async def _check_framework_disclosure(self) -> List[Dict]:
        findings = []
        html = await self._fetch_html()
        if not html: return findings

        soup = BeautifulSoup(html, 'html.parser')
        
        # Check for <meta name="generator" content="...">
        generator_tag = soup.find('meta', attrs={'name': 'generator'})
        if generator_tag and generator_tag.get('content'):
            content = generator_tag['content']
            findings.append({
                "title": f"Framework/Generator Version Exposed: {content}",
                "severity": "LOW",
                "detail": f"The meta tag reveals the site is built with '{content}'.",
                "explanation": (
                    "You are vulnerable because disclosing your CMS or framework version helps attackers identify specific supply chain vulnerabilities associated with that exact version."
                )
            })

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