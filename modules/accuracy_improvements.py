#!/usr/bin/env python3
"""
Accuracy Improvements Modules
Contains classes for advanced vulnerability detection using specialized heuristics and pattern matching.
"""

import logging
import re
import json
import requests
from pathlib import Path
from typing import Dict, List, Any, Optional, Tuple

logger = logging.getLogger(__name__)

# ─────────────────────────────────────────────────────────────────────────────
# IMPROVEMENT #3: Plugin Version Scanner + NVD CVE Lookup
# ─────────────────────────────────────────────────────────────────────────────

class PluginVersionScanner:
    """
    Extracts plugin slug + version from readme.txt / main plugin file header
    and queries the NVD CVE API for known vulnerabilities for that exact version.
    
    Catches already-documented CVEs instantly, with near-zero false positives.
    """

    # NVD CVE API v2 base URL
    _NVD_API = "https://services.nvd.nist.gov/rest/json/cves/2.0"

    # Cache: {(slug, version): [cve_list]}
    _nvd_cache: dict = {}

    def _extract_version(self, plugin_path: Path) -> Tuple[str, str]:
        """Returns (slug, version) by reading readme.txt or the main plugin header."""
        slug = plugin_path.name  # folder name == slug

        # 1. readme.txt "Stable tag:" line
        readme = plugin_path / 'readme.txt'
        if readme.exists():
            for line in readme.read_text(errors='ignore').splitlines():
                m = re.match(r'Stable\s+tag\s*:\s*(.+)', line, re.IGNORECASE)
                if m:
                    return slug, m.group(1).strip()

        # 2. Main plugin PHP file "Version:" header comment
        for php_file in plugin_path.glob('*.php'):
            try:
                header = php_file.read_text(errors='ignore')[:4096]
                m = re.search(r'^\s*\*?\s*Version\s*:\s*(.+)$', header, re.IGNORECASE | re.MULTILINE)
                if m:
                    return slug, m.group(1).strip()
            except (OSError, UnicodeDecodeError):
                continue

        return slug, ''

    def _query_nvd(self, slug: str, version: str) -> List[Dict]:
        """Query NVD CVE API for a plugin slug + version."""
        cache_key = (slug, version)
        if cache_key in self._nvd_cache:
            return self._nvd_cache[cache_key]

        try:
            # NVD keyword search: plugin slug in CPE/description
            params = {
                'keywordSearch': f'wordpress {slug}',
                'resultsPerPage': 20,
            }
            resp = requests.get(self._NVD_API, params=params, timeout=10)
            if not resp.ok:
                self._nvd_cache[cache_key] = []
                return []

            data = resp.json()
            cves = []
            for item in data.get('vulnerabilities', []):
                cve = item.get('cve', {})
                cve_id = cve.get('id', '')
                descriptions = cve.get('descriptions', [])
                desc = next((d['value'] for d in descriptions if d.get('lang') == 'en'), '')

                # Check if this version is in the affected range
                affected = False
                for config in cve.get('configurations', []):
                    for node in config.get('nodes', []):
                        for match in node.get('cpeMatch', []):
                            cpe = match.get('criteria', '')
                            if slug.lower().replace('-', '_') in cpe.lower():
                                ver_end = match.get('versionEndIncluding') or match.get('versionEndExcluding', '')
                                if not ver_end or self._version_lte(version, ver_end):
                                    affected = True
                                    break

                if affected:
                    metrics = cve.get('metrics', {})
                    cvss_data = (
                        metrics.get('cvssMetricV31', [{}])[0].get('cvssData', {}) or
                        metrics.get('cvssMetricV30', [{}])[0].get('cvssData', {}) or
                        metrics.get('cvssMetricV2', [{}])[0].get('cvssData', {})
                    )
                    cvss_score = cvss_data.get('baseScore', 0.0)
                    severity = cvss_data.get('baseSeverity', 'UNKNOWN')
                    cves.append({
                        'cve_id': cve_id,
                        'description': desc[:300],
                        'cvss_score': cvss_score,
                        'severity': severity,
                    })

            self._nvd_cache[cache_key] = cves
            return cves

        except Exception as e:
            logger.debug(f"[NVD] Query failed for {slug}@{version}: {e}")
            self._nvd_cache[cache_key] = []
            return []

    @staticmethod
    def _version_lte(v1: str, v2: str) -> bool:
        """Returns True if v1 <= v2 using simple numeric tuple comparison."""
        def _parts(v):
            return [int(x) for x in re.findall(r'\d+', v)]
        try:
            return _parts(v1) <= _parts(v2)
        except Exception:
            return True  # Assume affected if comparison fails

    def scan(self, plugin_path: Path) -> List[Dict[str, Any]]:
        """Scan plugin for known NVD CVEs matching its slug+version."""
        findings = []
        slug, version = self._extract_version(plugin_path)

        if not version:
            logger.debug(f"[NVD] Could not determine version for {slug}")
            return findings

        logger.info(f"[NVD] Checking {slug} v{version} against NVD CVE database...")
        cves = self._query_nvd(slug, version)

        for cve in cves:
            findings.append({
                'type': f"Known CVE: {cve['cve_id']}",
                'plugin': slug,
                'plugin_version': version,
                'file': str(plugin_path / 'readme.txt'),
                'line': 0,
                'code': cve['description'],
                'severity': cve['severity'],
                'cvss_score': cve['cvss_score'],
                'confidence': 'HIGH',
                'is_cve_candidate': True,
                'is_known_cve': True,
                'cve_id': cve['cve_id'],
                'description': f"Plugin {slug} v{version} matches {cve['cve_id']}: {cve['description']}",
                'recommendation': f"Update {slug} to a version patched after {cve['cve_id']}.",
            })

        if findings:
            logger.warning(f"[NVD] {slug} v{version}: {len(findings)} known CVE(s) found!")
        return findings



# Directories to always skip during file scanning
_SKIP_DIRS = {'vendor', 'node_modules', '.git', 'test', 'tests', 'example', 'examples', 'demo'}

def _php_files(plugin_path: Path):
    """Yield PHP files from a plugin path, skipping vendor/test dirs."""
    for php_file in plugin_path.rglob("*.php"):
        parts = set(php_file.parts)
        if parts & _SKIP_DIRS:
            continue
        yield php_file

def _find_line_number(content: str, pattern: str) -> int:
    """Find the line number of the first match of pattern in content."""
    try:
        match = re.search(pattern, content, re.IGNORECASE)
        if match:
            return content[:match.start()].count('\n') + 1
    except re.error:
        pass
    return 0


class MultiLinePatternMatcher:
    """
    Detects vulnerabilities that span multiple lines.
    These patterns can't be caught by single-line ripgrep scans.
    """

    # Pattern pairs: (auth_guard_missing_pattern, dangerous_op_pattern, vuln_type, severity)
    _PATTERNS = [
        # AJAX handler without nonce OR capability check
        (
            r'add_action\s*\(\s*["\']wp_ajax_nopriv_\w+["\']',
            r'\$_POST\[|\$_GET\[|\$_REQUEST\[',
            'AJAX - Unauthenticated Action with User Input',
            'HIGH'
        ),
        # wp_set_current_user or wp_set_auth_cookie without prior auth check
        (
            r'wp_set_current_user\s*\(|wp_set_auth_cookie\s*\(',
            r'current_user_can',   # This is what's MISSING — we detect when it's absent
            'Auth - Manual Session Set Without Capability Check',
            'CRITICAL'
        ),
        # Nonce verification after using POST data
        (
            r'wp_verify_nonce\s*\(.*\)',
            r'\$_POST\[|\$_GET\[',
            'CSRF - Nonce Checked After Data Used',
            'HIGH'
        ),
    ]

    def scan_multiline(self, plugin_path: Path) -> List[Dict[str, Any]]:
        """Scan plugin for multi-line vulnerability patterns."""
        findings = []

        for php_file in _php_files(plugin_path):
            try:
                content = php_file.read_text(errors='ignore')

                # Pattern 1: AJAX nopriv handler that reads user input without a nonce check
                if re.search(r'add_action\s*\(\s*["\']wp_ajax_nopriv_\w+["\']', content):
                    # Check if the associated callback verifies a nonce
                    if not re.search(r'wp_verify_nonce|check_ajax_referer|check_admin_referer', content):
                        if re.search(r'\$_POST\[|\$_GET\[|\$_REQUEST\[', content):
                            line = _find_line_number(content, r'add_action\s*\(\s*["\']wp_ajax_nopriv_')
                            findings.append({
                                'type': 'AJAX - Unauthenticated Action Without Nonce Verification',
                                'file': str(php_file),
                                'line': line,
                                'code': '',
                                'severity': 'HIGH',
                                'confidence': 'HIGH',
                                'description': (
                                    'File registers a nopriv AJAX handler that accepts user input '
                                    'but has no nonce verification. May be vulnerable to CSRF.'
                                )
                            })

                # Pattern 2: update_option/update_user_meta inside a public AJAX handler
                if (re.search(r'add_action\s*\(\s*["\']wp_ajax_(nopriv_)?\w+["\']', content)
                        and re.search(r'update_option\s*\(|update_user_meta\s*\(|update_post_meta\s*\(', content)):
                    # Only flag if there's no nonce AND no capability check
                    has_nonce = bool(re.search(r'wp_verify_nonce|check_ajax_referer|check_admin_referer', content))
                    has_cap = bool(re.search(r'current_user_can\s*\(', content))
                    if not has_nonce or not has_cap:
                        line = _find_line_number(content, r'update_option\s*\(|update_user_meta\s*\(')
                        missing = []
                        if not has_nonce:
                            missing.append('nonce check')
                        if not has_cap:
                            missing.append('capability check')
                        findings.append({
                            'type': 'Privileged Operation Missing Authorization',
                            'file': str(php_file),
                            'line': line,
                            'code': '',
                            'severity': 'HIGH',
                            'confidence': 'MEDIUM',
                            'description': (
                                f"AJAX action performs privileged operation (update_option/meta) "
                                f"without: {', '.join(missing)}."
                            )
                        })

                # Pattern 3: eval() or preg_replace with /e modifier
                if re.search(r'\beval\s*\(', content) and not re.search(r'current_user_can\s*\(.*administrator', content):
                    line = _find_line_number(content, r'\beval\s*\(')
                    findings.append({
                        'type': 'RCE - eval() Without Admin Guard',
                        'file': str(php_file),
                        'line': line,
                        'code': '',
                        'severity': 'CRITICAL',
                        'confidence': 'MEDIUM',
                        'description': 'File uses eval() without a visible administrator capability check.'
                    })

            except (OSError, UnicodeDecodeError, PermissionError) as e:
                logger.debug(f"[MultiLine] Could not read {php_file}: {e}")
            except Exception as e:
                logger.warning(f"[MultiLine] Unexpected error scanning {php_file}: {e}")

        return findings


class APIEndpointDiscovery:
    """
    Specialized discovery for AJAX and REST API endpoints.
    Checks for missing authorization on discovered endpoints.
    """

    def discover_ajax_endpoints(self, plugin_path: Path) -> List[Dict[str, Any]]:
        """Discover AJAX endpoints and assess their authorization."""
        endpoints = []

        for php_file in _php_files(plugin_path):
            try:
                content = php_file.read_text(errors='ignore')

                # Find all AJAX action registrations
                for match in re.finditer(
                    r'add_action\s*\(\s*["\']wp_ajax_(nopriv_)?(\w+)["\']',
                    content, re.IGNORECASE
                ):
                    is_public = match.group(1) == 'nopriv_'
                    action_name = match.group(2)
                    line = content[:match.start()].count('\n') + 1

                    # Check the surrounding file for auth indicators
                    has_nonce = bool(re.search(r'wp_verify_nonce|check_ajax_referer|check_admin_referer', content))
                    has_cap = bool(re.search(r'current_user_can\s*\(', content))

                    if is_public and not has_nonce:
                        risk = 'CRITICAL'
                    elif is_public and not has_cap:
                        risk = 'HIGH'
                    elif not has_nonce:
                        risk = 'MEDIUM'
                    else:
                        risk = 'LOW'

                    endpoints.append({
                        'action': action_name,
                        'file': str(php_file),
                        'line': line,
                        'authenticated': not is_public,
                        'has_nonce_check': has_nonce,
                        'has_capability_check': has_cap,
                        'risk_level': risk,
                        'public': is_public,
                    })

            except (OSError, UnicodeDecodeError, PermissionError) as e:
                logger.debug(f"[APIDiscovery] Could not read {php_file}: {e}")
            except Exception as e:
                logger.warning(f"[APIDiscovery] Unexpected error scanning {php_file}: {e}")

        return endpoints

    def discover_rest_endpoints(self, plugin_path: Path) -> List[Dict[str, Any]]:
        """Discover REST API endpoints and emit vulnerability findings for unsafe ones.
        
        IMPROVEMENT #7: Returns proper finding dicts (not just endpoint metadata) so
        these flow through the standard aggregator/prioritizer/LLM pipeline.
        Sets is_public=True on unauthenticated routes to trigger the prioritizer's
        unauthenticated CVSS boost (Improvement #2).
        """
        findings = []

        for php_file in _php_files(plugin_path):
            try:
                content = php_file.read_text(errors='ignore')

                for match in re.finditer(
                    r'register_rest_route\s*\(\s*["\']([^"\']+)["\']\s*,\s*["\']([^"\']+)["\']',
                    content, re.IGNORECASE
                ):
                    namespace = match.group(1)
                    route = match.group(2)
                    line = content[:match.start()].count('\n') + 1
                    full_route = f"/{namespace}/{route}".replace('//', '/')
                    route_block = content[match.start():match.start() + 800]

                    has_false_perm = bool(re.search(
                        r'["\']permission_callback["\']\s*=>\s*(?:false|\'__return_true\'|"__return_true")',
                        route_block, re.IGNORECASE
                    ))
                    has_proper_perm = bool(re.search(
                        r'["\']permission_callback["\']\s*=>\s*(?:function|["\']?\w+(?:::|->)\w+)',
                        route_block, re.IGNORECASE
                    ))

                    if has_false_perm:
                        severity = 'CRITICAL'
                        vuln_type = 'REST API - Unauthenticated Access (permission_callback=false)'
                        desc = (f'REST route {full_route} explicitly sets permission_callback to false '
                                'or __return_true, allowing any unauthenticated user full access.')
                        is_public = True
                    elif not has_proper_perm:
                        severity = 'HIGH'
                        vuln_type = 'REST API - Missing Permission Callback'
                        desc = (f'REST route {full_route} has no permission_callback defined. '
                                'WordPress defaults to open access (no auth required) since WP 5.5.')
                        is_public = True
                    else:
                        continue  # Properly protected — skip

                    findings.append({
                        'type': vuln_type,
                        'file': str(php_file),
                        'line': line,
                        'code': route_block[:200],
                        'severity': severity,
                        'confidence': 'HIGH',
                        'description': desc,
                        'is_public': is_public,  # triggers +1.0 CVSS boost in prioritizer
                        'rest_route': full_route,
                        'permission_callback': 'false/__return_true' if has_false_perm else 'none',
                        'tool': 'rest_api_audit',
                    })

            except (OSError, UnicodeDecodeError, PermissionError) as e:
                logger.debug(f"[APIDiscovery] Could not read {php_file}: {e}")
            except Exception as e:
                logger.warning(f"[APIDiscovery] Unexpected error scanning {php_file}: {e}")

        return findings


class SecondOrderVulnerabilityDetector:
    """
    Detects second-order vulnerabilities (Stored XSS, Blind SQLi).
    IMPROVEMENT #10: Added cross-file second-order SQLi detection — stored then
    retrieved patterns across write/read file pairs within the same plugin.
    """

    def detect_stored_xss(self, plugin_path: Path) -> List[Dict[str, Any]]:
        findings = []
        for php_file in _php_files(plugin_path):
            try:
                content = php_file.read_text(errors='ignore')
                lines = content.splitlines()
                for i, line in enumerate(lines, 1):
                    if re.search(r'\becho\b', line) and re.search(r'\bget_option\b', line):
                        if not re.search(r'\besc_html\b|\besc_attr\b|\besc_url\b|\bwp_kses\b', line):
                            findings.append({
                                'type': 'Stored XSS (Potential)',
                                'file': str(php_file),
                                'line': i,
                                'code': line.strip(),
                                'read_function': 'get_option',
                                'severity': 'MEDIUM',
                                'exploitation': 'Attacker stores malicious script in option value, which is echoed without escaping.'
                            })
                    if re.search(r'\becho\b', line) and re.search(r'\bget_post_meta\b|\bget_user_meta\b|\bget_term_meta\b', line):
                        if not re.search(r'\besc_html\b|\besc_attr\b|\besc_url\b|\bwp_kses\b|\bintval\b|\babsint\b', line):
                            findings.append({
                                'type': 'Stored XSS (Meta Value)',
                                'file': str(php_file),
                                'line': i,
                                'code': line.strip(),
                                'read_function': 'get_meta',
                                'severity': 'HIGH',
                                'exploitation': 'Attacker stores malicious data in post/user meta which is echoed without escaping.'
                            })
            except (OSError, UnicodeDecodeError, PermissionError) as e:
                logger.debug(f"[SecondOrderVuln] Could not read {php_file}: {e}")
            except Exception as e:
                logger.warning(f"[SecondOrderVuln] Unexpected error scanning {php_file}: {e}")
        return findings

    def detect_blind_sqli(self, plugin_path: Path) -> List[Dict[str, Any]]:
        """Detect potential blind SQL injection via wpdb calls without prepare()."""
        findings = []
        wpdb_methods = r'\$wpdb\s*->\s*(?:query|get_results|get_var|get_row|get_col)\s*\('
        user_input = r'\$_(?:GET|POST|REQUEST|COOKIE)\[|sanitize_text_field|intval|absint'

        for php_file in _php_files(plugin_path):
            try:
                content = php_file.read_text(errors='ignore')
                if not re.search(wpdb_methods, content):
                    continue

                has_user_input = bool(re.search(r'\$_(?:GET|POST|REQUEST|COOKIE)\[', content))
                has_prepare = bool(re.search(r'\$wpdb\s*->\s*prepare\s*\(', content))

                if has_user_input and not has_prepare:
                    line = _find_line_number(content, wpdb_methods)
                    findings.append({
                        'type': 'SQL Injection - wpdb Without prepare()',
                        'file': str(php_file),
                        'line': line,
                        'code': '',
                        'severity': 'HIGH',
                        'confidence': 'MEDIUM',
                        'exploitation': (
                            'File uses wpdb query methods with user input present but no '
                            '$wpdb->prepare() call found. May be vulnerable to SQL injection.'
                        )
                    })

            except (OSError, UnicodeDecodeError, PermissionError) as e:
                logger.debug(f"[BlindSQLi] Could not read {php_file}: {e}")
            except Exception as e:
                logger.warning(f"[BlindSQLi] Unexpected error scanning {php_file}: {e}")
        return findings

    def detect_second_order_sqli(self, plugin_path: Path) -> List[Dict[str, Any]]:
        """IMPROVEMENT #10: Detect second-order SQL injection across write/read file pairs.
        
        Second-order SQLi: attacker stores input via update_option/add_option (often
        with sanitize_text_field, which only strips tags — NOT SQLi-safe), then the data
        is later retrieved with get_option and used raw in a wpdb query without prepare().
        
        This is a cross-file analysis: we look for files that WRITE (store phase) and
        files that READ + USE IN QUERY (execute phase) with the same option/meta key.
        """
        findings = []

        # Phase 1: Collect all write sites (update_option, update_user_meta, etc.)
        write_sites = []  # [(option_key_pattern, file, line)]
        for php_file in _php_files(plugin_path):
            try:
                content = php_file.read_text(errors='ignore')
                # Match: update_option('some_key', user_input)
                for m in re.finditer(
                    r'(?:update|add)_option\s*\(\s*["\']([^"\']+)["\']\s*,\s*(?:\$_(?:GET|POST|REQUEST)|sanitize_)',
                    content, re.IGNORECASE
                ):
                    opt_key = m.group(1)
                    line = content[:m.start()].count('\n') + 1
                    write_sites.append((opt_key, str(php_file), line))

                # Match: update_post_meta(..., 'key', user_input)
                for m in re.finditer(
                    r'(?:update|add)_(?:post|user|term)_meta\s*\([^,]+,\s*["\']([^"\']+)["\']\s*,\s*(?:\$_(?:GET|POST|REQUEST)|sanitize_)',
                    content, re.IGNORECASE
                ):
                    meta_key = m.group(1)
                    line = content[:m.start()].count('\n') + 1
                    write_sites.append((meta_key, str(php_file), line))

            except (OSError, UnicodeDecodeError, PermissionError):
                pass

        if not write_sites:
            return findings

        # Phase 2: Find files that READ those same keys and use them in wpdb queries
        wpdb_methods = r'\$wpdb\s*->\s*(?:query|get_results|get_var|get_row|get_col)\s*\('
        for php_file in _php_files(plugin_path):
            try:
                content = php_file.read_text(errors='ignore')
                if not re.search(wpdb_methods, content):
                    continue
                if re.search(r'\$wpdb\s*->\s*prepare\s*\(', content):
                    continue  # prepare() present — protected

                for opt_key, write_file, write_line in write_sites:
                    # Check if this file reads the same option/meta key
                    if re.search(
                        rf'(?:get_option|get_post_meta|get_user_meta|get_term_meta)\s*\([^)]*["\']' + re.escape(opt_key) + r'["\']',
                        content, re.IGNORECASE
                    ):
                        read_line = _find_line_number(content, wpdb_methods)
                        findings.append({
                            'type': 'Second-Order SQL Injection',
                            'file': str(php_file),
                            'line': read_line,
                            'code': '',
                            'severity': 'HIGH',
                            'confidence': 'MEDIUM',
                            'second_order': True,
                            'write_file': write_file,
                            'write_line': write_line,
                            'meta_key': opt_key,
                            'description': (
                                f'Second-order SQLi: Option/meta key \'{opt_key}\' is stored from '
                                f'user input in {write_file}:{write_line} (possibly sanitized with '
                                f'sanitize_text_field, which is NOT SQL-safe), then read in this file '
                                f'and used in a wpdb query without prepare().'
                            ),
                            'exploitation': (
                                f'1. Submit payload via the write endpoint (file: {write_file}). '
                                f'2. Trigger the read query in this file. '
                                f'3. Payload executes in the SQL context.'
                            )
                        })
                        break  # one finding per read-file per key is enough

            except (OSError, UnicodeDecodeError, PermissionError) as e:
                logger.debug(f"[SecondOrderSQLi] Could not read {php_file}: {e}")
            except Exception as e:
                logger.warning(f"[SecondOrderSQLi] Unexpected error scanning {php_file}: {e}")

        return findings


class LogicFlawDetector:
    """
    Detects logic flaws like authentication bypass, race conditions, and price manipulation.
    """

    def detect_race_conditions(self, plugin_path: Path) -> List[Dict[str, Any]]:
        """Detect TOCTOU (time-of-check/time-of-use) race condition patterns."""
        findings = []
        # Pattern: file_exists() check followed by file write in same file
        toctou_patterns = [
            (r'file_exists\s*\(', r'file_put_contents\s*\(|move_uploaded_file\s*\(|fwrite\s*\(|rename\s*\('),
            (r'is_readable\s*\(|is_writable\s*\(', r'file_get_contents\s*\(|fopen\s*\('),
        ]

        for php_file in _php_files(plugin_path):
            try:
                content = php_file.read_text(errors='ignore')
                for check_pattern, write_pattern in toctou_patterns:
                    if re.search(check_pattern, content) and re.search(write_pattern, content):
                        line = _find_line_number(content, check_pattern)
                        findings.append({
                            'type': 'Race Condition (TOCTOU)',
                            'file': str(php_file),
                            'line': line,
                            'severity': 'MEDIUM',
                            'confidence': 'LOW',
                            'description': (
                                'File performs a time-of-check/time-of-use (TOCTOU) pattern: '
                                'checks file state before operating on it. An attacker with '
                                'concurrent access can swap the file between the check and use.'
                            ),
                            'exploitation': 'Requires concurrent access to the filesystem.'
                        })
                        break  # One finding per file is sufficient
            except (OSError, UnicodeDecodeError, PermissionError) as e:
                logger.debug(f"[RaceCondition] Could not read {php_file}: {e}")
            except Exception as e:
                logger.warning(f"[RaceCondition] Unexpected error scanning {php_file}: {e}")
        return findings

    def detect_authentication_bypass(self, plugin_path: Path) -> List[Dict[str, Any]]:
        findings = []
        for php_file in _php_files(plugin_path):
            try:
                content = php_file.read_text(errors='ignore')
                # is_admin() check without capability check is insufficient for AJAX
                if 'is_admin()' in content and 'current_user_can' not in content:
                    # Only flag if this file also registers AJAX hooks
                    if re.search(r'add_action\s*\(\s*["\']wp_ajax', content):
                        line = _find_line_number(content, r'\bis_admin\s*\(')
                        findings.append({
                            'type': 'Authentication Bypass (is_admin)',
                            'file': str(php_file),
                            'line': line,
                            'severity': 'HIGH',
                            'description': (
                                'Relies on is_admin() for AJAX auth without checking user capabilities. '
                                'is_admin() only checks the current URL, not user role.'
                            ),
                            'exploitation': 'Send request to admin-ajax.php — is_admin() returns true there for any user.'
                        })
            except (OSError, UnicodeDecodeError, PermissionError) as e:
                logger.debug(f"[LogicFlaw] Could not read {php_file}: {e}")
            except Exception as e:
                logger.warning(f"[LogicFlaw] Unexpected error scanning {php_file}: {e}")
        return findings

    def detect_price_manipulation(self, plugin_path: Path) -> List[Dict[str, Any]]:
        """Detect potential price/cart manipulation vulnerabilities in e-commerce plugins."""
        findings = []
        # WooCommerce price manipulation patterns
        price_patterns = [
            r'wc_add_to_cart_message.*\$_(GET|POST|REQUEST)',
            r'\$_(?:GET|POST|REQUEST)\[.*(?:price|amount|total|quantity|qty)',  # user-controlled price fields
            r'WC\(\)\s*->\s*cart\s*->\s*add_to_cart.*\$_(?:GET|POST|REQUEST)',
        ]

        for php_file in _php_files(plugin_path):
            try:
                content = php_file.read_text(errors='ignore')
                content_lower = content.lower()
                # Only scan files that look like they deal with pricing/cart
                if not any(kw in content_lower for kw in ['price', 'cart', 'order', 'checkout', 'woocommerce', 'wc_']):
                    continue

                for pattern in price_patterns:
                    if re.search(pattern, content, re.IGNORECASE):
                        line = _find_line_number(content, pattern)
                        findings.append({
                            'type': 'Price Manipulation (Potential)',
                            'file': str(php_file),
                            'line': line,
                            'severity': 'CRITICAL',
                            'confidence': 'LOW',
                            'description': (
                                'Plugin appears to read price/quantity/cart values from user input. '
                                'An attacker may be able to manipulate order totals.'
                            ),
                            'exploitation': 'Modify price/amount parameters in the HTTP request to checkout.'
                        })
                        break

            except (OSError, UnicodeDecodeError, PermissionError) as e:
                logger.debug(f"[PriceManip] Could not read {php_file}: {e}")
            except Exception as e:
                logger.warning(f"[PriceManip] Unexpected error scanning {php_file}: {e}")
        return findings


class CryptographicWeaknessDetector:
    """
    Detects weak cryptography.
    """
    def detect_weak_hashing(self, plugin_path: Path) -> List[Dict[str, Any]]:
        findings = []
        # Check for MD5/SHA1 used in a security context (password or token)
        weak_hash_ctx = r'\b(?:md5|sha1)\s*\([^)]*(?:password|pass|token|secret|nonce|key)'
        for php_file in _php_files(plugin_path):
            try:
                content = php_file.read_text(errors='ignore')
                for match in re.finditer(weak_hash_ctx, content, re.IGNORECASE):
                    line = content[:match.start()].count('\n') + 1
                    findings.append({
                        'type': 'Weak Hashing (Security Context)',
                        'file': str(php_file),
                        'line': line,
                        'code': match.group(0)[:120],
                        'severity': 'HIGH',
                        'weakness': 'MD5/SHA1 used for password/token/secret',
                        'recommendation': 'Use password_hash() for passwords; use hash(\'sha256\', ...) or wp_hash() for tokens.'
                    })
            except (OSError, UnicodeDecodeError, PermissionError) as e:
                logger.debug(f"[CryptoWeakness] Could not read {php_file}: {e}")
            except Exception as e:
                logger.warning(f"[CryptoWeakness] Unexpected error scanning {php_file}: {e}")
        return findings

    def detect_weak_random(self, plugin_path: Path) -> List[Dict[str, Any]]:
        findings = []
        # Only flag rand/mt_rand when used in token/nonce generation context
        weak_rand_ctx = r'\b(?:rand|mt_rand)\s*\([^)]*\)[^;]*(?:token|nonce|key|secret|salt|hash)'
        for php_file in _php_files(plugin_path):
            try:
                content = php_file.read_text(errors='ignore')
                for match in re.finditer(weak_rand_ctx, content, re.IGNORECASE):
                    line = content[:match.start()].count('\n') + 1
                    findings.append({
                        'type': 'Weak Randomness (Security Context)',
                        'file': str(php_file),
                        'line': line,
                        'code': match.group(0)[:120],
                        'severity': 'MEDIUM',
                        'weakness': 'rand()/mt_rand() used for token/nonce generation',
                        'recommendation': 'Use random_int() or wp_generate_password() instead.'
                    })
            except (OSError, UnicodeDecodeError, PermissionError) as e:
                logger.debug(f"[CryptoWeakness] Could not read {php_file}: {e}")
            except Exception as e:
                logger.warning(f"[CryptoWeakness] Unexpected error scanning {php_file}: {e}")
        return findings

    def detect_hardcoded_secrets(self, plugin_path: Path) -> List[Dict[str, Any]]:
        findings = []
        secret_patterns = [
            (r"""['"]api_key['"]\s*=>\s*['"][a-zA-Z0-9]{20,}['"]""", 'API Key'),
            (r"""['"]secret['"]\s*=>\s*['"][a-zA-Z0-9]{20,}['"]""", 'Secret Key'),
            (r"""define\s*\(\s*['"][^'"]*(?:KEY|SECRET|TOKEN|PASSWORD)[^'"]*['"]\s*,\s*['"][a-zA-Z0-9+/=]{16,}['"]\s*\)""", 'Hardcoded Constant'),
            (r"""(?:api_key|api_secret|access_token|auth_token|client_secret)\s*=\s*['"][a-zA-Z0-9+/=]{16,}['"]""", 'Hardcoded Variable'),
        ]
        for php_file in _php_files(plugin_path):
            try:
                content = php_file.read_text(errors='ignore')
                for pattern, secret_type in secret_patterns:
                    for match in re.finditer(pattern, content, re.IGNORECASE):
                        line = content[:match.start()].count('\n') + 1
                        findings.append({
                            'type': 'Hardcoded Secret',
                            'file': str(php_file),
                            'line': line,
                            'code': match.group(0)[:80] + '...',
                            'severity': 'HIGH',
                            'secret_type': secret_type,
                            'recommendation': 'Store secrets in environment variables, wp_options with restricted access, or a secrets manager.'
                        })
            except (OSError, UnicodeDecodeError, PermissionError) as e:
                logger.debug(f"[CryptoWeakness] Could not read {php_file}: {e}")
            except Exception as e:
                logger.warning(f"[CryptoWeakness] Unexpected error scanning {php_file}: {e}")
        return findings


class VulnerableDependencyScanner:
    """
    Scans for vulnerable dependencies in composer.json and package.json.
    Fix 12: Uses OSV API for comprehensive checks beyond 2 hardcoded packages.
    """

    # Fallback known-vulnerable packages when OSV API is unavailable
    _KNOWN_VULNS = {
        'composer': {
            'guzzlehttp/guzzle': [('< 7.0.0', 'MEDIUM', 'Multiple CVEs — upgrade to Guzzle 7+', 'GHSA-w248-ffj2-4v5q')],
            'phpmailer/phpmailer': [('< 6.5.0', 'CRITICAL', 'Remote code execution via email injection', 'CVE-2020-36326')],
            'monolog/monolog': [('< 2.2.0', 'HIGH', 'Deserialization vulnerability in log handlers', 'CVE-2021-41616')],
            'symfony/http-foundation': [('< 5.4.20', 'HIGH', 'Open redirect vulnerability', 'CVE-2022-24894')],
            'twig/twig': [('< 3.4.3', 'HIGH', 'Server-side template injection', 'CVE-2022-39261')],
        },
        'npm': {
            'jquery': [('< 3.0.0', 'MEDIUM', 'XSS via jQuery.htmlPrefilter', 'CVE-2020-11022')],
            'lodash': [('< 4.17.21', 'HIGH', 'Prototype pollution', 'CVE-2021-23337')],
            'axios': [('< 0.21.1', 'HIGH', 'SSRF via redirect', 'CVE-2020-28168')],
            'moment': [('< 2.29.4', 'HIGH', 'Path traversal in locale handling', 'CVE-2022-24785')],
            'highlight.js': [('< 10.4.1', 'MEDIUM', 'ReDoS vulnerability', 'CVE-2021-23341')],
        }
    }

    # BUG-FIX-16: Class-level OSV response cache keyed by (package, version, ecosystem).
    # Without this cache every package in every plugin triggers a fresh HTTP POST to
    # api.osv.dev. With 50 plugins × 10 deps each, that was 500+ requests per scan session.
    # Results are identical for the same (pkg, version, ecosystem) tuple, so caching is safe.
    _osv_cache: dict = {}

    def _query_osv(self, package: str, version: str, ecosystem: str) -> List[Dict]:
        """Query OSV.dev API for known vulnerabilities in a package version.
        
        BUG-FIX-16: Results are cached per (package, version, ecosystem) so
        the same package appearing in multiple plugins only makes one HTTP request.
        """
        cache_key = (package, version, ecosystem)
        if cache_key in self._osv_cache:
            return self._osv_cache[cache_key]
        try:
            clean_version = re.sub(r'[^0-9.]', '', version)[:20]
            if not clean_version:
                self._osv_cache[cache_key] = []
                return []
            resp = requests.post(
                'https://api.osv.dev/v1/query',
                json={'package': {'name': package, 'ecosystem': ecosystem}, 'version': clean_version},
                timeout=5
            )
            if resp.ok:
                result = resp.json().get('vulns', [])
                self._osv_cache[cache_key] = result
                return result
        except Exception as e:
            logger.debug(f"[VulnDependency] OSV query failed for {package}@{version}: {e}")
        self._osv_cache[cache_key] = []
        return []

    def scan_composer_dependencies(self, plugin_path: Path) -> List[Dict[str, Any]]:
        findings = []
        composer_json = plugin_path / 'composer.json'
        if not composer_json.exists():
            return findings
        try:
            data = json.loads(composer_json.read_text(errors='ignore'))
            require = {**data.get('require', {}), **data.get('require-dev', {})}

            for pkg, version in require.items():
                if pkg.startswith('php') or pkg.startswith('ext-'):
                    continue

                # Try OSV API first
                osv_vulns = self._query_osv(pkg, version, 'Packagist')
                for vuln in osv_vulns:
                    sev = vuln.get('database_specific', {}).get('severity', 'MEDIUM').upper()
                    findings.append({
                        'type': 'Vulnerable Dependency (Composer)',
                        'file': 'composer.json',
                        'line': 0,
                        'package': pkg,
                        'version': version,
                        'severity': sev if sev in ('CRITICAL', 'HIGH', 'MEDIUM', 'LOW') else 'MEDIUM',
                        'vulnerability': vuln.get('id', 'Unknown'),
                        'recommendation': f"Update {pkg} to a patched version. See: https://osv.dev/vulnerability/{vuln.get('id', '')}"
                    })

                # Fallback to local known-vulns if OSV returned nothing
                if not osv_vulns and pkg in self._KNOWN_VULNS['composer']:
                    for ver_constraint, severity, description, cve in self._KNOWN_VULNS['composer'][pkg]:
                        findings.append({
                            'type': 'Vulnerable Dependency (Composer)',
                            'file': 'composer.json',
                            'line': 0,
                            'package': pkg,
                            'version': version,
                            'severity': severity,
                            'vulnerability': description,
                            'cve': cve,
                            'recommendation': f"Update {pkg} (current: {version}, constraint: {ver_constraint})"
                        })

        except (OSError, json.JSONDecodeError, UnicodeDecodeError) as e:
            logger.debug(f"[VulnDependency] Could not parse composer.json: {e}")
        except Exception as e:
            logger.warning(f"[VulnDependency] Unexpected error scanning composer.json: {e}")
        return findings

    def scan_javascript_libraries(self, plugin_path: Path) -> List[Dict[str, Any]]:
        findings = []
        package_json = plugin_path / 'package.json'
        if not package_json.exists():
            # Also look for bower.json
            package_json = plugin_path / 'bower.json'
            if not package_json.exists():
                return findings

        try:
            data = json.loads(package_json.read_text(errors='ignore'))
            deps = {**data.get('dependencies', {}), **data.get('devDependencies', {})}

            for pkg, version in deps.items():
                # Try OSV API
                osv_vulns = self._query_osv(pkg, version, 'npm')
                for vuln in osv_vulns:
                    sev = vuln.get('database_specific', {}).get('severity', 'MEDIUM').upper()
                    findings.append({
                        'type': 'Vulnerable Dependency (npm)',
                        'file': package_json.name,
                        'line': 0,
                        'package': pkg,
                        'version': version,
                        'severity': sev if sev in ('CRITICAL', 'HIGH', 'MEDIUM', 'LOW') else 'MEDIUM',
                        'vulnerability': vuln.get('id', 'Unknown'),
                        'recommendation': f"Update {pkg}. See: https://osv.dev/vulnerability/{vuln.get('id', '')}"
                    })

                # Fallback to local known-vulns
                if not osv_vulns and pkg in self._KNOWN_VULNS['npm']:
                    for ver_constraint, severity, description, cve in self._KNOWN_VULNS['npm'][pkg]:
                        findings.append({
                            'type': 'Vulnerable Dependency (npm)',
                            'file': package_json.name,
                            'line': 0,
                            'package': pkg,
                            'version': version,
                            'severity': severity,
                            'vulnerability': description,
                            'cve': cve,
                            'recommendation': f"Update {pkg} (current: {version}, constraint: {ver_constraint})"
                        })

        except (OSError, json.JSONDecodeError, UnicodeDecodeError) as e:
            logger.debug(f"[VulnDependency] Could not parse {package_json.name}: {e}")
        except Exception as e:
            logger.warning(f"[VulnDependency] Unexpected error scanning {package_json.name}: {e}")
        return findings


class DebugCodeDetector:
    """
    Detects leftover debug code.
    """
    def detect_debug_code(self, plugin_path: Path) -> List[Dict[str, Any]]:
        findings = []
        # Map pattern to finding type
        debug_items = [
            (r'\bvar_dump\s*\(',     'Debug Code - var_dump()',             'MEDIUM'),
            (r'\bprint_r\s*\(',      'Debug Code - print_r()',              'LOW'),
            (r'\bdebug_backtrace\s*\(', 'Debug Code - debug_backtrace()',   'MEDIUM'),
            (r'\bphpinfo\s*\(\s*\)', 'Info Disclosure - phpinfo()',         'HIGH'),
            (r'error_reporting\s*\(\s*E_ALL', 'Debug Config - E_ALL',       'LOW'),
            (r"define\s*\(\s*['\"]WP_DEBUG['\"]\s*,\s*true", 'Debug Config - WP_DEBUG=true', 'LOW'),
        ]
        for php_file in _php_files(plugin_path):
            try:
                content = php_file.read_text(errors='ignore')
                for pattern, vuln_type, severity in debug_items:
                    match = re.search(pattern, content)
                    if match:
                        line = content[:match.start()].count('\n') + 1
                        findings.append({
                            'type': vuln_type,
                            'file': str(php_file),
                            'line': line,
                            'code': match.group(0),
                            'severity': severity,
                            'description': 'Leftover debug code found. Information disclosure risk.',
                            'recommendation': 'Remove debug code before production.'
                        })
            except (OSError, UnicodeDecodeError, PermissionError) as e:
                logger.debug(f"[DebugCode] Could not read {php_file}: {e}")
            except Exception as e:
                logger.warning(f"[DebugCode] Unexpected error scanning {php_file}: {e}")
        return findings


class PrivilegeEscalationDetector:
    """
    Detects privilege escalation vulnerabilities.
    """
    def detect_priv_escalation(self, plugin_path: Path) -> List[Dict[str, Any]]:
        findings = []
        priv_patterns = [
            (r'\bwp_set_current_user\s*\(', 'Privilege Escalation - wp_set_current_user', 'CRITICAL'),
            (r'\bwp_set_auth_cookie\s*\(', 'Privilege Escalation - wp_set_auth_cookie', 'CRITICAL'),
            (r'\bgrant_super_admin\s*\(', 'Privilege Escalation - grant_super_admin', 'CRITICAL'),
            (r'\bwp_update_user\s*\([^)]*["\']role["\']\s*=>', 'Privilege Escalation - Role Change', 'CRITICAL'),
            (r'\bupdate_user_meta\s*\([^,]+,\s*["\']wp_capabilities["\']', 'Privilege Escalation - Direct Capability Write', 'CRITICAL'),
        ]
        for php_file in _php_files(plugin_path):
            try:
                content = php_file.read_text(errors='ignore')
                # Only flag if no proper capability check is nearby
                has_cap_check = bool(re.search(r'current_user_can\s*\(\s*["\'](?:administrator|manage_options|edit_users)', content))

                for pattern, vuln_type, severity in priv_patterns:
                    match = re.search(pattern, content, re.IGNORECASE)
                    if match:
                        if not has_cap_check:
                            line = content[:match.start()].count('\n') + 1
                            findings.append({
                                'type': vuln_type,
                                'file': str(php_file),
                                'line': line,
                                'code': match.group(0)[:100],
                                'severity': severity,
                                'description': f'{vuln_type} detected without a visible capability check.',
                                'exploitation': 'Attacker may be able to escalate privileges to administrator.'
                            })
            except (OSError, UnicodeDecodeError, PermissionError) as e:
                logger.debug(f"[PrivEscalation] Could not read {php_file}: {e}")
            except Exception as e:
                logger.warning(f"[PrivEscalation] Unexpected error scanning {php_file}: {e}")
        return findings


class DataFlowTracker:
    """
    Tracks user-controlled data flow from sources (superglobals) to sinks (dangerous functions).
    Provides a lightweight single-file taint analysis without a full AST.
    """

    # Taint sources: user-controlled superglobals
    SOURCES = [r'\$_GET\b', r'\$_POST\b', r'\$_REQUEST\b', r'\$_COOKIE\b', r'\$_SERVER\b', r'\$_FILES\b']

    # Taint sinks: dangerous functions where tainted data would be a vulnerability
    SINKS = {
        'XSS':   [r'\becho\b', r'\bprint\b', r'\bprintf\b', r'\bdie\b', r'\bexit\b'],
        'SQLi':  [r'\$wpdb\s*->', r'\bmysqli?_query\b', r'\$pdo\s*->', r'\bpg_query\b'],
        'RCE':   [r'\beval\b', r'\bexec\b', r'\bshell_exec\b', r'\bsystem\b', r'\bpassthru\b', r'\bproc_open\b'],
        'LFI':   [r'\binclude\b', r'\brequire\b', r'\binclude_once\b', r'\brequire_once\b', r'\bfile_get_contents\b'],
    }

    def trace_taint(self, php_file: Path) -> List[Dict[str, Any]]:
        """
        Identify lines that both read user input and pass it to a dangerous sink.
        This is a simplified single-line taint check; multi-hop requires AST.
        """
        findings = []
        try:
            content = php_file.read_text(errors='ignore')
            lines = content.splitlines()
            for i, line in enumerate(lines, 1):
                stripped = line.strip()
                # Skip comments
                if stripped.startswith('//') or stripped.startswith('#') or stripped.startswith('*'):
                    continue

                has_source = any(re.search(src, line) for src in self.SOURCES)
                if not has_source:
                    continue

                for vuln_type, sink_patterns in self.SINKS.items():
                    for sink_pattern in sink_patterns:
                        if re.search(sink_pattern, line, re.IGNORECASE):
                            findings.append({
                                'type': f'Taint Flow - {vuln_type}',
                                'file': str(php_file),
                                'line': i,
                                'code': stripped[:200],
                                'severity': 'HIGH' if vuln_type in ('SQLi', 'RCE', 'LFI') else 'MEDIUM',
                                'confidence': 'MEDIUM',
                                'tainted_variable': 'user-superglobal',
                                'description': f'User-controlled input flows to {vuln_type} sink on same line.'
                            })
                            break  # One sink per line is enough
        except (OSError, UnicodeDecodeError, PermissionError) as e:
            logger.debug(f"[DataFlowTracker] Could not read {php_file}: {e}")
        except Exception as e:
            logger.warning(f"[DataFlowTracker] Unexpected error in {php_file}: {e}")
        return findings

    def analyze_plugin(self, plugin_path: Path) -> List[Dict[str, Any]]:
        """Run taint analysis across all PHP files in a plugin."""
        all_findings = []
        for php_file in _php_files(plugin_path):
            all_findings.extend(self.trace_taint(php_file))
        return all_findings


class ContextAnalyzer:
    """
    Analyzes authorization context around potentially vulnerable code.
    Helps reduce false positives by detecting when proper auth controls exist
    in the surrounding function scope.
    """

    # Authorization patterns that indicate proper access control
    AUTH_PATTERNS = {
        'nonce': [r'wp_verify_nonce\s*\(', r'check_ajax_referer\s*\(', r'check_admin_referer\s*\('],
        'capability': [r'current_user_can\s*\('],
        'admin_only': [r'is_super_admin\s*\('],
    }

    def get_auth_context(self, file_path: str, line_number: int, window: int = 50) -> Dict[str, Any]:
        """
        Check if a vulnerable line has auth controls within `window` lines above it.
        Returns a dict detailing which controls (if any) are present.
        """
        result = {'has_nonce': False, 'has_capability': False, 'has_admin_check': False,
                  'controls_found': []}
        try:
            with open(file_path, 'r', errors='ignore') as f:
                lines = f.readlines()

            start = max(0, line_number - window - 1)
            end = min(len(lines), line_number + 10)
            window_text = ''.join(lines[start:end])

            for pattern in self.AUTH_PATTERNS.get('nonce', []):
                if re.search(pattern, window_text):
                    result['has_nonce'] = True
                    result['controls_found'].append('nonce')
                    break

            for pattern in self.AUTH_PATTERNS.get('capability', []):
                if re.search(pattern, window_text):
                    result['has_capability'] = True
                    result['controls_found'].append('capability_check')
                    break

            for pattern in self.AUTH_PATTERNS.get('admin_only', []):
                if re.search(pattern, window_text):
                    result['has_admin_check'] = True
                    result['controls_found'].append('super_admin_check')
                    break

        except (OSError, IOError) as e:
            logger.debug(f"[ContextAnalyzer] Could not read {file_path}: {e}")
        return result

    def is_protected(self, file_path: str, line_number: int, vuln_type: str = '') -> bool:
        """
        Returns True if the code at `line_number` appears to have both nonce AND
        capability verification in its context window. Used to pre-filter findings
        before sending to LLM.
        """
        ctx = self.get_auth_context(file_path, line_number)
        if vuln_type.lower() in ('csrf', 'xss from form'):
            return ctx['has_nonce']
        return ctx['has_nonce'] and ctx['has_capability']
