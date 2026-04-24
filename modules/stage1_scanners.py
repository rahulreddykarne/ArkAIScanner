#!/usr/bin/env python3
"""
Stage 1: Fast Lightweight Scanning
Tools: ripgrep + Semgrep
Performs initial pattern matching and static analysis
"""

import subprocess
import json
import sys
import os
import re
import time
from pathlib import Path
from typing import List, Dict, Any, Optional
from concurrent.futures import ThreadPoolExecutor, as_completed, TimeoutError as FuturesTimeoutError
import logging
import traceback

# Note: Async event loop setup removed - not needed for synchronous subprocess calls
# Previous code caused race conditions with ThreadPoolExecutor cleanup

try:
    from modules.vulnerability_patterns import get_filtered_patterns, VULNERABILITY_PATTERNS
    from modules.semgrep_rules import generate_semgrep_rules
except ImportError:
    from .vulnerability_patterns import get_filtered_patterns, VULNERABILITY_PATTERNS
    from .semgrep_rules import generate_semgrep_rules

from .logger_utils import log_execution_time, log_exception

logger = logging.getLogger(__name__)


class Stage1Scanner:
    """Fast scanning with ripgrep and Semgrep"""
    
    def __init__(self, config: Dict[str, Any]):
        self.config = config
        self.max_workers = max(1, config.get('scan', {}).get('stage1', {}).get('max_workers', 8))
        self.timeout = config.get('scan', {}).get('stage1', {}).get('timeout_per_plugin', 300)
        self.output_dir = Path(config.get('scan', {}).get('output_directory', './output'))
        
        # INTEGRATE-003 FIX: Restore ripgrep availability check (was accidentally removed)
        import shutil
        self.ripgrep_available = shutil.which('rg') is not None
        
        # Check semgrep availability
        self.semgrep_path = "semgrep"
        self.semgrep_available = self._check_tool(['semgrep', '--version'])
        self.use_python_semgrep = False
        
        if not self.semgrep_available:
            # Try to find semgrep via shutil.which (cross-platform)
            semgrep_path = shutil.which('semgrep')
            if semgrep_path:
                self.semgrep_path = semgrep_path
                self.semgrep_available = True
                logger.info(f"[Stage1] Found semgrep at: {self.semgrep_path}")
            else:
                # Fall back to Python module
                self.semgrep_available = self._check_tool([sys.executable, '-m', 'semgrep', '--version'])
                self.use_python_semgrep = self.semgrep_available
        
        # Log tool availability (FLOW-003: checked once at init)
        logger.info(f"[Stage1] Tool availability:")
        logger.info(f"  ripgrep: {'✓ Available' if self.ripgrep_available else '✗ Not found'}")
        logger.info(f"  semgrep: {'✓ Available' if self.semgrep_available else '✗ Not found'}")
        
        if not self.ripgrep_available and not self.semgrep_available:
            logger.warning("[Stage1] No tools available - Stage 1 will return empty results")
        
        # Semgrep rules directory - use existing rules if configured
        existing_rules = config.get('scan', {}).get('stage1', {}).get('semgrep_rules_dir')
        if existing_rules and Path(existing_rules).exists():
            self.rules_dir = Path(existing_rules)
            logger.info(f"[Stage1] Using existing semgrep rules from: {self.rules_dir}")
        else:
            self.rules_dir = Path(config.get('scan', {}).get('output_directory', './output')) / 'semgrep_rules'
            self.rules_dir.mkdir(parents=True, exist_ok=True)
        
        # Pre-compile patterns for performance (OPTIMIZATION: compile once at init)
        self.compiled_patterns = {}
        self.patterns = self._get_vulnerability_patterns()
        for name, pattern in self.patterns.items():
            try:
                self.compiled_patterns[name] = re.compile(pattern, re.IGNORECASE)
            except re.error:
                logger.debug(f"[Stage1] Failed to compile pattern: {name}")
                continue
        
        logger.info(f"[Stage1] Initialized - ripgrep: {self.ripgrep_available}, semgrep: {self.semgrep_available}")
        logger.info(f"[Stage1] Pre-compiled {len(self.compiled_patterns)} regex patterns")
    
    def _check_tool(self, cmd: List[str]) -> bool:
        """Check if a tool is available"""
        try:
            result = subprocess.run(cmd, capture_output=True, timeout=5)
            return result.returncode in [0, 2]  # 2 = deprecation warning for semgrep
        except (subprocess.TimeoutExpired, FileNotFoundError, Exception):
            return False
    
    @log_execution_time
    def scan_all(self, plugins: List[Path]) -> List[Dict[str, Any]]:
        """Scan all plugins with both ripgrep and semgrep"""
        all_results = []
        total = len(plugins)
        
        if not self.ripgrep_available:
            logger.warning("[Stage1] Ripgrep not available - skipping regex scans")
        else:
            logger.info("[Stage1] Ripgrep enabled (skipping files > 1MB for performance)")
        logger.debug(f"[Stage1] Semgrep available: {self.semgrep_available}")
        logger.debug(f"[Stage1] Timeout per plugin: {self.timeout}s")
        
        start_time = time.time()
        completed = 0
        timed_out = 0
        errors = 0
        
        with ThreadPoolExecutor(max_workers=self.max_workers) as executor:
            # BUG-FIX-12: Record start time BEFORE submit so plugin_elapsed is accurate.
            # as_completed() yields futures AFTER they finish, so timing after
            # just measures near-zero collection overhead, not actual scan time.
            futures = {executor.submit(self._scan_plugin, plugin): (plugin, time.time()) for plugin in plugins}
            
            for i, future in enumerate(as_completed(futures), 1):
                plugin, plugin_start = futures[future]
                try:
                    result = future.result(timeout=self.timeout)
                    plugin_elapsed = time.time() - plugin_start
                    all_results.append(result)
                    findings_count = len(result.get('findings', []))
                    completed += 1
                    logger.info(f"[Stage1] [{i}/{total}] {plugin.name}: {findings_count} findings ({plugin_elapsed:.2f}s)")
                    logger.debug(f"[Stage1] [{i}/{total}] {plugin.name} - ripgrep: {len([f for f in result.get('findings', []) if f.get('tool') == 'ripgrep'])} findings")
                    logger.debug(f"[Stage1] [{i}/{total}] {plugin.name} - semgrep: {len([f for f in result.get('findings', []) if f.get('tool') == 'semgrep'])} findings")
                except FuturesTimeoutError:
                    timed_out += 1
                    plugin_elapsed = time.time() - plugin_start
                    logger.warning(f"[Stage1] [{i}/{total}] {plugin.name}: TIMEOUT after {plugin_elapsed:.2f}s (limit: {self.timeout}s)")
                    logger.debug(f"[Stage1] [{i}/{total}] {plugin.name} - Timeout details: plugin_path={plugin}")
                    # BUG-FIX-6: Append empty stub to keep plugin count consistent.
                    # Without this, aggregator sees fewer results than plugins scanned.
                    all_results.append({
                        'plugin': plugin.name,
                        'plugin_path': str(plugin),
                        'findings': [],
                        'total': 0,
                        'stage': 'stage1',
                        'elapsed_time': plugin_elapsed,
                        'error': 'TIMEOUT'
                    })
                except Exception as e:
                    errors += 1
                    plugin_elapsed = time.time() - plugin_start
                    logger.error(f"[Stage1] [{i}/{total}] {plugin.name}: ERROR after {plugin_elapsed:.2f}s - {type(e).__name__}: {e}")
                    logger.debug(f"[Stage1] [{i}/{total}] {plugin.name} - Error traceback:", exc_info=True)
                    # BUG-FIX-6: Append empty stub to keep plugin count consistent.
                    all_results.append({
                        'plugin': plugin.name,
                        'plugin_path': str(plugin),
                        'findings': [],
                        'total': 0,
                        'stage': 'stage1',
                        'elapsed_time': plugin_elapsed,
                        'error': str(e)
                    })
        
        total_elapsed = time.time() - start_time
        logger.info(f"[Stage1] Summary: {completed} completed, {timed_out} timed out, {errors} errors in {total_elapsed:.2f}s")
        # FIX: Avoid division by zero
        avg_time = total_elapsed / total if total > 0 else 0
        logger.info(f"[Stage1] Average time per plugin: {avg_time:.2f}s")
        
        return all_results
    
    @log_execution_time
    @log_exception
    def _scan_plugin(self, plugin_path: Path) -> Dict[str, Any]:
        """Scan a single plugin with all Stage 1 tools"""
        findings = []
        
        # Run ripgrep pattern matching
        # NOTE: scan_ripgrep() handles all pattern batching internally
        if self.ripgrep_available:
            ripgrep_findings = self.scan_ripgrep(plugin_path)
            findings.extend(ripgrep_findings)
        
        # Run semgrep static analysis
        if self.semgrep_available:
            semgrep_findings = self.scan_semgrep(plugin_path)
            findings.extend(semgrep_findings)
        
        # NOTE: Removed duplicate batched ripgrep call that was causing duplicate findings
        # The scan_ripgrep() method already handles all pattern matching
        
        return {
            'plugin': plugin_path.name,
            'findings': findings
        }
    
    def scan_ripgrep(self, plugin_path: Path) -> List[Dict[str, Any]]:
        """Run ripgrep scan with all patterns"""
        # Run all patterns in batches for efficiency
        findings = []
        skip_patterns = {
            "LFI - Highlight File", "Info - Print R", "Unserialize - Maybe",
            "WP - AJAX Handler", "WP - Redirect User URL", "WP - Safe Redirect",
            "CSRF - Create Operation", "REST - API Init", "Auth - Secret Parameter"
        }
        pattern_items = [(name, pattern) for name, pattern in self.patterns.items() 
                         if name not in skip_patterns]
        
        batch_size = 50
        batches = [pattern_items[i:i+batch_size] for i in range(0, len(pattern_items), batch_size)]
        
        for batch in batches:
            batch_findings = self._run_ripgrep_batch(plugin_path, batch)
            findings.extend(batch_findings)
        
        return findings

    @log_execution_time
    def _run_ripgrep_batch(self, plugin_path: Path, batch: List[tuple]) -> List[Dict[str, Any]]:
        """Run ripgrep with a batch of patterns"""
        findings = []
        
        try:
            cmd = ["rg", "--no-heading", "--line-number", "-i", "--max-count", "100",
                   "--type", "php", "--max-filesize", "1M"]
            
            for _, pattern in batch:
                cmd.extend(["-e", pattern])
            
            cmd.append(str(plugin_path))
            
            result = subprocess.run(cmd, capture_output=True, text=True,
                                  encoding='utf-8', errors='ignore', timeout=30)
            
            if not result.stdout:
                return []
            
            matches = result.stdout.strip().split("\n")
            
            for match in matches:
                if not match:
                    continue
                
                # Skip false positives
                if self._is_false_positive(match):
                    continue
                
                # Determine ALL patterns that matched this line (not just the first)
                vuln_types = self._identify_pattern(match, batch)
                if not vuln_types:
                    continue
                
                # Safely extract file and line
                file_path = "unknown"
                line_num = "0"
                code_content = match
                parts = []  # Initialize to avoid scope issues
                
                if ":" in match:
                    parts = match.split(":", 2)
                    if len(parts) >= 1:
                        file_path = parts[0]
                    if len(parts) >= 2:
                        line_num = parts[1]
                    if len(parts) >= 3:
                        code_content = parts[2]
                
                # Emit a separate finding for every pattern type that matched
                for vuln_type in vuln_types:
                    finding = {
                        'type': vuln_type,
                        'file': file_path,
                        'line': int(line_num) if line_num.isdigit() else 0,
                        'code': code_content,
                        'severity': self._get_severity(vuln_type),
                        'tool': 'ripgrep',
                        'confidence': 'MEDIUM'
                    }
                    findings.append(finding)
        
        except subprocess.TimeoutExpired:
            logger.debug(f"[Ripgrep] Batch timeout for {plugin_path.name}")
        except Exception as e:
            logger.debug(f"[Ripgrep] Batch error: {e}")
        
        return findings
    
    def _is_false_positive(self, match: str) -> bool:
        """Check if a match is likely a false positive"""
        match_lower = match.lower()
        
        # Skip test/vendor paths
        skip_paths = ['/test/', '/tests/', '/vendor/', '/node_modules/', 
                      '/.git/', '/example/', '/demo/']
        if any(path in match_lower for path in skip_paths):
            return True
        
        # Skip comments
        code_part = match.split(':', 2)[-1] if ':' in match else match
        code_stripped = code_part.strip()
        if code_stripped.startswith(('//', '#', '*', '/*', '<!--')):
            return True
        
        # Skip non-PHP files
        if ':' in match:
            file_ext = match.split(':')[0].lower()
            if any(ext in file_ext for ext in ['.js', '.css', '.html', '.txt', '.md']):
                return True
        
        return False
    
    def _identify_pattern(self, match: str, batch: List[tuple]) -> List[str]:
        """Identify ALL patterns that matched for a code line.
        
        Returns a list of matching vulnerability type names so that a single
        line flagged by multiple patterns (e.g. SQLi + Unserialize) generates
        a separate finding for each, rather than silently dropping the rest.
        """
        code_part = match.split(':', 2)[-1] if ':' in match else match
        matched = []
        
        for vuln_type, pattern in batch:
            try:
                # Use pre-compiled pattern if available
                if vuln_type in self.compiled_patterns:
                    if self.compiled_patterns[vuln_type].search(code_part):
                        matched.append(vuln_type)
                else:
                    # Fallback to raw pattern matching
                    if re.search(pattern, code_part, re.IGNORECASE):
                        matched.append(vuln_type)
            except (re.error, TypeError):
                continue
        
        return matched

    @log_execution_time
    def scan_semgrep(self, plugin_path: Path) -> List[Dict[str, Any]]:
        """Run Semgrep static analysis"""
        findings = []
        
        # Ensure rules exist
        self._create_semgrep_rules()
        
        # Check if we actually have rules
        try:
            has_rules = self.rules_dir.exists() and any(self.rules_dir.iterdir())
        except (OSError, PermissionError):
            has_rules = False
        
        if not has_rules:
            logger.warning(f"[Semgrep] No rules found in {self.rules_dir}, skipping custom rules")
        
        try:
            if self.use_python_semgrep:
                cmd = [sys.executable, "-m", "semgrep"]
            else:
                cmd = [self.semgrep_path]
            
            # Only add custom rules if they exist
            if has_rules:
                cmd.extend(["--config", str(self.rules_dir)])
            
            # Always include security-audit rules
            cmd.extend([
                "--config", "p/security-audit",
                "--json",
                "--quiet",
                str(plugin_path)
            ])
            
            # Add semgrep directory to PATH for pysemgrep dependency
            env = os.environ.copy()
            if self.semgrep_path != "semgrep":
                semgrep_dir = str(Path(self.semgrep_path).parent)
                env["PATH"] = semgrep_dir + os.pathsep + env.get("PATH", "")
            
            logger.debug(f"[Semgrep] Running command: {' '.join(cmd)}")
            result = subprocess.run(cmd, capture_output=True, text=True,
                                  encoding='utf-8', errors='ignore', timeout=60, env=env)
            
            # Exit code 0 = success, 1 = error, 2 = findings found or deprecation warnings
            if result.returncode == 1:
                logger.warning(f"[Semgrep] Command failed with code {result.returncode}")
                # Log stderr lines individually for better debugging
                if result.stderr:
                    for line in result.stderr.strip().split('\n')[:10]:
                        if line.strip():
                            logger.warning(f"[Semgrep] {line.strip()}")
            elif result.returncode == 2:
                logger.debug(f"[Semgrep] Scan completed with findings (exit code 2)")
            
            if result.stdout:
                try:
                    data = json.loads(result.stdout)
                except json.JSONDecodeError as e:
                     logger.error(f"[Semgrep] JSON decode error: {e}. Output: {result.stdout[:200]}...")
                     return []

                for finding in data.get("results", []):
                    # Convert line to int
                    line_val = finding.get("start", {}).get("line", 0)
                    try:
                        line_int = int(line_val) if line_val else 0
                    except (ValueError, TypeError):
                        line_int = 0
                    
                    findings.append({
                        'type': finding.get("check_id", "unknown"),
                        'message': finding.get("extra", {}).get("message", ""),
                        'file': finding.get("path", ""),
                        'line': line_int,
                        'severity': finding.get("extra", {}).get("severity", "INFO").upper(),
                        'code': finding.get("extra", {}).get("lines", ""),
                        'tool': 'semgrep',
                        'confidence': 'HIGH'
                    })
            else:
                stderr_lower = (result.stderr or "").lower()
                if "deprecated" not in stderr_lower:
                    logger.warning(f"[Semgrep] No output from semgrep. Stderr: {result.stderr}")
        except subprocess.TimeoutExpired:
            logger.warning(f"[Semgrep] Timeout for {plugin_path.name}")
        except Exception as e:
            logger.error(f"[Semgrep] Error: {e}")
        
        return findings
    
    def _create_semgrep_rules(self) -> None:
        """Create custom Semgrep rules for WordPress"""
        try:
            generate_semgrep_rules(self.rules_dir)
        except Exception as e:
            logger.error(f"[Stage1] Failed to generate Semgrep rules: {e}")
            # Fallback or continue, as existing rules might be there
    
    def _get_severity(self, vuln_type: str) -> str:
        """Get severity for vulnerability type"""
        vuln_lower = vuln_type.lower()
        
        if any(x in vuln_lower for x in ['sqli', 'sql injection', 'rce', 'command', 
                                          'exec', 'unserialize', 'deserial']):
            return 'CRITICAL'
        elif any(x in vuln_lower for x in ['xss', 'auth', 'bypass', 'upload', 
                                            'csrf', 'privesc', 'privilege']):
            return 'HIGH'
        elif any(x in vuln_lower for x in ['lfi', 'path', 'redirect', 'ssrf', 'idor']):
            return 'MEDIUM'
        return 'LOW'
    
    def _get_vulnerability_patterns(self) -> Dict[str, str]:
        """Get all vulnerability detection patterns (150+ patterns)"""
        # Use comprehensive patterns from vulnerability_patterns.py
        return get_filtered_patterns() or {
            # XSS Patterns
            "XSS - Direct Echo User Input": r"echo\s+\$_(GET|POST|REQUEST)\[[^\]]+\]\s*;",
            "XSS - Print User Input": r"print\s+\$_(GET|POST|REQUEST)\[[^\]]+\]",
            "XSS - Short Echo Tag": r"<\?=\s*\$_(GET|POST|REQUEST)\[",
            "XSS - In HTML Attribute": r"<\w+[^>]*=\s*[\"']?\s*<\?php\s+echo\s+\$_(GET|POST|REQUEST)",
            "XSS - JSON Encode No Escape": r"echo\s+json_encode\s*\([^)]*\$_(GET|POST|REQUEST)",
            "XSS - Printf Format": r"printf\s*\([^)]*\$_(GET|POST|REQUEST)",
            "XSS - Die with User Input": r"die\s*\(\s*[^)]*\$_(GET|POST|REQUEST)",
            
            # SQL Injection Patterns
            "SQLi - Direct wpdb Query": r"\$wpdb->query\s*\(\s*[\"'].*\{?\$_(GET|POST|REQUEST)\[",
            "SQLi - wpdb get_results": r"\$wpdb->get_results\s*\(\s*[\"'].*\{?\$_(GET|POST|REQUEST)\[",
            "SQLi - wpdb get_var": r"\$wpdb->get_var\s*\(\s*[\"'].*\{?\$_(GET|POST|REQUEST)\[",
            "SQLi - String Concatenation": r"\$wpdb->\w+\s*\([^)]*\.\s*\$_(GET|POST|REQUEST)",
            "SQLi - ORDER BY User Input": r"ORDER\s+BY\s+\{?\$_(GET|POST|REQUEST)",
            "SQLi - WHERE Clause Injection": r"WHERE\s+\w+\s*=\s*[\"']?\s*\{?\$_(GET|POST|REQUEST)",
            "SQLi - IN Clause Injection": r"IN\s*\(\s*\$_(GET|POST|REQUEST)",
            
            # RCE Patterns
            "RCE - Exec with User Input": r"exec\s*\(\s*[^)]*\$_(GET|POST|REQUEST)",
            "RCE - Shell Exec": r"shell_exec\s*\(\s*[^)]*\$_(GET|POST|REQUEST)",
            "RCE - System Call": r"system\s*\(\s*[^)]*\$_(GET|POST|REQUEST)",
            "RCE - Passthru": r"passthru\s*\(\s*[^)]*\$_(GET|POST|REQUEST)",
            "RCE - Eval with User Input": r"eval\s*\(\s*[^)]*\$_(GET|POST|REQUEST)",
            "RCE - Preg Replace e": r"preg_replace\s*\(\s*[\"']/[^/]*/e[\"']",
            "RCE - Call User Func": r"call_user_func\s*\(\s*\$_(GET|POST|REQUEST)",
            
            # File Inclusion Patterns
            "LFI - Include User Input": r"include\s*\(\s*\$_(GET|POST|REQUEST)",
            "LFI - Require User Input": r"require\s*\(\s*\$_(GET|POST|REQUEST)",
            "LFI - File Get Contents": r"file_get_contents\s*\(\s*\$_(GET|POST|REQUEST)",
            "LFI - Readfile": r"readfile\s*\(\s*\$_(GET|POST|REQUEST)",
            "LFI - Fopen User Path": r"fopen\s*\(\s*\$_(GET|POST|REQUEST)",
            
            # File Upload Patterns
            "Upload - Move No Type Check": r"move_uploaded_file\s*\(\s*\$_FILES\[[^\]]+\]\[[\"']tmp_name[\"']\]",
            "Upload - Direct Name Use": r"\$_FILES\[[^\]]+\]\[[\"']name[\"']\]",
            "Upload - Dangerous Extension": r"move_uploaded_file.*\.(php|phtml|php5|php7)",
            
            # WordPress Specific
            "WP - AJAX No Priv Public": r"add_action\s*\(\s*[\"']wp_ajax_nopriv_",
            "WP - Delete No Auth": r"wp_delete_(post|user|comment|attachment)\s*\(\s*\$_(GET|POST)\[",
            "WP - Update User Role": r"wp_update_user\s*\(\s*array\s*\([^)]*[\"']role[\"'].*\$_(GET|POST|REQUEST)",
            "WP - Set Current User": r"wp_set_current_user\s*\(\s*\$_(GET|POST|REQUEST|COOKIE)",
            "WP - Set Auth Cookie": r"wp_set_auth_cookie\s*\(\s*\$_(GET|POST|REQUEST)",
            "WP - Options Update User": r"update_option\s*\(\s*\$_(GET|POST|REQUEST)",
            "WP - Meta Update": r"update_(post|user|term|comment)_meta\s*\([^)]*\$_(GET|POST|REQUEST)",
            "WP - Rest No Auth": r"register_rest_route[^;]*permission_callback[^;]*(false|__return_true)",
            
            # Deserialization
            "Unserialize - Direct User": r"unserialize\s*\(\s*\$_(GET|POST|REQUEST|COOKIE)",
            "Unserialize - Base64 User": r"unserialize\s*\(\s*base64_decode\s*\(\s*\$_",
            
            # SSRF
            "SSRF - File Get Contents": r"file_get_contents\s*\(\s*\$_(GET|POST|REQUEST)",
            "SSRF - WP Remote Get": r"wp_remote_get\s*\(\s*\$_(GET|POST|REQUEST)",
            "SSRF - Curl User URL": r"curl_setopt.*CURLOPT_URL.*\$_(GET|POST|REQUEST)",
            
            # Authentication
            "Auth - Weak Comparison": r"if\s*\(\s*\$password\s*==\s*[\"']",
            "Auth - User Enumeration": r"get_user_by\s*\(\s*[\"'](email|login)[\"']\s*,\s*\$_(GET|POST|REQUEST)",
            "Auth - Role Assignment": r"(set_role|add_role|remove_role)\s*\(\s*\$_(GET|POST|REQUEST)",
            
            # Path Traversal
            "Path - Dot Dot Slash": r"\$_(GET|POST|REQUEST).*\.\./",
            "Path - Null Byte": r"\$_(GET|POST|REQUEST).*\\x00",
            
            # Crypto
            "Crypto - MD5 Password": r"md5\s*\([^)]*password",
            "Crypto - Weak Random": r"(rand|mt_rand)\s*\([^)]*\).*token",
            "Crypto - Hardcoded Key": r"(api_key|secret|password)\s*=\s*[\"'][a-zA-Z0-9]{16,}[\"']",
            
            # Privilege Escalation
            "Privesc - Role Change": r"wp_update_user.*[\"']role[\"']\s*=>\s*[\"']administrator",
        }
