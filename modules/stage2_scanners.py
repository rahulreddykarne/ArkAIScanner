#!/usr/bin/env python3
"""
Stage 2: Intensive Deep Scanning
Tools: PHP-AST + Advanced Detection Modules
Performs deep code analysis including taint flow, logic flaws, and API discovery
"""

import sys
import time
from pathlib import Path
from typing import List, Dict, Any, Optional
from concurrent.futures import ThreadPoolExecutor, ProcessPoolExecutor, as_completed, TimeoutError as FuturesTimeoutError
import logging

# Add parent directory to path to import existing modules
sys.path.insert(0, str(Path(__file__).parent.parent.parent))

logger = logging.getLogger(__name__)

try:
    from modules.logger_utils import log_execution_time, log_exception
except ImportError:
    from .logger_utils import log_execution_time, log_exception

# Try to import existing modules
try:
    from .php_ast_analyzer import PHPASTAnalyzer
    PHP_AST_AVAILABLE = True
except ImportError:
    try:
        from modules.php_ast_analyzer import PHPASTAnalyzer
        PHP_AST_AVAILABLE = True
    except ImportError:
        PHP_AST_AVAILABLE = False
        logger.warning("[Stage2] PHP AST Analyzer not available")

try:
    from .attack_surface_mapper import AttackSurfaceMapper
    ATTACK_MAPPER_AVAILABLE = True
except ImportError:
    try:
        from modules.attack_surface_mapper import AttackSurfaceMapper
        ATTACK_MAPPER_AVAILABLE = True
    except ImportError:
        ATTACK_MAPPER_AVAILABLE = False
        logger.warning("[Stage2] Attack Surface Mapper not available")

try:
    from .accuracy_improvements import (
        MultiLinePatternMatcher,
        APIEndpointDiscovery,
        SecondOrderVulnerabilityDetector,
        LogicFlawDetector,
        CryptographicWeaknessDetector,
        VulnerableDependencyScanner,
        DebugCodeDetector,
        PrivilegeEscalationDetector,
        DataFlowTracker,
        ContextAnalyzer,
        PluginVersionScanner  # IMPROVEMENT #3
    )
    ACCURACY_MODULES_AVAILABLE = True
except ImportError:
    try:
        from modules.accuracy_improvements import (
            MultiLinePatternMatcher,
            APIEndpointDiscovery,
            SecondOrderVulnerabilityDetector,
            LogicFlawDetector,
            CryptographicWeaknessDetector,
            VulnerableDependencyScanner,
            DebugCodeDetector,
            PrivilegeEscalationDetector,
            DataFlowTracker,
            ContextAnalyzer,
            PluginVersionScanner  # IMPROVEMENT #3
        )
        ACCURACY_MODULES_AVAILABLE = True
    except ImportError:
        ACCURACY_MODULES_AVAILABLE = False
        logger.warning("[Stage2] Accuracy improvement modules not available")

try:
    from .optional_scanners import OptionalScannerManager
    OPTIONAL_SCANNERS_AVAILABLE = True
except ImportError:
    try:
        from modules.optional_scanners import OptionalScannerManager
        OPTIONAL_SCANNERS_AVAILABLE = True
    except ImportError:
        OPTIONAL_SCANNERS_AVAILABLE = False
        logger.warning("[Stage2] Optional scanners module not available")


class Stage2Scanner:
    """Intensive scanning with PHP-AST and advanced detection modules"""
    
    def __init__(self, config: Dict[str, Any]):
        self.config = config
        
        # ARCH FIX: Cache config values at init time to avoid repeated dict lookups
        stage2_config = config.get('scan', {}).get('stage2', {})
        self.max_workers = max(1, stage2_config.get('max_workers', 4))
        self.timeout = stage2_config.get('timeout_per_plugin', 600)
        self.tool_parallelism = max(1, stage2_config.get('tool_parallelism', 4))
        # self.tool_timeout = stage2_config.get('tool_timeout', 120)  # ARCH FIX: Per-tool timeout - Replaced by per-tool timeouts
        self.output_dir = Path(config.get('scan', {}).get('output_directory', './output'))
        
        # FLOW-005 FIX: Read per-tool timeouts from config
        self.tool_timeouts = stage2_config.get('tool_timeouts', {})
        self.default_tool_timeout = self.tool_timeouts.get('default', 60)
        
        # Tool availability flags for optional scanners
        self.progpilot_available = False
        self.wpgarlic_available = False
        self.phpcs_available = False
        
        # Initialize available modules
        self.php_ast = PHPASTAnalyzer() if PHP_AST_AVAILABLE else None
        # Pass max_workers to AttackSurfaceMapper so it uses config value
        self.attack_mapper = AttackSurfaceMapper(max_workers=self.max_workers) if ATTACK_MAPPER_AVAILABLE else None
        
        if ACCURACY_MODULES_AVAILABLE:
            self.multiline_matcher = MultiLinePatternMatcher()
            self.api_discovery = APIEndpointDiscovery()
            self.second_order_detector = SecondOrderVulnerabilityDetector()
            self.logic_flaw_detector = LogicFlawDetector()
            self.crypto_detector = CryptographicWeaknessDetector()
            self.dependency_scanner = VulnerableDependencyScanner()
            self.debug_detector = DebugCodeDetector()
            self.priv_detector = PrivilegeEscalationDetector()
            self.data_flow_tracker = DataFlowTracker()
            self.context_analyzer = ContextAnalyzer()
            self.plugin_version_scanner = PluginVersionScanner()  # IMPROVEMENT #3
        else:
            self.multiline_matcher = None
            self.api_discovery = None
            self.second_order_detector = None
            self.logic_flaw_detector = None
            self.crypto_detector = None
            self.dependency_scanner = None
            self.debug_detector = None
            self.priv_detector = None
            self.data_flow_tracker = None
            self.context_analyzer = None
            self.plugin_version_scanner = None
        
        # Initialize optional scanners
        self.optional_manager = OptionalScannerManager(stage2_config) if OPTIONAL_SCANNERS_AVAILABLE else None
        
        logger.info(f"[Stage2] Configuration: max_workers={self.max_workers}, timeout={self.timeout}s, tool_parallelism={self.tool_parallelism}, tool_timeout={self.default_tool_timeout}s")
        logger.info(f"[Stage2] Total potential concurrent operations: {self.max_workers} plugins × {self.tool_parallelism} tools = {self.max_workers * self.tool_parallelism}")
        logger.debug(f"[Stage2] PHP-AST available: {PHP_AST_AVAILABLE}")
        logger.debug(f"[Stage2] Attack Mapper available: {ATTACK_MAPPER_AVAILABLE}")
        logger.debug(f"[Stage2] Accuracy modules available: {ACCURACY_MODULES_AVAILABLE}")
        logger.debug(f"[Stage2] Optional scanners available: {OPTIONAL_SCANNERS_AVAILABLE}")
        logger.debug(f"[Stage2] Timeout per plugin: {self.timeout}s")
    
    def scan_all(self, plugins: List[Path]) -> List[Dict[str, Any]]:
        """Scan all plugins with intensive analysis"""
        all_results = []
        total = len(plugins)
        
        logger.info(f"[Stage2] Starting deep scan of {total} plugins with {self.max_workers} workers")
        
        start_time = time.time()
        completed = 0
        timed_out = 0
        errors = 0
        
        logger.info(f"[Stage2] Submitting {total} plugins to thread pool with {self.max_workers} workers...")
        with ThreadPoolExecutor(max_workers=self.max_workers) as executor:
            futures = {executor.submit(self._scan_plugin, plugin): plugin for plugin in plugins}
            logger.info(f"[Stage2] All {total} plugins submitted, waiting for completion...")
            
            for i, future in enumerate(as_completed(futures), 1):
                plugin = futures[future]
                wait_start = time.time()
                try:
                    logger.debug(f"[Stage2] Waiting for result from {plugin.name}...")
                    result = future.result(timeout=self.timeout)
                    wait_time = time.time() - wait_start
                    # Get elapsed time from result (calculated inside _scan_plugin)
                    plugin_elapsed = result.get('elapsed_time', 0.0)
                    all_results.append(result)
                    findings_count = len(result.get('findings', []))
                    completed += 1
                    
                    # Detailed breakdown
                    tool_breakdown = {}
                    severity_breakdown = {}
                    for finding in result.get('findings', []):
                        tool = finding.get('tool', 'unknown')
                        tool_breakdown[tool] = tool_breakdown.get(tool, 0) + 1
                        severity = finding.get('severity', 'UNKNOWN')
                        severity_breakdown[severity] = severity_breakdown.get(severity, 0) + 1
                    
                    logger.info(f"[Stage2] [{i}/{total}] {plugin.name}: {findings_count} findings ({plugin_elapsed:.2f}s) [wait: {wait_time:.2f}s]")
                    logger.info(f"[Stage2] [{i}/{total}] {plugin.name} - Tools: {tool_breakdown}")
                    logger.info(f"[Stage2] [{i}/{total}] {plugin.name} - Severities: {severity_breakdown}")
                except FuturesTimeoutError:
                    timed_out += 1
                    plugin_elapsed = self.timeout  # Use timeout value since it timed out
                    wait_time = time.time() - wait_start
                    logger.error(f"[Stage2] [{i}/{total}] {plugin.name}: TIMEOUT after {plugin_elapsed:.2f}s (limit: {self.timeout}s) [wait: {wait_time:.2f}s]")
                    # Add empty result to maintain count
                    all_results.append({
                        'plugin': plugin.name,
                        'plugin_path': str(plugin),
                        'findings': [],
                        'total': 0,
                        'attack_surface': None,
                        'stage': 'stage2',
                        'elapsed_time': self.timeout,
                        'error': 'TIMEOUT'
                    })
                except Exception as e:
                    errors += 1
                    wait_time = time.time() - wait_start
                    logger.error(f"[Stage2] [{i}/{total}] {plugin.name}: ERROR - {type(e).__name__}: {e} [wait: {wait_time:.2f}s]")
                    # Add empty result to maintain count
                    all_results.append({
                        'plugin': plugin.name,
                        'plugin_path': str(plugin),
                        'findings': [],
                        'total': 0,
                        'attack_surface': None,
                        'stage': 'stage2',
                        'elapsed_time': 0.0,
                        'error': str(e)
                    })
        
        total_elapsed = time.time() - start_time
        logger.info(f"[Stage2] Summary: {completed} completed, {timed_out} timed out, {errors} errors in {total_elapsed:.2f}s")
        # FIX: Avoid division by zero
        avg_time = total_elapsed / total if total > 0 else 0
        logger.info(f"[Stage2] Average time per plugin: {avg_time:.2f}s")
        
        return all_results
    
    @log_execution_time
    @log_exception
    def _scan_plugin(self, plugin_path: Path) -> Dict[str, Any]:
        """Scan a single plugin with all Stage 2 tools (running in parallel)"""
        plugin_start = time.time()
        logger.debug(f"[Stage2] Starting scan of plugin: {plugin_path.name}")
        
        findings = []
        attack_surface = None
        tool_timings = {}
        tools_scanned = []
        tools_skipped = []
        tools_failed = []  # ARCH FIX: Track failed tools separately
        
        # ARCH FIX: Use cached config values instead of repeated dict lookups
        tool_parallelism = self.tool_parallelism
        
        # Define all available tools (both enabled and disabled)
        all_tools = {
            'php_ast': (self.php_ast, self._run_php_ast),
            'attack_mapper': (self.attack_mapper, self._run_attack_mapper),
            'multiline': (self.multiline_matcher, self._run_multiline_scan),
            'api_discovery': (self.api_discovery, self._run_api_discovery),
            # 'plugin_versions': (self.plugin_version_scanner, self._run_plugin_version_scan),  # USER DISABLED
            'second_order': (self.second_order_detector, self._run_second_order_scan),
            'logic_flaw': (self.logic_flaw_detector, self._run_logic_scan),
            'crypto': (self.crypto_detector, self._run_crypto_scan),
            'dependency': (self.dependency_scanner, self._run_dependency_scan),
            'debug': (self.debug_detector, self._run_debug_scan),
            'priv_esc': (self.priv_detector, self._run_priv_scan),
            'optional_scanners': (self.optional_manager, self._run_optional_scanners)
        }
        
        # Determine which tools will run and which will be skipped
        tools_to_run = []
        for tool_name, (tool_instance, tool_func) in all_tools.items():
            if tool_instance:
                tools_to_run.append((tool_name, tool_func, plugin_path))
                logger.info(f"[Stage2] [{plugin_path.name}] ✓ Tool '{tool_name}' will scan this plugin")
            else:
                tools_skipped.append(tool_name)
                logger.info(f"[Stage2] [{plugin_path.name}] ✗ Tool '{tool_name}' skipped (not available/configured)")
        
        logger.info(f"[Stage2] [{plugin_path.name}] Running {len(tools_to_run)} tools in parallel (max {tool_parallelism} concurrent)")
        logger.info(f"[Stage2] [{plugin_path.name}] Tools to run: {', '.join([t[0] for t in tools_to_run])}")
        if tools_skipped:
            logger.info(f"[Stage2] [{plugin_path.name}] Tools skipped: {', '.join(tools_skipped)}")
        
        # Run all tools in parallel using ThreadPoolExecutor (optimized for I/O-bound tasks)
        with ThreadPoolExecutor(max_workers=tool_parallelism) as executor:
            futures = {}
            
            # Submit all tools
            for tool_name, tool_func, *args in tools_to_run:
                tool_start_time = time.time()
                future = executor.submit(tool_func, *args)
                futures[future] = (tool_name, tool_start_time)
                logger.debug(f"[Stage2] [{plugin_path.name}] Tool '{tool_name}' started")
            
            completed_count = 0
            # Collect results as they complete
            for future in as_completed(futures):
                completed_count += 1
                tool_name, tool_start_time = futures[future]
                tool_elapsed = time.time() - tool_start_time
                tool_timings[tool_name] = tool_elapsed
                
                try:
                    result = future.result()
                    tools_scanned.append(tool_name)
                    
                    # Count findings from this tool
                    findings_count = 0
                    
                    # Handle attack_mapper specially (returns attack_surface dict, not findings list)
                    if tool_name == 'attack_mapper':
                        attack_surface = result
                        if attack_surface:
                            # Extract high-risk endpoints as findings
                            endpoint_findings = self._extract_endpoint_findings(attack_surface)
                            findings.extend(endpoint_findings)
                            findings_count = len(endpoint_findings)
                    else:
                        # All other tools return findings lists
                        tool_findings = result or []
                        findings.extend(tool_findings)
                        findings_count = len(tool_findings)
                    
                    # Log completion with findings count
                    logger.info(
                        f"[Stage2] [{plugin_path.name}] ✓ Tool '{tool_name}' completed "
                        f"({completed_count}/{len(tools_to_run)}) - "
                        f"{findings_count} findings in {tool_elapsed:.1f}s"
                    )
                
                except FuturesTimeoutError:
                    # ARCH FIX: Handle per-tool timeout
                    tool_elapsed = self.default_tool_timeout
                    tool_timings[tool_name] = tool_elapsed
                    tools_failed.append(tool_name)
                    logger.error(
                        f"[Stage2] [{plugin_path.name}] ✗ Tool '{tool_name}' TIMEOUT "
                        f"after {tool_elapsed}s (limit: {self.default_tool_timeout}s)"
                    )
                
                except Exception as e:
                    logger.error(f"[Stage2] [{plugin_path.name}] ✗ Tool '{tool_name}' failed: {e}", exc_info=True)
                    # ARCH FIX: Track failed tools separately, not as scanned
                    tools_failed.append(tool_name)
        
        plugin_elapsed = time.time() - plugin_start
        
        # Summary logging
        logger.info(f"\n{'='*80}")
        logger.info(f"[Stage2] [{plugin_path.name}] 📊 SCAN SUMMARY")
        logger.info(f"{'='*80}")
        logger.info(f"[Stage2] [{plugin_path.name}] Tools scanned: {', '.join(tools_scanned) if tools_scanned else 'None'}")
        logger.info(f"[Stage2] [{plugin_path.name}] Tools skipped: {', '.join(tools_skipped) if tools_skipped else 'None'}")
        logger.info(f"[Stage2] [{plugin_path.name}] Tools failed: {', '.join(tools_failed) if tools_failed else 'None'}")
        logger.info(f"[Stage2] [{plugin_path.name}] Total findings: {len(findings)}")
        logger.info(f"[Stage2] [{plugin_path.name}] Total time: {plugin_elapsed:.2f}s")
        
        # Log per-tool timing breakdown
        if tool_timings:
            logger.info(f"[Stage2] [{plugin_path.name}] Tool timing breakdown:")
            for tool_name, timing in sorted(tool_timings.items(), key=lambda x: x[1], reverse=True):
                logger.info(f"[Stage2] [{plugin_path.name}]   - {tool_name}: {timing:.1f}s")
        logger.info("="*80)
        
        return {
            'plugin': plugin_path.name,
            'plugin_path': str(plugin_path),
            'findings': findings,
            'total': len(findings),
            'attack_surface': attack_surface,
            'stage': 'stage2',
            'elapsed_time': plugin_elapsed,
            'tools_scanned': tools_scanned,
            'tools_skipped': tools_skipped,
            'tools_failed': tools_failed,  # ARCH FIX: Include failed tools in result
            'tool_timings': tool_timings
        }
    
    @log_execution_time
    def _run_php_ast(self, plugin_path: Path) -> List[Dict[str, Any]]:
        """Run PHP AST analysis"""
        findings = []
        
        if not self.php_ast:
            return []
        
        try:
            results = self.php_ast.analyze_plugin(plugin_path)
            
            # Process tainted paths
            for finding in results.get('tainted_paths', []):
                # Convert line to int
                line_val = finding.get('line', 0)
                try:
                    line_int = int(line_val) if line_val else 0
                except (ValueError, TypeError):
                    line_int = 0
                
                findings.append({
                    'type': finding.get('type', 'Taint Flow Vulnerability'),
                    'file': finding.get('file', ''),
                    'line': line_int,
                    'code': str(finding.get('data_flow', '')),
                    'severity': finding.get('confidence', 'HIGH'),
                    'tool': 'php_ast',
                    'confidence': 'HIGH',
                    'tainted_variable': finding.get('tainted_variable', ''),
                    'source': finding.get('source', ''),
                    'sink': finding.get('sink', '')
                })
            
            # Process type juggling
            for finding in results.get('type_juggling', []):
                findings.append({
                    'type': 'Type Juggling Vulnerability',
                    'file': finding.get('file', ''),
                    'line': self._safe_line_int(finding.get('line')),
                    'code': finding.get('code', ''),
                    'severity': finding.get('severity', 'HIGH'),
                    'tool': 'php_ast',
                    'confidence': 'HIGH',
                    'description': finding.get('description', '')
                })
            
            # Process mass assignment
            for finding in results.get('mass_assignment', []):
                findings.append({
                    'type': 'Mass Assignment Vulnerability',
                    'file': finding.get('file', ''),
                    'line': self._safe_line_int(finding.get('line')),
                    'code': '',
                    'severity': finding.get('severity', 'HIGH'),
                    'tool': 'php_ast',
                    'confidence': 'HIGH',
                    'description': finding.get('description', '')
                })
            
            # Process race conditions
            for finding in results.get('race_conditions', []):
                findings.append({
                    'type': 'Race Condition (TOCTOU)',
                    'file': finding.get('file', ''),
                    'line': self._safe_line_int(finding.get('line')),
                    'code': '',
                    'severity': finding.get('severity', 'MEDIUM'),
                    'tool': 'php_ast',
                    'confidence': 'MEDIUM',
                    'description': finding.get('description', '')
                })
        
        except Exception as e:
            logger.error(f"[PHP-AST] [{plugin_path.name}] Error: {e}", exc_info=True)
        
        return findings
    
    def _count_by_type(self, findings: List[Dict]) -> Dict[str, int]:
        """Count findings by type"""
        counts = {}
        for f in findings:
            ftype = f.get('type', 'Unknown')
            counts[ftype] = counts.get(ftype, 0) + 1
        return counts
    
    def _count_by_tool(self, findings: List[Dict]) -> Dict[str, int]:
        """Count findings by tool"""
        counts = {}
        for f in findings:
            tool = f.get('tool', 'unknown')
            counts[tool] = counts.get(tool, 0) + 1
        return counts
    
    def _count_by_severity(self, findings: List[Dict]) -> Dict[str, int]:
        """Count findings by severity"""
        counts = {}
        for f in findings:
            severity = f.get('severity', 'UNKNOWN')
            counts[severity] = counts.get(severity, 0) + 1
        return counts
    
    def _safe_line_int(self, value) -> int:
        """Safely convert line number to int"""
        if not value:
            return 0
        try:
            return int(value)
        except (ValueError, TypeError):
            return 0
    
    @log_execution_time
    def _run_attack_mapper(self, plugin_path: Path) -> Optional[Dict[str, Any]]:
        """Run attack surface mapping"""
        if not self.attack_mapper:
            return None
        
        try:
            logger.debug(f"[AttackMapper] [{plugin_path.name}] Starting attack surface mapping...")
            result = self.attack_mapper.map_plugin_surface(plugin_path)
            logger.debug(f"[AttackMapper] [{plugin_path.name}] Mapping complete")
            return result
        except Exception as e:
            logger.error(f"[AttackMapper] [{plugin_path.name}] Error: {e}", exc_info=True)
            return None
    
    def _extract_endpoint_findings(self, attack_surface: Dict[str, Any]) -> List[Dict[str, Any]]:
        """Extract findings from attack surface mapping"""
        findings = []
        
        # QA FIX: Defensive check for None or invalid attack_surface
        if not attack_surface or not isinstance(attack_surface, dict):
            return findings
        
        for endpoint in attack_surface.get('entry_points', []) or []:
            risk_level = endpoint.get('risk_level', 'LOW')
            
            if risk_level in ['CRITICAL', 'HIGH']:
                findings.append({
                    'type': f"Insecure {endpoint.get('type', 'Endpoint')}",
                    'file': endpoint.get('file', ''),
                    'line': self._safe_line_int(endpoint.get('line')),  # QA FIX: Convert to int
                    'code': endpoint.get('url_example', '') or endpoint.get('callback', ''),
                    'severity': risk_level,
                    'tool': 'attack_mapper',
                    'confidence': 'HIGH',
                    'endpoint_type': endpoint.get('type', ''),
                    'is_public': endpoint.get('public', False),
                    'has_nonce': endpoint.get('has_nonce_check', False),
                    'has_capability': endpoint.get('has_capability_check', False)
                })
        
        return findings
    
    @log_execution_time
    def _run_multiline_scan(self, plugin_path: Path) -> List[Dict[str, Any]]:
        """Run multi-line pattern matching"""
        findings = []
        
        if not self.multiline_matcher:
            return findings
        
        try:
            for php_file in plugin_path.rglob("*.php"):
                # Skip vendor/test directories
                if any(skip in str(php_file) for skip in ['vendor', 'test', 'node_modules']):
                    continue
                
                file_findings = self.multiline_matcher.scan_multiline(php_file)
                
                # FIX: Ensure file_findings is a list
                if not file_findings:
                    continue
                
                for finding in file_findings:
                    try:
                        rel_path = str(php_file.relative_to(plugin_path))
                    except ValueError:
                        rel_path = str(php_file)
                    
                    # Convert line to int
                    line_val = finding.get('line', 0)
                    try:
                        line_int = int(line_val) if line_val else 0
                    except (ValueError, TypeError):
                        line_int = 0
                    
                    findings.append({
                        'type': finding.get('type', 'Multi-line Pattern'),
                        'file': rel_path,
                        'line': line_int,
                        'code': str(finding.get('code', ''))[:300] if finding.get('code') else '',
                        'severity': finding.get('severity', 'MEDIUM'),
                        'tool': 'multiline_matcher',
                        'confidence': finding.get('confidence', 'MEDIUM'),
                        'multiline': True
                    })
        
        except Exception as e:
            logger.error(f"[MultiLine] [{plugin_path.name}] Error: {e}", exc_info=True)
        
        return findings
    
    @log_execution_time
    def _run_plugin_version_scan(self, plugin_path: Path) -> List[Dict[str, Any]]:
        """Run NVD CVE matching for the plugin version"""
        if not self.plugin_version_scanner:
            return []
            
        try:
            results = self.plugin_version_scanner.scan_plugin_version(plugin_path)
            
            # Format findings specifically for the aggregator
            findings = []
            for result in results:
                findings.append({
                    'type': 'Known Vulnerability (NVD)',
                    'cwe_id': result.get('cwe_id', 'CWE-000'),
                    'file': str(Path(plugin_path) / result.get('file', '')),
                    'line': result.get('line', 1),
                    'severity': result.get('severity', 'HIGH'),
                    'cvss_score': result.get('cvss_score', 0.0),
                    'cvss_vector': result.get('cvss_vector', ''),
                    'message': result.get('description', ''),
                    'confidence': 'HIGH',  # Known CVEs are high confidence
                    'tool': 'plugin_versions',
                    'cve_id': result.get('cve_id'),
                    'affected_wp_versions': result.get('affected_versions', 'unknown')
                })
            return findings
            
        except Exception as e:
            logger.error(f"[Stage2] Plugin Version Scan failed for {plugin_path.name}: {e}")
            return []
    
    @log_execution_time
    def _run_api_discovery(self, plugin_path: Path) -> List[Dict[str, Any]]:
        """Run API endpoint discovery"""
        findings = []
        
        if not self.api_discovery:
            return findings
        
        try:
            # Discover AJAX endpoints
            ajax_endpoints = self.api_discovery.discover_ajax_endpoints(plugin_path)
            
            for endpoint in ajax_endpoints:
                if endpoint.get('risk_level') in ['CRITICAL', 'HIGH']:
                    findings.append({
                        'type': 'AJAX Endpoint - No Authorization',
                        'file': endpoint.get('file', ''),
                        'line': self._safe_line_int(endpoint.get('line')),
                        'code': f"Action: {endpoint.get('action', '')}",
                        'severity': endpoint.get('risk_level', 'HIGH'),
                        'tool': 'api_discovery',
                        'confidence': 'HIGH',
                        'ajax_action': endpoint.get('action', ''),
                        'callback': endpoint.get('callback', ''),
                        'authenticated': endpoint.get('authenticated', True)
                    })
            
            # Discover REST endpoints
            rest_endpoints = self.api_discovery.discover_rest_endpoints(plugin_path)
            
            for endpoint in rest_endpoints:
                if endpoint.get('risk_level') in ['CRITICAL', 'HIGH']:
                    findings.append({
                        'type': 'REST API - No Permission Check',
                        'file': endpoint.get('file', ''),
                        'line': self._safe_line_int(endpoint.get('line')),
                        'code': f"Route: {endpoint.get('full_route', '')}",
                        'severity': endpoint.get('risk_level', 'HIGH'),
                        'tool': 'api_discovery',
                        'confidence': 'HIGH',
                        'rest_route': endpoint.get('full_route', ''),
                        'permission_callback': endpoint.get('permission_callback', 'none')
                    })
        except Exception as e:
            logger.debug(f"[APIDiscovery] Error: {e}")
        
        return findings

    @log_execution_time
    def _run_second_order_scan(self, plugin_path: Path) -> List[Dict[str, Any]]:
        """Run second-order vulnerability detection"""
        findings = []
        
        if not self.second_order_detector:
            return findings
        
        try:
            # Stored XSS detection
            stored_xss = self.second_order_detector.detect_stored_xss(plugin_path)
            for vuln in stored_xss:
                findings.append({
                    'type': vuln.get('type', 'Stored XSS (Second-Order)'),
                    'file': vuln.get('file', ''),
                    'line': self._safe_line_int(vuln.get('line')),
                    'code': vuln.get('read_function', ''),
                    'severity': vuln.get('severity', 'HIGH'),
                    'tool': 'second_order_detector',
                    'confidence': 'MEDIUM',
                    'exploitation': vuln.get('exploitation', '')
                })
            
            # Blind SQLi detection
            blind_sqli = self.second_order_detector.detect_blind_sqli(plugin_path)
            for vuln in blind_sqli:
                findings.append({
                    'type': vuln.get('type', 'Blind SQL Injection (Second-Order)'),
                    'file': vuln.get('file', ''),
                    'line': self._safe_line_int(vuln.get('line')),
                    'code': '',
                    'severity': vuln.get('severity', 'HIGH'),
                    'tool': 'second_order_detector',
                    'confidence': 'MEDIUM',
                    'exploitation': vuln.get('exploitation', '')
                })
        
        except Exception as e:
            logger.debug(f"[SecondOrder] Error: {e}")
        
        return findings
    
    @log_execution_time
    def _run_logic_scan(self, plugin_path: Path) -> List[Dict[str, Any]]:
        """Run logic flaw detection"""
        findings = []
        
        if not self.logic_flaw_detector:
            return findings
        
        try:
            # Race conditions
            race_conditions = self.logic_flaw_detector.detect_race_conditions(plugin_path)
            for vuln in race_conditions:
                findings.append({
                    'type': vuln.get('type', 'Race Condition'),
                    'file': vuln.get('file', ''),
                    'line': self._safe_line_int(vuln.get('line')),
                    'code': '',
                    'severity': vuln.get('severity', 'MEDIUM'),
                    'tool': 'logic_flaw_detector',
                    'confidence': 'MEDIUM',
                    'description': vuln.get('description', ''),
                    'exploitation': vuln.get('exploitation', '')
                })
            
            # Authentication bypass
            auth_bypass = self.logic_flaw_detector.detect_authentication_bypass(plugin_path)
            for vuln in auth_bypass:
                findings.append({
                    'type': vuln.get('type', 'Authentication Bypass'),
                    'file': vuln.get('file', ''),
                    'line': self._safe_line_int(vuln.get('line')),
                    'code': '',
                    'severity': vuln.get('severity', 'CRITICAL'),
                    'tool': 'logic_flaw_detector',
                    'confidence': 'HIGH',
                    'description': vuln.get('description', ''),
                    'exploitation': vuln.get('exploitation', '')
                })
            
            # Price manipulation
            price_manipulation = self.logic_flaw_detector.detect_price_manipulation(plugin_path)
            for vuln in price_manipulation:
                findings.append({
                    'type': vuln.get('type', 'Price Manipulation'),
                    'file': vuln.get('file', ''),
                    'line': self._safe_line_int(vuln.get('line')),
                    'code': '',
                    'severity': vuln.get('severity', 'CRITICAL'),
                    'tool': 'logic_flaw_detector',
                    'confidence': 'HIGH',
                    'description': vuln.get('description', ''),
                    'exploitation': vuln.get('exploitation', '')
                })
        
        except Exception as e:
            logger.debug(f"[LogicFlaw] Error: {e}")
        
        return findings
    
    @log_execution_time
    def _run_crypto_scan(self, plugin_path: Path) -> List[Dict[str, Any]]:
        """Run cryptographic weakness detection"""
        findings = []
        
        if not self.crypto_detector:
            return findings
        
        try:
            # Weak hashing
            weak_hash = self.crypto_detector.detect_weak_hashing(plugin_path)
            for vuln in weak_hash:
                findings.append({
                    'type': vuln.get('type', 'Weak Cryptography'),
                    'file': vuln.get('file', ''),
                    'line': self._safe_line_int(vuln.get('line')),
                    'code': '',
                    'severity': vuln.get('severity', 'HIGH'),
                    'tool': 'crypto_detector',
                    'confidence': 'HIGH',
                    'weakness': vuln.get('weakness', ''),
                    'recommendation': vuln.get('recommendation', '')
                })
            
            # Weak random
            weak_random = self.crypto_detector.detect_weak_random(plugin_path)
            for vuln in weak_random:
                findings.append({
                    'type': vuln.get('type', 'Weak Random Number Generation'),
                    'file': vuln.get('file', ''),
                    'line': self._safe_line_int(vuln.get('line')),
                    'code': '',
                    'severity': vuln.get('severity', 'HIGH'),
                    'tool': 'crypto_detector',
                    'confidence': 'HIGH',
                    'weakness': vuln.get('weakness', ''),
                    'recommendation': vuln.get('recommendation', '')
                })
            
            # Hardcoded secrets
            secrets = self.crypto_detector.detect_hardcoded_secrets(plugin_path)
            for vuln in secrets:
                findings.append({
                    'type': vuln.get('type', 'Hardcoded Secret'),
                    'file': vuln.get('file', ''),
                    'line': self._safe_line_int(vuln.get('line')),
                    'code': '',
                    'severity': vuln.get('severity', 'HIGH'),
                    'tool': 'crypto_detector',
                    'confidence': 'HIGH',
                    'secret_type': vuln.get('secret_type', ''),
                    'recommendation': vuln.get('recommendation', '')
                })
        
        except Exception as e:
            logger.debug(f"[Crypto] Error: {e}")
        
        return findings
    
    @log_execution_time
    def _run_dependency_scan(self, plugin_path: Path) -> List[Dict[str, Any]]:
        """Run dependency vulnerability scanning"""
        findings = []
        
        if not self.dependency_scanner:
            return findings
        
        try:
            # Composer dependencies
            composer_vulns = self.dependency_scanner.scan_composer_dependencies(plugin_path)
            for vuln in composer_vulns:
                findings.append({
                    'type': vuln.get('type', 'Vulnerable Dependency'),
                    'file': vuln.get('file', 'composer.json'),
                    'line': '',
                    'code': f"{vuln.get('package', '')}: {vuln.get('version', '')}",
                    'severity': vuln.get('severity', 'HIGH'),
                    'tool': 'dependency_scanner',
                    'confidence': 'HIGH',
                    'package': vuln.get('package', ''),
                    'vulnerability': vuln.get('vulnerability', ''),
                    'recommendation': vuln.get('recommendation', '')
                })
            
            # JavaScript dependencies
            js_vulns = self.dependency_scanner.scan_javascript_libraries(plugin_path)
            for vuln in js_vulns:
                findings.append({
                    'type': vuln.get('type', 'Vulnerable Dependency'),
                    'file': vuln.get('file', ''),
                    'line': '',
                    'code': f"{vuln.get('package', '')}: {vuln.get('version', '')}",
                    'severity': vuln.get('severity', 'HIGH'),
                    'tool': 'dependency_scanner',
                    'confidence': 'HIGH',
                    'package': vuln.get('package', ''),
                    'vulnerability': vuln.get('vulnerability', '')
                })
        
        except Exception as e:
            logger.debug(f"[Dependency] Error: {e}")
        
        return findings

    @log_execution_time
    def _run_debug_scan(self, plugin_path: Path) -> List[Dict[str, Any]]:
        """Run debug code detection"""
        if not self.debug_detector: return []
        try:
            return self.debug_detector.detect_debug_code(plugin_path)
        except Exception: return []

    @log_execution_time
    def _run_priv_scan(self, plugin_path: Path) -> List[Dict[str, Any]]:
        """Run privilege escalation detection"""
        if not self.priv_detector: return []
        try:
            return self.priv_detector.detect_priv_escalation(plugin_path)
        except Exception: return []

    @log_execution_time
    def _run_optional_scanners(self, plugin_path: Path) -> List[Dict[str, Any]]:
        """Run optional scanners (Progpilot, WPGarlic, RIPS)"""
        findings = []
        if not self.optional_manager:
            return findings
            
        try:
            results = self.optional_manager.scan_all(plugin_path)
            
            # Flatten results
            for tool, tool_findings in results.items():
                findings.extend(tool_findings)
                
        except Exception as e:
            logger.error(f"[Optional] [{plugin_path.name}] Error: {e}", exc_info=True)
            
        return findings
