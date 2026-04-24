#!/usr/bin/env python3
"""
Result Aggregator and Normalizer for Vulnerability Scanner
Merges, deduplicates, and normalizes findings from different scanning stages
"""

import hashlib
import json
import logging
from typing import Dict, Any, List, Set
from collections import defaultdict
from pathlib import Path

logger = logging.getLogger(__name__)

# Import severity utilities
try:
    from modules.utils import get_severity
except ImportError:
    # Fallback if utils not available
    def get_severity(vuln_type: str) -> str:
        return 'MEDIUM'


class ResultAggregator:
    """Aggregate, normalize, and deduplicate findings from all scanners"""
    
    def __init__(self, config: Dict[str, Any]):
        self.config = config
        
        # ARCH FIX: Cache config values at init
        scan_config = config.get('scan', {})
        self.output_dir = scan_config.get('output_directory', './output')
        
        # Use built-in deduplication
        self.deduplicator = None
        
        # Track seen findings for deduplication
        self.seen_hashes: Set[str] = set()
        
        # ARCH FIX: Complete tool name normalization map
        self.tool_names = {
            'ripgrep': 'ripgrep',
            'rg': 'ripgrep',
            'semgrep': 'semgrep',
            'php_ast': 'php_ast',
            'attack_mapper': 'attack_mapper',
            'multiline_matcher': 'multiline_matcher',
            'api_discovery': 'api_discovery',
            'second_order_detector': 'second_order_detector',
            'logic_flaw_detector': 'logic_flaw_detector',
            'crypto_detector': 'crypto_detector',
            'dependency_scanner': 'dependency_scanner',
            'debug_detector': 'debug_detector',  # ARCH FIX: Added missing tools
            'priv_detector': 'priv_detector',
            'optional_scanners': 'optional_scanners',
            'progpilot': 'progpilot',
            'wpgarlic': 'wpgarlic'
        }
        
        logger.info(f"[Aggregator] Initialized with built-in deduplication")
    
    def merge(self, stage1_results: List[Dict[str, Any]], 
              stage2_results: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        """Merge and deduplicate findings from Stage 1 and Stage 2"""
        
        # ARCH FIX: Clear seen_hashes at start of merge to prevent cross-run contamination
        self.seen_hashes.clear()
        
        # FLOW-007 FIX: Explicit empty check
        if not stage1_results and not stage2_results:
            logger.warning("[Aggregator] Both Stage 1 and Stage 2 results are empty")
            return []
        
        all_findings = []
        
        # Ensure we have lists
        stage1_results = stage1_results or []
        stage2_results = stage2_results or []
        
        # Process Stage 1 results
        for result in stage1_results:
            if not isinstance(result, dict):
                continue
            plugin = result.get('plugin', 'unknown')
            for finding in result.get('findings', []):
                if isinstance(finding, dict):
                    normalized = self._normalize_finding(finding, plugin)
                    all_findings.append(normalized)
        
        # Process Stage 2 results
        for result in stage2_results:
            if not isinstance(result, dict):
                continue
            plugin = result.get('plugin', 'unknown')
            for finding in result.get('findings', []):
                if isinstance(finding, dict):
                    normalized = self._normalize_finding(finding, plugin)
                    all_findings.append(normalized)
        
        logger.info(f"[Aggregator] Total raw findings: {len(all_findings)}")
        
        # Deduplicate
        deduplicated = self._deduplicate(all_findings)
        
        logger.info(f"[Aggregator] After deduplication: {len(deduplicated)}")
        
        # Calculate initial confidence scores
        scored = self._calculate_scores(deduplicated)
        
        # Sort by confidence and severity
        scored.sort(key=lambda f: (
            self._severity_order(f.get('severity', 'LOW')),
            -f.get('confidence_score', 0)
        ))
        
        return scored
    
    def _normalize_finding(self, finding: Dict[str, Any], plugin: str) -> Dict[str, Any]:
        """Normalize a finding to a consistent schema"""
        
        # QA FIX: Handle None/missing type variations
        vuln_type = finding.get('type') or finding.get('rule_id') or 'Unknown'
        
        # QA FIX: Handle None file path
        file_path = finding.get('file') or finding.get('path') or 'unknown'
        if isinstance(file_path, Path):
            file_path = str(file_path)
        
        # Normalize line number
        line = finding.get('line', finding.get('start', {}).get('line', 0))
        if isinstance(line, dict):
            line = line.get('line', 0)
        try:
            line = int(line) if line else 0
        except (ValueError, TypeError):
            line = 0
        
        try:
            from modules.utils import get_severity
        except ImportError:
            get_severity = lambda x: 'MEDIUM'

        # Normalize severity
        severity = finding.get('severity')
        
        # FIX HIGH-006: Smart Severity Inference - Only upgrade, never downgrade
        # If severity is missing or generic/unknown/low, infer from type
        # But NEVER downgrade explicit HIGH/CRITICAL from scanners
        if severity:
            severity_upper = str(severity).upper()
            # Only infer if severity is truly low-confidence (UNKNOWN, INFO, LOW)
            if severity_upper in ['UNKNOWN', 'INFO']:
                inferred = get_severity(vuln_type)
                severity = inferred  # Upgrade UNKNOWN/INFO
            elif severity_upper == 'LOW':
                # Only upgrade LOW if type suggests higher severity
                inferred = get_severity(vuln_type)
                inferred_upper = str(inferred).upper()
                if inferred_upper in ['HIGH', 'CRITICAL', 'MEDIUM']:
                    severity = inferred  # Upgrade LOW to higher severity
                # Otherwise keep LOW
        else:
            # No severity provided - infer from type
            severity = get_severity(vuln_type)
        
        if not severity:
            severity = 'MEDIUM'
            
        severity = self._normalize_severity(severity)
        
        # Normalize tool name
        tool = finding.get('tool', 'unknown')
        tool = self.tool_names.get(tool, tool)
        
        # Fix 8: Preserve raw numeric confidence alongside label to avoid precision loss.
        # confidence_raw (float 0-100) is used by prioritizer for accurate ranking.
        # confidence (string) is kept for display/grouping purposes.
        raw_confidence_value = finding.get('confidence', 'MEDIUM')
        if isinstance(raw_confidence_value, (int, float)):
            confidence_raw = float(raw_confidence_value)
            if confidence_raw >= 80:
                confidence = 'HIGH'
            elif confidence_raw >= 50:
                confidence = 'MEDIUM'
            else:
                confidence = 'LOW'
        elif isinstance(raw_confidence_value, str):
            confidence = raw_confidence_value.upper()
            # Map string label back to a representative numeric value for prioritizer use
            confidence_raw = {'HIGH': 85.0, 'MEDIUM': 60.0, 'LOW': 30.0}.get(confidence, 50.0)
        else:
            confidence = 'MEDIUM'
            confidence_raw = 50.0
        
        # Extract code snippet
        code = finding.get('code', finding.get('lines', ''))
        if code is None:
            code = ''
        if isinstance(code, list):
            code = '\n'.join(str(item) for item in code)
        code = str(code)[:500]  # Limit code length
        
        normalized = {
            'type': vuln_type,
            'file': file_path,
            'line': line,
            'code': code,
            'severity': severity,
            'tool': tool,
            'confidence': confidence,
            'confidence_raw': confidence_raw,  # Fix 8: Preserve numeric precision for ranking
            'plugin': plugin,
            'description': finding.get('description') or finding.get('message') or '',  # QA FIX: Handle None
            'tools_found': [tool],  # Track which tools found this
        }
        
        # Preserve additional metadata
        for key in ['tainted_variable', 'source', 'sink', 'ajax_action', 
                    'rest_route', 'endpoint_type', 'exploitation', 'recommendation',
                    'is_public', 'has_nonce', 'has_capability', 'package', 'vulnerability',
                    'cwe_id', 'cvss_vector', 'is_unauthenticated', 'affected_wp_versions', 'cve_id']:
            if key in finding:
                normalized[key] = finding[key]
        
        # Generate hash for deduplication
        normalized['hash'] = self._generate_hash(normalized)
        
        return normalized
    
    def _normalize_severity(self, severity: str) -> str:
        """Normalize severity to standard values"""
        if isinstance(severity, str):
            severity = severity.upper()
        
        severity_map = {
            'ERROR': 'CRITICAL',
            'CRITICAL': 'CRITICAL',
            'HIGH': 'HIGH',
            'WARNING': 'MEDIUM',
            'MEDIUM': 'MEDIUM',
            'INFO': 'LOW',
            'LOW': 'LOW',
            'UNKNOWN': 'MEDIUM'
        }
        
        return severity_map.get(severity, 'MEDIUM')
    
    def _generate_hash(self, finding: Dict[str, Any]) -> str:
        """
        Generate unique hash for finding
        
        FLOW-006 FIX: Include code_snippet and description to prevent collisions
        where different vulnerabilities exist at the same file:line
        """
        # Core identifying fields
        vuln_type = finding.get('type', '')
        file_path = finding.get('file', '')
        line = finding.get('line', 0)
        
        # CRITICAL FIX: Add distinguishing fields to prevent false deduplication
        code_snippet = finding.get('code_snippet', finding.get('code', ''))
        description = finding.get('description', '')
        pattern = finding.get('pattern', '')
        
        # Truncate code snippet to reasonable length for hashing
        if code_snippet and len(code_snippet) > 200:
            code_snippet = code_snippet[:200]
        
        # Create hash string with all distinguishing features
        hash_string = f"{vuln_type}|{file_path}|{line}|{code_snippet}|{description}|{pattern}"
        
        return hashlib.md5(hash_string.encode()).hexdigest()[:16]
    
    def _deduplicate(self, findings: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        """Deduplicate findings, merging multi-tool detections"""
        
        # Group by hash
        hash_groups: Dict[str, List[Dict[str, Any]]] = defaultdict(list)
        
        for finding in findings:
            # Use existing hash if present (OPTIMIZATION: skip regeneration)
            finding_hash = finding.get('hash')
            if not finding_hash:
                # Generate hash only if missing
                finding_hash = self._generate_hash(finding)
                finding['hash'] = finding_hash
            hash_groups[finding_hash].append(finding)
        
        deduplicated = []
        
        for finding_hash, group in hash_groups.items():
            if len(group) == 1:
                # Single finding
                deduplicated.append(group[0])
            else:
                # Merge multiple findings
                merged = self._merge_findings(group)
                deduplicated.append(merged)
        
        return deduplicated
    
    def _merge_findings(self, findings: List[Dict[str, Any]]) -> Dict[str, Any]:
        """Merge multiple findings of the same vulnerability"""
        
        # Start with the first finding as base
        merged = findings[0].copy()
        
        # Collect all tools that found this
        all_tools = set()
        for f in findings:
            all_tools.update(f.get('tools_found', [f.get('tool', 'unknown')]))
        
        merged['tools_found'] = list(all_tools)
        merged['multi_tool_detection'] = len(all_tools) > 1
        
        # Use highest severity from all findings
        severities = [f.get('severity', 'MEDIUM') for f in findings]
        merged['severity'] = self._highest_severity(severities)
        
        # Use highest confidence (string label)
        confidences = [f.get('confidence', 'MEDIUM') for f in findings]
        merged['confidence'] = self._highest_confidence(confidences)
        
        # BUG-FIX-5: Also pick confidence_raw from the highest-confidence finding
        # to preserve numeric precision for the prioritizer.
        # Previously confidence_raw was left as findings[0]'s value even when a
        # higher-confidence finding existed, causing under-prioritization.
        best_raw = max(
            (f.get('confidence_raw', 0.0) for f in findings),
            default=0.0
        )
        if best_raw > 0:
            merged['confidence_raw'] = best_raw
        
        # Merge descriptions
        descriptions = [f.get('description', '') for f in findings if f.get('description')]
        if descriptions:
            merged['description'] = descriptions[0]
        
        return merged
    
    def _highest_severity(self, severities: List[str]) -> str:
        """Return the highest severity from a list"""
        if not severities:  # FIX: Handle empty list
            return 'MEDIUM'
        order = {'CRITICAL': 0, 'HIGH': 1, 'MEDIUM': 2, 'LOW': 3}
        # FIX: Filter out None values and ensure strings
        valid_severities = [str(s).upper() for s in severities if s]
        if not valid_severities:
            return 'MEDIUM'
        severities_sorted = sorted(valid_severities, key=lambda s: order.get(s, 4))
        return severities_sorted[0]
    
    def _highest_confidence(self, confidences: List[str]) -> str:
        """Return the highest confidence from a list"""
        if not confidences:  # FIX: Handle empty list
            return 'MEDIUM'
        order = {'HIGH': 0, 'MEDIUM': 1, 'LOW': 2}
        # FIX: Filter out None values and ensure strings
        valid_confidences = [str(c).upper() for c in confidences if c]
        if not valid_confidences:
            return 'MEDIUM'
        confidences_sorted = sorted(valid_confidences, key=lambda c: order.get(c, 3))
        return confidences_sorted[0]
    
    def _severity_order(self, severity: str) -> int:
        """Return sort order for severity"""
        order = {'CRITICAL': 0, 'HIGH': 1, 'MEDIUM': 2, 'LOW': 3}
        return order.get(severity, 4)
    
    def _calculate_scores(self, findings: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        """Calculate initial confidence scores for findings"""
        
        for finding in findings:
            score = self._calculate_single_score(finding)
            finding['confidence_score'] = score
        
        return findings
    
    def _calculate_single_score(self, finding: Dict[str, Any]) -> float:
        """Calculate confidence score for a single finding (0-100)"""
        
        score = 50.0  # Base score
        
        # Boost for multi-tool detection (+20)
        if finding.get('multi_tool_detection'):
            score += 20
        
        # Boost based on confidence level
        confidence = finding.get('confidence', 'MEDIUM')
        if confidence == 'HIGH':
            score += 15
        elif confidence == 'MEDIUM':
            score += 5
        
        # Boost for public/unauthenticated access (+15)
        if finding.get('is_public'):
            score += 15
        
        # Boost for missing security controls
        if finding.get('has_nonce') is False:
            score += 10
        if finding.get('has_capability') is False:
            score += 10
        
        # Penalty for test/vendor files (-30)
        # BUG-FIX-11: Normalize path separators so Windows backslash paths
        # are correctly penalized (previously '\\vendor\\' was not matched).
        file_path = finding.get('file', '')
        file_path_normalized = file_path.replace('\\', '/')
        if any(skip in file_path_normalized for skip in ['/test/', '/tests/', '/vendor/', '/example/']):
            score -= 30
        
        # Boost for main plugin file (+10)
        plugin = finding.get('plugin', '')
        if plugin and plugin.lower() in file_path.lower():
            score += 10
        
        # Severity-based adjustment
        severity = finding.get('severity', 'MEDIUM')
        if severity == 'CRITICAL':
            score += 10
        elif severity == 'HIGH':
            score += 5
        
        # Cap score at 0-100
        return max(0, min(100, score))
    
    def aggregate_by_plugin(self, findings: List[Dict[str, Any]]) -> Dict[str, List[Dict[str, Any]]]:
        """Group findings by plugin"""
        
        by_plugin: Dict[str, List[Dict[str, Any]]] = defaultdict(list)
        
        for finding in findings:
            plugin = finding.get('plugin', 'unknown')
            by_plugin[plugin].append(finding)
        
        return dict(by_plugin)
    
    def get_statistics(self, findings: List[Dict[str, Any]]) -> Dict[str, Any]:
        """Generate statistics about aggregated findings"""
        
        total = len(findings)
        
        by_severity = defaultdict(int)
        by_type = defaultdict(int)
        by_tool = defaultdict(int)
        by_plugin = defaultdict(int)
        
        multi_tool_count = 0
        high_confidence_count = 0
        
        for finding in findings:
            by_severity[finding.get('severity', 'UNKNOWN')] += 1
            by_type[finding.get('type', 'UNKNOWN')] += 1
            by_plugin[finding.get('plugin', 'unknown')] += 1
            
            for tool in finding.get('tools_found', [finding.get('tool', 'unknown')]):
                by_tool[tool] += 1
            
            if finding.get('multi_tool_detection'):
                multi_tool_count += 1
            
            if finding.get('confidence_score', 0) >= 80:
                high_confidence_count += 1
        
        return {
            'total_findings': total,
            'by_severity': dict(by_severity),
            'by_type': dict(sorted(by_type.items(), key=lambda x: -x[1])[:20]),
            'by_tool': dict(by_tool),
            'by_plugin': dict(sorted(by_plugin.items(), key=lambda x: -x[1])[:20]),
            'multi_tool_detections': multi_tool_count,
            'high_confidence_count': high_confidence_count,
            'critical_count': by_severity.get('CRITICAL', 0),
            'high_count': by_severity.get('HIGH', 0)
        }

