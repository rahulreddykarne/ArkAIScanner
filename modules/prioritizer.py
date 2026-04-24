#!/usr/bin/env python3
"""
Stage 5: Prioritization & CVE Candidate Selection
Calculates final priority scores and flags potential CVE candidates
Enhanced for 4-Stage LLM Pipeline support
"""

from typing import List, Dict, Any
import logging

logger = logging.getLogger(__name__)


class VulnerabilityPrioritizer:
    """Prioritize vulnerabilities and identify CVE candidates"""
    
    def __init__(self, config: Dict[str, Any]):
        self.config = config
        
        # ARCH FIX: Cache config at init
        prioritization_config = config.get('prioritization', {})
        self.cve_threshold = prioritization_config.get('cve_candidate_threshold', 85)
        self.min_cvss_critical = prioritization_config.get('min_cvss_for_critical', 9.0)
        self.min_confidence_cve = prioritization_config.get('min_confidence_for_cve', 90)
        
        # ARCH FIX: Allow configurable weights with defaults
        # Fix 7: stage_depth raised to 0.20 (most reliable signal — multi-model agreement)
        # Fix 7: llm_confidence lowered to 0.25 (stage_depth now carries more responsibility)
        default_weights = {
            'llm_confidence': 0.25,   # was 0.35 — reduced since stage_depth carries more
            'cvss_score': 0.30,
            'multi_tool': 0.10,
            'file_importance': 0.10,
            'exploitability': 0.05,
            'stage_depth': 0.20        # was 0.10 — increased: most reliable multi-stage signal
        }
        self.weights = prioritization_config.get('weights', default_weights)
        
        # ARCH FIX: Validate weights sum to 1.0
        weight_sum = sum(self.weights.values())
        if abs(weight_sum - 1.0) > 0.01:
            logger.warning(f"[Prioritizer] Weights sum to {weight_sum:.2f}, expected 1.0")
        
        # FIX NEW-1: Validate all required weight keys exist
        required_keys = {'llm_confidence', 'cvss_score', 'multi_tool', 
                         'file_importance', 'exploitability', 'stage_depth'}
        missing_keys = required_keys - set(self.weights.keys())
        if missing_keys:
            logger.error(f"[Prioritizer] Missing weight keys: {missing_keys}. Using defaults.")
            for key in missing_keys:
                self.weights[key] = default_weights.get(key, 0.0)
        
        logger.info(f"[Prioritizer] Initialized - CVE threshold: {self.cve_threshold}")
        logger.debug(f"[Prioritizer] Weights: {self.weights}")
    
    def prioritize(self, findings: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        """
        Prioritize vulnerabilities and identify CVE candidates
        
        Calculates priority scores, categorizes by severity, and flags CVE candidates.
        Modifies findings in-place and returns the sorted list.
        
        Returns:
            List of prioritized findings (sorted by priority_score, descending)
        """
        # FLOW-011 FIX: Handle empty input gracefully
        if not findings or len(findings) == 0:
            logger.warning("[Prioritizer] No findings to prioritize - input list is empty")
            return []
        
        logger.info(f"[Prioritizer] Starting prioritization for {len(findings)} findings")
        
        for finding in findings:
            # FIRST: Calculate CVSS once and cache it
            finding['cvss_score'] = self._get_or_estimate_cvss(finding)
            
            # Calculate priority score
            priority_score = self._calculate_priority_score(finding)
            finding['priority_score'] = priority_score
            
            # Categorize by severity based on CVSS (uses cached value)
            finding['severity_category'] = self._categorize_severity(finding)
            
            # Flag CVE candidates
            finding['is_cve_candidate'] = self._is_cve_candidate(finding)
        
        # Sort by priority score (descending)
        findings.sort(key=lambda f: f.get('priority_score', 0), reverse=True)
        
        # Extract CVE candidates for logging
        cve_candidates = [f for f in findings if f.get('is_cve_candidate')]
        
        # Log statistics
        critical = [f for f in findings if f.get('severity_category') == 'CRITICAL']
        
        logger.info(f"[Prioritizer] Processed {len(findings)} findings")
        logger.info(f"[Prioritizer] CVE candidates: {len(cve_candidates)}")
        logger.info(f"[Prioritizer] Critical severity: {len(critical)}")
        
        return findings
    
    def _get_best_llm_confidence(self, finding: Dict[str, Any]) -> float:
        """Get aggregated LLM confidence, rewarding multi-stage agreement.
        
        Fix 10: Instead of taking the single highest stage value (which hides
        whether models agreed or disagreed), this computes a weighted average
        across all stages and applies an agreement bonus when multiple stages
        return consistent high-confidence results.
        """
        
        stage_confidences = []
        for stage_num in [1, 2, 3, 4]:
            stage_conf = finding.get(f'stage{stage_num}_confidence')
            if stage_conf is not None:
                try:
                    stage_confidences.append(float(stage_conf))
                except (TypeError, ValueError):
                    pass
        
        if stage_confidences:
            avg = sum(stage_confidences) / len(stage_confidences)
            # Agreement bonus: each additional stage adds up to +5% (capped at +15%)
            # Rationale: 3 models at 80% agreement is more reliable than 1 model at 90%
            bonus = min(1.15, 1.0 + 0.05 * (len(stage_confidences) - 1))
            return min(100.0, avg * bonus)
        
        # Fallback to legacy fields
        llm_confidence = finding.get('llm_confidence', finding.get('confidence_score', 50))
        
        # Handle string confidences
        if isinstance(llm_confidence, str):
            logger.warning(f"[Prioritizer] String confidence '{llm_confidence}' in finding (should be numeric). Using fallback mapping.")
            return {'HIGH': 90, 'MEDIUM': 60, 'LOW': 30}.get(llm_confidence.upper(), 50)
        
        try:
            return float(llm_confidence)
        except (TypeError, ValueError):
            return 50.0
    
    def _get_stage_depth(self, finding: Dict[str, Any]) -> int:
        """Count how many LLM stages this finding passed (0-4)
        
        FIXED: Actually counts stages passed instead of returning highest stage number.
        Previous logic would give the same score to a finding that passed all 4 stages
        vs. a finding that only passed stage 4 (skipping 1-3).
        """
        
        # Count actual stages passed
        count = 0
        for stage_num in [1, 2, 3, 4]:
            verdict = finding.get(f'stage{stage_num}_final_verdict')
            if verdict == 'YES':
                count += 1
        
        # If no 4-stage data, check legacy 2-stage
        if count == 0:
            if finding.get('llm2_verdict') == 'YES':
                count = 2
            elif finding.get('llm1_verdict') == 'YES':
                count = 1
            elif finding.get('llm_final') == 'YES':
                count = 2  # Assume 2-stage if llm_final is YES
        
        # FIXED: Return 0 for no LLM validation instead of misleading default of 1 (FLAW 8)
        return count
    
    def _get_or_estimate_cvss(self, finding: Dict[str, Any]) -> float:
        """Get existing CVSS or estimate it (cached)"""
        
        # Check if already set
        cvss = finding.get('cvss_score')
        if cvss is not None:
            try:
                return float(cvss)
            except (TypeError, ValueError):
                pass
        
        # Check LLM-provided CVSS
        llm_cvss = finding.get('llm_cvss')
        if llm_cvss is not None:
            try:
                return float(llm_cvss)
            except (TypeError, ValueError):
                pass
        
        # Estimate CVSS
        return self._estimate_cvss(finding)
    
    def _calculate_priority_score(self, finding: Dict[str, Any]) -> float:
        """Calculate final priority score (0-100)
        
        FIXED: Simplified calculation to be more obviously correct (FLAW 4).
        Each component now clearly produces 0-100 value before weighting.
        """
        
        # Normalize all components to 0-100 scale
        components = {}
        
        # 1. LLM Confidence (25%) - Already 0-100
        components['llm_confidence'] = self._get_best_llm_confidence(finding)
        
        # 2. CVSS Score (30%) - Convert 0-10 to 0-100
        cvss = finding.get('cvss_score', 5.0)
        try:
            cvss = float(cvss) if cvss is not None else 5.0
        except (TypeError, ValueError):
            cvss = 5.0
        components['cvss_score'] = (cvss / 10.0) * 100
        
        # 3. Multi-tool Detection (10%) - Scale based on agreement (IMPROVEMENT #8)
        # Instead of binary 0/100, we reward findings flagged by multiple independent tools
        detected_by = finding.get('detected_by', [])
        if detected_by and len(detected_by) > 1:
            tools_count = len(detected_by)
            components['multi_tool'] = min(100.0, 33.3 * tools_count)
        else:
            components['multi_tool'] = 100 if finding.get('multi_tool_detection') else 0
        
        # 4. File Importance (10%) - Already 0-100
        components['file_importance'] = self._calculate_file_importance(finding)
        
        # 5. Exploitability (5%) - Already 0-100
        components['exploitability'] = self._calculate_exploitability(finding)
        
        # 6. Stage Depth Bonus (10%) - Convert 0-4 to 0-100
        stage_depth = self._get_stage_depth(finding)
        components['stage_depth'] = (stage_depth / 4.0) * 100 if stage_depth > 0 else 0
        
        # Apply weights and sum (weights must sum to 1.0)
        score = sum(components[key] * self.weights[key] for key in components)
        
        # CRITICAL SEVERITY BONUS: Add extra points for critical findings
        # This ensures that CRITICAL vulnerabilities with high CVSS get priority
        if finding.get('severity_category') == 'CRITICAL' or cvss >= 9.0:
            score = min(100.0, score + 5.0)  # +5 bonus, capped at 100
            
        # IMPROVEMENT #2: Unauthenticated Endpoint Boost
        # Vulnerabilities on public REST/AJAX endpoints are infinitely more exploitable.
        if finding.get('is_public'):
            score = min(100.0, score + 10.0)  # Large base priority boost
        
        # Ensure within bounds
        return min(100.0, max(0.0, score))
    
    def _estimate_cvss(self, finding: Dict[str, Any]) -> float:
        """Estimate CVSS score based on vulnerability characteristics
        
        FIXED: Use vulnerability type as primary factor to avoid circular dependency
        with severity field.
        FIXED (BUG-FIX-7): Use word-boundary regex matching instead of simple `in`
        to prevent broad substring matches (e.g. 'admin' matching 'administration',
        'eval' matching 'evaluate') from inflating CVSS to 9.0.
        """
        import re as _re
        
        vuln_type = finding.get('type', '').lower()
        is_public = finding.get('is_public', False)
        
        # PRIMARY: Determine base score from vulnerability type (most reliable)
        try:
            from modules.utils import CRITICAL_KEYWORDS, HIGH_KEYWORDS, MEDIUM_KEYWORDS
        except ImportError:
            # Fallback if utils not updated yet (safety)
            CRITICAL_KEYWORDS = [
                'sql injection', 'sqli', 'rce', 'command execution', 'remote code',
                'eval', 'unserialize', 'deserial', 'authentication bypass',
                'privilege escalation', 'arbitrary file', 'admin', 'object injection'
            ]
            HIGH_KEYWORDS = [
                'file inclusion', 'lfi', 'rfi', 'path traversal', 'csrf',
                'authorization', 'ssrf', 'xxe', 'upload', 'idor', 'bypass'
            ]
            MEDIUM_KEYWORDS = [
                'xss', 'redirect', 'info disclosure', 'weak crypto', 'race', 
                'dos', 'denial', 'mass assignment'
            ]
        
        # Set base score by vulnerability type
        # BUG-FIX-7: Use word-boundary matching to avoid substring false positives.
        # Without this, 'admin' matches 'administrator', 'eval' matches 'evaluate', etc.
        def _kw_match(keyword: str, text: str) -> bool:
            # Multi-word keywords: phrase-level substring is fine
            if ' ' in keyword:
                return keyword in text
            # Single-word keywords: require word boundary
            return bool(_re.search(r'\b' + _re.escape(keyword) + r'\b', text))
        
        score = 5.0  # Default for unknown types
        
        for crit in CRITICAL_KEYWORDS:
            if _kw_match(crit, vuln_type):
                score = 9.0
                break
        
        if score == 5.0:  # Not critical, check high
            for high in HIGH_KEYWORDS:
                if _kw_match(high, vuln_type):
                    score = 7.5
                    break
        
        if score == 5.0:  # Not critical/high, check medium
            for med in MEDIUM_KEYWORDS:
                if _kw_match(med, vuln_type):
                    score = 5.5
                    break
        
        # SECONDARY: Adjust for public access (IMPROVEMENT #2)
        # Unauthenticated reachable endpoints are the #1 source of exploited CVEs
        if is_public:
            score = min(10.0, score + 1.5)
            
        # TERTIARY: Adjust based on exploitability (IMPROVEMENT #9)
        # A medium vulnerability that is trivial to exploit is worse than a
        # high vulnerability that is nearly impossible.
        exploit_score = self._calculate_exploitability(finding)
        if exploit_score >= 80:  # Trivial/Easy
            score = min(10.0, score + 0.8)
        elif exploit_score <= 30:  # Hard/Impossible
            score = max(0.0, score - 1.0)
        
        return round(score, 1)

    
    def _calculate_file_importance(self, finding: Dict[str, Any]) -> float:
        """Calculate importance based on file location"""
        
        file_path = finding.get('file', '').lower()
        plugin = finding.get('plugin', '').lower()
        
        # Main plugin file
        if plugin and (f"{plugin}.php" in file_path or file_path.endswith(f"/{plugin}.php")):
            return 100
        
        # Core functionality files
        important_patterns = ['admin', 'ajax', 'api', 'auth', 'login', 'upload', 
                            'payment', 'checkout', 'user', 'settings', 'register']
        for pattern in important_patterns:
            if pattern in file_path:
                return 80
        
        # Regular plugin files
        if '/includes/' in file_path or '/src/' in file_path:
            return 60
        
        # Lower importance
        if '/assets/' in file_path or '/css/' in file_path or '/js/' in file_path:
            return 20
        
        return 50
    
    def _calculate_exploitability(self, finding: Dict[str, Any]) -> float:
        """Calculate exploitability score"""
        
        # Check LLM exploitability assessment
        llm_analysis = finding.get('llm_analysis', {})
        if isinstance(llm_analysis, dict):
            llm_exploitability = llm_analysis.get('exploitability', '')
        else:
            llm_exploitability = ''
            
        if isinstance(llm_exploitability, str) and llm_exploitability:
            exploitability_scores = {
                'trivial': 100,
                'easy': 80,
                'moderate': 60,
                'hard': 30,
                'difficult': 30,
                'impossible': 0,
                'theoretical': 10
            }
            return exploitability_scores.get(llm_exploitability.lower(), 50)
        
        # Estimate based on characteristics
        score = 50.0
        
        # Boost for public access
        if finding.get('is_public'):
            score += 20
        
        # Boost for missing security controls
        if finding.get('has_nonce') is False:
            score += 15
        if finding.get('has_capability') is False:
            score += 15
        
        # Boost for known easy exploitation patterns
        vuln_type = finding.get('type', '').lower()
        easy_exploits = ['sql injection', 'xss', 'lfi', 'upload', 'ssrf', 'rce']
        for easy in easy_exploits:
            if easy in vuln_type:
                score += 10
                break
        
        return min(100, score)
    
    def _categorize_severity(self, finding: Dict[str, Any]) -> str:
        """Categorize finding severity based on CVSS (uses cached value)"""
        
        # FIX: Type safety for CVSS
        cvss = finding.get('cvss_score', 5.0)
        try:
            cvss = float(cvss) if cvss is not None else 5.0
        except (TypeError, ValueError):
            cvss = 5.0
        
        if cvss >= 9.0:
            return 'CRITICAL'
        elif cvss >= 7.0:
            return 'HIGH'
        elif cvss >= 4.0:
            return 'MEDIUM'
        return 'LOW'
    
    def _is_cve_candidate(self, finding: Dict[str, Any]) -> bool:
        """Determine if finding is a CVE candidate (FIXED LOGIC)"""
        
        priority_score = finding.get('priority_score', 0)
        llm_confidence = self._get_best_llm_confidence(finding)
        stage_depth = self._get_stage_depth(finding)
        
        exploitability = 'moderate'
        llm_analysis = finding.get('llm_analysis', {})
        if isinstance(llm_analysis, dict):
            exploitability = llm_analysis.get('exploitability', 'moderate')
        if exploitability and isinstance(exploitability, str):
            exploitability = exploitability.lower()
        else:
            exploitability = 'moderate'
        
        easy_exploits = ['trivial', 'easy']
        
        # CVE candidate criteria (FIXED: Changed OR to AND for confidence check)
        criteria_met = 0
        
        # Criterion 1: High priority score
        if priority_score >= self.cve_threshold:
            criteria_met += 1
        
        # Criterion 2: High confidence AND/OR multi-tool detection
        # FIXED: Both conditions must be considered properly
        if llm_confidence >= self.min_confidence_cve:
            criteria_met += 1
        elif finding.get('multi_tool_detection', False) and llm_confidence >= 70:
            # Multi-tool can substitute for high confidence, but only if confidence is reasonable
            criteria_met += 1
        
        # Criterion 3: Easy exploitability or public access
        if exploitability in easy_exploits or finding.get('is_public', False):
            criteria_met += 1
        
        # Criterion 4: Multi-stage verification (4-stage pipeline bonus)
        # FIXED: Use tiered approach instead of strict >= 3 requirement (FLAW 6)
        if stage_depth >= 4:
            criteria_met += 2  # All stages passed = 2 points (strong signal)
        elif stage_depth >= 2:
            criteria_met += 1  # At least 2 stages = 1 point (moderate signal)
        
        # Need to meet at least 2 criteria (out of 4-5 possible points)
        return criteria_met >= 2
    
    def get_top_findings(self, findings: List[Dict[str, Any]], 
                         limit: int = 10) -> List[Dict[str, Any]]:
        """Get top N findings by priority"""
        return findings[:limit]
    
    def get_cve_candidates(self, findings: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        """Get all CVE candidates"""
        return [f for f in findings if f.get('is_cve_candidate')]
    
    def get_by_severity(self, findings: List[Dict[str, Any]], 
                        severity: str) -> List[Dict[str, Any]]:
        """Get findings by severity category"""
        return [f for f in findings if f.get('severity_category') == severity]
    
    def generate_summary(self, findings: List[Dict[str, Any]]) -> Dict[str, Any]:
        """Generate prioritization summary"""
        
        cve_candidates = self.get_cve_candidates(findings)
        
        by_severity = {
            'CRITICAL': len([f for f in findings if f.get('severity_category') == 'CRITICAL']),
            'HIGH': len([f for f in findings if f.get('severity_category') == 'HIGH']),
            'MEDIUM': len([f for f in findings if f.get('severity_category') == 'MEDIUM']),
            'LOW': len([f for f in findings if f.get('severity_category') == 'LOW'])
        }
        
        # Stage depth distribution (4-stage pipeline aware)
        # BUG-FIX-14: Include depth 0 so findings never verified by LLM are counted.
        by_stage_depth = {0: 0, 1: 0, 2: 0, 3: 0, 4: 0}
        for f in findings:
            depth = self._get_stage_depth(f)
            by_stage_depth[depth] = by_stage_depth.get(depth, 0) + 1
        
        avg_priority = sum(f.get('priority_score', 0) for f in findings) / len(findings) if findings else 0
        avg_cvss = sum(f.get('cvss_score', 0) for f in findings) / len(findings) if findings else 0
        
        return {
            'total_findings': len(findings),
            'cve_candidates': len(cve_candidates),
            'by_severity': by_severity,
            'by_stage_depth': by_stage_depth,
            'average_priority_score': round(avg_priority, 2),
            'average_cvss': round(avg_cvss, 2),
            'top_10_priority': [
                {
                    'type': f.get('type'),
                    'file': f.get('file'),
                    'priority_score': f.get('priority_score'),
                    'cvss': f.get('cvss_score'),
                    'stage_depth': self._get_stage_depth(f),
                    'is_cve_candidate': f.get('is_cve_candidate')
                }
                for f in findings[:10]
            ]
        }
