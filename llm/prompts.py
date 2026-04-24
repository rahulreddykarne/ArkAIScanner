#!/usr/bin/env python3
"""
LLM Prompt Templates for Vulnerability Analysis
Designed for DeepSeek Coder model
"""

import re
from typing import Dict, Any


def build_vulnerability_analysis_prompt(finding: Dict[str, Any], 
                                        context: str,
                                        full_function: str) -> str:
    """Build detailed analysis prompt for LLM"""
    
    vuln_type = finding.get('type', 'Unknown')
    file_path = finding.get('file', 'Unknown')
    line_number = finding.get('line', 'Unknown')
    tool = finding.get('tool', 'Unknown')
    code = finding.get('code', '')
    severity = finding.get('severity', 'Unknown')
    
    template = f"""You are an expert security researcher analyzing PHP code for vulnerabilities in WordPress plugins.

VULNERABILITY CANDIDATE:
Type: {vuln_type}
File: {file_path}
Line: {line_number}
Scanner: {tool}
Initial Severity: {severity}

SUSPECT CODE SNIPPET:
```php
{code[:500] if code else 'No code available'}
```

SURROUNDING CONTEXT (10 lines before/after):
```php
{context[:1500] if context else 'No context available'}
```

FULL FUNCTION CONTAINING THE ISSUE:
```php
{full_function[:3000] if full_function else 'Function extraction failed'}
```

ANALYSIS INSTRUCTIONS:
1. **Analyze Context**: Use the 'SURROUNDING CONTEXT' and 'FULL FUNCTION' to find variable definitions, early returns, and security checks (nonces, capabilities) that might be outside the snippet. Pay special attention to global state or `$wpdb` usage.
2. **Trace Data Flow**: Identify the SPECIFIC tainted variable (source) and where it flows to (sink). E.g., `$_GET['id']` → `$id` → `$wpdb->query($id)`. 
   - You MUST write out this full chain in your reasoning.
   - If the source is an Admin or highly-privileged user (e.g. `$user->ID`), it is NOT user-controllable input.
3. **Check Sanitization ON THE TAINTED PATH**: A sanitizer is only effective if it is applied to the SAME variable that reaches the sink.
   - If `intval($_GET['id'])` is used before a SQL query, that specific input IS sanitized → consider FALSE_POSITIVE.
   - If `intval($other_var)` appears elsewhere but the tainted variable `$_GET['id']` flows unsanitized → still VULNERABLE.
   - Type casting (e.g., `(int) $id`) counts as perfect sanitization for SQL injection.
4. **Determine Verdict**:
   - If the sanitizer is applied directly to the tainted variable before the sink → **FALSE_POSITIVE**.
   - If input is not user-controlled (hardcoded, admin-only, or comes from trusted internal source) → **FALSE_POSITIVE**.
   - If code is in a test/vendor directory or appears to be a stub → **FALSE_POSITIVE**.
   - Only mark VULNERABLE if you are certain exploitation is possible by an attacker.
5. **Authorization Check**: Separately verify if proper capability checks (`current_user_can`) AND nonce verification (`wp_verify_nonce` or `check_ajax_referer`) BOTH exist in the call path.
   - Missing Nonce = CSRF vulnerability (if state-changing).
   - Missing Capability = Broken Access Control (if restricted action).
6. **Create POC Steps**: If VULNERABLE, provide detailed step-by-step POC instructions including:
   - Expected responses
   - How to verify successful exploitation
7. **CVE Metadata**: Provide standardized CVE fields:
   - `cwe_id`: The most specific CWE (e.g., CWE-79, CWE-89, CWE-22, CWE-862).
   - `cvss_vector`: A CVSSv3.1 vector string (e.g., AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H).
   - `is_unauthenticated`: true if exploit requires NO login (PR:N).
   - `affected_wp_versions`: Usually "all" unless specific WP core functions are used.

RESPOND ONLY WITH VALID JSON IN THIS EXACT FORMAT (Reasoning FIRST):

**JSON FORMATTING RULES (your response will be parsed with json.loads()):**
- Use `\\n` (backslash-n) for newlines in strings, NEVER literal line breaks
- Use `\\t` (backslash-t) for tabs, NEVER literal tab characters
- Escape backslashes: `\\\\`, quotes: `\\"`, forward slashes: `\\/`
- Do NOT include control characters (ASCII 0x00-0x1F) in string values
- Keep reasoning under 100 words - be concise but complete

**EXAMPLE RESPONSE:**
{{
    "reasoning": "1. Source: $_GET['id'] is user-controlled. 2. Sanitization: intval() applied before SQL query. 3. Conclusion: FALSE_POSITIVE - properly sanitized integer.",
    "data_flow": "User input -> $_GET['id'] -> intval() -> SQL query",
    "sanitization_present": ["intval()"],
    "security_controls": ["Integer sanitization"],
    "verdict": "FALSE_POSITIVE",
    "confidence": 95,
    "severity": "LOW",
    "cvss_score": 0.0,
    "cwe_id": "CWE-000",
    "cvss_vector": "AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N",
    "is_unauthenticated": false,
    "affected_wp_versions": "all",
    "exploitability": "impossible",
    "attack_scenario": "",
    "poc_steps": [],
    "testing_instructions": "Not applicable - input is properly sanitized",
    "expected_outcome": "",
    "false_positive_reason": "Input is sanitized with intval() before use in SQL query",
    "recommended_fix": ""
}}

**YOUR RESPONSE (follow the same structure):**
{{
    "reasoning": "<1. Source? 2. Sanitization? 3. Conclusion>",
    "data_flow": "<how user input flows to the vulnerable sink>",
    "sanitization_present": ["<list of protections found>"],
    "security_controls": ["<list of security controls>"],
    "verdict": "VULNERABLE" or "FALSE_POSITIVE",
    "confidence": <number 0-100>,
    "severity": "CRITICAL" or "HIGH" or "MEDIUM" or "LOW",
    "cvss_score": <number 0.0-10.0>,
    "cwe_id": "<e.g., CWE-79>",
    "cvss_vector": "<e.g., AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H>",
    "is_unauthenticated": true or false,
    "affected_wp_versions": "<'all' or specific range>",
    "exploitability": "trivial" or "easy" or "moderate" or "hard" or "impossible",
    "attack_scenario": "<step-by-step exploitation if vulnerable>",
    "poc_steps": ["<Step 1: Description>", "<Step 2: Description>", "..."],
    "testing_instructions": "<Detailed methodology for creating and testing a POC, including setup, execution, and verification>",
    "expected_outcome": "<What a successful exploit would demonstrate>",
    "false_positive_reason": "<why it's a false positive, if applicable>",
    "recommended_fix": "<code suggestion to fix the vulnerability>"
}}

CONFIDENCE RUBRIC:
- 90-100: Proven exploit path, no sanitization, clear user input.
- 70-89: Highly likely vulnerable, but complex data flow.
- <70: Uncertain or potential false positive.

IMPORTANT:
- Reasoning MUST come first to ensure you think before deciding.
- A sanitizer function (`esc_html`, `esc_attr`, `wp_kses`, `intval`, `$wpdb->prepare`) is only protective if it wraps the EXACT tainted variable that reaches the vulnerable sink. Finding these functions elsewhere in the code does NOT make the finding a FALSE_POSITIVE.
- Always trace the variable from its user-controlled source all the way to the dangerous sink before deciding.
- Your response will be parsed with json.loads() - ensure it's valid JSON."""

    return template


def build_quick_filter_prompt(finding: Dict[str, Any], context: str) -> str:
    """Build quick pre-filter prompt for faster analysis with smaller model"""
    
    vuln_type = finding.get('type', 'Unknown')
    code = finding.get('code', '')
    file_path = finding.get('file', '')
    
    # Check for obvious false positive indicators
    fp_indicators = []
    if 'vendor/' in file_path.lower():
        fp_indicators.append('vendor directory')
    if 'test/' in file_path.lower() or '/tests/' in file_path.lower():
        fp_indicators.append('test directory')
    if 'example' in file_path.lower():
        fp_indicators.append('example code')
    if '.min.js' in file_path.lower():
        fp_indicators.append('minified JS')
    
    fp_note = f" NOTE: File has indicators: {', '.join(fp_indicators)}" if fp_indicators else ""
    
    template = f"""Quick security analysis of PHP code.{fp_note}

Vulnerability Type: {vuln_type}
File: {file_path}

Code:
```php
{code[:300] if code else 'No code'}
```

Context:
```php
{context[:500] if context else 'No context'}
```

Is this likely a real vulnerability? Consider:
- Is there ALREADY sanitization present ON the tainted variable? (esc_, sanitize_, prepare, intval, absint, typecast)
- Is the source variable under FULL user control? (Admin sources like $user->ID are not)
- Is there proper authorization? (current_user_can + wp_verify_nonce)
- Is the code in a test/vendor directory?

**JSON FORMATTING RULES:**
- Use `\\n` (backslash-n) for newlines, NEVER literal line breaks
- Keep quick_reason under 20 words
- Your response will be parsed with json.loads()

RESPOND WITH JSON:
{{
    "likely_vulnerable": true or false,
    "confidence": <number 0-100>,
    "quick_reason": "<one sentence explanation>"
}}"""
    
    return template


def build_exploit_enhancement_prompt(finding: Dict[str, Any], 
                                     base_exploit: str) -> str:
    """Build prompt to enhance exploit with LLM-generated details"""
    
    vuln_type = finding.get('type', 'Unknown')
    
    template = f"""You are a security researcher writing a proof-of-concept exploit.

VULNERABILITY: {vuln_type}
FILE: {finding.get('file', 'Unknown')}
LINE: {finding.get('line', 'Unknown')}

BASE EXPLOIT CODE:
```python
{base_exploit[:2000]}
```

Enhance this exploit with:
1. More detailed usage instructions
2. Multiple payload variations
3. Success/failure detection logic
4. Tips for bypassing common WAF rules

**JSON FORMATTING RULES:**
- Use `\\n` (backslash-n) for newlines in code, NEVER literal line breaks
- Escape backslashes and quotes properly
- Your response will be parsed with json.loads()

RESPOND WITH JSON:
{{
    "enhanced_exploit": "<full enhanced exploit code>",
    "payloads": ["<list>", "<of>", "<payload>", "<variations>"],
    "waf_bypass_tips": ["<tip1>", "<tip2>"],
    "success_indicators": ["<what to look for>"],
    "failure_indicators": ["<what indicates failure>"]
}}"""
    
    return template


def build_batch_analysis_prompt(findings: list, max_findings: int = 5) -> str:
    """Build prompt for batch analysis of multiple findings"""
    
    findings_text = ""
    for i, f in enumerate(findings[:max_findings], 1):
        findings_text += f"""
Finding #{i}:
- Type: {f.get('type', 'Unknown')}
- File: {f.get('file', 'Unknown')}
- Line: {f.get('line', 'Unknown')}
- Code: {str(f.get('code', ''))[:150]}
---
"""
    
    template = f"""Analyze these {min(len(findings), max_findings)} vulnerability candidates.

{findings_text}

**JSON FORMATTING RULES:**
- Use `\\n` (backslash-n) for newlines, NEVER literal line breaks
- Keep brief_reason under 30 words
- Reasoning MUST come first in brief_reason
- Your response will be parsed with json.loads()

For EACH finding, respond with:
{{
    "finding_1": {{"brief_reason": "1. Source? 2. Sanitization? 3. Verdict", "verdict": "VULNERABLE/FALSE_POSITIVE", "confidence": 0-100, "severity": "CRITICAL/HIGH/MEDIUM/LOW"}},
    "finding_2": {{...}},
    ...
}}

}}

Be concise but accurate. Focus on data flow from user-controllable source to sink, and ensure sanitization wraps the exact variable used in the vulnerable operation."""
    
    return template


# Pre-built responses for common false positive patterns
COMMON_FALSE_POSITIVES = {
    'vendor_directory': {
        'verdict': 'FALSE_POSITIVE',
        'confidence': 95,
        'false_positive_reason': 'Code is in vendor directory - third-party library, not plugin code'
    },
    'test_directory': {
        'verdict': 'FALSE_POSITIVE', 
        'confidence': 90,
        'false_positive_reason': 'Code is in test directory - not production code'
    },
    'example_code': {
        'verdict': 'FALSE_POSITIVE',
        'confidence': 85,
        'false_positive_reason': 'Code appears to be example/documentation, not actual functionality'
    },
    'properly_sanitized': {
        'verdict': 'FALSE_POSITIVE',
        'confidence': 90,
        'false_positive_reason': 'Input is properly sanitized before use'
    },
    'proper_authorization': {
        'verdict': 'FALSE_POSITIVE',
        'confidence': 85,
        'false_positive_reason': 'Proper capability checks and nonce verification present'
    }
}


def get_quick_fp_response(finding: Dict[str, Any]) -> Dict[str, Any]:
    """Get quick false positive response without LLM for obvious cases.
    
    IMPORTANT: Only returns a definitive FP response for cases where we are
    highly certain (e.g. vendor/test paths, or sanitizer applied to the exact
    tainted variable). For ambiguous cases, returns None so the LLM decides.
    """
    
    file_path = finding.get('file', '').lower()
    code = finding.get('code', '')  # Keep original case for regex
    tainted_variable = finding.get('tainted_variable', '')  # Variable name like '$user_id'
    
    # Vendor directory — very reliable signal
    if 'vendor/' in file_path or '/vendor/' in file_path:
        return COMMON_FALSE_POSITIVES['vendor_directory']
    
    # Test directory — reliable signal
    if '/test/' in file_path or '/tests/' in file_path or '/test_' in file_path:
        return COMMON_FALSE_POSITIVES['test_directory']
    
    # Example files — reliable signal
    if '/example' in file_path or '/demo' in file_path or '/sample' in file_path:
        return COMMON_FALSE_POSITIVES['example_code']
    
    # Only do quick sanitization check if we know which variable is tainted.
    # Without knowing the tainted variable we cannot confirm the sanitizer applies to it.
    if tainted_variable and code:
        # Escape the variable name for use in regex (e.g. '$id' -> '\$id')
        escaped_var = re.escape(tainted_variable)
        # Build pattern: sanitizer( $tainted_var or (int) $tainted_var
        sanitizer_pattern = (
            r'(?:esc_html|esc_attr|esc_url|esc_sql|sanitize_text_field|'
            r'sanitize_email|sanitize_key|wp_kses|wp_kses_post|'
            r'absint|intval|floatval|\$wpdb\s*->\s*prepare)'
            r'\s*\([^)]*' + escaped_var + r'|'
            r'\(\s*(?:int|integer|float|bool|boolean)\s*\)\s*' + escaped_var
        )
        if re.search(sanitizer_pattern, code, re.IGNORECASE):
            return COMMON_FALSE_POSITIVES['properly_sanitized']
    
    # Do NOT do a broad "sanitizer anywhere in code" check — this causes false
    # negatives when the sanitizer protects a DIFFERENT variable, not the tainted one.
    
    # Not an obvious false positive — needs LLM analysis
    return None


def build_executive_summary_prompt(stats: Dict[str, Any], top_findings: list) -> str:
    """Build prompt for generating a high-level executive summary"""
    
    findings_text = ""
    for i, f in enumerate(top_findings[:5], 1):
        findings_text += f"- {f.get('type')} in {f.get('file')} (Severity: {f.get('severity')})\n"
    
    template = f"""You are a Lead Security Auditor writing an Executive Summary for a WordPress plugin security scan.

SCAN STATISTICS:
- Total Findings: {stats.get('total_findings')}
- Critical: {stats.get('by_severity', {}).get('CRITICAL', 0)}
- High: {stats.get('by_severity', {}).get('HIGH', 0)}
- Medium: {stats.get('by_severity', {}).get('MEDIUM', 0)}
- False Positives Filtered: {stats.get('false_positives', 0)}

TOP RISKS IDENTIFIED:
{findings_text}

INSTRUCTIONS:
Write a professional, 1-paragraph Executive Summary (approx. 100 words).
- Highlight the most critical risks found.
- Mention the overall security posture (e.g., "Poor", "Moderate", "Good").
- If there are 0 critical/high issues, praise the code quality.
- Do NOT use markdown formatting (bold/italic), just plain text.
- Be direct and actionable.

EXECUTIVE SUMMARY:"""
    return template
