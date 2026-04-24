#!/usr/bin/env python3
"""
LLM Response Parser
Parses and validates JSON responses from the LLM
"""

import json
import re
from typing import Dict, Any, Optional
import logging

# Import at top level for use in repair_json

logger = logging.getLogger(__name__)


def parse_llm_response(response: str) -> Dict[str, Any]:
    """
    Parse JSON from LLM response, handling various formats and errors
    """
    
    if not response:
        return {
            'verdict': 'UNKNOWN',
            'confidence': 0,
            'reasoning': 'Empty response from LLM'
        }
    
    # Try to extract JSON from the response
    json_str = extract_json(response)
    
    if not json_str:
        logger.warning(f"Could not extract JSON from LLM response (length: {len(response)} chars)")
        logger.debug(f"Response preview (first 200 chars): {response[:200]}")
        return {
            'verdict': 'UNKNOWN',
            'confidence': 0,
            'reasoning': 'Could not extract JSON from response'
        }
    
    try:
        parsed = json.loads(json_str)
        validated = validate_response(parsed)
        return validated
    except json.JSONDecodeError as e:
        # Try aggressive JSON repair before giving up
        repaired_json = repair_json(json_str, e)
        if repaired_json and repaired_json != json_str:
            try:
                parsed = json.loads(repaired_json)
                validated = validate_response(parsed)
                # Only log at debug level if repair succeeded (don't spam warnings)
                logger.debug(f"Successfully repaired JSON after parse error: {e.msg} at position {e.pos}")
                return validated
            except json.JSONDecodeError as e2:
                # Repair failed, continue to log warning below
                logger.debug(f"JSON repair attempt failed: {e2.msg} at position {e2.pos}")
        
        # Only log warning if repair failed or wasn't attempted
        # Reduce frequency by only logging every Nth error to avoid log spam
        logger.warning(f"JSON decode error (could not repair): {e.msg} at position {e.pos} (line {e.lineno}, column {e.colno})")
        
        # Show context around error position (debug level only to reduce noise)
        if json_str and e.pos is not None and e.pos < len(json_str):
            start = max(0, e.pos - 100)
            end = min(len(json_str), e.pos + 100)
            logger.debug(f"Error context: ...{json_str[start:end]}...")
            logger.debug(f"Character at error position: {repr(json_str[e.pos]) if e.pos < len(json_str) else 'EOF'}")
        
        logger.debug(f"Failed JSON (first 500 chars): {json_str[:500] if json_str else 'None'}")
        logger.debug(f"Failed JSON (last 200 chars): {json_str[-200:] if json_str else 'None'}")
        return {
            'verdict': 'UNKNOWN',
            'confidence': 0,
            'reasoning': f'JSON parse error: {str(e)}'
        }


def extract_json(text: str) -> Optional[str]:
    """
    Extract JSON object from text, handling various LLM output formats
    """
    
    # First, try to parse the entire response as JSON
    text = text.strip()
    if text.startswith('{') and text.endswith('}'):
        return sanitize_json_string(text)
    
    # Try to find JSON in code blocks
    code_block_patterns = [
        r'```json\s*\n?(.*?)\n?```',  # ```json ... ```
        r'```\s*\n?(.*?)\n?```',       # ``` ... ```
        r'`(.*?)`'                      # `...`
    ]
    
    for pattern in code_block_patterns:
        match = re.search(pattern, text, re.DOTALL)
        if match:
            potential_json = match.group(1).strip()
            if potential_json.startswith('{') and '}' in potential_json:
                # Find matching closing brace
                complete_json = find_complete_json(potential_json)
                return sanitize_json_string(complete_json) if complete_json else None
    
    # BUG-FIX-13: The old regex below only supports 1 level of nesting, so LLM
    # responses with deeper nesting (e.g. reasoning dicts inside the top-level
    # object) were silently truncated to malformed JSON.
    # Use brace-counting find_complete_json() instead, which handles any depth.
    start = text.find('{')
    if start >= 0:
        complete_json = find_complete_json(text[start:])
        return sanitize_json_string(complete_json) if complete_json else None
    
    return None


def find_complete_json(text: str) -> Optional[str]:
    """
    Find complete JSON object by matching braces
    """
    
    if not text.startswith('{'):
        return None
    
    depth = 0
    in_string = False
    escape_next = False
    
    for i, char in enumerate(text):
        if escape_next:
            escape_next = False
            continue
        
        if char == '\\':
            escape_next = True
            continue
        
        if char == '"' and not escape_next:
            in_string = not in_string
            continue
        
        if in_string:
            continue
        
        if char == '{':
            depth += 1
        elif char == '}':
            depth -= 1
            if depth == 0:
                return text[:i+1]
    
    return None


def strip_control_characters(text: str) -> str:
    """
    Remove or escape ASCII control characters (0x00-0x1F) that break JSON parsing.
    Preserves valid JSON escape sequences.
    """
    if not text:
        return text
    
    result = []
    for char in text:
        code = ord(char)
        # Keep printable characters and valid whitespace
        if code >= 0x20 or char in ('\t', '\n', '\r'):
            result.append(char)
        # Skip other control characters (0x00-0x1F)
        else:
            logger.debug(f"Stripped control character: 0x{code:02x}")
    
    return ''.join(result)


def heal_json_string(json_str: str) -> str:
    """
    Attempt to heal common JSON malformations from LLM responses:
    - Replace literal newlines/tabs/CR with escaped versions
    - Remove trailing commas before closing braces/brackets
    - Fix common formatting issues
    """
    if not json_str:
        return json_str
    
    # First, handle literal control characters within string values
    # This is tricky - we need to replace them only inside quoted strings
    result = []
    in_string = False
    escape_next = False
    
    for i, char in enumerate(json_str):
        # Handle escaped characters (must process before checking for quotes)
        if escape_next:
            result.append(char)
            escape_next = False
            continue
        
        if char == '\\':
            result.append(char)
            escape_next = True
            continue
        
        # Toggle string state on non-escaped quotes
        if char == '"':
            in_string = not in_string
            result.append(char)
            continue
        
        # Replace literal control characters inside strings with escaped versions
        if in_string:
            if char == '\n':
                result.append('\\n')
            elif char == '\r':
                result.append('\\r')
            elif char == '\t':
                result.append('\\t')
            elif ord(char) < 0x20:
                # Escape other control characters as Unicode escapes to preserve data
                result.append(f'\\u{ord(char):04x}')
                logger.debug(f"Escaped control character to Unicode: 0x{ord(char):02x} -> \\u{ord(char):04x}")
            else:
                result.append(char)
        else:
            result.append(char)
    
    healed = ''.join(result)
    
    # Remove trailing commas before closing braces/brackets
    # Only apply outside of strings to avoid corrupting string content
    # Use a simple state machine to track if we're in a string
    final_result = []
    in_str = False
    escaped = False
    i = 0
    while i < len(healed):
        ch = healed[i]
        
        if escaped:
            final_result.append(ch)
            escaped = False
            i += 1
            continue
        
        if ch == '\\':
            final_result.append(ch)
            escaped = True
            i += 1
            continue
        
        if ch == '"':
            in_str = not in_str
            final_result.append(ch)
            i += 1
            continue
        
        # Only process trailing commas outside of strings
        if not in_str and ch == ',':
            # Look ahead to see if this is a trailing comma
            j = i + 1
            while j < len(healed) and healed[j] in ' \t\n\r':
                j += 1
            if j < len(healed) and healed[j] in ']}':
                # Skip the comma (don't append it)
                i += 1
                continue
        
        final_result.append(ch)
        i += 1
    
    return ''.join(final_result)


def repair_json(json_str: str, error: json.JSONDecodeError) -> str:
    """
    Attempt to repair common JSON errors based on the specific decode error.
    
    Common LLM JSON errors:
    - Missing comma between properties: "key1": "value1" "key2": "value2"
    - Missing colon after key: "key" "value"
    - Unclosed strings
    - Unescaped quotes in string values
    """
    if not json_str or error.pos is None:
        return json_str
    
    try:
        repaired = list(json_str)
        pos = error.pos
        
        # Handle "Expecting ',' delimiter" errors
        if "',' delimiter" in error.msg or "delimiter" in error.msg.lower():
            # Look backwards from error position to find where comma should be inserted
            # Find the last closing quote or bracket/brace before the error
            i = min(pos, len(repaired) - 1)
            
            # Skip whitespace backwards
            while i >= 0 and repaired[i] in ' \t\n\r':
                i -= 1
            
            # If we're at a closing quote, brace, or bracket, try to add comma before next property
            if i >= 0:
                if repaired[i] in ('"', '}', ']', '0', '1', '2', '3', '4', '5', '6', '7', '8', '9'):
                    # Look forward for next property key (starts with ")
                    j = pos
                    while j < len(repaired) and repaired[j] in ' \t\n\r':
                        j += 1
                    
                    if j < len(repaired) and repaired[j] == '"':
                        # Insert comma before the quote
                        repaired.insert(j, ',')
                        logger.debug(f"Inserted missing comma at position {j}")
                        return ''.join(repaired)
        
        # Handle "Expecting ':' delimiter" errors  
        elif "':' delimiter" in error.msg or "':" in error.msg:
            # Look backwards to find the key (should end with ")
            i = min(pos, len(repaired) - 1)
            
            # Skip whitespace backwards
            while i >= 0 and repaired[i] in ' \t\n\r':
                i -= 1
            
            # If we're at a closing quote, this might be a key missing its colon
            if i >= 0 and repaired[i] == '"':
                # Look forward - if next non-whitespace is also a quote, we need a colon
                j = i + 1
                while j < len(repaired) and repaired[j] in ' \t\n\r':
                    j += 1
                
                if j < len(repaired) and repaired[j] == '"':
                    # Insert colon before the second quote
                    repaired.insert(j, ':')
                    logger.debug(f"Inserted missing colon at position {j}")
                    return ''.join(repaired)
        
        # Generic repair: try to fix common patterns around error position
        # Only apply if we're near the error position (within 200 chars)
        repair_window = 200
        start_pos = max(0, pos - repair_window)
        end_pos = min(len(json_str), pos + repair_window)
        window = json_str[start_pos:end_pos]
        
        # Pattern 1: "key" "value" -> "key": "value" (missing colon)
        pattern1 = r'("(?:[^"\\]|\\.)+")\s+("(?:[^"\\]|\\.)+")'
        def add_colon(match):
            return f'{match.group(1)}: {match.group(2)}'
        repaired_window = re.sub(pattern1, add_colon, window, count=1)
        
        if repaired_window != window:
            repaired_str = json_str[:start_pos] + repaired_window + json_str[end_pos:]
            logger.debug(f"Applied pattern-based colon repair near position {pos}")
            return repaired_str
        
        # Pattern 2: "value1" "key2" -> "value1", "key2" (missing comma)
        pattern2 = r'("(?:[^"\\]|\\.)+")\s+("(?:[^"\\]|\\.)+":)'
        def add_comma(match):
            return f'{match.group(1)}, {match.group(2)}'
        repaired_window = re.sub(pattern2, add_comma, window, count=1)
        
        if repaired_window != window:
            repaired_str = json_str[:start_pos] + repaired_window + json_str[end_pos:]
            logger.debug(f"Applied pattern-based comma repair near position {pos}")
            return repaired_str
            
    except Exception as repair_error:
        logger.debug(f"JSON repair attempt failed: {repair_error}")
    
    return json_str


def sanitize_json_string(json_str: str) -> str:
    r"""
    Sanitize invalid escape sequences and control characters in JSON string.
    
    Valid JSON escape sequences are: \", \\, \/, \b, \f, \n, \r, \t, \uXXXX
    Any other backslash sequences will be escaped.
    Control characters (0x00-0x1F) are removed or escaped.
    
    CRITICAL: Function order matters!
    1. strip_control_characters() - removes dangerous control chars (0x00-0x1F except \n,\r,\t)
    2. heal_json_string() - escapes remaining \n,\r,\t + fixes structural issues
    3. Escape sequence processing - handles backslash sequences
    
    Do NOT change this order without updating all three functions.
    """
    
    if not json_str:
        return json_str
    
    # First, strip control characters
    json_str = strip_control_characters(json_str)
    
    # Then, heal common JSON malformations
    json_str = heal_json_string(json_str)
    
    result = []
    i = 0
    
    while i < len(json_str):
        if json_str[i] == '\\' and i + 1 < len(json_str):
            next_char = json_str[i + 1]
            
            # Valid JSON escape sequences
            if next_char in ('"', '\\', '/', 'b', 'f', 'n', 'r', 't'):
                result.append(json_str[i:i+2])
                i += 2
            elif next_char == 'u':
                # Unicode escape: \uXXXX (must have 4 hex digits)
                if i + 5 < len(json_str) and all(c in '0123456789abcdefABCDEF' for c in json_str[i+2:i+6]):
                    result.append(json_str[i:i+6])
                    i += 6
                else:
                    # Invalid unicode escape - escape the backslash
                    result.append('\\\\')
                    i += 1
            else:
                # Invalid escape sequence - escape the backslash
                result.append('\\\\')
                i += 1
        else:
            result.append(json_str[i])
            i += 1
    
    return ''.join(result)


def validate_response(parsed: Dict[str, Any]) -> Dict[str, Any]:
    """
    Validate and normalize the parsed response
    """
    
    # Required fields with defaults
    validated = {
        'verdict': normalize_verdict(parsed.get('verdict', 'UNKNOWN')),
        'confidence': normalize_confidence(parsed.get('confidence', 0)),
        'severity': normalize_severity(parsed.get('severity', 'MEDIUM')),
        'cvss_score': normalize_cvss(parsed.get('cvss_score', 0)),
        'cwe_id': str(parsed.get('cwe_id', 'CWE-000')),
        'cvss_vector': str(parsed.get('cvss_vector', 'AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N')),
        'is_unauthenticated': bool(parsed.get('is_unauthenticated', False)),
        'affected_wp_versions': str(parsed.get('affected_wp_versions', 'all')),
        'reasoning': str(parsed.get('reasoning', '')),
        'data_flow': str(parsed.get('data_flow', '')),
        'sanitization_present': ensure_list(parsed.get('sanitization_present', [])),
        'security_controls': ensure_list(parsed.get('security_controls', [])),
        'exploitability': normalize_exploitability(parsed.get('exploitability', 'moderate')),
        'attack_scenario': str(parsed.get('attack_scenario', '')),
        'poc_steps': ensure_list(parsed.get('poc_steps', [])),
        'testing_instructions': str(parsed.get('testing_instructions', '')),
        'expected_outcome': str(parsed.get('expected_outcome', '')),
        'false_positive_reason': str(parsed.get('false_positive_reason', '')),
        'recommended_fix': str(parsed.get('recommended_fix', ''))
    }
    
    return validated


def normalize_verdict(verdict: Any) -> str:
    """Normalize verdict to VULNERABLE or FALSE_POSITIVE"""
    
    if not verdict:
        return 'UNKNOWN'
    
    verdict_str = str(verdict).upper().strip()
    
    # Check for positive verdicts - VULNERABLE, TRUE, or YES
    if 'VULNERABLE' in verdict_str or verdict_str in ('TRUE', 'YES'):
        return 'VULNERABLE'
    elif 'FALSE' in verdict_str or 'FP' in verdict_str or verdict_str == 'NO':
        return 'FALSE_POSITIVE'
    
    return 'UNKNOWN'


def normalize_confidence(confidence: Any) -> int:
    """Normalize confidence to 0-100 integer"""
    
    try:
        conf = float(confidence)
        
        # Handle decimal format (0.0-1.0)
        if conf <= 1.0 and conf > 0:
            conf = conf * 100
        
        return max(0, min(100, int(conf)))
    except (TypeError, ValueError):
        return 0


def normalize_severity(severity: Any) -> str:
    """Normalize severity to standard values"""
    
    if not severity:
        return 'MEDIUM'
    
    severity_str = str(severity).upper().strip()
    
    valid_severities = ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW']
    
    for valid in valid_severities:
        if valid in severity_str:
            return valid
    
    return 'MEDIUM'


def normalize_cvss(cvss: Any) -> float:
    """Normalize CVSS score to 0.0-10.0"""
    
    try:
        score = float(cvss)
        return max(0.0, min(10.0, round(score, 1)))
    except (TypeError, ValueError):
        return 0.0


def normalize_exploitability(exploit: Any) -> str:
    """Normalize exploitability to standard values"""
    
    if not exploit:
        return 'moderate'
    
    exploit_str = str(exploit).lower().strip()
    
    valid_levels = ['trivial', 'easy', 'moderate', 'hard', 'impossible']
    
    for valid in valid_levels:
        if valid in exploit_str:
            return valid
    
    return 'moderate'


def ensure_list(value: Any) -> list:
    """Ensure value is a list"""
    
    if isinstance(value, list):
        return value
    elif isinstance(value, str):
        # Try to split comma-separated values
        if ',' in value:
            return [v.strip() for v in value.split(',') if v.strip()]
        return [value] if value.strip() else []
    elif value is None:
        return []
    else:
        return [str(value)]


def parse_batch_response(response: str, num_findings: int) -> list:
    """Parse batch analysis response into individual results"""
    
    results = []
    
    json_str = extract_json(response)
    if not json_str:
        return [{'verdict': 'UNKNOWN', 'confidence': 0}] * num_findings
    
    try:
        parsed = json.loads(json_str)
        
        for i in range(1, num_findings + 1):
            key = f'finding_{i}'
            if key in parsed:
                result = validate_response(parsed[key])
            else:
                result = {'verdict': 'UNKNOWN', 'confidence': 0}
            results.append(result)
        
        return results
    
    except json.JSONDecodeError:
        return [{'verdict': 'UNKNOWN', 'confidence': 0}] * num_findings

