#!/usr/bin/env python3
"""
PHP AST Analyzer
Performs static analysis to detect complex vulnerabilities like taint flow, 
type juggling, and mass assignment using advanced pattern matching and tokenization.
"""

import logging
import re
from pathlib import Path
from typing import Dict, List, Any, Set, Tuple

logger = logging.getLogger(__name__)

class PHPASTAnalyzer:
    """
    Analyzes PHP code for complex vulnerabilities.
    Uses advanced regex and tokenization to simulate AST-like analysis
    without requiring external PHP extensions.
    """
    
    def __init__(self):
        # Sources of user input
        self.sources = [
            r'\$_GET', r'\$_POST', r'\$_REQUEST', r'\$_COOKIE', r'\$_FILES',
            r'\$_SERVER', r'file_get_contents\(\s*[\'"]php://input[\'"]\s*\)',
            r'php://input'
        ]
        
        # Sinks for various vulnerabilities
        self.sinks = {
            'sql_injection': [
                r'\$wpdb->query', r'\$wpdb->get_results', r'\$wpdb->get_var', 
                r'\$wpdb->get_row', r'\$wpdb->prepare', r'\$wpdb->insert', r'\$wpdb->update'
            ],
            'xss': [
                r'echo', r'print', r'printf', r'vprintf', r'die', r'exit'
            ],
            'file_inclusion': [
                r'include', r'require', r'include_once', r'require_once'
            ],
            'command_injection': [
                r'exec', r'system', r'shell_exec', r'passthru', r'proc_open', r'popen', r'pcntl_exec'
            ],
            'object_injection': [
                r'unserialize'
            ],
            'file_write': [
                r'file_put_contents', r'fwrite', r'fputs', r'move_uploaded_file'
            ],
            'header_injection': [
                r'header'
            ],
            'code_injection': [
                r'eval', r'assert', r'create_function', r'preg_replace\s*\(\s*[\'"]/.*?/e[\'"]'
            ]
        }
        
        # Sanitization functions that break taint flow
        self.sanitizers = [
            r'esc_html', r'esc_attr', r'esc_url', r'esc_js', r'esc_sql',
            r'intval', r'absint', r'wp_kses', r'sanitize_text_field',
            r'sanitize_email', r'sanitize_file_name'
        ]

    def analyze_plugin(self, plugin_path: Path) -> Dict[str, List[Dict[str, Any]]]:
        """
        Analyze plugin for multiple vulnerability classes.
        """
        results = {
            'tainted_paths': [],
            'type_juggling': [],
            'mass_assignment': [],
            'race_conditions': []
        }
        
        files_to_scan = []
        if plugin_path.is_file():
            files_to_scan = [plugin_path]
        else:
            files_to_scan = plugin_path.rglob("*.php")
            
        for php_file in files_to_scan:
            if any(skip in str(php_file) for skip in ['vendor', 'test', 'node_modules']):
                continue
                
            try:
                content = php_file.read_text(errors='ignore')
                
                # Run analyses
                results['tainted_paths'].extend(self._detect_taint_flow(content, php_file))
                results['type_juggling'].extend(self._detect_type_juggling(content, php_file))
                results['type_juggling'].extend(self._detect_insecure_array_search(content, php_file))
                results['mass_assignment'].extend(self._detect_mass_assignment(content, php_file))
                results['mass_assignment'].extend(self._detect_insecure_deserialization(content, php_file))
                results['race_conditions'].extend(self._detect_race_conditions(content, php_file))
                
            except Exception as e:
                logger.debug(f"[PHP-AST] Error analyzing {php_file.name}: {e}")
                
        return results

    def _detect_taint_flow(self, content: str, file_path: Path) -> List[Dict[str, Any]]:
        """
        Detect potential taint flow from source to sink within the same file.
        This is a simplified intra-procedural analysis.
        """
        findings = []
        lines = content.splitlines()
        
        # 1. Identify variables assigned from sources
        tainted_vars = {}  # var_name -> source_line
        
        source_pattern = re.compile(r'(\$[a-zA-Z0-9_]+)\s*=\s*.*(' + '|'.join(self.sources) + r')')
        
        for i, line in enumerate(lines):
            # Skip minified code or extremely long lines
            if len(line) > 2000:
                continue
                
            match = source_pattern.search(line)
            if match:
                var_name = match.group(1)
                # Check if sanitized on the same line
                if not any(sanitizer in line for sanitizer in self.sanitizers):
                    tainted_vars[var_name] = i + 1

        # 2. Check if tainted variables reach sinks
        for sink_type, sink_patterns in self.sinks.items():
            for sink in sink_patterns:
                sink_regex = re.compile(re.escape(sink) + r'\s*\(.*(\$[a-zA-Z0-9_]+)')
                
                for i, line in enumerate(lines):
                    if len(line) > 2000: continue
                    
                    match = sink_regex.search(line)
                    if match:
                        used_var = match.group(1)
                        if used_var in tainted_vars:
                            # Check if sanitized before sink usage (simplified)
                            if not any(sanitizer in line for sanitizer in self.sanitizers):
                                findings.append({
                                    'type': f'Taint Flow ({sink_type})',
                                    'file': str(file_path),
                                    'line': i + 1,
                                    'data_flow': f"Source: {used_var} (Line {tainted_vars[used_var]}) -> Sink: {sink}",
                                    'confidence': 'MEDIUM',
                                    'tainted_variable': used_var,
                                    'source': 'User Input',
                                    'sink': sink
                                })
        return findings

    def _detect_type_juggling(self, content: str, file_path: Path) -> List[Dict[str, Any]]:
        """
        Detect loose comparisons (==) that could lead to type juggling bypasses.
        Especially dangerous with hash comparisons or magic strings.
        """
        findings = []
        lines = content.splitlines()
        
        # Pattern: $var == "string" or "string" == $var
        # Specifically look for hash-like strings or '0e' strings
        juggling_pattern = re.compile(r'(\$[a-zA-Z0-9_]+)\s*==\s*[\'"]([^\'"]+)[\'"]|[\'"]([^\'"]+)[\'"]\s*==\s*(\$[a-zA-Z0-9_]+)')
        
        for i, line in enumerate(lines):
            if len(line) > 2000: continue
            
            match = juggling_pattern.search(line)
            if match:
                # Extract the string part
                val1, str1, str2, val2 = match.groups()
                string_val = str1 or str3
                
                # Check for dangerous patterns
                if string_val and (string_val.startswith('0e') and string_val[2:].isdigit()):
                    findings.append({
                        'type': 'Type Juggling (Magic Hash)',
                        'file': str(file_path),
                        'line': i + 1,
                        'code': line.strip(),
                        'severity': 'HIGH',
                        'description': f"Loose comparison with magic hash string '{string_val}' found."
                    })
                elif 'md5' in line or 'sha1' in line:
                     findings.append({
                        'type': 'Type Juggling (Hash Comparison)',
                        'file': str(file_path),
                        'line': i + 1,
                        'code': line.strip(),
                        'severity': 'MEDIUM',
                        'description': "Loose comparison used with hash function. Use hash_equals() or '==='."
                    })
        return findings

    def _detect_insecure_deserialization(self, content: str, file_path: Path) -> List[Dict[str, Any]]:
        """
        Detect insecure usage of unserialize() with user input.
        """
        findings = []
        lines = content.splitlines()
        
        unserialize_pattern = re.compile(r'unserialize\s*\(\s*.*(\$_GET|\$_POST|\$_REQUEST|\$_COOKIE)')
        
        for i, line in enumerate(lines):
            if len(line) > 2000: continue
            if unserialize_pattern.search(line):
                findings.append({
                    'type': 'Insecure Deserialization',
                    'file': str(file_path),
                    'line': i + 1,
                    'code': line.strip(),
                    'severity': 'CRITICAL',
                    'tool': 'php_ast',
                    'confidence': 'HIGH',
                    'description': "Direct usage of unserialize() on user input can lead to Object Injection and RCE."
                })
        return findings

    def _detect_insecure_array_search(self, content: str, file_path: Path) -> List[Dict[str, Any]]:
        """
        Detect in_array() without strict mode (3rd parameter true).
        """
        findings = []
        lines = content.splitlines()
        
        # Pattern: in_array($needle, $haystack) without true
        # We look for in_array call that doesn't end with , true) or , true )
        in_array_pattern = re.compile(r'in_array\s*\([^,]+,[^,)]+\)\s*;')
        
        for i, line in enumerate(lines):
            if len(line) > 2000: continue
            if in_array_pattern.search(line):
                findings.append({
                    'type': 'Type Juggling (in_array)',
                    'file': str(file_path),
                    'line': i + 1,
                    'code': line.strip(),
                    'severity': 'LOW',
                    'tool': 'php_ast',
                    'confidence': 'MEDIUM',
                    'description': "in_array() used without strict mode. Can lead to logic bypass via type juggling."
                })
        return findings

    def _detect_mass_assignment(self, content: str, file_path: Path) -> List[Dict[str, Any]]:
        """
        Detect mass assignment vulnerabilities where user input is directly
        passed to update functions without filtering.
        """
        findings = []
        lines = content.splitlines()
        
        # Pattern: update_option('name', $_POST) or similar
        mass_assign_pattern = re.compile(r'(update_option|update_post_meta|update_user_meta)\s*\(\s*[^,]+,\s*(\$_POST|\$_GET|\$_REQUEST)')
        
        for i, line in enumerate(lines):
            if len(line) > 2000: continue
            if mass_assign_pattern.search(line):
                findings.append({
                    'type': 'Mass Assignment',
                    'file': str(file_path),
                    'line': i + 1,
                    'code': line.strip(),
                    'severity': 'HIGH',
                    'description': "Direct usage of superglobal in update function allows arbitrary data overwrite."
                })
        return findings

    def _detect_race_conditions(self, content: str, file_path: Path) -> List[Dict[str, Any]]:
        """
        Detect potential race conditions (TOCTOU).
        Example: checking file_exists then opening it, or get_option then update_option.
        """
        findings = []
        lines = content.splitlines()
        
        # Simplified check: look for get_option and update_option for same key in close proximity
        # This is a heuristic.
        
        # Track get_option calls: key -> line_num
        get_options = {}
        
        get_pattern = re.compile(r'get_option\s*\(\s*[\'"]([^\'"]+)[\'"]')
        update_pattern = re.compile(r'update_option\s*\(\s*[\'"]([^\'"]+)[\'"]')
        
        for i, line in enumerate(lines):
            if len(line) > 2000: continue
            
            # Check for get
            match_get = get_pattern.search(line)
            if match_get:
                key = match_get.group(1)
                get_options[key] = i + 1
            
            # Check for update
            match_update = update_pattern.search(line)
            if match_update:
                key = match_update.group(1)
                if key in get_options:
                    prev_line = get_options[key]
                    # If within 20 lines, flag it
                    if 0 < (i + 1) - prev_line < 20:
                        findings.append({
                            'type': 'Race Condition (TOCTOU)',
                            'file': str(file_path),
                            'line': i + 1,
                            'code': f"get_option('{key}') at line {prev_line} -> update_option('{key}')",
                            'severity': 'MEDIUM',
                            'description': f"Potential race condition on option '{key}'. Value read then updated without locking."
                        })
        return findings
