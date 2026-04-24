#!/usr/bin/env python3
"""
Utility functions for vulnerability scanning
CWE mapping, remediation advice, severity classification
"""

from typing import Dict, Optional


# CWE ID mapping for CVE reporting
CWE_MAPPING = {
    # SQL Injection
    'sql': 'CWE-89',
    'sqli': 'CWE-89',
    'sql injection': 'CWE-89',
    
    # XSS
    'xss': 'CWE-79',
    'cross-site scripting': 'CWE-79',
    'script': 'CWE-79',
    
    # Command Injection / RCE
    'rce': 'CWE-78',
    'command': 'CWE-78',
    'exec': 'CWE-78',
    'shell': 'CWE-78',
    'system': 'CWE-78',
    'remote code execution': 'CWE-78',
    
    # File Inclusion
    'lfi': 'CWE-98',
    'rfi': 'CWE-98',
    'file inclusion': 'CWE-98',
    'include': 'CWE-98',
    'require': 'CWE-98',
    
    # Path Traversal
    'path traversal': 'CWE-22',
    'directory traversal': 'CWE-22',
    'path': 'CWE-22',
    
    # File Upload
    'upload': 'CWE-434',
    'file upload': 'CWE-434',
    
    # CSRF
    'csrf': 'CWE-352',
    'nonce': 'CWE-352',
    'cross-site request forgery': 'CWE-352',
    
    # Authentication/Authorization
    'auth': 'CWE-862',
    'bypass': 'CWE-287',
    'authentication': 'CWE-287',
    'authorization': 'CWE-862',
    'capability': 'CWE-862',
    'permission': 'CWE-862',
    
    # Privilege Escalation
    'privesc': 'CWE-269',
    'privilege': 'CWE-269',
    'escalation': 'CWE-269',
    
    # Deserialization
    'unserialize': 'CWE-502',
    'deserialization': 'CWE-502',
    'object injection': 'CWE-502',
    
    # SSRF
    'ssrf': 'CWE-918',
    'server-side request forgery': 'CWE-918',
    
    # XXE
    'xxe': 'CWE-611',
    'xml': 'CWE-611',
    
    # Open Redirect
    'redirect': 'CWE-601',
    'open redirect': 'CWE-601',
    
    # Information Disclosure
    'info': 'CWE-200',
    'disclosure': 'CWE-200',
    'information disclosure': 'CWE-200',
    
    # Cryptographic Issues
    'crypto': 'CWE-327',
    'md5': 'CWE-328',
    'sha1': 'CWE-328',
    'weak': 'CWE-327',
    'random': 'CWE-330',
    
    # Race Condition
    'race': 'CWE-362',
    'toctou': 'CWE-367',
    
    # IDOR
    'idor': 'CWE-639',
    'insecure direct object': 'CWE-639',
    
    # Mass Assignment
    'mass assignment': 'CWE-915',
    
    # Type Juggling
    'type juggling': 'CWE-843',
    'loose comparison': 'CWE-843',
}


# Remediation advice by vulnerability type
REMEDIATION_ADVICE = {
    'sql': '''**SQL Injection Remediation:**
1. Use $wpdb->prepare() for ALL database queries with user input
2. Use parameterized queries with placeholders (%s, %d, %f)
3. Apply absint() for integer IDs, esc_sql() for strings
4. Never concatenate user input directly into queries
Example:
```php
$wpdb->prepare("SELECT * FROM table WHERE id = %d", absint($_GET['id']))
```''',

    'xss': '''**XSS Remediation:**
1. Escape ALL output based on context:
   - HTML context: esc_html()
   - Attribute context: esc_attr()
   - URL context: esc_url()
   - JavaScript context: esc_js()
2. Use wp_kses() for allowing specific HTML tags
3. Never echo user input without escaping
Example:
```php
echo esc_html($user_input);
```''',

    'rce': '''**RCE/Command Injection Remediation:**
1. AVOID exec(), shell_exec(), system(), passthru() entirely
2. If command execution is required:
   - Use escapeshellarg() for arguments
   - Use escapeshellcmd() for commands
   - Whitelist allowed commands
3. Consider using PHP built-in functions instead
Example:
```php
$safe_arg = escapeshellarg($user_input);
exec("allowed_command " . $safe_arg);
```''',

    'lfi': '''**File Inclusion Remediation:**
1. Never use user input directly in include/require
2. Use a whitelist of allowed files
3. Use basename() to strip directory components
4. Validate against allowed paths with realpath()
Example:
```php
$allowed = ['header.php', 'footer.php'];
$file = basename($_GET['file']);
if (in_array($file, $allowed)) {
    include($file);
}
```''',

    'csrf': '''**CSRF Remediation:**
1. Add nonce to ALL forms and AJAX requests:
   - wp_nonce_field() for forms
   - wp_create_nonce() for AJAX
2. Verify nonce in handlers:
   - wp_verify_nonce() or check_admin_referer()
   - check_ajax_referer() for AJAX
Example:
```php
// In form
wp_nonce_field('my_action', 'my_nonce');
// In handler
if (!wp_verify_nonce($_POST['my_nonce'], 'my_action')) {
    wp_die('Security check failed');
}
```''',

    'auth': '''**Authorization Remediation:**
1. Add capability checks to ALL sensitive operations:
   - current_user_can('manage_options') for admin actions
   - current_user_can('edit_posts') for editor actions
2. Check at the START of handler functions
3. Use appropriate capability for the action
Example:
```php
if (!current_user_can('manage_options')) {
    wp_die('Unauthorized access');
}
```''',

    'upload': '''**File Upload Remediation:**
1. Use wp_check_filetype_and_ext() to verify file types
2. Validate MIME type server-side (don't trust client)
3. Use wp_handle_upload() with proper overrides
4. Store uploads outside web root if possible
5. Set proper permissions (no execute)
Example:
```php
$file_type = wp_check_filetype($_FILES['file']['name']);
$allowed = ['jpg', 'png', 'pdf'];
if (!in_array($file_type['ext'], $allowed)) {
    wp_die('Invalid file type');
}
```''',

    'unserialize': '''**Deserialization Remediation:**
1. NEVER unserialize() user input
2. Use JSON instead: json_encode()/json_decode()
3. If unserialize is required, use allowed_classes option (PHP 7+)
Example:
```php
// Instead of unserialize()
$data = json_decode($input, true);
// If unserialize required (PHP 7+)
$data = unserialize($input, ['allowed_classes' => false]);
```''',

    'ssrf': '''**SSRF Remediation:**
1. Validate URLs against whitelist of allowed domains
2. Use wp_safe_remote_get() instead of file_get_contents()
3. Block internal IP ranges (127.0.0.1, 10.x, 192.168.x)
4. Disable dangerous protocols (file://, gopher://)
Example:
```php
$parsed = parse_url($url);
$allowed_hosts = ['api.example.com'];
if (!in_array($parsed['host'], $allowed_hosts)) {
    wp_die('URL not allowed');
}
```''',

    'redirect': '''**Open Redirect Remediation:**
1. Use wp_safe_redirect() instead of wp_redirect()
2. Validate redirect URLs against whitelist
3. Use wp_validate_redirect() to check URLs
Example:
```php
$redirect = wp_validate_redirect($_GET['redirect'], home_url());
wp_safe_redirect($redirect);
```''',
}


def get_cwe_id(vuln_type: str) -> str:
    """Map vulnerability type to CWE ID"""
    vuln_lower = vuln_type.lower()
    
    for keyword, cwe in CWE_MAPPING.items():
        if keyword in vuln_lower:
            return cwe
    
    return 'CWE-Unknown'


def get_remediation(vuln_type: str) -> str:
    """Get remediation advice for vulnerability type"""
    vuln_lower = vuln_type.lower()
    
    # Check for specific vulnerability types
    type_mapping = {
        'sql': 'sql',
        'sqli': 'sql',
        'xss': 'xss',
        'script': 'xss',
        'rce': 'rce',
        'command': 'rce',
        'exec': 'rce',
        'lfi': 'lfi',
        'include': 'lfi',
        'csrf': 'csrf',
        'nonce': 'csrf',
        'auth': 'auth',
        'capability': 'auth',
        'permission': 'auth',
        'upload': 'upload',
        'unserialize': 'unserialize',
        'deserial': 'unserialize',
        'ssrf': 'ssrf',
        'redirect': 'redirect',
    }
    
    for keyword, advice_key in type_mapping.items():
        if keyword in vuln_lower:
            return REMEDIATION_ADVICE.get(advice_key, 'No specific remediation advice available.')
    
    return '''**General Security Remediation:**
1. Validate and sanitize ALL user input
2. Use WordPress built-in security functions
3. Apply principle of least privilege
4. Implement proper access controls
5. Follow WordPress coding standards'''


# Vulnerability Classification Keywords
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


def get_severity(vuln_type: str) -> str:
    """Assign severity based on vulnerability type"""
    vuln_lower = vuln_type.lower()
    
    for keyword in CRITICAL_KEYWORDS:
        if keyword in vuln_lower:
            return 'CRITICAL'
    
    for keyword in HIGH_KEYWORDS:
        if keyword in vuln_lower:
            return 'HIGH'
    
    for keyword in MEDIUM_KEYWORDS:
        if keyword in vuln_lower:
            return 'MEDIUM'
    
    return 'LOW'


def get_cvss_vector(finding: Dict) -> str:
    """Generate CVSS v3.1 vector string for a finding"""
    
    # Base metrics
    av = 'N'  # Attack Vector: Network
    ac = 'L'  # Attack Complexity: Low (default)
    pr = 'N'  # Privileges Required: None (default for public)
    ui = 'N'  # User Interaction: None (default)
    s = 'U'   # Scope: Unchanged (default)
    c = 'H'   # Confidentiality: High
    i = 'H'   # Integrity: High  
    a = 'N'   # Availability: None (default)
    
    # Adjust based on finding properties
    if finding.get('is_public') is False or finding.get('authenticated'):
        pr = 'L'  # Low privileges required
    
    if 'admin' in str(finding.get('type', '')).lower():
        pr = 'H'  # High privileges required
    
    vuln_type = str(finding.get('type', '')).lower()
    
    # Adjust impact based on vulnerability type
    if 'xss' in vuln_type:
        c = 'L'
        i = 'L'
        ui = 'R'  # Requires user interaction
    elif 'info' in vuln_type or 'disclosure' in vuln_type:
        c = 'H'
        i = 'N'
        a = 'N'
    elif 'dos' in vuln_type or 'denial' in vuln_type:
        c = 'N'
        i = 'N'
        a = 'H'
    
    return f"CVSS:3.1/AV:{av}/AC:{ac}/PR:{pr}/UI:{ui}/S:{s}/C:{c}/I:{i}/A:{a}"

