"""
Semgrep Rules Generator for WordPress Security
Generates comprehensive Semgrep rules for various vulnerability categories.
"""

import os
from pathlib import Path
import logging

logger = logging.getLogger(__name__)

def generate_semgrep_rules(rules_dir: Path) -> None:
    """
    Generate Semgrep YAML rule files in the specified directory.
    
    Args:
        rules_dir: Directory to save the rule files
    """
    if not rules_dir.exists():
        rules_dir.mkdir(parents=True, exist_ok=True)
        
    _create_rce_rules(rules_dir)
    _create_lfi_rules(rules_dir)
    _create_upload_rules(rules_dir)
    _create_sqli_rules(rules_dir)
    _create_xss_rules(rules_dir)
    _create_object_injection_rules(rules_dir)
    _create_ssrf_rules(rules_dir)
    _create_wordpress_specific_rules(rules_dir)
    
    logger.info(f"Generated Semgrep rules in {rules_dir}")

def _create_rce_rules(rules_dir: Path):
    """Create Remote Code Execution rules"""
    content = """rules:
  - id: wordpress-rce-exec
    languages: [php]
    message: "RCE: Command execution function used with user input"
    severity: ERROR
    patterns:
      - pattern-either:
          - pattern: exec(..., $INPUT, ...)
          - pattern: system(..., $INPUT, ...)
          - pattern: passthru(..., $INPUT, ...)
          - pattern: shell_exec(..., $INPUT, ...)
          - pattern: popen(..., $INPUT, ...)
          - pattern: proc_open(..., $INPUT, ...)
          - pattern: pcntl_exec(..., $INPUT, ...)
      - pattern-either:
          - pattern-inside: |
              $INPUT = $_GET[$KEY];
              ...
          - pattern-inside: |
              $INPUT = $_POST[$KEY];
              ...
          - pattern-inside: |
              $INPUT = $_REQUEST[$KEY];
              ...
          - pattern: exec(..., $_GET[$KEY], ...)
          - pattern: exec(..., $_POST[$KEY], ...)
          - pattern: exec(..., $_REQUEST[$KEY], ...)
          # Add other direct usages for other functions
          - pattern: system(..., $_GET[$KEY], ...)
          - pattern: system(..., $_POST[$KEY], ...)
          - pattern: passthru(..., $_GET[$KEY], ...)
          - pattern: shell_exec(..., $_GET[$KEY], ...)

  - id: wordpress-rce-eval
    languages: [php]
    message: "RCE: eval() used with user input"
    severity: ERROR
    patterns:
      - pattern: eval(...)
      - pattern-either:
          - pattern-inside: eval(..., $_GET[$KEY], ...)
          - pattern-inside: eval(..., $_POST[$KEY], ...)
          - pattern-inside: eval(..., $_REQUEST[$KEY], ...)
          - pattern-inside: |
              $INPUT = $_GET[$KEY];
              ...
              eval($INPUT);

  - id: wordpress-rce-preg-replace-e
    languages: [php]
    message: "RCE: preg_replace with /e modifier"
    severity: ERROR
    patterns:
      - pattern: preg_replace(..., '.../e', ...)
"""
    (rules_dir / "rce.yml").write_text(content, encoding='utf-8')

def _create_lfi_rules(rules_dir: Path):
    """Create Local/Remote File Inclusion rules"""
    content = """rules:
  - id: wordpress-lfi-include
    languages: [php]
    message: "LFI: File inclusion with user input"
    severity: ERROR
    patterns:
      - pattern-either:
          - pattern: include($INPUT)
          - pattern: include_once($INPUT)
          - pattern: require($INPUT)
          - pattern: require_once($INPUT)
      - pattern-either:
          - pattern-inside: |
              $INPUT = $_GET[$KEY];
              ...
          - pattern-inside: |
              $INPUT = $_POST[$KEY];
              ...
          - pattern-inside: |
              $INPUT = $_REQUEST[$KEY];
              ...
          - pattern: include($_GET[$KEY])
          - pattern: require($_GET[$KEY])
"""
    (rules_dir / "lfi.yml").write_text(content, encoding='utf-8')

def _create_upload_rules(rules_dir: Path):
    """Create File Upload rules"""
    content = """rules:
  - id: wordpress-unsafe-upload
    languages: [php]
    message: "Unsafe File Upload: move_uploaded_file without checks"
    severity: ERROR
    patterns:
      - pattern: move_uploaded_file(...)
      - pattern-not-inside: |
          if (wp_check_filetype(...)) {
            ...
          }
      - pattern-not-inside: |
          if (in_array($EXT, ...)) {
            ...
          }
"""
    (rules_dir / "upload.yml").write_text(content, encoding='utf-8')

def _create_sqli_rules(rules_dir: Path):
    """Create SQL Injection rules"""
    content = """rules:
  - id: wordpress-sqli-wpdb
    languages: [php]
    message: "SQL Injection: Unsanitized input in $wpdb query"
    severity: ERROR
    patterns:
      - pattern-either:
          - pattern: $WPDB->query(...)
          - pattern: $WPDB->get_results(...)
          - pattern: $WPDB->get_var(...)
          - pattern: $WPDB->get_row(...)
          - pattern: $WPDB->get_col(...)
      - pattern-either:
          - pattern: $WPDB->query("..." . $_GET[$KEY] . "...")
          - pattern: $WPDB->query("..." . $_GET[$KEY])
          - pattern: $WPDB->query($_GET[$KEY] . "...")
          - pattern: $WPDB->query("..." . $_POST[$KEY] . "...")
          - pattern: $WPDB->query("..." . $_POST[$KEY])
          - pattern: $WPDB->query($_POST[$KEY] . "...")
          - pattern: $WPDB->query("..." . $_REQUEST[$KEY] . "...")
          - pattern: $WPDB->query("..." . $_REQUEST[$KEY])
          - pattern: $WPDB->query($_REQUEST[$KEY] . "...")
          - pattern: $WPDB->query("...$VAR...")
      - pattern-not-inside: $WPDB->prepare(...)
      - pattern-not-inside: $WPDB->query("..." . $WPDB->prepare(...) . "...")
"""
    (rules_dir / "sqli.yml").write_text(content, encoding='utf-8')

def _create_xss_rules(rules_dir: Path):
    """Create XSS rules"""
    content = """rules:
  - id: wordpress-xss-echo
    languages: [php]
    message: "XSS: User input echoed without escaping"
    severity: ERROR
    patterns:
      - pattern-either:
          - pattern: echo $_GET[$KEY];
          - pattern: echo $_POST[$KEY];
          - pattern: echo $_REQUEST[$KEY];
          - pattern: print $_GET[$KEY];
          - pattern: print $_POST[$KEY];
          - pattern: printf(..., $_GET[$KEY]);
      - pattern-not-inside: echo esc_html(...);
      - pattern-not-inside: echo esc_attr(...);
      - pattern-not-inside: echo esc_url(...);
      - pattern-not-inside: echo wp_kses(...);
"""
    (rules_dir / "xss.yml").write_text(content, encoding='utf-8')

def _create_object_injection_rules(rules_dir: Path):
    """Create PHP Object Injection rules"""
    content = """rules:
  - id: wordpress-object-injection
    languages: [php]
    message: "Object Injection: unserialize() on user input"
    severity: ERROR
    patterns:
      - pattern: unserialize(...)
      - pattern-either:
          - pattern: unserialize($_GET[$KEY])
          - pattern: unserialize($_POST[$KEY])
          - pattern: unserialize($_REQUEST[$KEY])
          - pattern: unserialize($_COOKIE[$KEY])
          - pattern-inside: |
              $INPUT = $_GET[$KEY];
              ...
              unserialize($INPUT);
"""
    (rules_dir / "object_injection.yml").write_text(content, encoding='utf-8')

def _create_ssrf_rules(rules_dir: Path):
    """Create SSRF rules"""
    content = """rules:
  - id: wordpress-ssrf
    languages: [php]
    message: "SSRF: HTTP request to user-controlled URL"
    severity: WARNING
    patterns:
      - pattern-either:
          - pattern: wp_remote_get($URL, ...)
          - pattern: wp_remote_post($URL, ...)
          - pattern: curl_setopt($CH, CURLOPT_URL, $URL)
          - pattern: file_get_contents($URL)
      - pattern-either:
          - pattern-inside: |
              $URL = $_GET[$KEY];
              ...
          - pattern-inside: |
              $URL = $_POST[$KEY];
              ...
"""
    (rules_dir / "ssrf.yml").write_text(content, encoding='utf-8')

def _create_wordpress_specific_rules(rules_dir: Path):
    """Create WordPress specific rules"""
    content = """rules:
  - id: wordpress-update-option-user
    languages: [php]
    message: "Privilege Escalation: update_option with user input"
    severity: WARNING
    patterns:
      - pattern: update_option(..., $VAL)
      - pattern-either:
          - pattern: update_option(..., $_GET[$KEY])
          - pattern: update_option(..., $_POST[$KEY])
          - pattern: update_option(..., $_REQUEST[$KEY])

  - id: wordpress-set-current-user
    languages: [php]
    message: "Authentication Bypass: wp_set_current_user with user input"
    severity: CRITICAL
    patterns:
      - pattern: wp_set_current_user($ID)
      - pattern-either:
          - pattern: wp_set_current_user($_GET[$KEY])
          - pattern: wp_set_current_user($_POST[$KEY])
"""
    (rules_dir / "wordpress_specific.yml").write_text(content, encoding='utf-8')
