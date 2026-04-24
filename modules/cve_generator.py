#!/usr/bin/env python3
"""
CVE Template Generator
Creates ready-to-submit CVE reports for discovered vulnerabilities
"""

from pathlib import Path
from typing import Dict, Any, List
from datetime import datetime
import logging

try:
    from modules.utils import get_cwe_id, get_remediation
except ImportError:
    from .utils import get_cwe_id, get_remediation

logger = logging.getLogger(__name__)


class CVETemplateGenerator:
    """Generate CVE submission templates"""
    
    CVSS_SCORES = {
        'CRITICAL': '9.8',
        'HIGH': '7.5',
        'MEDIUM': '5.3',
        'LOW': '3.1',
        'INFO': '0.0'
    }
    
    def __init__(self, output_dir: Path):
        self.output_dir = output_dir / "cve_templates"
        self.output_dir.mkdir(parents=True, exist_ok=True)
    
    def generate(self, finding: Dict[str, Any], 
                 plugin_info: Dict[str, Any]) -> str:
        """Generate a CVE submission template"""
        
        vuln_type = finding.get('type', 'Unknown')
        severity = finding.get('severity_category', finding.get('severity', 'MEDIUM'))
        cwe = finding.get('cwe_id') or get_cwe_id(vuln_type)
        cvss = finding.get('cvss_score') or self.CVSS_SCORES.get(severity, '5.0')
        
        # Extract CWE number for link
        cwe_num = 'Unknown'
        if cwe and '-' in str(cwe):
            parts = str(cwe).split('-', 1)
            if len(parts) >= 2:
                cwe_num = parts[1]
        
        template = f"""================================================================================
                        CVE SUBMISSION TEMPLATE
================================================================================

VULNERABILITY INFORMATION
-------------------------
Plugin Name: {plugin_info.get('name', 'Unknown')}
Plugin Slug: {plugin_info.get('slug') or (plugin_info.get('name', 'unknown') or 'unknown').lower().replace(' ', '-')}
Affected Version: <= {plugin_info.get('version', 'Unknown')}
Vulnerability Type: {vuln_type}
CWE ID: {cwe}
CVSS Score: {cvss} ({severity})
CVSS Vector: {finding.get('cvss_vector', 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N')}

DESCRIPTION
-----------
The WordPress plugin "{plugin_info.get('name', 'Unknown')}" version {plugin_info.get('version', 'Unknown')} 
and below is vulnerable to {vuln_type}.

This vulnerability exists in:
  File: {finding.get('file', 'Unknown')}
  Line: {finding.get('line', 'Unknown')}
  Function: {finding.get('function', 'Unknown')}

VULNERABLE CODE
---------------
```php
{str(finding.get('code', 'N/A'))[:800]}
```

TECHNICAL ANALYSIS
------------------
{(finding.get('llm_analysis') or {}).get('reasoning', 'Manual analysis required.')}

Data Flow:
{(finding.get('llm_analysis') or {}).get('data_flow', 'Not analyzed.')}

Exploitability: {(finding.get('llm_analysis') or {}).get('exploitability', 'Unknown')}

PROOF OF CONCEPT
----------------
{(finding.get('llm_analysis') or {}).get('attack_scenario', '''
[TODO: Add reproduction steps]

1. Install the plugin version ''' + str(plugin_info.get('version', 'X.X.X')) + '''
2. [Describe attack steps]
3. [Show expected malicious outcome]
''')}

IMPACT
------
An attacker can exploit this vulnerability to:
- {self._get_impact(vuln_type)}

REMEDIATION
-----------
{finding.get('remediation') or (finding.get('llm_analysis') or {}).get('recommended_fix', get_remediation(vuln_type))}

TIMELINE
--------
- Discovered: {datetime.now().strftime('%Y-%m-%d')}
- Vendor Notified: [DATE]
- Vendor Response: [DATE]
- Patch Released: [DATE]
- Public Disclosure: [DATE]

REFERENCES
----------
- Plugin Page: https://wordpress.org/plugins/{plugin_info.get('slug') or (plugin_info.get('name', '') or '').lower().replace(' ', '-')}
- CWE Reference: https://cwe.mitre.org/data/definitions/{cwe_num}.html
- CVSS Calculator: https://www.first.org/cvss/calculator/3.1

CREDIT
------
Discovered by: [YOUR NAME]
Organization: [YOUR ORGANIZATION]
Email: [YOUR EMAIL]

================================================================================
                         END OF CVE TEMPLATE
================================================================================
"""
        return template
    
    def _get_impact(self, vuln_type: str) -> str:
        """Get impact description based on vulnerability type"""
        
        vuln_lower = vuln_type.lower()
        
        impacts = {
            'sql': 'Extract, modify, or delete database contents including user credentials and sensitive data',
            'xss': 'Execute arbitrary JavaScript in victim browsers, steal session cookies, and perform actions as the victim',
            'rce': 'Execute arbitrary commands on the server, potentially leading to full system compromise',
            'lfi': 'Read sensitive files from the server including configuration files and credentials',
            'csrf': 'Perform unauthorized actions on behalf of authenticated users',
            'auth': 'Bypass authentication controls and access protected resources',
            'upload': 'Upload malicious files to the server, potentially leading to remote code execution',
            'ssrf': 'Make requests to internal services and scan internal networks',
            'xxe': 'Read local files and perform server-side request forgery attacks',
            'idor': 'Access or modify resources belonging to other users',
            'privesc': 'Escalate privileges from lower to higher access levels',
            'redirect': 'Redirect users to malicious websites for phishing attacks',
        }
        
        for keyword, impact in impacts.items():
            if keyword in vuln_lower:
                return impact
        
        return 'Potentially compromise the security of the WordPress installation'
    
    def generate_batch(self, findings: List[Dict[str, Any]], 
                       plugin_info: Dict[str, Any]) -> None:
        """Generate CVE templates for multiple findings"""
        
        cve_candidates = [f for f in findings if f.get('is_cve_candidate')]
        
        if not cve_candidates:
            logger.info("[CVE] No CVE candidates to generate templates for")
            return
        
        logger.info(f"[CVE] Generating {len(cve_candidates)} CVE templates...")
        
        for i, finding in enumerate(cve_candidates, 1):
            template = self.generate(finding, plugin_info)
            
            # Create filename
            vuln_type = finding.get('type', 'unknown').replace(' ', '_').replace('/', '_').replace('\\', '_')[:20]
            plugin_name = plugin_info.get('slug', 'unknown').replace(' ', '_').replace('/', '_').replace('\\', '_').replace('..', '')[:20]
            filename = f"CVE_TEMPLATE_{plugin_name}_{vuln_type}_{i}.txt"
            
            output_file = self.output_dir / filename
            output_file.write_text(template, encoding='utf-8')
        
        logger.info(f"[CVE] Templates saved to: {self.output_dir}")
    
    def generate_consolidated(self, all_findings: List[Dict[str, Any]],
                              metadata_map: Dict[str, Dict[str, Any]]) -> None:
        """Generate consolidated CVE report for all findings"""
        
        cve_candidates = [f for f in all_findings if f.get('is_cve_candidate')]
        
        if not cve_candidates:
            return
        
        report = f"""================================================================================
                    CONSOLIDATED CVE CANDIDATES REPORT
                    Generated: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}
================================================================================

SUMMARY
-------
Total CVE Candidates: {len(cve_candidates)}
Plugins Affected: {len(set(f.get('plugin', '') for f in cve_candidates))}

"""
        
        # Group by plugin
        by_plugin: Dict[str, List[Dict]] = {}
        for f in cve_candidates:
            plugin = f.get('plugin', 'unknown')
            if plugin not in by_plugin:
                by_plugin[plugin] = []
            by_plugin[plugin].append(f)
        
        for plugin_name, findings in by_plugin.items():
            plugin_info = metadata_map.get(plugin_name, {'name': plugin_name})
            
            report += f"""
--------------------------------------------------------------------------------
PLUGIN: {plugin_info.get('name', plugin_name)}
Version: {plugin_info.get('version', 'Unknown')}
Vulnerabilities: {len(findings)}
--------------------------------------------------------------------------------

"""
            for i, f in enumerate(findings, 1):
                severity = f.get('severity_category', f.get('severity', 'MEDIUM'))
                report += f"""  {i}. {f.get('type', 'Unknown')} [{severity}]
     File: {f.get('file', 'Unknown')}
     Line: {f.get('line', 'N/A')}
     CWE: {f.get('cwe_id', get_cwe_id(f.get('type', '')))}
     CVSS: {f.get('cvss_score', 'N/A')}
     Priority: {f.get('priority_score', 0):.1f}

"""
        
        report += """================================================================================
                         END OF CONSOLIDATED REPORT
================================================================================
"""
        
        output_file = self.output_dir / "CONSOLIDATED_CVE_REPORT.txt"
        output_file.write_text(report, encoding='utf-8')
        
        logger.info(f"[CVE] Consolidated report: {output_file}")

