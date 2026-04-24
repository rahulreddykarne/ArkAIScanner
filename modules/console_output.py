#!/usr/bin/env python3
"""
Console Output Utilities
Terminal summary and colored output for scan results
"""

from typing import List, Dict, Any
from datetime import datetime
import logging

logger = logging.getLogger(__name__)

# Try to import colorama for Windows color support
try:
    from colorama import init, Fore, Style
    init(autoreset=True)
    COLOR_AVAILABLE = True
except ImportError:
    COLOR_AVAILABLE = False
    # Fallback - empty strings
    class Fore:
        RED = GREEN = YELLOW = CYAN = WHITE = MAGENTA = BLUE = ''
        LIGHTRED_EX = LIGHTYELLOW_EX = LIGHTGREEN_EX = LIGHTCYAN_EX = ''
    class Style:
        BRIGHT = RESET_ALL = DIM = ''


class ConsolePrinter:
    """Print formatted scan results to console"""
    
    SEVERITY_COLORS = {
        'CRITICAL': Fore.LIGHTRED_EX + Style.BRIGHT,
        'HIGH': Fore.RED,
        'MEDIUM': Fore.YELLOW,
        'LOW': Fore.CYAN,
        'INFO': Fore.WHITE,
    }
    
    def __init__(self):
        self.use_color = COLOR_AVAILABLE
    
    def print_banner(self) -> None:
        """Print scan banner"""
        banner = f"""
{Fore.CYAN}╔══════════════════════════════════════════════════════════════════════════════╗
║                                                                                ║
║  {Fore.WHITE}██╗    ██╗██████╗ ███████╗ ██████╗ █████╗ ███╗   ██╗███╗   ██╗███████╗██████╗ {Fore.CYAN}║
║  {Fore.WHITE}██║    ██║██╔══██╗██╔════╝██╔════╝██╔══██╗████╗  ██║████╗  ██║██╔════╝██╔══██╗{Fore.CYAN}║
║  {Fore.WHITE}██║ █╗ ██║██████╔╝███████╗██║     ███████║██╔██╗ ██║██╔██╗ ██║█████╗  ██████╔╝{Fore.CYAN}║
║  {Fore.WHITE}██║███╗██║██╔═══╝ ╚════██║██║     ██╔══██║██║╚██╗██║██║╚██╗██║██╔══╝  ██╔══██╗{Fore.CYAN}║
║  {Fore.WHITE}╚███╔███╔╝██║     ███████║╚██████╗██║  ██║██║ ╚████║██║ ╚████║███████╗██║  ██║{Fore.CYAN}║
║  {Fore.WHITE} ╚══╝╚══╝ ╚═╝     ╚══════╝ ╚═════╝╚═╝  ╚═╝╚═╝  ╚═══╝╚═╝  ╚═══╝╚══════╝╚═╝  ╚═╝{Fore.CYAN}║
║                                                                                ║
║  {Fore.GREEN}WordPress Vulnerability Scanner with DeepSeek Coder LLM Integration{Fore.CYAN}         ║
║                                                                                ║
╚══════════════════════════════════════════════════════════════════════════════╝{Style.RESET_ALL}
"""
        print(banner)
    
    def print_summary(self, findings: List[Dict[str, Any]], 
                      elapsed_time: float = 0,
                      plugins_scanned: int = 0) -> None:
        """Print detailed scan summary"""
        
        # Calculate statistics
        total = len(findings)
        by_severity = {}
        by_type = {}
        by_plugin = set()
        cve_candidates = 0
        
        for f in findings:
            severity = f.get('severity_category', f.get('severity', 'UNKNOWN'))
            by_severity[severity] = by_severity.get(severity, 0) + 1
            
            vuln_type = f.get('type', 'Unknown')
            by_type[vuln_type] = by_type.get(vuln_type, 0) + 1
            
            by_plugin.add(f.get('plugin', 'unknown'))
            
            if f.get('is_cve_candidate'):
                cve_candidates += 1
        
        print(f"""
{Fore.CYAN}{'═' * 80}
                              SCAN SUMMARY
{'═' * 80}{Style.RESET_ALL}

{Fore.WHITE}Scan Statistics:{Style.RESET_ALL}
  • Plugins Scanned: {plugins_scanned}
  • Total Findings: {total}
  • Plugins with Vulnerabilities: {len(by_plugin)}
  • Scan Duration: {elapsed_time / 60:.1f} minutes

{Fore.WHITE}Severity Breakdown:{Style.RESET_ALL}
  {self.SEVERITY_COLORS.get('CRITICAL', '')}• CRITICAL: {by_severity.get('CRITICAL', 0)}{Style.RESET_ALL}
  {self.SEVERITY_COLORS.get('HIGH', '')}• HIGH:     {by_severity.get('HIGH', 0)}{Style.RESET_ALL}
  {self.SEVERITY_COLORS.get('MEDIUM', '')}• MEDIUM:   {by_severity.get('MEDIUM', 0)}{Style.RESET_ALL}
  {self.SEVERITY_COLORS.get('LOW', '')}• LOW:      {by_severity.get('LOW', 0)}{Style.RESET_ALL}

{Fore.GREEN}CVE Candidates: {cve_candidates}{Style.RESET_ALL}
""")
        
        # Top vulnerability types
        if by_type:
            print(f"{Fore.WHITE}Top Vulnerability Types:{Style.RESET_ALL}")
            sorted_types = sorted(by_type.items(), key=lambda x: x[1], reverse=True)[:10]
            for vuln_type, count in sorted_types:
                print(f"  • {vuln_type}: {count}")
        
        print(f"\n{Fore.CYAN}{'═' * 80}{Style.RESET_ALL}")
    
    def print_quick_summary(self, findings: List[Dict[str, Any]]) -> None:
        """Print quick one-line summary"""
        
        total = len(findings)
        critical = len([f for f in findings if f.get('severity_category') == 'CRITICAL'])
        high = len([f for f in findings if f.get('severity_category') == 'HIGH'])
        cve = len([f for f in findings if f.get('is_cve_candidate')])
        
        print(f"""
{Fore.WHITE}Quick Summary:{Style.RESET_ALL} {total} findings | """
              f"""{self.SEVERITY_COLORS.get('CRITICAL', '')}{critical} Critical{Style.RESET_ALL} | """
              f"""{self.SEVERITY_COLORS.get('HIGH', '')}{high} High{Style.RESET_ALL} | """
              f"""{Fore.GREEN}{cve} CVE Candidates{Style.RESET_ALL}
""")
    
    def print_finding(self, finding: Dict[str, Any], index: int = 0) -> None:
        """Print a single finding with formatting"""
        
        severity = finding.get('severity_category', finding.get('severity', 'MEDIUM'))
        color = self.SEVERITY_COLORS.get(severity, '')
        
        cve_badge = f" {Fore.GREEN}[CVE CANDIDATE]{Style.RESET_ALL}" if finding.get('is_cve_candidate') else ""
        
        print(f"""
{color}[{severity}]{Style.RESET_ALL}{cve_badge} {finding.get('type', 'Unknown')}
  Plugin: {finding.get('plugin', 'Unknown')}
  File:   {str(finding.get('file', 'Unknown'))[:60]}
  Line:   {finding.get('line', 'N/A')}
  CVSS:   {finding.get('cvss_score', 'N/A')}
""")
    
    def print_top_findings(self, findings: List[Dict[str, Any]], 
                           limit: int = 10) -> None:
        """Print top N most critical findings"""
        
        print(f"\n{Fore.CYAN}Top {limit} Critical Findings:{Style.RESET_ALL}\n")
        
        # Sort by priority score
        sorted_findings = sorted(
            findings, 
            key=lambda f: f.get('priority_score', 0), 
            reverse=True
        )[:limit]
        
        for i, finding in enumerate(sorted_findings, 1):
            self.print_finding(finding, i)
    
    def print_stage_header(self, stage_name: str, stage_num: int) -> None:
        """Print stage header"""
        print(f"""
{Fore.CYAN}{'═' * 80}
  STAGE {stage_num}: {stage_name.upper()}
{'═' * 80}{Style.RESET_ALL}
""")
    
    def print_progress(self, current: int, total: int, 
                       message: str = "") -> None:
        """Print progress indicator"""
        pct = (current / total) * 100 if total > 0 else 0
        bar_len = 40
        filled = int(bar_len * current / total) if total > 0 else 0
        bar = '█' * filled + '░' * (bar_len - filled)
        
        print(f"\r{Fore.CYAN}[{bar}]{Style.RESET_ALL} {pct:.1f}% {message}", 
              end='', flush=True)
        
        if current >= total:
            print()  # New line when complete

