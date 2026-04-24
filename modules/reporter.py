#!/usr/bin/env python3
"""
Stage 7: Comprehensive Reporting
Generates HTML, JSON, CSV, Excel, and Markdown reports
"""

import json
import csv
from pathlib import Path
from typing import List, Dict, Any, Optional
from datetime import datetime
import html
import logging

# Import utilities for CWE and remediation
try:
    from modules.utils import get_cwe_id, get_remediation, get_cvss_vector
except ImportError:
    from .utils import get_cwe_id, get_remediation, get_cvss_vector

logger = logging.getLogger(__name__)

# Optional Excel support
try:
    import openpyxl
    from openpyxl.styles import Font, PatternFill, Alignment, Border, Side
    from openpyxl.utils import get_column_letter
    EXCEL_AVAILABLE = True
except ImportError:
    EXCEL_AVAILABLE = False
    logger.debug("openpyxl not installed - Excel reports will be skipped")


class ReportGenerator:
    """Generate comprehensive vulnerability reports"""
    
    def __init__(self, config: Dict[str, Any], llm_analyzer=None):
        self.config = config
        self.llm_analyzer = llm_analyzer
        
        reporting_config = config.get('reporting', {})
        self.formats = reporting_config.get('formats', ['html', 'json', 'csv', 'markdown'])
        self.include_fps = reporting_config.get('include_false_positives', True)
        self.include_remediation = reporting_config.get('include_remediation', True)
        self.include_cwe = reporting_config.get('include_cwe', True)
        self.high_priority_report = reporting_config.get('high_priority_report', True)
        
        logger.info(f"[Reporter] Initialized - Formats: {self.formats}")
    
    def generate(self, findings: List[Dict[str, Any]], 
                 false_positives: List[Dict[str, Any]],
                 output_dir: Path, review_required: List[Dict[str, Any]] = None) -> None:
        """Generate all configured report formats
        
        Args:
            findings: Verified vulnerabilities
            false_positives: Rejected findings
            output_dir: Output directory
            review_required: Findings requiring manual review (optional)
        """
        if review_required is None:
            review_required = []
        
        output_dir.mkdir(parents=True, exist_ok=True)
        
        # Enrich findings with CWE and remediation
        if self.include_cwe or self.include_remediation:
            findings = self._enrich_findings(findings)
        
        if 'json' in self.formats:
            self._generate_json(findings, false_positives, output_dir, review_required)
        
        if 'html' in self.formats:
            self._generate_html(findings, false_positives, output_dir, review_required)
        
        if 'csv' in self.formats:
            self._generate_csv(findings, output_dir)
        
        if 'excel' in self.formats and EXCEL_AVAILABLE:
            # Use enhanced Excel report with rejected vulnerabilities if available
            if false_positives and any(f.get('rejection_stage') for f in false_positives):
                self._generate_excel_with_rejected(findings, false_positives, output_dir)
            else:
                self._generate_excel_internal(findings, output_dir)
        
        if self.high_priority_report:
            self._generate_high_priority_report(findings, output_dir)
        
        logger.info(f"[Reporter] Generated reports in {output_dir}")
        if review_required:
            logger.info(f"[Reporter] Note: {len(review_required)} findings require manual review (see JSON report)")
    
    def _enrich_findings(self, findings: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        """Add CWE IDs and remediation advice to findings"""
        
        for finding in findings:
            vuln_type = finding.get('type', '')
            
            if self.include_cwe:
                finding['cwe_id'] = get_cwe_id(vuln_type)
                finding['cvss_vector'] = get_cvss_vector(finding)
            
            if self.include_remediation:
                finding['remediation'] = get_remediation(vuln_type)
        
        return findings
    
    def _generate_json(self, findings: List[Dict[str, Any]], 
                       false_positives: List[Dict[str, Any]],
                       output_dir: Path, review_required: List[Dict[str, Any]] = None) -> None:
        """Generate JSON report
        
        Args:
            findings: Verified vulnerabilities
            false_positives: Rejected findings
            output_dir: Output directory
            review_required: Findings requiring manual review (optional)
        """
        if review_required is None:
            review_required = []
        
        report = {
            'generated_at': datetime.now().isoformat(),
            'summary': self._generate_summary(findings),
            'verified_vulnerabilities': findings,
        }
        
        if self.include_fps:
            report['false_positives'] = false_positives
        
        # Include review_required if present
        if review_required:
            report['review_required'] = review_required
        
        output_file = output_dir / 'final_report.json'
        with open(output_file, 'w', encoding='utf-8') as f:
            json.dump(report, f, indent=2, default=str)
        
        logger.info(f"[Reporter] JSON report: {output_file}")
    
    def _generate_html(self, findings: List[Dict[str, Any]], 
                       false_positives: List[Dict[str, Any]],
                       output_dir: Path, review_required: List[Dict[str, Any]] = None) -> None:
        """Generate HTML dashboard report
        
        Args:
            findings: Verified vulnerabilities
            false_positives: Rejected findings
            output_dir: Output directory
            review_required: Findings requiring manual review (optional)
        """
        if review_required is None:
            review_required = []
        
        summary = self._generate_summary(findings)
        cve_candidates = [f for f in findings if f.get('is_cve_candidate')]
        
        # Generate AI Executive Summary
        exec_summary = "<p><em>AI Summary unavailable (LLM disabled or failed).</em></p>"
        if self.llm_analyzer and findings:
            logger.info("[Reporter] Generating AI Executive Summary...")
            # Only use high-quality verified findings for summary (confidence > 0)
            quality_findings = [f for f in findings if f.get('llm_confidence', 0) > 0][:10]
            if quality_findings:
                ai_text = self.llm_analyzer.generate_executive_summary(summary, quality_findings)
                if ai_text:
                    exec_summary = f"<p>{html.escape(ai_text)}</p>"
            elif findings:
                 exec_summary = "<p><em>AI Analysis incomplete or failed for all findings. Review `REVIEW_REQUIRED` items manually.</em></p>"
        
        # Prepare Chart Data
        sev_counts = [
            summary['by_severity'].get('CRITICAL', 0),
            summary['by_severity'].get('HIGH', 0),
            summary['by_severity'].get('MEDIUM', 0),
            summary['by_severity'].get('LOW', 0)
        ]
        
        html_content = f"""<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>WPScanner - Vulnerability Report</title>
    <script src="https://cdn.jsdelivr.net/npm/chart.js"></script>
    <style>
        * {{ margin: 0; padding: 0; box-sizing: border-box; }}
        body {{
            font-family: 'Segoe UI', system-ui, sans-serif;
            background: linear-gradient(135deg, #1a1a2e 0%, #16213e 100%);
            color: #e0e0e0;
            min-height: 100vh;
            padding: 20px;
        }}
        .container {{ max-width: 1400px; margin: 0 auto; }}
        h1 {{
            text-align: center;
            margin-bottom: 30px;
            color: #00d9ff;
            font-size: 2.5em;
            text-shadow: 0 0 20px rgba(0, 217, 255, 0.3);
        }}
        .stats-grid {{
            display: grid;
            grid-template-columns: repeat(auto-fit, minmax(200px, 1fr));
            gap: 20px;
            margin-bottom: 30px;
        }}
        .stat-card {{
            background: linear-gradient(145deg, #2d2d44, #1a1a2e);
            border-radius: 15px;
            padding: 25px;
            text-align: center;
            border: 1px solid rgba(0, 217, 255, 0.2);
            transition: transform 0.3s, box-shadow 0.3s;
        }}
        .stat-card:hover {{
            transform: translateY(-5px);
            box-shadow: 0 10px 30px rgba(0, 217, 255, 0.2);
        }}
        .stat-number {{
            font-size: 3em;
            font-weight: bold;
            color: #00d9ff;
        }}
        .stat-label {{ color: #888; margin-top: 5px; }}
        .stat-card.critical .stat-number {{ color: #ff4757; }}
        .stat-card.high .stat-number {{ color: #ffa502; }}
        .stat-card.cve .stat-number {{ color: #2ed573; }}
        
        .section {{
            background: rgba(45, 45, 68, 0.5);
            border-radius: 15px;
            padding: 25px;
            margin-bottom: 25px;
            border: 1px solid rgba(255, 255, 255, 0.1);
        }}
        .section h2 {{
            color: #00d9ff;
            margin-bottom: 20px;
            padding-bottom: 10px;
            border-bottom: 2px solid rgba(0, 217, 255, 0.3);
        }}
        
        .finding-card {{
            background: rgba(26, 26, 46, 0.8);
            border-radius: 10px;
            padding: 20px;
            margin-bottom: 15px;
            border-left: 4px solid #00d9ff;
            transition: transform 0.2s;
        }}
        .finding-card:hover {{ transform: translateX(5px); }}
        .finding-card.critical {{ border-left-color: #ff4757; }}
        .finding-card.high {{ border-left-color: #ffa502; }}
        .finding-card.medium {{ border-left-color: #ffd43b; }}
        .finding-card.cve-candidate {{ 
            background: rgba(46, 213, 115, 0.1);
            border: 1px solid rgba(46, 213, 115, 0.3);
        }}
        
        .finding-header {{
            display: flex;
            justify-content: space-between;
            align-items: center;
            margin-bottom: 10px;
        }}
        .finding-type {{
            font-size: 1.1em;
            font-weight: bold;
            color: #fff;
        }}
        .badge {{
            padding: 4px 12px;
            border-radius: 20px;
            font-size: 0.8em;
            font-weight: bold;
        }}
        .badge-critical {{ background: #ff4757; color: white; }}
        .badge-high {{ background: #ffa502; color: white; }}
        .badge-medium {{ background: #ffd43b; color: #333; }}
        .badge-low {{ background: #5f6368; color: white; }}
        .badge-cve {{ background: #2ed573; color: white; }}
        
        .finding-meta {{
            display: grid;
            grid-template-columns: repeat(auto-fit, minmax(200px, 1fr));
            gap: 10px;
            font-size: 0.9em;
            color: #888;
        }}
        .finding-meta span {{ display: flex; align-items: center; gap: 5px; }}
        
        .code-block {{
            background: #0d0d1a;
            border-radius: 8px;
            padding: 15px;
            margin-top: 10px;
            overflow-x: auto;
            font-family: 'Consolas', monospace;
            font-size: 0.85em;
            color: #a8dadc;
            border: 1px solid rgba(0, 217, 255, 0.2);
        }}
        
        .filter-bar {{
            display: flex;
            gap: 15px;
            margin-bottom: 20px;
            flex-wrap: wrap;
        }}
        .filter-btn {{
            padding: 10px 20px;
            border: none;
            border-radius: 25px;
            cursor: pointer;
            background: rgba(0, 217, 255, 0.2);
            color: #00d9ff;
            transition: all 0.3s;
        }}
        .filter-btn:hover, .filter-btn.active {{
            background: #00d9ff;
            color: #1a1a2e;
        }}
        
        .progress-bar {{
            height: 8px;
            background: rgba(255, 255, 255, 0.1);
            border-radius: 4px;
            overflow: hidden;
            margin-top: 10px;
        }}
        .progress-fill {{
            height: 100%;
            background: linear-gradient(90deg, #ff4757, #ffa502, #2ed573);
            transition: width 0.5s;
        }}
        
        footer {{
            text-align: center;
            padding: 20px;
            color: #666;
            font-size: 0.9em;
        }}
    </style>
</head>
<body>
    <div class="container">
        <h1>🛡️ WPScanner Vulnerability Report</h1>
        
        <div class="stats-grid">
            <div class="stat-card">
                <div class="stat-number">{summary['total_findings']}</div>
                <div class="stat-label">Total Findings</div>
            </div>
            <div class="stat-card critical">
                <div class="stat-number">{summary['by_severity'].get('CRITICAL', 0)}</div>
                <div class="stat-label">Critical</div>
            </div>
            <div class="stat-card high">
                <div class="stat-number">{summary['by_severity'].get('HIGH', 0)}</div>
                <div class="stat-label">High</div>
            </div>
            <div class="stat-card cve">
                <div class="stat-number">{len(cve_candidates)}</div>
                <div class="stat-label">CVE Candidates</div>
            </div>
            <div class="stat-card">
                <div class="stat-number">{summary['plugins_affected']}</div>
                <div class="stat-label">Plugins Affected</div>
            </div>
        </div>
        
        <div class="section">
            <h2>🤖 AI Executive Summary</h2>
            <div style="font-size: 1.1em; line-height: 1.6; color: #e0e0e0; background: rgba(0, 0, 0, 0.2); padding: 20px; border-radius: 10px; border-left: 4px solid #00d9ff;">
                {exec_summary}
            </div>
        </div>

        <div class="section">
            <h2>📊 Vulnerability Analytics</h2>
            <div style="display: flex; justify-content: space-around; flex-wrap: wrap; gap: 20px;">
                <div style="width: 400px; height: 300px;">
                    <canvas id="severityChart"></canvas>
                </div>
                <div style="width: 400px; height: 300px;">
                    <canvas id="typeChart"></canvas>
                </div>
            </div>
        </div>
        
        <div class="section">
            <h2>🎯 CVE Candidates ({len(cve_candidates)})</h2>
            {self._generate_finding_cards(cve_candidates, is_cve=True)}
        </div>
        
        <div class="section">
            <h2>⚠️ All Verified Vulnerabilities ({len(findings)})</h2>
            <div class="filter-bar">
                <button class="filter-btn active" onclick="filterFindings('all')">All</button>
                <button class="filter-btn" onclick="filterFindings('CRITICAL')">Critical</button>
                <button class="filter-btn" onclick="filterFindings('HIGH')">High</button>
                <button class="filter-btn" onclick="filterFindings('MEDIUM')">Medium</button>
            </div>
            <div id="findings-container">
                {self._generate_finding_cards(findings[:100])}
            </div>
        </div>
        
        {f'<div class="section">' if review_required else ''}
        {f'<h2>⚠️ Findings Requiring Manual Review ({len(review_required)})</h2>' if review_required else ''}
        {f'<p style="color: #ffa502; margin-bottom: 15px;">These findings encountered errors during LLM analysis or have low confidence scores. Manual review is recommended.</p>' if review_required else ''}
        {f'<div id="review-container">{self._generate_finding_cards(review_required[:50])}</div>' if review_required else ''}
        {f'</div>' if review_required else ''}
        
        <footer>
            Generated by WPScanner with DeepCoder | {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}
        </footer>
    </div>
    
    <script>
        // Severity Chart
        const ctxSev = document.getElementById('severityChart').getContext('2d');
        new Chart(ctxSev, {{
            type: 'doughnut',
            data: {{
                labels: ['Critical', 'High', 'Medium', 'Low'],
                datasets: [{{
                    data: {sev_counts},
                    backgroundColor: ['#ff4757', '#ffa502', '#ffd43b', '#5f6368'],
                    borderWidth: 0
                }}]
            }},
            options: {{
                responsive: true,
                plugins: {{
                    legend: {{ position: 'bottom', labels: {{ color: '#fff' }} }},
                    title: {{ display: true, text: 'Severity Distribution', color: '#fff' }}
                }}
            }}
        }});

        // Type Chart (Top 5)
        const typeData = {json.dumps(self._get_top_vuln_types(findings))};
        const ctxType = document.getElementById('typeChart').getContext('2d');
        new Chart(ctxType, {{
            type: 'bar',
            data: {{
                labels: Object.keys(typeData),
                datasets: [{{
                    label: 'Count',
                    data: Object.values(typeData),
                    backgroundColor: '#00d9ff',
                    borderColor: '#00d9ff',
                    borderWidth: 1
                }}]
            }},
            options: {{
                responsive: true,
                scales: {{
                    y: {{ beginAtZero: true, grid: {{ color: 'rgba(255,255,255,0.1)' }}, ticks: {{ color: '#fff' }} }},
                    x: {{ grid: {{ display: false }}, ticks: {{ color: '#fff' }} }}
                }},
                plugins: {{
                    legend: {{ display: false }},
                    title: {{ display: true, text: 'Top Vulnerability Types', color: '#fff' }}
                }}
            }}
        }});

        function filterFindings(severity) {{
            const cards = document.querySelectorAll('.finding-card');
            const buttons = document.querySelectorAll('.filter-btn');
            
            buttons.forEach(btn => btn.classList.remove('active'));
            event.target.classList.add('active');
            
            cards.forEach(card => {{
                if (severity === 'all' || card.dataset.severity === severity) {{
                    card.style.display = 'block';
                }} else {{
                    card.style.display = 'none';
                }}
            }});
        }}
    </script>
</body>
</html>"""
        
        output_file = output_dir / 'final_report.html'
        output_file.write_text(html_content, encoding='utf-8')
        
        logger.info(f"[Reporter] HTML report: {output_file}")
    
    def _generate_finding_cards(self, findings: List[Dict[str, Any]], 
                                 is_cve: bool = False) -> str:
        """Generate HTML cards for findings"""
        
        if not findings:
            return '<p style="color: #888; text-align: center;">No findings</p>'
        
        cards = []
        for finding in findings:
            severity = finding.get('severity_category', finding.get('severity', 'MEDIUM'))
            
            card_class = f"finding-card {severity.lower()}"
            if is_cve:
                card_class += " cve-candidate"
            
            badges = f'<span class="badge badge-{severity.lower()}">{severity}</span>'
            if finding.get('is_cve_candidate'):
                badges += ' <span class="badge badge-cve">CVE Candidate</span>'
            
            # Dual-LLM verdict badges
            llm1_verdict = finding.get('llm1_verdict', 'N/A')
            llm2_verdict = finding.get('llm2_verdict', 'N/A')
            llm_final = finding.get('llm_final', 'N/A')
            
            llm_badges = ''
            if llm1_verdict != 'N/A' or llm2_verdict != 'N/A':
                llm1_color = '#2ed573' if llm1_verdict == 'YES' else '#ff4757' if llm1_verdict == 'NO' else '#888'
                llm2_color = '#2ed573' if llm2_verdict == 'YES' else '#ff4757' if llm2_verdict == 'NO' else '#888'
                final_color = '#2ed573' if llm_final == 'YES' else '#ff4757' if llm_final == 'NO' else '#ffa502' if llm_final in ['REVIEW_REQUIRED', 'ERROR'] else '#888'
                
                llm_badges = f'''
                <div class="llm-verdicts" style="margin-top: 10px; display: flex; gap: 8px; flex-wrap: wrap;">
                    <span style="background: {llm1_color}; color: white; padding: 4px 10px; border-radius: 12px; font-size: 0.85em; font-weight: bold;">
                        LLM1: {llm1_verdict}
                    </span>
                    <span style="background: {llm2_color}; color: white; padding: 4px 10px; border-radius: 12px; font-size: 0.85em; font-weight: bold;">
                        LLM2: {llm2_verdict}
                    </span>
                    <span style="background: {final_color}; color: white; padding: 4px 10px; border-radius: 12px; font-size: 0.85em; font-weight: bold; border: 2px solid rgba(255,255,255,0.3);">
                        Final: {llm_final}
                    </span>
                </div>
                '''
            
            code_html = ''
            if finding.get('code'):
                code = html.escape(str(finding['code'])[:300])
                code_html = f'<div class="code-block">{code}</div>'
            
            card = f"""
            <div class="{card_class}" data-severity="{severity}">
                <div class="finding-header">
                    <span class="finding-type">{html.escape(str(finding.get('type', 'Unknown')))}</span>
                    {badges}
                </div>
                <div class="finding-meta">
                    <span>📁 {html.escape(str(finding.get('file', 'Unknown'))[:50])}</span>
                    <span>📍 Line {finding.get('line', 'N/A')}</span>
                    <span>🔧 {finding.get('plugin', 'Unknown')}</span>
                    <span>📊 Score: {finding.get('priority_score', 0):.1f}</span>
                    <span>🎯 CVSS: {finding.get('cvss_score', 'N/A')}</span>
                </div>
                {llm_badges}
                {code_html}
            </div>"""
            cards.append(card)
        
        return '\n'.join(cards)
    
    def _generate_csv(self, findings: List[Dict[str, Any]], 
                      output_dir: Path) -> None:
        """Generate CSV reports (CVE candidates + optionally all findings)"""
        
        # CVE Candidates CSV
        output_file = output_dir / 'cve_candidates.csv'
        
        cve_candidates = [f for f in findings if f.get('is_cve_candidate')]
        
        fieldnames = ['plugin', 'type', 'file', 'line', 'severity', 'cvss_score', 
                      'priority_score', 'confidence', 
                      'llm1_verdict', 'llm2_verdict', 'llm_final',
                      'description']
        
        with open(output_file, 'w', newline='', encoding='utf-8') as f:
            writer = csv.DictWriter(f, fieldnames=fieldnames, extrasaction='ignore')
            writer.writeheader()
            
            for finding in cve_candidates:
                row = {k: finding.get(k, '') for k in fieldnames}
                writer.writerow(row)
        
        logger.info(f"[Reporter] CSV report: {output_file} ({len(cve_candidates)} CVE candidates)")
        
        # All Findings CSV (NEW - for complete dataset)
        if findings:
            all_findings_file = output_dir / 'all_findings.csv'
            
            with open(all_findings_file, 'w', newline='', encoding='utf-8') as f:
                writer = csv.DictWriter(f, fieldnames=fieldnames, extrasaction='ignore')
                writer.writeheader()
                
                for finding in findings:
                    row = {k: finding.get(k, '') for k in fieldnames}
                    writer.writerow(row)
            
            logger.info(f"[Reporter] CSV report: {all_findings_file} ({len(findings)} total findings)")
    
    def _generate_markdown(self, findings: List[Dict[str, Any]], 
                           output_dir: Path) -> None:
        """Generate Markdown summary report"""
        
        summary = self._generate_summary(findings)
        cve_candidates = [f for f in findings if f.get('is_cve_candidate')]
        
        md_content = f"""# WPScanner Vulnerability Report

**Generated:** {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}

## Executive Summary

| Metric | Value |
|--------|-------|
| Total Findings | {summary['total_findings']} |
| Critical | {summary['by_severity'].get('CRITICAL', 0)} |
| High | {summary['by_severity'].get('HIGH', 0)} |
| Medium | {summary['by_severity'].get('MEDIUM', 0)} |
| CVE Candidates | {len(cve_candidates)} |
| Plugins Affected | {summary['plugins_affected']} |

## Top 10 Critical Findings

"""
        
        for i, finding in enumerate(findings[:10], 1):
            md_content += f"""
### {i}. {finding.get('type', 'Unknown')}

- **Severity:** {finding.get('severity_category', finding.get('severity', 'Unknown'))}
- **Plugin:** {finding.get('plugin', 'Unknown')}
- **File:** `{finding.get('file', 'Unknown')}`
- **Line:** {finding.get('line', 'N/A')}
- **CVSS:** {finding.get('cvss_score', 'N/A')}
- **Priority Score:** {finding.get('priority_score', 0):.1f}

```php
{str(finding.get('code', 'No code available'))[:200]}
```

"""
        
        md_content += f"""
## CVE Candidates ({len(cve_candidates)})

| Plugin | Type | Severity | CVSS | Priority |
|--------|------|----------|------|----------|
"""
        
        for f in cve_candidates:
            md_content += f"| {f.get('plugin', '')} | {f.get('type', '')[:30]} | {f.get('severity_category', '')} | {f.get('cvss_score', 'N/A')} | {f.get('priority_score', 0):.1f} |\n"
        
        md_content += """
---
*Generated by WPScanner with DeepCoder*
"""
        
        output_file = output_dir / 'SUMMARY.md'
        output_file.write_text(md_content, encoding='utf-8')
        
        logger.info(f"[Reporter] Markdown report: {output_file}")
    
    def _generate_summary(self, findings: List[Dict[str, Any]]) -> Dict[str, Any]:
        """Generate summary statistics"""
        
        by_severity = {}
        by_plugin = set()
        
        for f in findings:
            severity = f.get('severity_category', f.get('severity', 'UNKNOWN'))
            by_severity[severity] = by_severity.get(severity, 0) + 1
            by_plugin.add(f.get('plugin', 'unknown'))
        
        return {
            'total_findings': len(findings),
            'by_severity': by_severity,
            'plugins_affected': len(by_plugin),
            'cve_candidates': len([f for f in findings if f.get('is_cve_candidate')])
        }
    
    def _get_top_vuln_types(self, findings: List[Dict[str, Any]], limit: int = 5) -> Dict[str, int]:
        """Get top vulnerability types for charting"""
        counts = {}
        for f in findings:
            vtype = f.get('type', 'Unknown')
            counts[vtype] = counts.get(vtype, 0) + 1
        
        # Sort by count desc and take top N
        sorted_counts = dict(sorted(counts.items(), key=lambda item: item[1], reverse=True)[:limit])
        return sorted_counts
    
    def generate_excel(self, findings: List[Dict], output_path: Path) -> None:
        """Generate Excel report with vulnerability details"""
        
        # FLOW-015 FIX: Wrap Excel generation with Unicode error handling
        try:
            self._generate_excel_internal(findings, output_path)
            logger.info(f"[Reporter] Excel report saved: {output_path}")
        except UnicodeEncodeError as e:
            logger.error(f"[Reporter] Unicode error in Excel generation: {e}")
            logger.error("[Reporter] Attempting to sanitize data and retry...")
            
            # Sanitize findings by removing/replacing problematic characters
            sanitized = self._sanitize_findings_for_excel(findings)
            try:
                self._generate_excel_internal(sanitized, output_path)
                logger.warning(f"[Reporter] Excel report saved with sanitized data: {output_path}")
            except Exception as e2:
                logger.error(f"[Reporter] Excel generation failed even after sanitization: {e2}")
                logger.error("[Reporter] Skipping Excel report - check JSON/HTML reports instead")
        except Exception as e:
            logger.error(f"[Reporter] Excel generation failed: {e}", exc_info=True)
            logger.error("[Reporter] Skipping Excel report - check JSON/HTML reports instead")
    
    def _sanitize_findings_for_excel(self, findings: List[Dict], replace_char: str = '?') -> List[Dict]:
        """Remove non-ASCII characters that might cause Excel errors"""
        import copy
        sanitized = copy.deepcopy(findings)
        
        for finding in sanitized:
            for key, value in finding.items():
                if isinstance(value, str):
                    # Replace non-ASCII with '?'
                    finding[key] = value.encode('ascii', 'replace').decode('ascii')
        
        return sanitized
    
    def _generate_excel_internal(self, findings: List[Dict[str, Any]], output_dir: Path) -> None:
        """Internal Excel report with formatting"""
        
        if not EXCEL_AVAILABLE:
            logger.warning("[Reporter] Excel generation skipped - openpyxl not installed")
            return
        
        # ARCH FIX: Helper for safe rounding of potentially None values
        def safe_round(value, decimals=1):
            try:
                return round(float(value) if value is not None else 0, decimals)
            except (TypeError, ValueError):
                return 0
        
        try:
            wb = openpyxl.Workbook()
            
            # Summary sheet
            ws_summary = wb.active
            ws_summary.title = "Summary"
            
            summary = self._generate_summary(findings)
            ws_summary['A1'] = "WPScanner Vulnerability Report"
            ws_summary['A1'].font = Font(bold=True, size=16)
            ws_summary['A3'] = "Generated:"
            ws_summary['B3'] = datetime.now().strftime('%Y-%m-%d %H:%M:%S')
            ws_summary['A5'] = "Total Findings:"
            ws_summary['B5'] = summary['total_findings']
            ws_summary['A6'] = "Critical:"
            ws_summary['B6'] = summary['by_severity'].get('CRITICAL', 0)
            ws_summary['A7'] = "High:"
            ws_summary['B7'] = summary['by_severity'].get('HIGH', 0)
            ws_summary['A8'] = "CVE Candidates:"
            ws_summary['B8'] = summary['cve_candidates']
            ws_summary['A9'] = "Plugins Affected:"
            ws_summary['B9'] = summary['plugins_affected']
            
            # Findings sheet
            ws_findings = wb.create_sheet("All Findings")
            
            headers = ['Plugin', 'Type', 'Severity', 'File', 'Line', 'CWE', 
                       'CVSS', 'Priority', 'LLM1', 'LLM2', 'LLM Final', 
                       'CVE Candidate', 'Code Snippet']
            
            # Style headers
            header_fill = PatternFill(start_color="00D9FF", end_color="00D9FF", fill_type="solid")
            header_font = Font(bold=True, color="000000")
            
            for col, header in enumerate(headers, 1):
                cell = ws_findings.cell(row=1, column=col, value=header)
                cell.fill = header_fill
                cell.font = header_font
                cell.alignment = Alignment(horizontal='center')
            
            # Severity colors
            severity_colors = {
                'CRITICAL': 'FF4757',
                'HIGH': 'FFA502',
                'MEDIUM': 'FFD43B',
                'LOW': '5F6368'
            }
            
            # Verdict colors
            green_fill = PatternFill(start_color="2ED573", end_color="2ED573", fill_type="solid")
            red_fill = PatternFill(start_color="FF4757", end_color="FF4757", fill_type="solid")
            
            for row_idx, finding in enumerate(findings, 2):
                severity = finding.get('severity_category', finding.get('severity', 'MEDIUM'))
                
                ws_findings.cell(row=row_idx, column=1, value=finding.get('plugin', ''))
                ws_findings.cell(row=row_idx, column=2, value=finding.get('type', ''))
                
                sev_cell = ws_findings.cell(row=row_idx, column=3, value=severity)
                if severity in severity_colors:
                    sev_cell.fill = PatternFill(start_color=severity_colors[severity], 
                                               end_color=severity_colors[severity], 
                                               fill_type="solid")
                
                ws_findings.cell(row=row_idx, column=4, value=str(finding.get('file', ''))[:50])
                ws_findings.cell(row=row_idx, column=5, value=finding.get('line', ''))
                ws_findings.cell(row=row_idx, column=6, value=finding.get('cwe_id', ''))
                ws_findings.cell(row=row_idx, column=7, value=finding.get('cvss_score', ''))
                ws_findings.cell(row=row_idx, column=8, value=safe_round(finding.get('priority_score', 0), 1))
                
                # LLM1 Verdict (column 9)
                llm1_verdict = finding.get('llm1_verdict', 'N/A')
                llm1_cell = ws_findings.cell(row=row_idx, column=9, value=llm1_verdict)
                if llm1_verdict == 'YES':
                    llm1_cell.fill = green_fill
                elif llm1_verdict == 'NO':
                    llm1_cell.fill = red_fill
                
                # LLM2 Verdict (column 10)
                llm2_verdict = finding.get('llm2_verdict', 'N/A')
                llm2_cell = ws_findings.cell(row=row_idx, column=10, value=llm2_verdict)
                if llm2_verdict == 'YES':
                    llm2_cell.fill = green_fill
                elif llm2_verdict == 'NO':
                    llm2_cell.fill = red_fill
                
                # LLM Final (column 11)
                llm_final = finding.get('llm_final', 'N/A')
                final_cell = ws_findings.cell(row=row_idx, column=11, value=llm_final)
                if llm_final == 'YES':
                    final_cell.fill = green_fill
                    final_cell.font = Font(bold=True, color="FFFFFF")
                elif llm_final == 'NO':
                    final_cell.fill = red_fill
                    final_cell.font = Font(bold=True, color="FFFFFF")
                
                # CVE Candidate (column 12)
                cve_cell = ws_findings.cell(row=row_idx, column=12, 
                                            value='Yes' if finding.get('is_cve_candidate') else 'No')
                if finding.get('is_cve_candidate'):
                    cve_cell.fill = PatternFill(start_color="2ED573", end_color="2ED573", fill_type="solid")
                
                # Code Snippet (column 13)
                ws_findings.cell(row=row_idx, column=13, value=str(finding.get('code', ''))[:100])
            
            # Auto-adjust column widths
            for col in range(1, len(headers) + 1):
                ws_findings.column_dimensions[get_column_letter(col)].width = 15
            
            # CVE Candidates sheet
            cve_candidates = [f for f in findings if f.get('is_cve_candidate')]
            ws_cve = wb.create_sheet("CVE Candidates")
            
            for col, header in enumerate(headers, 1):
                cell = ws_cve.cell(row=1, column=col, value=header)
                cell.fill = PatternFill(start_color="2ED573", end_color="2ED573", fill_type="solid")
                cell.font = header_font
            
            for row_idx, finding in enumerate(cve_candidates, 2):
                ws_cve.cell(row=row_idx, column=1, value=finding.get('plugin', ''))
                ws_cve.cell(row=row_idx, column=2, value=finding.get('type', ''))
                ws_cve.cell(row=row_idx, column=3, value=finding.get('severity_category', ''))
                ws_cve.cell(row=row_idx, column=4, value=str(finding.get('file', ''))[:50])
                ws_cve.cell(row=row_idx, column=5, value=finding.get('line', ''))
                ws_cve.cell(row=row_idx, column=6, value=finding.get('cwe_id', ''))
                ws_cve.cell(row=row_idx, column=7, value=finding.get('cvss_score', ''))
                ws_cve.cell(row=row_idx, column=8, value=safe_round(finding.get('priority_score', 0), 1))
                
                # Add LLM verdicts to CVE sheet
                llm1_cell = ws_cve.cell(row=row_idx, column=9, value=finding.get('llm1_verdict', 'N/A'))
                if finding.get('llm1_verdict') == 'YES':
                    llm1_cell.fill = green_fill
                
                llm2_cell = ws_cve.cell(row=row_idx, column=10, value=finding.get('llm2_verdict', 'N/A'))
                if finding.get('llm2_verdict') == 'YES':
                    llm2_cell.fill = green_fill
                
                final_cell = ws_cve.cell(row=row_idx, column=11, value=finding.get('llm_final', 'YES'))
                final_cell.fill = green_fill
                final_cell.font = Font(bold=True, color="FFFFFF")
                
                ws_cve.cell(row=row_idx, column=12, value='Yes')
                ws_cve.cell(row=row_idx, column=13, value=str(finding.get('code', ''))[:100])
            
            # Save the workbook
            output_file = output_dir / 'vulnerability_report.xlsx'
            wb.save(output_file)
            
            logger.info(f"[Reporter] Excel report: {output_file}")
        
        except Exception as e:
            logger.error(f"[Reporter] Excel generation failed: {e}")
    
    def _generate_excel_with_rejected(self, findings: List[Dict[str, Any]], 
                                       rejected: List[Dict[str, Any]],
                                       output_dir: Path) -> None:
        """Generate Excel report with rejected vulnerabilities sheet"""
        
        if not EXCEL_AVAILABLE:
            logger.warning("[Reporter] Excel generation skipped - openpyxl not installed")
            return
        
        # First generate the main report
        self._generate_excel_internal(findings, output_dir)
        
        # Then add rejected sheet to it
        output_file = output_dir / 'vulnerability_report.xlsx'
        wb = openpyxl.load_workbook(output_file)
        
        # Create Rejected Vulnerabilities sheet
        ws_rejected = wb.create_sheet("Rejected Vulnerabilities")
        
        # Headers for rejected vulnerabilities
        rejected_headers = [
            'Plugin', 'Type', 'Severity', 'File', 'Line',
            'Rejection Stage', 'Stage 1 Verdict', 'Stage 1 Conf',
            'Stage 2 Verdict', 'Stage 2 Conf', 'Stage 3 Verdict', 'Stage 3 Conf',
            'Stage 4 Verdict', 'Stage 4 Conf', 'Rejection Reasoning'
        ]
        
        # Style headers
        header_fill = PatternFill(start_color="FF6B6B", end_color="FF6B6B", fill_type="solid")
        header_font = Font(bold=True, color="FFFFFF")
        
        for col, header in enumerate(rejected_headers, 1):
            cell = ws_rejected.cell(row=1, column=col, value=header)
            cell.fill = header_fill
            cell.font = header_font
            cell.alignment = Alignment(horizontal='center', wrap_text=True)
        
        # Stage rejection colors (gradient from yellow to red)
        stage_colors = {
            1: "FFD93D",  # Yellow - early rejection
            2: "FF9F3D",  # Orange
            3: "FF6B6B",  # Light red
            4: "C0392B"   # Dark red - late rejection
        }
        
        # Verdict colors
        yes_fill = PatternFill(start_color="2ED573", end_color="2ED573", fill_type="solid")
        no_fill = PatternFill(start_color="FF6B6B", end_color="FF6B6B", fill_type="solid")
        
        for row_idx, finding in enumerate(rejected, 2):
            ws_rejected.cell(row=row_idx, column=1, value=finding.get('plugin', finding.get('plugin_name', '')))
            ws_rejected.cell(row=row_idx, column=2, value=finding.get('type', ''))
            ws_rejected.cell(row=row_idx, column=3, value=finding.get('severity', ''))
            ws_rejected.cell(row=row_idx, column=4, value=str(finding.get('file', ''))[:40])
            ws_rejected.cell(row=row_idx, column=5, value=finding.get('line', ''))
            
            # Rejection Stage with color
            rejection_stage = finding.get('rejection_stage', 0)
            stage_cell = ws_rejected.cell(row=row_idx, column=6, value=f"Stage {rejection_stage}" if rejection_stage else "Unknown")
            if rejection_stage in stage_colors:
                stage_cell.fill = PatternFill(start_color=stage_colors[rejection_stage], 
                                              end_color=stage_colors[rejection_stage], 
                                              fill_type="solid")
            
            # Stage 1
            s1_verdict = finding.get('stage1_verdict', finding.get('stage1_final_verdict', 'N/A'))
            s1_cell = ws_rejected.cell(row=row_idx, column=7, value=s1_verdict)
            if s1_verdict == 'YES':
                s1_cell.fill = yes_fill
            elif s1_verdict == 'NO':
                s1_cell.fill = no_fill
            ws_rejected.cell(row=row_idx, column=8, value=finding.get('stage1_confidence', ''))
            
            # Stage 2
            s2_verdict = finding.get('stage2_verdict', finding.get('stage2_final_verdict', 'N/A'))
            s2_cell = ws_rejected.cell(row=row_idx, column=9, value=s2_verdict)
            if s2_verdict == 'YES':
                s2_cell.fill = yes_fill
            elif s2_verdict == 'NO':
                s2_cell.fill = no_fill
            ws_rejected.cell(row=row_idx, column=10, value=finding.get('stage2_confidence', ''))
            
            # Stage 3
            s3_verdict = finding.get('stage3_verdict', finding.get('stage3_final_verdict', 'N/A'))
            s3_cell = ws_rejected.cell(row=row_idx, column=11, value=s3_verdict)
            if s3_verdict == 'YES':
                s3_cell.fill = yes_fill
            elif s3_verdict == 'NO':
                s3_cell.fill = no_fill
            ws_rejected.cell(row=row_idx, column=12, value=finding.get('stage3_confidence', ''))
            
            # Stage 4
            s4_verdict = finding.get('stage4_verdict', finding.get('stage4_final_verdict', 'N/A'))
            s4_cell = ws_rejected.cell(row=row_idx, column=13, value=s4_verdict)
            if s4_verdict == 'YES':
                s4_cell.fill = yes_fill
            elif s4_verdict == 'NO':
                s4_cell.fill = no_fill
            ws_rejected.cell(row=row_idx, column=14, value=finding.get('stage4_confidence', ''))
            
            # Rejection reasoning (from the rejecting stage)
            reasoning = ''
            if rejection_stage:
                reasoning = finding.get(f'stage{rejection_stage}_reasoning', '')
            if not reasoning:
                reasoning = finding.get('llm_reasoning', finding.get('reasoning', ''))
            ws_rejected.cell(row=row_idx, column=15, value=str(reasoning)[:200] if reasoning else '')
        
        # Auto-adjust column widths
        col_widths = [15, 20, 10, 40, 8, 15, 12, 10, 12, 10, 12, 10, 12, 10, 50]
        for col, width in enumerate(col_widths, 1):
            ws_rejected.column_dimensions[get_column_letter(col)].width = width
        
        # Add Pipeline Summary sheet
        ws_pipeline = wb.create_sheet("Pipeline Summary")
        ws_pipeline['A1'] = "4-Stage Pipeline Analysis Summary"
        ws_pipeline['A1'].font = Font(bold=True, size=16)
        
        ws_pipeline['A3'] = "Stage"
        ws_pipeline['B3'] = "Findings In"
        ws_pipeline['C3'] = "Passed"
        ws_pipeline['D3'] = "Rejected"
        ws_pipeline['E3'] = "Rejection Rate"
        
        for col in range(1, 6):
            ws_pipeline.cell(row=3, column=col).font = Font(bold=True)
            ws_pipeline.cell(row=3, column=col).fill = PatternFill(start_color="00D9FF", end_color="00D9FF", fill_type="solid")
        
        # Calculate pipeline stats
        total_initial = len(findings) + len(rejected)
        stage_rejections = {1: 0, 2: 0, 3: 0, 4: 0}
        for r in rejected:
            stage = r.get('rejection_stage', 0)
            if stage in stage_rejections:
                stage_rejections[stage] += 1
        
        current_count = total_initial
        for stage in range(1, 5):
            row = stage + 3
            ws_pipeline.cell(row=row, column=1, value=f"Stage {stage}")
            ws_pipeline.cell(row=row, column=2, value=current_count)
            passed = current_count - stage_rejections[stage]
            ws_pipeline.cell(row=row, column=3, value=passed)
            ws_pipeline.cell(row=row, column=4, value=stage_rejections[stage])
            rate = (stage_rejections[stage] / current_count * 100) if current_count > 0 else 0
            ws_pipeline.cell(row=row, column=5, value=f"{rate:.1f}%")
            current_count = passed
        
        # Final row
        ws_pipeline.cell(row=8, column=1, value="FINAL")
        ws_pipeline.cell(row=8, column=1).font = Font(bold=True)
        ws_pipeline.cell(row=8, column=2, value=total_initial)
        ws_pipeline.cell(row=8, column=3, value=len(findings))
        ws_pipeline.cell(row=8, column=4, value=len(rejected))
        overall_rate = (len(rejected) / total_initial * 100) if total_initial > 0 else 0
        ws_pipeline.cell(row=8, column=5, value=f"{overall_rate:.1f}%")
        
        wb.save(output_file)
        logger.info(f"[Reporter] Added rejected vulnerabilities sheet to {output_file}")
    
    def _generate_high_priority_report(self, findings: List[Dict[str, Any]], 
                                        output_dir: Path) -> None:
        """Generate separate report for CRITICAL and HIGH findings"""
        
        high_priority = [f for f in findings 
                        if f.get('severity_category', f.get('severity')) in ['CRITICAL', 'HIGH']]
        
        if not high_priority:
            logger.info("[Reporter] No high-priority findings for separate report")
            return
        
        # Generate focused HTML for high priority
        html_content = f"""<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <title>HIGH PRIORITY - Immediate Action Required</title>
    <style>
        body {{
            font-family: 'Segoe UI', sans-serif;
            background: #1a1a2e;
            color: #fff;
            padding: 30px;
        }}
        h1 {{
            color: #ff4757;
            border-bottom: 3px solid #ff4757;
            padding-bottom: 10px;
        }}
        .alert {{
            background: linear-gradient(135deg, #ff4757 0%, #c0392b 100%);
            padding: 20px;
            border-radius: 10px;
            margin-bottom: 30px;
        }}
        .finding {{
            background: rgba(255, 71, 87, 0.1);
            border: 2px solid #ff4757;
            border-radius: 10px;
            padding: 20px;
            margin-bottom: 20px;
        }}
        .finding.high {{
            border-color: #ffa502;
            background: rgba(255, 165, 2, 0.1);
        }}
        .finding h3 {{ color: #ff4757; margin: 0 0 10px 0; }}
        .finding.high h3 {{ color: #ffa502; }}
        .meta {{ color: #888; font-size: 0.9em; }}
        .code {{
            background: #0d0d1a;
            padding: 15px;
            border-radius: 5px;
            font-family: monospace;
            overflow-x: auto;
            margin-top: 10px;
        }}
        .remediation {{
            background: rgba(46, 213, 115, 0.1);
            border-left: 4px solid #2ed573;
            padding: 15px;
            margin-top: 15px;
        }}
        .remediation h4 {{ color: #2ed573; margin: 0 0 10px 0; }}
    </style>
</head>
<body>
    <h1>⚠️ HIGH PRIORITY VULNERABILITIES</h1>
    <div class="alert">
        <strong>IMMEDIATE ACTION REQUIRED</strong><br>
        Found {len(high_priority)} critical/high severity vulnerabilities requiring immediate attention.
    </div>
"""
        
        for i, finding in enumerate(high_priority, 1):
            severity = finding.get('severity_category', finding.get('severity', 'HIGH'))
            sev_class = 'high' if severity == 'HIGH' else ''
            
            code_html = ''
            if finding.get('code'):
                code_html = f'<div class="code">{html.escape(str(finding["code"])[:400])}</div>'
            
            remediation_html = ''
            remediation = finding.get('remediation')
            if remediation:
                remediation_str = str(remediation)[:500]
                remediation_html = f'''
                <div class="remediation">
                    <h4>Recommended Fix:</h4>
                    <pre>{html.escape(remediation_str)}</pre>
                </div>'''
            
            # Dual-LLM verdict badges
            llm1_verdict = finding.get('llm1_verdict', 'N/A')
            llm2_verdict = finding.get('llm2_verdict', 'N/A')
            llm_final = finding.get('llm_final', 'N/A')
            
            llm_verdict_html = ''
            if llm1_verdict != 'N/A' or llm2_verdict != 'N/A':
                llm1_style = 'background: #2ed573;' if llm1_verdict == 'YES' else 'background: #ff4757;'
                llm2_style = 'background: #2ed573;' if llm2_verdict == 'YES' else 'background: #ff4757;'
                final_style = 'background: #2ed573; border: 2px solid #fff;' if llm_final == 'YES' else 'background: #ff4757; border: 2px solid #fff;'
                
                llm_verdict_html = f'''
                <div style="margin-top: 15px;">
                    <strong>LLM Analysis:</strong>
                    <div style="display: flex; gap: 10px; margin-top: 8px;">
                        <span style="{llm1_style} color: white; padding: 6px 12px; border-radius: 4px; font-weight: bold;">
                            LLM1: {llm1_verdict}
                        </span>
                        <span style="{llm2_style} color: white; padding: 6px 12px; border-radius: 4px; font-weight: bold;">
                            LLM2: {llm2_verdict}
                        </span>
                        <span style="{final_style} color: white; padding: 6px 12px; border-radius: 4px; font-weight: bold;">
                            FINAL: {llm_final}
                        </span>
                    </div>
                </div>'''
            
            html_content += f"""
    <div class="finding {sev_class}">
        <h3>#{i} {html.escape(str(finding.get('type', 'Unknown')))}</h3>
        <div class="meta">
            <strong>Plugin:</strong> {finding.get('plugin', 'Unknown')} |
            <strong>File:</strong> {str(finding.get('file', ''))[:60]} |
            <strong>Line:</strong> {finding.get('line', 'N/A')} |
            <strong>CWE:</strong> {finding.get('cwe_id', 'N/A')} |
            <strong>CVSS:</strong> {finding.get('cvss_score', 'N/A')}
        </div>
        {llm_verdict_html}
        {code_html}
        {remediation_html}
    </div>
"""
        
        html_content += f"""
    <footer style="margin-top: 40px; color: #666; text-align: center;">
        Generated by WPScanner | {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}
    </footer>
</body>
</html>"""
        
        output_file = output_dir / 'HIGH_PRIORITY_FINDINGS.html'
        output_file.write_text(html_content, encoding='utf-8')
        
        logger.info(f"[Reporter] High-priority report: {output_file}")
