#!/usr/bin/env python3
"""
Consolidate Wiki Documentation Generator

Reads all markdown files from the .qoder/repowiki/en/content directory
and consolidates them into a single comprehensive documentation file
following the project's wiki hierarchy.
"""

import os
import re
from pathlib import Path
from datetime import datetime


# Define the exact document structure matching the wiki hierarchy
DOCUMENT_STRUCTURE = [
    # (relative_path, display_title, heading_level)
    ("Getting Started.md", "Getting Started", 1),
    
    ("Architecture Overview/Architecture Overview.md", "Architecture Overview", 1),
    ("Architecture Overview/Pipeline Design and Orchestration.md", "Pipeline Design and Orchestration", 2),
    ("Architecture Overview/Component Relationships and Dependencies.md", "Component Relationships and Dependencies", 2),
    ("Architecture Overview/Integration Patterns and External Systems.md", "Integration Patterns and External Systems", 2),
    ("Architecture Overview/Data Flow and Processing Architecture.md", "Data Flow and Processing Architecture", 2),
    
    ("Configuration Management/Configuration Management.md", "Configuration Management", 1),
    ("Configuration Management/Configuration Overview.md", "Configuration Overview", 2),
    ("Configuration Management/Scan Configuration.md", "Scan Configuration", 2),
    ("Configuration Management/LLM Configuration.md", "LLM Configuration", 2),
    ("Configuration Management/Prioritization Configuration.md", "Prioritization Configuration", 2),
    ("Configuration Management/Exploit Generation Configuration.md", "Exploit Generation Configuration", 2),
    ("Configuration Management/Reporting Configuration.md", "Reporting Configuration", 2),
    ("Configuration Management/Configuration Validation.md", "Configuration Validation", 2),
    
    ("Core Pipeline Stages/Core Pipeline Stages.md", "Core Pipeline Stages", 1),
    ("Core Pipeline Stages/Stage 1_ Fast Pattern Matching/Stage 1_ Fast Pattern Matching.md", "Stage 1: Fast Pattern Matching", 2),
    ("Core Pipeline Stages/Stage 1_ Fast Pattern Matching/Ripgrep Pattern Matching Engine.md", "Ripgrep Pattern Matching Engine", 3),
    ("Core Pipeline Stages/Stage 1_ Fast Pattern Matching/Semgrep Static Analysis Integration.md", "Semgrep Static Analysis Integration", 3),
    ("Core Pipeline Stages/Stage 1_ Fast Pattern Matching/Parallel Processing and Performance Optimization.md", "Parallel Processing and Performance Optimization", 3),
    ("Core Pipeline Stages/Stage 2_ Intensive PHP Analysis/Stage 2_ Intensive PHP Analysis.md", "Stage 2: Intensive PHP Analysis", 2),
    ("Core Pipeline Stages/Stage 2_ Intensive PHP Analysis/PHP AST Analyzer.md", "PHP AST Analyzer", 3),
    ("Core Pipeline Stages/Stage 2_ Intensive PHP Analysis/Attack Surface Mapper.md", "Attack Surface Mapper", 3),
    ("Core Pipeline Stages/Stage 2_ Intensive PHP Analysis/Accuracy Improvement Modules/Accuracy Improvement Modules.md", "Accuracy Improvement Modules", 3),
    ("Core Pipeline Stages/Stage 2_ Intensive PHP Analysis/Accuracy Improvement Modules/Plugin Version Scanner.md", "Plugin Version Scanner", 4),
    ("Core Pipeline Stages/Stage 2_ Intensive PHP Analysis/Accuracy Improvement Modules/MultiLine Pattern Matcher.md", "MultiLine Pattern Matcher", 4),
    ("Core Pipeline Stages/Stage 2_ Intensive PHP Analysis/Accuracy Improvement Modules/API Endpoint Discovery.md", "API Endpoint Discovery", 4),
    ("Core Pipeline Stages/Stage 2_ Intensive PHP Analysis/Accuracy Improvement Modules/Second Order Vulnerability Detector.md", "Second Order Vulnerability Detector", 4),
    ("Core Pipeline Stages/Stage 2_ Intensive PHP Analysis/Accuracy Improvement Modules/Logic Flaw Detector.md", "Logic Flaw Detector", 4),
    ("Core Pipeline Stages/Stage 2_ Intensive PHP Analysis/Accuracy Improvement Modules/Cryptographic Weakness Detector.md", "Cryptographic Weakness Detector", 4),
    ("Core Pipeline Stages/Stage 2_ Intensive PHP Analysis/Accuracy Improvement Modules/Vulnerable Dependency Scanner.md", "Vulnerable Dependency Scanner", 4),
    ("Core Pipeline Stages/Stage 2_ Intensive PHP Analysis/Optional Scanners.md", "Optional Scanners", 3),
    ("Core Pipeline Stages/Stage 3_ Result Aggregation.md", "Stage 3: Result Aggregation", 2),
    ("Core Pipeline Stages/Stage 4_ LLM Verification/Stage 4_ LLM Verification.md", "Stage 4: LLM Verification", 2),
    ("Core Pipeline Stages/Stage 4_ LLM Verification/LLM Client Implementations.md", "LLM Client Implementations", 3),
    ("Core Pipeline Stages/Stage 4_ LLM Verification/Prompt Engineering System.md", "Prompt Engineering System", 3),
    ("Core Pipeline Stages/Stage 4_ LLM Verification/Response Parsing System.md", "Response Parsing System", 3),
    ("Core Pipeline Stages/Stage 4_ LLM Verification/4-Stage Ensemble Analyzer.md", "4-Stage Ensemble Analyzer", 3),
    ("Core Pipeline Stages/Stage 5_ Vulnerability Prioritization.md", "Stage 5: Vulnerability Prioritization", 2),
    ("Core Pipeline Stages/Stage 6_ Exploit Generation/Stage 6_ Exploit Generation.md", "Stage 6: Exploit Generation", 2),
    ("Core Pipeline Stages/Stage 6_ Exploit Generation/Traditional Exploit Generator.md", "Traditional Exploit Generator", 3),
    ("Core Pipeline Stages/Stage 6_ Exploit Generation/Smart PoC Generator.md", "Smart PoC Generator", 3),
    ("Core Pipeline Stages/Stage 6_ Exploit Generation/LLM-Powered Exploit Generation.md", "LLM-Powered Exploit Generation", 3),
    ("Core Pipeline Stages/Stage 6_ Exploit Generation/Webshell Templates and Payloads.md", "Webshell Templates and Payloads", 3),
    ("Core Pipeline Stages/Stage 6_ Exploit Generation/CVE Submission Templates.md", "CVE Submission Templates", 3),
    ("Core Pipeline Stages/Stage 7_ Reporting and Output.md", "Stage 7: Reporting and Output", 2),
    
    ("LLM and AI Integration/LLM and AI Integration.md", "LLM and AI Integration", 1),
    ("LLM and AI Integration/LLM Analyzer Architecture/LLM Analyzer Architecture.md", "LLM Analyzer Architecture", 2),
    ("LLM and AI Integration/LLM Analyzer Architecture/Stage Management System.md", "Stage Management System", 3),
    ("LLM and AI Integration/LLM Analyzer Architecture/Checkpoint and Resume System.md", "Checkpoint and Resume System (LLM)", 3),
    ("LLM and AI Integration/LLM Analyzer Architecture/Performance Optimization.md", "Performance Optimization", 3),
    ("LLM and AI Integration/LLM Analyzer Architecture/Legacy 2-Stage vs 4-Stage Transition.md", "Legacy 2-Stage vs 4-Stage Transition", 3),
    ("LLM and AI Integration/LLM Client Implementations.md", "LLM Client Implementations", 2),
    ("LLM and AI Integration/Prompt Engineering and Templates.md", "Prompt Engineering and Templates", 2),
    ("LLM and AI Integration/Response Parsing and Analysis.md", "Response Parsing and Analysis", 2),
    
    ("WordPress-Specific Tools/WordPress-Specific Tools.md", "WordPress-Specific Tools", 1),
    ("WordPress-Specific Tools/WPGarlic Fuzzer/WPGarlic Fuzzer.md", "WPGarlic Fuzzer", 2),
    ("WordPress-Specific Tools/WPGarlic Fuzzer/Fuzzer Architecture and Design.md", "Fuzzer Architecture and Design", 3),
    ("WordPress-Specific Tools/WPGarlic Fuzzer/Crash Detection and Analysis.md", "Crash Detection and Analysis", 3),
    ("WordPress-Specific Tools/WPGarlic Fuzzer/Payload Generation and Management.md", "Payload Generation and Management", 3),
    ("WordPress-Specific Tools/WPGarlic Fuzzer/Instrumentation and Test Environment.md", "Instrumentation and Test Environment", 3),
    ("WordPress-Specific Tools/WPGarlic Fuzzer/Blocklists and Filtering System.md", "Blocklists and Filtering System", 3),
    ("WordPress-Specific Tools/WPGarlic Fuzzer/Usage Examples and Practical Guides.md", "Usage Examples and Practical Guides", 3),
    ("WordPress-Specific Tools/Attack Surface Mapping.md", "Attack Surface Mapping", 2),
    ("WordPress-Specific Tools/Dynamic Analysis Integration.md", "Dynamic Analysis Integration", 2),
    
    ("Advanced Features/Advanced Features.md", "Advanced Features", 1),
    ("Advanced Features/Vulnerability Prioritization/Vulnerability Prioritization.md", "Vulnerability Prioritization", 2),
    ("Advanced Features/Vulnerability Prioritization/Scoring Algorithm.md", "Scoring Algorithm", 3),
    ("Advanced Features/Vulnerability Prioritization/CVE Candidate Identification.md", "CVE Candidate Identification", 3),
    ("Advanced Features/Vulnerability Prioritization/Severity Categorization.md", "Severity Categorization", 3),
    ("Advanced Features/Exploit Generation and PoC Creation/Exploit Generation and PoC Creation.md", "Exploit Generation and PoC Creation", 2),
    ("Advanced Features/Exploit Generation and PoC Creation/Static Exploit Templates.md", "Static Exploit Templates", 3),
    ("Advanced Features/Exploit Generation and PoC Creation/LLM-Powered Exploitation.md", "LLM-Powered Exploitation", 3),
    ("Advanced Features/Exploit Generation and PoC Creation/Smart PoC Generation Workflow.md", "Smart PoC Generation Workflow", 3),
    ("Advanced Features/Exploit Generation and PoC Creation/CVE Submission Templates.md", "CVE Submission Templates (Advanced)", 3),
    ("Advanced Features/CVE Candidate Management.md", "CVE Candidate Management", 2),
    ("Advanced Features/Multi-Format Reporting System/Multi-Format Reporting System.md", "Multi-Format Reporting System", 2),
    ("Advanced Features/Multi-Format Reporting System/Report Generation Formats.md", "Report Generation Formats", 3),
    ("Advanced Features/Multi-Format Reporting System/Console Output and Progress Tracking.md", "Console Output and Progress Tracking", 3),
    ("Advanced Features/Multi-Format Reporting System/Finding Aggregation and Deduplication.md", "Finding Aggregation and Deduplication", 3),
    ("Advanced Features/Multi-Format Reporting System/Report Configuration and Customization.md", "Report Configuration and Customization", 3),
    
    ("Infrastructure and Utilities/Infrastructure and Utilities.md", "Infrastructure and Utilities", 1),
    ("Infrastructure and Utilities/Resource Management.md", "Resource Management", 2),
    ("Infrastructure and Utilities/Ollama Integration and Model Management.md", "Ollama Integration and Model Management", 2),
    ("Infrastructure and Utilities/Metadata Extraction and Caching Systems.md", "Metadata Extraction and Caching Systems", 2),
    ("Infrastructure and Utilities/Database and Data Persistence.md", "Database and Data Persistence", 2),
    ("Infrastructure and Utilities/Logging and System Monitoring.md", "Logging and System Monitoring", 2),
    
    ("Checkpoint and Resume System.md", "Checkpoint and Resume System", 1),
    ("Testing and Quality Assurance.md", "Testing and Quality Assurance", 1),
    ("LLM Exploitation Guidelines.md", "LLM Exploitation Guidelines", 1),
    ("Schema and Data Validation.md", "Schema and Data Validation", 1),
]


def read_file_content(filepath: Path) -> str:
    """Read and return file content, stripping the cite block, original H1 heading, and per-page TOC."""
    try:
        content = filepath.read_text(encoding="utf-8")
    except Exception as e:
        return f"*Content could not be loaded: {e}*\n"

    # Remove the <cite>...</cite> block
    content = re.sub(r'<cite>.*?</cite>\s*', '', content, flags=re.DOTALL)

    # Remove the first H1 heading (we'll add our own)
    content = re.sub(r'^#\s+[^\n]+\n*', '', content, count=1)

    # Remove per-page Table of Contents sections (## Table of Contents followed by numbered list)
    content = re.sub(
        r'^##\s+Table of Contents\s*\n(?:\d+\.\s+\[.*?\]\(.*?\)\s*\n)*\s*',
        '', content, flags=re.MULTILINE
    )

    # Strip leading/trailing whitespace
    content = content.strip()

    return content


def adjust_headings(content: str, base_level: int) -> str:
    """
    Adjust markdown headings so that the content's ## (H2) maps to the section's
    heading level + 1. This ensures proper nesting within the master document.
    
    base_level is the heading level of the section title (1-based from the structure).
    The section title itself uses (base_level + 1) hashes in the output.
    Content headings (## = H2 in original) should become (base_level + 2) in output.
    """
    # The section title is rendered at (base_level + 1) hashes.
    # Content H2 should be one level deeper: (base_level + 2).
    # So extra = base_level  (since H2 has 2 hashes, and we want 2 + base_level = base_level + 2)
    extra = base_level

    def replace_heading(match):
        hashes = match.group(1)
        title = match.group(2)
        new_level = len(hashes) + extra
        # Cap at 6
        if new_level > 6:
            new_level = 6
        return '#' * new_level + ' ' + title

    return re.sub(r'^(#{1,6})\s+(.+)$', replace_heading, content, flags=re.MULTILINE)


def generate_toc(structure):
    """Generate a hierarchical table of contents."""
    lines = []
    section_counter = [0, 0, 0, 0, 0]  # up to 5 levels

    for _, title, level in structure:
        idx = level - 1
        section_counter[idx] += 1
        # Reset sub-levels
        for i in range(idx + 1, len(section_counter)):
            section_counter[i] = 0

        # Build section number
        nums = [str(section_counter[i]) for i in range(idx + 1) if section_counter[i] > 0]
        section_num = ".".join(nums)

        # Create anchor
        anchor = re.sub(r'[^a-z0-9\s-]', '', title.lower())
        anchor = re.sub(r'\s+', '-', anchor.strip())
        anchor = re.sub(r'-+', '-', anchor)

        indent = "  " * (level - 1)
        lines.append(f"{indent}- [{section_num} {title}](#{anchor})")

    return "\n".join(lines)


def build_document(content_dir: Path, output_path: Path):
    """Build the consolidated documentation file."""
    parts = []

    # Document header
    parts.append("# WPScannerNew — Comprehensive Technical Documentation")
    parts.append("")
    parts.append("> **WPScannerNew** — Multi-Stage WordPress Vulnerability Scanner with AI-Powered Verification")
    parts.append(">")
    parts.append(f"> *Generated: {datetime.now().strftime('%B %d, %Y')}*")
    parts.append(">")
    parts.append("> *This document consolidates the complete project wiki into a single reference.*")
    parts.append("")
    parts.append("---")
    parts.append("")

    # Table of Contents
    parts.append("## Table of Contents")
    parts.append("")
    toc = generate_toc(DOCUMENT_STRUCTURE)
    parts.append(toc)
    parts.append("")
    parts.append("---")
    parts.append("")

    # Process each section
    section_counter = [0, 0, 0, 0, 0]
    prev_level = 0

    for rel_path, title, level in DOCUMENT_STRUCTURE:
        filepath = content_dir / rel_path

        # Update section counter
        idx = level - 1
        section_counter[idx] += 1
        for i in range(idx + 1, len(section_counter)):
            section_counter[i] = 0

        nums = [str(section_counter[i]) for i in range(idx + 1) if section_counter[i] > 0]
        section_num = ".".join(nums)

        # Add section separator for top-level sections
        if level == 1 and prev_level > 0:
            parts.append("")
            parts.append("---")
            parts.append("")

        # Section heading
        heading_prefix = "#" * (level + 1)  # H1 sections become ##, H2 -> ###, etc.
        parts.append(f"{heading_prefix} {section_num} {title}")
        parts.append("")

        # Read and adjust content
        if filepath.exists():
            content = read_file_content(filepath)
            adjusted = adjust_headings(content, level)
            parts.append(adjusted)
        else:
            parts.append(f"*Section content not found: {rel_path}*")

        parts.append("")
        prev_level = level

    # Footer
    parts.append("---")
    parts.append("")
    parts.append("*End of WPScannerNew Comprehensive Technical Documentation*")
    parts.append("")

    # Write output
    output_text = "\n".join(parts)
    output_path.write_text(output_text, encoding="utf-8")

    print(f"Documentation generated successfully!")
    print(f"Output: {output_path}")
    print(f"Total size: {len(output_text):,} characters")
    print(f"Total lines: {output_text.count(chr(10)):,}")
    print(f"Sections processed: {len(DOCUMENT_STRUCTURE)}")


if __name__ == "__main__":
    # Resolve paths
    script_dir = Path(__file__).parent.parent  # WPScannerNew/
    project_root = script_dir.parent  # workspace root

    content_dir = project_root / ".qoder" / "repowiki" / "en" / "content"
    output_path = script_dir / "DOCUMENTATION_COMPLETE.md"

    if not content_dir.exists():
        print(f"ERROR: Content directory not found: {content_dir}")
        exit(1)

    build_document(content_dir, output_path)
