from __future__ import annotations

import ast
import datetime as dt
import textwrap
from pathlib import Path
from typing import Any, Dict, Iterable, List


SCRIPT_DIR = Path(__file__).resolve().parent
PROJECT_ROOT = SCRIPT_DIR.parent
REPO_ROOT = PROJECT_ROOT.parent
WIKI_ROOT = REPO_ROOT / ".qoder" / "repowiki" / "en" / "content"
OUTPUT_PATH = PROJECT_ROOT / "DOCUMENTATION.md"


MODULE_ORDER = [
    "main.py",
    "modules/stage1_scanners.py",
    "modules/semgrep_rules.py",
    "modules/vulnerability_patterns.py",
    "modules/stage2_scanners.py",
    "modules/php_ast_analyzer.py",
    "modules/attack_surface_mapper.py",
    "modules/accuracy_improvements.py",
    "modules/optional_scanners.py",
    "modules/aggregator.py",
    "modules/llm_analyzer_4stage.py",
    "modules/llm_analyzer.py",
    "llm/prompts.py",
    "llm/response_parser.py",
    "llm/ollama_client.py",
    "llm/anthropic_client.py",
    "modules/prioritizer.py",
    "modules/exploit_generator.py",
    "modules/smart_poc_generator.py",
    "modules/llm_exploit_generator.py",
    "modules/cve_generator.py",
    "modules/reporter.py",
    "modules/database.py",
    "modules/db_migrator.py",
    "modules/config_validator.py",
    "modules/metadata_extractor.py",
    "modules/resource_manager.py",
    "modules/ollama_manager.py",
    "modules/ollama_health_check.py",
    "modules/console_output.py",
    "modules/logger_utils.py",
    "modules/utils.py",
    "modules/utils_helpers.py",
    "wpgarlic/fuzz_object.py",
    "wpgarlic/fuzzer_container.py",
    "wpgarlic/filtering.py",
    "wpgarlic/crash_detector.py",
    "wpgarlic/nonces_storage.py",
    "wpgarlic/print_findings.py",
    "wpgarlic/dns_server/nonexistent_dns.py",
    "wpgarlic/docker_image/fuzz/utils.py",
]

MODULE_SUMMARIES: Dict[str, str] = {
    "main.py": "Owns startup, CLI parsing, configuration loading, checkpoint management, lazy component construction, and end-to-end stage orchestration.",
    "modules/stage1_scanners.py": "Implements the fast scanning tier that fans out plugin work, runs ripgrep and Semgrep, filters noisy hits, and returns normalized per-plugin result containers.",
    "modules/semgrep_rules.py": "Builds Semgrep rule packs for WordPress-specific vulnerability classes so Stage 1 can synthesize a local ruleset at runtime.",
    "modules/vulnerability_patterns.py": "Stores the regex pattern catalog that powers ripgrep matching and the filtered/noisy subsets used by the scanner.",
    "modules/stage2_scanners.py": "Coordinates deep plugin analysis by running PHP AST analysis, attack-surface mapping, detector heuristics, and optional external scanners in parallel.",
    "modules/php_ast_analyzer.py": "Provides PHP source heuristics for taint, type juggling, insecure deserialization, mass assignment, and race-condition style issues.",
    "modules/attack_surface_mapper.py": "Maps user-reachable WordPress entry points such as AJAX handlers, REST routes, shortcodes, admin pages, widgets, and blocks.",
    "modules/accuracy_improvements.py": "Packages specialized heuristic detectors used by Stage 2 for API exposure, second-order flaws, known vulnerable versions, dependencies, debug code, and privilege escalation.",
    "modules/optional_scanners.py": "Wraps Progpilot, WPGarlic, and RIPS integration so optional tooling can be added without breaking the core pipeline.",
    "modules/aggregator.py": "Normalizes schema differences across scanners, deduplicates findings, merges multi-tool detections, and computes initial confidence scores.",
    "modules/llm_analyzer_4stage.py": "Runs the sequential ensemble verification pipeline, manages per-stage caches and checkpoints, and gates findings into verified, rejected, or review-required buckets.",
    "modules/llm_analyzer.py": "Maintains the legacy two-model LLM verification flow used when the staged ensemble pipeline is disabled.",
    "llm/prompts.py": "Defines the model prompts used for deep analysis, quick filtering, exploit enhancement, executive summaries, and batch review.",
    "llm/response_parser.py": "Extracts, repairs, validates, and normalizes JSON returned by LLM providers so downstream stages can rely on structured results.",
    "llm/ollama_client.py": "Talks to a local Ollama server with bounded retries and model/runtime options tuned for large local models.",
    "llm/anthropic_client.py": "Wraps Anthropic Messages API access with concurrency control, retry logic, and helper routines for vulnerability verification.",
    "modules/prioritizer.py": "Assigns CVSS, severity categories, priority scores, and CVE-candidate flags using confidence, exploitability, file importance, and stage-depth signals.",
    "modules/exploit_generator.py": "Provides Stage 6 orchestration for exploit generation, CVE template export, and per-plugin grouping of eligible findings.",
    "modules/smart_poc_generator.py": "Generates exploit artifacts, manages LLM-only exploit generation mode, and writes comprehensive exploit packages to disk.",
    "modules/llm_exploit_generator.py": "Builds context-aware exploit and guide content with a two-stage LLM flow plus fallback context extraction heuristics.",
    "modules/cve_generator.py": "Produces CVE submission templates and consolidated candidate packages from prioritized findings and plugin metadata.",
    "modules/reporter.py": "Generates JSON, HTML, CSV, Excel, Markdown, and high-priority reports, plus optional AI executive summaries.",
    "modules/database.py": "Persists scans, findings, rejected findings, stage results, and statistics in SQLite with defensive migrations and batch inserts.",
    "modules/db_migrator.py": "Supports explicit schema migration workflows outside the main runtime path.",
    "modules/config_validator.py": "Validates user configuration, warns on questionable values, and prevents the pipeline from starting with structurally invalid settings.",
    "modules/metadata_extractor.py": "Extracts WordPress plugin headers and maintains a hash-based incremental-scan cache.",
    "modules/resource_manager.py": "Detects local CPU and RAM resources to recommend worker counts and Ollama environment settings.",
    "modules/ollama_manager.py": "Ensures Ollama is running with the environment expected by the LLM stages and can stop the managed process when needed.",
    "modules/ollama_health_check.py": "Performs health and model-availability checks for Ollama before or outside full pipeline execution.",
    "modules/console_output.py": "Formats banners, progress bars, summaries, and top-finding console output for interactive scan runs.",
    "modules/logger_utils.py": "Supplies decorators and helpers for timing, memory, exception, and function-call logging.",
    "modules/utils.py": "Maps vulnerability types to severity, CWE identifiers, remediation guidance, and CVSS vector hints.",
    "modules/utils_helpers.py": "Contains low-level normalization and safety helpers used by reporting and scoring paths.",
    "wpgarlic/fuzz_object.py": "Exposes the user-facing entry point for fuzzing a plugin or theme object in the WPGarlic subsystem.",
    "wpgarlic/fuzzer_container.py": "Controls the Dockerized WordPress fuzzing environment, plugin installation, endpoint invocation, and payload searching.",
    "wpgarlic/filtering.py": "Filters noisy intercepted calls and headers so WPGarlic reports emphasize potentially security-relevant behavior.",
    "wpgarlic/crash_detector.py": "Defines regex matchers that classify interesting crashes or signal-bearing output produced during fuzzing.",
    "wpgarlic/nonces_storage.py": "Collects valid nonces discovered during fuzzing and makes them reusable in later fuzzing passes.",
    "wpgarlic/print_findings.py": "Renders WPGarlic findings for human review with severity-oriented formatting.",
    "wpgarlic/dns_server/nonexistent_dns.py": "Implements a small DNS responder used by the fuzzing environment to observe DNS-based side effects.",
    "wpgarlic/docker_image/fuzz/utils.py": "Provides utility helpers used by the container-side fuzzing scripts to load blocklists and execute fuzz commands.",
}

CLASS_SUMMARIES: Dict[str, str] = {
    "ColoredFormatter": "Adds severity-dependent color formatting to console log records.",
    "CheckpointManager": "Persists, loads, validates, and clears pipeline checkpoints using atomic writes.",
    "VulnerabilityPipeline": "Owns the lifecycle of a full scan run, including initialization, tool checks, stage execution, checkpoint reuse, and final persistence/reporting.",
    "Stage1Scanner": "Runs lightweight scanners against each plugin and emits candidate findings with minimal latency.",
    "Stage2Scanner": "Runs deep heuristics and integrations against each plugin with nested parallelism and per-tool isolation.",
    "ResultAggregator": "Normalizes and deduplicates findings from multiple stages into a stable schema consumed by LLM analysis.",
    "AttackSurfaceMapper": "Identifies WordPress entry points and reachable interfaces from plugin code.",
    "ConfigValidator": "Checks that the loaded YAML configuration has the required sections and sane values.",
    "ConsolePrinter": "Formats human-readable summaries and progress displays for terminal sessions.",
    "CVETemplateGenerator": "Creates CVE-ready narrative templates from structured findings.",
    "ScanDatabase": "Stores runtime artifacts and historical analytics in a single SQLite database.",
    "DatabaseMigrator": "Applies ordered SQL migrations to evolve the SQLite schema.",
    "ExploitGenerator": "Filters eligible findings and delegates exploit generation to the PoC subsystem.",
    "LLMVulnerabilityAnalyzer": "Legacy verifier that uses two models for quick filtering and deeper review.",
    "Stage4LLMAnalyzer": "Configurable sequential verifier that chains multiple LLM stages with cache and checkpoint support.",
    "LLMExploitGenerator": "Two-stage LLM exploit content generator that extracts context, writes exploit code, and authors exploitation guides.",
    "PluginMetadataExtractor": "Parses plugin headers and main-file metadata from WordPress plugin source trees.",
    "IncrementalScanCache": "Hashes plugin contents and stores previous scan results to skip unchanged plugins.",
    "OllamaManager": "Ensures a local Ollama runtime is available for inference-heavy stages.",
    "ProgpilotScanner": "Invokes Progpilot and translates its output into WPScanner finding records.",
    "WPGarlicScanner": "Executes the external WPGarlic fuzzer and imports fuzz artifacts as findings.",
    "RIPSIntegration": "Generates manual scan instructions for the web-based RIPS tool.",
    "OptionalScannerManager": "Coordinates optional integrations while keeping absent tools non-fatal.",
    "PHPASTAnalyzer": "Runs PHP-centric code heuristics that complement regex and Semgrep detection.",
    "VulnerabilityPrioritizer": "Scores findings and determines severity categories and CVE candidacy.",
    "ReportGenerator": "Renders final report outputs in multiple formats and optionally enriches them with AI summary text.",
    "ResourceManager": "Computes concurrency and Ollama tuning values from detected system resources.",
    "ContextExtractor": "Infers exploit-relevant parameters such as action names, methods, nonces, and endpoint types from a finding.",
    "SmartPoCGenerator": "Creates exploit packages and enforces LLM-driven exploit generation behavior.",
    "AnthropicClient": "Handles authenticated, rate-limited Anthropic API requests and parses model responses.",
    "OllamaClient": "Handles local inference requests to Ollama with request retry logic.",
    "ObjectType": "Enumerates the fuzzable object types exposed by WPGarlic.",
    "FindingsPrinter": "Prints human-readable WPGarlic findings with optional colorization and trimming.",
    "Resolver": "Answers DNS queries within the fuzzing environment to surface DNS-based behavior during tests.",
}

PARAM_DOCS: Dict[str, str] = {
    "verbose": "Boolean flag that enables debug-level logging and more verbose troubleshooting output.",
    "log_dir": "Directory where log files should be created.",
    "checkpoint_dir": "Filesystem location used to store checkpoint artifacts for resumable execution.",
    "stage": "Human-readable stage identifier such as `stage1`, `aggregation`, or `llm`.",
    "stage_key": "LLM pipeline stage key such as `stage1`, `stage2`, or `stage3`.",
    "data": "Arbitrary stage payload that will be serialized or persisted.",
    "max_age_hours": "Age threshold in hours used when deciding whether a checkpoint should be treated as stale.",
    "config": "Merged runtime configuration dictionary loaded from `config.yaml` and CLI overrides.",
    "config_path": "Path to the configuration file that should be loaded.",
    "resume": "Whether the pipeline should reuse completed checkpoints instead of rerunning finished stages.",
    "config_overrides": "Deep-merged override values applied on top of the loaded configuration.",
    "start_stage": "Optional starting stage name used for partial pipeline execution.",
    "end_stage": "Optional ending stage name used for partial pipeline execution.",
    "config_val": "Worker-count configuration value, which may be an integer or an automatic-setting token.",
    "task_type": "Logical workload category used to choose appropriate concurrency settings.",
    "plugins": "List of plugin paths scheduled for processing.",
    "plugin_path": "Path to a plugin directory or plugin entry file currently under analysis.",
    "plugin": "Plugin slug or logical plugin name.",
    "plugin_name": "Normalized plugin name used for persistence or lookup.",
    "plugin_hash": "Stable hash representing the current plugin contents.",
    "plugins_scanned": "Count of plugins processed in a scan run.",
    "finding": "Single vulnerability finding record in normalized dictionary form.",
    "findings": "List of vulnerability finding dictionaries.",
    "false_positives": "List of findings rejected during verification.",
    "review_required": "List of findings that need manual review because verification was inconclusive or errored.",
    "output_dir": "Directory where generated artifacts should be written.",
    "metadata": "Context dictionary describing plugin metadata or exploit-generation state.",
    "metadata_map": "Mapping of plugin names to extracted metadata.",
    "finding_hash": "Stable identifier used to deduplicate or persist a finding.",
    "stage_name": "Human-readable pipeline stage label used for persistence or display.",
    "stage_number": "Numeric pipeline stage identifier.",
    "findings_count": "Number of findings produced by a given stage or operation.",
    "db_path": "Path to the SQLite database file.",
    "scan_id": "Primary-key identifier for a persisted scan run.",
    "stats": "Summary statistics dictionary collected during execution.",
    "result_id": "Primary-key identifier for a stored stage result entry.",
    "days": "Historical lookback window used for statistics queries.",
    "results": "Serialized or structured scan results associated with a plugin or stage.",
    "llm_config": "Configuration subset for LLM providers and staged pipeline settings.",
    "cache_key": "Deterministic cache identifier for persisted inference results.",
    "analysis": "Structured inference or parsing result to be cached or returned.",
    "prompt": "Prompt text sent to an LLM provider.",
    "system": "Optional system instruction supplied to a provider call.",
    "response": "Raw response text returned by a model or tool invocation.",
    "text": "Arbitrary input text being parsed, normalized, or inspected.",
    "json_str": "Candidate JSON string that may need sanitization or repair.",
    "parsed": "Parsed response dictionary awaiting normalization and validation.",
    "num_findings": "Expected number of findings represented in a batch response.",
    "file_path": "Path to a source file or artifact file.",
    "line_number": "1-based source-code line number associated with a finding.",
    "context_lines": "Number of surrounding lines to include when extracting code context.",
    "context": "Additional code or execution context supplied to analysis logic.",
    "full_function": "Extracted full function body surrounding a finding.",
    "client": "Initialized provider client used to execute a stage-specific request.",
    "provider": "External provider name such as `ollama` or `anthropic`.",
    "base_url": "Base URL for an HTTP-accessible external service.",
    "model": "Provider model identifier used for inference.",
    "api_key": "Authentication token for a remote provider. Prefer environment-based injection in production.",
    "timeout": "Maximum allowed duration for the operation in seconds.",
    "max_workers": "Maximum number of worker threads or concurrent tasks.",
    "tool_parallelism": "Number of Stage 2 tools that may run concurrently for a single plugin.",
    "tool_timeouts": "Per-tool timeout configuration map.",
    "cmd": "Process or container command represented as an argument list or string.",
    "batch": "Batch of work items, usually regex patterns or grouped findings.",
    "match": "Single scanner output line or regex match candidate.",
    "content": "Text content extracted from a source file for heuristic analysis.",
    "rules_dir": "Directory where Semgrep rule files are created.",
    "payload": "Structured or raw exploit payload content.",
    "payload_id": "Identifier selecting a WPGarlic payload family.",
    "object_name": "Name of a fuzzed object such as an action, page, route, or shortcode.",
    "slug": "WordPress plugin or theme slug.",
    "version": "Version string for a plugin, theme, or dependency.",
    "revision": "Explicit revision identifier used when installing a historical plugin version.",
    "ecosystem": "Dependency ecosystem identifier such as Composer or npm.",
    "package": "Dependency package name being checked for known issues.",
    "severity": "Severity string such as `LOW`, `MEDIUM`, `HIGH`, or `CRITICAL`.",
    "vuln_type": "Human-readable vulnerability type or rule label.",
    "label": "User-facing label for a log or metric entry.",
    "value": "Generic scalar value that will be normalized or transformed.",
    "dictionary": "Mapping subject for helper functions such as safe lookups.",
    "key": "Mapping key used for lookup or override application.",
    "default": "Fallback value used when the requested value is missing or invalid.",
    "numerator": "Top value in a division operation.",
    "denominator": "Bottom value in a division operation.",
    "decimals": "Number of decimal places requested in rounded output.",
    "replace_char": "Character used to replace unsupported values during Excel sanitization.",
    "url": "User- or configuration-supplied URL being validated or fetched.",
    "error": "Captured exception describing a failure that repair logic should account for.",
    "code": "Code snippet or generated code body being analyzed or emitted.",
    "base_exploit": "Previously generated exploit template supplied for enhancement.",
    "max_tokens": "Maximum token budget for an LLM response.",
    "temperature": "Sampling temperature for model generation.",
    "max_retries": "Maximum number of retry attempts before the operation fails permanently.",
    "base_delay": "Initial retry delay used by exponential backoff routines.",
    "top_findings": "Highest-priority verified findings used for report summaries.",
    "summary": "Aggregate report summary information.",
    "llm_analyzer": "Analyzer instance used for executive summary generation.",
    "resource_manager": "Resource-management helper used to size worker pools and Ollama settings.",
    "wpgarlic_path": "Filesystem path to a WPGarlic checkout or installation.",
    "rips_url": "Base URL for a RIPS deployment.",
    "in_admin_or_profile": "Boolean indicating whether fuzz output came from an admin or profile context.",
    "fuzzer_output_path": "Path to a WPGarlic result artifact.",
    "file_or_action": "Name of the endpoint, file, or action associated with a WPGarlic finding.",
    "outs": "List of interceptor outputs collected during fuzzing.",
    "with_color": "Boolean controlling ANSI colorized terminal output.",
    "min_active_installs": "Lower bound filter used when printing only widely deployed plugin findings.",
    "show_only_paths_containing": "Optional substring filter applied to printed finding paths.",
}


def iter_python_files() -> Iterable[Path]:
    for base in (PROJECT_ROOT / "modules", PROJECT_ROOT / "llm", PROJECT_ROOT / "wpgarlic"):
        for path in sorted(base.rglob("*.py")):
            parts = set(path.parts)
            if "__pycache__" in parts or "vendor" in parts or "test" in parts:
                continue
            yield path
    yield PROJECT_ROOT / "main.py"


def path_to_module_key(path: Path) -> str:
    return path.relative_to(PROJECT_ROOT).as_posix()


def safe_read(path: Path) -> str:
    return path.read_text(encoding="utf-8", errors="ignore")


def format_signature(node: ast.AST) -> str:
    if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
        args = ast.unparse(node.args)
        returns = f" -> {ast.unparse(node.returns)}" if node.returns else ""
        prefix = "async " if isinstance(node, ast.AsyncFunctionDef) else ""
        return f"{prefix}{node.name}({args}){returns}"
    return ""


def function_record(node: ast.AST, kind: str) -> Dict[str, Any]:
    assert isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
    args = []
    defaults = list(node.args.defaults)
    positional = list(node.args.posonlyargs) + list(node.args.args)
    default_offset = len(positional) - len(defaults)
    for index, arg in enumerate(positional):
        default = None
        if index >= default_offset and defaults:
            default = ast.unparse(defaults[index - default_offset])
        args.append(
            {
                "name": arg.arg,
                "annotation": ast.unparse(arg.annotation) if arg.annotation else None,
                "default": default,
            }
        )
    for arg in node.args.kwonlyargs:
        args.append(
            {
                "name": arg.arg,
                "annotation": ast.unparse(arg.annotation) if arg.annotation else None,
                "default": None,
            }
        )
    if node.args.vararg:
        args.append({"name": f"*{node.args.vararg.arg}", "annotation": None, "default": None})
    if node.args.kwarg:
        args.append({"name": f"**{node.args.kwarg.arg}", "annotation": None, "default": None})
    return {
        "name": node.name,
        "kind": kind,
        "signature": format_signature(node),
        "args": args,
        "private": node.name.startswith("_"),
    }


def load_api_index() -> List[Dict[str, Any]]:
    modules: List[Dict[str, Any]] = []
    all_paths = {path_to_module_key(path): path for path in iter_python_files()}
    ordered_keys = [key for key in MODULE_ORDER if key in all_paths]
    ordered_keys.extend(sorted(key for key in all_paths if key not in ordered_keys))

    for key in ordered_keys:
        path = all_paths[key]
        try:
            tree = ast.parse(safe_read(path))
        except SyntaxError:
            continue

        classes = []
        functions = []
        for node in tree.body:
            if isinstance(node, ast.ClassDef):
                methods = [
                    function_record(child, "method")
                    for child in node.body
                    if isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef))
                ]
                classes.append({"name": node.name, "methods": methods})
            elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                functions.append(function_record(node, "function"))

        modules.append(
            {
                "path": key,
                "summary": MODULE_SUMMARIES.get(key, "Runtime module in the WPScanner codebase."),
                "classes": classes,
                "functions": functions,
            }
        )
    return modules


def describe_param(name: str) -> str:
    clean = name.lstrip("*")
    if clean == "self":
        return "Instance reference used by the owning class."
    if clean in PARAM_DOCS:
        return PARAM_DOCS[clean]
    if clean.endswith("_path"):
        return "Filesystem path used by this operation."
    if clean.endswith("_dir"):
        return "Directory path used by this operation."
    if clean.endswith("_id"):
        return "Identifier used to correlate this record with other runtime state."
    if clean.startswith("is_") or clean.startswith("has_"):
        return "Boolean control flag describing an execution condition."
    if clean.startswith("max_"):
        return "Upper bound that constrains concurrency, size, or retries."
    if clean.startswith("num_"):
        return "Numeric tuning parameter that influences runtime behavior."
    return "Runtime argument used by this API surface."


def describe_callable(owner: str, callable_name: str, private: bool) -> str:
    name = callable_name.lstrip("_")
    if name.startswith("scan"):
        detail = "Runs a scan-oriented workflow and returns scanner output."
    elif name.startswith("generate"):
        detail = "Generates derived content or artifacts for the current workflow."
    elif name.startswith("save"):
        detail = "Persists structured data to disk or another backing store."
    elif name.startswith("load"):
        detail = "Loads previously persisted state back into memory."
    elif name.startswith("get"):
        detail = "Retrieves computed or stored information for downstream logic."
    elif name.startswith("check"):
        detail = "Performs a validation or health-check step and returns a status signal."
    elif name.startswith("validate"):
        detail = "Validates structure or behavior before dependent stages continue."
    elif name.startswith("analyze"):
        detail = "Performs detailed analysis and returns structured findings or judgments."
    elif name.startswith("merge"):
        detail = "Combines multiple inputs into a single normalized output."
    elif name.startswith("detect"):
        detail = "Searches for a specific vulnerability condition or heuristic signal."
    elif name.startswith("discover"):
        detail = "Discovers endpoints, routes, or other externally reachable surfaces."
    elif name.startswith("extract"):
        detail = "Extracts structured context from source data."
    elif name.startswith("print"):
        detail = "Formats and emits user-facing terminal output."
    elif name.startswith("prioritize"):
        detail = "Assigns ranking metadata used by downstream reporting and triage."
    elif name.startswith("complete"):
        detail = "Marks a previously started workflow as finished and records its summary."
    elif name.startswith("clear"):
        detail = "Removes cached or checkpointed state for a fresh execution path."
    elif name.startswith("ensure"):
        detail = "Guarantees an external dependency is available before continuing."
    elif name.startswith("upsert"):
        detail = "Creates or updates a record while preserving idempotent semantics."
    else:
        detail = "Helper routine that supports the surrounding workflow."
    if private:
        return f"Internal helper on `{owner}`. {detail}"
    return f"Public entry point on `{owner}`. {detail}"


def render_parameter_table(args: List[Dict[str, Any]]) -> str:
    rows = []
    for arg in args:
        if arg["name"] == "self":
            continue
        type_text = arg["annotation"] or "-"
        default = arg["default"] or "-"
        rows.append(f"| `{arg['name']}` | `{type_text}` | `{default}` | {describe_param(arg['name'])} |")
    if not rows:
        return ""
    return "\n".join(
        [
            "| Parameter | Type | Default | Description |",
            "| --- | --- | --- | --- |",
            *rows,
        ]
    )


def render_api_reference(modules: List[Dict[str, Any]]) -> str:
    lines = ["## Module and API Reference", ""]
    lines.append(
        "The sections below summarize the executable Python surfaces in the repository. "
        "Public methods are documented with parameter descriptions, while private helpers are grouped as internal support routines."
    )
    lines.append("")
    for module in modules:
        lines.append(f"### `{module['path']}`")
        lines.append(module["summary"])
        lines.append("")
        if module["classes"]:
            for cls in module["classes"]:
                lines.append(f"#### Class `{cls['name']}`")
                lines.append(CLASS_SUMMARIES.get(cls["name"], f"`{cls['name']}` is a runtime class used by `{module['path']}`."))
                lines.append("")
                public_methods = [m for m in cls["methods"] if not m["private"]]
                private_methods = [m for m in cls["methods"] if m["private"]]
                for method in public_methods:
                    lines.append(f"##### `{method['signature']}`")
                    lines.append(describe_callable(cls["name"], method["name"], False))
                    lines.append("")
                    param_table = render_parameter_table(method["args"])
                    if param_table:
                        lines.append(param_table)
                        lines.append("")
                if private_methods:
                    lines.append("##### Internal helpers")
                    for method in private_methods:
                        lines.append(f"- `{method['signature']}`: {describe_callable(cls['name'], method['name'], True)}")
                    lines.append("")
        if module["functions"]:
            lines.append("#### Module-level functions")
            for function in module["functions"]:
                lines.append(f"##### `{function['signature']}`")
                lines.append(describe_callable(module["path"], function["name"], function["private"]))
                lines.append("")
                param_table = render_parameter_table(function["args"])
                if param_table:
                    lines.append(param_table)
                    lines.append("")
        if not module["classes"] and not module["functions"]:
            lines.append("This file is script-oriented and does not expose top-level Python callables beyond imports and constants.")
            lines.append("")
    return "\n".join(lines).strip() + "\n"


def page_category(rel_path: Path) -> str:
    path_text = rel_path.as_posix().lower()
    if "getting started" in path_text:
        return "getting_started"
    if "checkpoint" in path_text:
        return "checkpoint"
    if "testing" in path_text:
        return "testing"
    if "schema" in path_text or "validation" in path_text or "configuration" in path_text:
        return "configuration"
    if "architecture overview" in path_text:
        return "architecture"
    if "stage 1" in path_text or "ripgrep" in path_text or "semgrep" in path_text:
        return "stage1"
    if "stage 2" in path_text or "php ast" in path_text or "attack surface" in path_text or "accuracy improvement" in path_text:
        return "stage2"
    if "stage 3" in path_text or "aggregation" in path_text or "deduplication" in path_text:
        return "aggregation"
    if "stage 4" in path_text or "llm" in path_text or "prompt engineering" in path_text or "response parsing" in path_text:
        return "llm"
    if "stage 5" in path_text or "prioritization" in path_text or "cve candidate" in path_text or "severity categorization" in path_text or "scoring algorithm" in path_text:
        return "prioritization"
    if "stage 6" in path_text or "exploit" in path_text or "poc" in path_text or "webshell" in path_text:
        return "exploit"
    if "stage 7" in path_text or "report" in path_text or "console output" in path_text:
        return "reporting"
    if "database" in path_text or "metadata" in path_text or "resource management" in path_text or "logging" in path_text or "ollama" in path_text or "infrastructure" in path_text:
        return "infrastructure"
    if "wordpress-specific tools" in path_text or "wpgarlic" in path_text or "dynamic analysis" in path_text:
        return "wordpress_tools"
    if "llm exploitation guidelines" in path_text:
        return "guidelines"
    return "general"


def page_symbols(rel_path: Path) -> List[str]:
    title = rel_path.stem
    text = rel_path.as_posix()
    mapping = {
        "Getting Started": ["main.py", "config.yaml", "requirements.txt", "setup.ps1", "start_scan.sh", "start_scan.bat"],
        "Architecture Overview": ["main.py", "modules/stage1_scanners.py", "modules/stage2_scanners.py", "modules/aggregator.py", "modules/llm_analyzer_4stage.py", "modules/reporter.py"],
        "Pipeline Design and Orchestration": ["main.py::VulnerabilityPipeline", "main.py::CheckpointManager"],
        "Component Relationships and Dependencies": ["main.py", "modules", "llm", "wpgarlic"],
        "Data Flow and Processing Architecture": ["main.py::VulnerabilityPipeline", "modules/aggregator.py::ResultAggregator", "modules/prioritizer.py::VulnerabilityPrioritizer"],
        "Stage 1: Fast Pattern Matching": ["modules/stage1_scanners.py::Stage1Scanner", "modules/semgrep_rules.py", "modules/vulnerability_patterns.py"],
        "Ripgrep Pattern Matching Engine": ["modules/stage1_scanners.py::Stage1Scanner.scan_ripgrep", "modules/stage1_scanners.py::Stage1Scanner._run_ripgrep_batch"],
        "Semgrep Static Analysis Integration": ["modules/stage1_scanners.py::Stage1Scanner.scan_semgrep", "modules/semgrep_rules.py::generate_semgrep_rules"],
        "Parallel Processing and Performance Optimization": ["modules/stage1_scanners.py::Stage1Scanner.scan_all", "modules/resource_manager.py::ResourceManager"],
        "Stage 2: Intensive PHP Analysis": ["modules/stage2_scanners.py::Stage2Scanner", "modules/php_ast_analyzer.py::PHPASTAnalyzer", "modules/attack_surface_mapper.py::AttackSurfaceMapper"],
        "PHP AST Analyzer": ["modules/php_ast_analyzer.py::PHPASTAnalyzer"],
        "Attack Surface Mapper": ["modules/attack_surface_mapper.py::AttackSurfaceMapper"],
        "Attack Surface Mapping": ["modules/attack_surface_mapper.py::AttackSurfaceMapper"],
        "Optional Scanners": ["modules/optional_scanners.py::OptionalScannerManager", "modules/optional_scanners.py::ProgpilotScanner", "modules/optional_scanners.py::WPGarlicScanner"],
        "Accuracy Improvement Modules": ["modules/accuracy_improvements.py"],
        "API Endpoint Discovery": ["modules/accuracy_improvements.py::APIEndpointDiscovery"],
        "Cryptographic Weakness Detector": ["modules/accuracy_improvements.py::CryptographicWeaknessDetector"],
        "Logic Flaw Detector": ["modules/accuracy_improvements.py::LogicFlawDetector"],
        "MultiLine Pattern Matcher": ["modules/accuracy_improvements.py::MultiLinePatternMatcher"],
        "Plugin Version Scanner": ["modules/accuracy_improvements.py::PluginVersionScanner"],
        "Second Order Vulnerability Detector": ["modules/accuracy_improvements.py::SecondOrderVulnerabilityDetector"],
        "Vulnerable Dependency Scanner": ["modules/accuracy_improvements.py::VulnerableDependencyScanner"],
        "Stage 3: Result Aggregation": ["modules/aggregator.py::ResultAggregator"],
        "Finding Aggregation and Deduplication": ["modules/aggregator.py::ResultAggregator"],
        "Stage 4: LLM Verification": ["modules/llm_analyzer_4stage.py::Stage4LLMAnalyzer", "llm/response_parser.py", "llm/prompts.py"],
        "4-Stage Ensemble Analyzer": ["modules/llm_analyzer_4stage.py::Stage4LLMAnalyzer"],
        "LLM Analyzer Architecture": ["modules/llm_analyzer_4stage.py::Stage4LLMAnalyzer", "modules/llm_analyzer.py::LLMVulnerabilityAnalyzer"],
        "LLM Client Implementations": ["llm/ollama_client.py::OllamaClient", "llm/anthropic_client.py::AnthropicClient"],
        "Prompt Engineering System": ["llm/prompts.py"],
        "Prompt Engineering and Templates": ["llm/prompts.py"],
        "Response Parsing System": ["llm/response_parser.py"],
        "Response Parsing and Analysis": ["llm/response_parser.py"],
        "Stage Management System": ["modules/llm_analyzer_4stage.py::Stage4LLMAnalyzer.save_stage_checkpoint", "modules/llm_analyzer_4stage.py::Stage4LLMAnalyzer.load_stage_checkpoint"],
        "Legacy 2-Stage vs 4-Stage Transition": ["modules/llm_analyzer.py::LLMVulnerabilityAnalyzer", "modules/llm_analyzer_4stage.py::Stage4LLMAnalyzer"],
        "Performance Optimization": ["modules/llm_analyzer_4stage.py::Stage4LLMAnalyzer", "modules/resource_manager.py::ResourceManager"],
        "Stage 5: Vulnerability Prioritization": ["modules/prioritizer.py::VulnerabilityPrioritizer"],
        "Vulnerability Prioritization": ["modules/prioritizer.py::VulnerabilityPrioritizer"],
        "CVE Candidate Identification": ["modules/prioritizer.py::VulnerabilityPrioritizer", "modules/cve_generator.py::CVETemplateGenerator"],
        "Scoring Algorithm": ["modules/prioritizer.py::VulnerabilityPrioritizer._calculate_priority_score"],
        "Severity Categorization": ["modules/prioritizer.py::VulnerabilityPrioritizer._categorize_severity"],
        "Stage 6: Exploit Generation": ["modules/exploit_generator.py::ExploitGenerator", "modules/smart_poc_generator.py::SmartPoCGenerator", "modules/llm_exploit_generator.py::LLMExploitGenerator"],
        "Smart PoC Generator": ["modules/smart_poc_generator.py::SmartPoCGenerator", "modules/smart_poc_generator.py::ContextExtractor"],
        "LLM-Powered Exploit Generation": ["modules/llm_exploit_generator.py::LLMExploitGenerator"],
        "LLM-Powered Exploitation": ["modules/llm_exploit_generator.py::LLMExploitGenerator"],
        "Traditional Exploit Generator": ["modules/smart_poc_generator.py::SmartPoCGenerator"],
        "Webshell Templates and Payloads": ["templates/webshell.php", "modules/smart_poc_generator.py::SmartPoCGenerator"],
        "CVE Submission Templates": ["modules/cve_generator.py::CVETemplateGenerator", "modules/exploit_generator.py::ExploitGenerator.generate_cve_submission_template"],
        "Stage 7: Reporting and Output": ["modules/reporter.py::ReportGenerator", "modules/console_output.py::ConsolePrinter"],
        "Multi-Format Reporting System": ["modules/reporter.py::ReportGenerator"],
        "Report Generation Formats": ["modules/reporter.py::ReportGenerator"],
        "Report Configuration and Customization": ["modules/reporter.py::ReportGenerator", "config.yaml"],
        "Console Output and Progress Tracking": ["modules/console_output.py::ConsolePrinter"],
        "Configuration Management": ["config.yaml", "modules/config_validator.py::ConfigValidator", "main.py::VulnerabilityPipeline._apply_overrides"],
        "Configuration Overview": ["config.yaml", "modules/config_validator.py::ConfigValidator"],
        "Scan Configuration": ["config.yaml", "main.py::VulnerabilityPipeline", "modules/stage1_scanners.py::Stage1Scanner", "modules/stage2_scanners.py::Stage2Scanner"],
        "LLM Configuration": ["config.yaml", "modules/llm_analyzer_4stage.py::Stage4LLMAnalyzer", "llm/ollama_client.py::OllamaClient", "llm/anthropic_client.py::AnthropicClient"],
        "Prioritization Configuration": ["config.yaml", "modules/prioritizer.py::VulnerabilityPrioritizer"],
        "Exploit Generation Configuration": ["config.yaml", "modules/exploit_generator.py::ExploitGenerator", "modules/smart_poc_generator.py::SmartPoCGenerator"],
        "Reporting Configuration": ["config.yaml", "modules/reporter.py::ReportGenerator"],
        "Configuration Validation": ["modules/config_validator.py::ConfigValidator"],
        "Database and Data Persistence": ["modules/database.py::ScanDatabase", "modules/db_migrator.py::DatabaseMigrator"],
        "Infrastructure and Utilities": ["modules/database.py", "modules/metadata_extractor.py", "modules/resource_manager.py", "modules/console_output.py"],
        "Logging and System Monitoring": ["main.py::setup_logging", "modules/logger_utils.py", "modules/console_output.py::ConsolePrinter"],
        "Metadata Extraction and Caching Systems": ["modules/metadata_extractor.py::PluginMetadataExtractor", "modules/metadata_extractor.py::IncrementalScanCache"],
        "Ollama Integration and Model Management": ["llm/ollama_client.py::OllamaClient", "modules/ollama_manager.py::OllamaManager", "modules/ollama_health_check.py"],
        "Resource Management": ["modules/resource_manager.py::ResourceManager"],
        "Checkpoint and Resume System": ["main.py::CheckpointManager", "modules/llm_analyzer_4stage.py::Stage4LLMAnalyzer.save_stage_checkpoint"],
        "Schema and Data Validation": ["modules/config_validator.py::ConfigValidator", "llm/response_parser.py", "modules/database.py::ScanDatabase"],
        "Testing and Quality Assurance": ["wpgarlic/test", "modules/config_validator.py::ConfigValidator", "llm/response_parser.py"],
        "WordPress-Specific Tools": ["modules/attack_surface_mapper.py::AttackSurfaceMapper", "modules/optional_scanners.py::WPGarlicScanner", "wpgarlic"],
        "Dynamic Analysis Integration": ["modules/optional_scanners.py::WPGarlicScanner", "wpgarlic/fuzzer_container.py"],
        "WPGarlic Fuzzer": ["wpgarlic/fuzz_object.py", "wpgarlic/fuzzer_container.py", "wpgarlic/filtering.py", "wpgarlic/crash_detector.py"],
        "Fuzzer Architecture and Design": ["wpgarlic/fuzzer_container.py", "wpgarlic/fuzz_object.py"],
        "Instrumentation and Test Environment": ["wpgarlic/docker-compose.yml", "wpgarlic/docker_image/Dockerfile", "wpgarlic/fuzzer_container.py::reinitialize_containers"],
        "Payload Generation and Management": ["wpgarlic/docker_image/magic_payloads.php", "wpgarlic/docker_image/fuzz/config.py", "wpgarlic/fuzzer_container.py"],
        "Crash Detection and Analysis": ["wpgarlic/crash_detector.py", "wpgarlic/print_findings.py"],
        "Blocklists and Filtering System": ["wpgarlic/filtering.py", "wpgarlic/docker_image/blocklists", "wpgarlic/docker_image/fuzz/utils.py::load_blocklists"],
        "Usage Examples and Practical Guides": ["main.py", "wpgarlic/README.md"],
        "LLM Exploitation Guidelines": ["modules/llm_exploit_generator.py::LLMExploitGenerator", "modules/smart_poc_generator.py::SmartPoCGenerator"],
    }
    if title in mapping:
        return mapping[title]
    if text.startswith("Architecture Overview/"):
        return ["main.py", "modules", "llm", "wpgarlic"]
    if text.startswith("Core Pipeline Stages/Stage 1_"):
        return ["modules/stage1_scanners.py", "modules/semgrep_rules.py", "modules/vulnerability_patterns.py"]
    if text.startswith("Core Pipeline Stages/Stage 2_"):
        return ["modules/stage2_scanners.py", "modules/php_ast_analyzer.py", "modules/attack_surface_mapper.py", "modules/accuracy_improvements.py"]
    if text.startswith("Core Pipeline Stages/Stage 4_") or text.startswith("LLM and AI Integration/"):
        return ["modules/llm_analyzer_4stage.py", "llm/prompts.py", "llm/response_parser.py", "llm/ollama_client.py", "llm/anthropic_client.py"]
    if text.startswith("Core Pipeline Stages/Stage 6_") or text.startswith("Advanced Features/Exploit"):
        return ["modules/exploit_generator.py", "modules/smart_poc_generator.py", "modules/llm_exploit_generator.py", "modules/cve_generator.py"]
    return []


def page_notes(rel_path: Path) -> List[str]:
    category = page_category(rel_path)
    notes = {
        "getting_started": [
            "Startup is orchestrated in `main.py`, which loads `config.yaml`, validates configuration, applies CLI overrides, and lazily constructs stage components only when a stage is reached.",
            "The effective runtime root for scanning is this `WPScannerNew/` directory; the generated wiki lives outside the project root and is treated as source material rather than executable state.",
            "Operationally important prerequisites are a readable plugin directory, writable `output/`, `checkpoints/`, and `logs/` directories, and whichever external tools are enabled in configuration.",
            "Quick-start modes are implemented as configuration overrides rather than separate code paths, so `--quick`, `--no-llm`, `--single`, and `--start-stage/--end-stage` all converge on the same orchestrator.",
        ],
        "architecture": [
            "The dominant design decision is a staged pipeline: cheap broad scans first, expensive heuristics second, normalization third, probabilistic verification fourth, prioritization fifth, exploit/report generation last.",
            "The orchestrator uses lazy properties for stage components, which keeps startup cheap and prevents optional integrations from failing the whole process before they are actually needed.",
            "State handoff between stages happens through normalized Python dictionaries and checkpoint files, not through tightly coupled in-memory object graphs. That keeps resume, export, and persistence logic straightforward.",
            "Architecturally, external tools are isolated behind narrow adapters (`Stage1Scanner`, `OptionalScannerManager`, provider clients), which limits blast radius when a dependency is absent or misbehaving.",
        ],
        "stage1": [
            "Implementation centers on `modules/stage1_scanners.py`, where plugin-level work is parallelized with `ThreadPoolExecutor` and tool invocations are guarded by availability checks and per-plugin timeouts.",
            "Data flow is line-oriented: ripgrep emits raw matches, the scanner filters noise, identifies all matching vulnerability patterns per line, and converts those into finding dictionaries with severity and confidence metadata.",
            "Semgrep integration is intentionally local and reproducible: rules are generated or reused from disk, then executed as a CLI or Python-module fallback depending on what is installed on the system.",
            "Important edge cases handled here include missing scanner binaries, plugin-level timeouts, duplicate ripgrep execution avoidance, skipped test/vendor paths, and safe fallback stubs so later stages still receive complete plugin counts.",
        ],
        "stage2": [
            "Stage 2 is plugin-parallel and tool-parallel at the same time: `Stage2Scanner.scan_all()` fans out by plugin, while `_scan_plugin()` concurrently runs deep heuristics and optional integrations inside each plugin worker.",
            "Unlike Stage 1, several Stage 2 analyzers return non-finding metadata first. Attack-surface mapping, for example, inventories endpoints and then converts high-risk entries into finding records.",
            "The code is defensive around partial failure: each tool is timed, logged, and isolated so a single detector or external scanner can fail without discarding the rest of the plugin's findings.",
            "Heuristic modules intentionally prefer recall over final precision. They surface candidate evidence and rely on aggregation plus LLM verification to suppress false positives later in the pipeline.",
        ],
        "aggregation": [
            "Aggregation is the schema boundary between raw scanner output and higher-trust downstream analysis. `ResultAggregator` normalizes inconsistent fields, infers severity when needed, and preserves both labeled and numeric confidence.",
            "Deduplication is hash-based and includes code/description context to reduce accidental collisions when distinct vulnerabilities occur at the same file and line.",
            "Multi-tool agreement is preserved as first-class metadata (`tools_found`, `multi_tool_detection`) because later prioritization treats corroborated findings as materially more trustworthy.",
            "If upstream stages return no data, aggregation warns instead of crashing. That behavior is important for resume, disabled-stage, and tool-missing scenarios.",
        ],
        "llm": [
            "The modern verification path is `Stage4LLMAnalyzer`, which reads stage definitions from `config.yaml` and constructs one provider client per stage to avoid model-routing races across concurrent requests.",
            "Each candidate finding is expanded with surrounding code context and a containing-function extract before prompting. This is a deliberate design choice to reduce false positives caused by missing guards outside the raw snippet.",
            "Response handling is hardened in `llm/response_parser.py`: JSON is extracted, sanitized, repaired, validated, and normalized because malformed model output is treated as an expected operational condition, not an exceptional one.",
            "Verification is resumable at two levels: whole-stage checkpoints under `checkpoints/` and stage-local inference checkpoints under `llm_cache/`. Review-required buckets preserve inconclusive results rather than silently dropping them.",
        ],
        "prioritization": [
            "Prioritization is more than sorting by severity. `VulnerabilityPrioritizer` blends LLM confidence, CVSS, multi-tool corroboration, file importance, exploitability, and stage-depth agreement into a single score.",
            "The scoring model explicitly rewards consensus across multiple LLM stages and public attack surfaces. That makes externally reachable, repeatedly corroborated issues rise to the top even when raw scanner confidence is noisy.",
            "CVE candidacy is computed after severity and score normalization so the flag reflects the final, post-verification view of a finding rather than the raw scanner output.",
            "Edge cases include missing numeric confidence, absent CVSS, and legacy two-stage verdict fields. The prioritizer contains compatibility logic for all of those cases.",
        ],
        "exploit": [
            "Exploit generation is gated by finding severity and configuration. `ExploitGenerator` groups findings per plugin, then delegates to `SmartPoCGenerator`, which can produce full exploit packages with code, context JSON, payloads, and guides.",
            "The LLM exploit path is deliberately contextual: `LLMExploitGenerator` first extracts exploit parameters and reachable endpoints, then generates exploit code and narrative guidance from that context.",
            "The code treats model unavailability, timeouts, and empty generations as operationally normal. Retries, circuit-breaker behavior, and context fallback heuristics are all present to keep the pipeline moving.",
            "Because generated exploit artifacts can be sensitive, the intended workflow is review-driven. The codebase generates research material, but human validation remains necessary before disclosure or real-world testing.",
        ],
        "reporting": [
            "Reporting consumes prioritized findings plus rejected/review-required buckets and writes multiple output formats from the same enriched finding schema.",
            "The HTML report is effectively a dashboard generator embedded in Python: it creates summary cards, charts, filtered vulnerability cards, and optional AI executive summary content.",
            "Excel support is optional and loaded defensively. If `openpyxl` is missing, the rest of report generation continues without treating spreadsheet export as fatal.",
            "Report generation intentionally happens after database persistence so the canonical record of the scan survives even if a later format-specific renderer fails.",
        ],
        "configuration": [
            "Configuration is merged from disk plus CLI overrides and validated before scanning starts. That fail-fast behavior prevents expensive scans from running with invalid worker counts, impossible thresholds, or malformed stage definitions.",
            "The code uses a deep-merge override strategy in `VulnerabilityPipeline._apply_overrides()`, which lets narrow runtime flags change nested settings without replacing entire config sections.",
            "Several settings have operational implications that go beyond their names: `num_parallel` reflects local model concurrency, stage timeouts drive provider patience, and output/checkpoint directories are write-tested during startup.",
            "Best practice for secrets is to prefer environment variables for provider API keys. The code already supports `ANTHROPIC_API_KEY` fallback and should be treated that way in operational deployments.",
        ],
        "infrastructure": [
            "Infrastructure modules provide persistence, metadata caching, logging, resource sizing, and provider-process management so the scanning stages can remain narrowly focused on analysis.",
            "SQLite is the primary persistence boundary. The schema tracks scans, plugins, findings, rejected findings, stage results, exploits, and aggregate statistics, which makes the system both resumable and auditable.",
            "Resource management is advisory rather than mandatory: worker counts and Ollama settings are calculated from local hardware, but explicit configuration still wins when the operator wants deterministic tuning.",
            "Logging is multi-channel and intentionally redundant. Console, detailed file, error-only, and performance logs let long scans be audited after the fact.",
        ],
        "wordpress_tools": [
            "WordPress-specific analysis is split between static entry-point mapping and dynamic fuzzing. Static mapping identifies routes and hooks directly from source, while WPGarlic exercises them inside a controlled WordPress installation.",
            "The repository treats WPGarlic as a research subsystem rather than a guaranteed signal source. Its output is explicitly noisy, and the intended workflow is to pair fuzz artifacts with manual source review or later pipeline stages.",
            "Dynamic-analysis integration points are narrow on purpose: optional wrappers launch the tool, read its artifacts, and convert them into normalized findings without making the core scan depend on Docker.",
            "Operational dependencies here are heavier than the rest of the codebase: Docker, WordPress images, WP-CLI, patched PHP behavior, blocklists, and test fixtures all matter to reliable fuzzing output.",
        ],
        "checkpoint": [
            "Checkpointing is built around atomic temp-file writes followed by replacement, which minimizes corruption risk if the process crashes or is interrupted.",
            "The runtime distinguishes between stale checkpoints, corrupted checkpoints, and absent checkpoints. Stale checkpoints warn, corrupted checkpoints are ignored, and absent checkpoints simply cause the stage to run.",
            "There are two checkpoint scopes in play: pipeline checkpoints in `checkpoints/` and LLM-stage checkpoints in `llm_cache/`. Both matter when documenting resume behavior.",
            "Skipping directly to a later stage is only allowed when the required earlier checkpoint exists, which protects the pipeline from operating on incomplete upstream state.",
        ],
        "testing": [
            "Testing in this repository is a mix of validation-by-design, parser hardening, and the dedicated WPGarlic test suite. There is no single monolithic test harness covering every pipeline stage end-to-end.",
            "The most probabilistic tests belong to WPGarlic, where randomized payload selection and fuzzing behavior can make exact reproducibility difficult across runs.",
            "Several runtime safeguards effectively act as built-in verification: config validation, checkpoint self-validation, response-parser repair paths, and database migration guards all reduce classes of silent failure.",
            "For maintainers, the safest testing strategy is layered: unit-test deterministic helpers, integration-test scanner adapters, then use selective plugin fixtures for stage-to-stage sanity checks.",
        ],
        "guidelines": [
            "LLM-assisted exploitation features are designed as analyst aids, not substitutes for verification. The broader codebase repeatedly preserves review-required states instead of forcing a binary decision.",
            "Prompting and response parsing are structured around least-trust assumptions: provider responses may be malformed, incomplete, or overconfident, so every output is normalized before reuse.",
            "Any exploit or disclosure workflow should be treated as human-in-the-loop. The repository can generate guidance and PoC scaffolding, but it does not establish responsible-disclosure context on its own.",
            "From a code-pattern perspective, the safest usage is to combine LLM output with the static source references, database persistence, and checkpoint trails produced by the rest of the pipeline.",
        ],
        "general": [
            "This page fits into the same staged architecture described in `main.py`: configuration drives execution, findings are normalized between stages, and optional integrations are isolated behind thin adapters.",
            "For maintainers, the most useful cross-reference points are the orchestrator in `main.py`, the module-specific implementation named below, and the preserved original wiki page that follows this note block.",
            "Operationally, most runtime failures in this area will surface as either missing-tool conditions, malformed intermediate data, or optional-integrations being unavailable. The code generally warns and degrades before it hard-fails.",
            "When extending this part of the system, follow the project's existing patterns: normalize outputs to finding dictionaries, prefer checkpoint-safe writes, and keep external-tool assumptions localized.",
        ],
    }
    return notes.get(category, notes["general"])


def shift_headings(text: str, levels: int = 2) -> str:
    shifted = []
    for line in text.splitlines():
        if line.startswith("#"):
            hashes, rest = line.split(" ", 1) if " " in line else (line, "")
            new_level = min(6, len(hashes) + levels)
            shifted.append("#" * new_level + (" " + rest if rest else ""))
        else:
            shifted.append(line)
    return "\n".join(shifted)


def render_preserved_wiki() -> str:
    pages = sorted(WIKI_ROOT.rglob("*.md"))
    lines = ["## Preserved Generated Wiki", ""]
    lines.append(
        "The following appendix preserves every generated wiki page found under "
        f"`{WIKI_ROOT.relative_to(REPO_ROOT).as_posix()}`. "
        "Heading depth has been shifted so the pages can coexist inside a single document, but no original page content has been removed."
    )
    lines.append("")
    for page in pages:
        rel = page.relative_to(WIKI_ROOT)
        lines.append(f"### `{rel.as_posix()}`")
        lines.append("")
        lines.append("#### Added technical notes")
        for note in page_notes(rel):
            lines.append(f"- {note}")
        symbols = page_symbols(rel)
        if symbols:
            lines.append(f"- Primary implementation surfaces: {', '.join(f'`{symbol}`' for symbol in symbols)}.")
        lines.append("")
        lines.append("#### Preserved original page")
        lines.append("")
        lines.append(shift_headings(safe_read(page), levels=2))
        lines.append("")
    return "\n".join(lines).strip() + "\n"


def render_front_matter() -> str:
    date_text = dt.date.today().isoformat()
    return textwrap.dedent(
        f"""
        # WPScanner Technical Documentation

        This document consolidates the generated repository wiki and expands it into a single technical reference for the `WPScannerNew/` codebase. It was generated from the repository snapshot available on `{date_text}`.

        It is organized in two layers:
        1. A source-backed technical reference that explains architecture, data flow, APIs, configuration, dependencies, operational behavior, and implementation practices.
        2. A preserved appendix containing every generated wiki page from `.qoder/repowiki/en/content/`, augmented with page-specific technical notes.

        ## Navigation Guide

        - Read **Architecture Deep Dive** first if you need the end-to-end pipeline model.
        - Read **Configuration and Runtime Model** when changing execution behavior, LLM stages, or output settings.
        - Read **Module and API Reference** when editing implementation code.
        - Read **Operational Edge Cases and Failure Handling** when troubleshooting scan quality, resume behavior, or provider instability.
        - Read **Preserved Generated Wiki** when you want the original section-by-section wiki content retained in this single file.

        ## Coverage Matrix

        | Wiki area | Expanded in this document |
        | --- | --- |
        | Getting Started | Architecture Deep Dive, Configuration and Runtime Model, Implementation Guides |
        | Architecture Overview | Architecture Deep Dive, End-to-End Data Flow, Module and API Reference |
        | Core Pipeline Stages | End-to-End Data Flow, Module and API Reference, Operational Edge Cases |
        | LLM and AI Integration | Architecture Deep Dive, Module and API Reference, Integration and Dependency Map |
        | Configuration Management | Configuration and Runtime Model, Operational Edge Cases |
        | Infrastructure and Utilities | Module and API Reference, Integration and Dependency Map |
        | Advanced Features | Prioritization, Exploit Generation, Reporting, Best Practices |
        | WordPress-Specific Tools | WordPress-specific Runtime Notes, WPGarlic architecture notes, Integration and Dependency Map |
        | Checkpoint / Schema / Testing / Guidelines | Checkpoint and Persistence Model, Operational Edge Cases, Best Practices, Preserved Generated Wiki |

        ## Architecture Deep Dive

        WPScanner is intentionally organized as a cost-ascending staged pipeline:

        - Stage 1 applies cheap, broad, high-recall pattern scanners.
        - Stage 2 applies deeper WordPress-aware heuristics and optional external analyzers.
        - Stage 3 normalizes and deduplicates outputs into a single finding schema.
        - Stage 4 applies LLM-based verification and triage.
        - Stage 5 prioritizes surviving findings into a reportable risk order.
        - Stage 6 optionally generates PoC or CVE-supporting artifacts.
        - Stage 7 renders human- and machine-consumable reports.

        This sequencing is the primary architecture decision in the repository. It minimizes total cost while still letting later, more expensive stages make better decisions from richer context.

        ### Major design decisions and rationale

        - **Plugin as the unit of work**. Both Stage 1 and Stage 2 schedule plugins independently, which keeps concurrency simple and failure isolation strong.
        - **Dictionary-shaped stage contracts**. Findings are exchanged as Python dictionaries rather than rigid classes so external tools, optional scanners, and generated JSON can be normalized into one schema.
        - **Lazy component construction**. `VulnerabilityPipeline` only instantiates a stage when the stage is actually needed, which reduces startup failures from optional dependencies.
        - **Checkpoint-first resumability**. Expensive stages persist artifacts eagerly so long-running scans can resume after interruption without replaying prior work.
        - **External integrations behind adapters**. Semgrep, Progpilot, Ollama, Anthropic, WPGarlic, and RIPS are all wrapped behind thin integration layers to keep the core orchestrator stable.
        - **Human review remains explicit**. The codebase preserves `review_required` outputs instead of forcing uncertain LLM decisions into false precision.

        ### High-level component diagram

        ```mermaid
        flowchart TD
            CLI[CLI + config.yaml] --> PIPE[VulnerabilityPipeline]
            PIPE --> META[PluginMetadataExtractor + IncrementalScanCache]
            PIPE --> S1[Stage 1 Scanner]
            PIPE --> S2[Stage 2 Scanner]
            S1 --> AGG[ResultAggregator]
            S2 --> AGG
            AGG --> LLM[Stage4LLMAnalyzer or Legacy Analyzer]
            LLM --> PRIO[VulnerabilityPrioritizer]
            PRIO --> EXP[ExploitGenerator / SmartPoCGenerator]
            PRIO --> REP[ReportGenerator]
            PRIO --> DB[ScanDatabase]
            LLM --> CACHE[llm_cache/]
            PIPE --> CKPT[checkpoints/]
            EXP --> OUT[output/exploits/]
            REP --> OUT2[output/reports/]
            DB --> OUT3[output/wpscanner.db]
            S2 --> OPT[Optional scanners]
            OPT --> WPG[WPGarlic / Progpilot / RIPS]
            LLM --> OLL[Ollama]
            LLM --> ANT[Anthropic]
        ```

        ## End-to-End Data Flow

        The pipeline moves through progressively more trustworthy data shapes:

        1. **Plugin inventory** from `VulnerabilityPipeline.get_plugin_list()`.
        2. **Metadata inventory** from `PluginMetadataExtractor.extract_all()`.
        3. **Stage 1 raw results** from `Stage1Scanner.scan_all()`.
        4. **Stage 2 raw results** from `Stage2Scanner.scan_all()`.
        5. **Aggregated findings** from `ResultAggregator.merge()`.
        6. **LLM verification buckets** from `Stage4LLMAnalyzer.batch_analyze()` or the legacy analyzer.
        7. **Prioritized findings** from `VulnerabilityPrioritizer.prioritize()`.
        8. **Persistence and reporting artifacts** from `ScanDatabase`, `ExploitGenerator`, and `ReportGenerator`.

        ### Stage sequence diagram

        ```mermaid
        sequenceDiagram
            participant U as Operator
            participant P as VulnerabilityPipeline
            participant C as CheckpointManager
            participant S1 as Stage1Scanner
            participant S2 as Stage2Scanner
            participant A as ResultAggregator
            participant L as Stage4LLMAnalyzer
            participant R as VulnerabilityPrioritizer
            participant DB as ScanDatabase
            participant REP as ReportGenerator

            U->>P: run()
            P->>C: load stage checkpoints when resume is enabled
            P->>P: enumerate plugins + metadata
            P->>S1: scan_all(plugins)
            S1-->>P: stage1_results
            P->>C: save stage1 checkpoint
            P->>S2: scan_all(plugins)
            S2-->>P: stage2_results
            P->>C: save stage2 checkpoint
            P->>A: merge(stage1_results, stage2_results)
            A-->>P: aggregated findings
            P->>C: save aggregation checkpoint
            P->>L: batch_analyze(aggregated)
            L-->>P: verified / false_positives / review_required
            P->>C: save llm checkpoint
            P->>R: prioritize(verified)
            R-->>P: prioritized findings
            P->>DB: save_findings_batch(...)
            P->>REP: generate(...)
            REP-->>U: final reports
        ```

        ### Checkpoint and cache flow

        ```mermaid
        flowchart LR
            RUN[Pipeline run] --> P1[checkpoints/stage1_complete.json]
            RUN --> P2[checkpoints/stage2_complete.json]
            RUN --> P3[checkpoints/aggregation_complete.json]
            RUN --> P4[checkpoints/llm_complete.json]
            RUN --> P5[checkpoints/prioritization_complete.json]
            RUN --> LC[llm_cache/cache entries]
            RUN --> LS[llm_cache/stageN/checkpoint.json]
            RUN --> MC[output/metadata_cache/]
            RUN --> SC[output/scan_cache/]
        ```

        ## Configuration and Runtime Model

        Configuration is loaded from `config.yaml`, validated by `ConfigValidator`, then optionally modified by CLI flags inside `main()`. The CLI does not bypass validation; it feeds override values back into the same runtime configuration tree.

        ### Effective configuration precedence

        1. Repository `config.yaml`
        2. CLI overrides such as `--output`, `--workers`, `--quick`, `--no-llm`, `--single`
        3. Runtime auto-sizing for worker counts when a config value is `auto`

        ### Important configuration sections

        | Section | Key examples | Runtime effect |
        | --- | --- | --- |
        | `logging` | `level`, `console_level`, `file_level`, `stage2_tool_logging` | Controls verbosity and how much per-tool output is emitted. |
        | `scan` | `plugins_directory`, `output_directory`, `checkpoint_directory`, `database` | Defines scan inputs, outputs, and persistence locations. |
        | `scan.stage1` | `tools`, `max_workers`, `timeout_per_plugin`, `semgrep_rules_dir` | Tunes fast scanners and their concurrency. |
        | `scan.stage2` | `enabled`, `max_workers`, `tool_parallelism`, `tool_timeouts`, `wpgarlic_path`, `rips_url` | Tunes deep analysis and optional integrations. |
        | `llm.pipeline` | `enabled`, `num_stages`, per-stage `provider`, `model`, `confidence_threshold`, `timeout` | Defines the staged LLM verification architecture. |
        | `llm.ollama` | `base_url`, `timeout`, `num_gpu`, `num_thread`, `num_ctx`, `num_parallel` | Controls local inference behavior and throughput. |
        | `prioritization` | thresholds and `weights` | Governs score composition and CVE candidate flags. |
        | `exploits` | `enabled`, `llm_powered`, `detail_level`, `formats`, `two_stage` | Enables and shapes Stage 6 artifact creation. |
        | `reporting` | `formats`, `include_false_positives`, `high_priority_report`, `include_remediation`, `include_cwe` | Controls Stage 7 output surfaces. |

        ### Runtime startup validations

        - Configuration path must exist.
        - Configuration must pass `ConfigValidator`.
        - Output and checkpoint directories are created and explicitly write-tested.
        - Stage range must be valid and ordered.
        - Resume shortcuts are only allowed when prerequisite checkpoints exist.
        - Optional LLM/provider availability is checked later, close to the point of use.

        ### CLI usage examples

        ```bash
        # Full run with the default config file
        python main.py -c config.yaml

        # Fast triage without LLM verification
        python main.py --quick

        # Resume from aggregation through reporting
        python main.py --start-stage aggregation --end-stage report

        # Run against a single extracted plugin directory
        python main.py --single ./downloaded_plugins/extracted/example-plugin

        # Start clean, disable checkpoint reuse, and emit verbose logs
        python main.py --no-resume --verbose
        ```

        ## Integration and Dependency Map

        ### Python package dependencies

        | Dependency | Used by | Purpose |
        | --- | --- | --- |
        | `requests` | LLM clients, version/dependency scanners | HTTP access to Ollama, Anthropic, NVD, OSV, and other remote services. |
        | `pyyaml` | `main.py` | Loading `config.yaml`. |
        | `openpyxl` | `modules/reporter.py` | Optional Excel report generation. |
        | `colorama` | `main.py`, `modules/console_output.py` | Colored Windows-compatible terminal output. |
        | `psutil` | `modules/resource_manager.py` | System sizing and worker-count tuning. |
        | `beautifulsoup4`, `jinja2`, `networkx`, `matplotlib`, `tqdm`, `huggingface_hub` | Optional or indirect support dependencies | Reporting, visualization, progress, or model-management support. |

        ### External executables and services

        | Dependency | Integration point | Failure behavior |
        | --- | --- | --- |
        | `rg` / ripgrep | Stage 1 regex scanning | Stage 1 warns and continues with available tools. |
        | `semgrep` | Stage 1 static analysis | Falls back to Python-module invocation when possible. |
        | PHP / Composer | Optional scanners, PHP-side tooling | Optional integrations degrade rather than aborting the full pipeline. |
        | Progpilot | `ProgpilotScanner` | Missing binary results in empty optional output. |
        | Ollama | Stage 4, exploit generation | Availability is checked and failures are surfaced as warnings or review-required outputs. |
        | Anthropic API | Stage 4, exploit generation | Missing key or provider failures degrade verification quality but are contained. |
        | Docker / WP-CLI | WPGarlic | Only required for the fuzzing subsystem; not required for static stages. |

        ### Security-sensitive integration notes

        - Prefer environment variables for provider secrets such as `ANTHROPIC_API_KEY`.
        - Treat external scanner output as untrusted input until normalized.
        - Treat generated exploit artifacts as sensitive research outputs and review them before reuse.

        ## Checkpoint, Cache, and Persistence Model

        | Table | Responsibility |
        | --- | --- |
        | `schema_version` | Tracks the active database schema version. |
        | `scans` | One record per scan run, including run status and summary counts. |
        | `plugins` | Historical metadata per plugin across scans. |
        | `findings` | Verified and prioritized findings plus LLM verdict metadata. |
        | `stage_results` | Summary metadata for each completed stage. |
        | `exploits` | Stored exploit artifacts tied to findings. |
        | `statistics` | Daily aggregated statistics history. |
        | `rejected_vulnerabilities` | Findings rejected during the staged LLM pipeline. |

        - Stage checkpoints under `checkpoints/` use a wrapper object containing `stage`, `timestamp`, and `data`.
        - The LLM checkpoint stores separate `verified`, `false_positives`, and `review_required` arrays.
        - Internal LLM checkpoints under `llm_cache/stageN/` store stage-local pass/reject buckets plus stage statistics.
        - Metadata and incremental caches live under `output/metadata_cache/` and `output/scan_cache/`.

        ## Operational Edge Cases and Failure Handling

        - Missing config sections are defaulted where safe.
        - Unwritable output/checkpoint directories cause fail-fast startup errors.
        - Changed plugin inventory on resume triggers warnings about checkpoint freshness.
        - Stage timeouts emit empty stubs so later counts stay consistent.
        - Malformed LLM JSON is repaired or downgraded to safe fallback results.
        - Optional scanner absence is non-fatal by design.
        - Database migrations tolerate already-present columns during re-runs.
        - WPGarlic false positives are expected and should be manually confirmed.

        ## Implementation Guides

        ### Adding a new Stage 2 detector

        1. Implement the detector so it returns normalized finding dictionaries.
        2. Instantiate it in `Stage2Scanner.__init__()`.
        3. Add a `_run_<tool>()` adapter and include it in the `all_tools` map.
        4. Preserve standard finding fields such as `type`, `file`, `line`, `severity`, and `confidence`.
        5. Validate that aggregation and prioritization preserve any new metadata you add.

        ### Adding a new LLM stage

        1. Extend `llm.pipeline.num_stages` in `config.yaml`.
        2. Add the new `stageN` block with provider, model, thresholds, and timeout.
        3. Confirm `ConfigValidator` accepts the new stage count and required fields.
        4. Ensure cache keys and report fields remain stage-aware.
        5. Verify how the prioritizer should interpret the new stage's confidence and verdict fields.

        ### Running with WPGarlic in a research workflow

        1. Ensure Docker and the WPGarlic environment are available.
        2. Treat fuzzing output as candidate evidence rather than a final verdict.
        3. Map discovered actions/routes/pages back to source with the static attack-surface data where possible.
        4. Feed credible findings into the regular pipeline or validate manually with plugin-local context.

        ## Code Patterns and Best Practices Used Across the Repository

        - Atomic file writes for checkpoints and caches.
        - Lazy initialization for optional or expensive components.
        - Dictionary normalization boundaries between stages.
        - Per-stage and per-tool isolation so one bad integration does not collapse the full run.
        - Defensive parsing of all external or probabilistic outputs, especially LLM JSON.
        - Hardware-aware concurrency tuning through `ResourceManager`.
        - Explicit logging and persistence before final rendering.
        - Human-in-the-loop handling for uncertainty via `review_required` and explicit WPGarlic noise handling.
        """
    ).strip() + "\n"


def main() -> None:
    modules = load_api_index()
    parts = [render_front_matter(), "", render_api_reference(modules), "", render_preserved_wiki()]
    document = "\n".join(parts).rstrip() + "\n"
    OUTPUT_PATH.write_text(document, encoding="utf-8")
    print(f"Wrote {OUTPUT_PATH} ({len(document.splitlines())} lines)")


if __name__ == "__main__":
    main()
