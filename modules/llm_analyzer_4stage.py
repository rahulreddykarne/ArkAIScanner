"""
Configurable Multi-Stage Ensemble LLM Analyzer
Supports sequential multi-stage filtering with multiple LLM providers (2-4 stages)
"""

import json
import logging
from pathlib import Path
from typing import Dict, List, Any, Tuple, Optional
from concurrent.futures import ThreadPoolExecutor, as_completed, TimeoutError as FuturesTimeoutError
import hashlib
import requests
from datetime import datetime
import time
import threading  # ARCH FIX: For thread-safe file cache

logger = logging.getLogger(__name__)

try:
    from modules.logger_utils import log_execution_time, log_exception
except ImportError:
    from .logger_utils import log_execution_time, log_exception

import sys
sys.path.insert(0, str(Path(__file__).parent.parent))

# BUG-13 FIX: Consolidated imports (sys.path already configured above)
from llm.ollama_client import OllamaClient

from llm.anthropic_client import AnthropicClient
from llm.prompts import build_vulnerability_analysis_prompt, build_executive_summary_prompt
from llm.response_parser import parse_llm_response


class Stage4LLMAnalyzer:
    """
    Multi-Stage Sequential Ensemble LLM Vulnerability Analyzer
    
    Default 3-Stage Configuration:
    Stage 1: CodeLlama (Ollama) - Initial filtering
    Stage 2: Qwen2.5-Coder (Ollama) - Cross-validation
    Stage 3: Claude Opus 4.5 (Anthropic) - Final verification
    """
    
    # ANSI color codes
    COLOR_RED = '\033[91m'
    COLOR_GREEN = '\033[92m'
    COLOR_YELLOW = '\033[93m'
    COLOR_BLUE = '\033[94m'
    COLOR_MAGENTA = '\033[95m'
    COLOR_CYAN = '\033[96m'
    COLOR_RESET = '\033[0m'
    COLOR_BOLD = '\033[1m'
    
    def __init__(self, config: Dict[str, Any]):
        """
        Initialize multi-stage analyzer with configuration
        
        Args:
            config: Full configuration dict with llm.pipeline settings
        """
        self.config = config
        llm_config = config.get('llm', {})
        pipeline_config = llm_config.get('pipeline', {})
        
        # Check if pipeline is enabled
        self.pipeline_enabled = pipeline_config.get('enabled', False)
        
        if not self.pipeline_enabled:
            raise ValueError("Multi-stage pipeline not enabled in config. Set llm.pipeline.enabled = true")
        
        # Get number of stages from config (default: 3)
        self.num_stages = pipeline_config.get('num_stages', 3)
        logger.info(f"[Multi-Stage Analyzer] Configured for {self.num_stages} stages")
        
        # Initialize stage configurations dynamically
        self.stages = {}
        for i in range(1, self.num_stages + 1):
            stage_key = f'stage{i}'
            stage_config = pipeline_config.get(stage_key, {})
            if not stage_config:
                raise ValueError(f"Missing configuration for {stage_key}")
            self.stages[stage_key] = stage_config
        
        # Initialize LLM clients for each provider
        self.clients = {}
        self._init_clients(llm_config)
        
        # Cache settings
        self.use_cache = llm_config.get('use_cache', True)
        self.cache_dir = Path("llm_cache")
        self.cache_dir.mkdir(exist_ok=True)
        
        # Stage-specific checkpoint directories
        self.stage_cache_dirs = {}
        for stage_key in self.stages:
            stage_dir = self.cache_dir / stage_key
            stage_dir.mkdir(exist_ok=True)
            self.stage_cache_dirs[stage_key] = stage_dir
        logger.info(f"[Multi-Stage Analyzer] Stage checkpoint directories created: {list(self.stage_cache_dirs.keys())}")
        
        # MED-003 VERIFIED: File content caching with LRU eviction
        # Uses OrderedDict for true LRU behavior (move_to_end on access)
        # BUG-28 FIX: Changed from regular dict to OrderedDict for proper LRU
        from collections import OrderedDict
        self.file_cache: 'OrderedDict[str, List[str]]' = OrderedDict()
        self.max_file_cache_size = 100  # Cache last 100 files
        self.file_cache_lock = threading.Lock()  # Thread-safe cache access  # ARCH FIX: Thread-safe cache
        
        # ARCH FIX: Cache stage timeouts at init
        self.stage_timeouts = {}
        for stage_key in self.stages:
            self.stage_timeouts[stage_key] = self.stages[stage_key].get('timeout', 300)
        
        # Statistics tracking for all stages (dynamically initialized)
        self.stats = {}
        for i in range(1, self.num_stages + 1):
            stage_key = f'stage{i}'
            self.stats[stage_key] = {'total': 0, 'yes': 0, 'no': 0, 'errors': 0, 'avg_confidence': 0, 'total_time': 0}
        
        logger.info(f"[Multi-Stage Analyzer] Initialized successfully with {self.num_stages} stages")
    
    
    def _init_clients(self, llm_config: Dict[str, Any]):
        """Initialize LLM clients for each provider.
        
        CRITICAL FIX: Each Ollama stage gets its OWN OllamaClient instance.
        Previously a single shared client was used for all stages, and
        `client.model = model` was mutated inside _analyze_with_stage(), which runs
        inside a ThreadPoolExecutor. Two simultaneous stage runs racing on the same
        client object would cause model mis-routing.
        """
        ollama_config = llm_config.get('ollama', {})
        pipeline_config = llm_config.get('pipeline', {})
        
        # Create a SEPARATE OllamaClient per stage to eliminate model mutation races.
        for stage_key, stage_config in self.stages.items():
            provider = stage_config.get('provider', 'ollama')
            if provider == 'ollama':
                model_for_stage = stage_config.get('model', ollama_config.get('model', 'qwen2.5-coder:32b'))
                self.clients[stage_key] = OllamaClient(
                    base_url=ollama_config.get('base_url', 'http://localhost:11434'),
                    model=model_for_stage,
                    timeout=stage_config.get('timeout', ollama_config.get('timeout', 1200)),
                    num_gpu=ollama_config.get('num_gpu', -1),
                    num_thread=ollama_config.get('num_thread', 16),
                    num_ctx=ollama_config.get('num_ctx', 8192),
                    num_parallel=ollama_config.get('num_parallel', 2)
                )
                logger.info(f"[Multi-Stage Analyzer] Created OllamaClient for {stage_key}: {model_for_stage}")
        
        # Keep a shared 'ollama' key pointing to stage1's client for backward compat.
        if 'stage1' in self.clients:
            self.clients['ollama'] = self.clients['stage1']
        
        # Anthropic client (find which stage uses Anthropic)
        anthropic_stage = None
        for stage_key, stage_config in self.stages.items():
            if stage_config.get('provider') == 'anthropic':
                anthropic_stage = stage_config
                break
        
        if anthropic_stage:
            self.clients['anthropic'] = AnthropicClient(
                api_key=anthropic_stage.get('api_key', ''),
                model=anthropic_stage.get('model', 'claude-opus-4-5-20251101'),
                timeout=anthropic_stage.get('timeout', 120),
                max_tokens=anthropic_stage.get('max_tokens', 4096),
                max_concurrent=anthropic_stage.get('concurrency_limit', 1)
            )
        
        # Check client availability
        logger.info("[Multi-Stage Analyzer] Checking LLM client availability...")
        
        if not self.clients['ollama'].check_availability():
            logger.warning("[Multi-Stage Analyzer] Ollama not available - Ollama stages will fail")
        
        if 'anthropic' in self.clients and not self.clients['anthropic'].check_availability():
            logger.warning("[Multi-Stage Analyzer] Anthropic API not available - Anthropic stage will fail")
    
    
    def _read_file_cached(self, file_path: str) -> List[str]:
        """Read file with LRU caching (thread-safe)"""
        with self.file_cache_lock:  # ARCH FIX: Thread-safe access
            if file_path in self.file_cache:
                # BUG-28 FIX: Move to end on access for true LRU
                self.file_cache.move_to_end(file_path)
                return self.file_cache[file_path]
            
            try:
                with open(file_path, 'r', encoding='utf-8', errors='ignore') as f:
                    lines = f.readlines()
                
                # LRU eviction - remove oldest (first) item
                if len(self.file_cache) >= self.max_file_cache_size:
                    self.file_cache.popitem(last=False)  # Remove oldest
                
                self.file_cache[file_path] = lines
                return lines
            except (OSError, IOError):
                return []
    
    def get_code_context(self, file_path: str, line_number: int, context_lines: int = 100) -> str:
        """Extract surrounding code context"""
        try:
            if isinstance(line_number, str):
                line_number = int(line_number) if line_number.isdigit() else 1
            line_number = max(1, int(line_number) if line_number else 1)
            
            lines = self._read_file_cached(file_path)
            if not lines:
                return ""
            
            start = max(0, line_number - context_lines - 1)
            end = min(len(lines), line_number + context_lines)
            
            return ''.join(lines[start:end])
        except (ValueError, IndexError):
            return ""
    
    def get_full_function(self, file_path: str, line_number: int) -> str:
        """Extract full function containing the vulnerability"""
        try:
            if isinstance(line_number, str):
                line_number = int(line_number) if line_number.isdigit() else 1
            line_number = max(1, int(line_number) if line_number else 1)
            
            lines = self._read_file_cached(file_path)
            if not lines:
                return ""
            
            # Find function start
            func_start = min(line_number - 1, len(lines) - 1)
            while func_start > 0:
                if 'function ' in lines[func_start]:
                    break
                func_start -= 1
            
            # Find function end
            # BUGFIX: Use character-level state machine to skip braces inside PHP
            # string literals (same fix applied to llm_analyzer.py get_full_function).
            # The old per-line count( '{' ) - count( '}' ) breaks on strings like
            # echo "{ template syntax }" causing wrong function boundary detection.
            func_end = min(line_number, len(lines) - 1)
            brace_count = 0
            started = False
            in_single = False
            in_double = False
            escape_next = False
            
            for i in range(func_start, len(lines)):
                for ch in lines[i]:
                    if escape_next:
                        escape_next = False
                        continue
                    if ch == '\\':
                        escape_next = True
                        continue
                    if ch == "'" and not in_double:
                        in_single = not in_single
                        continue
                    if ch == '"' and not in_single:
                        in_double = not in_double
                        continue
                    if not in_single and not in_double:
                        if ch == '{':
                            brace_count += 1
                            started = True
                        elif ch == '}':
                            brace_count -= 1
                if started and brace_count == 0:
                    func_end = i
                    break
            
            return ''.join(lines[func_start:func_end + 1])
        except (ValueError, IndexError):
            return ""
    
    def get_cache_key(self, finding: Dict[str, Any], stage: str) -> str:
        """Generate cache key including stage AND model name.
        
        BUGFIX: Including model name prevents stage1 (CodeLlama) and stage2 (Qwen)
        from returning each other's cached results when they analyze the same finding.
        Previously only stage key was included (e.g. 'stage1') — not the model name
        — so a switch to a different model for the same stage would still hit stale cache.
        """
        stage_config = self.stages.get(stage, {})
        model_name = stage_config.get('model', 'unknown')
        key_str = f"{stage}:{model_name}:{finding.get('file')}:{finding.get('line')}:{finding.get('type')}:{finding.get('code', '')}"
        return hashlib.md5(key_str.encode()).hexdigest()
    
    def load_from_cache(self, cache_key: str) -> Optional[Dict]:
        """Load analysis from cache"""
        cache_file = self.cache_dir / f"{cache_key}.json"
        if cache_file.exists():
            try:
                with open(cache_file, 'r', encoding='utf-8') as f:  # BUG-22 FIX
                    return json.load(f)
            except Exception:
                pass
        return None
    
    def save_to_cache(self, cache_key: str, analysis: Dict):
        """Save analysis to cache (atomic write)"""
        import os
        cache_file = self.cache_dir / f"{cache_key}.json"
        temp_file = cache_file.with_suffix('.tmp')
        
        try:
            # Write to temporary file first (atomic operation)
            with open(temp_file, 'w', encoding='utf-8') as f:
                json.dump(analysis, f, indent=2)
            
            # Atomic rename
            if os.name == 'nt' and cache_file.exists():
                cache_file.unlink()
            temp_file.replace(cache_file)
        except Exception as e:
            logger.debug(f"[Cache] Failed to save: {e}")
            # Clean up temp file if it exists
            if temp_file.exists():
                try:
                    temp_file.unlink()
                except Exception:
                    pass
    
    def save_stage_checkpoint(self, stage_key: str, passed: List[Dict], rejected: List[Dict]):
        """Save checkpoint after completing a stage for resumability (atomic write)"""
        import os
        checkpoint_file = self.stage_cache_dirs[stage_key] / "checkpoint.json"
        temp_file = checkpoint_file.with_suffix('.tmp')
        
        checkpoint_data = {
            'stage': stage_key,
            'timestamp': datetime.now().isoformat(),
            'passed_count': len(passed),
            'rejected_count': len(rejected),
            'passed': passed,
            'rejected': rejected,
            'stats': self.stats.get(stage_key, {})
        }
        
        try:
            # Write to temporary file first (atomic operation)
            with open(temp_file, 'w', encoding='utf-8') as f:
                json.dump(checkpoint_data, f, indent=2, default=str)
            
            # Atomic rename
            if os.name == 'nt' and checkpoint_file.exists():
                checkpoint_file.unlink()
            temp_file.replace(checkpoint_file)
            
            logger.info(f"[Checkpoint] Saved {stage_key}: {len(passed)} passed, {len(rejected)} rejected")
        except Exception as e:
            logger.warning(f"[Checkpoint] Failed to save {stage_key}: {e}", exc_info=True)
            # Clean up temp file if it exists
            if temp_file.exists():
                try:
                    temp_file.unlink()
                except Exception:
                    pass
    
    def load_stage_checkpoint(self, stage_key: str) -> Optional[Dict]:
        """Load checkpoint from a previous run if it exists"""
        checkpoint_file = self.stage_cache_dirs[stage_key] / "checkpoint.json"
        if checkpoint_file.exists():
            try:
                with open(checkpoint_file, 'r', encoding='utf-8') as f:
                    data = json.load(f)
                    logger.info(f"[Checkpoint] Loaded {stage_key}: {data.get('passed_count', 0)} passed, {data.get('rejected_count', 0)} rejected")
                    return data
            except Exception as e:
                logger.warning(f"[Checkpoint] Failed to load {stage_key}: {e}")
        return None
    
    def clear_stage_checkpoints(self):
        """Clear all stage checkpoints for a fresh run"""
        for stage_key, stage_dir in self.stage_cache_dirs.items():
            checkpoint_file = stage_dir / "checkpoint.json"
            if checkpoint_file.exists():
                checkpoint_file.unlink()
                logger.info(f"[Checkpoint] Cleared {stage_key}")
    
    @log_execution_time
    @log_exception
    def analyze_finding(self, finding: Dict[str, Any], stage_key: str, client: Any) -> Dict[str, Any]:
        """Analyze a single finding with specified LLM client"""
        
        cache_key = None  # FIX: Initialize to prevent unbound variable
        
        # Check cache
        if self.use_cache:
            cache_key = self.get_cache_key(finding, stage_key)
            cached = self.load_from_cache(cache_key)
            if cached:
                logger.debug(f"[{stage_key.upper()}] Using cached analysis")
                return cached
        
        # Extract context
        file_path = finding.get('file', '')
        line_number = finding.get('line', 0)
        
        context = self.get_code_context(file_path, line_number)
        full_function = self.get_full_function(file_path, line_number)
        
        # Build prompt
        prompt = build_vulnerability_analysis_prompt(finding, context, full_function)
        
        # DIAGNOSTIC: Log query details
        logger.debug(f"[{stage_key.upper()}] Querying {self.stages[stage_key]['provider']} for {finding.get('file')}:{finding.get('line')} (prompt: {len(prompt)} chars)")
        
        # Query LLM - handle different client types
        provider = self.stages[stage_key]['provider']
        
        if provider == 'anthropic':
            # Anthropic uses generate(), not query()
            result = client.generate(prompt)
            if result.get('success'):
                response = result.get('text', '')
            else:
                response = None
        else:
            # Ollama uses query()
            response = client.query(prompt, temperature=0.1, max_tokens=2000)
        
        if not response:
            # DIAGNOSTIC: Log query failure details
            logger.warning(f"[{stage_key.upper()}] Query returned empty response for {finding.get('file')}:{finding.get('line')}")
            logger.debug(f"[{stage_key.upper()}] Provider: {provider}, Client: {type(client).__name__}")
            logger.debug(f"[{stage_key.upper()}] Context length: {len(context)}, Function length: {len(full_function)}")
            return {
                "verdict": "REVIEW_REQUIRED",
                "confidence": 0,
                "reasoning": f"{stage_key} query failed - empty response from {provider}. Manual review needed.",
                "error": "Empty LLM response"
            }
        
        # Parse response
        analysis = parse_llm_response(response)
        
        # FIX: Handle None analysis
        if not analysis:
            # DIAGNOSTIC: Log parsing failure with response preview
            logger.warning(f"[{stage_key.upper()}] Failed to parse response for {finding.get('file')}:{finding.get('line')}")
            logger.debug(f"[{stage_key.upper()}] Raw response length: {len(response)} chars")
            logger.debug(f"[{stage_key.upper()}] Response preview (first 300 chars): {response[:300] if response else 'None'}")
            analysis = {
                "verdict": "REVIEW_REQUIRED",
                "confidence": 0,
                "reasoning": "Failed to parse LLM response - invalid JSON format. Manual review needed.",
                "error": "JSON parse failure",
                "raw_response": response[:500] if response else ""
            }
        
        # Cache result
        if self.use_cache and analysis and cache_key:
            try:
                self.save_to_cache(cache_key, analysis)
            except Exception as e:
                logger.debug(f"[{stage_key.upper()}] Failed to cache: {e}")
        
        return analysis
    
    def _analyze_with_stage(self,
                           findings: List[Dict[str, Any]],
                           stage_key: str,
                           max_workers: int = 1) -> Tuple[List[Dict], List[Dict]]:
        """
        Analyze findings with a specific stage (Parallel execution within stage)
        
        Returns:
            (passed_findings, rejected_findings)
        """
        
        stage_config = self.stages[stage_key]
        provider = stage_config['provider']
        model = stage_config['model']
        threshold = stage_config['confidence_threshold']
        verbosity = stage_config.get('verbosity', 'detailed')

        # Per-stage max_workers from config (default=1 prevents Ollama 500 overload).
        # Config value overrides the caller's argument for Ollama stages.
        effective_max_workers = stage_config.get('max_workers', max_workers)
        if provider == 'ollama':
            # Enforce a hard cap of 1 for Ollama: sending concurrent requests to a
            # large model (30B/70B) exhausts VRAM headroom and triggers HTTP 500.
            effective_max_workers = min(effective_max_workers, 1)
        elif provider == 'anthropic':
            # Anthropic rate-limits; honour config but never exceed concurrency_limit.
            concurrency_limit = stage_config.get('concurrency_limit', 1)
            effective_max_workers = min(effective_max_workers, concurrency_limit)
        
        # CRITICAL FIX: Safely extract stage number with validation
        try:
            stage_num = int(stage_key.replace('stage', ''))
            if stage_num < 1 or stage_num > self.num_stages:
                logger.error(f"[{stage_key.upper()}] Invalid stage number: {stage_num} (expected 1-{self.num_stages})")
                stage_num = 1  # Fallback to 1
        except (ValueError, AttributeError) as e:
            logger.error(f"[{stage_key.upper()}] Failed to extract stage number from '{stage_key}': {e}")
            stage_num = 1  # Fallback to 1
        
        client = self.clients.get(stage_key) or self.clients.get(provider)
        if client is None:
            raise RuntimeError(f"[{stage_key.upper()}] No client found for provider '{provider}' or stage '{stage_key}'")
        
        # BUGFIX: Do NOT mutate shared client model attribute.
        # Each stage now has its own OllamaClient instance (see _init_clients),
        # so the old `client.model = model` line is no longer needed and was
        # the root cause of inter-stage model mis-routing under concurrency.
        
        timestamp = datetime.now().strftime("%H:%M:%S")
        logger.info(f"[{timestamp}] [{stage_key.upper()}] Starting analysis: {len(findings)} findings")
        logger.info(f"[{timestamp}] [{stage_key.upper()}] Model: {model} | Threshold: {threshold}% | Verbosity: {verbosity} | Workers: {effective_max_workers}")
        
        passed = []
        rejected = []
        confidences = []
        yes_count = 0
        no_count = 0
        error_count = 0
        
        start_time = time.time()
        
        print(f"\n{self.COLOR_CYAN}{self.COLOR_BOLD}[STAGE {stage_num}] {stage_config.get('purpose', '').replace('_', ' ').title()}: {len(findings)} findings → {model} @ {threshold}%{self.COLOR_RESET}")
        
        with ThreadPoolExecutor(max_workers=effective_max_workers) as executor:
            future_to_finding = {executor.submit(self.analyze_finding, f, stage_key, client): f for f in findings}
            
            for i, future in enumerate(as_completed(future_to_finding), 1):
                finding = future_to_finding[future]
                
                try:
                    # BUG-04 FIX: Use configurable timeout instead of hardcoded 300
                    stage_timeout = self.stage_timeouts.get(stage_key, 300)
                    analysis = future.result(timeout=stage_timeout)
                    
                    # CRITICAL FIX: Validate analysis is a dict before accessing
                    if not isinstance(analysis, dict):
                        logger.error(f"[{stage_key.upper()}] Invalid analysis type: {type(analysis)}, expected dict")
                        analysis = {
                            "verdict": "REVIEW_REQUIRED",
                            "confidence": 0,
                            "reasoning": f"Invalid analysis format returned from {stage_key}",
                            "error": f"Type error: {type(analysis)}"
                        }
                    
                    # Store analysis
                    finding[f'{stage_key}_analysis'] = analysis
                    finding[f'{stage_key}_confidence'] = analysis.get('confidence', 0)
                    finding[f'{stage_key}_verdict'] = analysis.get('verdict', 'UNKNOWN')
                    finding[f'{stage_key}_reasoning'] = analysis.get('reasoning', '')
                    
                    # Determine pass/fail - FIX: Check for both VULNERABLE and YES
                    verdict_raw = analysis.get('verdict', 'UNKNOWN')
                    if not isinstance(verdict_raw, str):
                        verdict_raw = str(verdict_raw)
                    verdict_raw = verdict_raw.upper()
                    is_vulnerable = verdict_raw in ('VULNERABLE', 'YES', 'TRUE')
                    confidence = analysis.get('confidence', 0)
                    if confidence is None:
                        confidence = 0
                    # Ensure confidence is numeric
                    try:
                        confidence = float(confidence) if confidence is not None else 0.0
                    except (TypeError, ValueError):
                        logger.warning(f"[{stage_key.upper()}] Invalid confidence value: {confidence}, using 0")
                        confidence = 0.0
                    confidences.append(confidence)
                    
                    # Apply severity-adjusted threshold (use finding's severity, not LLM analysis)
                    severity = finding.get('severity_category') or finding.get('severity') or analysis.get('severity', 'MEDIUM')
                    
                    # FIX NEW-2: Normalize severity to uppercase to handle any case
                    if isinstance(severity, str):
                        severity = severity.strip().upper()
                    
                    # FIXED: Add null safety for threshold (FLAW 2)
                    if threshold is None or not isinstance(threshold, (int, float)):
                        threshold = 70  # Safe default
                    
                    adjusted_threshold = threshold
                    
                    # FIXED: Use percentage reduction instead of fixed floors (FLAW 5)
                    if severity == 'CRITICAL':
                        adjusted_threshold = threshold * 0.85  # 15% reduction
                    elif severity == 'HIGH':
                        adjusted_threshold = threshold * 0.93  # 7% reduction
                    
                    verdict = 'YES' if (is_vulnerable and confidence >= adjusted_threshold) else 'NO'
                    finding[f'{stage_key}_final_verdict'] = verdict
                    
                    if verdict == 'YES':
                        yes_count += 1
                        passed.append(finding)
                    else:
                        no_count += 1
                        # QA FIX: Add rejection reason for traceability
                        if 'rejection_stage' not in finding:
                            finding['rejection_stage'] = stage_num
                            finding['rejection_timestamp'] = datetime.now().isoformat()
                            finding['rejection_reason'] = f"Confidence {confidence}% below threshold {adjusted_threshold}% or not vulnerable"
                        rejected.append(finding)
                    
                    # Console output based on verbosity
                    progress_pct = (i / len(findings)) * 100 if findings else 0  # BUG-18 FIX
                    timestamp = datetime.now().strftime("%H:%M:%S")
                    
                    if verbosity == 'detailed':
                        verdict_symbol = "✓" if verdict == "YES" else "✗"
                        verdict_color = self.COLOR_GREEN if verdict == "YES" else self.COLOR_YELLOW
                        file_name = Path(finding.get('file', 'Unknown')).name
                        print(f"  [{i}/{len(findings)}] {verdict_color}{verdict_symbol} {verdict}{self.COLOR_RESET} ({confidence}%) - {finding.get('type', 'Unknown')} in {file_name}")
                    
                    elif verbosity == 'progress' and (i % 5 == 0 or i == len(findings)):
                        print(f"  Progress: {i}/{len(findings)} ({progress_pct:.1f}%) - YES: {yes_count} | NO: {no_count}", end='\r')
                    
                    # Always log to file
                    logger.info(f"[{timestamp}] [{stage_key.upper()}] {i}/{len(findings)} - {verdict} ({confidence}%)")
                
                except FuturesTimeoutError:
                    # QA FIX: Explicit timeout handling for cleaner logs
                    error_count += 1
                    logger.warning(f"[{stage_key.upper()}] Timeout analyzing finding {i}/{len(findings)}")
                    
                    finding[f'{stage_key}_analysis'] = {'verdict': 'UNKNOWN', 'confidence': 0, 'reasoning': 'Analysis timeout'}
                    finding[f'{stage_key}_final_verdict'] = 'NO'
                    finding[f'{stage_key}_confidence'] = 0
                    finding[f'{stage_key}_verdict'] = 'UNKNOWN'
                    if 'rejection_stage' not in finding:
                        finding['rejection_stage'] = stage_num
                        finding['rejection_reason'] = 'Timeout during LLM analysis'
                    rejected.append(finding)
                    no_count += 1
                
                except Exception as e:
                    error_count += 1
                    logger.error(f"[{stage_key.upper()}] Error analyzing finding: {e}")
                    
                    # BUGFIX: Error findings should NOT pass to the next stage.
                    # Previously they were appended to `passed` to appear in the report,
                    # but this caused REVIEW_REQUIRED findings to bleed into subsequent
                    # stages as if they were positives — inflating true positive counts.
                    # Now they go into `rejected` with REVIEW_REQUIRED status and will be
                    # separated from both verified and false_positives in batch_analyze().
                    finding[f'{stage_key}_analysis'] = {'verdict': 'REVIEW_REQUIRED', 'confidence': 0, 'reasoning': f"Error during analysis: {e}"}
                    finding[f'{stage_key}_final_verdict'] = 'REVIEW_REQUIRED'
                    finding[f'{stage_key}_confidence'] = 0
                    if 'rejection_stage' not in finding:
                        finding['rejection_stage'] = stage_num
                        finding['rejection_reason'] = f'Error during LLM analysis: {e}'
                    rejected.append(finding)
                    no_count += 1  # Count as non-confirmed

        
        # Clear progress line
        if verbosity == 'progress':
            print()
        
        # Calculate statistics
        total_time = time.time() - start_time
        avg_confidence = sum(confidences) / len(confidences) if confidences else 0
        
        self.stats[stage_key] = {
            'total': len(findings),
            'yes': yes_count,
            'no': no_count,
            'errors': error_count,
            'avg_confidence': avg_confidence,
            'total_time': total_time,
            'avg_time_per_finding': total_time / len(findings) if findings else 0
        }
        
        logger.info(
            f"[{stage_key.upper()}] Complete: {yes_count} passed, {no_count} rejected | "
            f"Avg Confidence: {avg_confidence:.1f}% | Time: {total_time/60:.1f}m"
        )
        
        print(f"{self.COLOR_GREEN}✓ Stage {stage_num} Complete{self.COLOR_RESET}")
        print(f"  {self.COLOR_GREEN}{yes_count} passed{self.COLOR_RESET} → Stage {stage_num + 1 if stage_num < self.num_stages else 'VERIFIED'}")
        # FIX: Avoid division by zero
        rejection_pct = (no_count / len(findings) * 100) if len(findings) > 0 else 0
        print(f"  {self.COLOR_YELLOW}{no_count} rejected ({rejection_pct:.1f}%){self.COLOR_RESET}\n")
        
        return passed, rejected
    
    @log_execution_time
    def batch_analyze(self, 
                     findings: List[Dict[str, Any]], 
                     max_workers: int = 1) -> Dict[str, List[Dict]]:
        """
        Multi-Stage Ensemble Analysis (Sequential Stages, Parallel Execution within Stage)
        
        Returns:
            Dictionary with keys:
                - 'verified': List of truly verified findings (excluding review_required)
                - 'false_positives': List of rejected findings
                - 'review_required': List of findings that need manual review
        """
        
        if not findings:
            logger.info("[Multi-Stage Analyzer] No findings to analyze")
            return {
                'verified': [],
                'false_positives': [],
                'review_required': []
            }
        
        logger.info("="*80)
        logger.info(f"{self.num_stages}-STAGE SEQUENTIAL ENSEMBLE ANALYSIS")
        logger.info("="*80)
        logger.info(f"Total findings: {len(findings)}")
        
        for stage_key, stage_config in self.stages.items():
            logger.info(f"  {stage_key.upper()}: {stage_config['model']} @ {stage_config['confidence_threshold']}%")
        
        start_time = time.time()
        all_rejected = []
        current_findings = findings
        
        # Execute stages sequentially (dynamically based on num_stages)
        for stage_num in range(1, self.num_stages + 1):
            stage_key = f'stage{stage_num}'
            
            if not current_findings:
                logger.info(f"[{stage_key.upper()}] No findings to analyze - all filtered by previous stages")
                print(f"{self.COLOR_YELLOW}⚠ Stage {stage_num} Skipped - All findings filtered{self.COLOR_RESET}\n")
                break
            
            passed, rejected = self._analyze_with_stage(current_findings, stage_key, max_workers)
            
            # Save checkpoint after this stage completes
            self.save_stage_checkpoint(stage_key, passed, rejected)
            
            all_rejected.extend(rejected)
            current_findings = passed
        
        # current_findings now contains only verified findings
        verified = current_findings
        
        # Calculate final statistics
        elapsed = time.time() - start_time
        reduction_rate = (len(all_rejected) / len(findings) * 100) if findings else 0
        verification_rate = (len(verified) / len(findings) * 100) if findings else 0
        
        logger.info("="*80)
        logger.info(f"{self.num_stages}-STAGE ANALYSIS SUMMARY")
        logger.info("="*80)
        logger.info(f"Total analyzed: {len(findings)}")
        
        for stage_num in range(1, self.num_stages + 1):
            stage_key = f'stage{stage_num}'
            stats = self.stats.get(stage_key, {})
            if stats.get('total', 0) > 0:
                logger.info(f"\n{stage_key.upper()}:")
                logger.info(f"  Model: {self.stages[stage_key]['model']}")
                logger.info(f"  Threshold: {self.stages[stage_key]['confidence_threshold']}%")
                logger.info(f"  Analyzed: {stats['total']}")
                logger.info(f"  Passed: {stats['yes']}")
                logger.info(f"  Rejected: {stats['no']}")
                logger.info(f"  Avg Confidence: {stats['avg_confidence']:.1f}%")
                logger.info(f"  Time: {stats['total_time']/60:.1f}m ({stats.get('avg_time_per_finding', 0):.1f}s/finding)")
        
        logger.info(f"\nFINAL RESULTS:")
        logger.info(f"  Verified: {len(verified)} ({verification_rate:.1f}%)")
        logger.info(f"  Rejected: {len(all_rejected)} ({reduction_rate:.1f}%)")
        logger.info(f"  Total Time: {elapsed/60:.1f}m")
        
        print(f"{self.COLOR_GREEN}{self.COLOR_BOLD}✓ {self.num_stages}-Stage Analysis Complete{self.COLOR_RESET}")
        print(f"  Total: {len(findings)} → {self.COLOR_GREEN}Verified: {len(verified)}{self.COLOR_RESET} | {self.COLOR_YELLOW}Rejected: {len(all_rejected)}{self.COLOR_RESET}")
        print(f"  Reduction Rate: {reduction_rate:.1f}% | Verification Rate: {verification_rate:.1f}%")
        print(f"  Total Time: {elapsed/60:.1f}m\n")
        
        # Mark final verdict on all findings with backward compatibility
        for finding in verified:
            # CRITICAL FIX: Ensure llm_final is always set, handle missing verdicts
            last_stage_verdict = finding.get(f'stage{self.num_stages}_final_verdict')
            if not last_stage_verdict:
                # Fallback: check any stage verdict
                for stage_num in range(self.num_stages, 0, -1):
                    verdict = finding.get(f'stage{stage_num}_final_verdict')
                    if verdict:
                        last_stage_verdict = verdict
                        break
            
            if last_stage_verdict in ['REVIEW_REQUIRED', 'ERROR']:
                finding['llm_final'] = 'REVIEW_REQUIRED'
                finding['llm_verdict'] = 'REVIEW_REQUIRED'
            elif last_stage_verdict == 'YES':
                finding['llm_final'] = 'YES'
                finding['llm_verdict'] = 'VULNERABLE'
            else:
                # Default fallback for unexpected values
                logger.warning(f"[LLM] Unexpected verdict '{last_stage_verdict}' for finding, marking as REVIEW_REQUIRED")
                finding['llm_final'] = 'REVIEW_REQUIRED'
                finding['llm_verdict'] = 'REVIEW_REQUIRED'
            
            # Map stage1/stage2 to legacy llm1/llm2 for backward compatibility
            if 'stage1_final_verdict' in finding:
                finding['llm1_verdict'] = finding['stage1_final_verdict']
                finding['llm1_confidence'] = finding.get('stage1_confidence', 0)
                finding['llm1_analysis'] = finding.get('stage1_analysis', {})
            if 'stage2_final_verdict' in finding:
                finding['llm2_verdict'] = finding['stage2_final_verdict']
                finding['llm2_confidence'] = finding.get('stage2_confidence', 0)
                finding['llm2_analysis'] = finding.get('stage2_analysis', {})
            
            # Use highest stage analysis as primary
            for stage_num in range(self.num_stages, 0, -1):
                stage_key = f'stage{stage_num}'
                if f'{stage_key}_analysis' in finding:
                    finding['llm_analysis'] = finding[f'{stage_key}_analysis']
                    finding['llm_confidence'] = finding[f'{stage_key}_confidence']
                    break
        
        for finding in all_rejected:
            finding['llm_final'] = 'NO'
            finding['llm_verdict'] = 'FALSE_POSITIVE'
            
            # Map stage verdicts for rejected findings too
            if 'stage1_final_verdict' in finding:
                finding['llm1_verdict'] = finding['stage1_final_verdict']
                finding['llm1_confidence'] = finding.get('stage1_confidence', 0)
                finding['llm1_analysis'] = finding.get('stage1_analysis', {})  # FIX: Include analysis
            if 'stage2_final_verdict' in finding:
                finding['llm2_verdict'] = finding['stage2_final_verdict']
                finding['llm2_confidence'] = finding.get('stage2_confidence', 0)
                finding['llm2_analysis'] = finding.get('stage2_analysis', {})  # FIX: Include analysis
        
        # CRITICAL FIX: Separate review_required from truly verified
        review_required = [f for f in verified if f.get('llm_final') == 'REVIEW_REQUIRED']
        truly_verified = [f for f in verified if f.get('llm_final') != 'REVIEW_REQUIRED']
        
        # Log results before returning
        logger.info(f"[{self.num_stages}-Stage] Results breakdown:")
        logger.info(f"  Verified (high confidence): {len(truly_verified)}")
        logger.info(f"  Review required (errors/low confidence): {len(review_required)}")
        logger.info(f"  False positives: {len(all_rejected)}")
        
        # Return as dictionary (CRITICAL FIX for checkpoint save bug)
        return {
            'verified': truly_verified,
            'false_positives': all_rejected,
            'review_required': review_required
        }
    
    def generate_executive_summary(self, stats: Dict[str, Any], top_findings: List[Dict[str, Any]]) -> str:
        """Generate executive summary using highest available LLM"""
        try:
            prompt = build_executive_summary_prompt(stats, top_findings)
            
            # Try Claude first (most capable)
            # BUGFIX: Guard against KeyError when no Anthropic stage is configured
            anthropic_client = self.clients.get('anthropic')
            if anthropic_client and anthropic_client.check_availability():
                response = anthropic_client.generate(prompt)
                if response.get('success'):
                    return response.get('text', '').strip()
            
            # Fallback to the last Ollama stage model
            ollama_client = self.clients.get('ollama')
            if ollama_client and ollama_client.check_availability():
                # Use the highest-numbered Ollama stage's model for best quality
                last_ollama_stage = None
                for stage_num in range(self.num_stages, 0, -1):
                    sk = f'stage{stage_num}'
                    if self.stages.get(sk, {}).get('provider') == 'ollama':
                        last_ollama_stage = sk
                        break
                if last_ollama_stage and last_ollama_stage in self.clients:
                    summary_client = self.clients[last_ollama_stage]
                else:
                    summary_client = ollama_client
                response = summary_client.query(prompt, temperature=0.3, max_tokens=300)
                if response:
                    return response.strip()
            
        except Exception as e:
            logger.error(f"[Summary] Failed to generate: {e}")
        
        return "Executive summary generation failed."
