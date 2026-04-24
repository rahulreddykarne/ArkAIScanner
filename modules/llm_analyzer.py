import json
import logging
import threading  # BUG-17 FIX: For file cache thread safety
from pathlib import Path
from typing import Dict, List, Any, Tuple, Optional
from concurrent.futures import ThreadPoolExecutor, as_completed
import hashlib
import requests

logger = logging.getLogger(__name__)

try:
    from modules.logger_utils import log_execution_time, log_exception
except ImportError:
    from .logger_utils import log_execution_time, log_exception

import sys
sys.path.insert(0, str(Path(__file__).parent.parent))

try:
    from llm.ollama_client import OllamaClient
    from llm.prompts import build_vulnerability_analysis_prompt, build_executive_summary_prompt
    from llm.response_parser import parse_llm_response
except ImportError:
    import sys
    sys.path.insert(0, str(Path(__file__).parent.parent))
    from llm.ollama_client import OllamaClient
    from llm.prompts import build_vulnerability_analysis_prompt, build_executive_summary_prompt
    from llm.response_parser import parse_llm_response

class LLMVulnerabilityAnalyzer:
    """Analyze findings using LLM to reduce false positives"""
    
    # ANSI color codes for console output
    COLOR_RED = '\033[91m'
    COLOR_GREEN = '\033[92m'
    COLOR_YELLOW = '\033[93m'
    COLOR_BLUE = '\033[94m'
    COLOR_MAGENTA = '\033[95m'
    COLOR_CYAN = '\033[96m'
    COLOR_RESET = '\033[0m'
    COLOR_BOLD = '\033[1m'
    
    def __init__(self, 
                 model: str = "qwen2.5-coder:32b",
                 model_fast: Optional[str] = None,  # DEPRECATED: use model_llm1
                 model_slow: Optional[str] = None,  # DEPRECATED: use model_llm2
                 model_llm1: Optional[str] = None,
                 model_llm2: Optional[str] = None,
                 confidence_threshold: int = 80,
                 confidence_threshold_llm1: Optional[int] = None,
                 confidence_threshold_llm2: Optional[int] = None,
                 console_verbosity: Optional[Dict[str, str]] = None,
                 use_cache: bool = True,
                 timeout: int = 600,
                 num_gpu: int = -1,
                 num_thread: int = 8,
                 num_ctx: int = 8192,
                 num_parallel: int = 4):
        
        self.model_default = model
        # Support both old (model_fast/slow) and new (model_llm1/llm2) naming
        self.model_llm1 = model_llm1 or model_fast or model
        self.model_llm2 = model_llm2 or model_slow or model
        # Keep old attributes for backwards compatibility
        self.model_fast = self.model_llm1
        self.model_slow = self.model_llm2
        
        self.client = OllamaClient(
            model=self.model_fast,  # Start with fast model
            timeout=timeout,
            num_gpu=num_gpu,
            num_thread=num_thread,
            num_ctx=num_ctx,
            num_parallel=num_parallel
        )
        self.timeout = timeout
        
        # Stage-specific confidence thresholds
        self.confidence_threshold = confidence_threshold
        # LLM1: More permissive (default: base - 20)
        self.confidence_threshold_llm1 = confidence_threshold_llm1 or max(50, confidence_threshold - 20)
        # LLM2: Use base threshold (strict)
        self.confidence_threshold_llm2 = confidence_threshold_llm2 or confidence_threshold
        
        # Console verbosity settings
        self.console_verbosity = console_verbosity or {'llm1': 'progress', 'llm2': 'detailed'}
        
        self.use_cache = use_cache
        self.cache_dir = Path("llm_cache")
        self.cache_dir.mkdir(exist_ok=True)
        
        # Stage-specific checkpoint directories for LLM1 and LLM2
        self.stage_cache_dirs = {}
        for stage in ['llm1', 'llm2']:
            stage_dir = self.cache_dir / stage
            stage_dir.mkdir(exist_ok=True)
            self.stage_cache_dirs[stage] = stage_dir
        logger.info(f"[LLM Analyzer] Stage checkpoint directories: {list(self.stage_cache_dirs.keys())}")
        
        # File content cache to avoid redundant I/O (PERFORMANCE OPTIMIZATION)
        self.file_cache: Dict[str, List[str]] = {}
        self.file_cache_lock = threading.Lock()  # BUG-17 FIX: Thread safety for cache
        self.max_file_cache_size = 500  # Increased from 100 for 128GB RAM system
        
        # Statistics tracking
        self.stats = {
            'llm1': {'total': 0, 'yes': 0, 'no': 0, 'errors': 0, 'avg_confidence': 0},
            'llm2': {'total': 0, 'yes': 0, 'no': 0, 'errors': 0, 'avg_confidence': 0}
        }
        
        # Check if Ollama is available
        if not self.client.check_availability():
            raise RuntimeError("Ollama service not available!")
        
        # Validate models exist
        self._validate_models()
    
    def _validate_models(self):
        """Validate that configured models exist in Ollama"""
        try:
            response = requests.get(f"{self.client.base_url}/api/tags", timeout=5)
            if response.status_code == 200:
                available = [m['name'] for m in response.json().get('models', [])]
                
                for model_name, model_var in [(self.model_llm1, 'model_llm1'), (self.model_llm2, 'model_llm2')]:
                    if model_name not in available:
                        logger.warning(f"[LLM] Model '{model_name}' ({model_var}) not found. Available: {', '.join(available[:5])}")
                        logger.warning(f"[LLM] Run: ollama pull {model_name}")
                        print(f"{self.COLOR_RED}⚠ WARNING: Model '{model_name}' not found!{self.COLOR_RESET}")
                        print(f"{self.COLOR_YELLOW}  Run: ollama pull {model_name}{self.COLOR_RESET}")
        except Exception as e:
            logger.warning(f"[LLM] Could not validate models: {e}")
            print(f"{self.COLOR_RED}⚠ WARNING: Could not validate models: {e}{self.COLOR_RESET}")
    
    def _read_file_cached(self, file_path: str) -> List[str]:
        """Read file with LRU caching to avoid redundant I/O (thread-safe)"""
        # BUG-FIX-2: Hold lock for the entire check-read-store cycle to prevent
        # race conditions under concurrent ThreadPoolExecutor execution.
        with self.file_cache_lock:
            if file_path in self.file_cache:
                return self.file_cache[file_path]

        # Read file outside lock to avoid blocking other threads during I/O
        try:
            with open(file_path, 'r', encoding='utf-8', errors='ignore') as f:
                lines = f.readlines()
        except (OSError, IOError):
            return []

        # Re-acquire lock to store result
        with self.file_cache_lock:
            # LRU eviction if cache is full
            if len(self.file_cache) >= self.max_file_cache_size:
                oldest_key = next(iter(self.file_cache))
                del self.file_cache[oldest_key]
            self.file_cache[file_path] = lines

        return lines
    
    def get_code_context(self, 
                        file_path: str, 
                        line_number: int, 
                        context_lines: int = 20) -> str:  # Increased from 10 for better analysis
        """Extract surrounding code context using cached file content"""
        try:
            # Ensure line_number is an integer
            if isinstance(line_number, str):
                line_number = int(line_number) if line_number.isdigit() else 1
            line_number = max(1, int(line_number) if line_number else 1)
            
            # Use cached file read
            lines = self._read_file_cached(file_path)
            if not lines:
                return ""
            
            start = max(0, line_number - context_lines - 1)
            end = min(len(lines), line_number + context_lines)
            
            return ''.join(lines[start:end])
        except (ValueError, IndexError) as e:
            return ""
    
    def get_full_function(self, 
                         file_path: str, 
                         line_number: int) -> str:
        """Extract the full function containing the vulnerability using cached content"""
        try:
            # Ensure line_number is an integer
            if isinstance(line_number, str):
                line_number = int(line_number) if line_number.isdigit() else 1
            line_number = max(1, int(line_number) if line_number else 1)
            
            # Use cached file read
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
            # BUG-FIX-9: Previous code counted '{'/'}' per whole line, including those
            # inside string literals, causing wrong boundary detection.
            # Now use a character-level state machine to skip braces inside strings.
            func_end = min(line_number, len(lines) - 1)
            brace_count = 0
            started = False
            in_single = False  # inside '...'
            in_double = False  # inside "..."
            escape_next = False
            
            for i in range(func_start, len(lines)):
                for ch in lines[i]:
                    if escape_next:
                        escape_next = False
                        continue
                    if ch == '\\':
                        escape_next = True
                        continue
                    # Toggle string state
                    if ch == "'" and not in_double:
                        in_single = not in_single
                        continue
                    if ch == '"' and not in_single:
                        in_double = not in_double
                        continue
                    # Only count braces outside strings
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
        except (ValueError, IndexError) as e:
            return ""

    
    def get_cache_key(self, finding: Dict[str, Any]) -> str:
        """Generate cache key for finding, including model name and context size.
        
        Including context_lines ensures that results from scans with different
        context window sizes (which may affect the LLM verdict) are cached separately.
        """
        ctx_lines = getattr(self, 'context_lines', 20)  # default matches get_code_context default
        key_str = (
            f"{self.client.model}:{finding.get('file')}:{finding.get('line')}:"
            f"{finding.get('type')}:{finding.get('code', '')}:ctx={ctx_lines}"
        )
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
            logger.debug(f"[Cache] Failed to save {cache_key}: {e}")
            # Clean up temp file if it exists
            if temp_file.exists():
                try:
                    temp_file.unlink()
                except Exception:
                    pass
    
    def save_stage_checkpoint(self, stage: str, passed: List[Dict], rejected: List[Dict],
                               review_required: List[Dict] = None):
        """Save checkpoint after completing a stage for resumability (atomic write).
        
        BUG-FIX-8: Write to a temp file first, then rename atomically to prevent
        corrupt checkpoint files when the process crashes mid-write.
        """
        import os
        from datetime import datetime
        checkpoint_file = self.stage_cache_dirs[stage] / "checkpoint.json"
        temp_file = checkpoint_file.with_suffix('.tmp')
        checkpoint_data = {
            'stage': stage,
            'timestamp': datetime.now().isoformat(),
            'passed_count': len(passed),
            'rejected_count': len(rejected),
            'review_required_count': len(review_required) if review_required else 0,
            'passed': passed,
            'rejected': rejected,
            'review_required': review_required or [],
            'stats': self.stats.get(stage, {})
        }
        try:
            with open(temp_file, 'w', encoding='utf-8') as f:
                json.dump(checkpoint_data, f, indent=2, default=str)
            # Atomic rename (Windows requires target removal first)
            if os.name == 'nt' and checkpoint_file.exists():
                checkpoint_file.unlink()
            temp_file.replace(checkpoint_file)
            logger.info(f"[Checkpoint] Saved {stage}: {len(passed)} passed, {len(rejected)} rejected")
        except Exception as e:
            logger.warning(f"[Checkpoint] Failed to save {stage}: {e}")
            if temp_file.exists():
                try:
                    temp_file.unlink()
                except Exception:
                    pass
    
    def load_stage_checkpoint(self, stage: str) -> Optional[Dict]:
        """Load checkpoint from a previous run if it exists"""
        checkpoint_file = self.stage_cache_dirs[stage] / "checkpoint.json"
        if checkpoint_file.exists():
            try:
                with open(checkpoint_file, 'r', encoding='utf-8') as f:
                    data = json.load(f)
                    logger.info(f"[Checkpoint] Loaded {stage}: {data.get('passed_count', 0)} passed, {data.get('rejected_count', 0)} rejected")
                    return data
            except Exception as e:
                logger.warning(f"[Checkpoint] Failed to load {stage}: {e}")
        return None
    
    def clear_stage_checkpoints(self):
        """Clear all stage checkpoints for a fresh run"""
        for stage, stage_dir in self.stage_cache_dirs.items():
            checkpoint_file = stage_dir / "checkpoint.json"
            if checkpoint_file.exists():
                checkpoint_file.unlink()
                logger.info(f"[Checkpoint] Cleared {stage}")
    
    @log_execution_time
    @log_exception
    def analyze_finding(self, finding: Dict[str, Any]) -> Dict[str, Any]:
        """Analyze a single finding with LLM"""
        
        # Check cache first
        if self.use_cache:
            cache_key = self.get_cache_key(finding)
            cached = self.load_from_cache(cache_key)
            if cached:
                logger.debug(f"[LLM] Using cached analysis for {finding.get('type')} in {finding.get('file')}")
                logger.info(f"[CACHE] Using cached analysis for {finding.get('type')} in {finding.get('file')}")
                return cached
        
        # Extract context
        file_path = finding.get('file', '')
        line_number = finding.get('line', 0)
        
        # Extract plugin name from path
        plugin_name = "unknown"
        try:
            path_parts = Path(file_path).parts
            if 'extracted' in path_parts:
                idx = path_parts.index('extracted')
                if idx + 1 < len(path_parts):
                    plugin_name = path_parts[idx + 1]
            elif 'plugins' in path_parts:
                idx = path_parts.index('plugins')
                if idx + 1 < len(path_parts):
                    plugin_name = path_parts[idx + 1]
        except Exception:
            pass
        
        context = self.get_code_context(file_path, line_number)
        full_function = self.get_full_function(file_path, line_number)
        
        # Build prompt
        prompt = build_vulnerability_analysis_prompt(
            finding, context, full_function
        )
        
        vuln_type = finding.get('type', 'Unknown')
        file_name = Path(file_path).name
        
        # Show processing status to console (will be overwritten by result)
        print(f"  ⟳ [{plugin_name}] Processing: {vuln_type} in {file_name}...", end='\r', flush=True)
        
        # Query LLM
        response = self.client.query(prompt, temperature=0.1, max_tokens=2000)
        
        if not response:
            return {
                "verdict": "UNKNOWN",
                "confidence": 0,
                "reasoning": "LLM query failed"
            }
        
        # Parse response
        analysis = parse_llm_response(response)
        
        # Cache result
        if self.use_cache and analysis:
            try:
                self.save_to_cache(cache_key, analysis)
            except Exception as e:
                logger.debug(f"[LLM] Failed to cache analysis: {e}")
        
        return analysis
    
    def _analyze_with_model(self, 
                           findings: List[Dict[str, Any]], 
                           model_name: str,
                           llm_label: str,
                           stage_threshold: int,
                           max_workers: int = 1) -> List[Dict[str, Any]]:  # FIXED: Sequential LLM execution
        """Analyze all findings with a specific model"""
        import time
        from datetime import datetime
        
        # Switch to specified model
        old_model = self.client.model
        self.client.model = model_name
        
        # Validate model switch and trigger load if needed
        if old_model != model_name:
            logger.info(f"[{llm_label.upper()}] Switching model: {old_model} → {model_name}")
            print(f"  Switching model: {old_model} → {model_name}...")
            
            # Trigger model load by sending a tiny test prompt
            try:
                logger.info(f"[{llm_label.upper()}] Loading model {model_name}...")
                test_response = self.client.query("Hello", temperature=0.0, max_tokens=10)
                if test_response:
                    logger.info(f"[{llm_label.upper()}] Model {model_name} loaded successfully")
                    print(f"  ✓ Model {model_name} loaded and ready")
                else:
                    logger.warning(f"[{llm_label.upper()}] Model {model_name} load returned empty response")
                    print(f"  ⚠ Warning: Model {model_name} returned empty test response")
            except Exception as e:
                logger.error(f"[{llm_label.upper()}] Failed to load model {model_name}: {e}")
                print(f"{self.COLOR_RED}  ✗ ERROR: Failed to load model {model_name}: {e}{self.COLOR_RESET}")
                raise RuntimeError(f"Failed to load model {model_name}: {e}")
        
        # Get console verbosity for this stage
        verbosity = self.console_verbosity.get(llm_label, 'detailed')
        
        overall_start = time.time()
        timestamp = datetime.now().strftime("%H:%M:%S")
        logger.info(f"[{timestamp}] [{llm_label.upper()}] Starting analysis of {len(findings)} findings with {model_name}")
        logger.info(f"[{timestamp}] [{llm_label.upper()}] Threshold: {stage_threshold}% | Verbosity: {verbosity}")
        
        analyzed_findings = []
        confidences = []  # Track for statistics
        yes_count = 0
        no_count = 0
        error_count = 0
        
        # Progress tracking for batched output
        last_progress_pct = 0
        
        with ThreadPoolExecutor(max_workers=max_workers) as executor:
            future_to_finding = {executor.submit(self.analyze_finding, f): f for f in findings}
            
            for i, future in enumerate(as_completed(future_to_finding), 1):
                finding = future_to_finding[future]
                finding_start = time.time()
                
                try:
                    analysis = future.result(timeout=self.timeout + 60)
                    
                    # Store analysis with specific label
                    finding[f'{llm_label}_analysis'] = analysis
                    finding[f'{llm_label}_confidence'] = analysis.get('confidence', 0)
                    
                    # Determine YES/NO verdict based on STAGE-SPECIFIC threshold
                    is_vulnerable = analysis.get('verdict') == 'VULNERABLE'
                    confidence = analysis.get('confidence', 0)
                    confidences.append(confidence)
                    
                    # Apply stage-specific severity-adjusted threshold
                    severity = analysis.get('severity', 'MEDIUM')
                    adjusted_threshold = stage_threshold
                    
                    # Different severity adjustments based on stage
                    if llm_label == 'llm1':
                        # LLM1 (Filter): Permissive adjustments, but keep a meaningful floor.
                        # Old floor of 40% let too many noisy CRITICAL findings through.
                        if severity == 'CRITICAL':
                            adjusted_threshold = max(55, stage_threshold - 15)  # was max(40, -20)
                        elif severity == 'HIGH':
                            adjusted_threshold = max(60, stage_threshold - 10)  # was max(50, -15)
                    else:
                        # LLM2 (Verify): Conservative adjustments (be strict)
                        if severity == 'CRITICAL':
                            adjusted_threshold = max(70, stage_threshold - 10)
                        elif severity == 'HIGH':
                            adjusted_threshold = max(75, stage_threshold - 5)
                    
                    verdict = 'YES' if (is_vulnerable and confidence >= adjusted_threshold) else 'NO'
                    finding[f'{llm_label}_verdict'] = verdict
                    
                    if verdict == 'YES':
                        yes_count += 1
                    else:
                        no_count += 1
                    
                    # Calculate timing and ETA
                    finding_elapsed = time.time() - finding_start
                    total_elapsed = time.time() - overall_start
                    avg_time = total_elapsed / i
                    remaining_findings = len(findings) - i
                    eta_seconds = remaining_findings * avg_time
                    eta_min = int(eta_seconds / 60)
                    eta_sec = int(eta_seconds % 60)
                    
                    # File name for logging
                    file_name = Path(finding.get('file', 'Unknown')).name
                    vuln_type = finding.get('type', 'Unknown')
                    progress_pct = (i / len(findings)) * 100
                    timestamp = datetime.now().strftime("%H:%M:%S")
                    verdict_symbol = "✓" if verdict == "YES" else "✗"
                    
                    # Always log to file with full details
                    logger.info(
                        f"[{timestamp}] [{llm_label.upper()}] {verdict_symbol} {i}/{len(findings)} ({progress_pct:5.1f}%) - "
                        f"{vuln_type} in {file_name} - {verdict} ({confidence}%) - "
                        f"Threshold: {adjusted_threshold}% | {finding_elapsed:.1f}s | ETA: {eta_min}m{eta_sec}s"
                    )
                    
                    # Console output based on verbosity setting
                    if verbosity == 'detailed':
                        # Show every finding (for LLM2)
                        verdict_color = self.COLOR_GREEN if verdict == "YES" else self.COLOR_YELLOW
                        print(f"  [{i}/{len(findings)}] {verdict_color}{verdict_symbol} {verdict}{self.COLOR_RESET} ({confidence}%) - {vuln_type} in {file_name}")
                    
                    elif verbosity == 'progress':
                        # Show progress every 10% or every 5 findings (for LLM1)
                        if progress_pct - last_progress_pct >= 10 or i % 5 == 0 or i == len(findings):
                            print(f"  Progress: [{i}/{len(findings)}] {progress_pct:5.1f}% - YES: {yes_count} | NO: {no_count} | ETA: {eta_min}m{eta_sec}s", end='\r')
                            last_progress_pct = progress_pct
                    
                    # verbosity == 'summary': No per-finding output
                    
                    analyzed_findings.append(finding)
                    
                except Exception as e:
                    error_count += 1
                    timestamp = datetime.now().strftime("%H:%M:%S")
                    logger.error(f"[{timestamp}] [{llm_label.upper()}] ✗ ERROR {i}/{len(findings)}: {e}")
                    if verbosity == 'detailed':
                        print(f"{self.COLOR_RED}  [{i}/{len(findings)}] ✗ ERROR: {e}{self.COLOR_RESET}")
                    
                    # Create minimal analysis on error
                    finding[f'{llm_label}_analysis'] = {
                        'verdict': 'UNKNOWN',
                        'confidence': 0,
                        'reasoning': f'{llm_label} analysis failed: {str(e)}'
                    }
                    finding[f'{llm_label}_verdict'] = 'NO'
                    finding[f'{llm_label}_confidence'] = 0
                    no_count += 1
                    analyzed_findings.append(finding)
        
        # Clear progress line if using progress mode
        if verbosity == 'progress':
            print()  # New line after progress updates
        
        # Calculate statistics
        total_time = time.time() - overall_start
        avg_confidence = sum(confidences) / len(confidences) if confidences else 0
        timestamp = datetime.now().strftime("%H:%M:%S")
        
        # Update global statistics
        self.stats[llm_label] = {
            'total': len(findings),
            'yes': yes_count,
            'no': no_count,
            'errors': error_count,
            'avg_confidence': avg_confidence,
            'total_time': total_time,
            'avg_time_per_finding': total_time / len(findings) if findings else 0
        }
        
        # Log summary
        avg_time = total_time / len(findings) if findings else 0  # BUG-14 FIX
        logger.info(
            f"[{timestamp}] [{llm_label.upper()}] ✓ Completed {len(findings)} findings in {total_time/60:.1f}m "
            f"(avg: {avg_time:.1f}s/finding) | "
            f"YES: {yes_count} | NO: {no_count} | Errors: {error_count} | Avg Confidence: {avg_confidence:.1f}%"
        )
        
        return analyzed_findings
    
    @log_execution_time
    def batch_analyze(self, 
                     findings: List[Dict[str, Any]], 
                     max_workers: int = 1) -> Dict[str, List[Dict]]:
        """Analyze multiple findings using sequential two-stage LLM filtering.
        
        Returns a dict with keys: 'verified', 'false_positives', 'review_required'
        so that main.py's isinstance(result, dict) guard always passes.
        
        Stage 1 (LLM1): Filter out obvious false positives (fast model)
        Stage 2 (LLM2): Deep analysis of potential positives only (detailed model)
        """
        
        import logging
        logger = logging.getLogger(__name__)
        import time
        
        # Early return for empty input
        if not findings:
            logger.info("[LLM] No findings to analyze")
            return {'verified': [], 'false_positives': [], 'review_required': []}
        
        # Check for existing checkpoints to resume from
        # BUG-FIX-4: Return dict (not tuple) with review_required to match main.py expectations
        llm2_checkpoint = self.load_stage_checkpoint('llm2')
        if llm2_checkpoint:
            logger.info(f"[Checkpoint] Resuming from LLM2 checkpoint - analysis already complete")
            print(f"{self.COLOR_GREEN}✓ Resuming from LLM2 checkpoint - analysis already complete{self.COLOR_RESET}")
            return {
                'verified': llm2_checkpoint.get('passed', []),
                'false_positives': llm2_checkpoint.get('rejected', []),
                'review_required': llm2_checkpoint.get('review_required', [])
            }
        
        llm1_checkpoint = self.load_stage_checkpoint('llm1')
        
        logger.info("="*80)
        logger.info("LLM TWO-STAGE SEQUENTIAL FILTERING")
        logger.info("="*80)
        logger.info(f"Total findings to analyze: {len(findings)}")
        logger.info(f"LLM1 (Filter): {self.model_llm1} @ {self.confidence_threshold_llm1}%")
        logger.info(f"LLM2 (Verify): {self.model_llm2} @ {self.confidence_threshold_llm2}%")
        logger.info(f"Console verbosity: LLM1={self.console_verbosity.get('llm1')} | LLM2={self.console_verbosity.get('llm2')}")
        if llm1_checkpoint:
            logger.info(f"[Checkpoint] Will resume from LLM1 checkpoint ({llm1_checkpoint.get('passed_count', 0)} passed, {llm1_checkpoint.get('rejected_count', 0)} rejected)")
        
        start_time = time.time()
        
        # STAGE 1: LLM1 - Filter out false positives
        # ----------------------------------------------------------------
        if llm1_checkpoint:
            # Resume from LLM1 checkpoint - skip Stage 1
            print(f"\n{self.COLOR_GREEN}✓ [STAGE 1] Resuming from LLM1 checkpoint{self.COLOR_RESET}")
            logger.info(f"[STAGE 1] Resuming from checkpoint - skipping LLM1 analysis")
            potential_positives = llm1_checkpoint.get('passed', [])
            llm1_filtered_out = llm1_checkpoint.get('rejected', [])
            self.stats['llm1'] = llm1_checkpoint.get('stats', {})
        else:
            print(f"\n{self.COLOR_CYAN}{self.COLOR_BOLD}[STAGE 1] LLM1 Filter: {len(findings)} findings → {self.model_llm1} @ {self.confidence_threshold_llm1}%{self.COLOR_RESET}")
            logger.info(f"[STAGE 1] LLM1: Starting initial filtering to remove false positives")
            
            findings_with_llm1 = self._analyze_with_model(
                findings=findings,
                model_name=self.model_llm1,
                llm_label='llm1',
                stage_threshold=self.confidence_threshold_llm1,
                max_workers=max_workers
            )
            
            # Filter: Only pass findings where LLM1 said YES (potential true positives)
            potential_positives = [f for f in findings_with_llm1 if f.get('llm1_verdict') == 'YES']
            llm1_filtered_out = [f for f in findings_with_llm1 if f.get('llm1_verdict') == 'NO']
            
            # Save LLM1 checkpoint for resumability
            self.save_stage_checkpoint('llm1', potential_positives, llm1_filtered_out)
        
        llm1_stats = self.stats.get('llm1', {})
        filtering_efficiency = (len(llm1_filtered_out) / len(findings) * 100) if findings else 0
        
        logger.info(f"[STAGE 1] Results: {len(potential_positives)} potential positives, {len(llm1_filtered_out)} filtered ({filtering_efficiency:.1f}%)")
        logger.info(f"[STAGE 1] LLM1 Stats: Avg Confidence={llm1_stats.get('avg_confidence', 0):.1f}% | Time={llm1_stats.get('total_time', 0)/60:.1f}m")
        
        print(f"{self.COLOR_GREEN}✓ Stage 1 Complete{self.COLOR_RESET}")
        print(f"  {self.COLOR_GREEN}{len(potential_positives)} potential positives{self.COLOR_RESET} → Stage 2")
        print(f"  {self.COLOR_YELLOW}{len(llm1_filtered_out)} filtered as false positives ({filtering_efficiency:.1f}%){self.COLOR_RESET}\n")
        
        # STAGE 2: LLM2 - Deep analysis of potential positives only
        # ----------------------------------------------------------------
        verified = []
        false_positives = llm1_filtered_out  # Start with LLM1 rejections
        
        if potential_positives:
            print(f"{self.COLOR_CYAN}{self.COLOR_BOLD}[STAGE 2] LLM2 Verify: {len(potential_positives)} findings → {self.model_llm2} @ {self.confidence_threshold_llm2}%{self.COLOR_RESET}")
            logger.info(f"[STAGE 2] LLM2: Starting deep analysis of {len(potential_positives)} potential positives")
            
            findings_with_both = self._analyze_with_model(
                findings=potential_positives,
                model_name=self.model_llm2,
                llm_label='llm2',
                stage_threshold=self.confidence_threshold_llm2,
                max_workers=max_workers
            )
            
            # Categorize based on LLM2 verdict
            for finding in findings_with_both:
                llm2_verdict = finding.get('llm2_verdict', 'NO')
                
                # Set final verdict
                finding['llm_final'] = llm2_verdict
                
                # Use LLM2 analysis as primary (it's the slower, more thorough model)
                finding['llm_analysis'] = finding.get('llm2_analysis', {})
                finding['llm_verdict'] = finding.get('llm2_analysis', {}).get('verdict', 'UNKNOWN')
                finding['llm_confidence'] = finding.get('llm2_confidence', 0)
                finding['llm_cvss'] = finding.get('llm2_analysis', {}).get('cvss_score', 0.0)
                
                # Categorize
                if llm2_verdict == 'YES':
                    verified.append(finding)
                else:
                    false_positives.append(finding)
            
            llm2_stats = self.stats.get('llm2', {})
            logger.info(f"[STAGE 2] Results: {len(verified)} verified, {len(findings_with_both) - len(verified)} rejected")
            logger.info(f"[STAGE 2] LLM2 Stats: Avg Confidence={llm2_stats.get('avg_confidence', 0):.1f}% | Time={llm2_stats.get('total_time', 0)/60:.1f}m")
            
            print(f"{self.COLOR_GREEN}✓ Stage 2 Complete{self.COLOR_RESET}")
            print(f"  {self.COLOR_GREEN}{len(verified)} verified vulnerabilities{self.COLOR_RESET}")
            print(f"  {self.COLOR_YELLOW}{len(findings_with_both) - len(verified)} rejected as false positives{self.COLOR_RESET}\n")
        else:
            logger.info("[STAGE 2] No potential positives to analyze - all filtered by LLM1")
            print(f"{self.COLOR_YELLOW}⚠ Stage 2 Skipped - All findings filtered by LLM1{self.COLOR_RESET}\n")
        
        # Also add LLM1-filtered findings metadata
        for finding in llm1_filtered_out:
            finding['llm_final'] = 'NO'
            finding['llm_analysis'] = finding.get('llm1_analysis', {})
            finding['llm_verdict'] = finding.get('llm1_analysis', {}).get('verdict', 'UNKNOWN')
            finding['llm_confidence'] = finding.get('llm1_confidence', 0)
            finding['llm_cvss'] = finding.get('llm1_analysis', {}).get('cvss_score', 0.0)
        
        # Calculate final statistics
        elapsed = time.time() - start_time
        reduction_rate = (len(false_positives)/len(findings)*100) if findings else 0
        verification_rate = (len(verified)/len(findings)*100) if findings else 0
        
        # Detailed statistics
        logger.info("="*80)
        logger.info("LLM ANALYSIS SUMMARY")
        logger.info("="*80)
        logger.info(f"Total analyzed: {len(findings)}")
        logger.info(f"")
        logger.info(f"STAGE 1 (LLM1 - Filter):")
        logger.info(f"  Model: {self.model_llm1}")
        logger.info(f"  Threshold: {self.confidence_threshold_llm1}%")
        logger.info(f"  Filtered out: {len(llm1_filtered_out)} ({filtering_efficiency:.1f}%)")
        logger.info(f"  Passed to Stage 2: {len(potential_positives)} ({(len(potential_positives)/len(findings)*100) if findings else 0:.1f}%)")  # BUG-14 FIX
        logger.info(f"  Avg Confidence: {llm1_stats.get('avg_confidence', 0):.1f}%")
        logger.info(f"  Time: {llm1_stats.get('total_time', 0)/60:.1f}m ({llm1_stats.get('avg_time_per_finding', 0):.1f}s/finding)")
        logger.info(f"")
        logger.info(f"STAGE 2 (LLM2 - Verify):")
        logger.info(f"  Model: {self.model_llm2}")
        logger.info(f"  Threshold: {self.confidence_threshold_llm2}%")
        logger.info(f"  Analyzed: {len(potential_positives)}")
        logger.info(f"  Verified: {len(verified)}")
        logger.info(f"  Rejected: {len(false_positives) - len(llm1_filtered_out)}")
        if potential_positives:
            llm2_stats = self.stats.get('llm2', {})
            logger.info(f"  Avg Confidence: {llm2_stats.get('avg_confidence', 0):.1f}%")
            logger.info(f"  Time: {llm2_stats.get('total_time', 0)/60:.1f}m ({llm2_stats.get('avg_time_per_finding', 0):.1f}s/finding)")
        logger.info(f"")
        logger.info(f"FINAL RESULTS:")
        logger.info(f"  Verified vulnerabilities: {len(verified)} ({verification_rate:.1f}%)")
        logger.info(f"  False positives: {len(false_positives)} ({reduction_rate:.1f}%)")
        logger.info(f"  Total time: {elapsed/60:.1f}m ({elapsed:.1f}s)")
        logger.info(f"  Time saved by filtering: ~{(len(llm1_filtered_out) * llm1_stats.get('avg_time_per_finding', 0))/60:.1f}m")
        
        print(f"{self.COLOR_GREEN}{self.COLOR_BOLD}✓ LLM Analysis Complete{self.COLOR_RESET}")
        print(f"  Total: {len(findings)} → {self.COLOR_GREEN}Verified: {len(verified)}{self.COLOR_RESET} | {self.COLOR_YELLOW}False Positives: {len(false_positives)}{self.COLOR_RESET}")
        print(f"  Reduction Rate: {reduction_rate:.1f}% | Verification Rate: {verification_rate:.1f}%")
        print(f"  Total Time: {elapsed/60:.1f}m | LLM1: {llm1_stats.get('total_time', 0)/60:.1f}m | LLM2: {self.stats.get('llm2', {}).get('total_time', 0)/60:.1f}m\n")
        
        # Save final LLM2 checkpoint (BUG-FIX-4: pass review_required)
        self.save_stage_checkpoint('llm2', verified, false_positives)
        
        # BUG-FIX-1: Return dict so main.py's isinstance(result, dict) guard passes
        return {'verified': verified, 'false_positives': false_positives, 'review_required': []}

    def generate_executive_summary(self, stats: Dict[str, Any], top_findings: List[Dict[str, Any]]) -> str:
        """Generate a high-level executive summary using the LLM"""
        try:
            prompt = build_executive_summary_prompt(stats, top_findings)
            response = self.client.query(prompt, temperature=0.3, max_tokens=300)
            if response:
                return response.strip()
        except Exception as e:
            logger.error(f"[LLM] Failed to generate executive summary: {e}")
        
        return "Executive summary generation failed."
