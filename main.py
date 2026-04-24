#!/usr/bin/env python3
"""
Main orchestrator for multi-stage vulnerability scanning with LLM integration
"""

import sys
import os
# Tools should be in system PATH or configured via environment
# Users can set WPSCANNER_TOOLS_PATH if needed
if 'WPSCANNER_TOOLS_PATH' in os.environ:
    os.environ['PATH'] += os.pathsep + os.environ['WPSCANNER_TOOLS_PATH']
sys.stdout.reconfigure(encoding='utf-8')
import json
import time
import yaml
import logging
import argparse
import subprocess
from pathlib import Path
from datetime import datetime
from typing import List, Dict, Any, Optional

# Add parent directory to path for importing existing modules
sys.path.insert(0, str(Path(__file__).parent.parent))

from modules.stage1_scanners import Stage1Scanner
from modules.stage2_scanners import Stage2Scanner
from modules.aggregator import ResultAggregator
from modules.llm_analyzer import LLMVulnerabilityAnalyzer
from modules.prioritizer import VulnerabilityPrioritizer
from modules.exploit_generator import ExploitGenerator
from modules.reporter import ReportGenerator
from modules.metadata_extractor import PluginMetadataExtractor, IncrementalScanCache
from modules.cve_generator import CVETemplateGenerator
from modules.console_output import ConsolePrinter
from modules.database import ScanDatabase
from modules.resource_manager import ResourceManager
from modules.ollama_manager import OllamaManager

try:
    from colorama import init, Fore, Style, Back
    init(autoreset=True)
except ImportError:
    # Fallback if colorama not installed
    class Fore:
        CYAN = ""
        GREEN = ""
        YELLOW = ""
        RED = ""
        RESET = ""
        BLUE = ""
        MAGENTA = ""
    class Style:
        BRIGHT = ""
        RESET_ALL = ""
    class Back:
        RED = ""

class ColoredFormatter(logging.Formatter):
    """Custom formatter for colored console output"""
    
    FORMAT = "%(asctime)s - %(levelname)s - [%(name)s] - %(message)s"
    
    COLORS = {
        logging.DEBUG: Fore.CYAN,
        logging.INFO: Fore.GREEN,
        logging.WARNING: Fore.YELLOW,
        logging.ERROR: Fore.RED,
        logging.CRITICAL: Fore.RED + Style.BRIGHT
    }

    def format(self, record):
        log_fmt = self.COLORS.get(record.levelno, "") + self.FORMAT + Style.RESET_ALL
        formatter = logging.Formatter(log_fmt, datefmt='%H:%M:%S')
        return formatter.format(record)

# Enhanced logging setup
def setup_logging(verbose: bool = False, log_dir: Path = None):
    """Setup comprehensive logging with file and console handlers"""
    
    if log_dir is None:
        log_dir = Path("./logs")
    log_dir.mkdir(parents=True, exist_ok=True)
    
    # Determine log level - default to INFO, but allow DEBUG via verbose flag
    # Always log DEBUG to file for troubleshooting
    log_level = logging.DEBUG if verbose else logging.INFO
    
    # Create formatters
    detailed_formatter = logging.Formatter(
        '%(asctime)s - %(name)s - %(levelname)s - [%(filename)s:%(lineno)d] - %(message)s',
        datefmt='%Y-%m-%d %H:%M:%S'
    )
    console_formatter = ColoredFormatter(
        '%(asctime)s - %(levelname)s - [%(name)s] - %(message)s',
        datefmt='%H:%M:%S'
    )
    
    # Root logger
    root_logger = logging.getLogger()
    root_logger.setLevel(log_level)
    
    # Remove existing handlers
    root_logger.handlers.clear()
    
    # Console handler (stderr)
    console_handler = logging.StreamHandler()
    console_handler.setLevel(log_level)
    console_handler.setFormatter(console_formatter)
    root_logger.addHandler(console_handler)
    
    # File handler - detailed log
    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    log_file = log_dir / f"wpscanner_{timestamp}.log"
    file_handler = logging.FileHandler(log_file, encoding='utf-8')
    file_handler.setLevel(logging.DEBUG)  # Always DEBUG to file
    file_handler.setFormatter(detailed_formatter)
    root_logger.addHandler(file_handler)
    
    # Error log file - only errors and above
    error_log_file = log_dir / f"wpscanner_errors_{timestamp}.log"
    error_handler = logging.FileHandler(error_log_file, encoding='utf-8')
    error_handler.setLevel(logging.ERROR)
    error_handler.setFormatter(detailed_formatter)
    root_logger.addHandler(error_handler)
    
    # Performance log file
    perf_log_file = log_dir / f"wpscanner_performance_{timestamp}.log"
    perf_handler = logging.FileHandler(perf_log_file, encoding='utf-8')
    perf_handler.setLevel(logging.INFO)
    perf_handler.setFormatter(detailed_formatter)
    perf_logger = logging.getLogger('performance')
    perf_logger.addHandler(perf_handler)
    perf_logger.setLevel(logging.INFO)
    perf_logger.propagate = False
    
    logger = logging.getLogger(__name__)
    logger.info(f"Logging initialized - Level: {logging.getLevelName(log_level)}")
    logger.info(f"Detailed log: {log_file}")
    logger.info(f"Error log: {error_log_file}")
    logger.info(f"Performance log: {perf_log_file}")
    
    return log_file, error_log_file, perf_log_file

logger = logging.getLogger(__name__)


# ============================================================================
# LOW PRIORITY FIX: Stage Number Constants
# Replace magic numbers with named constants for better maintainability
# ============================================================================

# Stage execution order constants (LOW-001 FIX: Use these instead of magic numbers)
STAGE_1_FAST_SCAN = 1
STAGE_2_INTENSIVE_SCAN = 2
STAGE_3_AGGREGATION = 3
STAGE_4_LLM_ANALYSIS = 4
STAGE_5_PRIORITIZATION = 5
STAGE_6_EXPLOIT_GEN = 6
STAGE_7_REPORTING = 7

# Stage name to number mapping
STAGE_MAP = {
    'stage1': STAGE_1_FAST_SCAN,
    'fast': STAGE_1_FAST_SCAN,
    'stage2': STAGE_2_INTENSIVE_SCAN,
    'intensive': STAGE_2_INTENSIVE_SCAN,
    'stage3': STAGE_3_AGGREGATION,
    'aggregation': STAGE_3_AGGREGATION,
    'agg': STAGE_3_AGGREGATION,
    'stage4': STAGE_4_LLM_ANALYSIS,
    'llm': STAGE_4_LLM_ANALYSIS,
    'stage5': STAGE_5_PRIORITIZATION,
    'prioritization': STAGE_5_PRIORITIZATION,
    'priority': STAGE_5_PRIORITIZATION,
    'stage6': STAGE_6_EXPLOIT_GEN,
    'exploit_gen': STAGE_6_EXPLOIT_GEN,
    'exploit': STAGE_6_EXPLOIT_GEN,
    'stage7': STAGE_7_REPORTING,
    'reporting': STAGE_7_REPORTING,
    'report': STAGE_7_REPORTING
}
STAGE_NAMES = list(STAGE_MAP.keys()) # For argparse choices

# Stage count for validation
MIN_STAGE = STAGE_1_FAST_SCAN
MAX_STAGE = STAGE_7_REPORTING


class CheckpointManager:
    """Manage scan checkpoints for resume functionality"""
    
    def __init__(self, checkpoint_dir: Path):
        self.checkpoint_dir = checkpoint_dir
        self.checkpoint_dir.mkdir(parents=True, exist_ok=True)
    
    def save_checkpoint(self, stage: str, data: Any) -> None:
        """Save checkpoint for a stage with atomic write (prevents corruption on crash)"""
        checkpoint_file = self.checkpoint_dir / f"{stage}_complete.json"
        temp_file = checkpoint_file.with_suffix('.tmp')
        
        try:
            # Write to temporary file first (atomic operation)
            checkpoint_data = {
                'stage': stage,
                'timestamp': datetime.now().isoformat(),
                'data': data
            }
            
            with open(temp_file, 'w', encoding='utf-8') as f:
                json.dump(checkpoint_data, f, default=str, indent=2)
                # Ensure data is written to disk before closing
                f.flush()
                if hasattr(f, 'fileno'):
                    try:
                        os.fsync(f.fileno())
                    except (OSError, AttributeError):
                        pass  # fsync may not be available on all platforms
            
            # Atomic rename (works on both Windows and Unix)
            if os.name == 'nt':  # Windows
                # On Windows, rename won't work if target exists, so delete first
                if checkpoint_file.exists():
                    checkpoint_file.unlink()
            temp_file.replace(checkpoint_file)
            
            # Verify the saved file
            if checkpoint_file.exists() and checkpoint_file.stat().st_size > 0:
                logger.info(f"[Checkpoint] Saved: {stage} ({checkpoint_file.stat().st_size:,} bytes)")
            else:
                raise IOError(f"Checkpoint file verification failed for {stage}")
                
        except Exception as e:
            logger.error(f"[Checkpoint] Failed to save {stage}: {e}", exc_info=True)
            # Clean up temp file if it exists
            if temp_file.exists():
                try:
                    temp_file.unlink()
                except Exception:
                    pass
            raise
    
    def load_checkpoint(self, stage: str) -> Optional[Any]:
        """Load checkpoint for a stage
        
        Returns:
            Checkpoint data if valid, None otherwise
        """
        checkpoint_file = self.checkpoint_dir / f"{stage}_complete.json"
        if checkpoint_file.exists():
            try:
                # Validate file size (should not be empty)
                file_size = checkpoint_file.stat().st_size
                if file_size == 0:
                    logger.error(f"[Checkpoint] {stage} checkpoint file is empty (0 bytes)")
                    return None
                
                with open(checkpoint_file, 'r', encoding='utf-8') as f:
                    data = json.load(f)
                    
                # Validate structure - should have 'data' key or be the data itself
                if isinstance(data, dict) and 'data' in data:
                    checkpoint_data = data.get('data')
                    logger.info(f"[Checkpoint] Loaded: {stage} ({file_size:,} bytes)")
                    return checkpoint_data
                else:
                    # Old format or direct data
                    logger.info(f"[Checkpoint] Loaded: {stage} ({file_size:,} bytes, legacy format)")
                    return data
                    
            except json.JSONDecodeError as e:
                logger.error(f"[Checkpoint] JSON decode error in {stage}: {e}")
                logger.error(f"[Checkpoint] File may be corrupted. Consider deleting: {checkpoint_file}")
                return None
            except IOError as e:
                logger.error(f"[Checkpoint] IO error loading {stage}: {e}")
                return None
            except Exception as e:
                logger.error(f"[Checkpoint] Unexpected error loading {stage}: {e}", exc_info=True)
                return None
        return None
    
    def stage_complete(self, stage: str) -> bool:
        """Check if a stage is complete"""
        checkpoint_file = self.checkpoint_dir / f"{stage}_complete.json"
        return checkpoint_file.exists()
    
    def clear_checkpoints(self) -> None:
        """Clear all checkpoints"""
        for f in self.checkpoint_dir.glob("*_complete.json"):
            f.unlink()
        logger.info("[Checkpoint] Cleared all checkpoints")
    
    # ========================================================================
    # MEDIUM PRIORITY FIX: Checkpoint Freshness Validation
    # Warn if checkpoints are older than a threshold to prevent stale data
    # ========================================================================
    
    def check_checkpoint_age(self, stage: str, max_age_hours: int = 24) -> tuple:
        """Check if checkpoint is fresh enough.
        
        Args:
            stage: Stage name
            max_age_hours: Maximum acceptable age in hours (default 24)
            
        Returns:
            (is_fresh, age_hours): True if fresh, age in hours
        """
        checkpoint_file = self.checkpoint_dir / f"{stage}_complete.json"
        if not checkpoint_file.exists():
            return True, 0  # No checkpoint = fresh (won't be used)
        
        import time
        file_time = checkpoint_file.stat().st_mtime
        current_time = time.time()
        age_seconds = current_time - file_time
        age_hours = age_seconds / 3600
        
        is_fresh = age_hours <= max_age_hours
        return is_fresh, age_hours
    
    def warn_if_stale(self, stage: str, max_age_hours: int = 24, config: Dict = None) -> None:
        """Warn user if checkpoint is stale"""
        
        # MED-006 FIX: Use configurable threshold
        if config:
            max_age_hours = config.get('scan', {}).get('checkpoint_max_age_hours', max_age_hours)

        is_fresh, age_hours = self.check_checkpoint_age(stage, max_age_hours)
        
        if not is_fresh:
            logger.warning(f"[Checkpoint] WARNING: {stage} checkpoint is {age_hours:.1f} hours old (max: {max_age_hours})")
            logger.warning(f"[Checkpoint] Consider running a fresh scan or using --no-resume")
            print(f"\n⚠️  WARNING: Checkpoint '{stage}' is {age_hours:.1f} hours old")
            print(f"   This may contain stale data from a previous scan.")
            print(f"   Consider: python main.py (fresh scan)\n")
        else:
            if age_hours > 0:
                logger.info(f"[Checkpoint] {stage} checkpoint is {age_hours:.1f} hours old (fresh)")


class VulnerabilityPipeline:
    """Main pipeline orchestrator"""
    
    def __init__(self, config_path: str = "config.yaml", resume: bool = True, 
                 config_overrides: Dict[str, Any] = None,
                 start_stage: str = None, end_stage: str = None):
        # Load configuration
        config_path = Path(config_path)
        if not config_path.exists():
            logger.error(f"Config file not found: {config_path}")
            sys.exit(1)
        
        with open(config_path, encoding='utf-8') as f:
            self.config = yaml.safe_load(f) or {}
        
        # Validate configuration structure and values
        try:
            from modules.config_validator import validate_config
            validate_config(self.config)
        except Exception as e:
            logger.error(f"[INIT] Configuration validation failed: {e}")
            logger.error(f"[INIT] Please check {config_path} for errors")
            sys.exit(1)
            
        # Apply overrides if provided
        if config_overrides:
            self._apply_overrides(self.config, config_overrides)
        
        # =======================================================================
        # ARCH-005 FIX: Graceful Shutdown Handlers
        # Handle SIGINT (Ctrl+C) and SIGTERM (kill) gracefully
        # =======================================================================
        import signal
        
        def shutdown_handler(signum, frame):
            logger.warning(f"\n[SHUTDOWN] Received signal {signum}, shutting down gracefully...")
            logger.info("[SHUTDOWN] Saving current state and closing connections...")
            
            # Close database connections
            if hasattr(self, 'db') and self.db:
                try:
                    logger.info("[SHUTDOWN] Closing database...")
                    self.db.close()
                except Exception as e:
                    logger.error(f"[SHUTDOWN] Error closing database: {e}")
            
            logger.info("[SHUTDOWN] Cleanup complete. Exiting...")
            sys.exit(0)
        
        # Register signal handlers (with defensive checks for Windows)
        try:
            signal.signal(signal.SIGINT, shutdown_handler)  # Ctrl+C
            logger.debug("[INIT] Registered SIGINT handler")
        except (AttributeError, ValueError) as e:
            logger.warning(f"[INIT] Could not register SIGINT handler: {e}")
        
        try:
            if hasattr(signal, 'SIGTERM'):  # SIGTERM not available on all platforms
                signal.signal(signal.SIGTERM, shutdown_handler)  # kill
                logger.debug("[INIT] Registered SIGTERM handler")
        except (AttributeError, ValueError) as e:
            logger.debug(f"[INIT] SIGTERM handler not available: {e}")
        
        logger.info("[INIT] Graceful shutdown handlers registered")
        
        # Ensure required config sections exist with defaults
        if 'scan' not in self.config:
            self.config['scan'] = {}
        if 'llm' not in self.config:
            self.config['llm'] = {'enabled': False}
        if 'exploits' not in self.config:
            self.config['exploits'] = {'enabled': False}
        if 'reporting' not in self.config:
            self.config['reporting'] = {'formats': ['json', 'html']}
        if 'prioritization' not in self.config:
            self.config['prioritization'] = {}
        
        # Get paths with defaults
        scan_config = self.config['scan']
        self.plugins_dir = Path(scan_config.get('plugins_directory', './plugins'))
        self.output_dir = Path(scan_config.get('output_directory', './output'))
        self.checkpoint_dir = Path(scan_config.get('checkpoint_directory', './checkpoints'))
        self.resume = resume
        
        # ========================================================================
        # MEDIUM PRIORITY FIX: Validate Stage Range
        # Ensure user doesn't specify invalid stage numbers
        # ========================================================================
        
        # Stage selection boundaries
        self.start_stage_num = STAGE_MAP.get(start_stage, MIN_STAGE) if start_stage else MIN_STAGE
        self.end_stage_num = STAGE_MAP.get(end_stage, MAX_STAGE) if end_stage else MAX_STAGE
        
        # Validate stage numbers
        if start_stage and self.start_stage_num is None:
            logger.error(f"[INIT] Invalid start_stage: '{start_stage}'")
            logger.error(f"[INIT] Valid stage names: {list(STAGE_MAP.keys())}")
            sys.exit(1)
        
        if end_stage and self.end_stage_num is None:
            logger.error(f"[INIT] Invalid end_stage: '{end_stage}'")
            logger.error(f"[INIT] Valid stage names: {list(STAGE_MAP.keys())}")
            sys.exit(1)
        
        # Validate stage number range using constants
        if not (MIN_STAGE <= self.start_stage_num <= MAX_STAGE):
            logger.error(f"[INIT] start_stage_num out of range: {self.start_stage_num} (must be {MIN_STAGE}-{MAX_STAGE})")
            sys.exit(1)
        
        if not (MIN_STAGE <= self.end_stage_num <= MAX_STAGE):
            logger.error(f"[INIT] end_stage_num out of range: {self.end_stage_num} (must be {MIN_STAGE}-{MAX_STAGE})")
            sys.exit(1)
        
        # Ensure start <= end
        if self.start_stage_num > self.end_stage_num:
            logger.error(f"[INIT] Invalid stage range: start_stage ({self.start_stage_num}) > end_stage ({self.end_stage_num})")
            logger.error(f"[INIT] start_stage must be <= end_stage")
            sys.exit(1)
        
        # Log stage selection if specified
        if start_stage or end_stage:
            start_name = start_stage or 'stage1'
            end_name = end_stage or 'reporting'
            logger.info(f"[INIT] Stage selection: {start_name} (#{self.start_stage_num}) to {end_name} (#{self.end_stage_num})")
            logger.info(f"[INIT] Stage range validated: {self.start_stage_num} to {self.end_stage_num}")
        
        # ========================================================================
        # CONFIG PRIORITY FIX: Validate Output Directory Permissions
        # Check write permissions early to fail fast
        # ========================================================================
        
        # Create directories
        self.output_dir.mkdir(parents=True, exist_ok=True)
        self.checkpoint_dir.mkdir(parents=True, exist_ok=True)
        
        # Test write permissions
        try:
            test_file = self.output_dir / ".write_test"
            test_file.write_text("test")
            test_file.unlink()
            logger.info(f"[INIT] Output directory writable: {self.output_dir}")
        except (PermissionError, OSError) as e:
            logger.error(f"[INIT] Output directory not writable: {self.output_dir}")
            logger.error(f"[INIT] Error: {e}")
            logger.error(f"[INIT] Please check directory permissions")
            sys.exit(1)
        
        try:
            test_file = self.checkpoint_dir / ".write_test"
            test_file.write_text("test")
            test_file.unlink()
            logger.info(f"[INIT] Checkpoint directory writable: {self.checkpoint_dir}")
        except (PermissionError, OSError) as e:
            logger.error(f"[INIT] Checkpoint directory not writable: {self.checkpoint_dir}")
            logger.error(f"[INIT] Error: {e}")
            logger.error(f"[INIT] Please check directory permissions")
            sys.exit(1)
        
        # Initialize checkpoint manager
        self.checkpoints = CheckpointManager(self.checkpoint_dir)
        
        # Initialize components lazily
        self._stage1 = None
        self._stage2 = None
        self._aggregator = None
        self._llm_analyzer = None
        self._prioritizer = None
        self._exploit_gen = None
        self._reporter = None
        
        # Initialize non-lazy components
        self.metadata_extractor = PluginMetadataExtractor(self.output_dir)
        self.scan_cache = IncrementalScanCache(self.output_dir)
        self.cve_generator = CVETemplateGenerator(self.output_dir)
        self.console = ConsolePrinter()
        self.plugin_metadata: Dict[str, Dict] = {}
        
        # ========================================================================
        # LOW PRIORITY FIX: Performance Logger Created Once
        # Store as instance variable to avoid recreating multiple times
        # ========================================================================
        self.perf_logger = logging.getLogger('performance')
        
        # Initialize database
        db_path = self.output_dir / "wpscanner.db"
        self.db = ScanDatabase(str(db_path))
        self.current_scan_id: Optional[int] = None
        
        # Initialize Resource Manager
        try:
            from modules.resource_manager import ResourceManager
            from modules.ollama_manager import OllamaManager
            self.resource_manager = ResourceManager()
            self.ollama_manager = OllamaManager(self.resource_manager)
        except ImportError as e:
            logger.warning(f"[INIT] Failed to load resource managers: {e}")
            self.resource_manager = None
            self.ollama_manager = None
        
        logger.info(f"[INIT] Plugins directory: {self.plugins_dir}")
        logger.info(f"[INIT] Output directory: {self.output_dir}")
        logger.info(f"[INIT] Database: {db_path}")
        logger.info(f"[INIT] Resume mode: {resume}")

    def _resolve_workers(self, config_val: Any, task_type: str) -> int:
        """Resolve worker count from config (int or 'auto')"""
        if config_val == 'auto' and self.resource_manager:
            return self.resource_manager.get_optimal_worker_count(task_type)
        
        # Fallback if auto but no manager, or if explicit int
        if isinstance(config_val, int):
            return config_val
        
        # Default fallback
        return 4


    def _apply_overrides(self, config: Dict[str, Any], overrides: Dict[str, Any]) -> None:
        """
        Apply configuration overrides with deep merge support
        
        LOW-005 FIX: Deep merge allows nested overrides like:
        {'llm': {'ollama': {'timeout': 120}}}
        
        CONFIG-004 FIX: Preserves original config value types
        """
        def deep_merge(base: Dict, override: Dict) -> Dict:
            """Recursively merge override into base, preserving types"""
            result = base.copy()
            
            for key, value in override.items():
                if key in result and isinstance(result[key], dict) and isinstance(value, dict):
                    # Recursively merge nested dicts
                    result[key] = deep_merge(result[key], value)
                else:
                    # CONFIG-004 FIX: Type preservation
                    if key in result:
                        original_type = type(result[key])
                        # Try to coerce override value to original type
                        try:
                            if original_type == bool:
                                # Handle bool specially (don't convert "False" string to True)
                                if isinstance(value, str):
                                    result[key] = value.lower() in ('true', '1', 'yes')
                                else:
                                    result[key] = bool(value)
                            elif original_type in (int, float, str):
                                result[key] = original_type(value)
                            else:
                                # For other types, just assign
                                result[key] = value
                        except (ValueError, TypeError):
                            # If coercion fails, use override value as-is
                            logger.warning(f"[Config] Could not coerce override '{key}' to {original_type.__name__}, using value as-is")
                            result[key] = value
                    else:
                        # New key, no type to preserve
                        result[key] = value
            
            return result
        
        # Apply deep merge
        for key, value in overrides.items():
            if key in config and isinstance(config[key], dict) and isinstance(value, dict):
                config[key] = deep_merge(config[key], value)
            else:
                config[key] = value
        
        logger.info(f"[Config] Applied overrides: {list(overrides.keys())}")
    
    @property
    def stage1(self) -> Stage1Scanner:
        if self._stage1 is None:
            # Resolve workers dynamically
            if 'stage1' in self.config.get('scan', {}):
                raw_workers = self.config['scan']['stage1'].get('max_workers', 'auto')
                self.config['scan']['stage1']['max_workers'] = self._resolve_workers(raw_workers, 'io_bound')
            
            self._stage1 = Stage1Scanner(self.config)
        return self._stage1
    
    @property
    def stage2(self) -> Stage2Scanner:
        if self._stage2 is None:
            # Resolve workers dynamically
            if 'stage2' in self.config.get('scan', {}):
                raw_workers = self.config['scan']['stage2'].get('max_workers', 'auto')
                self.config['scan']['stage2']['max_workers'] = self._resolve_workers(raw_workers, 'cpu_bound')
                
            self._stage2 = Stage2Scanner(self.config)
        return self._stage2
    
    @property
    def aggregator(self) -> ResultAggregator:
        if self._aggregator is None:
            self._aggregator = ResultAggregator(self.config)
        return self._aggregator
    
    @property
    def llm_analyzer(self) -> Optional[LLMVulnerabilityAnalyzer]:
        llm_config = self.config.get('llm', {})
        if self._llm_analyzer is None and llm_config.get('enabled', False):
            try:
                # Check if 4-stage pipeline is enabled
                pipeline_config = llm_config.get('pipeline', {})
                if pipeline_config.get('enabled', False):
                    # Use 4-stage ensemble analyzer
                    from modules.llm_analyzer_4stage import Stage4LLMAnalyzer
                    self._llm_analyzer = Stage4LLMAnalyzer(config=self.config)
                    logger.info("[LLM] Initialized 4-Stage Ensemble Analyzer")
                else:
                    # Use legacy 2-stage analyzer
                    ollama_config = llm_config.get('ollama', {})
                    self._llm_analyzer = LLMVulnerabilityAnalyzer(
                        model=ollama_config.get('model', 'qwen2.5-coder:32b'),
                        model_llm1=ollama_config.get('model_llm1'),
                        model_llm2=ollama_config.get('model_llm2'),
                        confidence_threshold=llm_config.get('confidence_threshold', 80),
                        confidence_threshold_llm1=llm_config.get('confidence_threshold_llm1'),
                        confidence_threshold_llm2=llm_config.get('confidence_threshold_llm2'),
                        console_verbosity=llm_config.get('console_verbosity'),
                        timeout=ollama_config.get('timeout', 600),
                        num_gpu=ollama_config.get('num_gpu', -1),
                        num_thread=ollama_config.get('num_thread', 8),
                        num_ctx=ollama_config.get('num_ctx', 8192),
                        num_parallel=ollama_config.get('num_parallel', 4)
                    )
                    logger.info("[LLM] Initialized Legacy 2-Stage Analyzer")
            except Exception as e:
                logger.warning(f"[LLM] Failed to initialize: {e}")
                self._llm_analyzer = None
        return self._llm_analyzer
    
    @property
    def prioritizer(self) -> VulnerabilityPrioritizer:
        if self._prioritizer is None:
            self._prioritizer = VulnerabilityPrioritizer(self.config)
        return self._prioritizer
    
    @property
    def exploit_gen(self) -> ExploitGenerator:
        if self._exploit_gen is None:
            self._exploit_gen = ExploitGenerator(self.config)
        return self._exploit_gen
    
    @property
    def reporter(self) -> ReportGenerator:
        if self._reporter is None:
            # Pass LLM analyzer for executive summary generation
            self._reporter = ReportGenerator(self.config, self.llm_analyzer)
        return self._reporter
    
    def get_plugin_list(self) -> List[Path]:
        """Get list of plugins to scan"""
        if not self.plugins_dir.exists():
            logger.error(f"[INIT] Plugins directory not found: {self.plugins_dir}")
            sys.exit(1)
        
        plugins = []
        for p in self.plugins_dir.iterdir():
            if p.is_dir():
                plugins.append(p)
            elif p.is_file() and p.suffix == '.php':
                plugins.append(p)
                
        logger.info(f"[INIT] Found {len(plugins)} plugins to scan")
        return plugins
    
    def _load_required_checkpoint(self, stage: str) -> Any:
        """Load checkpoint for a stage that's being skipped
        
        Args:
            stage: Stage name to load checkpoint for
            
        Returns:
            Checkpoint data
            
        Raises:
            SystemExit: If checkpoint doesn't exist
        """
        if not self.checkpoints.stage_complete(stage):
            logger.error(f"[Stage Selection] Cannot skip {stage} - checkpoint not found")
            logger.error(f"[Stage Selection] Please run previous stages first or remove --start-stage argument")
            sys.exit(1)
        
        data = self.checkpoints.load_checkpoint(stage)
        logger.info(f"[Stage Selection] Loaded {stage} checkpoint (skipped execution)")
        return data
    
    def check_tools(self) -> None:
        """Check and print availability of all tools"""
        # BUG-FIX-15: Do NOT hard-import colorama here — if colorama is absent
        # this raises ImportError and crashes the tool check, defeating the
        # graceful fallback stub classes defined at module top-level.
        # Fore/Style are already available from the module-level import block.
        

        print("\n" + "="*60)
        print(f"{Fore.CYAN}TOOL AVAILABILITY CHECK{Style.RESET_ALL}")
        print("="*60)
        
        tools = [
            ("Stage 1: Fast Scan", [
                ("ripgrep", "rg", "--version"),
                ("semgrep", "semgrep", "--version")
            ]),
            ("Stage 2: Core", [
                ("PHP", "php", "--version"),
                ("Composer", "composer", "--version")
            ]),
            ("Stage 2: Optional", [
                ("Progpilot", "progpilot.bat" if sys.platform == "win32" else "progpilot", "--version"),
                ("WPGarlic", "wpgarlic", "path_check") # Special check
            ]),
            ("LLM / AI", [
                ("Ollama", "ollama", "--version")
            ])
        ]
        
        for category, items in tools:
            print(f"\n{Style.BRIGHT}{category}:{Style.RESET_ALL}")
            for name, cmd, arg in items:
                status = f"{Fore.RED}MISSING{Style.RESET_ALL}"
                version = ""
                
                try:
                    if arg == "path_check":
                        # Special check for WPGarlic path
                        wpgarlic_path = Path(self.config.get('scan', {}).get('stage2', {}).get('wpgarlic_path', './wpgarlic'))
                        if wpgarlic_path.exists():
                            status = f"{Fore.GREEN}DETECTED{Style.RESET_ALL}"
                            version = f"({wpgarlic_path})"
                    elif name == "Composer":
                        # Check for composer.phar or composer command
                        try:
                            # Try composer command first
                            result = subprocess.run(["composer", "--version"], capture_output=True, text=True, timeout=5, shell=(sys.platform=='win32'), env=os.environ)
                            if result.returncode == 0:
                                status = f"{Fore.GREEN}DETECTED{Style.RESET_ALL}"
                                version = f"({result.stdout.split()[2]})"
                            else:
                                # Try php composer.phar
                                result = subprocess.run(["php", "composer.phar", "--version"], capture_output=True, text=True, timeout=5, shell=(sys.platform=='win32'), env=os.environ)
                                if result.returncode == 0:
                                    status = f"{Fore.GREEN}DETECTED (phar){Style.RESET_ALL}"
                                    version = f"({result.stdout.split()[2]})"
                        except (subprocess.TimeoutExpired, FileNotFoundError, IndexError, Exception):
                            # Composer phar check failed - expected if not available
                            pass

                    else:
                        # Standard command check
                        # Use shell=True for Windows to find commands in PATH properly
                        # IMPORTANT: Pass os.environ to ensure runtime PATH changes are visible
                        # Increased timeout to 30s for slower systems
                        result = subprocess.run([cmd, arg], capture_output=True, text=True, timeout=30, shell=(sys.platform=='win32'), env=os.environ)
                        if result.returncode == 0:
                            status = f"{Fore.GREEN}DETECTED{Style.RESET_ALL}"
                            # Extract first line of version info
                            v_line = result.stdout.split('\n')[0].strip()
                            if len(v_line) > 40: v_line = v_line[:37] + "..."
                            version = f"({v_line})"
                except Exception as e:
                    version = f"(Error: {e})"
                
                print(f"  {name:<15} {status} {version}")
        
        # Check internal modules
        print(f"\n{Style.BRIGHT}Internal Modules:{Style.RESET_ALL}")
        modules = [
            ("PHP-AST", hasattr(self.stage2, 'php_ast') and self.stage2.php_ast is not None),
            ("Attack Mapper", hasattr(self.stage2, 'attack_mapper') and self.stage2.attack_mapper is not None),
            ("Logic Flaw", hasattr(self.stage2, 'logic_flaw_detector') and self.stage2.logic_flaw_detector is not None),
            ("Crypto Detector", hasattr(self.stage2, 'crypto_detector') and self.stage2.crypto_detector is not None)
        ]
        
        for name, available in modules:
            status = f"{Fore.GREEN}ACTIVE{Style.RESET_ALL}" if available else f"{Fore.YELLOW}INACTIVE{Style.RESET_ALL}"
            print(f"  {name:<15} {status}")
            
        print("="*60 + "\n")

    
    def run(self) -> None:
        """Execute the complete pipeline"""
        
        # FLOW-016 FIX: Ensure database connection is always closed
        try:
            self._run_pipeline()
        finally:
            # Close database connections
            if hasattr(self, 'db') and self.db:
                # ScanDatabase uses context managers for connections
                # No explicit close() needed - connections are automatically managed
                logger.info("[Cleanup] Database uses context managers - no explicit close needed")
                logger.info("[Cleanup] Cleanup complete. Exiting...")
    
    def _run_pipeline(self) -> None:
        """Internal pipeline execution (wrapped by run() for cleanup)"""
        
        start_time = time.time()
        
        # ========================================================================
        # MEDIUM PRIORITY FIX: Consistent Timestamp Across Stages
        # Store timestamp so all stages use the same one, even across resume
        # ========================================================================
        
        # Try to load timestamp from checkpoint if resuming
        if self.resume and self.checkpoints.checkpoint_dir.exists():
            timestamp_file = self.checkpoints.checkpoint_dir / "scan_timestamp.txt"
            if timestamp_file.exists():
                self.scan_timestamp = timestamp_file.read_text().strip()
                logger.info(f"[INIT] Loaded scan timestamp from checkpoint: {self.scan_timestamp}")
            else:
                self.scan_timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
                timestamp_file.write_text(self.scan_timestamp)
                logger.info(f"[INIT] Created new scan timestamp: {self.scan_timestamp}")
        else:
            # New scan - create fresh timestamp
            self.scan_timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
            timestamp_file = self.checkpoints.checkpoint_dir / "scan_timestamp.txt"
            timestamp_file.write_text(self.scan_timestamp)
            logger.info(f"[INIT] Created new scan timestamp: {self.scan_timestamp}")
        
        # ========================================================================
        # CRITICAL FIX NEW-2: Assign timestamp for use in Stages 6-7
        # The timestamp is stored in self.scan_timestamp but code uses 'timestamp'
        # ========================================================================
        timestamp = self.scan_timestamp
        
        # ========================================================================
        # CRITICAL FIX: Initialize ALL pipeline variables to prevent NameError
        # when stages are skipped with --start-stage or --end-stage flags
        # ========================================================================
        
        # Initialize with safe defaults - will be overwritten by stages or loaded from checkpoints
        stage1_results = []
        stage2_results = []
        aggregated = []
        verified = []
        fps = []  # False positives from LLM filtering
        review_required = []  # Findings that need manual review
        prioritized = []
        cve_candidates = []
        
        # ========================================================================
        # HIGH PRIORITY FIX: Stage Execution Tracking
        # Track which stages succeeded/failed to enable better error handling
        # ========================================================================
        stage_status = {
            'stage1': {'executed': False, 'success': False, 'error': None},
            'stage2': {'executed': False, 'success': False, 'error': None},
            'aggregation': {'executed': False, 'success': False, 'error': None},
            'llm': {'executed': False, 'success': False, 'error': None},
            'prioritization': {'executed': False, 'success': False, 'error': None},
            'exploit_generation': {'executed': False, 'success': False, 'error': None},
            'reporting': {'executed': False, 'success': False, 'error': None}
        }
        
        logger.info("="*80)
        logger.info("PIPELINE VARIABLE INITIALIZATION")
        logger.info("="*80)
        logger.info(f"Stage range: {self.start_stage_num} to {self.end_stage_num}")
        
        # Pre-load checkpoints for skipped stages to populate variables
        # This ensures all variables exist even if their stages don't run
        if self.resume:
            logger.info("[Pre-Init] Pre-loading checkpoints for skipped stages...")
            
            # Warn about checkpoint age (24 hour threshold)
            logger.info("[Pre-Init] Checking checkpoint freshness...")
            for stage_name in ['stage1', 'stage2', 'aggregation', 'llm', 'prioritization']:
                if self.checkpoints.stage_complete(stage_name):
                    self.checkpoints.warn_if_stale(stage_name, max_age_hours=24)
            
            # If Stage 1 is skipped but we need stage1_results later
            if self.start_stage_num > 1:
                if self.checkpoints.stage_complete('stage1'):
                    stage1_results = self.checkpoints.load_checkpoint('stage1')
                    logger.info(f"[Pre-Init] Loaded stage1_results from checkpoint ({len(stage1_results)} results)")
                else:
                    logger.warning("[Pre-Init] Stage 1 checkpoint not found - stage1_results will be empty")
            
            # If Stage 2 is skipped but we need stage2_results  later
            if self.start_stage_num > 2:
                if self.checkpoints.stage_complete('stage2'):
                    stage2_results = self.checkpoints.load_checkpoint('stage2')
                    logger.info(f"[Pre-Init] Loaded stage2_results from checkpoint ({len(stage2_results)} results)")
                else:
                    logger.warning("[Pre-Init] Stage 2 checkpoint not found - stage2_results will be empty")
            
            # If Stage 3 is skipped but we need aggregated later
            if self.start_stage_num > 3:
                if self.checkpoints.stage_complete('aggregation'):
                    aggregated = self.checkpoints.load_checkpoint('aggregation')
                    logger.info(f"[Pre-Init] Loaded aggregated from checkpoint ({len(aggregated)} findings)")
                else:
                    logger.warning("[Pre-Init] Aggregation checkpoint not found - aggregated will be empty")
            
            # If Stage 4 is skipped but we need verified/fps/review_required later  
            if self.start_stage_num > 4:
                if self.checkpoints.stage_complete('llm'):
                    llm_data = self.checkpoints.load_checkpoint('llm')
                    if isinstance(llm_data, dict):
                        verified = llm_data.get('verified', [])
                        fps = llm_data.get('false_positives', [])
                        review_required = llm_data.get('review_required', [])
                    else:
                        # Old format: just a list of verified findings
                        verified = llm_data if llm_data else []
                        fps = []
                        review_required = []
                    logger.info(f"[Pre-Init] Loaded LLM results from checkpoint ({len(verified)} verified, {len(fps)} false positives, {len(review_required)} review required)")
                else:
                    logger.warning("[Pre-Init] LLM checkpoint not found - verified/fps/review_required will be empty")
            
            # If Stage 5 is skipped but we need prioritized/cve_candidates later
            if self.start_stage_num > 5:
                if self.checkpoints.stage_complete('prioritization'):
                    prioritization_data = self.checkpoints.load_checkpoint('prioritization')
                    if isinstance(prioritization_data, dict):
                        prioritized = prioritization_data.get('prioritized', [])
                    else:
                        # Old format: just a list
                        prioritized = prioritization_data if prioritization_data else []
                    
                    # Always recompute CVE candidates from prioritized to ensure consistency
                    cve_candidates = [f for f in prioritized if f.get('is_cve_candidate')]
                    logger.info(f"[Pre-Init] Loaded prioritization from checkpoint ({len(prioritized)} findings, {len(cve_candidates)} CVE candidates)")
                else:
                    logger.warning("[Pre-Init] Prioritization checkpoint not found - prioritized/cve_candidates will be empty")
            
            logger.info("[Pre-Init] Pre-loading complete - all variables initialized")
        else:
            logger.info("[Pre-Init] Not in resume mode - all variables initialized with empty defaults")
        
        logger.info("="*80)
        
        # Print banner
        self.console.print_banner()
        
        # Check tools
        self.check_tools()
        
        # Get plugins
        plugins = self.get_plugin_list()
        if not plugins:
            logger.error("No plugins found to scan")
            return
        
        # Start database scan record
        self.current_scan_id = self.db.start_scan(self.config)
        logger.info(f"[Database] Started scan #{self.current_scan_id}")
        
        # ========================================================================
        # MEDIUM PRIORITY FIX: Plugin Metadata Preservation
        # Save/load plugin metadata to/from checkpoint for stage resuming
        # ========================================================================
        
        # Check if plugin metadata exists in checkpoint
        metadata_checkpoint = self.checkpoints.checkpoint_dir / "plugin_metadata.json"
        if self.resume and metadata_checkpoint.exists():
            try:
                import json
                with open(metadata_checkpoint, 'r', encoding='utf-8') as f:
                    self.plugin_metadata = json.load(f)
                logger.info(f"[INIT] Loaded plugin metadata from checkpoint ({len(self.plugin_metadata)} plugins)")
            except Exception as e:
                logger.warning(f"[INIT] Failed to load plugin metadata from checkpoint: {e}")
                # Fall through to extract fresh
                self.plugin_metadata = {}
        else:
            self.plugin_metadata = {}
        
        # Extract metadata if not loaded from checkpoint or if empty
        if not self.plugin_metadata:
            logger.info(f"[INIT] Extracting metadata for {len(plugins)} plugins...")
            self.plugin_metadata = self.metadata_extractor.extract_all(plugins)
            
            # Save to checkpoint for future resume
            try:
                import json
                with open(metadata_checkpoint, 'w', encoding='utf-8') as f:
                    json.dump(self.plugin_metadata, f, indent=2)
                logger.info(f"[INIT] Saved plugin metadata to checkpoint")
            except Exception as e:
                logger.warning(f"[INIT] Failed to save plugin metadata to checkpoint: {e}")
        
        # Save plugin metadata to database
        for plugin_name, metadata in self.plugin_metadata.items():
            self.db.upsert_plugin(metadata)
        
        # Check for incremental scanning
        if self.resume:
            changed_plugins = self.scan_cache.get_changed_plugins(plugins)
            if len(changed_plugins) < len(plugins):
                logger.info(f"[INIT] Incremental scan: {len(changed_plugins)}/{len(plugins)} plugins changed")
        else:
            changed_plugins = plugins
        
        # STAGE 1: Fast scanning
        if self.start_stage_num <= 1 <= self.end_stage_num:
            print("\n" + "="*70)
            print("STAGE 1: FAST SCANNING (ripgrep + Semgrep)")
            print("="*70)
            
            # FLOW-001 FIX: Check for empty plugin directory
            if len(plugins) == 0:
                logger.error("="*80)
                logger.error("❌ NO PLUGINS FOUND")
                logger.error("="*80)
                logger.error(f"[Stage 1] Plugin directory is empty: {self.plugins_dir}")
                logger.error(f"[Stage 1] Please ensure plugins are in the correct directory")
                sys.exit(1)
            
            # FLOW-002 FIX: Validate plugin list hasn't changed on resume
            if self.resume:
                checkpoint_meta = self.checkpoints.checkpoint_dir / "plugin_list.json"
                if checkpoint_meta.exists():
                    import json
                    import hashlib
                    try:
                        with open(checkpoint_meta, 'r') as f:
                            meta_data = json.load(f)
                        
                        # DATA-001 FIX: Use hash for quick comparison
                        if isinstance(meta_data, dict) and 'plugin_hash' in meta_data:
                            # New format with hash
                            stored_hash = meta_data['plugin_hash']
                            current_plugins = sorted([p.name for p in plugins])
                            current_hash = hashlib.md5('|'.join(current_plugins).encode()).hexdigest()
                            
                            if stored_hash != current_hash:
                                # Hash mismatch - get details
                                checkpoint_plugins = set(meta_data.get('plugins', []))
                                current_plugin_set = set(p.name for p in plugins)
                                added = current_plugin_set - checkpoint_plugins
                                removed = checkpoint_plugins - current_plugin_set
                                
                                logger.warning("="*80)
                                logger.warning("⚠️  PLUGIN LIST CHANGED")
                                logger.warning("="*80)
                                if added:
                                    logger.warning(f"[Stage 1] New plugins: {added}")
                                if removed:
                                    logger.warning(f"[Stage 1] Removed plugins: {removed}")
                                logger.warning("[Stage 1] Checkpoint may have incomplete results")
                                logger.warning("[Stage 1] Consider starting fresh scan (--no-resume)")
                        else:
                            # Old format without hash - fallback to list comparison
                            checkpoint_plugins = set(meta_data if isinstance(meta_data, list) else [])
                            current_plugins = set(p.name for p in plugins)
                            
                            if checkpoint_plugins != current_plugins:
                                added = current_plugins - checkpoint_plugins
                                removed = checkpoint_plugins - current_plugins
                                logger.warning("="*80)
                                logger.warning("⚠️  PLUGIN LIST CHANGED")
                                logger.warning("="*80)
                                if added:
                                    logger.warning(f"[Stage 1] New plugins: {added}")
                                if removed:
                                    logger.warning(f"[Stage 1] Removed plugins: {removed}")
                                logger.warning("[Stage 1] Checkpoint may have incomplete results")
                    except Exception as e:
                        logger.warning(f"[Stage 1] Could not validate plugin list: {e}")
                else:
                    # Save current plugin list for future validation (DATA-001 FIX: with hash)
                    import json
                    import hashlib
                    try:
                        plugin_names = sorted([p.name for p in plugins])
                        plugin_hash = hashlib.md5('|'.join(plugin_names).encode()).hexdigest()
                        
                        with open(checkpoint_meta, 'w') as f:
                            json.dump({
                                'plugin_hash': plugin_hash,
                                'plugins': plugin_names,
                                'count': len(plugins)
                            }, f, indent=2)
                    except Exception as e:
                        logger.warning(f"[Stage 1] Could not save plugin list: {e}")
            
            stage1_start = time.time()
            logger.info("="*80)
            logger.info("STAGE 1: FAST SCANNING")
            logger.info("="*80)
            logger.info(f"Plugins to scan: {len(plugins)}")
            logger.info(f"Workers: {self.stage1.max_workers}")
            logger.info(f"Timeout per plugin: {self.stage1.timeout}s")
            
            if self.resume and self.checkpoints.stage_complete('stage1'):
                stage1_results = self.checkpoints.load_checkpoint('stage1')
                logger.info(f"[Stage1] Loaded from checkpoint: {len(stage1_results)} results")
                self.perf_logger.info(f"STAGE1: Loaded from checkpoint ({len(stage1_results)} results)")
                stage_status['stage1']['executed'] = True
                stage_status['stage1']['success'] = True
            else:
                try:
                    logger.info("[Stage1] Starting fresh scan...")
                    stage1_results = self.stage1.scan_all(plugins)
                    stage1_elapsed = time.time() - stage1_start
                    logger.info(f"[Stage1] Completed in {stage1_elapsed:.2f}s")
                    self.perf_logger.info(f"STAGE1: Completed in {stage1_elapsed:.2f}s - {len(stage1_results)} results")
                    
                    total_findings = sum(len(r.get('findings', [])) for r in stage1_results)
                    logger.info(f"[Stage1] Total findings: {total_findings}")
                    self.checkpoints.save_checkpoint('stage1', stage1_results)
                    
                    stage_status['stage1']['executed'] = True
                    stage_status['stage1']['success'] = True
                except Exception as e:
                    logger.error(f"[Stage1] FAILED with error: {e}", exc_info=True)
                    stage_status['stage1']['executed'] = True
                    stage_status['stage1']['success'] = False
                    stage_status['stage1']['error'] = str(e)
                    # Don't exit - allow user to see error and decide
                    raise
        else:
            # Skip Stage 1, load from checkpoint
            stage1_results = self._load_required_checkpoint('stage1')
        
        # STAGE 2: Intensive scanning
        if self.start_stage_num <= 2 <= self.end_stage_num:
            print("\n" + "="*70)
            print("STAGE 2: INTENSIVE SCANNING (PHP-AST + Advanced)")
            print("="*70)
            
            stage2_start = time.time()
            logger.info("="*80)
            logger.info("STAGE 2: INTENSIVE SCANNING")
            logger.info("="*80)
            logger.info(f"Workers: {self.stage2.max_workers}")
            logger.info(f"Timeout per plugin: {self.stage2.timeout}s")
            logger.debug(f"PHP-AST available: {hasattr(self.stage2, 'php_ast') and self.stage2.php_ast is not None}")
            logger.debug(f"Attack Mapper available: {hasattr(self.stage2, 'attack_mapper') and self.stage2.attack_mapper is not None}")
            
            if self.resume and self.checkpoints.stage_complete('stage2'):
                stage2_results = self.checkpoints.load_checkpoint('stage2')
                logger.info(f"[Stage2] Loaded from checkpoint: {len(stage2_results)} results")
                self.perf_logger.info(f"STAGE2: Loaded from checkpoint ({len(stage2_results)} results)")
                stage_status['stage2']['executed'] = True
                stage_status['stage2']['success'] = True
            else:
                try:
                    logger.info("[Stage2] Starting intensive scan...")
                    stage2_results = self.stage2.scan_all(plugins)
                    stage2_elapsed = time.time() - stage2_start
                    logger.info(f"[Stage2] Completed in {stage2_elapsed:.2f}s")
                    self.perf_logger.info(f"STAGE2: Completed in {stage2_elapsed:.2f}s - {len(stage2_results)} results")
                    
                    total_findings = sum(len(r.get('findings', [])) for r in stage2_results)
                    logger.info(f"[Stage2] Total findings: {total_findings}")
                    self.checkpoints.save_checkpoint('stage2', stage2_results)
                    
                    stage_status['stage2']['executed'] = True
                    stage_status['stage2']['success'] = True
                except Exception as e:
                    logger.error(f"[Stage2] FAILED with error: {e}", exc_info=True)
                    stage_status['stage2']['executed'] = True
                    stage_status['stage2']['success'] = False
                    stage_status['stage2']['error'] = str(e)
                    raise
        else:
            # Skip Stage 2, load from checkpoint
            stage2_results = self._load_required_checkpoint('stage2')
        
        # STAGE 3: Aggregation
        if self.start_stage_num <= 3 <= self.end_stage_num:
            print("\n" + "="*70)
            print("STAGE 3: RESULT AGGREGATION & DEDUPLICATION")
            print("="*70)
        
            agg_start = time.time()
            logger.info("="*80)
            logger.info("STAGE 3: RESULT AGGREGATION & DEDUPLICATION")
            logger.info("="*80)
            
            stage1_total = sum(len(r.get('findings', [])) for r in stage1_results)
            stage2_total = sum(len(r.get('findings', [])) for r in stage2_results)
            logger.info(f"Stage 1 findings: {stage1_total}")
            logger.info(f"Stage 2 findings: {stage2_total}")
            logger.info(f"Total raw findings: {stage1_total + stage2_total}")
            
            if self.resume and self.checkpoints.stage_complete('aggregation'):
                aggregated = self.checkpoints.load_checkpoint('aggregation')
                logger.info(f"[Aggregation] Loaded from checkpoint: {len(aggregated)} findings")
                self.perf_logger.info(f"AGGREGATION: Loaded from checkpoint ({len(aggregated)} findings)")
                stage_status['aggregation']['executed'] = True
                stage_status['aggregation']['success'] = True
            else:
                try:
                    logger.info(f"[Aggregation] Total findings before dedup: {stage1_total} + {stage2_total}")
                    aggregated = self.aggregator.merge(stage1_results, stage2_results)
                    agg_elapsed = time.time() - agg_start
                    logger.info(f"[Aggregation] Completed in {agg_elapsed:.2f}s - {len(aggregated)} unique findings")
                    self.perf_logger.info(f"AGGREGATION: Completed in {agg_elapsed:.2f}s - {len(aggregated)} findings")
                    
                    # FLOW-004 FIX: Warn if Stage 2 returned no results
                    if self.config.get('scan', {}).get('stage2', {}).get('enabled', True):
                        if stage2_total == 0:
                            logger.warning("="*80)
                            logger.warning("⚠️  STAGE 2 RETURNED NO RESULTS")
                            logger.warning("="*80)
                            logger.warning("[Stage 3] All Stage 2 tools may have failed or timed out")
                            logger.warning("[Stage 3] Check logs for tool execution errors")
                    
                    # FLOW-007 FIX: Handle case where both stages are empty
                    if len(aggregated) == 0:
                        logger.warning("="*80)
                        logger.warning("⚠️  NO FINDINGS AFTER AGGREGATION")
                        logger.warning("="*80)
                        logger.warning("[Stage 3] No vulnerabilities found in either stage")
                        logger.warning("[Stage 3] Scan will complete with empty results")
                    
                    # Log deduplication stats
                    stats = self.aggregator.get_statistics(aggregated)
                    logger.info(f"[Aggregation] Statistics: {stats}")
                    self.checkpoints.save_checkpoint('aggregation', aggregated)
                    
                    stage_status['aggregation']['executed'] = True
                    stage_status['aggregation']['success'] = True
                except Exception as e:
                    logger.error(f"[Aggregation] FAILED with error: {e}", exc_info=True)
                    stage_status['aggregation']['executed'] = True
                    stage_status['aggregation']['success'] = False
                    stage_status['aggregation']['error'] = str(e)
                    raise
        else:
            # Skip Stage 3, load from checkpoint
            aggregated = self._load_required_checkpoint('aggregation')
        
        logger.info(f"[Aggregation] Total aggregated findings: {len(aggregated)}")
        
        # STAGE 4: LLM Analysis
        # Note: verified and fps are already initialized at start of run()
        # They will be overwritten here if Stage 4 runs, or keep pre-loaded values if skipped
        
        if self.start_stage_num <= 4 <= self.end_stage_num:
            llm_start = time.time()
            llm_enabled = self.config.get('llm', {}).get('enabled', False)
            if llm_enabled:
                # Pre-calculate severity categories for LLM threshold adjustment
                # This must happen before LLM analysis so that severity-based threshold 
                # adjustments work correctly in the 4-stage pipeline
                if aggregated:
                    logger.info(f"[Pre-LLM] Setting severity categories for {len(aggregated)} findings to enable threshold adjustment...")
                    for finding in aggregated:
                        # Calculate CVSS score and derive severity category
                        finding['cvss_score'] = self.prioritizer._get_or_estimate_cvss(finding)
                        finding['severity_category'] = self.prioritizer._categorize_severity(finding)
                        
                        # Also normalize legacy severity field for compatibility
                        if 'severity' in finding and isinstance(finding['severity'], str):
                            finding['severity'] = finding['severity'].upper()
                    logger.info("[Pre-LLM] Severity categories set successfully")
                
                
                # Ensure Ollama is running with optimized settings
                if self.ollama_manager:
                    self.ollama_manager.ensure_running()
                    
                    # Print LLM configuration to console
                    ollama_config = self.config.get('llm', {}).get('ollama', {})
                    if self.resource_manager:
                        env_settings = self.resource_manager.get_optimal_ollama_env()
                        print("\n" + "="*70)
                        print("LLM CONFIGURATION")
                        print("="*70)
                        print(f"  LLM1 Model: {ollama_config.get('model_llm1', 'N/A')}")
                        print(f"  LLM2 Model: {ollama_config.get('model_llm2', 'N/A')}")
                        print(f"  GPU Layers: {ollama_config.get('num_gpu', 999)}")
                        print(f"  Parallel Requests: {env_settings.get('OLLAMA_NUM_PARALLEL', 'N/A')}")
                        print(f"  Threads per Request: {env_settings.get('OLLAMA_NUM_THREAD', 'N/A')}")
                        print(f"  Context Window: {ollama_config.get('num_ctx', 4096)}")
                        print(f"  Worker Threads: {self._resolve_workers(self.config.get('llm', {}).get('max_workers', 'auto'), 'general')}")
                        print("="*70)
                    
                print("\n" + "="*70)
                print("STAGE 4: 4-STAGE ENSEMBLE LLM FILTERING")
                print("="*70)
                
                logger.info("="*80)
                logger.info("STAGE 4: 4-STAGE ENSEMBLE LLM FILTERING")
                logger.info("="*80)
                logger.info(f"Findings to analyze: {len(aggregated)}")
                
                if self.resume and self.checkpoints.stage_complete('llm'):
                    llm_data = self.checkpoints.load_checkpoint('llm')
                    
                    # INTEGRATE-002 FIX: Backward compatibility for old checkpoints
                    if isinstance(llm_data, dict):
                        verified = llm_data.get('verified', [])
                        fps = llm_data.get('false_positives', [])
                        review_required = llm_data.get('review_required', [])  # May not exist in old checkpoints
                    else:
                        # Very old format: just a list
                        verified = llm_data if isinstance(llm_data, list) else []
                        fps = []
                        review_required = []
                    
                    logger.info(f"[LLM] Loaded from checkpoint: {len(verified)} verified, {len(fps)} fps, {len(review_required)} review")
                    self.perf_logger.info(f"LLM: Loaded from checkpoint ({len(verified)} verified)")
                    stage_status['llm']['executed'] = True
                    stage_status['llm']['success'] = True
                elif self.llm_analyzer:
                    # Use num_parallel from ollama config, NOT --workers CLI arg
                    # This controls concurrent LLM requests and must match Ollama's capacity
                    ollama_config = self.config.get('llm', {}).get('ollama', {})
                    num_parallel = ollama_config.get('num_parallel', 4)
                    
                    logger.info("[Stage 4] Starting LLM analysis...")
                    try:
                        llm_result = self.llm_analyzer.batch_analyze(
                            aggregated,
                            max_workers=num_parallel
                        )
                        llm_elapsed = time.time() - llm_start
                        
                        # CRITICAL FIX: Validate return type - batch_analyze should return a dict
                        if not isinstance(llm_result, dict):
                            logger.error(f"[Stage 4] CRITICAL: batch_analyze returned {type(llm_result)}, expected dict!")
                            logger.error(f"[Stage 4] Return value: {llm_result}")
                            raise TypeError(f"batch_analyze must return dict, got {type(llm_result)}")
                        
                        verified = llm_result.get('verified', [])
                        fps = llm_result.get('false_positives', [])
                        review_required = llm_result.get('review_required', [])  # FLOW-010 FIX
                        
                        logger.info(f"[Stage 4] Completed in {llm_elapsed:.2f}s")
                        logger.info(f"[Stage 4] Verified: {len(verified)}, False positives: {len(fps)}, Review required: {len(review_required)}")
                        self.perf_logger.info(f"LLM: Completed in {llm_elapsed:.2f}s - {len(verified)} verified, {len(fps)} fps, {len(review_required)} review")
                        
                        # FLOW-009 FIX: Save checkpoint AFTER successful completion
                        checkpoint_path = self.checkpoint_dir / "llm_complete.json"
                        logger.info(f"[Stage 4] Saving checkpoint to {checkpoint_path}")
                        self.checkpoints.save_checkpoint('llm', {
                            'verified': verified,
                            'false_positives': fps,
                            'review_required': review_required  # FLOW-010 FIX: Include in checkpoint
                        })
                        
                        # CRITICAL FIX: Validate checkpoint after save
                        if checkpoint_path.exists():
                            checkpoint_size = checkpoint_path.stat().st_size
                            logger.info(f"[Stage 4] Checkpoint saved successfully: {checkpoint_size:,} bytes")
                            
                            # Validate by loading it back
                            try:
                                validation_data = self.checkpoints.load_checkpoint('llm')
                                if isinstance(validation_data, dict):
                                    v_count = len(validation_data.get('verified', []))
                                    f_count = len(validation_data.get('false_positives', []))
                                    r_count = len(validation_data.get('review_required', []))
                                    
                                    # Warn if checkpoint is suspiciously empty
                                    if v_count == 0 and f_count == 0 and r_count == 0:
                                        logger.warning("[Stage 4] ⚠️  Checkpoint appears empty - possible save failure!")
                                        logger.warning(f"[Stage 4] Expected: {len(verified)} verified, {len(fps)} fps, {len(review_required)} review")
                                    else:
                                        logger.info(f"[Stage 4] Checkpoint validated: {v_count} verified, {f_count} fps, {r_count} review")
                                else:
                                    logger.warning("[Stage 4] Checkpoint has unexpected format (not a dict)")
                            except Exception as e:
                                logger.error(f"[Stage 4] Failed to validate checkpoint: {e}")
                        else:
                            logger.error("[Stage 4] ❌ Checkpoint file was not created!")
                        
                        stage_status['llm']['executed'] = True
                        stage_status['llm']['success'] = True
                    except Exception as e:
                        logger.error(f"[Stage 4] FAILED with error: {e}", exc_info=True)
                        stage_status['llm']['executed'] = True
                        stage_status['llm']['success'] = False
                        stage_status['llm']['error'] = str(e)
                        # Don't re-raise - allow pipeline to continue to save what we have
                        # Set verified to empty so downstream stages know LLM failed
                        verified = []
                        fps = []
                        review_required = []
                        logger.warning("[Stage 4] Continuing pipeline despite LLM failure - no findings will be verified")
                else:
                    logger.warning("[LLM] Analyzer not available, skipping")
                    self.perf_logger.info("LLM: Skipped (not available)")
                    # Analyzer not available - pass through aggregated findings
                    verified = aggregated
                    fps = []
                    stage_status['llm']['executed'] = False
                    stage_status['llm']['success'] = True  # Not an error
            else:
                # LLM disabled in config - pass through aggregated findings
                logger.info("[LLM] LLM analysis disabled in config")
                verified = aggregated
                fps = []
                stage_status['llm']['executed'] = False
                stage_status['llm']['success'] = True  # Not an error
        else:
            # Skip Stage 4, load from checkpoint (should have been pre-loaded at start)
            # This is a safety fallback in case pre-loading failed
            if not verified:  # Only load if not already pre-loaded
                llm_data = self._load_required_checkpoint('llm')
                if isinstance(llm_data, dict):
                    verified = llm_data.get('verified', [])
                    fps = llm_data.get('false_positives', [])
                    review_required = llm_data.get('review_required', [])
                else:
                    verified = llm_data if llm_data else []
                    fps = []
                    review_required = []
                logger.info(f"[Stage Selection] Stage 4 skipped - loaded from checkpoint ({len(verified)} verified, {len(fps)} fps, {len(review_required)} review)")
        
        # STAGE 5: Prioritization
        if self.start_stage_num <= 5 <= self.end_stage_num:
            print("\n" + "="*70)
            print("STAGE 5: PRIORITIZATION & CVE CANDIDATE SELECTION")
            print("="*70)
            
            # CRITICAL FIX: If user explicitly starts at Stage 5, FORCE recalculation
            # Don't load from checkpoint when Stage 5 is the start stage
            should_recalculate = (self.start_stage_num == 5) or not (self.resume and self.checkpoints.stage_complete('prioritization'))
            
            if should_recalculate:
                # Run prioritization (either fresh or forced recalculation)
                if self.start_stage_num == 5 and self.checkpoints.stage_complete('prioritization'):
                    logger.info("[Prioritization] Forcing recalculation (explicitly started at Stage 5)")
                
                prioritized = self.prioritizer.prioritize(verified)
                cve_candidates = [f for f in prioritized if f.get('is_cve_candidate')]
                
                logger.info(f"[Prioritization] Completed: {len(prioritized)} findings prioritized")
                logger.info(f"[Prioritization] CVE candidates: {len(cve_candidates)}")
                
                # Save checkpoint
                self.checkpoints.save_checkpoint('prioritization', {
                    'prioritized': prioritized,
                    'cve_candidate_count': len(cve_candidates)
                })
                
                stage_status['prioritization']['executed'] = True
                stage_status['prioritization']['success'] = True
            else:
                # Load from checkpoint (resume mode, not explicitly starting at Stage 5)
                prioritization_data = self.checkpoints.load_checkpoint('prioritization')
                prioritized = prioritization_data.get('prioritized', verified) if isinstance(prioritization_data, dict) else prioritization_data
                cve_candidates = [f for f in prioritized if f.get('is_cve_candidate')]
                logger.info(f"[Prioritization] Loaded from checkpoint: {len(prioritized)} findings, {len(cve_candidates)} CVE candidates")
                # Note: Reports are generated in Stage 7, not Stage 5
                stage_status['prioritization']['executed'] = True
                stage_status['prioritization']['success'] = True
        else:
            # Skip Stage 5, load from checkpoint
            prioritization_data = self._load_required_checkpoint('prioritization')
            prioritized = prioritization_data.get('prioritized', verified) if isinstance(prioritization_data, dict) else prioritization_data
            cve_candidates = [f for f in prioritized if f.get('is_cve_candidate')]
            logger.info(f"[Stage Selection] Stage 5 skipped - loaded {len(prioritized)} prioritized findings from checkpoint")
        
        # STAGE 6: Exploit generation
        if self.start_stage_num <= 6 <= self.end_stage_num:
            exploit_stage_start = time.time()
            if self.config.get('exploits', {}).get('enabled', False):
                print("\n" + "="*70)
                print("STAGE 6: AUTOMATED EXPLOIT GENERATION")
                print("="*70)
                
                logger.info("="*80)
                logger.info("STAGE 6: AUTOMATED EXPLOIT GENERATION")
                logger.info("="*80)
                logger.info(f"Findings to generate exploits for: {len(prioritized)}")
                logger.info(f"CVE candidates: {len(cve_candidates)}")
                
                try:
                    # Use self.exploit_gen property (lazy initialization)
                    exploit_gen = self.exploit_gen
                    
                    # Generate for high-priority findings
                    high_priority = [f for f in prioritized 
                                   if f.get('severity_category') in ['CRITICAL', 'HIGH']]
                    
                    logger.info(f"[Stage 6] Generating exploits for {len(high_priority)} findings")
                    exploit_gen.generate_batch(high_priority, self.output_dir / 'exploits')

                    # Generate CVE templates for candidates
                    if cve_candidates:
                        logger.info(f"[Stage6] Generating CVE templates for {len(cve_candidates)} candidates...")
                        cve_templates_dir = self.output_dir / f"results_{self.scan_timestamp}" / "cve_templates"
                        exploit_gen.save_cve_templates(cve_candidates, cve_templates_dir)
                        logger.info(f"[Stage6] CVE templates saved to {cve_templates_dir}")
                    
                    exploit_elapsed = time.time() - exploit_stage_start
                    logger.info(f"[Stage6] Completed in {exploit_elapsed:.2f}s")
                    self.perf_logger.info(f"STAGE6: Completed in {exploit_elapsed:.2f}s")
                    
                    # Save checkpoint for Stage 6
                    exploits_generated = getattr(exploit_gen, 'exploits_generated', 0)
                    self.checkpoints.save_checkpoint('exploit_generation', {
                        'completed': True,
                        'exploits_generated': exploits_generated,
                        'cve_templates': len(cve_candidates)
                    })
                    
                    # Track success
                    stage_status['exploit_generation']['executed'] = True
                    stage_status['exploit_generation']['success'] = True
                    
                except Exception as e:
                    logger.error(f"[Stage6] FAILED with error: {e}", exc_info=True)
                    logger.error(f"[Stage6] Exploit generation failed but continuing to Stage 7 for database save")
                    self.perf_logger.error(f"STAGE6: FAILED - {e}")
                    
                    # Track failure - this is critical for Stage 7 to know
                    stage_status['exploit_generation']['executed'] = True
                    stage_status['exploit_generation']['success'] = False
                    stage_status['exploit_generation']['error'] = str(e)
                    
                    # Don't exit - continue to Stage 7 to save database
                    logger.warning("[Stage6] Continuing to Stage 7 despite exploit generation failure")
            else:
                logger.info("[Stage6] Exploit generation disabled in config")
                stage_status['exploit_generation']['executed'] = False
                stage_status['exploit_generation']['success'] = True  # Not an error, just disabled
        else:
            logger.info("[Stage Selection] Stage 6 (Exploit Generation) skipped")
        
        # STAGE 7: Reporting
        if self.start_stage_num <= 7 <= self.end_stage_num:
            self.console.print_stage_header("REPORT GENERATION", 7)
            
            report_dir = self.output_dir / f"results_{self.scan_timestamp}"
            
            # CRITICAL FIX: Wrap report generation to prevent database skip on error
            try:
                self.reporter.generate(prioritized, fps, report_dir, review_required)
            except Exception as e:
                logger.error(f"[Stage7] Report generation encountered error: {e}", exc_info=True)
                logger.warning("[Stage7] Continuing to database operations despite report error")
            
            # ========================================================================
            # MEDIUM PRIORITY FIX: CVE Template Generation Control
            # Only generate CVE templates if exploit generation is enabled
            # ========================================================================
            
            # Generate CVE templates for candidates (only if exploits enabled)
            exploits_enabled = self.config.get('exploits', {}).get('enabled', False)
            if cve_candidates and exploits_enabled:
                logger.info(f"[Stage7] Generating consolidated CVE templates for {len(cve_candidates)} candidates...")
                self.cve_generator.generate_consolidated(prioritized, self.plugin_metadata)
                logger.info(f"[Stage7] CVE templates generated")
            elif cve_candidates and not exploits_enabled:
                logger.info(f"[Stage7] Skipping CVE template generation (exploits disabled in config)")
                logger.info(f"[Stage7] {len(cve_candidates)} CVE candidates identified but templates not generated")
            
            # Save all findings to database
            if self.current_scan_id:
                try:
                    logger.info("="*80)
                    logger.info("DATABASE OPERATIONS - SAVING RESULTS")
                    logger.info("="*80)
                    logger.info(f"[Database] Scan ID: {self.current_scan_id}")
                    logger.info(f"[Database] Saving {len(prioritized)} findings to database...")
                    
                    saved_count = self.db.save_findings_batch(self.current_scan_id, prioritized)
                    logger.info(f"[Database] ✅ Successfully saved {saved_count} findings")
                    
                    # Save rejected findings (false positives) from 4-stage pipeline
                    if fps and any(f.get('rejection_stage') for f in fps):
                        logger.info(f"[Database] Saving {len(fps)} rejected findings...")
                        rejected_count = self.db.save_rejected_findings_batch(self.current_scan_id, fps)
                        logger.info(f"[Database] ✅ Saved {rejected_count} rejected findings")
                    
                    # Save stage results to database (use findings count, not plugin count)
                    logger.info("[Database] Saving stage results...")
                    stage1_findings = sum(len(r.get('findings', [])) for r in stage1_results)
                    stage2_findings = sum(len(r.get('findings', [])) for r in stage2_results)
                    self.db.save_stage_result(self.current_scan_id, 'stage1', 1, stage1_findings)
                    self.db.save_stage_result(self.current_scan_id, 'stage2', 2, stage2_findings)
                    self.db.save_stage_result(self.current_scan_id, 'aggregation', 3, len(aggregated))
                    self.db.save_stage_result(self.current_scan_id, 'llm', 4, len(verified))
                    self.db.save_stage_result(self.current_scan_id, 'prioritization', 5, len(prioritized))
                    logger.info("[Database] ✅ Stage results saved")
                    
                    # Complete scan in database
                    logger.info("[Database] Marking scan as complete...")
                    self.db.complete_scan(self.current_scan_id, {
                        'plugins_scanned': len(plugins),
                        'total_findings': len(aggregated),
                        'verified_findings': len(verified),
                        'false_positives': len(fps),
                        'cve_candidates': len(cve_candidates)
                    })
                    logger.info(f"[Database] ✅ Scan #{self.current_scan_id} marked as complete")
                    logger.info("="*80)
                    
                except Exception as e:
                    logger.error("="*80)
                    logger.error("❌ DATABASE SAVE FAILED")
                    logger.error("="*80)
                    logger.error(f"[Database] Failed to save results: {e}", exc_info=True)
                    logger.error(f"[Database] Database path: {self.output_dir / 'wpscanner.db'}")
                    logger.error(f"[Database] Findings that failed to save: {len(prioritized)}")
                    logger.error("[Database] CRITICAL: Scan results NOT persisted to database!")
                    logger.error("="*80)
                    # Continue execution to at least generate reports
            else:
                logger.warning("[Database] No scan_id available - database save skipped")
                logger.warning("[Database] This indicates scan initialization failed")
            
            # Final summary
            elapsed = time.time() - start_time
            
            # Use instance variable (removed redundant logger creation)
            
            logger.info("="*80)
            logger.info("PIPELINE COMPLETED")
            logger.info("="*80)
            logger.info(f"Total execution time: {elapsed:.2f}s ({elapsed/60:.1f} minutes)")
            logger.info(f"Plugins scanned: {len(plugins)}")
            logger.info(f"Total findings: {len(aggregated)}")
            logger.info(f"Verified findings: {len(verified)}")
            logger.info(f"False positives filtered: {len(fps)}")
            logger.info(f"CVE candidates: {len(cve_candidates)}")
            logger.info(f"Results directory: {report_dir}")
            logger.info(f"Database: {self.output_dir / 'wpscanner.db'}")
            
            self.perf_logger.info("="*80)
            self.perf_logger.info("FINAL PERFORMANCE SUMMARY")
            self.perf_logger.info("="*80)
            self.perf_logger.info(f"Total time: {elapsed:.2f}s")
            self.perf_logger.info(f"Plugins: {len(plugins)}")
            if len(plugins) > 0:
                self.perf_logger.info(f"Average time per plugin: {elapsed/len(plugins):.2f}s")
                self.perf_logger.info(f"Findings per plugin: {len(aggregated)/len(plugins):.1f}")
            else:
                self.perf_logger.info("Average time per plugin: N/A (no plugins)")
                self.perf_logger.info("Findings per plugin: N/A")
            
            
            # Print console summary
            self.console.print_summary(prioritized, elapsed, len(plugins))
            
            # Print quick summary
            self.console.print_quick_summary(prioritized)
            
            # Print top findings
            if prioritized:
                self.console.print_top_findings(prioritized, limit=5)
            
            # ========================================================================
            # HIGH PRIORITY FIX: Print Pipeline Status Summary
            # Show which stages succeeded/failed for better error visibility
            # ========================================================================
            print("\n" + "="*70)
            print("PIPELINE STATUS SUMMARY")
            print("="*70)
            
            from colorama import Fore, Style
            for stage_name, status in stage_status.items():
                if status['executed']:
                    if status['success']:
                        status_icon = f"{Fore.GREEN}✓{Style.RESET_ALL}"
                        status_text = f"{Fore.GREEN}SUCCESS{Style.RESET_ALL}"
                    else:
                        status_icon = f"{Fore.RED}✗{Style.RESET_ALL}"
                        status_text = f"{Fore.RED}FAILED{Style.RESET_ALL}"
                        if status['error']:
                            status_text += f" - {status['error'][:50]}..."
                    print(f"  {status_icon} {stage_name:<20} {status_text}")
                elif self.start_stage_num <= STAGE_MAP.get(stage_name, 999) <= self.end_stage_num:
                    # Stage was in range but didn't execute (e.g., disabled)
                    print(f"  - {stage_name:<20} {Fore.YELLOW}SKIPPED{Style.RESET_ALL}")
            
            print("="*70)
            
            # Print database statistics
            if self.current_scan_id:
                stats = self.db.get_statistics()
                logger.info(f"Database statistics: {stats}")
                if isinstance(stats, dict) and stats:
                    print(f"\n📊 Database: {stats.get('total_scans', 0)} scans, "
                          f"{stats.get('total_findings', 0)} findings, "
                          f"{stats.get('cve_candidates', 0)} CVE candidates")
                else:
                    print(f"\n📊 Database: Statistics unavailable")
            
            print(f"\n📁 Results saved to: {report_dir}")
            print(f"💾 Database: {self.output_dir / 'wpscanner.db'}")
            log_dir_path = Path("./logs")
            logger.info(f"Log files available in: {log_dir_path}")
        else:
            logger.info("[Stage Selection] Stage 7 (Reporting) skipped")
            logger.info(f"[Stage Selection] Selected stages {self.start_stage_num}-{self.end_stage_num} completed")


def main():
    import multiprocessing
    try:
        import psutil
        # Use logical cores but leave some headroom for OS
        cpu_count = psutil.cpu_count(logical=True)
        # More aggressive default: use all cores minus 2 for system, min 4
        default_workers = max(4, cpu_count - 2)
    except ImportError:
        cpu_count = multiprocessing.cpu_count()
        default_workers = max(4, int(cpu_count * 0.75))
    
    parser = argparse.ArgumentParser(
        description='WPScanner with DeepCoder - Multi-stage vulnerability scanner',
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=f"""
Examples:
  # Full pipeline scan
  python main.py -c config.yaml
  
  # Quick scan with summary only
  python main.py --quick
  
  # Scan single plugin
  python main.py --single /path/to/plugin
  
  # Export high-confidence findings for triage
  python main.py --triage
  
  # Generate CVE templates
  python main.py --cve-template
  
  # Show only CRITICAL/HIGH findings
  python main.py --high-only
  
  # Export to CSV
  python main.py --csv

Performance: {cpu_count} CPU threads detected
        """
    )
    
    # Configuration
    parser.add_argument(
        '-c', '--config',
        default='config.yaml',
        help='Path to configuration file (default: config.yaml)'
    )
    parser.add_argument(
        '-o', '--output',
        help='Override output directory from config'
    )
    parser.add_argument(
        '-w', '--workers',
        type=int,
        default=default_workers,
        help=f'Number of parallel workers (default: {default_workers})'
    )
    
    # Scan modes
    parser.add_argument(
        '--single',
        metavar='PLUGIN_PATH',
        help='Scan a single plugin directory'
    )
    parser.add_argument(
        '--quick', '-q',
        action='store_true',
        help='Quick scan with summary only (skip LLM analysis)'
    )
    parser.add_argument(
        '--no-llm',
        action='store_true',
        help='Disable LLM analysis (faster but more false positives)'
    )
    
    # Output options
    parser.add_argument(
        '--triage', '-t',
        action='store_true',
        help='Export high-confidence findings for manual triage'
    )
    parser.add_argument(
        '--high-only',
        action='store_true',
        help='Only show CRITICAL and HIGH severity findings'
    )
    parser.add_argument(
        '--csv',
        action='store_true',
        help='Export findings to CSV for spreadsheet analysis'
    )
    parser.add_argument(
        '-v', '--verbose',
        action='store_true',
        help='Enable verbose logging (DEBUG level) for detailed troubleshooting'
    )
    parser.add_argument(
        '--cve-template',
        action='store_true',
        help='Generate CVE submission templates for candidates'
    )
    parser.add_argument(
        '--top',
        type=int,
        default=0,
        metavar='N',
        help='Show only top N plugins by finding count'
    )
    parser.add_argument(
        '--min-severity',
        choices=['LOW', 'MEDIUM', 'HIGH', 'CRITICAL'],
        default='LOW',
        help='Minimum severity to report (default: LOW)'
    )
    
    # Checkpoints
    parser.add_argument(
        '--no-resume',
        action='store_true',
        help='Start fresh scan without using checkpoints'
    )
    parser.add_argument(
        '--clear-checkpoints',
        action='store_true',
        help='Clear all checkpoints and exit'
    )
    
    # Stage selection
    parser.add_argument(
        '--start-stage',
        choices=STAGE_NAMES,
        help='Start from specific stage (requires checkpoints from previous stages)'
    )
    parser.add_argument(
        '--end-stage',
        choices=STAGE_NAMES,
        help='End at specific stage (skip remaining stages)'
    )
    
    args = parser.parse_args()
    
    # Setup enhanced logging
    log_dir = Path("./logs")
    log_files = setup_logging(verbose=args.verbose, log_dir=log_dir)
    logger.info("="*80)
    logger.info("WPScanner with DeepCoder - Starting Scan Session")
    logger.info("="*80)
    logger.info(f"Command line arguments: {vars(args)}")
    logger.info(f"Python version: {sys.version}")
    logger.info(f"Working directory: {Path.cwd()}")
    
    # Handle clear checkpoints
    if args.clear_checkpoints:
        config_path = Path(args.config)
        if config_path.exists():
            with open(config_path) as f:
                config = yaml.safe_load(f)
            checkpoint_dir = Path(config['scan']['checkpoint_directory'])
            CheckpointManager(checkpoint_dir).clear_checkpoints()
        return
    
    # Load config and apply overrides (config already loaded above, but reload for consistency)
    config_path = Path(args.config)
    if config_path.exists():
        with open(config_path) as f:
            config = yaml.safe_load(f) or {}
        logger.info(f"Configuration loaded from: {config_path}")
    else:
        logger.error(f"Config file not found: {config_path}")
        sys.exit(1)
    
    # Apply CLI overrides
    if args.output:
        config['scan']['output_directory'] = args.output
    if args.workers:
        config['scan']['stage1']['max_workers'] = args.workers
        config['scan']['stage2']['max_workers'] = max(2, args.workers // 2)
    if args.quick or args.no_llm:
        config['llm']['enabled'] = False
    if args.single:
        config['scan']['plugins_directory'] = str(Path(args.single).parent)
    
    # Run pipeline
    pipeline = VulnerabilityPipeline(
        config_path=args.config,
        resume=not args.no_resume,
        config_overrides=config,
        start_stage=args.start_stage if hasattr(args, 'start_stage') else None,
        end_stage=args.end_stage if hasattr(args, 'end_stage') else None
    )
    
    # Override plugins list for single scan
    if args.single:
        single_plugin = Path(args.single)
        if not single_plugin.exists():
            logger.error(f"Plugin not found: {single_plugin}")
            sys.exit(1)
        pipeline.get_plugin_list = lambda: [single_plugin]
    
    pipeline.run()
    
    # Post-scan exports based on CLI args
    # (These would need results access - simplified for now)


if __name__ == "__main__":
    main()
