"""
Config Validator for WPScanner
Validates config.yaml structure and values to prevent misconfigurations
"""

import logging
from typing import Dict, Any, List, Tuple

logger = logging.getLogger(__name__)


class ConfigValidationError(Exception):
    """Custom exception for config validation failures"""
    pass


class ConfigValidator:
    """Validates WPScanner configuration"""
    
    def __init__(self):
        self.errors: List[str] = []
        self.warnings: List[str] = []
    
    def validate(self, config: Dict[str, Any]) -> Tuple[bool, List[str], List[str]]:
        """
        Validate configuration
        
        Returns:
            (is_valid, errors, warnings)
        """
        self.errors = []
        self.warnings = []
        
        # Validate top-level sections
        self._validate_logging_config(config.get('logging', {}))
        self._validate_scan_config(config.get('scan', {}))
        self._validate_llm_config(config.get('llm', {}))
        self._validate_prioritization_config(config.get('prioritization', {}))
        self._validate_exploits_config(config.get('exploits', {}))
        self._validate_reporting_config(config.get('reporting', {}))
        
        is_valid = len(self.errors) == 0
        return is_valid, self.errors, self.warnings
    
    def _validate_logging_config(self, logging_config: Dict[str, Any]) -> None:
        """Validate logging configuration (FLOW-017 FIX)"""
        if not logging_config:
            return  # Logging config is optional
        
        valid_levels = ['DEBUG', 'INFO', 'WARNING', 'ERROR', 'CRITICAL']
        
        level = logging_config.get('level')
        if level and level not in valid_levels:
            self.warnings.append(f"logging.level should be one of {valid_levels} (got: {level})")
        
        console_level = logging_config.get('console_level')
        if console_level and console_level not in valid_levels:
            self.warnings.append(f"logging.console_level should be one of {valid_levels} (got: {console_level})")
        
        file_level = logging_config.get('file_level')
        if file_level and file_level not in valid_levels:
            self.warnings.append(f"logging.file_level should be one of {valid_levels} (got: {file_level})")
        
        stage2_logging = logging_config.get('stage2_tool_logging')
        if stage2_logging is not None and not isinstance(stage2_logging, bool):
            self.errors.append(f"logging.stage2_tool_logging must be boolean (got: {type(stage2_logging).__name__})")
    
    def _validate_scan_config(self, scan_config: Dict[str, Any]) -> None:
        """Validate scan configuration"""
        if not scan_config:
            self.errors.append("Missing 'scan' configuration section")
            return
        
        # Validate directories exist (values, not paths yet)
        required_keys = ['plugins_directory', 'output_directory']
        for key in required_keys:
            if key not in scan_config:
                self.errors.append(f"Missing required scan.{key}")
        
        # Validate stage1 config
        stage1 = scan_config.get('stage1', {})
        if stage1:
            max_workers = stage1.get('max_workers', 1)
            # FIX MED-005: Validate max_workers (allow 'auto' or positive integers)
            if isinstance(max_workers, str):
                if max_workers.lower() != 'auto':
                    self.errors.append(f"scan.stage1.max_workers must be an integer >= 1 or 'auto' (got: '{max_workers}')")
            elif not isinstance(max_workers, int) or max_workers < 1:
                self.errors.append(f"scan.stage1.max_workers must be >= 1 or 'auto' (got: {max_workers})")
            
            timeout = stage1.get('timeout_per_plugin', 300)
            if not isinstance(timeout, int) or timeout <= 0:
                self.errors.append(f"scan.stage1.timeout_per_plugin must be positive integer (got: {timeout})")
        
        # Validate stage2 config
        stage2 = scan_config.get('stage2', {})
        if stage2:
            max_workers = stage2.get('max_workers', 1)
            # FIX MED-005: Validate max_workers (allow 'auto' or positive integers)
            if isinstance(max_workers, str):
                if max_workers.lower() != 'auto':
                    self.errors.append(f"scan.stage2.max_workers must be an integer >= 1 or 'auto' (got: '{max_workers}')")
            elif not isinstance(max_workers, int) or max_workers < 1:
                self.errors.append(f"scan.stage2.max_workers must be >= 1 or 'auto' (got: {max_workers})")
            
            timeout = stage2.get('timeout_per_plugin', 600)
            if not isinstance(timeout, int) or timeout <= 0:
                self.errors.append(f"scan.stage2.timeout_per_plugin must be positive integer (got: {timeout})")
            
            tool_parallelism = stage2.get('tool_parallelism', 4)
            if not isinstance(tool_parallelism, int) or tool_parallelism < 1:
                self.errors.append(f"scan.stage2.tool_parallelism must be >= 1 (got: {tool_parallelism})")
            
            # FLOW-017 FIX: Validate new tool_timeouts config
            tool_timeouts = stage2.get('tool_timeouts', {})
            if tool_timeouts and isinstance(tool_timeouts, dict):
                for tool, timeout in tool_timeouts.items():
                    if tool != 'default' and (not isinstance(timeout, int) or timeout <= 0):
                        self.errors.append(f"scan.stage2.tool_timeouts.{tool} must be positive integer (got: {timeout})")
    
    def _validate_llm_config(self, llm_config: Dict[str, Any]) -> None:
        """Validate LLM configuration"""
        if not llm_config:
            self.warnings.append("No 'llm' configuration section (LLM analysis will be disabled)")
            return
        
        enabled = llm_config.get('enabled', False)
        if not enabled:
            return  # LLM disabled, skip validation
        
        # Validate pipeline config if enabled
        pipeline_config = llm_config.get('pipeline', {})
        if pipeline_config.get('enabled', False):
            num_stages = pipeline_config.get('num_stages', 3)
            if not isinstance(num_stages, int) or num_stages < 2 or num_stages > 4:
                self.errors.append(f"llm.pipeline.num_stages must be 2-4 (got: {num_stages})")
            
            # Validate each stage
            for i in range(1, num_stages + 1):
                stage_key = f'stage{i}'
                stage_config = pipeline_config.get(stage_key, {})
                
                if not stage_config:
                    self.errors.append(f"Missing llm.pipeline.{stage_key} configuration")
                    continue
                
                # Validate provider
                provider = stage_config.get('provider', '')
                if provider not in ['ollama', 'anthropic']:
                    self.errors.append(f"llm.pipeline.{stage_key}.provider must be 'ollama' or 'anthropic' (got: {provider})")
                
                # Validate model name
                model = stage_config.get('model', '')
                if not model or not isinstance(model, str):
                    self.errors.append(f"llm.pipeline.{stage_key}.model must be non-empty string")
                
                # Validate confidence threshold
                threshold = stage_config.get('confidence_threshold')
                if threshold is None or not isinstance(threshold, (int, float)) or threshold < 0 or threshold > 100:
                    self.errors.append(f"llm.pipeline.{stage_key}.confidence_threshold must be 0-100 (got: {threshold})")
                
                # Validate timeout
                timeout = stage_config.get('timeout', 300)
                if not isinstance(timeout, int) or timeout <= 0:
                    self.errors.append(f"llm.pipeline.{stage_key}.timeout must be positive integer (got: {timeout})")
                
                # Warn if Anthropic API key missing for anthropic provider
                if provider == 'anthropic':
                    api_key = stage_config.get('api_key', '')
                    import os
                    env_key = os.environ.get('ANTHROPIC_API_KEY', '')
                    if not api_key and not env_key:
                        self.warnings.append(f"llm.pipeline.{stage_key} uses Anthropic but no API key found. Set ANTHROPIC_API_KEY environment variable.")
        
        # Validate Ollama config
        ollama_config = llm_config.get('ollama', {})
        if ollama_config:
            num_ctx = ollama_config.get('num_ctx', 8192)
            if not isinstance(num_ctx, int) or num_ctx < 512:
                self.errors.append(f"llm.ollama.num_ctx must be >= 512 (got: {num_ctx})")
            
            num_parallel = ollama_config.get('num_parallel', 4)
            if not isinstance(num_parallel, int) or num_parallel < 1:
                self.errors.append(f"llm.ollama.num_parallel must be >= 1 (got: {num_parallel})")
    
    def _validate_prioritization_config(self, prio_config: Dict[str, Any]) -> None:
        """Validate prioritization configuration"""
        if not prio_config:
            return  # Optional section
        # Validate thresholds
        cve_threshold = prio_config.get('cve_candidate_threshold', 85)
        if not isinstance(cve_threshold, (int, float)) or not (0 <= cve_threshold <= 100):
            self.errors.append(f"prioritization.cve_candidate_threshold must be 0-100 (got: {cve_threshold})")
        
        # FLOW-012 VERIFIED: CVE threshold validation already implemented
        min_cvss_critical = prio_config.get('min_cvss_for_critical', 9.0)
        if not isinstance(min_cvss_critical, (int, float)) or min_cvss_critical < 0 or min_cvss_critical > 10:
            self.errors.append(f"prioritization.min_cvss_for_critical must be 0-10 (got: {min_cvss_critical})")
        
        min_confidence = prio_config.get('min_confidence_for_cve', 90)
        if not isinstance(min_confidence, (int, float)) or min_confidence < 0 or min_confidence > 100:
            self.errors.append(f"prioritization.min_confidence_for_cve must be 0-100 (got: {min_confidence})")
    
    def _validate_exploits_config(self, exploits_config: Dict[str, Any]) -> None:
        """Validate exploits configuration"""
        if not exploits_config:
            return  # Optional section
        
        enabled = exploits_config.get('enabled', False)
        if not enabled:
            return
        
        detail_level = exploits_config.get('detail_level', 'comprehensive')
        if detail_level not in ['basic', 'detailed', 'comprehensive']:
            self.warnings.append(f"exploits.detail_level should be 'basic', 'detailed', or 'comprehensive' (got: {detail_level})")
    
    def _validate_reporting_config(self, reporting_config: Dict[str, Any]) -> None:
        """Validate reporting configuration"""
        if not reporting_config:
            return  # Optional section
        
        formats = reporting_config.get('formats', [])
        if formats:
            valid_formats = ['html', 'json', 'csv', 'excel', 'markdown']
            for fmt in formats:
                if fmt not in valid_formats:
                    self.warnings.append(f"Unknown reporting format: {fmt} (valid: {valid_formats})")


def validate_config(config: Dict[str, Any]) -> None:
    """
    Validate configuration and raise exception if invalid
    
    Args:
        config: Configuration dict from YAML
        
    Raises:
        ConfigValidationError: If configuration is invalid
    """
    validator = ConfigValidator()
    is_valid, errors, warnings = validator.validate(config)
    
    # Log warnings
    for warning in warnings:
        logger.warning(f"[Config Validation] WARNING: {warning}")
    
    # Raise errors
    if not is_valid:
        error_msg = "Configuration validation failed:\n"
        for error in errors:
            error_msg += f"  - {error}\n"
            logger.error(f"[Config Validation] ERROR: {error}")
        raise ConfigValidationError(error_msg)
    
    logger.info(f"[Config Validation] Configuration validated successfully ({len(warnings)} warnings)")
