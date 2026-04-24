"""
Utility Helper Functions for WPScanner
Consolidated error handling and data processing utilities
"""

from typing import Any, Optional


def safe_round(value: Any, decimals: int = 2) -> float:
    """
    Safely round a numeric value, handling None and non-numeric inputs
    
    LOW-003 FIX: Centralized safe rounding used across reporter, aggregator, prioritizer
    
    Args:
        value: Value to round (can be None, int, float, or string)
        decimals: Number of decimal places
        
    Returns:
        Rounded float value, or 0.0 if input is invalid
    """
    if value is None:
        return 0.0
    
    try:
        return round(float(value), decimals)
    except (ValueError, TypeError):
        return 0.0


def safe_divide(numerator: float, denominator: float, default: float = 0.0) -> float:
    """
    Safely divide two numbers, handling division by zero
    
    Args:
        numerator: Number to divide
        denominator: Number to divide by
        default: Value to return if denominator is 0
        
    Returns:
        Result of division, or default if denominator is 0
    """
    if denominator == 0:
        return default
    return numerator / denominator


def safe_get(dictionary: dict, key: str, default: Any = None) -> Any:
    """
    Safely get value from dictionary with type checking
    
    Args:
        dictionary: Dictionary to get value from
        key: Key to look up
        default: Default value if key missing or None
        
    Returns:
        Value from dictionary or default
    """
    if not isinstance(dictionary, dict):
        return default
    
    value = dictionary.get(key, default)
    return value if value is not None else default


def normalize_severity(severity: Any) -> str:
    """
    Normalize severity to standard format
    
    Args:
        severity: Severity value (any type)
        
    Returns:
        Normalized severity: CRITICAL, HIGH, MEDIUM, LOW, or INFO
    """
    if not severity:
        return 'MEDIUM'
    
    severity_str = str(severity).strip().upper()
    
    # Map variations to standard values
    severity_map = {
        'CRIT': 'CRITICAL',
        'ERROR': 'HIGH',
        'WARN': 'MEDIUM',
        'WARNING': 'MEDIUM',
        'NOTICE': 'LOW',
        'DEBUG': 'INFO'
    }
    
    normalized = severity_map.get(severity_str, severity_str)
    
    # Validate it's a known severity
    valid_severities = ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'INFO']
    if normalized in valid_severities:
        return normalized
    
    return 'MEDIUM'  # Default fallback


def truncate_string(text: str, max_length: int = 100, suffix: str = '...') -> str:
    """
    Truncate string to maximum length with suffix
    
    Args:
        text: String to truncate
        max_length: Maximum length
        suffix: Suffix to add if truncated
        
    Returns:
        Truncated string
    """
    if not text or len(text) <= max_length:
        return text
    
    return text[:max_length - len(suffix)] + suffix


def sanitize_filename(filename: str) -> str:
    """
    Sanitize filename for safe file system usage
    
    Args:
        filename: Original filename
        
    Returns:
        Sanitized filename
    """
    import re
    
    # Replace invalid characters with underscore
    sanitized = re.sub(r'[<>:"/\\|?*]', '_', filename)
    
    # Remove control characters
    sanitized = ''.join(char for char in sanitized if ord(char) >= 32)
    
    # Limit length
    if len(sanitized) > 255:
        sanitized = sanitized[:255]
    
    return sanitized
