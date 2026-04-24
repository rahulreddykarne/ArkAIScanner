#!/usr/bin/env python3
"""
Logger Utilities
Provides decorators and helper functions for aggressive logging,
performance profiling, and detailed error tracking.
"""

import time
import logging
import functools
import psutil
import os
import traceback
from typing import Any, Callable, Optional

# Get loggers
logger = logging.getLogger(__name__)
perf_logger = logging.getLogger('performance')

def log_execution_time(func: Callable) -> Callable:
    """
    Decorator to log the execution time of a function to the performance log.
    """
    @functools.wraps(func)
    def wrapper(*args, **kwargs):
        start_time = time.time()
        func_name = func.__qualname__
        
        # Log start (optional, can be noisy)
        # perf_logger.info(f"STARTED: {func_name}")
        
        try:
            result = func(*args, **kwargs)
            return result
        finally:
            end_time = time.time()
            duration = end_time - start_time
            perf_logger.info(f"COMPLETED: {func_name} - Duration: {duration:.4f}s")
            
            # Log slow operations to main log too
            if duration > 1.0:
                logger.debug(f"[Slow Op] {func_name} took {duration:.4f}s")
                
    return wrapper

def log_memory_usage(label: str = ""):
    """
    Log current memory usage.
    """
    process = psutil.Process(os.getpid())
    mem_info = process.memory_info()
    mem_mb = mem_info.rss / 1024 / 1024
    perf_logger.info(f"MEMORY: {label} - RSS: {mem_mb:.2f} MB")

def log_exception(func: Callable) -> Callable:
    """
    Decorator to log exceptions with full traceback before re-raising.
    """
    @functools.wraps(func)
    def wrapper(*args, **kwargs):
        try:
            return func(*args, **kwargs)
        except Exception as e:
            func_name = func.__qualname__
            logger.error(f"EXCEPTION in {func_name}: {str(e)}", exc_info=True)
            # Also log to performance log that it failed
            perf_logger.error(f"FAILED: {func_name} - Exception: {str(e)}")
            raise e
    return wrapper

def log_function_call(func: Callable) -> Callable:
    """
    Decorator to log function entry and exit with arguments (Aggressive).
    Use with caution on high-frequency functions.
    """
    @functools.wraps(func)
    def wrapper(*args, **kwargs):
        func_name = func.__qualname__
        arg_str = f"args={args}, kwargs={kwargs}"
        # Truncate long args
        if len(arg_str) > 500:
            arg_str = arg_str[:500] + "..."
            
        logger.debug(f"CALL: {func_name} - {arg_str}")
        
        try:
            result = func(*args, **kwargs)
            
            # Log result summary
            res_str = str(result)
            if len(res_str) > 200:
                res_str = res_str[:200] + "..."
            logger.debug(f"RETURN: {func_name} - {res_str}")
            
            return result
        except Exception as e:
            logger.error(f"ERROR in {func_name}: {e}")
            raise
            
    return wrapper
