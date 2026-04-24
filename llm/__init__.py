"""
LLM Integration Module for WPScanner with DeepCoder
Provides Ollama-based vulnerability analysis using DeepSeek Coder
"""

from .ollama_client import OllamaClient
from .prompts import build_vulnerability_analysis_prompt, get_quick_fp_response
from .response_parser import parse_llm_response

__all__ = [
    'OllamaClient', 
    'build_vulnerability_analysis_prompt',
    'get_quick_fp_response',
    'parse_llm_response'
]

