#!/usr/bin/env python3
"""
Anthropic API Client for Claude Models
Direct integration with Anthropic's Messages API for Stage 4 verification
"""

import requests
import json
import time
import threading
import logging
import os
from typing import Dict, Any, Optional, List

logger = logging.getLogger(__name__)


class AnthropicClient:
    """Client for Anthropic's Claude API with concurrency limiting"""
    
    def __init__(self, 
                 api_key: str,
                 model: str = "claude-opus-4-5-20251101",
                 max_tokens: int = 4096,
                 timeout: int = 120,
                 max_concurrent: int = 1):
        """
        Initialize Anthropic client
        
        Args:
            api_key: Anthropic API key (or empty string to use env var)
            model: Model to use (claude-sonnet-4-20250514, claude-opus-4-20250514, etc.)
            max_tokens: Maximum tokens in response
            timeout: Request timeout in seconds
            max_concurrent: Maximum concurrent requests (default 1 for rate limiting)
        """
        # Config key is the primary source (user explicitly set it in config.yaml).
        # ANTHROPIC_API_KEY env var is the fallback when config key is empty.
        if api_key:
            self.api_key = api_key
            logger.info("[Anthropic] Using API key from config")
        else:
            env_api_key = os.environ.get('ANTHROPIC_API_KEY', '')
            if env_api_key:
                self.api_key = env_api_key
                logger.info("[Anthropic] Using API key from ANTHROPIC_API_KEY environment variable (config key was empty)")
            else:
                self.api_key = ''
                logger.error("[Anthropic] No API key provided in config or environment variable")
        
        self.model = model
        self.max_tokens = max_tokens
        self.timeout = timeout
        self.base_url = "https://api.anthropic.com/v1/messages"
        
        # ARCH-003 VERIFIED: Rate limiting via semaphore-based concurrency control
        # Thread-safe concurrency limiter (default max_concurrent=1 prevents rate limit errors)
        # This ensures only N requests run simultaneously, preventing API overload
        self._semaphore = threading.Semaphore(max_concurrent)
        self._lock = threading.Lock()
        
        # Request tracking
        self.total_requests = 0
        self.successful_requests = 0
        self.failed_requests = 0
        
        logger.info(f"[Anthropic] Initialized - Model: {model}, Max concurrent: {max_concurrent} (rate limit protection)")
    
    def check_availability(self) -> bool:
        """Check if the Anthropic API is accessible.
        
        BUGFIX: The old implementation made a real 10-token API call on every
        startup, burning quota just to check connectivity. Now we first validate
        the API key format and check reachability with zero tokens consumed.
        Only falls back to a live call if the key format looks wrong.
        """
        if not self.api_key or len(self.api_key) < 20:
            logger.error("[Anthropic] API key is missing or too short")
            return False
        
        try:
            # Use a GET to the models endpoint — no tokens consumed, just auth check
            headers = {
                "x-api-key": self.api_key,
                "anthropic-version": "2023-06-01",
            }
            response = requests.get(
                "https://api.anthropic.com/v1/models",
                headers=headers,
                timeout=10
            )
            if response.status_code == 200:
                logger.info("[Anthropic] API connection verified (0 tokens used)")
                return True
            elif response.status_code == 401:
                logger.error("[Anthropic] Invalid API key")
                return False
            else:
                logger.warning(f"[Anthropic] API returned status {response.status_code}")
                return response.status_code < 500
                
        except Exception as e:
            logger.error(f"[Anthropic] Connection check failed: {e}")
            return False
    
    def generate(self, prompt: str, system: str = None) -> Dict[str, Any]:
        """
        Generate a response from Claude
        
        Args:
            prompt: User prompt/message
            system: Optional system prompt
            
        Returns:
            Dict with 'text' (response), 'usage', 'model', 'success'
        """
        with self._semaphore:
            return self._make_request(prompt, system)
    
    def _make_request(self, prompt: str, system: str = None, 
                      max_retries: int = 3) -> Dict[str, Any]:
        """Make API request with retry logic"""
        
        headers = {
            "x-api-key": self.api_key,
            "anthropic-version": "2023-06-01",
            "content-type": "application/json"
        }
        
        payload = {
            "model": self.model,
            "max_tokens": self.max_tokens,
            "temperature": 0.0,  # IMPROVEMENT #5: Deterministic outputs for final verification
            "messages": [{"role": "user", "content": prompt}]
        }
        
        if system:
            payload["system"] = system
        
        for attempt in range(max_retries):
            try:
                with self._lock:
                    self.total_requests += 1
                
                response = requests.post(
                    self.base_url,
                    headers=headers,
                    json=payload,
                    timeout=self.timeout
                )
                
                if response.status_code == 200:
                    data = response.json()
                    with self._lock:
                        self.successful_requests += 1
                    
                    # Extract text from response
                    text = ""
                    for block in data.get("content", []):
                        if block.get("type") == "text":
                            text += block.get("text", "")
                    
                    return {
                        "success": True,
                        "text": text,
                        "usage": data.get("usage", {}),
                        "model": data.get("model", self.model),
                        "stop_reason": data.get("stop_reason")
                    }
                
                elif response.status_code == 429:
                    # Rate limited — sleep then CONTINUE so the loop retries.
                    # BUGFIX: The old code fell through to the loop's own increment
                    # without `continue`, meaning it silently exited and never retried.
                    retry_after = int(response.headers.get("retry-after", 60))
                    logger.warning(f"[Anthropic] Rate limited, waiting {retry_after}s (attempt {attempt + 1}/{max_retries})...")
                    time.sleep(retry_after)
                    continue  # <-- MUST continue to trigger next iteration
                
                elif response.status_code == 529:
                    # Overloaded — sleep then retry.
                    # BUGFIX: Same missing-continue issue as 429 above.
                    logger.warning(f"[Anthropic] API overloaded, waiting 30s (attempt {attempt + 1}/{max_retries})...")
                    time.sleep(30)
                    continue  # <-- MUST continue to trigger next iteration
                
                else:
                    error_msg = response.text[:200]
                    logger.error(f"[Anthropic] Error {response.status_code}: {error_msg}")
                    
                    if attempt < max_retries - 1:
                        time.sleep(2 ** attempt)
                        continue
                    
                    with self._lock:
                        self.failed_requests += 1
                    
                    return {
                        "success": False,
                        "error": f"HTTP {response.status_code}: {error_msg}",
                        "text": ""
                    }
                    
            except requests.exceptions.Timeout:
                logger.warning(f"[Anthropic] Request timeout (attempt {attempt + 1})")
                if attempt < max_retries - 1:
                    time.sleep(2 ** attempt)
                    continue
                    
            except Exception as e:
                logger.error(f"[Anthropic] Request failed: {e}")
                if attempt < max_retries - 1:
                    time.sleep(2 ** attempt)
                    continue
        
        with self._lock:
            self.failed_requests += 1
        
        return {
            "success": False,
            "error": "Max retries exceeded",
            "text": ""
        }
    
    def analyze_vulnerability(self, code: str, vuln_type: str, 
                              context: str = "") -> Dict[str, Any]:
        """
        Analyze a potential vulnerability using Claude
        
        Args:
            code: The code snippet to analyze
            vuln_type: Type of vulnerability detected
            context: Additional context about the finding
            
        Returns:
            Analysis result with verdict, confidence, and reasoning
        """
        system = """You are an expert security researcher specializing in PHP/WordPress vulnerability analysis.
Your task is to perform final verification on potential vulnerabilities that have passed multiple LLM stages.
Be rigorous but fair - only reject clear false positives.

Respond in this exact JSON format:
{
    "verdict": "YES" or "NO",
    "confidence": 0-100,
    "reasoning": "Detailed explanation",
    "severity_assessment": "CRITICAL/HIGH/MEDIUM/LOW",
    "exploitability": "Easy/Moderate/Difficult/Theoretical"
}"""

        prompt = f"""FINAL VERIFICATION - Stage 4 Analysis

This finding has passed 3 previous LLM verification stages. Perform final analysis.

VULNERABILITY TYPE: {vuln_type}

CODE:
```php
{code[:3000]}
```

CONTEXT: {context}

Analyze if this is a genuine, exploitable vulnerability. Consider:
1. Is the vulnerable pattern actually reachable?
2. Are there mitigating factors not visible in this snippet?
3. What is the realistic exploitability?

Respond with your JSON analysis."""

        result = self.generate(prompt, system)
        
        if result["success"]:
            try:
                # Try to parse JSON from response
                text = result["text"]
                # Find JSON in response
                start = text.find("{")
                end = text.rfind("}") + 1
                if start >= 0 and end > start:
                    analysis = json.loads(text[start:end])
                    return {
                        "success": True,
                        "verdict": analysis.get("verdict", "UNKNOWN"),
                        "confidence": analysis.get("confidence", 50),
                        "reasoning": analysis.get("reasoning", ""),
                        "severity": analysis.get("severity_assessment", "MEDIUM"),
                        "exploitability": analysis.get("exploitability", "Unknown"),
                        "raw_response": text
                    }
            except json.JSONDecodeError:
                pass
            
            # Fallback: parse text response
            text_upper = result["text"].upper()
            if "YES" in text_upper and "NO" not in text_upper[:50]:
                verdict = "YES"
            elif "NO" in text_upper:
                verdict = "NO"
            else:
                verdict = "UNKNOWN"
            
            return {
                "success": True,
                "verdict": verdict,
                "confidence": 70,
                "reasoning": result["text"][:500],
                "raw_response": result["text"]
            }
        
        return {
            "success": False,
            "verdict": "ERROR",
            "confidence": 0,
            "reasoning": result.get("error", "Unknown error"),
            "error": result.get("error")
        }
    
    def get_stats(self) -> Dict[str, int]:
        """Get request statistics"""
        with self._lock:
            return {
                "total": self.total_requests,
                "successful": self.successful_requests,
                "failed": self.failed_requests
            }
