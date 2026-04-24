import requests
import json
import time
import logging
from typing import Dict, Any, Optional
from functools import wraps

# BUG-12 FIX: Use logger instead of print statements
logger = logging.getLogger(__name__)

def retry_on_failure(max_attempts=6, initial_delay=5, max_delay=120, timeout_attempts=5):
    """Decorator to retry function on failure with exponential backoff.
    500 (overloaded) errors get extra cooldown since Ollama needs time to free VRAM.
    Timeouts get extra retry attempts since they're often transient."""
    def decorator(func):
        @wraps(func)
        def wrapper(*args, **kwargs):
            delay = initial_delay
            # Use more attempts for timeouts
            attempts = timeout_attempts
            for attempt in range(1, attempts + 1):
                try:
                    return func(*args, **kwargs)
                except requests.exceptions.ReadTimeout as e:
                    # Convert ReadTimeout to TimeoutError for unified handling
                    if attempt == attempts:
                        raise TimeoutError(f"Request timed out after {attempts} attempts") from e
                    logger.warning(f"ReadTimeout on attempt {attempt}/{attempts}, retrying in {delay}s...")
                    time.sleep(delay)
                    delay = min(delay * 2, max_delay)
                except (requests.RequestException, ConnectionError, TimeoutError) as e:
                    # Retry 500/Overloaded errors with backoff
                    error_str = str(e)
                    is_overloaded = "500" in error_str or "overloaded" in error_str.lower()

                    if attempt == max_attempts:
                        if is_overloaded:
                            logger.error(f"Ollama overloaded after {max_attempts} attempts. Giving up.")
                        raise  # Re-raise on final attempt

                    # Log specific warning for overload
                    if is_overloaded:
                        logger.warning(f"Ollama overloaded (500) on attempt {attempt}/{max_attempts}, cooling down for {delay}s...")
                    elif isinstance(e, TimeoutError):
                        logger.warning(f"Request timeout on attempt {attempt}, retrying in {delay}s...")
                    elif isinstance(e, ConnectionError):
                        logger.warning(f"Connection error on attempt {attempt}, retrying in {delay}s...")
                    else:
                        logger.warning(f"Request failed on attempt {attempt}: {e}, retrying in {delay}s...")

                    time.sleep(delay)
                    delay = min(delay * 2, max_delay)  # Exponential backoff capped at max_delay
            return None
        return wrapper
    return decorator

class OllamaClient:
    """Wrapper for Ollama API interactions"""
    
    def __init__(self, 
                 base_url: str = "http://localhost:11434",
                 model: str = "qwen2.5-coder:32b",
                 timeout: int = 1200,  # Increased to 1200s (20min) to match config default
                 num_gpu: int = -1,
                 num_thread: int = 8,
                 num_ctx: int = 8192,
                 num_parallel: int = 4):
        self.base_url = base_url
        self.model = model
        self.timeout = timeout
        self.num_gpu = num_gpu
        self.num_thread = num_thread
        self.num_ctx = num_ctx
        self.num_parallel = num_parallel
        self.api_endpoint = f"{base_url}/api/generate"
    
    def check_availability(self) -> bool:
        """Check if Ollama service is running and model is available"""
        try:
            response = requests.get(f"{self.base_url}/api/tags", timeout=5)
            if response.status_code != 200:
                logger.error(f"[Ollama] Server returned status {response.status_code}")
                return False
            
            # Check if our specific model is available
            data = response.json()
            models = data.get("models", [])
            available_models = [model.get("name") for model in models]
            
            # Check for exact match or base model match
            model_base = self.model.split(":")[0]
            found = any(
                model_name == self.model or model_name.startswith(model_base + ":")
                for model_name in available_models
            )
            
            if not found:
                logger.error(f"[Ollama] Model '{self.model}' not found!")
                logger.error(f"[Ollama] Available models: {available_models}")
                logger.error(f"[Ollama] Install with: ollama pull {self.model}")
                return False
            
            logger.info(f"[Ollama] ✓ Model '{self.model}' is available")
            return True
            
        except (requests.RequestException, ConnectionError, TimeoutError) as e:
            logger.error(f"[Ollama] Connection failed: {e}")
            return False
    
    @retry_on_failure(max_attempts=3)
    def query(self, 
              prompt: str, 
              temperature: float = 0.1,
              max_tokens: int = 2000) -> Optional[str]:
        """Send prompt to LLM and get response with automatic retry on failure"""
        
        payload = {
            "model": self.model,
            "prompt": prompt,
            "stream": False,
            "temperature": temperature,
            "options": {
                "num_predict": max_tokens,
                "num_ctx": self.num_ctx,  # Configurable context window
                "num_gpu": self.num_gpu,  # GPU layers
                "num_thread": self.num_thread,  # CPU threads
                "top_p": 0.9
            }
        }
        
        # Single request - retry handled by decorator
        response = requests.post(
            self.api_endpoint,
            json=payload,
            timeout=self.timeout
        )
        
        if response.status_code == 200:
            result = response.json()
            return result.get('response', '')
        elif response.status_code == 500:
            # Ollama overloaded - raise specific exception that can be caught
            raise requests.RequestException(f"Ollama overloaded (500 error)")
        else:
            raise requests.RequestException(f"Ollama returned status {response.status_code}")
