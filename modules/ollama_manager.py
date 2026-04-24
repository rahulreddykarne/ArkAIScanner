import subprocess
import time
import requests
import logging
import os
import sys
from typing import Optional
from .resource_manager import ResourceManager

logger = logging.getLogger(__name__)

class OllamaManager:
    """
    Manages the Ollama server process:
    - Checks if running
    - Starts if needed with optimized settings
    - Handles cleanup
    """
    
    def __init__(self, resource_manager: ResourceManager):
        self.rm = resource_manager
        self.process: Optional[subprocess.Popen] = None
        self.base_url = "http://localhost:11434"
        
    def is_running(self) -> bool:
        """Check if Ollama is accessible"""
        try:
            response = requests.get(f"{self.base_url}/api/tags", timeout=1)
            return response.status_code == 200
        except Exception:
            return False
            
    def ensure_running(self):
        """
        Ensure Ollama is running. If not, start it with optimized settings.
        """
        if self.is_running():
            logger.info("[OllamaManager] Server is already running. Using existing instance.")
            # We can't reconfigure a running instance, so we just use it.
            # Ideally we would warn if it's suboptimal, but we can't easily check its config.
            return

        logger.info("[OllamaManager] Server not running. Starting optimized instance...")
        
        # Get optimized environment
        env = os.environ.copy()
        ollama_env = self.rm.get_optimal_ollama_env()
        env.update(ollama_env)
        
        try:
            # Start Ollama in background
            # Use CREATE_NO_WINDOW to hide the console window on Windows
            creationflags = 0
            if sys.platform == "win32":
                creationflags = subprocess.CREATE_NO_WINDOW
                
            self.process = subprocess.Popen(
                ["ollama", "serve"],
                env=env,
                creationflags=creationflags,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL
            )
            
            # Wait for it to come up
            logger.info("[OllamaManager] Waiting for server to start...")
            for _ in range(30): # Wait up to 30s
                if self.is_running():
                    logger.info("[OllamaManager] Server started successfully!")
                    return
                time.sleep(1)
                
            logger.error("[OllamaManager] Server failed to start within timeout.")
            
        except FileNotFoundError:
            logger.error("[OllamaManager] 'ollama' command not found. Is it installed?")
        except Exception as e:
            logger.error(f"[OllamaManager] Failed to start server: {e}")

    def stop(self):
        """Stop the managed process if we started it"""
        if self.process:
            logger.info("[OllamaManager] Stopping managed server...")
            self.process.terminate()
            try:
                self.process.wait(timeout=5)
            except subprocess.TimeoutExpired:
                self.process.kill()
            logger.info("[OllamaManager] Server stopped.")
