import psutil
import logging
import math
from typing import Dict, Tuple, Any

logger = logging.getLogger(__name__)

class ResourceManager:
    """
    Dynamically detects system resources and calculates optimal settings
    for various scanner components.
    """
    
    def __init__(self):
        self.cpu_count = psutil.cpu_count(logical=True)
        self.memory = psutil.virtual_memory()
        self.total_ram_gb = self.memory.total / (1024 ** 3)
        
        logger.info(f"[ResourceManager] Detected: {self.cpu_count} CPU cores, {self.total_ram_gb:.2f} GB RAM")

    def get_optimal_worker_count(self, task_type: str = "general") -> int:
        """
        Calculate optimal worker count based on task type and resources.
        
        Args:
            task_type: 'io_bound' (Stage 1), 'cpu_bound' (Stage 2), or 'general'
        """
        if task_type == "io_bound":
            # For I/O bound tasks (like grep), we can oversubscribe slightly
            # But we want to leave room for the OS
            return max(4, int(self.cpu_count * 1.5))
            
        elif task_type == "cpu_bound":
            # For CPU intensive tasks (PHP analysis), avoid context switching
            # Leave 2 cores for OS/other processes
            return max(2, self.cpu_count - 2)
            
        else:
            # General purpose
            return max(2, self.cpu_count - 1)

    def get_optimal_ollama_env(self) -> Dict[str, str]:
        """
        Calculate optimal environment variables for Ollama server.
        Optimized for high-end setups with multiple GPUs and massive RAM.
        """
        # FULL GPU MODE: With 96GB+ VRAM, we can run many parallel requests
        # Scale parallelism based on available RAM
        if self.total_ram_gb >= 96:
            num_parallel = 32  # Beast mode for 128GB+ RAM systems
        elif self.total_ram_gb >= 48:
            num_parallel = 24  # High-end systems (64-96GB RAM)
        elif self.total_ram_gb >= 24:
            num_parallel = 16  # Mid-high systems
        elif self.total_ram_gb >= 16:
            num_parallel = 12
        else:
            num_parallel = 8
            
        # Calculate OLLAMA_NUM_THREAD (per request)
        # With full GPU mode, CPU just does preprocessing
        # So we can spare more threads per request
        num_thread = max(8, min(16, int(self.cpu_count / (num_parallel / 4))))
        
        logger.info(f"[ResourceManager] FULL GPU MODE: Parallel={num_parallel}, Threads={num_thread}")
        
        return {
            "OLLAMA_NUM_PARALLEL": str(num_parallel),
            "OLLAMA_NUM_THREAD": str(num_thread),
            "OLLAMA_MAX_LOADED_MODELS": "1"
        }
