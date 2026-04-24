"""
Ollama Health Check Module
Validates Ollama server availability and model availability
"""

import logging
import requests
from typing import Dict, List, Any, Tuple

logger = logging.getLogger(__name__)


def check_ollama_health(base_url: str = "http://localhost:11434", 
                        required_models: List[str] = None,
                        timeout: int = 10) -> Tuple[bool, Dict[str, Any]]:
    """
    Check Ollama server health and model availability
    
    Args:
        base_url: Ollama API base URL
        required_models: List of model names that must be available
        timeout: Request timeout in seconds
        
    Returns:
        (is_healthy, status_report)
    """
    status = {
        "server_running": False,
        "server_version": None,
        "models_available": [],
        "missing_models": [],
        "errors": []
    }
    
    # Check if server is running
    try:
        response = requests.get(f"{base_url}/api/tags", timeout=timeout)
        if response.status_code == 200:
            status["server_running"] = True
            logger.info(f"[Ollama Health] Server is running at {base_url}")
            
            # Parse available models
            data = response.json()
            models = data.get("models", [])
            status["models_available"] = [model.get("name") for model in models]
            
            logger.info(f"[Ollama Health] Found {len(status['models_available'])} models")
            
            # Check required models
            if required_models:
                for required_model in required_models:
                    # Exact match or base model match (handle :tag suffix)
                    model_base = required_model.split(":")[0]
                    found = any(
                        model_name == required_model or model_name.startswith(model_base + ":")
                        for model_name in status["models_available"]
                    )
                    
                    if not found:
                        status["missing_models"].append(required_model)
                        logger.error(f"[Ollama Health] Required model NOT found: {required_model}")
                    else:
                        logger.info(f"[Ollama Health] Required model found: {required_model}")
        else:
            status["errors"].append(f"Server returned status {response.status_code}")
            logger.error(f"[Ollama Health] Server returned status {response.status_code}")
            
    except requests.exceptions.ConnectionError:
        status["errors"].append(f"Cannot connect to {base_url} - is Ollama running?")
        logger.error(f"[Ollama Health] Cannot connect to {base_url}")
    except requests.exceptions.Timeout:
        status["errors"].append(f"Connection timeout to {base_url}")
        logger.error(f"[Ollama Health] Connection timeout")
    except Exception as e:
        status["errors"].append(f"Unexpected error: {str(e)}")
        logger.error(f"[Ollama Health] Unexpected error: {e}")
    
    is_healthy = status["server_running"] and len(status["missing_models"]) == 0
    
    if is_healthy:
        logger.info(f"[Ollama Health] ✓ All checks passed")
    else:
        logger.warning(f"[Ollama Health] ✗ Health check failed")
    
    return is_healthy, status


def get_required_models_from_config(config: Dict[str, Any]) -> List[str]:
    """
    Extract required ollama models from pipeline configuration
    
    Args:
        config: Full configuration dict
        
    Returns:
        List of required model names
    """
    models = []
    
    llm_config = config.get("llm", {})
    if not llm_config.get("enabled", False):
        return models
    
    pipeline_config = llm_config.get("pipeline", {})
    if not pipeline_config.get("enabled", False):
        return models
    
    num_stages = pipeline_config.get("num_stages", 3)
    
    for i in range(1, num_stages + 1):
        stage_key = f"stage{i}"
        stage_config = pipeline_config.get(stage_key, {})
        
        provider = stage_config.get("provider", "")
        if provider == "ollama":
            model = stage_config.get("model", "")
            if model:
                models.append(model)
    
    return models


def print_health_report(status: Dict[str, Any]) -> None:
    """Print human-readable health report"""
    print("\n" + "="*60)
    print("OLLAMA HEALTH CHECK REPORT")
    print("="*60)
    
    if status["server_running"]:
        print("✓ Server Status: RUNNING")
        print(f"  Available Models: {len(status['models_available'])}")
        for model in sorted(status["models_available"]):
            print(f"   - {model}")
    else:
        print("✗ Server Status: NOT RUNNING")
    
    if status["missing_models"]:
        print(f"\n✗ Missing Required Models ({len(status['missing_models'])}):")
        for model in status["missing_models"]:
            print(f"   - {model}")
            print(f"     Install with: ollama pull {model}")
    else:
        print("\n✓ All Required Models Available")
    
    if status["errors"]:
        print(f"\n✗  Errors:")
        for error in status["errors"]:
            print(f"   - {error}")
    
    print("="*60 + "\n")
