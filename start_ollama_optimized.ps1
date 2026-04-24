# Optimized startup for 4x RTX 4090 (96GB VRAM)
# Enables 2-stage analysis without reloading models

$env:OLLAMA_NUM_PARALLEL = "24"
$env:OLLAMA_MAX_LOADED_MODELS = "2"  # Keep both 32B and 72B loaded
$env:OLLAMA_KEEP_ALIVE = "24h"
$env:OLLAMA_FLASH_ATTENTION = "1"

Write-Host "Starting Ollama with optimized settings..."
Write-Host "NUM_PARALLEL: $env:OLLAMA_NUM_PARALLEL"
Write-Host "MAX_LOADED_MODELS: $env:OLLAMA_MAX_LOADED_MODELS"

ollama serve
