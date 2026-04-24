#!/bin/bash

# Optimized startup for 4x RTX 4090 (96GB VRAM) on Linux
# Enables 2-stage analysis without reloading models

# Set environment variables
export OLLAMA_NUM_PARALLEL=24
export OLLAMA_MAX_LOADED_MODELS=2  # Keep both 32B and 72B loaded
export OLLAMA_KEEP_ALIVE=24h
export OLLAMA_FLASH_ATTENTION=1

echo "Starting Ollama with optimized settings..."
echo "NUM_PARALLEL: $OLLAMA_NUM_PARALLEL"
echo "MAX_LOADED_MODELS: $OLLAMA_MAX_LOADED_MODELS"

# Start Ollama
ollama serve
