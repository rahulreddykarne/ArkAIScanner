#!/bin/bash
# ============================================================
# WPScanner with DeepCoder - One-Click Startup Script
# Automatically starts all required services and runs the scan
# ============================================================

echo ""
echo "============================================================"
echo "   WPScanner with DeepCoder - Automated Startup"
echo "============================================================"
echo ""

# Check if Python is available
if ! command -v python3 &> /dev/null; then
    echo "[ERROR] Python3 is not installed"
    exit 1
fi

# Navigate to script directory
cd "$(dirname "$0")"

# Check for required dependencies
echo "[1/5] Checking dependencies..."
pip3 show huggingface_hub &> /dev/null
if [ $? -ne 0 ]; then
    echo "Installing huggingface_hub..."
    pip3 install huggingface_hub
fi

# Check if Ollama is running
echo ""
echo "[2/5] Checking Ollama..."
if ! curl -s http://localhost:11434/api/tags &> /dev/null; then
    echo "[INFO] Ollama not running. Starting Ollama..."
    ollama serve &
    echo "Waiting for Ollama to start..."
    sleep 5
else
    echo "[OK] Ollama is running"
fi

# Pull required models if not present
echo ""
echo "[3/5] Checking Ollama models..."
if ! ollama list 2>/dev/null | grep -q "qwen2.5-coder:32b"; then
    echo "Pulling qwen2.5-coder:32b (this may take a while)..."
    ollama pull qwen2.5-coder:32b
fi

if ! ollama list 2>/dev/null | grep -q "deepseek-coder:33b"; then
    echo "Pulling deepseek-coder:33b (this may take a while)..."
    ollama pull deepseek-coder:33b
fi

# Check vLLM (optional - for 4-stage pipeline)
echo ""
echo "[4/5] Checking vLLM server..."
if ! curl -s http://localhost:8000/v1/models &> /dev/null; then
    echo "[INFO] vLLM not running."
    echo "[INFO] For 4-stage pipeline, start vLLM manually:"
    echo "       vllm serve Trendyol/Trendyol-Cybersecurity-LLM-v2-70B-Q4_K_M"
    echo "[INFO] Or the scan will use 2-stage fallback for Stage 3"
else
    echo "[OK] vLLM is running"
fi

# Run the scanner
echo ""
echo "[5/5] Starting WPScanner..."
echo "============================================================"
echo ""

python3 main.py "$@"

echo ""
echo "============================================================"
echo "Scan complete!"
echo "============================================================"
