@echo off
REM ============================================================
REM WPScanner with DeepCoder - One-Click Startup Script
REM Automatically starts all required services and runs the scan
REM ============================================================

echo.
echo ============================================================
echo    WPScanner with DeepCoder - Automated Startup
echo ============================================================
echo.

REM Check if Python is available
python --version >nul 2>&1
if %errorlevel% neq 0 (
    echo [ERROR] Python is not installed or not in PATH
    pause
    exit /b 1
)

REM Navigate to script directory
cd /d "%~dp0"

REM Check for required dependencies
echo [1/5] Checking dependencies...
pip show huggingface_hub >nul 2>&1
if %errorlevel% neq 0 (
    echo Installing huggingface_hub...
    pip install huggingface_hub
)

REM Check if Ollama is running
echo.
echo [2/5] Checking Ollama...
curl -s http://localhost:11434/api/tags >nul 2>&1
if %errorlevel% neq 0 (
    echo [INFO] Ollama not running. Starting Ollama...
    start "Ollama" ollama serve
    echo Waiting for Ollama to start...
    timeout /t 5 /nobreak >nul
) else (
    echo [OK] Ollama is running
)

REM Pull required models if not present
echo.
echo [3/5] Checking Ollama models...
ollama list | findstr "qwen2.5-coder:32b" >nul 2>&1
if %errorlevel% neq 0 (
    echo Pulling qwen2.5-coder:32b (this may take a while)...
    ollama pull qwen2.5-coder:32b
)

ollama list | findstr "deepseek-coder:33b" >nul 2>&1
if %errorlevel% neq 0 (
    echo Pulling deepseek-coder:33b (this may take a while)...
    ollama pull deepseek-coder:33b
)

REM Check vLLM (optional - for 4-stage pipeline)
echo.
echo [4/5] Checking vLLM server...
curl -s http://localhost:8000/v1/models >nul 2>&1
if %errorlevel% neq 0 (
    echo [INFO] vLLM not running.
    echo [INFO] For 4-stage pipeline, start vLLM manually:
    echo        vllm serve Trendyol/Trendyol-Cybersecurity-LLM-v2-70B-Q4_K_M
    echo [INFO] Or the scan will use 2-stage fallback for Stage 3
) else (
    echo [OK] vLLM is running
)

REM Run the scanner
echo.
echo [5/5] Starting WPScanner...
echo ============================================================
echo.

python main.py %*

echo.
echo ============================================================
echo Scan complete!
echo ============================================================
pause
