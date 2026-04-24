# WPScanner with DeepCoder - Windows Setup Script
# Run with: powershell -ExecutionPolicy Bypass -File setup.ps1

Write-Host "========================================" -ForegroundColor Cyan
Write-Host "WPScanner with DeepCoder Setup (Windows)" -ForegroundColor Cyan
Write-Host "========================================" -ForegroundColor Cyan
Write-Host ""

# Check if running as Administrator
$isAdmin = ([Security.Principal.WindowsPrincipal] [Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $isAdmin) {
    Write-Host "Warning: Not running as Administrator. Some installations may fail." -ForegroundColor Yellow
    Write-Host "   Recommend running: Right-click PowerShell -> Run as Administrator" -ForegroundColor Yellow
    Write-Host ""
}

# Function to check if command exists
function Test-Command {
    param($cmdname)
    return [bool](Get-Command -Name $cmdname -ErrorAction SilentlyContinue)
}

# Check Python installation
Write-Host "[1/8] Checking Python..." -ForegroundColor Green
if (Test-Command python) {
    $pythonVersion = python --version
    Write-Host "  OK: $pythonVersion found" -ForegroundColor Green
} else {
    Write-Host "  ERROR: Python not found!" -ForegroundColor Red
    Write-Host "    Download from: https://www.python.org/downloads/" -ForegroundColor Yellow
    Write-Host "    Make sure to check 'Add Python to PATH' during installation" -ForegroundColor Yellow
    exit 1
}

# Install Python dependencies
Write-Host "`n[2/8] Installing Python dependencies..." -ForegroundColor Green
try {
    python -m pip install --upgrade pip
    python -m pip install -r requirements.txt
    Write-Host "  OK: Python packages installed" -ForegroundColor Green
} catch {
    Write-Host "  ERROR: Failed to install Python packages" -ForegroundColor Red
    Write-Host "    Error: $_" -ForegroundColor Red
}

# Check/Install ripgrep
Write-Host "`n[3/8] Installing ripgrep..." -ForegroundColor Green
if (Test-Command rg) {
    Write-Host "  OK: ripgrep already installed" -ForegroundColor Green
} else {
    Write-Host "  Installing ripgrep..." -ForegroundColor Yellow
    
    # Try winget first
    if (Test-Command winget) {
        try {
            winget install BurntSushi.ripgrep.MSVC -e --silent
            Write-Host "  OK: ripgrep installed via winget" -ForegroundColor Green
        } catch {
            Write-Host "  WARN: winget install failed, trying Chocolatey..." -ForegroundColor Yellow
        }
    }
    
    # Try Chocolatey if winget failed
    if (-not (Test-Command rg) -and (Test-Command choco)) {
        try {
            choco install ripgrep -y
            Write-Host "  OK: ripgrep installed via Chocolatey" -ForegroundColor Green
        } catch {
            Write-Host "  ERROR: Chocolatey install failed" -ForegroundColor Red
        }
    }
    
    if (-not (Test-Command rg)) {
        Write-Host "  WARN: Please install ripgrep manually:" -ForegroundColor Yellow
        Write-Host "    https://github.com/BurntSushi/ripgrep/releases" -ForegroundColor Yellow
    }
}

# Check/Install Semgrep
Write-Host "`n[4/8] Installing Semgrep..." -ForegroundColor Green
try {
    python -m pip install semgrep
    Write-Host "  OK: Semgrep installed" -ForegroundColor Green
} catch {
    Write-Host "  WARN: Semgrep installation failed (optional)" -ForegroundColor Yellow
}

# Check/Install Ollama for LLM
Write-Host "`n[5/8] Checking Ollama (for DeepSeek Coder LLM)..." -ForegroundColor Green
if (Test-Command ollama) {
    Write-Host "  OK: Ollama found" -ForegroundColor Green
    
    # Check if Qwen2.5-Coder model is available
    Write-Host "  Checking for Qwen2.5-Coder model..." -ForegroundColor Yellow
    try {
        $models = ollama list 2>&1
        if ($models -match "qwen2.5-coder:32b") {
            Write-Host "  OK: Qwen2.5-Coder model available" -ForegroundColor Green
        } else {
            Write-Host "  Pulling Qwen2.5-Coder 32B model (this may take a while)..." -ForegroundColor Yellow
            Write-Host "  Run manually if needed: ollama pull qwen2.5-coder:32b" -ForegroundColor Gray
        }
    } catch {
        Write-Host "  WARN: Could not check models" -ForegroundColor Yellow
    }
} else {
    Write-Host "  WARN: Ollama not found (required for LLM analysis)" -ForegroundColor Yellow
    Write-Host "    Download from: https://ollama.ai/download" -ForegroundColor Yellow
    Write-Host "    After install, run: ollama pull qwen2.5-coder:32b" -ForegroundColor Yellow
}

# Check PHP installation (for Progpilot)
Write-Host "`n[6/8] Checking PHP (optional for Progpilot)..." -ForegroundColor Green
if (Test-Command php) {
    $phpVersion = php --version | Select-Object -First 1
    Write-Host "  OK: $phpVersion found" -ForegroundColor Green
    
    # Check for Composer and Progpilot
    if (Test-Command composer) {
        Write-Host "  Installing Progpilot..." -ForegroundColor Yellow
        try {
            composer global require designsecurity/progpilot 2>&1 | Out-Null
            Write-Host "  OK: Progpilot installed" -ForegroundColor Green
        } catch {
            Write-Host "  WARN: Progpilot installation had issues (optional)" -ForegroundColor Yellow
        }
    }
} else {
    Write-Host "  SKIP: PHP not found (Progpilot is optional)" -ForegroundColor Yellow
}

# Setup WPGarlic
Write-Host "`n[7/8] Setting up WPGarlic (optional)..." -ForegroundColor Green
$wpgarlicPath = Join-Path $PSScriptRoot "..\wpgarlic"
if (Test-Path $wpgarlicPath) {
    Write-Host "  OK: WPGarlic found at parent directory" -ForegroundColor Green
} else {
    Write-Host "  SKIP: WPGarlic not found (optional dynamic fuzzer)" -ForegroundColor Yellow
    Write-Host "    Clone from: https://github.com/kazet/wpgarlic" -ForegroundColor Gray
}

# Create directory structure
Write-Host "`n[8/8] Creating directory structure..." -ForegroundColor Green
$dirs = @("output", "checkpoints", "output\exploits", "output\cve_templates")
foreach ($dir in $dirs) {
    New-Item -ItemType Directory -Force -Path $dir | Out-Null
}
Write-Host "  OK: Directories created" -ForegroundColor Green

Write-Host ""
Write-Host "========================================" -ForegroundColor Cyan
Write-Host "Setup Complete!" -ForegroundColor Green
Write-Host "========================================" -ForegroundColor Cyan
Write-Host ""
Write-Host "Quick Start:" -ForegroundColor Cyan
Write-Host "  1. Start Ollama: ollama serve" -ForegroundColor White
Write-Host "  2. Pull model: ollama pull qwen2.5-coder:32b" -ForegroundColor White
Write-Host "  3. Run scanner: python main.py" -ForegroundColor White
Write-Host ""
Write-Host "Example commands:" -ForegroundColor Cyan
Write-Host "  # Full pipeline scan" -ForegroundColor Gray
Write-Host "  python main.py -c config.yaml" -ForegroundColor Gray
Write-Host ""
Write-Host "  # Quick scan (no LLM)" -ForegroundColor Gray
Write-Host "  python main.py --quick" -ForegroundColor Gray
Write-Host ""
Write-Host "  # Scan single plugin" -ForegroundColor Gray
Write-Host "  python main.py --single ..\downloaded_plugins\extracted\plugin-name" -ForegroundColor Gray
Write-Host ""
Write-Host "Configuration: config.yaml" -ForegroundColor Cyan
Write-Host "Results saved to: output\" -ForegroundColor Cyan
Write-Host ""

