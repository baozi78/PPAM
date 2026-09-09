# ============================================================
#  start-project-windows.ps1 — Windows 一键启动（快速启动）
#  用法: .\start-project-windows.ps1            # debug 模式
#        .\start-project-windows.ps1 release    # release 模式（基准测试请用）
#  后端: cargo run（新窗口，target 缺失时自动全量编译）
#  前端: npm start（新窗口，node_modules 缺失时自动 npm install）
# ============================================================
param([string]$Mode = "")

$scriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path

# Backend path (current directory)
$backendPath = $scriptDir

# Frontend path
$frontendPath = Join-Path $scriptDir "web"

if ($Mode -eq "debug") { $backendCmd = "cargo run" } else { $backendCmd = "cargo run --release" }

# 前端依赖缺失时自动安装（首次需要数分钟）
if (-not (Test-Path (Join-Path $frontendPath "node_modules"))) {
    Write-Host "web\node_modules not found. Running npm install (first time only, takes a few minutes)..."
    Push-Location $frontendPath
    npm install
    Pop-Location
    if ($LASTEXITCODE -ne 0) {
        Write-Host "npm install failed. Please run 'cd web; npm install' manually and retry."
        pause
        exit 1
    }
}

Write-Host "Starting backend service ($backendCmd)..."
# Start a new PowerShell window for backend
Start-Process powershell -ArgumentList "-NoExit", "-Command", "cd '$backendPath'; $backendCmd"

Write-Host "Starting frontend service (npm start)..."
# Start a new PowerShell window for frontend
Start-Process powershell -ArgumentList "-NoExit", "-Command", "cd '$frontendPath'; npm start"

Write-Host "Services started. Please check the new terminal windows."
