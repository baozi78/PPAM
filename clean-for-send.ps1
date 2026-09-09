# ============================================================
#  clean-for-send.ps1 - Web Crypto 项目清理脚本（用于代码发送/提交前）
#  用法:
#    powershell -ExecutionPolicy Bypass -File clean-for-send.ps1
#    powershell -ExecutionPolicy Bypass -File clean-for-send.ps1 -YesAll   # 跳过交互确认
#
#  清理内容（构建产物/依赖/IDE/测试残留，均可重新生成或本机自用）：
#    - target/                 cargo 编译产物
#    - web/node_modules/       前端依赖
#    - web/build/              前端产物
#    - .idea/ .vscode/ *.iml   编辑器配置
#    - *.log / *.pid / data.e2e.bak*  日志与测试备份
#    - bench_example_result*.json      基准示例导出
#    - tools/ (e2e 测试脚本)   本机自用测试脚本
#    - data/*.json             演示数据重置为空（保留目录结构）
#  保留：源码、Cargo.*、application.yaml、cl-signature-rust（path 依赖，必留）、
#        启动脚本、README/QUICKSTART、web/package*.json 等
# ============================================================
param([switch]$YesAll)

$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $MyInvocation.MyCommand.Path
Set-Location $root

function Ask-Yes([string]$msg) {
  if ($YesAll) { return $true }
  Write-Host $msg -ForegroundColor Yellow
  $ans = Read-Host '输入 y 继续，其它取消'
  return ($ans.Trim().ToLower() -eq 'y')
}

Write-Host "项目根目录: $root"

# 1) 若后端正在运行则先停止（否则 target 里的 exe 会被占用）
$proc = Get-Process web-crypto -ErrorAction SilentlyContinue
if ($proc) {
  Write-Host '检测到后端进程 web-crypto 正在运行。' -ForegroundColor Yellow
  if (Ask-Yes '是否先停止后端进程？') {
    Stop-Process -Name web-crypto -Force
    Start-Sleep -Milliseconds 800
    Write-Host '后端已停止。'
  } else {
    Write-Host '请手动停止后端后再运行本脚本，否则 target 删除可能失败。'
    exit 1
  }
}

# 2) 统计将要删除的体积
$targets = @(
  'target', 'web\node_modules', 'web\build', '.idea', '.vscode',
  'tools', 'data.e2e.bak', 'backend.log', 'web\frontend.log'
)
$patterns = @('bench_example_result*.json', '*.log', '*.log.pid', '*.iml')
$totalMB = 0.0
foreach ($t in $targets) {
  if (Test-Path $t) {
    $s = (Get-ChildItem $t -Recurse -File -ErrorAction SilentlyContinue | Measure-Object Length -Sum).Sum
    $totalMB += $s / 1MB
  }
}
foreach ($p in $patterns) {
  Get-ChildItem -Path . -Filter $p -File -ErrorAction SilentlyContinue | ForEach-Object {
    $totalMB += $_.Length / 1MB
  }
}
Write-Host ('预计释放约 {0:N1} MB' -f $totalMB) -ForegroundColor Cyan
if (-not (Ask-Yes '确认开始清理？')) { Write-Host '已取消。'; exit 0 }

# 3) 删除目录/文件
foreach ($t in $targets) {
  if (Test-Path $t) {
    Remove-Item -Recurse -Force $t
    Write-Host ("已删除: $t")
  }
}
foreach ($p in $patterns) {
  Get-ChildItem -Path . -Filter $p -File -ErrorAction SilentlyContinue | ForEach-Object {
    Remove-Item -Force $_.FullName
    Write-Host ("已删除: " + $_.Name)
  }
}

# 4) 重置演示数据为空（保留 data 目录与文件，接收方开箱即用；无 BOM）
$utf8 = New-Object System.Text.UTF8Encoding($false)
if (-not (Test-Path 'data')) { New-Item -ItemType Directory -Path 'data' | Out-Null }
Remove-Item 'data\server.json' -ErrorAction SilentlyContinue
[System.IO.File]::WriteAllText((Join-Path $root 'data\users.json'), '[]', $utf8)
[System.IO.File]::WriteAllText((Join-Path $root 'data\transactions.json'), '[]', $utf8)
[System.IO.File]::WriteAllText((Join-Path $root 'data\server_events.json'), '[]', $utf8)
[System.IO.File]::WriteAllText((Join-Path $root 'data\pool.json'), '{"bbs":[],"cl":[],"rsa":[],"schnorr":[]}', $utf8)
Write-Host 'data 演示数据已重置为空（保留空结构）。'

# 5) 结果汇总
Write-Host '' -ForegroundColor Cyan
Write-Host '清理完成。发送前建议核对：' -ForegroundColor Green
$keepCheck = @('Cargo.toml', 'Cargo.lock', 'application.yaml', 'cl-signature-rust', 'src', 'web', 'QUICKSTART.md', 'README.md')
foreach ($k in $keepCheck) {
  if (-not (Test-Path $k)) { Write-Host ("  [警告] 缺少应保留项: $k") -ForegroundColor Red }
}
$size = (Get-ChildItem -Recurse -File | Measure-Object Length -Sum).Sum
Write-Host ('发送内容约 {0:N2} MB' -f ($size / 1MB)) -ForegroundColor Cyan
Write-Host ''
Write-Host '接收方拿到后执行：' -ForegroundColor Green
Write-Host '  cd web && npm install && cd ..'
Write-Host '  cargo build --release      # 基准测试请用 release'
Write-Host '  ./start-project-ubuntu.sh # 或对应系统脚本'
