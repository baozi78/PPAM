#!/bin/bash
# ============================================================
#  start-project-macos.sh  —  macOS 一键启动（快速启动）
#  系统：macOS（依赖系统自带 Terminal + AppleScript/osascript）
#  用法: ./start-project-macos.sh            # 默认 release 模式（基准测试请用）
#        ./start-project-macos.sh debug      # debug 模式
#  后端: cargo run --release（新 Terminal 窗口）  前端: npm start（新窗口）
#  首次使用前：chmod +x start-project-macos.sh
# ============================================================

MODE="${1:-}"
if [ "$MODE" = "debug" ]; then BACKEND_CMD="cargo run"; else BACKEND_CMD="cargo run --release"; fi

# 获取脚本所在的绝对路径
PROJECT_ROOT="$(cd "$(dirname "$0")" && pwd)"

echo "Project Root: $PROJECT_ROOT"
echo "Mode: ${MODE:-release}"

# 前端依赖缺失时自动安装（首次需要数分钟）
if [ ! -d "$PROJECT_ROOT/web/node_modules" ]; then
  echo "web/node_modules not found. Running npm install (first time only)..."
  (cd "$PROJECT_ROOT/web" && npm install) || { echo "npm install 失败，请手动执行 cd web && npm install"; exit 1; }
fi

# 使用 AppleScript 打开新的终端窗口运行后端
echo "Starting Backend ($BACKEND_CMD)..."
osascript -e "tell application \"Terminal\" to do script \"cd '$PROJECT_ROOT' && $BACKEND_CMD\""

# 使用 AppleScript 打开新的终端窗口运行前端
echo "Starting Frontend (npm start)..."
osascript -e "tell application \"Terminal\" to do script \"cd '$PROJECT_ROOT/web' && npm start\""

echo "Services started in new Terminal windows."
