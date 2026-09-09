#!/usr/bin/env bash
# ============================================================
#  start-project-ubuntu.sh  —  Ubuntu / Linux 一键启动（快速启动）
#  系统：Ubuntu（Debian 系 Linux 通用；依赖图形终端，无终端时自动退化为后台运行）
#  后端: cargo run --release  → http://127.0.0.1:58080 （绑定 0.0.0.0，可被局域网访问）
#  前端: npm start            → http://localhost:3000 （开发模式，热更新）
#
#  用法：
#    ./start-project-ubuntu.sh           # 默认 release 模式（基准测试请用此模式）
#    ./start-project-ubuntu.sh debug     # debug 构建模式
#    SKIP_NPM_INSTALL=1 ./start-project-ubuntu.sh   # 跳过自动 npm install
#  首次使用前：chmod +x start-project-ubuntu.sh
# ============================================================
set -u

PROJECT_ROOT="$(cd "$(dirname "$0")" && pwd)"
WEB_DIR="$PROJECT_ROOT/web"
MODE="${1:-}"
if [ "$MODE" = "debug" ]; then BACKEND_CMD="cargo run"; else BACKEND_CMD="cargo run --release"; fi

echo "Project Root: $PROJECT_ROOT"
echo "Mode: ${MODE:-release}"

# ---------- 前置检查 ----------
missing=0
for tool in cargo node npm; do
  if ! command -v "$tool" >/dev/null 2>&1; then
    echo "[错误] 未找到 $tool，请先安装："
    case "$tool" in
      cargo) echo "       curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh  （或 apt install cargo）" ;;
      node|npm) echo "       sudo apt update && sudo apt install -y nodejs npm   （建议使用 NodeSource 安装 Node 18/20/22 LTS）" ;;
    esac
    missing=1
  fi
done
if [ "$missing" -eq 1 ]; then
  echo "提示：编译可能还需要 C 工具链：sudo apt install -y build-essential pkg-config libssl-dev"
  exit 1
fi

# ---------- 前端依赖 ----------
if [ ! -d "$WEB_DIR/node_modules" ] && [ "${SKIP_NPM_INSTALL:-0}" != "1" ]; then
  echo "未检测到 node_modules，先安装前端依赖（首次需要数分钟）..."
  (cd "$WEB_DIR" && npm install) || { echo "[错误] npm install 失败"; exit 1; }
fi

# ---------- 开新终端窗口运行命令；无图形终端则后台运行 ----------
run_in_window() {
  # $1 = 窗口标题, $2 = 工作目录, $3 = 命令, $4 = 日志文件
  local title="$1" dir="$2" cmd="$3" log="$4"
  local script="cd '$dir' && $cmd; echo; echo '>>> 服务已退出（可关闭本窗口）'; exec bash"

  if command -v gnome-terminal >/dev/null 2>&1; then
    gnome-terminal --title="$title" -- bash -lc "$script" >/dev/null 2>&1 &
  elif command -v konsole >/dev/null 2>&1; then
    konsole --title "$title" -e bash -lc "$script" >/dev/null 2>&1 &
  elif command -v xfce4-terminal >/dev/null 2>&1; then
    xfce4-terminal --title="$title" -x bash -lc "$script" >/dev/null 2>&1 &
  elif command -v x-terminal-emulator >/dev/null 2>&1; then
    x-terminal-emulator -e bash -lc "$script" >/dev/null 2>&1 &
  elif command -v xterm >/dev/null 2>&1; then
    xterm -T "$title" -e bash -lc "$script" >/dev/null 2>&1 &
  else
    echo "[提示] 未找到图形终端，改为后台运行：日志见 $log"
    (cd "$dir" && nohup bash -c "$cmd" > "$log" 2>&1 & echo $! > "${log}.pid")
  fi
}

echo "Starting Backend ($BACKEND_CMD) ..."
run_in_window "web-crypto 后端" "$PROJECT_ROOT" "$BACKEND_CMD" "$PROJECT_ROOT/backend.log"

echo "Starting Frontend (npm start) ..."
run_in_window "web-crypto 前端" "$WEB_DIR" "npm start" "$WEB_DIR/frontend.log"

echo
echo "============================================================"
echo " 后端（默认 release）: http://127.0.0.1:58080"
echo " 前端（开发模式）: http://localhost:3000    （已代理到后端 58080）"
echo " 演示模式(单端口): 先 npm run build，再启动后端后访问 http://<主机IP>:58080"
echo " 停止：直接关闭两个终端窗口即可（后台模式: kill \$(cat backend.log.pid) 等）"
echo "============================================================"
