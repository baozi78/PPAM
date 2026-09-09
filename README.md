# Web Crypto Project

这是一个基于 Rust (Axum) 后端和 React 前端的 Web 加密项目。

## 环境要求

在运行项目之前，请确保您的系统已安装以下环境：

- **Rust**: [安装 Rust](https://www.rust-lang.org/tools/install)
- **Node.js**: [安装 Node.js](https://nodejs.org/) (建议使用 LTS 版本)

---

## 🚀 一键启动 (推荐)

我们提供了脚本以便快速同时启动前后端服务（文件按系统命名，详见 [QUICKSTART.md](./QUICKSTART.md)）。

| 系统 | 启动方式 |
|---|---|
| **Windows** | 双击 **`start-project-windows.bat`** |
| **macOS** | `chmod +x start-project-macos.sh && ./start-project-macos.sh` |
| **Ubuntu / Linux** | `chmod +x start-project-ubuntu.sh && ./start-project-ubuntu.sh`（默认 release；确需 debug 加 `debug` 参数） |

---

## 🛠 手动启动

如果您更喜欢手动控制，可以分别启动前后端。

### 1. 启动后端

在项目根目录下运行：

```bash
cargo run
```

后端服务默认运行在 `http://127.0.0.1:58080` (具体端口请查看 `application.yaml`)。

### 2. 启动前端

打开一个新的终端窗口，进入 `web` 目录并运行：

```bash
cd web

# 首次运行需要安装依赖
npm install

# 启动开发服务器
npm start
```

前端页面通常会自动打开，默认地址为 `http://localhost:3000` (如果端口被占用则自动 +1)；开发模式下前端已配置代理到后端 `http://localhost:58080`。

## 页面说明

- **/user**: 用户页面 (登录任意账号会直接注册)
- **/server**: 服务端管理页面
- **/test**: 测试页面
