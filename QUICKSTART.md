# Web Crypto 快速啟動指南（Quick Start）

以 Rust (Axum) 後端 + React 前端的匿名憑證（Token）示範專案。
後端、前端均可一鍵啟動；本指南按作業系統說明腳本用法、環境要求與常見問題。

## 1. 啟動腳本清單（專案根目錄 `web-crypto/`）

| 系統 | 檔名 | 說明 |
|---|---|---|
| **Windows** | `start-project-windows.bat` | **本機已實測通過**；雙擊執行（內部呼叫 `start-project-windows.ps1`，自動繞過執行原則） |
| **Windows（選用）** | `start-project-windows.ps1` | PowerShell 版本：`.\start-project-windows.ps1`（已實測） |
| **macOS** | `start-project-macos.sh` | 透過 AppleScript 開啟系統 Terminal 執行前後端（尚未於實機驗證） |
| **Ubuntu / Linux** | `start-project-ubuntu.sh` | 自動開兩個終端機視窗執行前後端；無圖形終端時自動背景執行並寫日誌（尚未於實機驗證） |

> 檔名已按系統區分，使用時請認明對應系統版本。

## 2. 環境需求

| 依賴 | 說明 | Ubuntu 安裝參考 |
|---|---|---|
| Rust（stable） | 後端編譯執行 | `curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs \| sh` |
| Node.js LTS（18/20/22） | 前端建置與開發伺服器 | `sudo apt update && sudo apt install -y nodejs npm`（建議用 NodeSource 安裝 LTS） |
| C 編譯工具鏈（選用但建議） | 密碼學函式庫編譯需要 | `sudo apt install -y build-essential pkg-config libssl-dev` |

- macOS：`xcode-select --install` 安裝命令列工具後，用 rustup 安裝 Rust、至官網安裝 Node LTS。
- Windows：rustup + Node LTS；相依不足時安裝 [Build Tools for Visual Studio](https://visualstudio.microsoft.com/downloads/#build-tools-for-visual-studio-2022)（勾選 C++ 工具集）。

## 3. 啟動步驟

### Ubuntu / Linux

```bash
cd web-crypto
chmod +x start-project-ubuntu.sh     # 首次需要執行權限
./start-project-ubuntu.sh            # 預設 release 模式（基準結果才有意義）
./start-project-ubuntu.sh debug      # 如確需 debug 構建
```

腳本行為：

- 自動檢查 cargo / node / npm，缺少時顯示安裝提示；
- 首次執行自動安裝前端相依（可用 `SKIP_NPM_INSTALL=1` 略過）；
- 依序嘗試 gnome-terminal / konsole / xfce4-terminal / x-terminal-emulator / xterm 開啟兩個視窗；
- 無圖形終端時改為背景執行，日誌與 PID：
  - 後端：`backend.log`（`backend.log.pid`）
  - 前端：`web/frontend.log`（`web/frontend.log.pid`）
  - 停止：`kill $(cat backend.log.pid) $(cat web/frontend.log.pid)`

### macOS

```bash
cd web-crypto
chmod +x start-project-macos.sh
./start-project-macos.sh            # 預設 release 模式（基準結果才有意義）
./start-project-macos.sh debug      # 如確需 debug 構建
```

會開啟兩個 Terminal 視窗分別執行後端與前端，關閉視窗即停止。

### Windows

雙擊 **`start-project-windows.bat`**（建議），或手動執行：

```powershell
cd web-crypto
.\start-project-windows.ps1            # 預設 release 模式（基準結果才有意義）
.\start-project-windows.ps1 debug      # 如確需 debug 構建
# 批次檔亦可： start-project-windows.bat debug
```

會彈出兩個 PowerShell 視窗分別執行後端與前端。

## 4. 存取位址

| 服務 | 位址 | 說明 |
|---|---|---|
| 後端 | http://127.0.0.1:58080 | 綁定 `0.0.0.0`，同一區域網路可存取 `http://<主機IP>:58080` |
| 前端（開發模式） | http://localhost:3000 | `npm start` 熱更新，API 自動代理到後端 58080 |
| 展示模式（單一連接埠） | http://127.0.0.1:58080 | 先 `cd web && npm run build`，再啟動後端，由後端直接伺服前端靜態頁 |

頁面入口（首頁卡片）：

- **User Login**：錢包頁（`/user`），未註冊帳號登入時自動註冊，可加/減 Token、註銷帳號；
- **Server Page**：伺服器頁（`/server`），檢視發行/驗證事件與已用標籤，可「註銷全部使用者與伺服器」（測試用）；
- **Benchmark**：基準測試頁（`/test`），對比 BBS / RSA / CL / Schnorr 的耗時與理論空間。

> 基準測試會佔用後端 CPU 數分鐘；**快速啟動預設即 release 建置**（介面在 debug 建置時會提示結果不可比，請改用 `debug` 參數前的預設啟動方式）。
> 服務端公私鑰為程式內建的 TEST-ONLY 固定金鑰（`src/config/fixed_keys.rs`），啟動即用、不需產生。

## 5. 已實測平台（僅 Windows 已測試通過）

> **重要：目前只有 Windows 平台已在本機實際測試並驗證通過。**
> macOS 與 Ubuntu 的啟動腳本係依同一套指令撰寫（語法已核對、檔案為無 BOM 的 LF 格式），
> 但**尚未在對應系統上實機驗證**，於該系統首次執行前請先確認 Rust / Node 環境，
> 如有問題請依終端機輸出調整。

Windows 開發機（Windows 11，24H2）實際建置、啟動並通過完整測試
（含四種方案端對端流程、基準測試 release 執行、多視窗/多使用者操作）：

| 項目 | 版本 |
|---|---|
| rustc / cargo | 1.96.0 (ac68faa20 2026-05-25) |
| Node.js / npm | v24.16.0 / 11.16.0 |
| **Axum（後端框架）** | 0.8.7 |
| tokio | 1.48.0 |
| tower-http | 0.6.8 |
| serde_json | 1.0.145 |
| **React（前端）** | 19.2.1 |
| react-dom | 19.2.1 |
| react-scripts | 5.0.1 |
| react-router-dom | 7.10.1 |

> 本機（Windows）實測以 `cargo run --release`（後端）+ `npm start`（前端）及單一連接埠
> （`npm run build` 後由後端伺服）兩種方式皆啟動成功。
> 另請注意：`.ps1` 需為「UTF-8 帶 BOM」，`.sh` 需為「UTF-8 無 BOM + LF 換行」。

## 6. 資料檔案（`web-crypto/data/`）

| 檔案 | 內容 |
|---|---|
| `users.json` | 使用者帳號與各自錢包憑證（密碼只存 bcrypt 雜湊） |
| `pool.json` / `server_events.json` | 已用標籤池與伺服器事件日誌 |
| `transactions.json` | 帳本流水（使用者註銷或「註銷全部」後依設計匿名保留為 `anonymous`） |

刪除這些檔案可完全重設示範資料（下次啟動自動重建空檔案）。

## 7. 常見問題

| 現象 | 處理 |
|---|---|
| `Permission denied` | `chmod +x start-project-ubuntu.sh`（或 macos 版） |
| PowerShell 提示不允許執行指令碼 | 直接雙擊 `.bat`（已內建 `-ExecutionPolicy Bypass`） |
| 連接埠被佔用（3000 / 58080） | 關閉佔用程序，或修改 `application.yaml` 中 `server.port`；前端代理在 `web/package.json` 的 `proxy` |
| cargo 編譯報 C 連結錯誤 | Ubuntu 安裝 `build-essential pkg-config libssl-dev`；macOS 執行 `xcode-select --install`；Windows 安裝 VS Build Tools |
| 前端頁面空白/API 404 | 確認後端視窗無錯誤；開發模式請用 3000 埠頁面（含代理），不要直接開啟 58080 的 dev 靜態頁 |
| Ubuntu 無圖形終端 | 腳本自動退化為背景執行，檢視 `backend.log` / `web/frontend.log` |
| 忘記密碼 | 暫不支援找回；測試環境可在伺服器頁「註銷全部使用者與伺服器」後以同名重新註冊 |
