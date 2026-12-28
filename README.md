# SnapBeam

自建**零知识端到端加密（E2EE）**多端实时剪贴板、截图与文件同步系统，具备**每台设备独立身份密钥（Ed25519 + X25519）**、**SAS 6 位核验码配对审批**、**一键设备吊销与无感 Epoch 密钥轮换**以及 **Android 截图悬浮胶囊路由**。

---

## 核心特性与安全架构

1. **零知识中继服务端（`server/`）**：仅存密文 Blob、过期时间 `expires_at`、增量游标 `seq` 与设备公钥，不接触明文剪贴板、截图或文件名；内置 60 秒 TTL GC 物理清除过期密文与文件。
2. **每台设备独立身份（Ed25519 + X25519）**：私钥永不离开本机（Android 由 `AndroidKeyStore` 加密保护，macOS 持久化于 `~/.snapbeam/identity.json` 权限 `0600`）。每条消息均携带发件设备 Ed25519 签名与认证加密（AES-256-GCM + HKDF-SHA256）。
3. **防中间人配对审批**：新设备凭一次性 8 位配对码注册后进入 `pending`，需在已授权设备上核对 **6 位 SAS 安全核验码** 一致后签发 `DeviceCert` 信任背书并加密封装当前 `EpochKey`。
4. **一键吊销与无感密钥轮换**：在任一活跃设备点击吊销目标设备，服务端立即失效其认证并断开 WebSocket；同时客户端生成全新 `EpochKey[v+1]` 仅对剩余活跃设备重新封装，其余设备无感切换，被吊销设备任何后续请求返回 `403 device_revoked`。
5. **Android 原生 MIUIX + 悬浮底栏 + 截图胶囊**：采用 MIUIX 原生卡片、折叠顶栏与 `FloatingNavigationBar` 悬浮底栏；系统截屏后在屏幕右侧浮出不抢焦点的 3 秒极简胶囊，支持一键「推 Mac」「焚毁推（阅后即焚 + 自动删除本地截图）」「忽略」，以及任意应用系统分享菜单直推。

详细协议与跨端暗号测试向量见 [docs/protocol.md](docs/protocol.md) 与 [docs/crypto_test_vectors.json](docs/crypto_test_vectors.json)。

---

## 目录结构

```text
snapbeam/
├── docs/
│   ├── protocol.md               # 零知识 E2EE 密码学协议与 HTTP/WS 接口规范
│   └── crypto_test_vectors.json  # Go / Swift / Kotlin / C# 四端黄金加密测试向量
├── server/                       # Go 服务端（SQLite WAL + WebSocket）与 Dockerfile
├── macos/                        # 原生 Swift 菜单栏客户端（SnapBeamCore + SnapBeamApp）
├── windows/                      # 原生 WinUI 3 桌面与系统托盘客户端（SnapBeam.Core + SnapBeam.App）
├── android/                      # Kotlin + Compose + MIUIX Android 客户端
└── docker-compose.yml            # 一键 Docker 自建部署配置
```

---

## 快速部署与使用

### 1. 自建 Go 中继服务端

#### 方式 A：Docker Compose 一键部署（推荐用于服务器）

```bash
# 如需启用创世初始化令牌防抢注，可设置 SNAPBEAM_BOOTSTRAP_TOKEN
docker compose up -d
curl http://127.0.0.1:8787/healthz
```

默认暴露宿主机 `8787` 端口，数据持久化在 Docker volume `snapbeam_data` (`/data`)。如需修改端口或配置反向代理 HTTPS，请调整 `docker-compose.yml` 中的端口映射或环境变量。

#### 方式 B：本地直接运行二进制

```bash
cd server
go build -o bin/snapbeam-server ./cmd/snapbeam-server
SNAPBEAM_ADDR=:8787 SNAPBEAM_DATA_DIR=./data ./bin/snapbeam-server
```

环境变量：
- `SNAPBEAM_ADDR`：监听地址（默认 `:8787`；若本机 `8787` 被其他服务占用，可改用如 `:28787`）
- `SNAPBEAM_DATA_DIR`：SQLite 数据库与密文 Blob 目录（默认 `./data`）
- `SNAPBEAM_BOOTSTRAP_TOKEN`：可选，设置后调用 `POST /v1/vaults/bootstrap` 需在请求头附带 `X-SnapBeam-Bootstrap-Token`

---

### 2. macOS 菜单栏客户端（`macos/`）

```bash
cd macos
swift test
bash scripts/build_app.sh
open build/SnapBeam.app
```

- 菜单栏点击图标即可：**初始化加密空间（Bootstrap）**、**生成一次性配对码**、**审批新设备（核对 6 位 SAS 码）**、**吊销设备并轮换密钥**、**开启剪贴板自动同步**。
- 接收到的图片自动解密落盘至 `~/.snapbeam/inbox/`，支持在菜单栏历史中一键复制文本或图片本地路径（方便直接粘贴进终端或 T3 Code）。
- **无 UI 联调/冒烟自检**：
  ```bash
  ./build/SnapBeam.app/Contents/MacOS/SnapBeamApp --smoke-test http://127.0.0.1:8787
  ```

---

### 3. Windows 原生 WinUI 3 客户端（`windows/`）

基于 **Windows App SDK 1.8 / WinUI 3（.NET 10）** 打造，提供原生 Windows 11 Mica 材质与 Fluent 2 界面、系统托盘常驻、Win32 原生剪贴板事件监听（零轮询，支持密码管理器与 Windows 剪贴板隐私标记过滤）、图片 PNG + DIB 双向剪贴板同步以及完整命令行冒烟自检能力。

```powershell
cd windows
# 运行跨端黄金密码学向量与端到端核心测试
dotnet test tests\SnapBeam.Core.Tests\SnapBeam.Core.Tests.csproj

# 编译 WinUI 3 桌面应用（x64）
powershell -ExecutionPolicy Bypass -File scripts\build.ps1 -Configuration Release -Platform x64

# 如需构建免安装独立便携目录（含 Windows App Runtime）
powershell -ExecutionPolicy Bypass -File scripts\build.ps1 -Configuration Release -Platform x64 -PublishPortable
```

- **界面与托盘特性**：
  - **同步流**：一键推送当前剪贴板、快捷文本发送（支持 `Ctrl+Enter` 与阅后即焚）、拖放文件/图片加密直传、类型筛选与搜索、图片缩略图与大图预览、一键复制本地收件箱路径或在资源管理器中定位。
  - **设备与安全**：支持创建新加密空间（Bootstrap）、8 位配对码加入、6 位 SAS 安全核验码弹窗确认审批、一键吊销设备并无感轮换 `EpochKey`。
  - **设置与系统集成**：支持中继连通性测试（`/healthz`）、自动同步与图片剪贴板回写开关、开机托盘静默自启、关闭最小化到托盘；本地私钥保存于 `%USERPROFILE%\.snapbeam\identity.json`（限制为仅当前 Windows 用户 NTFS ACL 可访问），接收图片/文件保存至 `%USERPROFILE%\.snapbeam\inbox\`。
- **无 UI 联调/冒烟自检**：
  ```powershell
  .\src\SnapBeam.App\bin\x64\Release\net10.0-windows10.0.26100.0\SnapBeam.exe --smoke-test http://127.0.0.1:8787
  ```

---

### 4. Android 客户端（`android/`）

#### 编译与安装
```bash
cd android
./gradlew testDebugUnitTest assembleDebug
adb install -r app/build/outputs/apk/debug/app-debug.apk
```

#### 本地 USB/无线 ADB 联调小贴士
```bash
# 若服务端运行在 Mac 本机的 8787（或自定义端口如 28787）
adb reverse tcp:8787 tcp:8787
```
在应用「设置 → 服务端地址」填入 `http://127.0.0.1:8787`（或自建服务器的局域网 / HTTPS 域名）并点击「测试连通性」。

#### 真机配对与日常使用步骤
1. 在 Mac 端（或已授权设备）点击「创建新加密空间」，随后点击「生成配对码」（8 位字母数字，5 分钟有效）。
2. 在 Android「设备 → 加入已有加密空间」输入服务端地址与配对码提交申请，屏幕将展示 **6 位 SAS 安全核验码**。
3. 在 Mac 端待审批列表中核对 SAS 码一致后点击「批准」，Android 端自动解包空间密钥并连上 WebSocket 实时通道。
4. 在「同步」页开启推荐权限（通知、相册读取、悬浮窗）：截屏后屏幕右侧即弹出 3 秒快捷胶囊，可一键加密同步或阅后即焚；也可在任意 App 的系统分享菜单中选择 **「推送到 SnapBeam」**。
