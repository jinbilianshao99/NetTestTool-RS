# 技术决策记录

## D1. 采用 Tauri v2 + 复用原前端（而非纯 Rust GUI）

- **原因：** 原前端为无框架原生 HTML/CSS/JS，仅依赖 `window.api`；Tauri v2 可直接加载静态目录，主进程全部用 Rust 重写。相比 egui/iced 重写 4600+ 行 UI 与 Chart.js 图表，工作量与视觉回归风险显著更低。
- **替代方案：** 纯 Rust 原生 GUI（工作量约增加 30–50 人日，图表/拖拽/主题需重做）；保留 Electron 仅把热点逻辑用 napi-rs 改写（非真正重构）。
- **风险：** WebKitGTK 与 Chromium 的少量渲染差异需实测。

## D2. 随包二进制继续使用外部进程

- **原因：** HRUFT（可靠 UDP + BLAKE3）与 iPerf 2.2.1 已有稳定实现与跨平台二进制，重写收益低。
- **实现：** `runtime.rs` 按 `NTT_BIN_DIR` → 源码 `resources/bin/<platform>` → 资源目录 → 可执行文件同级目录查找，支持系统 PATH 回退与探活缓存；子进程统一通过 `util::new_command` 创建（Windows 启用 `CREATE_NO_WINDOW` 避免黑框，所有命令均为参数数组），并通过 `ByteLineReader` 按字节拆行解码以兼容 Windows CP936/GBK 与 HRUFT 独立 `\r` 进度刷新。

## D3. 异步运行时、任务取消与无窗口可测试架构

- **原因：** 大量长连接/并发探测（扫描 24 并发、端口 32 并发、TCP 服务端多连接、UDP 收发）适合 Tokio；Tauri 本身使用 Tokio。
- **取消：** 统一使用 `tokio_util::sync::CancellationToken`，通过 `TaskRegistry` 管理，确保全局停止与退出时所有子任务与子进程及时释放。
- **事件抽象（`EventSink`）：** 在 `src/state.rs` 中引入 `EventSink` trait（生产环境为 `TauriEventSink`，集成测试使用 `RecordingEventSink`），使全部 11 个后端模块无需桌面窗口即可执行真实回环与故障注入测试。

## D4. HTTP/HTTPS 调试采用 `hyper` + `tokio-native-tls` + `openssl`

- **原因：** 仅靠 `reqwest` 无法精确拆分 `dnsMs` / `tcpMs` / `tlsMs`，也无法直接暴露对端证书链校验细节。重构为：`tokio::net::lookup_host` → `TcpStream::connect` → `tokio_native_tls::TlsConnector` → `hyper::client::conn::http1`，逐阶段采集真实 `dnsMs`、`tcpMs`、`tlsMs`、`ttfbMs`、`downloadMs`、`totalMs`；响应流超过 2 MiB 即刻断开连接避免挂起，并支持重复响应头合并与实时 `CancellationToken` 中断。
- **TLS 校验：** 在计时窗口之外通过 `openssl` 以 `SslVerifyMode::PEER` 获取协议版本、套件和真实信任状态；即便 `ignoreCert: true`，自签名/过期证书依然如实报告 `authorized: false` 与 `authError`，不再误报为受信任。

## D5. 工作区共享库 `liblsx-rs` 复用评估

- **依据：** 按工作区根规范 `../AGENTS.md` §7.4 与 `../REQUIREMENTS.md` 审查了 `/home/lsx/Code/Rust/liblsx-rs`。
- **结论：** `liblsx-rs` 当前仅暴露 `bytes::hex_preview`（截断式调试十六进制预览）和 `io::read_limited`（同步 `std::io::Read` 限长读取）。NetTestTool-RS 需要完整无截断 HEX 编解码（报文调试/Socket 收发）以及异步 `tokio::io` / `hyper` 流式限长截断，两者接口语义不匹配；强行引入不会减少复杂度，因此当前不引入 `liblsx-rs` 依赖。后续如在工作区沉淀跨项目的异步限流读取或网络校验工具，可再统一上提。

## D6. 存储格式与数据兼容

- **原因：** 继续使用原 Electron 版的 JSON 文件名与字段结构（`devices.json`、`transfer-history.json`、`test-history.json`、`automation-suites.json`），便于用户迁移数据。
- **位置：** Tauri 应用数据目录下的 `ntt-store/`。

## D7. 开发者工具、图标与打包

- **开发者工具：** 在 `Cargo.toml` 启用 `tauri` 的 `devtools` feature，使 `app_devtools` 命令可在桌面运行时真正打开 WebView DevTools。
- **图标与打包：** Tauri 要求 RGBA 图标；原项目调色板 PNG 已转换为 RGBA。打包目标先提供 AppImage/deb；Windows/macOS 需在对应平台构建。
