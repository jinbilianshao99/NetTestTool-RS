# 会话交接

## 项目状态

- 路径：`/home/lsx/Code/Rust/NetTestTool-RS`
- 版本：v0.1.0，Rust 1.100.1，Edition 2024，Tauri v2（`unsafe_code = "forbid"`）
- 已完成相对原 Electron v1.7.3 的全量源码审查、P0–P3 缺陷修复与 64 项自动化测试补齐，Linux 下全量质量门禁与 Release 构建全部通过

## 关键文件

- `src/lib.rs`：Tauri 构建入口与 74 个命令注册
- `src/commands.rs`：命令层（阻塞对话框已移入 `spawn_blocking`，`app_devtools` 已接入）
- `src/util.rs`：统一子进程构造（`CREATE_NO_WINDOW`）、`ByteLineReader`（`\r`/`\r\n`/`\n` + GBK 容错）与 Node 兼容平台名
- `src/state.rs`：`EventSink` 抽象、`Ctx`（支持无窗口测试）与 `AppState` 模块装配
- `src/core/`：纯逻辑层（已修复空白数值回退、CIDR > 32 下溢、虚拟网卡大小写匹配等）
- `src/transfer.rs`：HRUFT 持续接收状态机 + TCP v2 原子落盘（含并发 ACK 读取、真实对端 IP、`sync_data`）
- `src/diagnostics.rs`：`hyper + tokio-native-tls` 分阶段 HTTP/HTTPS 探测、真实证书链校验、并发 DNS、端口扫描、路由追踪与可取消分层诊断
- `src/socket_debug.rs`：TCP/UDP 调试（支持客户端 `localAddress`、UDP `SO_REUSEADDR`、有界写队列与 `conn_id` 防错乱）
- `src/automation.rs`：自动化编排引擎（`active_run_id` 隔离，支持取消后报告回传与立即重启）
- `frontend/bridge.js` & `frontend/renderer/transfer.js`：IPC 桥与按传输发送页生效的原生拖放
- `tests/core.rs`、`tests/integration.rs`、`tests/modules.rs`：64 项单元测试、集成测试与故障注入回归套件

## 最近验证结果

- `cargo fmt --all -- --check`：通过
- `cargo check --workspace --all-targets --locked`：通过
- `cargo clippy --workspace --all-targets --locked -- -D warnings`：通过（0 警告）
- `cargo test --workspace --locked`：通过（31 + 5 + 28 = 64 passed, 0 failed）
- `cargo test --workspace --doc --locked`：通过
- `cargo doc --workspace --no-deps --locked`：通过（0 警告）
- `cargo build --workspace --release --locked`：通过（Linux x86_64）

## 恢复工作命令

```bash
cd /home/lsx/Code/Rust/NetTestTool-RS
sh scripts/check.sh
```

## 下一阶段任务

1. Windows/macOS 真机验证（系统信息命令、CP936/GBK 子进程输出、随包二进制与打包）
2. `cargo tauri build` 生成 AppImage/deb/NSIS/dmg 安装包
3. 如需线上自动更新，联网引入 `tauri-plugin-updater` 并配置签名密钥与发布源
