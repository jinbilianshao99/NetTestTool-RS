# NetTestTool-RS

NetTestTool Pro 的 Rust 重构版本：基于 **Tauri v2 + Rust** 的跨平台桌面网络测试、调试与自动化验收工作台。界面沿用原 Electron 版的原生 HTML/CSS/JS 前端，主进程逻辑全部由 Rust 实现。

> 当前版本：**v0.2.0** · 更新明细见 [CHANGELOG.md](CHANGELOG.md) · 采用 [MIT License](LICENSE)。
> 遵循工作区统一研发与需求规范：[../AGENTS.md](../AGENTS.md) 与 [../REQUIREMENTS.md](../REQUIREMENTS.md)。

## 核心功能

| 模块 | 主要能力 |
| --- | --- |
| **1. 网络信息与网卡监控** | 主机概览、DNS 服务器、默认网关、网卡列表（MTU/链路速率/IPv6/虚拟网卡识别）、实时网卡收发速率与总流量、ARP 邻居表（OUI 厂商识别）、本机监听端口与路由表、公网出口 IP |
| **2. 网段扫描与设备管理** | 按子网掩码精确展开（支持 /32 与 /31 边界，大网段自动收敛 /24）、并发 Ping 扫描、ARP 快照加速、反向 DNS、设备收藏库（分组/备注/搜索/持久化） |
| **3. Ping 与稳定性监控** | 原生 ICMP 快 Ping（单目标最小 0.001s / 最高 1000 包每秒，并发在途等待回包，无权限自动回退系统 ping）、单目标逐包分类（成功/超时/不可达/命令缺失）、P95 等 KPI、多主机并行对比（最多 10 节点，最小 0.1s）、长期稳定性监控（在线/恢复/高延迟事件） |
| **4. 吞吐量测试 (iPerf 2)** | 服务端/客户端、多流并发与官方 `[SUM]` 聚合、双向测试（`-d`/`-r` + `-L`）、源网卡绑定、UDP 抖动/丢包、速率阶梯扫描与 TCP/UDP 对比 |
| **5. 文件传输中心** | HRUFT 4.1.0（可靠 UDP、BLAKE3 校验）与自研 TCP v2 原子传输（版本协商、SHA-256、`.part` 原子提交、重命名/跳过/覆盖策略、接收确认、严格字节长度校验） |
| **6. TCP / UDP 调试助手** | TCP 客户端、多客户端 TCP 服务端（单发/广播/踢出）、UDP 单播/广播/组播，UTF-8/ASCII/HEX 编解码、收发计数（chunk/datagram） |
| **7. 综合网络诊断与报文工具** | 一键分层诊断（网卡→网关→DNS→ICMP→TCP，可取消）、TCP 端口探测、DNS 并发多记录查询、路由追踪、HTTP/HTTPS 调试（真实 DNS/TCP/TLS/TTFB/下载分阶段耗时、重定向安全处理、真实 TLS 证书信任校验、2 MiB 即时截断）、HEX/Base64/大小端/CRC/校验和、子网计算器、Wake-on-LAN |
| **8. 自动化测试与历史报告** | 多步骤方案（Ping/端口/DNS/HTTP/iPerf）、重复轮次与阈值验收、独立 `runId`、`CANCELLED`/`UNKNOWN` 严格口径、测试历史对比与 CSV/JSON/HTML 报告 |

## 系统要求

- Rust 1.100.1（由 `rust-toolchain.toml` 固定）
- Linux 桌面构建需要 WebKitGTK 4.1、GTK 3 开发库（Tauri v2 依赖）
- 随包二进制：`resources/bin/linux/{hruft,iperf2}`、`resources/bin/windows/*`（来自原 NetTestTool 项目，MIT 许可）

## 构建与运行

```bash
cd /home/lsx/Code/Rust/NetTestTool-RS
cargo test --locked          # 单元测试与集成测试
cargo build --release --locked
./target/release/nettesttool-rs
```

打包安装包（需本机安装 Tauri CLI）：

```bash
cargo install tauri-cli --version "^2"
cargo tauri build
```

质量检查：

```bash
sh scripts/check.sh          # fmt + clippy -D warnings + test + release build
```

## 使用说明

1. 启动应用后默认进入「网络信息」页，可查看网卡、路由、ARP 与实时流量。
2. 在「Ping / 扫描 / 吞吐量 / 文件传输 / 调试 / 诊断 / 自动化」各标签页中按提示填写参数并执行。
3. 文件传输需要选择保存目录并启动接收服务；发送端选择文件后填写目标 IP 与端口。
4. 自动化方案默认内置「基础网络连通性验收」，可在「自动化」页编辑并运行。

## 配置说明

- 数据目录：`<系统应用数据目录>/com.nettesttool.rs/ntt-store/`，保存设备收藏、传输历史、测试历史与自动化方案（与原 Electron 版 JSON 结构兼容）。
- 随包二进制查找顺序：环境变量 `NTT_BIN_DIR` → 源码目录 `resources/bin/<platform>` → Tauri 资源目录 `bin/<platform>` → 可执行文件同级 `resources/bin/<platform>`。
- iPerf 2 不可用时会自动回退到系统 `iperf`/`iperf2`。

## 常见问题

- **启动失败提示缺少 WebKitGTK**：安装 `webkit2gtk-4.1` 与 `gtk3` 开发包后重新构建。
- **iPerf 服务端启动失败**：确认随包 `iperf2` 可执行，或系统已安装 `iperf`；Windows 下检查杀毒软件是否拦截。
- **HRUFT 不可用**：确认 `resources/bin/<platform>/hruft` 存在且具备可执行权限。

## 已知限制

- 当前在 Linux 上完成构建与 64 项自动化测试；Windows/macOS 代码路径已实现（含 JSON 单元测试）但未在目标真机验证。
- 自动更新（`updater-status` 事件）尚未接入发布通道与签名密钥，仅保留前端监听接口。
- 随包二进制仅提供 Linux/Windows 版本，macOS 需系统安装 `iperf`。

## 项目结构

```text
├── src/                    # Rust 后端（core 纯逻辑 + 各功能模块 + Tauri 命令）
│   ├── core/               # 校验、参数构造、解析、子网、报文、报告、传输协议
│   ├── runtime.rs          # 随包二进制定位与环境自检
│   ├── storage.rs          # 本地 JSON 持久化
│   ├── system.rs / ping.rs / scan.rs
│   ├── throughput.rs / transfer.rs / diagnostics.rs
│   ├── socket_debug.rs / automation.rs
│   ├── commands.rs         # Tauri 命令注册
│   └── lib.rs / main.rs
├── frontend/               # 原 Electron 版前端（HTML/CSS/JS）+ bridge.js
├── resources/bin/          # 随包 HRUFT 与 iPerf 2 二进制
├── tests/                  # 单元测试与集成测试
├── docs/                   # 需求、架构、决策、进度与测试文档
└── scripts/check.sh        # 质量检查脚本
```

## 许可

[MIT](LICENSE)
