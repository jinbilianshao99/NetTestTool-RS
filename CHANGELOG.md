# 更新日志 (Changelog)

## v0.2.1 (2026-12-31)

- 修复快 Ping 汇总计时额外触发发包的问题，保留 512 个在途请求上限，减少逐包任务、内存分配和 JSON 复制。
- 降低高频 Ping 图表刷新开销，窗口最小化时持续回收过期速率样本。CSV 使用真实发包序号，报告与导出保留启动时的目标和配置。
- 设备、方案和历史记录按文件串行写入，避免同一应用实例的并发更新互相覆盖。提交失败时清理临时文件、提示错误，保留损坏的原文件。自动化报告保存失败后仍可导出。
- 修复跨缓冲区 CRLF 产生空行和长行重复扫描问题，减少正则缓存锁竞争。修正取消、未知和失败记录的通过判定。
- 新增并发写入、错误恢复、日志分块和前端回归测试。

## v0.2.0 (2026-12-31)

### 快 Ping（原生 ICMP 毫秒级间隔）与运行时修复
- **原生 ICMP 快 Ping：** 引入 `surge-ping`，单目标 Ping 不再逐包启动系统 `ping` 进程，改为原生 ICMP Echo 按间隔并发发包、独立等待回包；单目标最小间隔从 0.1s 降至 **0.001s（最高 1000 包/秒，在途探测上限 512）**，多目标轮询最小间隔降至 0.1s；前端输入框与快捷按钮同步支持「快 Ping 10ms / 极速 Ping 1ms」。
- **权限回退：** 原生 ICMP 不可用（无 `ping_group_range` 权限、Windows 非管理员或域名解析失败）时自动回退系统 `ping`，行为与原版一致；高频间隔下回退时会在日志中给出明确提示。
- **修复启动 panic：** 同步 Tauri 命令在主线程直接 `tokio::spawn` 触发 `there is no reactor running`，统一改用 `tauri::async_runtime::spawn` / `spawn_blocking`。
- **测试：** 新增 `ping_fast_interval_native_icmp`（100 包 / 1ms 间隔回环 0.11s 完成）与 `ping_fast_sustained_stress`（1000 包 / 1ms 持续压测）模块测试，总计 66 项测试通过（debug 与 release 双构建）。

### 性能与 UI 优化
- **Ping 高频 IPC 降噪：** 间隔 < 50ms 的快 Ping 不再逐包发送 `ping-reply` 日志，改为每秒一条汇总（已发/收到/丢包/平均/最近）；`ping-sample` 仍逐包推送供统计与曲线使用。
- **客户端与 DNS 复用：** 按 IPv4/IPv6 缓存 `surge-ping` 客户端，避免每次探测重建套接字与接收任务；Ping 域名解析结果缓存 30 秒，降低多目标/稳定性监控的重复解析开销。
- **扫描提速：** 网段扫描改用共享客户端的原生 ICMP 探测，无权限时自动回退系统 `ping`，减少 254 次进程创建。
- **网卡采样降载：** 网卡列表在 3 秒内复用缓存，网卡流量监控不再每 1.5 秒启动一次 `ip`/PowerShell 子进程。
- **Ping 页面体验：** 高频模式下曲线每 50ms 取一个采样点（避免 50 个点只覆盖几十毫秒），丢包卡片补充实时包速率（包/秒）；新增「快 Ping 模式」提示、记住上次间隔，输入框与快捷按钮联动。

## v0.1.0 (2026-12-31)

### UI 样式升级、可视化缺陷修复与跨平台发布流水线
- **UI 样式与双主题高对比度重构：** 为深色/浅色主题建立完整语义日志与滚动条变量（修复浅色模式下 `.log-heading`/`.log-summary`/`.log-warning`/`.log-error`/`.log-success` 及滚动条 hover 低对比度缺陷）；新增 `color-scheme: dark/light` 与统一控件样式；同步 Chart.js 主题色板与品牌标识（`NetTestTool-RS` / `v0.1.0` / `RUST` / `HRUFT`）。
- **可视化巡检缺陷修复：** 修复 `<select>` 双下拉箭头与窄列文本换行裁切；修复 `≤1160px` 概览条 4 卡片留空位问题（改为规整 2×2）；修复窄窗（`1060px`）6 标签诊断头溢出与表格横向裁切；修复命令面板（`Ctrl+K`）输入框悬浮聚焦外框与全局 `Esc` 关闭，补充 DevTools 快捷入口与键盘提示底栏。
- **多平台 CI 与自动发布：** 新增 `.github/workflows/ci.yml` 与 `.github/workflows/release.yml`，推送 `v*` 标签自动构建并发布 Linux（`.AppImage`/`.deb`/便携包）、Windows（NSIS `.exe`/`.msi`/便携包）、macOS（`.dmg`/`.zip`）与 `SHA256SUMS.txt`。

### 缺陷修复与全模块测试补齐
- **文件传输：** 修复 HRUFT 4.1.0 持续接收死锁问题（立即识别 `Listening on` 就绪并在单次完成后稳定重启监听）；修复 TCP v2 接收端来源 IP、发送端并发读取 ACK（大文件提前拒绝不再误报 Broken pipe）、原子提交前 `sync_data`、只读目录 `EACCES` 诊断与非法参数队列解锁。
- **HTTP/HTTPS 与诊断：** 重写 HTTP 调试链路为 `hyper + tokio-native-tls`，实现真实 `dnsMs`/`tcpMs`/`tlsMs`/`ttfbMs`/`downloadMs`/`totalMs` 分阶段耗时、重复响应头合并、>2 MiB 即时流截断与 `CancellationToken` 中断；修复 `ignoreCert=true` 下自签名证书误报受信任问题；并发化 DNS 记录查询并支持可取消。
- **核心纯逻辑与系统采集：** 修复 `clamp_int`/`clamp_num` 空白/`null` 回退、`parse_mask` CIDR > 32 下溢、`detect_virtual_interface` 大小写匹配与 `macOS`/`win32` 平台兼容；过滤回环接口并修复 Windows 单网卡 JSON 解析；新增 `ByteLineReader` 支持 `\r` 进度与非 UTF-8/GBK 容错；Windows 子进程默认 `CREATE_NO_WINDOW`。
- **吞吐量 / Ping / 扫描 / Socket / 自动化 / 命令层：** 修复 iPerf2 服务端连接日志、UDP 指标、手动停服误报及批量任务取消；修复 Ping 跨 tick 去重与 `missing_cmd` 状态；实现 Socket 客户端 `localAddress` 绑定、UDP `SO_REUSEADDR`、`stop()` 状态推送与有界写队列；修复自动化取消后报告回传与立即重启隔离；异步化文件对话框、实现 `app_devtools` 并修复拖拽事件作用域。
- **测试补齐：** 引入 `EventSink` 无窗口测试抽象，新增 `tests/modules.rs`（28 项全模块集成与故障注入测试）并扩展 `tests/core.rs`（31 项），总计 64 项测试全部通过。

### 初始 Rust 重构版本
- 以 Tauri v2 + Rust 重建 NetTestTool Pro 主进程，复用原 Electron 版原生 HTML/CSS/JS 前端，新增 `frontend/bridge.js` 将原 `window.api` 契约映射到 Tauri 命令与事件。
- 纯逻辑层（`src/core/`）完整移植原 `lib/core.js`，主进程 8 大功能域全部用 Rust 实现，并保留随包 `hruft` 4.1.0 与 `iperf2` 2.2.1 二进制。
