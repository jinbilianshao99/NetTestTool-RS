# 项目进度

* **当前版本：** v0.2.1
* **当前里程碑：** M7（缺陷修复、全模块测试补齐与发布准备）
* **已完成：**
  - 工程初始化：Cargo 2024、`rust-toolchain.toml` 1.100.1、Tauri v2 配置、`unsafe_code = "forbid"`
  - 全量对照原 Electron v1.7.3 审查并修复所有 P0/P1/P2/P3 缺陷：
    - **P0：** 修复 HRUFT 持续接收死锁并实测双文件连续接收；修复 `clamp_int`/`clamp_num` 空白/`null` 回退；修复 `parse_mask` CIDR > 32 下溢；修复 Windows 子进程黑框与 GBK/独立 `\r` 读取；升级 HTTP 调试为 `hyper + tokio-native-tls` 真实分阶段耗时与即时流截断。
    - **P1：** 修复非回环网卡过滤与 Windows 单对象 JSON 解析；修复 `runtime` 探活缓存与空 stderr 退出码诊断；修复多目标/稳定性 Ping 跨 tick 去重与 `missing_cmd` 状态；修复 TCP v2 真实来源 IP、大文件并发 ACK 读取与 `sync_data`；修复 iPerf2 服务端连接日志/UDP 指标/手动停服误报及批量任务取消；修复 `ignoreCert=true` 证书信任状态如实校验与并发 DNS 查询；修复 Socket `localAddress`/UDP `SO_REUSEADDR`/`stop()` 状态事件与有界队列；修复自动化取消后报告回传与重启隔离；修复命令层阻塞文件对话框异步化、`app_devtools` 实现及拖拽监听器保护。
  - 引入 `EventSink` 抽象，补齐全模块集成与故障注入测试（`tests/core.rs` 31 + `tests/integration.rs` 5 + `tests/modules.rs` 30 = 66 项全部通过）
  - 通过全量质量门禁（`fmt` / `check` / `clippy -D warnings` / `test` / `doc` / `release build`）
* **未完成：**
  - Windows/macOS 真机验证
  - 自动更新发布通道接入（需 `tauri-plugin-updater` 与签名密钥）
* **v0.2.1 更新：** 修复快 Ping 调度与导出、并发存储及跨块换行处理，新增前端回归与发布前校验。
* **v0.2.0 测试结果：** `cargo test --workspace --locked` 与 `--release` **66 passed, 0 failed**；`cargo clippy --workspace --all-targets --locked -- -D warnings` 通过；`cargo doc --workspace --no-deps --locked` 通过；`cargo build --workspace --release --locked` 通过（Linux x86_64）
* **v0.2.0 新增：** 原生 ICMP 快 Ping（最小 1ms）、高频汇总日志、客户端/DNS 缓存、原生 ICMP 网段扫描、网卡列表缓存、Ping 曲线 50ms 采样与包速率显示
* **已知问题：** 见 README「已知限制」与 `docs/TEST_REPORT.md`
* **下一步：** 在 Windows/macOS 真机验证；如需要自动更新再接入发布签名通道
* **v0.2.0 已正式发布（2026-12-31）：** GitHub Release [v0.2.0](https://github.com/jinbilianshao99/NetTestTool-RS/releases/tag/v0.2.0) 含 Linux AppImage/deb/便携包、Windows NSIS/MSI/便携包、macOS dmg/zip 与 SHA256SUMS.txt
