# 测试报告

## v0.2.1

- Rust 测试覆盖并发写入、落盘失败回滚、损坏文件保护、报告结论、跨块 CRLF 与取消后续读。前端通过 `node --test tests/frontend.test.cjs` 检查后台采样、乱序导出、配置快照和存储失败提示。
- 云端开发机缺少 GTK/WebKitGTK 开发库。使用临时副本剥离 Tauri 窗口与命令层、改用 Tokio 启动后台任务，进行后端预检。原版和更新版在禁用 ICMP 且无系统 ping 的环境中均无法通过回环扫描用例。完整构建和测试以 GitHub Actions 为准，未放宽原测试断言。
- 日志读取微基准（Linux x86_64、Rust 1.100.1，同一进程使用前后两版 ByteLineReader 读取内存切片，split_cr=true，示例程序 opt-level=3，5 次中位数）：10 万行 `line a\r\n` 从 5.49 ms 降至 3.59 ms；单行 1,048,575 个 ASCII 字符加换行从 80.75 ms 降至 1.85 ms。该结果只反映解析开销，不代表网络吞吐量。

## v0.2.0

* **日期：** 2026-12-31
* **环境：** Linux x86_64，Rust 1.100.1，Tauri 2.13

## 执行结果

| 命令 | 结果 |
| --- | --- |
| `cargo fmt --all -- --check` | 通过 |
| `cargo check --workspace --all-targets --locked` | 通过 |
| `cargo clippy --workspace --all-targets --locked -- -D warnings` | 通过（0 警告） |
| `cargo test --workspace --locked` | 通过：**66 passed, 0 failed**（`tests/core.rs` 31 + `tests/integration.rs` 5 + `tests/modules.rs` 30） |
| `cargo test --workspace --release --locked` | 通过：**66 passed, 0 failed**（release 优化构建下全量回归） |
| `cargo test --workspace --doc --locked` | 通过 |
| `cargo doc --workspace --no-deps --locked` | 通过（0 警告） |
| `cargo build --workspace --release --locked` | 通过（`target/release/nettesttool-rs`） |

## 关键实测验证点

- **HRUFT 4.1.0 连续多文件接收：** 实测监听启动后及时进入 `running: true`，单次发送队列连续传输 2 个二进制文件均完整落盘且字节一致。
- **TCP v2 故障注入矩阵：** 覆盖覆盖中断保原文件、2 MiB 大文件 `skip` 并发捕获 `SKIPPED` ACK、`rename`、严格字节长度校验（`SIZE_EXCEEDED`/0 B）、对端断连无 ACK、v1/v99 版本协商、`requireConfirm` 接受/拒绝/超时及 `EACCES` 只读目录。
- **iPerf2 2.2.1 回环与批量任务：** 实测服务端/客户端 1 s TCP 回环吞吐、客户端令牌取消、手动停服无“异常退出”误报、并行流对比完成态与阶梯测速及时中止。
- **HTTP/HTTPS 与 TLS 实测：** 本地模拟 HTTP/1.1 与自签名 HTTPS 服务端实测：分阶段耗时、重复头合并、跨源 302 敏感头剥离、5 跳成功与死循环 `REDIRECT_LIMIT`、>2 MiB 截断、挂起取消，以及自签名证书在 `ignoreCert=true` 下如实报告 `tls.cert.authorized = false`。
- **快 Ping 与性能优化：** 原生 ICMP 1ms 间隔 100 包回环 0.11s 完成；1000 包 1ms 持续压测全部成功且无任务泄漏；高频模式按秒汇总日志不逐包刷屏；原生 ICMP 扫描发现本机回环地址；网卡列表 3 秒缓存与 DNS 30 秒缓存生效。
- **Socket 调试与自动化：** 实测 TCP Server/Client（含 `localAddress` 绑定）、HEX/UTF-8 收发、踢除客户端、`stop()` 推送状态事件、UDP `reuseAddr` 回环；实测自动化 `expectOpen=false` 严格判定、取消后立即重启的事件隔离与单独取消的终态报告回传。

## 发布流水线

- v0.2.0 标签触发跨平台发布工作流：Linux / Windows / macOS 构建与测试全部通过，Release 附件含 AppImage、deb、NSIS setup.exe、MSI、dmg、便携包与 SHA256SUMS.txt。
- Windows 发布任务曾因 GitHub 合作运行器 bash 启动故障与 vcpkg OpenSSL 缓存恢复问题失败，已改为直接 `cargo install tauri-cli`、每次显式安装 vcpkg OpenSSL 并设置 `OPENSSL_DIR` 后稳定通过。

## 未执行

- Windows/macOS 真机编译与系统命令实测：当前环境仅有 Linux 工具链。
- 桌面安装包（AppImage/deb/NSIS/dmg）由 GitHub Actions 发布工作流在目标平台构建；本机未安装 Tauri CLI。
- `cargo audit` / `cargo deny`：当前离线环境未安装对应外部子命令且无网络访问。

## 结论

全部 66 项自动化测试（debug 与 release 双构建）与全部 Rust 质量门禁（`fmt` / `check` / `clippy -D warnings` / `test` / `doc` / `release build`）均一次通过，已修复审查发现的 P0/P1/P2/P3 后端与桥接缺陷。跨平台真机验收与安装包打包待目标平台继续完成。
