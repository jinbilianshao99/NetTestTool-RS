# 测试计划

## 范围

| 层级 | 内容 | 手段 |
| --- | --- | --- |
| 纯逻辑单元测试 | 校验、空白/null 回退、CIDR 边界、参数构造、解析、虚拟网卡识别、Linux/Windows 网卡 JSON 过滤、`ByteLineReader`、子网、报文、协议、报告 | `tests/core.rs`（31 项） |
| 协议与二进制集成 | 元数据逐字节分片、ACK 抗噪、JSON 块嵌套提取、重定向降级告警、随包二进制版本冒烟 | `tests/integration.rs`（5 项） |
| 全模块集成与故障注入 | Storage 跨重启持久化、TaskRegistry、Runtime 环境健康与非零退出诊断、System 网卡/监听端口/监控、Ping、Scan、Socket TCP/UDP、TCP v2 故障注入矩阵、HRUFT 4.1.0 连续多文件接收、iPerf2 回环与批量取消、HTTP/TLS/端口/DNS/WoL/分层诊断、Automation 严格判定与取消重启隔离 | `tests/modules.rs`（28 项） |
| 平台验证 | Windows/macOS 真机系统命令、随包二进制与安装包 | 待目标平台执行 |

## 重点覆盖用例

- **输入与边界：** 空串/`null` 数值回退、`/%d > 32` 无整数下溢、非法 IP/端口/HEX/Base64、路径穿越与 Windows 保留文件名、超长元数据、`/32` 与 `/31` 网段、端口范围上限
- **字符与行缓冲：** `ByteLineReader` 独立 `\r`、`\r\n`、`\n` 与非 UTF-8 字节流安全解码
- **TCP v2 传输故障注入：** 256 KiB 二进制 SHA-256 校验、覆盖模式中断保护原文件并清理 `.part`、`skip` 策略下 2 MiB 大文件并发捕获结构化 `SKIPPED` ACK、`rename` 唯一命名、声明 3 B 实发 10 B / 0 B 实发 5 B / 0 B 实发 0 B、对端断连无 ACK 严禁假成功、v1 兼容与 v99 `PROTOCOL_UNSUPPORTED`、`requireConfirm` 接受（含真实 `remoteAddress`）/拒绝/超时、只读目录 `EACCES`、非法目标解锁队列
- **真实随包二进制：** HRUFT 4.1.0 持续监听就绪与连续双文件完整传输；iPerf2 2.2.1 服务端/客户端回环、手动停服无异常退出误报、客户端取消、并行流对比与阶梯测速取消
- **HTTP/TLS 与安全：** 真实 `dnsMs`/`tcpMs`/`tlsMs`/`ttfbMs`/`downloadMs`/`totalMs`、POST + 重复响应头合并、跨来源 302 剥离 `Authorization`/`Cookie`、5 跳成功与死循环 `REDIRECT_LIMIT`、>2 MiB 流式响应立即截断不挂死、挂起请求可取消、自签名 HTTPS 证书在 `ignoreCert=false` 拒绝且在 `ignoreCert=true` 下如实报告 `authorized: false` 与 `authError`
- **自动化严格口径：** `expectOpen: false` 仅真实 `ECONNREFUSED` 判 `PASS`，非法目标判 `FAIL`，DNS 失败/超时判 `UNKNOWN`；取消后立即重启不泄漏旧 `runId` 事件；单独取消时回传 `CANCELLED` 终态报告

## 未覆盖（需目标平台验证）

- Windows/macOS 真机上的系统命令输出与 GUI 交互回归
- 磁盘满（`ENOSPC`）级别的块设备故障注入
- 桌面安装包（AppImage/deb/NSIS/dmg）打包与自动更新通道
