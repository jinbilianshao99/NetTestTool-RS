# 架构说明

## 总体结构

```text
Tauri 窗口 (frontend/index.html + renderer/*.js)
        │  window.api.*（frontend/bridge.js → Tauri invoke / event）
        ▼
src/commands.rs（Tauri 命令层）
        ▼
src/state.rs AppState { Ctx, 各功能模块 }
        ├── core/        纯逻辑：校验、参数构造、解析、子网、报文、报告、传输协议
        ├── runtime.rs   随包二进制定位、环境自检、命令探测
        ├── tasks.rs     全局任务注册表（CancellationToken + 守卫自动注销）
        ├── storage.rs   JSON 持久化（设备/传输历史/测试历史/方案）
        ├── system.rs    网卡、路由、端口、公网 IP、实时流量
        ├── ping.rs      单目标/多目标/稳定性 Ping
        ├── scan.rs      ARP 与网段扫描
        ├── throughput.rs iPerf 2 服务端/客户端/阶梯/对比
        ├── transfer.rs  HRUFT 与 TCP v2 文件传输
        ├── diagnostics.rs 端口/DNS/路由追踪/分层诊断/HTTP/WoL
        ├── socket_debug.rs TCP/UDP 调试
        └── automation.rs 自动化验收引擎
```

## 关键设计

- **前端零改动复用**：原 `preload.js` 的 `window.api` 契约在 `frontend/bridge.js` 中用 Tauri `invoke`/`event.listen` 重新实现，渲染层 11 个模块无需改动（仅文件拖拽改为监听 Tauri 原生拖放事件）。
- **任务治理**：所有后台任务通过 `TaskRegistry` 注册 `CancellationToken`，`app_stop_all` 与退出清理统一取消；各模块自身也保存取消令牌用于单项停止。
- **事件模型**：模块通过 `util::emit` 向窗口发送与 Electron 版同名的事件通道（`ping-sample`、`tp-data`、`file-transfer-progress` 等），载荷字段保持一致。
- **错误与状态**：命令层返回 `Result<T, String>` 或结构化 JSON；业务状态用枚举/结构体表达，不使用全局可变静态。
- **安全**：外部命令参数化调用；文件名净化与路径穿越防护；TCP 接收先写唯一 `.part`，校验长度与 SHA-256 后原子重命名；HTTP 跨来源重定向剥离敏感头；HTML 报告统一转义。

## 模块依赖方向

`commands → state → 功能模块 → core / util / tasks / runtime`，功能模块之间仅通过 `Ctx`（app、runtime、storage、tasks）与显式注入的模块引用（automation → ping/diagnostics/throughput）交互。
