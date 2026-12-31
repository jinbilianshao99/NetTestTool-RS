//! 应用上下文、事件发送抽象与模块装配。

use std::path::PathBuf;
use std::sync::Arc;

use serde::Serialize;
use serde_json::Value;
use tauri::{AppHandle, Emitter, Manager};

use crate::automation::AutomationModule;
use crate::diagnostics::DiagnosticsModule;
use crate::ping::PingModule;
use crate::runtime::Runtime;
use crate::scan::{ArpModule, ScanModule};
use crate::socket_debug::SocketModule;
use crate::storage::Storage;
use crate::system::SystemModule;
use crate::tasks::TaskRegistry;
use crate::throughput::ThroughputModule;
use crate::transfer::TransferModule;

/// 后端事件发送抽象：桌面运行时转发到 Tauri 窗口，测试环境可收集事件断言。
pub trait EventSink: Send + Sync {
    /// 发送一条事件载荷到指定通道。
    fn emit(&self, channel: &str, payload: Value);
}

struct TauriEventSink {
    app: AppHandle,
}

impl EventSink for TauriEventSink {
    fn emit(&self, channel: &str, payload: Value) {
        if let Err(e) = self.app.emit(channel, payload) {
            eprintln!("[IPC] 发送失败 ({channel}): {e}");
        }
    }
}

/// 空事件接收器（用于不需要观察事件的后台或测试场景）。
pub struct NoopEventSink;

impl EventSink for NoopEventSink {
    fn emit(&self, _channel: &str, _payload: Value) {}
}

/// 各模块共享的上下文（可克隆）。
#[derive(Clone)]
pub struct Ctx {
    sink: Arc<dyn EventSink>,
    runtime: Runtime,
    storage: Storage,
    tasks: TaskRegistry,
}

impl Ctx {
    /// 基于 Tauri 应用句柄构建上下文。
    pub fn new(app: AppHandle) -> Self {
        let base = app
            .path()
            .app_data_dir()
            .unwrap_or_else(|_| PathBuf::from("."));
        let resource_dir = app.path().resource_dir().ok();
        let sink: Arc<dyn EventSink> = Arc::new(TauriEventSink { app });
        Self::with_parts(base, resource_dir, sink)
    }

    /// 以显式目录与事件接收器构建上下文（支持无窗口集成测试）。
    pub fn with_parts(
        data_dir: PathBuf,
        resource_dir: Option<PathBuf>,
        sink: Arc<dyn EventSink>,
    ) -> Self {
        let runtime = Runtime::new(resource_dir);
        let storage = Storage::new(data_dir);
        Self {
            sink,
            runtime,
            storage,
            tasks: TaskRegistry::new(),
        }
    }

    /// 使用自定义随包二进制目录构建上下文（供集成测试与故障注入使用）。
    pub fn with_bin_dir(data_dir: PathBuf, bin_dir: PathBuf, sink: Arc<dyn EventSink>) -> Self {
        let runtime = Runtime::with_bin_dir(bin_dir);
        let storage = Storage::new(data_dir);
        Self {
            sink,
            runtime,
            storage,
            tasks: TaskRegistry::new(),
        }
    }

    /// 发送事件到前端或测试收集器。
    pub fn emit<T: Serialize>(&self, channel: &str, payload: T) {
        if let Ok(value) = serde_json::to_value(payload) {
            self.emit_value(channel, value);
        }
    }

    /// 已组装的 JSON 直接交给事件接收器，避免再次遍历和分配。
    pub(crate) fn emit_value(&self, channel: &str, value: Value) {
        self.sink.emit(channel, value);
    }

    /// 运行时。
    pub fn runtime(&self) -> &Runtime {
        &self.runtime
    }

    /// 存储。
    pub fn storage(&self) -> &Storage {
        &self.storage
    }

    /// 任务注册表。
    pub fn tasks(&self) -> &TaskRegistry {
        &self.tasks
    }
}

/// 应用全局状态。
pub struct AppState {
    /// 共享上下文。
    pub ctx: Ctx,
    /// Ping 模块。
    pub ping: PingModule,
    /// ARP 模块。
    pub arp: ArpModule,
    /// 网段扫描模块。
    pub scan: ScanModule,
    /// 系统信息模块。
    pub system: SystemModule,
    /// 吞吐量模块。
    pub throughput: ThroughputModule,
    /// 文件传输模块。
    pub transfer: TransferModule,
    /// 诊断模块。
    pub diagnostics: DiagnosticsModule,
    /// Socket 调试模块。
    pub socket: SocketModule,
    /// 自动化模块。
    pub automation: AutomationModule,
}

impl AppState {
    /// 装配全部模块。
    pub fn new(ctx: Ctx) -> Self {
        let ping = PingModule::new(ctx.clone());
        let arp = ArpModule::new(ctx.clone());
        let scan = ScanModule::new(ctx.clone());
        let system = SystemModule::new(ctx.clone());
        let throughput = ThroughputModule::new(ctx.clone());
        let transfer = TransferModule::new(ctx.clone());
        let diagnostics = DiagnosticsModule::new(ctx.clone(), ping.clone(), system.clone());
        let socket = SocketModule::new(ctx.clone());
        let automation = AutomationModule::new(
            ctx.clone(),
            ping.clone(),
            diagnostics.clone(),
            throughput.clone(),
        );
        Self {
            ctx,
            ping,
            arp,
            scan,
            system,
            throughput,
            transfer,
            diagnostics,
            socket,
            automation,
        }
    }
}
