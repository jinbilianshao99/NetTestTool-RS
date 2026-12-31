//! 文件传输中心：HRUFT 可靠 UDP 与自研 TCP v2 原子传输协议。

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::oneshot;
use tokio_util::sync::CancellationToken;

use crate::core;
use crate::state::Ctx;
use crate::util::{
    ByteLineReader, decode_output, make_id, new_command, next_byte_line, now_millis, now_time,
    platform, regex_capture, regex_is_match,
};

#[derive(Default)]
struct TransferState {
    server_running: bool,
    server_run_id: u64,
    server_cancel: Option<CancellationToken>,
    send_queue_running: bool,
    send_queue_cancelled: bool,
    send_cancel: Option<CancellationToken>,
    pending_confirms: HashMap<String, oneshot::Sender<Value>>,
    active_tcp_server_cancels: Vec<CancellationToken>,
}

/// 文件传输模块。
#[derive(Clone)]
pub struct TransferModule {
    ctx: Ctx,
    state: Arc<Mutex<TransferState>>,
}

fn file_name_of(path: &str) -> String {
    Path::new(path)
        .file_name()
        .map(|s| s.to_string_lossy().to_string())
        .unwrap_or_else(|| path.to_string())
}

/// 若目标目录已有同名文件，生成 `name (1).ext` 避免静默覆盖。
pub fn resolve_unique_name(name: &str, exists: impl Fn(&str) -> bool) -> String {
    let clean = core::safe_file_name(name, "received.bin");
    if !exists(&clean) {
        return clean;
    }
    let dot = clean.rfind('.');
    let (stem, ext) = match dot {
        Some(i) if i > 0 && i < clean.len() - 1 => (&clean[..i], &clean[i..]),
        _ => (clean.as_str(), ""),
    };
    for i in 1..=9999 {
        let candidate = format!("{stem} ({i}){ext}");
        if !exists(&candidate) {
            return candidate;
        }
    }
    format!("{stem}_{}{ext}", now_millis())
}

async fn compute_file_sha256(path: &Path) -> Result<String, String> {
    let mut file = tokio::fs::File::open(path)
        .await
        .map_err(|e| e.to_string())?;
    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; 256 * 1024];
    loop {
        let n = file.read(&mut buf).await.map_err(|e| e.to_string())?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(hex::encode(hasher.finalize()))
}

/// 递归展开拖拽/选择的文件与目录（限制最大文件数）。
pub fn expand_paths_to_files(raw_paths: &Value, max_files: usize) -> Vec<Value> {
    let mut out: Vec<Value> = Vec::new();
    let mut seen: std::collections::HashSet<PathBuf> = std::collections::HashSet::new();
    fn walk(
        p: &Path,
        depth: usize,
        max_files: usize,
        out: &mut Vec<Value>,
        seen: &mut std::collections::HashSet<PathBuf>,
    ) {
        if out.len() >= max_files || depth > 8 {
            return;
        }
        let Ok(meta) = std::fs::metadata(p) else {
            return;
        };
        let abs = std::fs::canonicalize(p).unwrap_or_else(|_| p.to_path_buf());
        if meta.is_file() {
            if seen.insert(abs.clone()) {
                out.push(json!({
                    "path": abs.to_string_lossy(),
                    "name": file_name_of(&abs.to_string_lossy()),
                    "size": meta.len(),
                }));
            }
        } else if meta.is_dir() {
            let Ok(entries) = std::fs::read_dir(&abs) else {
                return;
            };
            for entry in entries.flatten() {
                if out.len() >= max_files {
                    break;
                }
                walk(&entry.path(), depth + 1, max_files, out, seen);
            }
        }
    }
    let items: Vec<String> = match raw_paths {
        Value::Array(arr) => arr
            .iter()
            .filter_map(|item| match item {
                Value::String(s) => Some(s.clone()),
                Value::Object(_) => item.get("path").and_then(Value::as_str).map(str::to_string),
                _ => None,
            })
            .collect(),
        Value::String(s) => vec![s.clone()],
        _ => Vec::new(),
    };
    for item in items {
        if !item.is_empty() {
            walk(Path::new(&item), 0, max_files, &mut out, &mut seen);
        }
    }
    out
}

impl TransferModule {
    /// 新建文件传输模块。
    pub fn new(ctx: Ctx) -> Self {
        Self {
            ctx,
            state: Arc::new(Mutex::new(TransferState::default())),
        }
    }

    fn record_history(&self, entry: Value) {
        match self.ctx.storage().append_transfer_history(&entry) {
            Ok(saved) => self.ctx.emit("transfer-history-updated", saved),
            Err(e) => self
                .ctx
                .emit("transfer-log", format!("传输历史保存失败：{e}")),
        }
    }

    /// 响应接收确认请求。
    pub fn confirm_receive(&self, req_id: &str, accept: bool, policy: Option<&str>) -> Value {
        let sender = {
            let mut s = self.state.lock().unwrap_or_else(|e| e.into_inner());
            s.pending_confirms.remove(req_id)
        };
        match sender {
            Some(tx) => {
                let _ = tx.send(json!({ "accept": accept, "policy": policy }));
                json!({ "ok": true })
            }
            None => json!({ "ok": false, "error": "确认请求已过期" }),
        }
    }

    fn reject_all_pending_confirms(&self) {
        let senders: Vec<oneshot::Sender<Value>> = {
            let mut s = self.state.lock().unwrap_or_else(|e| e.into_inner());
            s.pending_confirms.drain().map(|(_, tx)| tx).collect()
        };
        for tx in senders {
            let _ = tx.send(json!({ "accept": false, "reason": "接收服务已停止" }));
        }
    }

    fn stop_server_with(&self, silent: bool) {
        let (was, cancels) = {
            let mut s = self.state.lock().unwrap_or_else(|e| e.into_inner());
            let was = s.server_running || s.server_cancel.is_some();
            s.server_run_id += 1;
            let mut cancels = Vec::new();
            if let Some(c) = s.server_cancel.take() {
                cancels.push(c);
            }
            cancels.append(&mut s.active_tcp_server_cancels);
            s.server_running = false;
            (was, cancels)
        };
        self.reject_all_pending_confirms();
        for c in cancels {
            c.cancel();
        }
        self.ctx
            .emit("transfer-server-status", json!({ "running": false }));
        if was && !silent {
            self.ctx.emit("transfer-log", "🛑 接收服务已停止");
        }
    }

    /// 停止接收服务。
    pub fn stop_server(&self) {
        self.stop_server_with(false);
    }

    /// 停止所有传输。
    pub fn stop_all_transfers(&self) {
        {
            let mut s = self.state.lock().unwrap_or_else(|e| e.into_inner());
            s.send_queue_cancelled = true;
            if let Some(c) = s.send_cancel.take() {
                c.cancel();
            }
        }
        self.stop_server_with(true);
    }

    /// 取消发送任务。
    pub fn cancel_transfer(&self, id: &str) {
        let cancelled = {
            let mut s = self.state.lock().unwrap_or_else(|e| e.into_inner());
            s.send_queue_cancelled = true;
            if let Some(token) = s.send_cancel.take() {
                token.cancel();
                true
            } else {
                false
            }
        };
        if cancelled {
            let label = if id.is_empty() {
                "当前发送任务"
            } else {
                id
            };
            self.ctx
                .emit("transfer-log", format!("🛑 传输已取消: {label}"));
        }
    }

    /// 发送文件队列（异步触发，不阻塞 IPC 调用方）。
    pub fn send(&self, config: &Value) {
        let module = self.clone();
        let cfg = config.clone();
        tauri::async_runtime::spawn(async move {
            module.run_send_queue(&cfg).await;
        });
    }

    /// 执行完整发送队列并等待结束（供集成测试与 `send` 共用）。
    pub async fn run_send_queue(&self, config: &Value) -> bool {
        let ip = config
            .get("ip")
            .and_then(Value::as_str)
            .unwrap_or("")
            .trim()
            .to_string();
        let port = core::json_i64(config.get("port")).unwrap_or(0);
        let protocol = config
            .get("protocol")
            .and_then(Value::as_str)
            .unwrap_or("hruft")
            .to_string();
        let files_value = config.get("files").cloned().unwrap_or(Value::Null);
        let mut raw = files_value;
        if raw.as_array().is_none_or(|a| a.is_empty())
            && let Some(fp) = config.get("filePath").and_then(Value::as_str)
        {
            raw = json!([{ "path": fp }]);
        }
        let list = expand_paths_to_files(&raw, 200);
        let reset_queue = || {
            self.ctx.emit(
                "file-send-queue",
                json!({ "active": false, "currentIndex": 0, "totalCount": 0, "fileName": "" }),
            );
        };
        if list.is_empty() {
            self.ctx
                .emit("file-send-error", json!({ "error": "未选择有效文件" }));
            reset_queue();
            return false;
        }
        if !core::is_valid_target(&ip) {
            self.ctx
                .emit("file-send-error", json!({ "error": "无效的目标地址" }));
            reset_queue();
            return false;
        }
        if !core::is_valid_port(port) {
            self.ctx
                .emit("file-send-error", json!({ "error": "无效的端口号" }));
            reset_queue();
            return false;
        }
        let (guard, token) = self
            .ctx
            .tasks()
            .register("transfer-send", &format!("{protocol} {ip}:{port}"));
        {
            let mut s = self.state.lock().unwrap_or_else(|e| e.into_inner());
            if s.send_queue_running {
                drop(s);
                drop(guard);
                self.ctx.emit(
                    "transfer-log",
                    "⚠️ 当前已有发送任务正在进行，请等待完成或先取消",
                );
                return false;
            }
            s.send_queue_running = true;
            s.send_queue_cancelled = false;
            s.send_cancel = Some(token.clone());
        }
        let _guard = guard;
        let udt_config = config.get("udtConfig").cloned();
        let fast_start = config
            .get("fastStart")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let ack_timeout_ms = core::clamp_int(config.get("ackTimeoutMs"), 500, 300000, 60000) as u64;
        let total = list.len();
        let mut all_ok = true;
        for (i, item) in list.iter().enumerate() {
            let cancelled = self
                .state
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .send_queue_cancelled;
            if cancelled || token.is_cancelled() {
                all_ok = false;
                break;
            }
            let path = item
                .get("path")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string();
            let name = file_name_of(&path);
            self.ctx.emit(
                "file-send-queue",
                json!({ "active": true, "currentIndex": i + 1, "totalCount": total, "fileName": name }),
            );
            if total > 1 {
                self.ctx.emit(
                    "transfer-log",
                    format!("━━━ 队列任务 ({}/{total}): {name} ━━━", i + 1),
                );
            }
            let item_ok = if protocol == "tcp" {
                self.send_tcp(&ip, port, &path, ack_timeout_ms, &token)
                    .await
            } else {
                let attempt_start = now_millis();
                let mut ok = self
                    .send_hruft(
                        &ip,
                        port,
                        &path,
                        udt_config.as_ref(),
                        fast_start,
                        i > 0,
                        &token,
                    )
                    .await;
                if !ok && i > 0 && now_millis() - attempt_start < 3500 && !token.is_cancelled() {
                    self.ctx.emit(
                        "transfer-log",
                        format!("🔄 接收端正在就绪，等待重试发送 {name}..."),
                    );
                    tokio::select! {
                        _ = token.cancelled() => {}
                        _ = tokio::time::sleep(Duration::from_millis(450)) => {}
                    }
                    if !token.is_cancelled() {
                        ok = self
                            .send_hruft(
                                &ip,
                                port,
                                &path,
                                udt_config.as_ref(),
                                fast_start,
                                false,
                                &token,
                            )
                            .await;
                    }
                }
                if i + 1 < total && !token.is_cancelled() {
                    tokio::select! {
                        _ = token.cancelled() => {}
                        _ = tokio::time::sleep(Duration::from_millis(320)) => {}
                    }
                }
                ok
            };
            if !item_ok {
                all_ok = false;
            }
        }
        {
            let mut s = self.state.lock().unwrap_or_else(|e| e.into_inner());
            s.send_queue_running = false;
            s.send_cancel = None;
        }
        reset_queue();
        all_ok
    }

    #[allow(clippy::too_many_arguments)]
    async fn send_hruft(
        &self,
        ip: &str,
        port: i64,
        file_path: &str,
        udt_config: Option<&Value>,
        fast_start: bool,
        suppress_retry_error: bool,
        token: &CancellationToken,
    ) -> bool {
        let (hruft_path, _) = self.ctx.runtime().hruft_path();
        let Some(hruft_path) = hruft_path else {
            self.ctx.emit("transfer-log", "❌ HRUFT 可执行文件未找到");
            self.ctx.emit(
                "file-send-error",
                json!({ "error": "HRUFT executable not found" }),
            );
            return false;
        };
        let before = match std::fs::metadata(file_path) {
            Ok(m) => m,
            Err(e) => {
                self.ctx.emit(
                    "file-send-error",
                    json!({ "error": format!("无法读取文件: {e}") }),
                );
                return false;
            }
        };
        let file_name = file_name_of(file_path);
        let absolute =
            std::fs::canonicalize(file_path).unwrap_or_else(|_| PathBuf::from(file_path));
        let absolute_str = absolute.to_string_lossy().to_string();
        let transfer_id = make_id("send");
        let args = match core::hruft_send_args(ip, port, &absolute_str, udt_config, fast_start) {
            Ok(a) => a,
            Err(e) => {
                self.ctx.emit("transfer-log", format!("❌ {e}"));
                self.ctx.emit("file-send-error", json!({ "error": e }));
                return false;
            }
        };
        self.ctx.emit(
            "transfer-log",
            format!(
                "📤 [HRUFT] 发送 {file_name} ({}) → {ip}:{port}{}",
                core::format_file_size(before.len() as f64),
                if fast_start { " · fast-start" } else { "" }
            ),
        );
        self.ctx.emit(
            "file-send-start",
            json!({ "transferId": transfer_id, "fileName": file_name, "fileSize": before.len(), "hash": "计算中(BLAKE3)..." }),
        );
        let mut cmd = new_command(&hruft_path.to_string_lossy());
        cmd.args(&args);
        if let Some(dir) = hruft_path.parent() {
            cmd.current_dir(dir);
        }
        if platform() == "windows" {
            cmd.env("CHCP", "65001");
        }
        let mut child = match cmd.spawn() {
            Ok(c) => c,
            Err(e) => {
                self.ctx
                    .emit("transfer-log", format!("❌ HRUFT 启动失败: {e}"));
                self.ctx.emit(
                    "file-send-error",
                    json!({ "error": e.to_string(), "fileName": file_name }),
                );
                self.record_history(json!({
                    "direction": "发送", "fileName": file_name, "fileSize": before.len(),
                    "filePath": absolute_str, "ip": ip, "port": port, "protocol": "HRUFT",
                    "ok": false, "resultText": "启动失败", "error": e.to_string(),
                }));
                return false;
            }
        };
        let mut context = HruftContext::new(
            "send",
            &file_name,
            before.len(),
            &absolute_str,
            ip,
            port,
            None,
        );
        let mut out_lines = child.stdout.take().map(|s| ByteLineReader::new(s, true));
        let mut err_lines = child.stderr.take().map(|s| ByteLineReader::new(s, true));
        let mut out_done = out_lines.is_none();
        let mut err_done = err_lines.is_none();
        let mut last_err = String::new();
        loop {
            if out_done && err_done {
                break;
            }
            tokio::select! {
                _ = token.cancelled() => {
                    let _ = child.kill().await;
                    break;
                }
                line = next_byte_line(&mut out_lines), if !out_done => {
                    match line {
                        Ok(Some(text)) => self.parse_hruft_output(&text, &mut context),
                        _ => out_done = true,
                    }
                }
                line = next_byte_line(&mut err_lines), if !err_done => {
                    match line {
                        Ok(Some(text)) => {
                            let t = text.trim();
                            if !t.is_empty() {
                                last_err = t.to_string();
                                self.ctx.emit("transfer-log", format!("[HRUFT] {t}"));
                            }
                        }
                        _ => err_done = true,
                    }
                }
            }
        }
        let code = if token.is_cancelled() {
            None
        } else {
            child.wait().await.ok().and_then(|s| s.code())
        };
        if token.is_cancelled() {
            self.ctx
                .emit("transfer-log", format!("🛑 发送已取消: {file_name}"));
            self.ctx.emit(
                "file-send-error",
                json!({ "error": "用户已取消传输", "fileName": file_name }),
            );
            self.record_history(json!({
                "direction": "发送", "fileName": file_name, "fileSize": before.len(),
                "filePath": absolute_str, "ip": ip, "port": port, "protocol": "HRUFT",
                "ok": false, "resultText": "已取消", "error": "用户已取消传输",
            }));
            return false;
        }
        if code == Some(0) {
            if let Ok(after) = std::fs::metadata(file_path)
                && after.len() != before.len()
            {
                self.ctx.emit(
                    "transfer-log",
                    format!(
                        "⚠️ 发送期间文件大小变化 ({} → {} B)，接收端可能不完整",
                        before.len(),
                        after.len()
                    ),
                );
            }
            let duration = (now_millis() - context.start_time) as f64 / 1000.0;
            let avg_mbps = if duration > 0.0 {
                (before.len() as f64 * 8.0) / duration / 1_000_000.0
            } else {
                0.0
            };
            if !context.json_completed {
                let payload = json!({
                    "fileName": file_name, "fileSize": before.len(), "filePath": absolute_str,
                    "ip": ip, "port": port, "match": true, "duration": duration,
                    "protocol": "HRUFT", "averageSpeed": avg_mbps, "maxSpeed": avg_mbps,
                    "networkQuality": "unknown",
                });
                self.ctx.emit("file-send-complete", payload);
                self.record_history(json!({
                    "direction": "发送", "fileName": file_name, "fileSize": before.len(),
                    "filePath": absolute_str, "ip": ip, "port": port, "protocol": "HRUFT",
                    "speedMbps": avg_mbps, "duration": duration, "ok": true, "resultText": "BLAKE3 通过",
                }));
                self.ctx.emit(
                    "transfer-log",
                    format!(
                        "✅ 发送完成: {file_name} · {} · {duration:.2}s",
                        core::format_file_size(before.len() as f64)
                    ),
                );
            }
            true
        } else {
            let err_msg = if last_err.is_empty() {
                format!("HRUFT 进程退出码: {}", code.unwrap_or(-1))
            } else {
                last_err
            };
            if !suppress_retry_error {
                self.ctx.emit("transfer-log", format!("❌ {err_msg}"));
                self.ctx.emit(
                    "file-send-error",
                    json!({ "error": err_msg, "fileName": file_name }),
                );
                self.record_history(json!({
                    "direction": "发送", "fileName": file_name, "fileSize": before.len(),
                    "filePath": absolute_str, "ip": ip, "port": port, "protocol": "HRUFT",
                    "ok": false, "resultText": "发送失败", "error": err_msg,
                }));
            }
            false
        }
    }

    /// 启动接收服务，返回提示文本。
    pub async fn start_server(&self, config: &Value) -> String {
        self.stop_server_with(true);
        let port = core::json_i64(config.get("port")).unwrap_or(0);
        let save_path = config
            .get("savePath")
            .and_then(Value::as_str)
            .unwrap_or("")
            .trim()
            .to_string();
        let protocol = config
            .get("protocol")
            .and_then(Value::as_str)
            .unwrap_or("hruft")
            .to_string();
        if !core::is_valid_port(port) {
            self.ctx
                .emit("transfer-server-status", json!({ "running": false }));
            return "❌ 无效的监听端口".to_string();
        }
        if save_path.is_empty() {
            self.ctx
                .emit("transfer-server-status", json!({ "running": false }));
            return "❌ 请先选择有效的保存目录".to_string();
        }
        let absolute_save =
            std::fs::canonicalize(&save_path).unwrap_or_else(|_| PathBuf::from(&save_path));
        match std::fs::metadata(&absolute_save) {
            Ok(m) if m.is_dir() => {}
            Ok(_) => {
                self.ctx
                    .emit("transfer-server-status", json!({ "running": false }));
                return "❌ 所选保存路径不是有效目录".to_string();
            }
            Err(e) => {
                self.ctx
                    .emit("transfer-server-status", json!({ "running": false }));
                return format!("❌ 保存目录不可访问: {e}");
            }
        }
        let absolute_str = absolute_save.to_string_lossy().to_string();
        let (guard, cancel) = self.ctx.tasks().register(
            "transfer-server",
            &format!("{} recv :{port}", protocol.to_uppercase()),
        );
        let run_id = {
            let mut s = self.state.lock().unwrap_or_else(|e| e.into_inner());
            s.server_run_id += 1;
            s.server_cancel = Some(cancel.clone());
            s.server_run_id
        };
        if protocol == "hruft" {
            let udt_config = config.get("udtConfig").cloned();
            self.start_hruft_receiver(
                port,
                &absolute_str,
                udt_config.as_ref(),
                run_id,
                cancel,
                guard,
            )
            .await
        } else {
            let policy = config
                .get("conflictPolicy")
                .and_then(Value::as_str)
                .unwrap_or("rename")
                .to_string();
            let require_confirm = config
                .get("requireConfirm")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let confirm_timeout_ms =
                core::clamp_int(config.get("confirmTimeoutMs"), 50, 300000, 60000) as u64;
            self.start_tcp_server(
                port,
                absolute_save,
                policy,
                require_confirm,
                confirm_timeout_ms,
                run_id,
                cancel,
                guard,
            )
            .await
        }
    }

    #[allow(clippy::too_many_arguments)]
    async fn start_hruft_receiver(
        &self,
        port: i64,
        save_path: &str,
        udt_config: Option<&Value>,
        run_id: u64,
        cancel: CancellationToken,
        guard: crate::tasks::TaskGuard,
    ) -> String {
        let (hruft_path, _) = self.ctx.runtime().hruft_path();
        let Some(hruft_path) = hruft_path else {
            self.ctx
                .emit("transfer-server-status", json!({ "running": false }));
            return "❌ HRUFT 可执行文件未找到".to_string();
        };
        let args = match core::hruft_recv_args(port, save_path, udt_config) {
            Ok(a) => a,
            Err(e) => {
                self.ctx
                    .emit("transfer-server-status", json!({ "running": false }));
                return format!("❌ {e}");
            }
        };
        let module = self.clone();
        let save_path_owned = save_path.to_string();
        let udt_hint = udt_config
            .and_then(|c| core::json_i64(c.get("packetSize")))
            .filter(|p| *p > 0)
            .map(|p| format!(" · MSS {p}"))
            .unwrap_or_default();
        let ready_msg = format!(
            "✅ HRUFT Pro (BLAKE3) 持续接收服务已启动 · 端口 {port}{udt_hint} · 保存到 {save_path_owned}"
        );
        let (tx, mut rx) = oneshot::channel::<Result<String, String>>();
        let save_path_clone = save_path_owned.clone();
        let ready_msg_task = ready_msg.clone();
        tauri::async_runtime::spawn(async move {
            let _guard = guard;
            let mut tx = Some(tx);
            let mut restarted = false;
            loop {
                if cancel.is_cancelled() {
                    break;
                }
                let mut cmd = new_command(&hruft_path.to_string_lossy());
                cmd.args(&args);
                if let Some(dir) = hruft_path.parent() {
                    cmd.current_dir(dir);
                }
                if platform() == "windows" {
                    cmd.env("CHCP", "65001");
                }
                let mut child = match cmd.spawn() {
                    Ok(c) => c,
                    Err(e) => {
                        let msg = format!("❌ HRUFT 启动失败: {e}");
                        module
                            .ctx
                            .emit("transfer-server-status", json!({ "running": false }));
                        module.ctx.emit("transfer-log", msg.clone());
                        module
                            .ctx
                            .emit("file-transfer-error", json!({ "error": e.to_string() }));
                        if let Some(sender) = tx.take() {
                            let _ = sender.send(Err(msg));
                        }
                        break;
                    }
                };
                let mut context = HruftContext::new(
                    "receive",
                    "等待文件...",
                    0,
                    "",
                    "",
                    port,
                    Some(save_path_clone.clone()),
                );
                let mut out_lines = child.stdout.take().map(|s| ByteLineReader::new(s, true));
                let mut err_lines = child.stderr.take().map(|s| ByteLineReader::new(s, true));
                let mut out_done = out_lines.is_none();
                let mut err_done = err_lines.is_none();
                let mut last_err = String::new();
                let ready_deadline = tokio::time::sleep(Duration::from_millis(180));
                tokio::pin!(ready_deadline);
                let mut initial_ok = restarted;
                let mark_ready =
                    |initial_ok: &mut bool,
                     tx: &mut Option<oneshot::Sender<Result<String, String>>>| {
                        if *initial_ok {
                            return;
                        }
                        *initial_ok = true;
                        {
                            let mut s = module.state.lock().unwrap_or_else(|e| e.into_inner());
                            if s.server_run_id == run_id {
                                s.server_running = true;
                            }
                        }
                        module
                            .ctx
                            .emit("transfer-server-status", json!({ "running": true }));
                        if let Some(sender) = tx.take() {
                            let _ = sender.send(Ok(ready_msg_task.clone()));
                        }
                    };
                loop {
                    if out_done && err_done {
                        break;
                    }
                    tokio::select! {
                        _ = cancel.cancelled() => {
                            let _ = child.kill().await;
                            break;
                        }
                        _ = &mut ready_deadline, if !initial_ok => {
                            mark_ready(&mut initial_ok, &mut tx);
                        }
                        line = next_byte_line(&mut out_lines), if !out_done => {
                            match line {
                                Ok(Some(text)) => {
                                    if !initial_ok && text.contains("Listening on") {
                                        mark_ready(&mut initial_ok, &mut tx);
                                    }
                                    module.parse_hruft_output(&text, &mut context);
                                }
                                _ => out_done = true,
                            }
                        }
                        line = next_byte_line(&mut err_lines), if !err_done => {
                            match line {
                                Ok(Some(text)) => {
                                    let t = text.trim();
                                    if !t.is_empty() {
                                        last_err = t.to_string();
                                        module.ctx.emit("transfer-log", format!("[HRUFT] {t}"));
                                    }
                                }
                                _ => err_done = true,
                            }
                        }
                    }
                }
                let code = if cancel.is_cancelled() {
                    None
                } else {
                    child.wait().await.ok().and_then(|s| s.code())
                };
                if cancel.is_cancelled() {
                    break;
                }
                if !initial_ok {
                    let msg = format!(
                        "❌ HRUFT 接收服务启动失败: {}",
                        if last_err.is_empty() {
                            format!("退出码 {}", code.unwrap_or(-1))
                        } else {
                            last_err
                        }
                    );
                    module
                        .ctx
                        .emit("transfer-server-status", json!({ "running": false }));
                    if let Some(sender) = tx.take() {
                        let _ = sender.send(Err(msg));
                    }
                    break;
                }
                if code == Some(0) {
                    // 单文件接收完成后自动重新监听，支持连续与批量接收。
                    tokio::select! {
                        _ = cancel.cancelled() => break,
                        _ = tokio::time::sleep(Duration::from_millis(60)) => {}
                    }
                    if cancel.is_cancelled() {
                        break;
                    }
                    restarted = true;
                    continue;
                }
                module
                    .ctx
                    .emit("transfer-server-status", json!({ "running": false }));
                module.ctx.emit(
                    "transfer-log",
                    format!("⚠️ HRUFT 服务已停止 (code: {})", code.unwrap_or(-1)),
                );
                break;
            }
            let mut s = module.state.lock().unwrap_or_else(|e| e.into_inner());
            if s.server_run_id == run_id {
                s.server_running = false;
                s.server_cancel = None;
            }
        });
        match tokio::time::timeout(Duration::from_millis(700), &mut rx).await {
            Ok(Ok(Ok(msg))) => msg,
            Ok(Ok(Err(msg))) => msg,
            _ => ready_msg,
        }
    }

    fn parse_hruft_output(&self, raw_line: &str, context: &mut HruftContext) {
        let line = raw_line.trim();
        if line.is_empty() {
            return;
        }
        match context.extractor.feed(line) {
            core::JsonBlockResult::Buffering => {}
            core::JsonBlockResult::Json(data) => self.handle_hruft_json(&data, context),
            core::JsonBlockResult::Text(text) => {
                if !text.trim().is_empty() {
                    self.handle_hruft_text(&text, context);
                }
            }
        }
    }

    fn handle_hruft_text(&self, line: &str, context: &mut HruftContext) {
        if regex_is_match(
            r"(?i)^===\s*(?:Transfer Summary|Receiver Report)\s*===$",
            line,
        ) {
            return;
        }
        if let Some(caps) = regex_capture(
            r"(?i)(?:Receiving file:|Sending(?:\s+file:)?)\s*(.+?)\s*\(([\d.]+)\s*([KMGT]?B)\)",
            line,
        ) {
            let name = caps[0].trim().to_string();
            let size = core::to_bytes(caps[1].parse::<f64>().unwrap_or(0.0), &caps[2]);
            context.file_name = name.clone();
            context.total_bytes = size;
            context.start_time = now_millis();
            if context.mode == "receive" {
                self.ctx.emit(
                    "file-transfer-start",
                    json!({ "fileName": name, "fileSize": size }),
                );
            }
            self.ctx.emit(
                "transfer-log",
                format!(
                    "📁 {} {name} ({} {})",
                    if context.mode == "send" {
                        "发送"
                    } else {
                        "接收"
                    },
                    caps[1],
                    caps[2].to_uppercase()
                ),
            );
            return;
        }
        if (line.starts_with("[Progress]") || line.starts_with("Progress"))
            && let Some(p) = core::parse_progress_line(line)
        {
            let total = p.get("totalBytes").and_then(Value::as_f64).unwrap_or(0.0);
            if total > 0.0 {
                context.total_bytes = total;
            }
            if context.total_bytes <= 0.0 {
                return;
            }
            let percent = p.get("percent").and_then(Value::as_f64).unwrap_or(0.0);
            let current = p.get("currentBytes").and_then(Value::as_f64).unwrap_or(0.0);
            let speed_mbps = p.get("speedMbps").and_then(Value::as_f64).unwrap_or(0.0);
            let payload = json!({
                "fileName": context.file_name,
                "progress": percent,
                "received": if context.mode == "receive" { current } else { 0.0 },
                "sent": if context.mode == "send" { current } else { 0.0 },
                "total": context.total_bytes,
                "speed": if speed_mbps > 0.0 { speed_mbps / 8.0 } else { 0.0 },
                "remainingBytes": (context.total_bytes - current).max(0.0),
                "elapsedSeconds": (now_millis() - context.start_time) as f64 / 1000.0,
            });
            self.ctx.emit(
                if context.mode == "receive" {
                    "file-transfer-progress"
                } else {
                    "file-send-progress"
                },
                payload,
            );
            return;
        }
        if line.contains("Connecting to") || line.contains("Listening on") {
            self.ctx.emit("transfer-log", format!("🔗 {line}"));
        } else if line.contains("[INFO]") {
            self.ctx.emit(
                "transfer-log",
                format!("ℹ️ {}", line.replace("[INFO]", "").trim()),
            );
        } else if line.contains("[ERROR]") {
            self.ctx.emit(
                "transfer-log",
                format!("❌ {}", line.replace("[ERROR]", "").trim()),
            );
        } else if line.contains("[WARNING]") {
            self.ctx.emit(
                "transfer-log",
                format!("⚠️ {}", line.replace("[WARNING]", "").trim()),
            );
        } else {
            self.ctx.emit("transfer-log", format!("📝 {line}"));
        }
    }

    fn handle_hruft_json(&self, json: &Value, context: &mut HruftContext) {
        let is_send = context.mode == "send";
        if let Some(meta) = json.get("meta") {
            let hash_ok = meta
                .get("hash_match")
                .and_then(Value::as_bool)
                .unwrap_or(true);
            let avg_mbps = meta
                .get("avg_speed_mbps")
                .and_then(Value::as_f64)
                .or_else(|| {
                    json.get("throughput")
                        .and_then(|t| t.get("avg_mbps"))
                        .and_then(Value::as_f64)
                })
                .unwrap_or(0.0);
            let duration_sec = meta
                .get("duration_sec")
                .and_then(Value::as_f64)
                .unwrap_or(0.0);
            let rtt_ms = json
                .get("latency")
                .and_then(|l| l.get("rtt_ms"))
                .and_then(Value::as_f64);
            let loss_ratio = json
                .get("reliability")
                .and_then(|r| r.get("recv_loss_ratio").or_else(|| r.get("retrans_ratio")))
                .and_then(Value::as_f64);
            let health = json
                .get("analysis")
                .and_then(|a| a.get("network_health"))
                .and_then(Value::as_str)
                .or_else(|| json.get("network_health").and_then(Value::as_str))
                .unwrap_or("unknown")
                .to_string();
            let advice: Vec<String> = json
                .get("analysis")
                .and_then(|a| a.get("advice"))
                .and_then(Value::as_array)
                .map(|a| {
                    a.iter()
                        .filter_map(Value::as_str)
                        .map(str::to_string)
                        .collect()
                })
                .unwrap_or_default();
            let resolved_name = meta
                .get("filename")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
                .unwrap_or(&context.file_name)
                .to_string();
            let saved_path =
                if !is_send && context.save_path.is_some() && resolved_name != "未知文件" {
                    context.save_path.as_ref().map(|dir| {
                        Path::new(dir)
                            .join(core::safe_file_name(&resolved_name, "received.bin"))
                            .to_string_lossy()
                            .to_string()
                    })
                } else {
                    None
                };
            let file_size = meta
                .get("filesize")
                .and_then(Value::as_f64)
                .unwrap_or(context.total_bytes);
            let complete = json!({
                "fileName": resolved_name,
                "fileSize": file_size,
                "filePath": if is_send { context.file_path.clone() } else { String::new() },
                "savedPath": saved_path.clone().unwrap_or_default(),
                "ip": context.ip,
                "port": context.port,
                "sourceHash": meta.get("remote_hash").and_then(Value::as_str).unwrap_or("N/A"),
                "receivedHash": meta.get("local_hash").and_then(Value::as_str).unwrap_or("N/A"),
                "sourceMD5": meta.get("remote_hash").and_then(Value::as_str).unwrap_or("N/A"),
                "receivedMD5": meta.get("local_hash").and_then(Value::as_str).unwrap_or("N/A"),
                "match": hash_ok,
                "duration": duration_sec,
                "protocol": "HRUFT",
                "stats": json,
                "averageSpeed": avg_mbps,
                "maxSpeed": json.get("max_speed_mbps").and_then(Value::as_f64).unwrap_or(avg_mbps),
                "rttMs": rtt_ms,
                "lossRatio": loss_ratio,
                "networkQuality": health,
                "advice": advice,
            });
            context.json_completed = true;
            self.ctx.emit(
                if is_send {
                    "file-send-complete"
                } else {
                    "file-transfer-complete"
                },
                complete,
            );
            self.record_history(json!({
                "direction": if is_send { "发送" } else { "接收" },
                "fileName": resolved_name,
                "fileSize": file_size,
                "filePath": if is_send { context.file_path.clone() } else { String::new() },
                "savedPath": saved_path.unwrap_or_default(),
                "ip": context.ip,
                "port": context.port,
                "protocol": "HRUFT",
                "speedMbps": avg_mbps,
                "duration": duration_sec,
                "ok": hash_ok,
                "resultText": if hash_ok { "BLAKE3 通过" } else { "BLAKE3 校验失败" },
                "error": if hash_ok { "" } else { "哈希校验失败" },
            }));
            let dur_str = if duration_sec >= 1.0 {
                format!("{duration_sec:.2}s")
            } else {
                format!("{:.0}ms", duration_sec * 1000.0)
            };
            let mut parts = vec![
                resolved_name,
                core::format_file_size(file_size),
                dur_str,
                format!("平均 {avg_mbps:.2} Mbps"),
            ];
            if let Some(rtt) = rtt_ms {
                parts.push(format!("RTT {rtt:.1} ms"));
            }
            if let Some(loss) = loss_ratio {
                parts.push(format!("丢包 {:.2}%", loss * 100.0));
            }
            self.ctx.emit(
                "transfer-log",
                format!("✅ 传输完成: {}", parts.join(" · ")),
            );
            self.ctx.emit(
                "transfer-log",
                if hash_ok {
                    "✅ 哈希校验通过 (BLAKE3)"
                } else {
                    "❌ 哈希校验失败 — 接收端已删除损坏的 .part 文件，请重新传输"
                },
            );
            if !health.is_empty() && health != "unknown" {
                self.ctx
                    .emit("transfer-log", format!("🌐 网络健康度: {health}"));
            }
            if !advice.is_empty() {
                self.ctx
                    .emit("transfer-log", format!("💡 建议: {}", advice.join("；")));
            }
            return;
        }
        if json.get("type").and_then(Value::as_str) == Some("progress") {
            let percent = json.get("percent").and_then(Value::as_f64).unwrap_or(0.0);
            let current = json.get("current").and_then(Value::as_f64).unwrap_or(0.0);
            let total = json.get("total").and_then(Value::as_f64).unwrap_or(1.0);
            let speed = json
                .get("speed_mbps")
                .and_then(Value::as_f64)
                .unwrap_or(0.0);
            self.ctx.emit(
                if is_send {
                    "file-send-progress"
                } else {
                    "file-transfer-progress"
                },
                json!({
                    "fileName": context.file_name,
                    "progress": percent,
                    "sent": if is_send { current } else { 0.0 },
                    "received": if is_send { 0.0 } else { current },
                    "total": total,
                    "speed": speed / 8.0,
                    "remainingBytes": json.get("remaining_bytes").and_then(Value::as_f64).unwrap_or(0.0),
                    "elapsedSeconds": json.get("elapsed_seconds").and_then(Value::as_f64).unwrap_or(0.0),
                }),
            );
            return;
        }
        self.ctx.emit("transfer-log", format!("[JSON] {json}"));
    }

    #[allow(clippy::too_many_arguments)]
    async fn start_tcp_server(
        &self,
        port: i64,
        save_dir: PathBuf,
        default_policy: String,
        require_confirm: bool,
        confirm_timeout_ms: u64,
        run_id: u64,
        cancel: CancellationToken,
        guard: crate::tasks::TaskGuard,
    ) -> String {
        let listen_port = core::clamp_int(Some(&json!(port)), 1, 65535, 5202) as u16;
        let bind_addr = format!("0.0.0.0:{listen_port}");
        let listener = match TcpListener::bind(&bind_addr).await {
            Ok(l) => l,
            Err(e) => {
                let msg = format!("❌ TCP 服务启动失败: {e}");
                self.ctx
                    .emit("transfer-server-status", json!({ "running": false }));
                self.ctx.emit("transfer-log", msg.clone());
                self.ctx
                    .emit("file-transfer-error", json!({ "error": e.to_string() }));
                return msg;
            }
        };
        {
            let mut s = self.state.lock().unwrap_or_else(|e| e.into_inner());
            s.server_running = true;
            s.active_tcp_server_cancels.push(cancel.clone());
        }
        self.ctx
            .emit("transfer-server-status", json!({ "running": true }));
        let module = self.clone();
        let policy_clone = default_policy.clone();
        let save_dir_for_msg = save_dir.to_string_lossy().to_string();
        let save_dir_task = save_dir.clone();
        tauri::async_runtime::spawn(async move {
            let _guard = guard;
            let save_dir = save_dir_task;
            loop {
                tokio::select! {
                    _ = cancel.cancelled() => break,
                    accepted = listener.accept() => match accepted {
                        Ok((stream, addr)) => {
                            let module_inner = module.clone();
                            let save_dir = save_dir.clone();
                            let policy = policy_clone.clone();
                            let cancel_inner = cancel.clone();
                            let remote_ip = addr.ip().to_string();
                            tauri::async_runtime::spawn(async move {
                                module_inner
                                    .handle_tcp_connection(
                                        stream,
                                        remote_ip,
                                        save_dir,
                                        policy,
                                        require_confirm,
                                        confirm_timeout_ms,
                                        listen_port,
                                        cancel_inner,
                                    )
                                    .await;
                            });
                        }
                        Err(e) => {
                            module.ctx.emit("transfer-log", format!("❌ TCP 服务器错误: {e}"));
                            break;
                        }
                    }
                }
            }
            let mut s = module.state.lock().unwrap_or_else(|e| e.into_inner());
            if s.server_run_id == run_id {
                s.server_running = false;
                s.server_cancel = None;
            }
        });
        let policy_label = match default_policy.as_str() {
            "skip" => "跳过同名",
            "overwrite" => "覆盖同名",
            _ => "自动重命名",
        };
        format!(
            "✅ TCP 接收服务已启动 · 端口 {listen_port} · 冲突策略: {policy_label} · 保存到 {save_dir_for_msg}"
        )
    }

    #[allow(clippy::too_many_arguments)]
    async fn handle_tcp_connection(
        &self,
        stream: TcpStream,
        remote_ip: String,
        save_dir: PathBuf,
        default_policy: String,
        require_confirm: bool,
        confirm_timeout_ms: u64,
        listen_port: u16,
        cancel: CancellationToken,
    ) {
        let (mut reader, mut writer) = stream.into_split();
        let start_time = Instant::now();
        let mut requested_name = format!("recv_{}.bin", now_millis());
        let mut policy = default_policy;
        let mut file_size: u64 = 0;
        let mut received: u64 = 0;

        let mut parser = core::MetadataParser::new();
        let mut buffered: Vec<u8> = Vec::new();
        let mut meta_buf = vec![0u8; 64 * 1024];
        loop {
            let n = tokio::select! {
                _ = cancel.cancelled() => {
                    let _ = writer
                        .write_all(&core::create_transfer_ack(&json!({ "ok": false, "code": "ABORTED", "message": "服务已停止" })))
                        .await;
                    let _ = writer.shutdown().await;
                    return;
                }
                r = reader.read(&mut meta_buf) => match r {
                    Ok(n) => n,
                    Err(e) => {
                        fail_tcp(
                            self,
                            &mut writer,
                            &requested_name,
                            file_size,
                            listen_port,
                            "SOCKET_ERROR",
                            &e.to_string(),
                        )
                        .await;
                        return;
                    }
                }
            };
            if n == 0 {
                fail_tcp(
                    self,
                    &mut writer,
                    &requested_name,
                    file_size,
                    listen_port,
                    "BAD_META",
                    "未收到有效文件元数据",
                )
                .await;
                return;
            }
            match parser.push(&meta_buf[..n]) {
                Ok(remainder) => {
                    if parser.is_done() {
                        buffered.extend_from_slice(&remainder);
                        break;
                    }
                }
                Err(e) => {
                    fail_tcp(
                        self,
                        &mut writer,
                        &requested_name,
                        file_size,
                        listen_port,
                        "BAD_META",
                        &format!("元数据解析失败: {e}"),
                    )
                    .await;
                    return;
                }
            }
        }
        let Some(meta) = parser.meta().cloned() else {
            fail_tcp(
                self,
                &mut writer,
                &requested_name,
                file_size,
                listen_port,
                "BAD_META",
                "未收到有效文件元数据",
            )
            .await;
            return;
        };
        let peer_version = meta
            .get("protocolVersion")
            .and_then(Value::as_i64)
            .unwrap_or(1);
        if peer_version > core::TCP_PROTOCOL_VERSION {
            let msg = format!(
                "发送端 TCP 协议版本 (v{peer_version}) 高于接收端支持版本 (v{})，请升级接收端",
                core::TCP_PROTOCOL_VERSION
            );
            fail_tcp(
                self,
                &mut writer,
                &requested_name,
                file_size,
                listen_port,
                "PROTOCOL_UNSUPPORTED",
                &msg,
            )
            .await;
            return;
        }
        let negotiated_version = peer_version;
        if meta.get("legacyProtocol").and_then(Value::as_bool) == Some(true) {
            self.ctx.emit(
                "transfer-log",
                format!(
                    "⚠️ [TCP] 检测到旧版发送端协议 v{peer_version}（无版本协商字段），已启用兼容模式并继续严格校验字节长度"
                ),
            );
        }
        requested_name = core::safe_file_name(
            meta.get("fileName").and_then(Value::as_str).unwrap_or(""),
            &format!("recv_{}.bin", now_millis()),
        );
        file_size = meta.get("fileSize").and_then(Value::as_u64).unwrap_or(0);
        let expected_sha = meta
            .get("sha256")
            .and_then(Value::as_str)
            .map(str::to_string);

        if require_confirm {
            let req_id = make_id("req");
            let (tx, rx) = oneshot::channel();
            {
                let mut s = self.state.lock().unwrap_or_else(|e| e.into_inner());
                s.pending_confirms.insert(req_id.clone(), tx);
            }
            let target_exists = save_dir.join(&requested_name).exists();
            self.ctx.emit(
                "file-receive-confirm-request",
                json!({
                    "reqId": req_id, "fileName": requested_name, "fileSize": file_size,
                    "exists": target_exists, "remoteAddress": remote_ip,
                }),
            );
            let decision = tokio::select! {
                _ = cancel.cancelled() => {
                    let mut s = self.state.lock().unwrap_or_else(|e| e.into_inner());
                    s.pending_confirms.remove(&req_id);
                    json!({ "accept": false, "code": "ABORTED", "reason": "接收服务已停止" })
                }
                res = tokio::time::timeout(Duration::from_millis(confirm_timeout_ms), rx) => {
                    match res {
                        Ok(Ok(v)) => v,
                        _ => {
                            let mut s = self.state.lock().unwrap_or_else(|e| e.into_inner());
                            s.pending_confirms.remove(&req_id);
                            json!({
                                "accept": false,
                                "code": "CONFIRM_TIMEOUT",
                                "reason": format!("等待接收确认超时 ({}s)", (confirm_timeout_ms as f64 / 1000.0).round() as i64),
                            })
                        }
                    }
                }
            };
            if decision.get("accept").and_then(Value::as_bool) != Some(true) {
                let reason = decision
                    .get("reason")
                    .and_then(Value::as_str)
                    .unwrap_or("接收端已拒绝该文件")
                    .to_string();
                let code = decision
                    .get("code")
                    .and_then(Value::as_str)
                    .unwrap_or("REJECTED")
                    .to_string();
                fail_tcp(
                    self,
                    &mut writer,
                    &requested_name,
                    file_size,
                    listen_port,
                    &code,
                    &reason,
                )
                .await;
                return;
            }
            if let Some(p) = decision.get("policy").and_then(Value::as_str)
                && ["rename", "skip", "overwrite"].contains(&p)
            {
                policy = p.to_string();
            }
        }

        let target_path = save_dir.join(&requested_name);
        if policy == "skip" && target_path.exists() {
            fail_tcp(
                self,
                &mut writer,
                &requested_name,
                file_size,
                listen_port,
                "SKIPPED",
                "目标文件已存在，已按策略跳过",
            )
            .await;
            return;
        }
        let part = save_dir.join(format!(
            ".ntt-{}-{}.part",
            now_millis(),
            &uuid::Uuid::new_v4().simple().to_string()[..8]
        ));
        let mut file = match tokio::fs::File::create(&part).await {
            Ok(f) => f,
            Err(e) => {
                let code = if e.kind() == std::io::ErrorKind::PermissionDenied {
                    "EACCES".to_string()
                } else {
                    e.raw_os_error()
                        .map(|c| format!("OS{c}"))
                        .unwrap_or_else(|| "IO_ERROR".to_string())
                };
                fail_tcp(
                    self,
                    &mut writer,
                    &requested_name,
                    file_size,
                    listen_port,
                    &code,
                    &format!("无法创建临时文件: {e}"),
                )
                .await;
                return;
            }
        };
        self.ctx.emit(
            "file-transfer-start",
            json!({ "fileName": requested_name, "fileSize": file_size, "protocolVersion": negotiated_version }),
        );
        self.ctx.emit(
            "transfer-log",
            format!(
                "📁 [TCP v{negotiated_version}] 接收 {requested_name} ({})",
                core::format_file_size(file_size as f64)
            ),
        );
        let mut hasher = Sha256::new();
        let mut last_progress = Instant::now();
        let mut last_bytes: u64 = 0;
        if !buffered.is_empty() {
            received += buffered.len() as u64;
            if received > file_size {
                drop(file);
                let _ = tokio::fs::remove_file(&part).await;
                fail_tcp(
                    self,
                    &mut writer,
                    &requested_name,
                    file_size,
                    listen_port,
                    "SIZE_EXCEEDED",
                    &format!("接收字节数 ({received} B) 超出元数据声明大小 ({file_size} B)"),
                )
                .await;
                return;
            }
            hasher.update(&buffered);
            if let Err(e) = file.write_all(&buffered).await {
                drop(file);
                let _ = tokio::fs::remove_file(&part).await;
                fail_tcp(
                    self,
                    &mut writer,
                    &requested_name,
                    file_size,
                    listen_port,
                    "IO_ERROR",
                    &format!("写入临时文件失败: {e}"),
                )
                .await;
                return;
            }
        }
        let mut buf = vec![0u8; 256 * 1024];
        loop {
            tokio::select! {
                _ = cancel.cancelled() => {
                    drop(file);
                    let _ = tokio::fs::remove_file(&part).await;
                    let _ = writer.write_all(&core::create_transfer_ack(&json!({ "ok": false, "code": "ABORTED", "message": "服务已停止" }))).await;
                    let _ = writer.shutdown().await;
                    return;
                }
                r = reader.read(&mut buf) => {
                    match r {
                        Ok(0) => break,
                        Ok(n) => {
                            let chunk = &buf[..n];
                            received += n as u64;
                            if received > file_size {
                                drop(file);
                                let _ = tokio::fs::remove_file(&part).await;
                                fail_tcp(
                                    self,
                                    &mut writer,
                                    &requested_name,
                                    file_size,
                                    listen_port,
                                    "SIZE_EXCEEDED",
                                    &format!("接收字节数 ({received} B) 超出元数据声明大小 ({file_size} B)"),
                                ).await;
                                return;
                            }
                            hasher.update(chunk);
                            if let Err(e) = file.write_all(chunk).await {
                                drop(file);
                                let _ = tokio::fs::remove_file(&part).await;
                                fail_tcp(self, &mut writer, &requested_name, file_size, listen_port, "IO_ERROR", &format!("写入临时文件失败: {e}")).await;
                                return;
                            }
                            if file_size > 0 && last_progress.elapsed() >= Duration::from_millis(100) {
                                let elapsed = start_time.elapsed().as_secs_f64();
                                let dt = last_progress.elapsed().as_secs_f64();
                                let speed = if dt > 0.0 { ((received - last_bytes) as f64 / dt) / (1024.0 * 1024.0) } else { 0.0 };
                                self.ctx.emit("file-transfer-progress", json!({
                                    "fileName": requested_name,
                                    "progress": ((received as f64 / file_size as f64) * 100.0).min(100.0),
                                    "received": received, "total": file_size,
                                    "speed": speed.max(0.0),
                                    "remainingBytes": file_size.saturating_sub(received),
                                    "elapsedSeconds": elapsed,
                                }));
                                last_progress = Instant::now();
                                last_bytes = received;
                            }
                        }
                        Err(e) => {
                            drop(file);
                            let _ = tokio::fs::remove_file(&part).await;
                            fail_tcp(self, &mut writer, &requested_name, file_size, listen_port, "SOCKET_ERROR", &e.to_string()).await;
                            return;
                        }
                    }
                }
            }
        }
        if received != file_size {
            drop(file);
            let _ = tokio::fs::remove_file(&part).await;
            let msg = if received < file_size {
                format!(
                    "传输中断，仅收到 {} / {}",
                    core::format_file_size(received as f64),
                    core::format_file_size(file_size as f64)
                )
            } else {
                format!("接收字节数 ({received} B) 与声明大小 ({file_size} B) 不一致")
            };
            fail_tcp(
                self,
                &mut writer,
                &requested_name,
                file_size,
                listen_port,
                "SIZE_MISMATCH",
                &msg,
            )
            .await;
            return;
        }
        let actual_sha = hex::encode(hasher.finalize());
        if let Some(expected) = &expected_sha
            && &actual_sha != expected
        {
            drop(file);
            let _ = tokio::fs::remove_file(&part).await;
            fail_tcp(
                self,
                &mut writer,
                &requested_name,
                file_size,
                listen_port,
                "HASH_MISMATCH",
                "SHA-256 完整性校验失败，临时文件已删除",
            )
            .await;
            return;
        }
        if let Err(e) = file.flush().await {
            drop(file);
            let _ = tokio::fs::remove_file(&part).await;
            fail_tcp(
                self,
                &mut writer,
                &requested_name,
                file_size,
                listen_port,
                "IO_ERROR",
                &format!("刷盘失败: {e}"),
            )
            .await;
            return;
        }
        if let Err(e) = file.sync_data().await {
            drop(file);
            let _ = tokio::fs::remove_file(&part).await;
            fail_tcp(
                self,
                &mut writer,
                &requested_name,
                file_size,
                listen_port,
                "IO_ERROR",
                &format!("落盘同步失败: {e}"),
            )
            .await;
            return;
        }
        drop(file);
        let part_meta = match std::fs::metadata(&part) {
            Ok(m) => m,
            Err(e) => {
                let _ = tokio::fs::remove_file(&part).await;
                fail_tcp(
                    self,
                    &mut writer,
                    &requested_name,
                    file_size,
                    listen_port,
                    "IO_ERROR",
                    &format!("临时文件丢失: {e}"),
                )
                .await;
                return;
            }
        };
        if part_meta.len() != file_size {
            let _ = tokio::fs::remove_file(&part).await;
            fail_tcp(
                self,
                &mut writer,
                &requested_name,
                file_size,
                listen_port,
                "DISK_SIZE_MISMATCH",
                &format!(
                    "临时文件落盘大小异常 ({} B ≠ 声明 {file_size} B)，已中止提交并保留原有文件",
                    part_meta.len()
                ),
            )
            .await;
            return;
        }
        let final_name = if policy == "rename" {
            resolve_unique_name(&requested_name, |n| save_dir.join(n).exists())
        } else {
            requested_name.clone()
        };
        let final_path = save_dir.join(&final_name);
        if policy == "skip" && final_path.exists() {
            let _ = tokio::fs::remove_file(&part).await;
            fail_tcp(
                self,
                &mut writer,
                &requested_name,
                file_size,
                listen_port,
                "SKIPPED",
                "目标文件已存在，已按策略跳过",
            )
            .await;
            return;
        }
        if let Err(e) = tokio::fs::rename(&part, &final_path).await {
            let _ = tokio::fs::remove_file(&part).await;
            fail_tcp(
                self,
                &mut writer,
                &requested_name,
                file_size,
                listen_port,
                "COMMIT_ERROR",
                &format!("落盘提交失败: {e}"),
            )
            .await;
            return;
        }
        let elapsed = start_time.elapsed().as_secs_f64();
        let avg_mbps = if elapsed > 0.0 {
            (received as f64 / elapsed) / (1024.0 * 1024.0) * 8.0
        } else {
            0.0
        };
        self.ctx.emit(
            "file-transfer-progress",
            json!({
                "fileName": final_name, "progress": 100.0, "received": received,
                "total": if file_size == 0 { received } else { file_size },
                "speed": 0.0, "remainingBytes": 0, "elapsedSeconds": elapsed,
            }),
        );
        self.ctx.emit(
            "file-transfer-complete",
            json!({
                "fileName": final_name, "fileSize": received, "savedPath": final_path.to_string_lossy(),
                "sourceHash": expected_sha.clone().unwrap_or_else(|| "N/A".to_string()),
                "receivedHash": actual_sha, "match": true, "protocolVersion": negotiated_version,
                "duration": elapsed, "protocol": "TCP",
                "stats": { "transfer": { "bytes": received, "time": elapsed } },
                "averageSpeed": avg_mbps, "maxSpeed": avg_mbps, "networkQuality": "unknown",
            }),
        );
        self.record_history(json!({
            "direction": "接收", "fileName": final_name, "fileSize": received,
            "savedPath": final_path.to_string_lossy(), "port": listen_port, "protocol": "TCP",
            "speedMbps": avg_mbps, "duration": elapsed, "ok": true,
            "resultText": if expected_sha.is_some() { "SHA-256 通过" } else { "校验完成" },
        }));
        let rename_note = if final_name != requested_name {
            format!(" (重命名为 {final_name})")
        } else {
            String::new()
        };
        self.ctx.emit(
            "transfer-log",
            format!(
                "✅ TCP 接收完成: {requested_name}{rename_note} ({}) · {elapsed:.2}s · 平均 {avg_mbps:.2} Mbps",
                core::format_file_size(received as f64)
            ),
        );
        // 先落库与通知完成，再回 ACK，保证发送端收到成功确认时接收端状态已一致。
        send_ack_frame(
            &mut writer,
            json!({
                "ok": true, "fileName": final_name, "savedBytes": received, "sha256": actual_sha,
                "protocolVersion": core::TCP_PROTOCOL_VERSION, "negotiatedVersion": negotiated_version,
            }),
        )
        .await;
    }

    async fn send_tcp(
        &self,
        ip: &str,
        port: i64,
        file_path: &str,
        timeout_ms: u64,
        token: &CancellationToken,
    ) -> bool {
        let before = match std::fs::metadata(file_path) {
            Ok(m) => m,
            Err(e) => {
                self.ctx.emit(
                    "file-send-error",
                    json!({ "error": format!("无法读取文件: {e}") }),
                );
                return false;
            }
        };
        let file_name = file_name_of(file_path);
        let absolute =
            std::fs::canonicalize(file_path).unwrap_or_else(|_| PathBuf::from(file_path));
        let absolute_str = absolute.to_string_lossy().to_string();
        let target_port = core::clamp_int(Some(&json!(port)), 1, 65535, 5202);
        let source_sha = match compute_file_sha256(&absolute).await {
            Ok(s) => s,
            Err(e) => {
                self.ctx.emit(
                    "file-send-error",
                    json!({ "error": format!("计算文件哈希失败: {e}"), "fileName": file_name }),
                );
                return false;
            }
        };
        let stream = match tokio::select! {
            _ = token.cancelled() => {
                self.tcp_send_fail(ip, target_port, &file_name, before.len(), &absolute_str, "用户已取消传输", "已取消");
                return false;
            }
            r = tokio::time::timeout(
                Duration::from_millis(timeout_ms),
                TcpStream::connect((ip, target_port as u16)),
            ) => r,
        } {
            Ok(Ok(s)) => s,
            Ok(Err(e)) => {
                self.tcp_send_fail(
                    ip,
                    target_port,
                    &file_name,
                    before.len(),
                    &absolute_str,
                    &format!("TCP连接错误: {e}"),
                    "发送失败",
                );
                return false;
            }
            Err(_) => {
                self.tcp_send_fail(
                    ip,
                    target_port,
                    &file_name,
                    before.len(),
                    &absolute_str,
                    "连接或等待确认超时",
                    "发送失败",
                );
                return false;
            }
        };
        let (mut reader, mut writer) = stream.into_split();
        self.ctx.emit(
            "file-send-start",
            json!({ "fileName": file_name, "fileSize": before.len(), "hash": &source_sha[..source_sha.len().min(12)], "protocolVersion": core::TCP_PROTOCOL_VERSION }),
        );
        self.ctx.emit(
            "transfer-log",
            format!(
                "📤 [TCP v{}] 发送 {file_name} ({}) → {ip}:{target_port}",
                core::TCP_PROTOCOL_VERSION,
                core::format_file_size(before.len() as f64)
            ),
        );

        // 并发监听接收端 ACK：即使在大文件流式发送途中收到 SKIPPED / REJECTED / SIZE_EXCEEDED，
        // 也能立刻读取结构化错误 ACK，而非仅报 Broken pipe。
        enum AckReadOutcome {
            Ack(Value),
            Oversized,
            NoAck,
            Cancelled,
        }
        let ack_cancel = token.clone();
        let early_fail_notify = Arc::new(tokio::sync::Notify::new());
        let early_notify_clone = early_fail_notify.clone();
        let ack_task = tauri::async_runtime::spawn(async move {
            let mut ack_buf: Vec<u8> = Vec::new();
            let mut read_buf = [0u8; 4096];
            loop {
                tokio::select! {
                    _ = ack_cancel.cancelled() => return AckReadOutcome::Cancelled,
                    r = reader.read(&mut read_buf) => match r {
                        Ok(0) => break,
                        Ok(n) => {
                            ack_buf.extend_from_slice(&read_buf[..n]);
                            if ack_buf.len() > 16384 {
                                early_notify_clone.notify_one();
                                return AckReadOutcome::Oversized;
                            }
                            if let Some(parsed) = core::parse_transfer_ack(&ack_buf) {
                                if parsed.get("ok").and_then(Value::as_bool) != Some(true) {
                                    early_notify_clone.notify_one();
                                }
                                return AckReadOutcome::Ack(parsed);
                            }
                        }
                        Err(_) => break,
                    }
                }
            }
            match core::parse_transfer_ack(&ack_buf) {
                Some(parsed) => AckReadOutcome::Ack(parsed),
                None => AckReadOutcome::NoAck,
            }
        });

        let meta = core::create_metadata(
            &file_name,
            before.len() as i64,
            Some(&json!({ "sha256": source_sha, "protocolVersion": core::TCP_PROTOCOL_VERSION })),
        );
        let mut write_err: Option<String> = None;
        let mut stream_ended = false;
        let mut sent: u64 = 0;
        let start = Instant::now();
        let mut last_progress = Instant::now();
        let mut last_bytes: u64 = 0;

        if let Err(e) = writer.write_all(&meta).await {
            write_err = Some(format!("TCP连接错误: {e}"));
        } else if before.len() == 0 {
            stream_ended = true;
            let _ = writer.shutdown().await;
        } else {
            match tokio::fs::File::open(&absolute).await {
                Err(e) => {
                    ack_task.abort();
                    self.tcp_send_fail(
                        ip,
                        target_port,
                        &file_name,
                        before.len(),
                        &absolute_str,
                        &format!("文件读取错误: {e}"),
                        "发送失败",
                    );
                    return false;
                }
                Ok(mut file) => {
                    let mut buf = vec![0u8; 256 * 1024];
                    loop {
                        tokio::select! {
                            biased;
                            _ = token.cancelled() => {
                                ack_task.abort();
                                self.tcp_send_fail(ip, target_port, &file_name, before.len(), &absolute_str, "用户已取消传输", "已取消");
                                return false;
                            }
                            _ = early_fail_notify.notified() => {
                                break;
                            }
                            r = file.read(&mut buf) => {
                                match r {
                                    Ok(0) => {
                                        stream_ended = true;
                                        break;
                                    }
                                    Ok(n) => {
                                        let write_res = tokio::select! {
                                            biased;
                                            _ = token.cancelled() => {
                                                ack_task.abort();
                                                self.tcp_send_fail(ip, target_port, &file_name, before.len(), &absolute_str, "用户已取消传输", "已取消");
                                                return false;
                                            }
                                            _ = early_fail_notify.notified() => {
                                                break;
                                            }
                                            w = writer.write_all(&buf[..n]) => w,
                                        };
                                        if let Err(e) = write_res {
                                            write_err = Some(format!("TCP连接错误: {e}"));
                                            break;
                                        }
                                        sent += n as u64;
                                        if last_progress.elapsed() >= Duration::from_millis(100) && before.len() > 0 {
                                            let dt = last_progress.elapsed().as_secs_f64();
                                            let speed = if dt > 0.0 { ((sent - last_bytes) as f64 / dt) / (1024.0 * 1024.0) } else { 0.0 };
                                            self.ctx.emit("file-send-progress", json!({
                                                "fileName": file_name, "sent": sent, "total": before.len(),
                                                "progress": ((sent as f64 / before.len() as f64) * 100.0).min(100.0),
                                                "speed": speed.max(0.0),
                                                "remainingBytes": before.len().saturating_sub(sent),
                                                "elapsedSeconds": start.elapsed().as_secs_f64(),
                                            }));
                                            last_progress = Instant::now();
                                            last_bytes = sent;
                                        }
                                    }
                                    Err(e) => {
                                        ack_task.abort();
                                        self.tcp_send_fail(ip, target_port, &file_name, before.len(), &absolute_str, &format!("文件读取错误: {e}"), "发送失败");
                                        return false;
                                    }
                                }
                            }
                        }
                    }
                    if stream_ended
                        && write_err.is_none()
                        && let Err(e) = writer.shutdown().await
                    {
                        write_err = Some(format!("TCP连接错误: {e}"));
                    }
                }
            }
        }

        // 等待 ACK 任务结果（写入失败时短暂等待以便拿到对端已发出的拒收 ACK；正常写完按 timeout_ms 等待）。
        let ack_wait = if write_err.is_some() {
            Duration::from_millis(500)
        } else {
            Duration::from_millis(timeout_ms)
        };
        let ack_outcome = match tokio::time::timeout(ack_wait, ack_task).await {
            Ok(Ok(outcome)) => outcome,
            Ok(Err(_)) => AckReadOutcome::NoAck,
            Err(_) => {
                self.tcp_send_fail(
                    ip,
                    target_port,
                    &file_name,
                    before.len(),
                    &absolute_str,
                    "连接或等待确认超时",
                    "发送失败",
                );
                return false;
            }
        };

        let ack = match ack_outcome {
            AckReadOutcome::Cancelled => {
                self.tcp_send_fail(
                    ip,
                    target_port,
                    &file_name,
                    before.len(),
                    &absolute_str,
                    "用户已取消传输",
                    "已取消",
                );
                return false;
            }
            AckReadOutcome::Oversized => {
                self.tcp_send_fail(
                    ip,
                    target_port,
                    &file_name,
                    before.len(),
                    &absolute_str,
                    "接收端返回了异常响应数据",
                    "发送失败",
                );
                return false;
            }
            AckReadOutcome::Ack(v) => v,
            AckReadOutcome::NoAck => {
                let detail = if !stream_ended || sent != before.len() {
                    format!(
                        "对端提前断开连接（仅发出 {} / {}），未收到接收端确认",
                        core::format_file_size(sent as f64),
                        core::format_file_size(before.len() as f64)
                    )
                } else if let Some(err) = write_err {
                    err
                } else {
                    "未收到接收端应用层完成确认 (ACK)，对端可能为不兼容的旧版协议或中途断开"
                        .to_string()
                };
                self.tcp_send_fail(
                    ip,
                    target_port,
                    &file_name,
                    before.len(),
                    &absolute_str,
                    &detail,
                    "发送失败",
                );
                return false;
            }
        };

        let ack_version = ack
            .get("protocolVersion")
            .and_then(Value::as_i64)
            .unwrap_or(1);
        if ack_version > core::TCP_PROTOCOL_VERSION {
            self.tcp_send_fail(
                ip,
                target_port,
                &file_name,
                before.len(),
                &absolute_str,
                &format!(
                    "对端协议版本 (v{ack_version}) 高于当前支持版本 (v{})",
                    core::TCP_PROTOCOL_VERSION
                ),
                "协议不兼容",
            );
            return false;
        }
        if ack.get("ok").and_then(Value::as_bool) != Some(true) {
            let code = ack.get("code").and_then(Value::as_str).unwrap_or("");
            let label = if code == "SKIPPED" {
                "对方跳过"
            } else if code == "PROTOCOL_UNSUPPORTED" {
                "协议不兼容"
            } else {
                "接收端拒绝"
            };
            let msg = ack
                .get("message")
                .and_then(Value::as_str)
                .unwrap_or("接收端返回失败确认");
            self.tcp_send_fail(
                ip,
                target_port,
                &file_name,
                before.len(),
                &absolute_str,
                msg,
                label,
            );
            return false;
        }
        let saved_bytes = ack
            .get("savedBytes")
            .and_then(Value::as_u64)
            .unwrap_or(u64::MAX);
        if !stream_ended || sent != before.len() || saved_bytes != before.len() {
            let msg = format!(
                "传输字节数不一致（发出 {sent} B / 声明 {} B / 对端落盘 {saved_bytes} B）",
                before.len()
            );
            self.tcp_send_fail(
                ip,
                target_port,
                &file_name,
                before.len(),
                &absolute_str,
                &msg,
                "发送失败",
            );
            return false;
        }
        if let Some(ack_sha) = ack.get("sha256").and_then(Value::as_str)
            && ack_sha != source_sha
        {
            self.tcp_send_fail(
                ip,
                target_port,
                &file_name,
                before.len(),
                &absolute_str,
                "对端落盘文件 SHA-256 与源文件不一致",
                "校验失败",
            );
            return false;
        }
        let elapsed = start.elapsed().as_secs_f64();
        let avg_mbps = if elapsed > 0.0 {
            (sent as f64 / elapsed) / (1024.0 * 1024.0) * 8.0
        } else {
            0.0
        };
        let negotiated = ack
            .get("negotiatedVersion")
            .and_then(Value::as_i64)
            .unwrap_or(ack_version);
        self.ctx.emit(
            "file-send-progress",
            json!({
                "fileName": file_name, "sent": sent, "total": before.len(), "progress": 100.0,
                "speed": 0.0, "remainingBytes": 0, "elapsedSeconds": elapsed,
            }),
        );
        self.ctx.emit(
            "file-send-complete",
            json!({
                "fileName": file_name, "fileSize": before.len(), "filePath": absolute_str,
                "ip": ip, "port": target_port, "sourceHash": source_sha,
                "receivedHash": ack.get("sha256").and_then(Value::as_str).unwrap_or(&source_sha),
                "match": true,
                "protocolVersion": negotiated,
                "duration": elapsed, "protocol": "TCP",
                "stats": { "transfer": { "bytes": sent, "time": elapsed } },
                "averageSpeed": avg_mbps, "maxSpeed": avg_mbps, "networkQuality": "unknown",
            }),
        );
        self.record_history(json!({
            "direction": "发送", "fileName": file_name, "fileSize": before.len(),
            "filePath": absolute_str, "ip": ip, "port": target_port, "protocol": "TCP",
            "speedMbps": avg_mbps, "duration": elapsed, "ok": true, "resultText": "SHA-256 & ACK 通过",
        }));
        self.ctx.emit(
            "transfer-log",
            format!(
                "✅ TCP v{negotiated} 发送完成并获对端校验确认: {file_name} ({}) · {elapsed:.2}s · 平均 {avg_mbps:.2} Mbps",
                core::format_file_size(sent as f64)
            ),
        );
        if let Ok(after) = std::fs::metadata(&absolute)
            && after.len() != before.len()
        {
            self.ctx.emit(
                "transfer-log",
                format!(
                    "⚠️ 发送期间文件大小变化 ({} → {} B)",
                    before.len(),
                    after.len()
                ),
            );
        }
        true
    }

    #[allow(clippy::too_many_arguments)]
    fn tcp_send_fail(
        &self,
        ip: &str,
        port: i64,
        file_name: &str,
        file_size: u64,
        file_path: &str,
        reason: &str,
        result_text: &str,
    ) {
        self.ctx.emit(
            "file-send-error",
            json!({ "error": reason, "fileName": file_name }),
        );
        self.ctx.emit(
            "transfer-log",
            format!("❌ TCP 发送失败 ({file_name}): {reason}"),
        );
        self.record_history(json!({
            "direction": "发送", "fileName": file_name, "fileSize": file_size,
            "filePath": file_path, "ip": ip, "port": port, "protocol": "TCP",
            "ok": false, "resultText": result_text, "error": reason,
        }));
    }

    /// 清理。
    pub fn cleanup(&self) {
        self.stop_all_transfers();
    }
}

async fn send_ack_frame(writer: &mut tokio::net::tcp::OwnedWriteHalf, payload: Value) {
    let ack = core::create_transfer_ack(&payload);
    let _ = writer.write_all(&ack).await;
    let _ = writer.shutdown().await;
}

#[allow(clippy::too_many_arguments)]
async fn fail_tcp(
    module: &TransferModule,
    writer: &mut tokio::net::tcp::OwnedWriteHalf,
    name: &str,
    size: u64,
    listen_port: u16,
    code: &str,
    reason: &str,
) {
    let _ = writer
        .write_all(&core::create_transfer_ack(&json!({
            "ok": false, "code": code, "message": reason,
            "protocolVersion": core::TCP_PROTOCOL_VERSION,
        })))
        .await;
    let _ = writer.shutdown().await;
    module.ctx.emit(
        "transfer-log",
        format!("❌ TCP 接收失败 ({name}): {reason}"),
    );
    module.ctx.emit(
        "file-transfer-error",
        json!({ "error": reason, "code": code, "fileName": name }),
    );
    module.record_history(json!({
        "direction": "接收", "fileName": name, "fileSize": size, "port": listen_port,
        "protocol": "TCP", "ok": false,
        "resultText": if code == "SKIPPED" { "已跳过" } else if code == "PROTOCOL_UNSUPPORTED" { "协议不兼容" } else { "接收失败" },
        "error": reason,
    }));
}

struct HruftContext {
    mode: &'static str,
    file_name: String,
    total_bytes: f64,
    file_path: String,
    save_path: Option<String>,
    ip: String,
    port: i64,
    start_time: i64,
    json_completed: bool,
    extractor: core::JsonBlockExtractor,
}

impl HruftContext {
    fn new(
        mode: &'static str,
        file_name: &str,
        total_bytes: u64,
        file_path: &str,
        ip: &str,
        port: i64,
        save_path: Option<String>,
    ) -> Self {
        Self {
            mode,
            file_name: file_name.to_string(),
            total_bytes: total_bytes as f64,
            file_path: file_path.to_string(),
            save_path,
            ip: ip.to_string(),
            port,
            start_time: now_millis(),
            json_completed: false,
            extractor: core::JsonBlockExtractor::new(256 * 1024),
        }
    }
}

/// 供命令层使用的辅助：判断目录是否存在。
pub fn is_dir(path: &str) -> bool {
    Path::new(path).is_dir()
}

/// 供测试/命令层使用的时间文本。
pub fn current_time() -> String {
    now_time()
}

/// 供测试/命令层使用的解码函数。
pub fn decode(bytes: &[u8]) -> String {
    decode_output(bytes)
}
