//! Ping 与长期稳定性监控：单目标、多目标与稳定性探测。

use std::collections::{HashMap, HashSet};
use std::net::IpAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use serde_json::{Value, json};
use surge_ping::{Client, Config as SurgeConfig, ICMP, PingIdentifier, PingSequence, SurgeError};
use tokio_util::sync::CancellationToken;

use crate::core;
use crate::state::Ctx;
use crate::util::{decode_output, is_windows, new_command, now_iso, platform, regex_is_match};

#[derive(Default)]
struct RunState {
    running: bool,
    run_id: u64,
    cancel: Option<CancellationToken>,
}

/// Ping 与稳定性监控模块。
#[derive(Clone)]
pub struct PingModule {
    ctx: Ctx,
    single: Arc<Mutex<RunState>>,
    multi: Arc<Mutex<RunState>>,
    stability: Arc<Mutex<RunState>>,
    clients: Arc<Mutex<HashMap<u8, Option<Client>>>>,
    resolved: Arc<Mutex<HashMap<String, (IpAddr, std::time::Instant)>>>,
}

struct HostState {
    online: bool,
    consecutive_fails: i64,
    outage_start: Option<i64>,
}

struct HostSnapshot {
    online: bool,
}

#[derive(Default)]
struct FastSummary {
    total: i64,
    ok: i64,
    lost: i64,
    sum: f64,
    last: Option<f64>,
}

fn format_fast_summary(target: &str, s: &FastSummary) -> String {
    let loss = if s.total > 0 {
        (s.lost as f64 / s.total as f64) * 100.0
    } else {
        0.0
    };
    let avg = if s.ok > 0 { s.sum / s.ok as f64 } else { 0.0 };
    let last = s
        .last
        .map(|v| format!("{v:.2} ms"))
        .unwrap_or_else(|| "-".to_string());
    format!(
        "⚡ 快 Ping {target}: 已发 {} · 收 {} · 丢包 {loss:.1}% · 平均 {avg:.2} ms · 最近 {last}\n",
        s.total, s.ok
    )
}

fn clamp_interval(v: Option<&Value>, min: f64, max: f64, fallback: f64) -> f64 {
    core::clamp_num(v, min, max, fallback)
}

impl PingModule {
    /// 新建 Ping 模块。
    pub fn new(ctx: Ctx) -> Self {
        Self {
            ctx,
            single: Arc::new(Mutex::new(RunState::default())),
            multi: Arc::new(Mutex::new(RunState::default())),
            stability: Arc::new(Mutex::new(RunState::default())),
            clients: Arc::new(Mutex::new(HashMap::new())),
            resolved: Arc::new(Mutex::new(HashMap::new())),
        }
    }

    /// 带 30 秒缓存的域名解析，避免多目标/稳定性监控高频重复解析。
    async fn resolve_target_cached(&self, target: &str) -> Option<IpAddr> {
        if let Ok(ip) = target.parse::<IpAddr>() {
            return Some(ip);
        }
        {
            let cache = self.resolved.lock().unwrap_or_else(|e| e.into_inner());
            if let Some((ip, ts)) = cache.get(target)
                && ts.elapsed() < Duration::from_secs(30)
            {
                return Some(*ip);
            }
        }
        let ip = Self::resolve_target_ip(target).await?;
        let mut cache = self.resolved.lock().unwrap_or_else(|e| e.into_inner());
        if cache.len() > 256 {
            cache.clear();
        }
        cache.insert(target.to_string(), (ip, std::time::Instant::now()));
        Some(ip)
    }

    /// 复用按地址族缓存的 surge-ping 客户端，避免每次探测重建套接字与接收任务。
    fn shared_client(&self, ip: IpAddr) -> Option<Client> {
        let key = if ip.is_ipv4() { 4u8 } else { 6u8 };
        let mut guard = self.clients.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(entry) = guard.get(&key) {
            return entry.clone();
        }
        let client = Client::new(&Self::surge_config_for(ip)).ok();
        guard.insert(key, client.clone());
        client
    }

    pub(crate) fn surge_config_for(ip: IpAddr) -> SurgeConfig {
        match ip {
            IpAddr::V4(_) => SurgeConfig::default(),
            IpAddr::V6(_) => SurgeConfig::builder().kind(ICMP::V6).build(),
        }
    }

    async fn resolve_target_ip(target: &str) -> Option<IpAddr> {
        if let Ok(ip) = target.parse::<IpAddr>() {
            return Some(ip);
        }
        let lookup = tokio::time::timeout(
            Duration::from_millis(1500),
            tokio::net::lookup_host((target, 0)),
        )
        .await;
        match lookup {
            Ok(Ok(mut addrs)) => addrs.next().map(|a| a.ip()),
            _ => None,
        }
    }

    fn ping_ident() -> u16 {
        (uuid::Uuid::new_v4().as_u128() & 0xFFFF) as u16
    }

    /// 原生 ICMP Echo（surge-ping），用于毫秒级高频 Ping。
    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn native_probe(
        client: &Client,
        ip: IpAddr,
        target: &str,
        bytes: i64,
        timeout_ms: u64,
        seq: u16,
        ident: u16,
        cancel: Option<&CancellationToken>,
    ) -> Value {
        if cancel.is_some_and(CancellationToken::is_cancelled) {
            return json!({
                "target": target, "ok": false, "status": "cancelled",
                "rtt": Value::Null, "subMs": false, "error": "已取消",
            });
        }
        let payload = vec![0u8; bytes.clamp(1, 65_000) as usize];
        let mut pinger = client.pinger(ip, PingIdentifier(ident)).await;
        pinger.timeout(Duration::from_millis(timeout_ms.max(1)));
        let ping_fut = pinger.ping(PingSequence(seq), &payload);
        let outcome = match cancel {
            Some(tok) => tokio::select! {
                _ = tok.cancelled() => {
                    return json!({
                        "target": target, "ok": false, "status": "cancelled",
                        "rtt": Value::Null, "subMs": false, "error": "已取消",
                    });
                }
                r = ping_fut => r,
            },
            None => ping_fut.await,
        };
        match outcome {
            Ok((_packet, duration)) => {
                let rtt = (duration.as_secs_f64() * 1_000_000.0).round() / 1000.0;
                json!({
                    "target": target, "ok": true, "status": "ok",
                    "rtt": rtt, "subMs": false, "error": Value::Null,
                })
            }
            Err(SurgeError::Timeout { .. }) => json!({
                "target": target, "ok": false, "status": "timeout",
                "rtt": Value::Null, "subMs": false, "error": "请求超时",
            }),
            Err(e) => json!({
                "target": target, "ok": false, "status": "error",
                "rtt": Value::Null, "subMs": false, "error": e.to_string(),
            }),
        }
    }

    /// 单次 ICMP 探测，返回明确分类的状态：ok | timeout | unreachable | missing_cmd | cancelled | error。
    pub async fn probe_once(
        &self,
        target: &str,
        bytes: i64,
        timeout_ms: u64,
        cancel: Option<&CancellationToken>,
    ) -> Value {
        if cancel.is_some_and(CancellationToken::is_cancelled) {
            return json!({
                "target": target, "ok": false, "status": "cancelled",
                "rtt": Value::Null, "subMs": false, "error": "已取消",
            });
        }
        // 优先原生 ICMP；无权限或解析失败时回退系统 ping。
        if let Some(ip) = self.resolve_target_cached(target).await
            && let Some(client) = self.shared_client(ip)
        {
            return Self::native_probe(
                &client,
                ip,
                target,
                bytes,
                timeout_ms,
                0,
                Self::ping_ident(),
                cancel,
            )
            .await;
        }
        self.probe_once_system(target, bytes, timeout_ms, cancel)
            .await
    }

    /// 系统 ping 回退路径（兼容无 ICMP 权限的平台）。
    async fn probe_once_system(
        &self,
        target: &str,
        bytes: i64,
        timeout_ms: u64,
        cancel: Option<&CancellationToken>,
    ) -> Value {
        let args = match core::ping_args(target, Some(&json!(bytes)), platform()) {
            Ok(a) => a,
            Err(e) => {
                return json!({ "target": target, "ok": false, "status": "error", "rtt": Value::Null, "subMs": false, "error": e });
            }
        };
        let mut cmd = new_command("ping");
        cmd.args(&args);
        if !is_windows() {
            cmd.env("LC_ALL", "C");
        }
        let child = match cmd.spawn() {
            Ok(c) => c,
            Err(e) => {
                let missing = e.kind() == std::io::ErrorKind::NotFound;
                return json!({
                    "target": target, "ok": false,
                    "status": if missing { "missing_cmd" } else { "error" },
                    "rtt": Value::Null, "subMs": false,
                    "error": if missing { "系统缺少 ping 命令 (请安装 iputils-ping)".to_string() } else { e.to_string() },
                });
            }
        };
        let wait_fut =
            tokio::time::timeout(Duration::from_millis(timeout_ms), child.wait_with_output());
        let outcome = match cancel {
            Some(tok) => {
                tokio::select! {
                    _ = tok.cancelled() => {
                        return json!({
                            "target": target, "ok": false, "status": "cancelled",
                            "rtt": Value::Null, "subMs": false, "error": "已取消",
                        });
                    }
                    r = wait_fut => r,
                }
            }
            None => wait_fut.await,
        };
        match outcome {
            Err(_) => {
                json!({ "target": target, "ok": false, "status": "timeout", "rtt": Value::Null, "subMs": false, "error": "请求超时" })
            }
            Ok(Err(e)) => {
                json!({ "target": target, "ok": false, "status": "error", "rtt": Value::Null, "subMs": false, "error": e.to_string() })
            }
            Ok(Ok(out)) => {
                let output = decode_output(&out.stdout);
                let err_text = decode_output(&out.stderr).trim().to_string();
                let combined = format!("{output}\n{err_text}");
                if regex_is_match("(?i)ttl=", &output) {
                    let parsed = core::parse_ping_rtt(&output);
                    let sub_ms = parsed
                        .get("subMs")
                        .and_then(Value::as_bool)
                        .unwrap_or(false);
                    let rtt_val = parsed.get("rtt").cloned().unwrap_or(Value::Null);
                    let rtt = if rtt_val.is_null() {
                        json!(0.0)
                    } else {
                        rtt_val
                    };
                    return json!({
                        "target": target, "ok": true, "status": "ok",
                        "rtt": rtt, "subMs": sub_ms,
                        "error": Value::Null,
                    });
                }
                if regex_is_match(
                    "(?i)unreachable|无法访问目标主机|Network is unreachable|No route to host",
                    &combined,
                ) {
                    return json!({ "target": target, "ok": false, "status": "unreachable", "rtt": Value::Null, "subMs": false, "error": "目标主机或网络不可达" });
                }
                if regex_is_match(
                    "(?i)could not find host|Name or service not known|unknown host|Temporary failure in name resolution|找不到主机",
                    &combined,
                ) {
                    return json!({ "target": target, "ok": false, "status": "unreachable", "rtt": Value::Null, "subMs": false, "error": "域名无法解析" });
                }
                if regex_is_match(
                    "(?i)timed out|超时|100% packet loss|100\\.0% packet loss|0 received",
                    &combined,
                ) {
                    return json!({ "target": target, "ok": false, "status": "timeout", "rtt": Value::Null, "subMs": false, "error": "请求超时" });
                }
                if regex_is_match("(?i)Operation not permitted|Permission denied", &combined) {
                    return json!({ "target": target, "ok": false, "status": "error", "rtt": Value::Null, "subMs": false, "error": "ICMP 权限不足" });
                }
                let first = err_text.lines().next().unwrap_or("").to_string();
                json!({
                    "target": target, "ok": false, "status": "error", "rtt": Value::Null, "subMs": false,
                    "error": if first.is_empty() { "无响应".to_string() } else { first },
                })
            }
        }
    }

    fn stop_state(&self, state: &Arc<Mutex<RunState>>, channel: &str, reply: bool, reason: &str) {
        let (was_running, ended_run_id, cancel) = {
            let mut s = state.lock().unwrap_or_else(|e| e.into_inner());
            let was = s.running || s.cancel.is_some();
            let rid = s.run_id;
            s.running = false;
            s.run_id += 1;
            let c = s.cancel.take();
            (was, rid, c)
        };
        if let Some(c) = cancel {
            c.cancel();
        }
        if was_running {
            let status = match reason {
                "completed" => "completed",
                "error" => "failed",
                _ => "stopped",
            };
            self.ctx.emit(
                channel,
                json!({ "runId": ended_run_id, "running": false, "reason": reason, "status": status }),
            );
            if reply {
                let msg = match reason {
                    "completed" => "\n--- Ping 已完成指定次数 ---\n",
                    "error" => "\n--- Ping 因错误已中止 ---\n",
                    _ => "\n--- Ping 已停止 ---\n",
                };
                self.ctx.emit("ping-reply", msg);
            }
        }
    }

    /// 停止单目标 Ping。
    pub fn stop(&self) {
        self.stop_state(&self.single, "ping-status", true, "stopped");
    }

    fn stop_multi_with(&self, silent: bool) {
        let (was, ended_run_id, cancel) = {
            let mut s = self.multi.lock().unwrap_or_else(|e| e.into_inner());
            let was = s.running || s.cancel.is_some();
            let rid = s.run_id;
            s.running = false;
            s.run_id += 1;
            (was, rid, s.cancel.take())
        };
        if let Some(c) = cancel {
            c.cancel();
        }
        if was && !silent {
            self.ctx.emit(
                "ping-multi-status",
                json!({ "runId": ended_run_id, "running": false, "status": "stopped" }),
            );
        }
    }

    /// 停止多目标 Ping。
    pub fn stop_multi(&self) {
        self.stop_multi_with(false);
    }

    fn stop_stability_with(&self, silent: bool) {
        let (was, ended_run_id, cancel) = {
            let mut s = self.stability.lock().unwrap_or_else(|e| e.into_inner());
            let was = s.running || s.cancel.is_some();
            let rid = s.run_id;
            s.running = false;
            s.run_id += 1;
            (was, rid, s.cancel.take())
        };
        if let Some(c) = cancel {
            c.cancel();
        }
        if was && !silent {
            self.ctx.emit(
                "stability-status",
                json!({ "runId": ended_run_id, "running": false, "status": "stopped" }),
            );
        }
    }

    /// 停止稳定性监控。
    pub fn stop_stability(&self) {
        self.stop_stability_with(false);
    }

    /// 启动单目标 Ping（原生 ICMP 快 Ping，支持 10ms 级间隔）。
    pub fn start(&self, config: &Value) {
        self.stop_state(&self.single, "ping-status", false, "stopped");
        let target = config
            .get("target")
            .and_then(Value::as_str)
            .unwrap_or("")
            .trim()
            .to_string();
        let interval_sec = clamp_interval(config.get("interval"), 0.001, 3600.0, 1.0);
        let interval_ms = ((interval_sec * 1000.0).round() as u64).max(1);
        let bytes = core::clamp_int(config.get("size"), 1, 65500, 32);
        let max_count = core::clamp_int(config.get("count"), 0, 10000, 0);

        if let Err(e) = core::ping_args(&target, Some(&json!(bytes)), platform()) {
            self.ctx.emit("ping-reply", format!("❌ {e}\n"));
            let rid = self.single.lock().unwrap_or_else(|e| e.into_inner()).run_id;
            self.ctx.emit(
                "ping-status",
                json!({ "runId": rid, "running": false, "reason": "error", "status": "failed", "error": e }),
            );
            return;
        }

        let (guard, cancel) = self.ctx.tasks().register("ping", &target);
        let current_run_id = {
            let mut s = self.single.lock().unwrap_or_else(|e| e.into_inner());
            s.running = true;
            s.run_id += 1;
            s.cancel = Some(cancel.clone());
            s.run_id
        };
        self.ctx.emit(
            "ping-status",
            json!({ "runId": current_run_id, "running": true, "status": "running" }),
        );
        let count_label = if max_count > 0 {
            format!("，共 {max_count} 次")
        } else {
            "，持续测试".to_string()
        };
        self.ctx.emit(
            "ping-reply",
            format!(
                "开始 Ping {target} (包大小 {bytes} 字节，间隔 {interval_sec}s{count_label})...\n"
            ),
        );

        let module = self.clone();
        let token = cancel.clone();
        tauri::async_runtime::spawn(async move {
            let _guard = guard;
            let ip = module.resolve_target_cached(&target).await;
            let native = ip.and_then(|ip| module.shared_client(ip).map(|client| (ip, client)));
            match native {
                Some((ip, client)) => {
                    module
                        .run_single_fast(
                            &target,
                            ip,
                            client,
                            bytes,
                            max_count,
                            interval_ms,
                            current_run_id,
                            token,
                        )
                        .await;
                }
                None => {
                    if interval_ms < 50 {
                        module.ctx.emit(
                            "ping-reply",
                            "⚠️ 当前环境不支持原生 ICMP 快 Ping（需非特权 ICMP 权限），已回退系统 ping，实际间隔受进程启动开销限制\n",
                        );
                    }
                    module
                        .run_single_system(
                            &target,
                            bytes,
                            max_count,
                            interval_ms,
                            current_run_id,
                            token,
                        )
                        .await;
                }
            }
        });
    }

    fn emit_ping_sample(&self, run_id: u64, seq: i64, res: &Value) {
        let mut sample = res.clone();
        sample["runId"] = json!(run_id);
        sample["seq"] = json!(seq);
        sample["timestamp"] = json!(now_iso());
        self.ctx.emit("ping-sample", sample);
    }

    fn emit_ping_reply(&self, target: &str, bytes: i64, res: &Value) {
        let status = res.get("status").and_then(Value::as_str).unwrap_or("");
        match status {
            "missing_cmd" => {
                let err = res
                    .get("error")
                    .and_then(Value::as_str)
                    .unwrap_or("缺少 ping 命令");
                self.ctx.emit("ping-reply", format!("❌ {err}\n"));
            }
            "ok" => {
                let rtt = res.get("rtt").and_then(Value::as_f64);
                let sub = res.get("subMs").and_then(Value::as_bool).unwrap_or(false);
                let time_str = match rtt {
                    Some(v) if v.is_finite() => {
                        format!("时间{}{}ms", if sub { "<" } else { "=" }, format_rtt(v))
                    }
                    _ => String::new(),
                };
                let line = if time_str.is_empty() {
                    format!("来自 {target} 的回复: 字节={bytes}\n")
                } else {
                    format!("来自 {target} 的回复: 字节={bytes} {time_str}\n")
                };
                self.ctx.emit("ping-reply", line);
            }
            "timeout" => self.ctx.emit("ping-reply", "请求超时\n"),
            "unreachable" => {
                let err = res.get("error").and_then(Value::as_str).unwrap_or("");
                self.ctx.emit("ping-reply", format!("⚠️ 不可达: {err}\n"));
            }
            _ => {
                let err = res.get("error").and_then(Value::as_str).unwrap_or("");
                self.ctx.emit("ping-reply", format!("❌ {err}\n"));
            }
        }
    }

    fn emit_ping_result(&self, target: &str, bytes: i64, run_id: u64, seq: i64, res: Value) {
        self.emit_ping_sample(run_id, seq, &res);
        self.emit_ping_reply(target, bytes, &res);
    }

    /// 原生 ICMP 高频循环：按间隔发包，多个探测在途并发等待回包。
    #[allow(clippy::too_many_arguments)]
    async fn run_single_fast(
        &self,
        target: &str,
        ip: IpAddr,
        client: Client,
        bytes: i64,
        max_count: i64,
        interval_ms: u64,
        run_id: u64,
        token: CancellationToken,
    ) {
        let ident = Self::ping_ident();
        let mut set: tokio::task::JoinSet<()> = tokio::task::JoinSet::new();
        let mut ticker = tokio::time::interval(Duration::from_millis(interval_ms.max(1)));
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        // 限制在途探测数量，避免极短间隔叠加超时导致任务无界增长。
        let semaphore = Arc::new(tokio::sync::Semaphore::new(512));
        // 高频模式（<50ms）不逐包输出日志，改为每秒汇总，避免 IPC 与日志刷屏。
        let fast_mode = interval_ms < 50;
        let summary = Arc::new(Mutex::new(FastSummary::default()));
        let mut summary_ticker = tokio::time::interval(Duration::from_secs(1));
        summary_ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        summary_ticker.tick().await;
        let mut sent: i64 = 0;
        loop {
            if token.is_cancelled() {
                break;
            }
            if max_count > 0 && sent >= max_count {
                break;
            }
            while set.try_join_next().is_some() {}
            let permit = tokio::select! {
                _ = token.cancelled() => break,
                p = semaphore.clone().acquire_owned() => match p {
                    Ok(p) => p,
                    Err(_) => break,
                },
            };
            tokio::select! {
                _ = token.cancelled() => break,
                _ = ticker.tick() => {}
                _ = summary_ticker.tick(), if fast_mode => {
                    let snapshot = {
                        let s = summary.lock().unwrap_or_else(|e| e.into_inner());
                        (s.total, s.ok, s.lost, s.sum, s.last)
                    };
                    if snapshot.0 > 0 {
                        let s = FastSummary {
                            total: snapshot.0,
                            ok: snapshot.1,
                            lost: snapshot.2,
                            sum: snapshot.3,
                            last: snapshot.4,
                        };
                        self.ctx.emit("ping-reply", format_fast_summary(target, &s));
                    }
                }
            }
            if token.is_cancelled() {
                break;
            }
            sent += 1;
            let seq = sent;
            let module = self.clone();
            let token_inner = token.clone();
            let client_inner = client.clone();
            let target_owned = target.to_string();
            let summary_inner = summary.clone();
            set.spawn(async move {
                let _permit = permit;
                let res = PingModule::native_probe(
                    &client_inner,
                    ip,
                    &target_owned,
                    bytes,
                    3000,
                    (seq & 0xFFFF) as u16,
                    ident,
                    Some(&token_inner),
                )
                .await;
                if token_inner.is_cancelled() {
                    return;
                }
                if fast_mode {
                    let ok = res.get("ok").and_then(Value::as_bool).unwrap_or(false);
                    let rtt = res.get("rtt").and_then(Value::as_f64);
                    {
                        let mut s = summary_inner.lock().unwrap_or_else(|e| e.into_inner());
                        s.total += 1;
                        if ok {
                            s.ok += 1;
                            s.sum += rtt.unwrap_or(0.0);
                            if let Some(v) = rtt {
                                s.last = Some(v);
                            }
                        } else {
                            s.lost += 1;
                        }
                    }
                    module.emit_ping_sample(run_id, seq, &res);
                } else {
                    module.emit_ping_result(&target_owned, bytes, run_id, seq, res);
                }
            });
        }
        while set.join_next().await.is_some() {}
        if !token.is_cancelled() {
            if fast_mode {
                let snapshot = {
                    let s = summary.lock().unwrap_or_else(|e| e.into_inner());
                    (s.total, s.ok, s.lost, s.sum, s.last)
                };
                if snapshot.0 > 0 {
                    let s = FastSummary {
                        total: snapshot.0,
                        ok: snapshot.1,
                        lost: snapshot.2,
                        sum: snapshot.3,
                        last: snapshot.4,
                    };
                    self.ctx.emit("ping-reply", format_fast_summary(target, &s));
                }
            }
            self.finish_single(run_id, &token, "completed");
        }
    }

    /// 系统 ping 回退循环（顺序探测）。
    #[allow(clippy::too_many_arguments)]
    async fn run_single_system(
        &self,
        target: &str,
        bytes: i64,
        max_count: i64,
        interval_ms: u64,
        run_id: u64,
        token: CancellationToken,
    ) {
        let mut sent = 0i64;
        loop {
            if token.is_cancelled() {
                break;
            }
            if max_count > 0 && sent >= max_count {
                self.finish_single(run_id, &token, "completed");
                break;
            }
            sent += 1;
            let seq = sent;
            let res = self
                .probe_once_system(target, bytes, 3000, Some(&token))
                .await;
            if token.is_cancelled() {
                break;
            }
            let status = res
                .get("status")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string();
            self.emit_ping_result(target, bytes, run_id, seq, res);
            if status == "missing_cmd" {
                self.finish_single(run_id, &token, "error");
                break;
            }
            if max_count > 0 && sent >= max_count {
                self.finish_single(run_id, &token, "completed");
                break;
            }
            tokio::select! {
                _ = token.cancelled() => break,
                _ = tokio::time::sleep(Duration::from_millis(interval_ms)) => {}
            }
        }
    }

    fn finish_single(&self, run_id: u64, token: &CancellationToken, reason: &str) {
        {
            let mut s = self.single.lock().unwrap_or_else(|e| e.into_inner());
            if s.run_id != run_id || token.is_cancelled() {
                return;
            }
            s.running = false;
            s.cancel = None;
            s.run_id += 1;
        }
        let status = match reason {
            "completed" => "completed",
            "error" => "failed",
            _ => "stopped",
        };
        let msg = match reason {
            "completed" => "\n--- Ping 已完成指定次数 ---\n",
            "error" => "\n--- Ping 因错误已中止 ---\n",
            _ => "\n--- Ping 已停止 ---\n",
        };
        self.ctx.emit(
            "ping-status",
            json!({ "runId": run_id, "running": false, "reason": reason, "status": status }),
        );
        self.ctx.emit("ping-reply", msg);
    }

    fn parse_targets(config: &Value, key: &str, limit: usize) -> Vec<String> {
        let mut raw: Vec<String> = match config.get(key) {
            Some(Value::Array(items)) => items
                .iter()
                .map(|v| match v {
                    Value::String(s) => s.clone(),
                    other => other.to_string(),
                })
                .collect(),
            Some(Value::String(s)) => s
                .split([',', ';', '\n', ' ', '\t', '\r'])
                .filter(|t| !t.is_empty())
                .map(str::to_string)
                .collect(),
            _ => Vec::new(),
        };
        raw = raw
            .into_iter()
            .map(|t| t.trim().to_string())
            .filter(|t| !t.is_empty())
            .collect();
        let mut seen = HashSet::new();
        raw.into_iter()
            .filter(|t| seen.insert(t.clone()))
            .take(limit)
            .collect()
    }

    /// 启动多目标 Ping。
    pub fn start_multi(&self, config: &Value) {
        self.stop_multi_with(true);
        let clean = Self::parse_targets(config, "targets", 10);
        let valid: Vec<String> = clean
            .into_iter()
            .filter(|t| core::is_valid_target(t))
            .collect();
        if valid.is_empty() {
            self.ctx.emit(
                "ping-multi-status",
                json!({ "running": false, "error": "请输入至少一个有效的目标 IP 或域名" }),
            );
            return;
        }
        let interval_sec = clamp_interval(config.get("interval"), 0.1, 3600.0, 1.0);
        let interval_ms = ((interval_sec * 1000.0).round() as u64).max(100);
        let bytes = core::clamp_int(config.get("size"), 1, 65500, 32);

        let (guard, cancel) = self.ctx.tasks().register("ping-multi", &valid.join(","));
        let current_run_id = {
            let mut s = self.multi.lock().unwrap_or_else(|e| e.into_inner());
            s.running = true;
            s.run_id += 1;
            s.cancel = Some(cancel.clone());
            s.run_id
        };
        self.ctx.emit(
            "ping-multi-status",
            json!({ "runId": current_run_id, "running": true, "status": "running", "targets": valid }),
        );
        let module = self.clone();
        let token = cancel.clone();
        tauri::async_runtime::spawn(async move {
            let _guard = guard;
            let in_flight: Arc<Mutex<HashSet<String>>> = Arc::new(Mutex::new(HashSet::new()));
            loop {
                if token.is_cancelled() {
                    break;
                }
                for host in &valid {
                    {
                        let mut guard = in_flight.lock().unwrap_or_else(|e| e.into_inner());
                        if !guard.insert(host.clone()) {
                            continue;
                        }
                    }
                    let host_clone = host.clone();
                    let module_inner = module.clone();
                    let token_inner = token.clone();
                    let in_flight_inner = in_flight.clone();
                    tauri::async_runtime::spawn(async move {
                        let res = module_inner
                            .probe_once(&host_clone, bytes, 2500, Some(&token_inner))
                            .await;
                        in_flight_inner
                            .lock()
                            .unwrap_or_else(|e| e.into_inner())
                            .remove(&host_clone);
                        if token_inner.is_cancelled() {
                            return;
                        }
                        if res.get("status").and_then(Value::as_str) == Some("missing_cmd") {
                            module_inner.ctx.emit(
                                "ping-multi-status",
                                json!({
                                    "runId": current_run_id, "running": false, "status": "failed",
                                    "error": res.get("error").cloned().unwrap_or(Value::Null),
                                }),
                            );
                            module_inner.stop_multi_with(true);
                            return;
                        }
                        let mut payload = res;
                        payload["runId"] = json!(current_run_id);
                        module_inner.ctx.emit("ping-multi-reply", payload);
                    });
                }
                tokio::select! {
                    _ = token.cancelled() => break,
                    _ = tokio::time::sleep(Duration::from_millis(interval_ms)) => {}
                }
            }
        });
    }

    /// 启动长期稳定性监控。
    pub fn start_stability(&self, config: &Value) {
        self.stop_stability_with(true);
        let valid: Vec<String> = Self::parse_targets(config, "targets", 10)
            .into_iter()
            .filter(|t| core::is_valid_target(t))
            .collect();
        if valid.is_empty() {
            let rid = self
                .stability
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .run_id;
            self.ctx.emit(
                "stability-status",
                json!({ "runId": rid, "running": false, "status": "failed", "error": "请输入至少一个有效的监控目标 IP 或域名" }),
            );
            return;
        }
        let interval_sec = clamp_interval(config.get("interval"), 1.0, 3600.0, 2.0);
        let interval_ms = (interval_sec * 1000.0).round() as u64;
        let alert_ms = core::clamp_int(config.get("latencyAlertMs"), 1, 10000, 150) as f64;
        let fail_threshold = core::clamp_int(config.get("failThreshold"), 1, 20, 2);

        let (guard, cancel) = self.ctx.tasks().register("stability", &valid.join(","));
        let current_run_id = {
            let mut s = self.stability.lock().unwrap_or_else(|e| e.into_inner());
            s.running = true;
            s.run_id += 1;
            s.cancel = Some(cancel.clone());
            s.run_id
        };
        self.ctx.emit(
            "stability-status",
            json!({
                "runId": current_run_id, "running": true, "status": "running",
                "targets": valid, "intervalSec": interval_sec,
                "latencyAlertMs": alert_ms, "failThreshold": fail_threshold,
                "startedAt": now_iso(),
            }),
        );
        let module = self.clone();
        let token = cancel.clone();
        tauri::async_runtime::spawn(async move {
            let _guard = guard;
            let hosts: Arc<Mutex<HashMap<String, HostState>>> =
                Arc::new(Mutex::new(HashMap::new()));
            let in_flight: Arc<Mutex<HashSet<String>>> = Arc::new(Mutex::new(HashSet::new()));
            loop {
                if token.is_cancelled() {
                    break;
                }
                for host in &valid {
                    {
                        let mut guard = in_flight.lock().unwrap_or_else(|e| e.into_inner());
                        if !guard.insert(host.clone()) {
                            continue;
                        }
                    }
                    let module_inner = module.clone();
                    let token_inner = token.clone();
                    let host_clone = host.clone();
                    let hosts_inner = hosts.clone();
                    let in_flight_inner = in_flight.clone();
                    tauri::async_runtime::spawn(async move {
                        let res = module_inner
                            .probe_once(&host_clone, 32, 2500, Some(&token_inner))
                            .await;
                        in_flight_inner
                            .lock()
                            .unwrap_or_else(|e| e.into_inner())
                            .remove(&host_clone);
                        if token_inner.is_cancelled() {
                            return;
                        }
                        if res.get("status").and_then(Value::as_str) == Some("missing_cmd") {
                            module_inner.ctx.emit(
                                "stability-status",
                                json!({
                                    "runId": current_run_id, "running": false, "status": "failed",
                                    "error": res.get("error").cloned().unwrap_or(Value::Null),
                                }),
                            );
                            module_inner.stop_stability_with(true);
                            return;
                        }
                        let ok = res.get("ok").and_then(Value::as_bool).unwrap_or(false);
                        let ts = now_iso();
                        let now = chrono::Utc::now().timestamp_millis();
                        let hs = module_inner.update_host_state(
                            &hosts_inner,
                            &host_clone,
                            ok,
                            now,
                            fail_threshold,
                            alert_ms,
                            &res,
                            current_run_id,
                            &ts,
                        );
                        let mut tick = res;
                        tick["runId"] = json!(current_run_id);
                        tick["timestamp"] = json!(ts);
                        tick["online"] = json!(hs.online);
                        module_inner.ctx.emit("stability-tick", tick);
                    });
                }
                tokio::select! {
                    _ = token.cancelled() => break,
                    _ = tokio::time::sleep(Duration::from_millis(interval_ms)) => {}
                }
            }
        });
    }

    #[allow(clippy::too_many_arguments)]
    fn update_host_state(
        &self,
        hosts: &Arc<Mutex<HashMap<String, HostState>>>,
        host: &str,
        ok: bool,
        now_ms: i64,
        fail_threshold: i64,
        alert_ms: f64,
        res: &Value,
        run_id: u64,
        ts: &str,
    ) -> HostSnapshot {
        let mut guard = hosts.lock().unwrap_or_else(|e| e.into_inner());
        let hs = guard.entry(host.to_string()).or_insert(HostState {
            online: true,
            consecutive_fails: 0,
            outage_start: None,
        });
        if ok {
            if !hs.online {
                let down_sec = hs
                    .outage_start
                    .map(|start| ((now_ms - start) as f64 / 1000.0 * 10.0).round() / 10.0)
                    .unwrap_or(0.0);
                hs.online = true;
                hs.outage_start = None;
                self.ctx.emit(
                    "stability-event",
                    json!({
                        "runId": run_id, "type": "recovery", "target": host, "timestamp": ts,
                        "durationSec": down_sec,
                        "message": format!("{host} 已恢复在线（中断 {down_sec}s）"),
                    }),
                );
            }
            hs.consecutive_fails = 0;
            if let Some(rtt) = res.get("rtt").and_then(Value::as_f64)
                && rtt > alert_ms
            {
                self.ctx.emit(
                    "stability-event",
                    json!({
                        "runId": run_id, "type": "alert", "target": host, "timestamp": ts,
                        "rtt": rtt,
                        "message": format!("{host} 延迟超阈值: {:.1} ms (> {} ms)", rtt, alert_ms),
                    }),
                );
            }
        } else {
            hs.consecutive_fails += 1;
            if hs.online && hs.consecutive_fails >= fail_threshold {
                hs.online = false;
                hs.outage_start = Some(now_ms);
                let err = res.get("error").and_then(Value::as_str).unwrap_or("超时");
                self.ctx.emit(
                    "stability-event",
                    json!({
                        "runId": run_id, "type": "outage", "target": host, "timestamp": ts,
                        "message": format!("{host} 连续 {} 次探测失败 ({err})，判定离线", hs.consecutive_fails),
                    }),
                );
            }
        }
        HostSnapshot { online: hs.online }
    }

    /// 清理全部 Ping 任务。
    pub fn cleanup(&self) {
        self.stop_state(&self.single, "ping-status", false, "stopped");
        self.stop_multi_with(true);
        self.stop_stability_with(true);
    }
}

fn format_rtt(rtt: f64) -> String {
    if (rtt.fract()).abs() < f64::EPSILON {
        format!("{rtt:.0}")
    } else {
        format!("{rtt}")
    }
}
