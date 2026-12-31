//! ARP 邻居表与网段扫描。

use std::collections::{HashMap, HashSet};
use std::net::IpAddr;
use std::net::Ipv4Addr;
use std::sync::atomic::{AtomicU16, Ordering};
use std::sync::{Arc, LazyLock, Mutex};
use std::time::{Duration, Instant};

use futures::StreamExt;
use regex::Regex;
use serde_json::{Value, json};
use tokio_util::sync::CancellationToken;

use crate::core;
use crate::ping::PingModule;
use crate::state::Ctx;
use crate::util::{now_millis, platform, regex_is_match, run_command};

/// ARP 模块：读取系统邻居表。
#[derive(Clone)]
pub struct ArpModule;

impl ArpModule {
    /// 新建 ARP 模块。
    pub fn new(_ctx: Ctx) -> Self {
        Self
    }

    /// 读取原始 ARP 表文本。
    pub async fn get_table(&self) -> String {
        let arp = run_command("arp", &["-a".to_string()], Duration::from_millis(4000)).await;
        if arp.ok && !arp.output.trim().is_empty() {
            return arp.output;
        }
        if platform() == "linux" {
            let neigh = run_command(
                "ip",
                &["neigh".to_string(), "show".to_string()],
                Duration::from_millis(4000),
            )
            .await;
            if neigh.ok && !neigh.output.trim().is_empty() {
                return neigh.output;
            }
        }
        if let Some(err) = arp.error {
            format!("Error: {err}")
        } else {
            arp.output
        }
    }

    /// 解析为结构化条目。
    pub async fn get_entries(&self) -> Vec<Value> {
        let raw = self.get_table().await;
        core::parse_arp_output(&raw)
    }
}

#[derive(Default)]
struct ScanState {
    in_progress: bool,
    run_id: u64,
    cancel: Option<CancellationToken>,
}

struct ArpSnapshot {
    map: HashMap<String, String>,
    updated_at: Instant,
    valid: bool,
}

impl Default for ArpSnapshot {
    fn default() -> Self {
        Self {
            map: HashMap::new(),
            updated_at: Instant::now(),
            valid: false,
        }
    }
}

/// 网段扫描模块。
#[derive(Clone)]
pub struct ScanModule {
    ctx: Ctx,
    state: Arc<Mutex<ScanState>>,
    snapshot: Arc<tokio::sync::Mutex<ArpSnapshot>>,
}

fn extract_mac(text: &str) -> Option<String> {
    static MAC_RE: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r"(?i)([0-9a-f]{1,2}[:-]){5}[0-9a-f]{1,2}").expect("MAC 正则有效")
    });
    let m = MAC_RE.find(text)?;
    let mac = m
        .as_str()
        .split([':', '-'])
        .map(|s| format!("{s:0>2}"))
        .collect::<Vec<_>>()
        .join(":")
        .to_ascii_uppercase();
    Some(mac)
}

impl ScanModule {
    /// 新建扫描模块。
    pub fn new(ctx: Ctx) -> Self {
        Self {
            ctx,
            state: Arc::new(Mutex::new(ScanState::default())),
            snapshot: Arc::new(tokio::sync::Mutex::new(ArpSnapshot::default())),
        }
    }

    async fn refresh_arp_snapshot(&self, force: bool) -> HashMap<String, String> {
        let mut snap = self.snapshot.lock().await;
        if !force && snap.valid && snap.updated_at.elapsed() < Duration::from_millis(400) {
            return snap.map.clone();
        }
        let mut raw = String::new();
        if platform() == "linux" {
            let neigh = run_command(
                "ip",
                &["neigh".to_string(), "show".to_string()],
                Duration::from_millis(1800),
            )
            .await;
            if !neigh.output.trim().is_empty() {
                raw = neigh.output;
            }
        }
        if raw.is_empty() {
            let arp = run_command("arp", &["-a".to_string()], Duration::from_millis(1800)).await;
            if !arp.output.trim().is_empty() {
                raw = arp.output;
            }
        }
        let mut map = HashMap::new();
        for entry in core::parse_arp_output(&raw) {
            if let (Some(ip), Some(mac)) = (
                entry.get("ip").and_then(Value::as_str),
                entry.get("mac").and_then(Value::as_str),
            ) {
                map.insert(ip.to_string(), mac.to_string());
            }
        }
        snap.map = map.clone();
        snap.updated_at = Instant::now();
        snap.valid = true;
        map
    }

    async fn resolve_mac(&self, target_ip: &str) -> String {
        let snap = self.refresh_arp_snapshot(false).await;
        if let Some(mac) = snap.get(target_ip) {
            return mac.clone();
        }
        if platform() == "linux" {
            let neigh = run_command(
                "ip",
                &[
                    "neigh".to_string(),
                    "show".to_string(),
                    target_ip.to_string(),
                ],
                Duration::from_millis(1200),
            )
            .await;
            if let Some(mac) = extract_mac(&neigh.output) {
                self.snapshot
                    .lock()
                    .await
                    .map
                    .insert(target_ip.to_string(), mac.clone());
                return mac;
            }
        }
        let arp = run_command(
            "arp",
            &["-a".to_string(), target_ip.to_string()],
            Duration::from_millis(1200),
        )
        .await;
        if let Some(mac) = extract_mac(&arp.output) {
            self.snapshot
                .lock()
                .await
                .map
                .insert(target_ip.to_string(), mac.clone());
            return mac;
        }
        "Unknown".to_string()
    }

    async fn reverse_lookup(
        resolver: Option<&hickory_resolver::TokioAsyncResolver>,
        ip: &str,
    ) -> String {
        let Some(resolver) = resolver else {
            return String::new();
        };
        let Ok(addr) = ip.parse::<std::net::IpAddr>() else {
            return String::new();
        };
        match tokio::time::timeout(Duration::from_millis(350), resolver.reverse_lookup(addr)).await
        {
            Ok(Ok(lookup)) => lookup
                .iter()
                .next()
                .map(|n| n.to_string().trim_end_matches('.').to_string())
                .unwrap_or_default(),
            _ => String::new(),
        }
    }

    fn stop_with(&self, silent: bool) {
        let (was, rid, cancel) = {
            let mut s = self.state.lock().unwrap_or_else(|e| e.into_inner());
            let was = s.in_progress;
            let rid = s.run_id;
            s.in_progress = false;
            s.run_id += 1;
            (was, rid, s.cancel.take())
        };
        if let Some(c) = cancel {
            c.cancel();
        }
        if was && !silent {
            self.ctx.emit(
                "scan-status",
                json!({ "runId": rid, "status": "stopped", "message": "扫描已停止", "percent": 0 }),
            );
        }
    }

    /// 停止扫描。
    pub fn stop(&self) {
        self.stop_with(false);
    }

    /// 启动扫描。
    pub fn start(&self, config: &Value) {
        {
            let s = self.state.lock().unwrap_or_else(|e| e.into_inner());
            if s.in_progress {
                return;
            }
        }
        let ip = config
            .get("ip")
            .and_then(Value::as_str)
            .unwrap_or("")
            .trim()
            .to_string();
        if !core::is_valid_ipv4(&ip) {
            let rid = self.state.lock().unwrap_or_else(|e| e.into_inner()).run_id;
            self.ctx.emit(
                "scan-status",
                json!({ "runId": rid, "status": "failed", "error": "无效的 IP 地址", "message": "扫描出错: 无效的 IP 地址" }),
            );
            return;
        }
        let timeout_ms = core::clamp_int(config.get("timeout"), 50, 10000, 500);
        let netmask = config
            .get("netmask")
            .and_then(Value::as_str)
            .map(str::to_string);
        let range = match core::describe_scan_range(&ip, netmask.as_deref()) {
            Ok(r) => r,
            Err(e) => {
                let rid = self.state.lock().unwrap_or_else(|e| e.into_inner()).run_id;
                self.ctx.emit(
                    "scan-status",
                    json!({ "runId": rid, "status": "failed", "error": e, "message": format!("扫描出错: {e}") }),
                );
                return;
            }
        };
        let scan_cidr = range.scan_cidr.clone();
        let (guard, cancel) = self.ctx.tasks().register("scan", &scan_cidr);
        let current_run_id = {
            let mut s = self.state.lock().unwrap_or_else(|e| e.into_inner());
            s.in_progress = true;
            s.run_id += 1;
            s.cancel = Some(cancel.clone());
            s.run_id
        };
        let range_json = range.to_json(&ip);
        let total = range.ips.len();
        let clamp_note = if range.clamped {
            format!("（原始 {} 已收敛至当前 /24）", range.cidr)
        } else {
            String::new()
        };
        self.ctx.emit(
            "scan-status",
            json!({
                "runId": current_run_id, "status": "scanning",
                "message": format!("开始扫描 {} 共 {total} 个地址 ({} – {}){clamp_note}", range.scan_cidr, range.first_ip, range.last_ip),
                "total": total, "current": 0, "found": 0, "percent": 0,
                "range": range_json,
            }),
        );
        let module = self.clone();
        let token = cancel.clone();
        let first_ip = range.first_ip.clone();
        let last_ip = range.last_ip.clone();
        let ips = range.ips.clone();
        tauri::async_runtime::spawn(async move {
            let _guard = guard;
            let shared_resolver = hickory_resolver::TokioAsyncResolver::tokio_from_system_conf()
                .ok()
                .map(Arc::new);
            let native_client = surge_ping::Client::new(&PingModule::surge_config_for(IpAddr::V4(
                std::net::Ipv4Addr::UNSPECIFIED,
            )))
            .ok();
            let native_ident = (uuid::Uuid::new_v4().as_u128() & 0xFFFF) as u16;
            let seq_counter = Arc::new(AtomicU16::new(0));
            let scanned = Arc::new(Mutex::new(0usize));
            let found = Arc::new(Mutex::new(0usize));
            let last_emit = Arc::new(Mutex::new(0i64));
            let results = futures::stream::iter(ips.into_iter().map(|target_ip| {
                let module = module.clone();
                let token = token.clone();
                let scanned = scanned.clone();
                let found = found.clone();
                let last_emit = last_emit.clone();
                let range_json = range_json.clone();
                let scan_cidr = scan_cidr.clone();
                let first_ip = first_ip.clone();
                let last_ip = last_ip.clone();
                let resolver = shared_resolver.clone();
                let native_client = native_client.clone();
                let seq_counter = seq_counter.clone();
                async move {
                    if token.is_cancelled() {
                        return;
                    }
                    // 优先使用原生 ICMP（共享客户端），无权限时回退系统 ping。
                    let mut native_ok: Option<(bool, Option<f64>)> = None;
                    if let Some(client) = &native_client
                        && let Ok(ip) = target_ip.parse::<IpAddr>()
                    {
                        let seq = seq_counter.fetch_add(1, Ordering::Relaxed);
                        let res = tokio::select! {
                            _ = token.cancelled() => return,
                            r = PingModule::native_probe(
                                client,
                                ip,
                                &target_ip,
                                32,
                                timeout_ms.max(50) as u64,
                                seq,
                                native_ident,
                                Some(&token),
                            ) => r,
                        };
                        if token.is_cancelled() {
                            return;
                        }
                        let ok = res.get("ok").and_then(Value::as_bool).unwrap_or(false);
                        native_ok = Some((ok, res.get("rtt").and_then(Value::as_f64)));
                    }
                    let system_res = if native_ok.is_none() {
                        let Ok(args) = core::scan_ping_args(&target_ip, Some(&json!(timeout_ms)), platform()) else {
                            return;
                        };
                        let res = tokio::select! {
                            _ = token.cancelled() => return,
                            r = run_command("ping", &args, Duration::from_millis((timeout_ms + 1000) as u64)) => r,
                        };
                        Some(res)
                    } else {
                        None
                    };
                    if token.is_cancelled() {
                        return;
                    }
                    let current = {
                        let mut c = scanned.lock().unwrap_or_else(|e| e.into_inner());
                        *c += 1;
                        *c
                    };
                    let now = now_millis();
                    let should_emit = {
                        let mut last = last_emit.lock().unwrap_or_else(|e| e.into_inner());
                        if now - *last >= 100 || current == total {
                            *last = now;
                            true
                        } else {
                            false
                        }
                    };
                    if should_emit {
                        let f = *found.lock().unwrap_or_else(|e| e.into_inner());
                        let percent = ((current as f64 / total as f64) * 100.0).round() as i64;
                        module.ctx.emit(
                            "scan-status",
                            json!({
                                "runId": current_run_id, "status": "scanning",
                                "message": format!("扫描 {scan_cidr} ({first_ip} – {last_ip}) · {percent}% ({current}/{total})"),
                                "total": total, "current": current, "found": f, "percent": percent,
                                "range": range_json,
                            }),
                        );
                    }
                    let (is_found, rtt_val, sub) = match native_ok {
                        Some((ok, rtt)) => (ok, rtt, false),
                        None => match &system_res {
                            Some(res) => {
                                let found = regex_is_match("(?i)ttl=", &res.output);
                                let rtt = core::parse_ping_rtt(&res.output);
                                (
                                    found,
                                    rtt.get("rtt").and_then(Value::as_f64),
                                    rtt.get("subMs").and_then(Value::as_bool).unwrap_or(false),
                                )
                            }
                            None => (false, None, false),
                        },
                    };
                    if is_found {
                        {
                            let mut f = found.lock().unwrap_or_else(|e| e.into_inner());
                            *f += 1;
                        }
                        let time_label = match rtt_val {
                            Some(v) => {
                                let num = if v < 1.0 { format!("{v:.2}") } else { format!("{v:.1}") };
                                format!("{}{num} ms", if sub { "<" } else { "" })
                            }
                            None => format!("<{timeout_ms} ms"),
                        };
                        let (mac, hostname) = tokio::join!(
                            module.resolve_mac(&target_ip),
                            Self::reverse_lookup(resolver.as_deref(), &target_ip)
                        );
                        if token.is_cancelled() {
                            return;
                        }
                        module.ctx.emit(
                            "scan-device-found",
                            json!({
                                "runId": current_run_id,
                                "ip": target_ip,
                                "hostname": hostname,
                                "mac": mac,
                                "vendor": core::lookup_vendor(&mac),
                                "time": time_label,
                                "rttMs": rtt_val,
                            }),
                        );
                    }
                }
            }))
            .buffer_unordered(24)
            .collect::<Vec<_>>();
            results.await;
            if !token.is_cancelled() {
                let f = *found.lock().unwrap_or_else(|e| e.into_inner());
                module.ctx.emit(
                    "scan-status",
                    json!({
                        "runId": current_run_id, "status": "completed",
                        "message": format!("扫描完成 - 发现 {f} 台设备"),
                        "total": total, "current": total, "found": f, "percent": 100,
                    }),
                );
            }
            let mut s = module.state.lock().unwrap_or_else(|e| e.into_inner());
            if s.run_id == current_run_id {
                s.in_progress = false;
                s.cancel = None;
            }
        });
    }

    /// 清理扫描任务。
    pub fn cleanup(&self) {
        self.stop_with(true);
    }
}

/// 判断字符串是否为合法 IPv4（供命令层复用）。
pub fn parse_ipv4(value: &str) -> Option<Ipv4Addr> {
    value.parse().ok()
}

/// 去重保留顺序工具。
pub fn dedup_preserve(items: Vec<String>) -> Vec<String> {
    let mut seen = HashSet::new();
    items
        .into_iter()
        .filter(|x| seen.insert(x.clone()))
        .collect()
}
