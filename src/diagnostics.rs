//! 网络诊断：TCP 端口探测、DNS 查询、路由追踪、一键分层诊断、HTTP/HTTPS 调试与 WoL。

use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use bytes::Bytes;
use futures::StreamExt;
use http_body_util::{BodyExt, Full};
use hyper_util::rt::TokioIo;
use serde_json::{Value, json};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio_util::sync::CancellationToken;

use crate::core;
use crate::ping::PingModule;
use crate::state::Ctx;
use crate::system::SystemModule;
use crate::util::{
    ByteLineReader, new_command, next_byte_line, platform, regex_is_match, run_command,
};

#[derive(Default)]
struct PortState {
    running: bool,
    run_id: u64,
    cancel: Option<CancellationToken>,
}

#[derive(Default)]
struct TraceState {
    running: bool,
    run_id: u64,
    cancel: Option<CancellationToken>,
}

#[derive(Default)]
struct ActiveCancels {
    seq: u64,
    tokens: HashMap<u64, CancellationToken>,
}

impl ActiveCancels {
    fn insert(&mut self, token: CancellationToken) -> u64 {
        self.seq += 1;
        let id = self.seq;
        self.tokens.insert(id, token);
        id
    }

    fn remove(&mut self, id: u64) {
        self.tokens.remove(&id);
    }

    fn cancel_all(&mut self) {
        for (_, tok) in self.tokens.drain() {
            tok.cancel();
        }
    }
}

/// 诊断模块。
#[derive(Clone)]
pub struct DiagnosticsModule {
    ctx: Ctx,
    port: Arc<Mutex<PortState>>,
    trace: Arc<Mutex<TraceState>>,
    http_cancels: Arc<Mutex<ActiveCancels>>,
    layered_cancels: Arc<Mutex<ActiveCancels>>,
    ping: PingModule,
    system: SystemModule,
}

fn now_ms() -> i64 {
    chrono::Utc::now().timestamp_millis()
}

fn round1_ms(d: Duration) -> f64 {
    ((d.as_secs_f64() * 1000.0) * 10.0).round() / 10.0
}

fn parse_custom_headers(raw: Option<&Value>) -> serde_json::Map<String, Value> {
    let mut out = serde_json::Map::new();
    let Some(raw) = raw else {
        return out;
    };
    match raw {
        Value::Object(map) => {
            for (k, v) in map {
                let key = k.trim().to_string();
                let val = match v {
                    Value::String(s) => s.clone(),
                    Value::Null => String::new(),
                    other => other.to_string(),
                };
                if !key.is_empty() && !key.contains(['\r', '\n']) && !val.contains(['\r', '\n']) {
                    out.insert(key, Value::String(val));
                }
            }
        }
        Value::String(text) => {
            let trimmed = text.trim();
            if trimmed.is_empty() {
                return out;
            }
            if trimmed.starts_with('{')
                && let Ok(parsed) = serde_json::from_str::<Value>(trimmed)
            {
                return parse_custom_headers(Some(&parsed));
            }
            for line in trimmed.lines() {
                if let Some((k, v)) = line.split_once(':') {
                    let key = k.trim().to_string();
                    if !key.is_empty() && !key.contains(['\r', '\n']) {
                        out.insert(key, Value::String(v.trim().to_string()));
                    }
                }
            }
        }
        _ => {}
    }
    out
}

fn trim_dns_dot(name: &str) -> String {
    name.trim_end_matches('.').to_string()
}

fn collect_records(
    lookup: &hickory_resolver::lookup::Lookup,
    records: &mut Vec<Value>,
    mx_list: &mut Vec<(u16, String)>,
) {
    use hickory_resolver::proto::rr::RData;
    for rec in lookup.record_iter() {
        let Some(data) = rec.data() else { continue };
        let ttl = rec.ttl();
        match data {
            RData::A(a) => {
                records.push(json!({ "type": "A", "value": a.0.to_string(), "ttl": ttl }))
            }
            RData::AAAA(a) => {
                records.push(json!({ "type": "AAAA", "value": a.0.to_string(), "ttl": ttl }))
            }
            RData::CNAME(c) => {
                records.push(json!({ "type": "CNAME", "value": trim_dns_dot(&c.0.to_string()) }))
            }
            RData::NS(n) => {
                records.push(json!({ "type": "NS", "value": trim_dns_dot(&n.0.to_string()) }))
            }
            RData::PTR(p) => {
                records.push(json!({ "type": "PTR", "value": trim_dns_dot(&p.0.to_string()) }))
            }
            RData::TXT(t) => {
                let text = t
                    .txt_data()
                    .iter()
                    .map(|b| String::from_utf8_lossy(b).into_owned())
                    .collect::<Vec<_>>()
                    .join("");
                records.push(json!({ "type": "TXT", "value": text }));
            }
            RData::MX(mx) => {
                mx_list.push((mx.preference(), trim_dns_dot(&mx.exchange().to_string())))
            }
            _ => {}
        }
    }
}

enum ProbeErr {
    Cancelled,
    Message(String),
}

impl DiagnosticsModule {
    /// 新建诊断模块。
    pub fn new(ctx: Ctx, ping: PingModule, system: SystemModule) -> Self {
        Self {
            ctx,
            port: Arc::new(Mutex::new(PortState::default())),
            trace: Arc::new(Mutex::new(TraceState::default())),
            http_cancels: Arc::new(Mutex::new(ActiveCancels::default())),
            layered_cancels: Arc::new(Mutex::new(ActiveCancels::default())),
            ping,
            system,
        }
    }

    /// 单次 TCP 端口探测（支持取消令牌）。
    pub async fn probe_tcp_port_once(
        &self,
        host: &str,
        port: i64,
        timeout_ms: u64,
        cancel: Option<&CancellationToken>,
    ) -> Value {
        if cancel.is_some_and(CancellationToken::is_cancelled) {
            return json!({
                "port": port, "service": core::lookup_port_service(port),
                "status": "cancelled", "latencyMs": Value::Null,
            });
        }
        let clean_host = host.trim();
        if !core::is_valid_target(clean_host) {
            return json!({
                "port": port, "service": core::lookup_port_service(port),
                "status": "invalid_target", "errorCode": "EINVAL",
                "error": "无效的目标地址", "latencyMs": Value::Null,
            });
        }
        let start = Instant::now();
        let connect_fut = tokio::time::timeout(
            Duration::from_millis(timeout_ms),
            tokio::net::TcpStream::connect((clean_host, port as u16)),
        );
        let result = match cancel {
            Some(tok) => tokio::select! {
                _ = tok.cancelled() => {
                    return json!({
                        "port": port, "service": core::lookup_port_service(port),
                        "status": "cancelled", "latencyMs": Value::Null,
                    });
                }
                r = connect_fut => r,
            },
            None => connect_fut.await,
        };
        match result {
            Ok(Ok(_)) => json!({
                "port": port, "service": core::lookup_port_service(port),
                "status": "open",
                "latencyMs": round1_ms(start.elapsed()),
            }),
            Ok(Err(e)) => {
                let (status, code) = classify_connect_error(&e);
                json!({
                    "port": port, "service": core::lookup_port_service(port),
                    "status": status, "errorCode": code,
                    "error": e.to_string(), "latencyMs": Value::Null,
                })
            }
            Err(_) => json!({
                "port": port, "service": core::lookup_port_service(port),
                "status": "timeout", "errorCode": "ETIMEDOUT", "latencyMs": Value::Null,
            }),
        }
    }

    fn stop_port_scan_with(&self, silent: bool) {
        let (was, rid, cancel) = {
            let mut s = self.port.lock().unwrap_or_else(|e| e.into_inner());
            let was = s.running;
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
                "diag:port-status",
                json!({ "runId": rid, "status": "stopped", "message": "端口探测已停止" }),
            );
        }
    }

    /// 停止端口扫描。
    pub fn stop_port_scan(&self) {
        self.stop_port_scan_with(false);
    }

    /// 启动端口扫描。
    pub fn start_port_scan(&self, config: &Value) {
        self.stop_port_scan_with(true);
        let target = config
            .get("target")
            .and_then(Value::as_str)
            .unwrap_or("")
            .trim()
            .to_string();
        if !core::is_valid_target(&target) {
            let rid = self.port.lock().unwrap_or_else(|e| e.into_inner()).run_id;
            self.ctx.emit(
                "diag:port-status",
                json!({ "runId": rid, "status": "failed", "message": "无效的目标地址" }),
            );
            return;
        }
        let ports = match core::parse_port_spec(config.get("ports").unwrap_or(&Value::Null), 1024) {
            Ok(p) => p,
            Err(e) => {
                let rid = self.port.lock().unwrap_or_else(|e| e.into_inner()).run_id;
                self.ctx.emit(
                    "diag:port-status",
                    json!({ "runId": rid, "status": "failed", "message": e }),
                );
                return;
            }
        };
        let timeout_ms = core::clamp_int(config.get("timeout"), 100, 10000, 1200) as u64;
        let (guard, cancel) = self.ctx.tasks().register("port-scan", &target);
        let run_id = {
            let mut s = self.port.lock().unwrap_or_else(|e| e.into_inner());
            s.running = true;
            s.run_id += 1;
            s.cancel = Some(cancel.clone());
            s.run_id
        };
        let total = ports.len();
        let module = self.clone();
        let token = cancel.clone();
        self.ctx.emit(
            "diag:port-status",
            json!({
                "runId": run_id, "status": "scanning", "total": total,
                "completed": 0, "openCount": 0, "percent": 0,
                "message": format!("开始探测 {target} 的 {total} 个 TCP 端口..."),
            }),
        );
        tauri::async_runtime::spawn(async move {
            let _guard = guard;
            let completed = Arc::new(Mutex::new(0usize));
            let open_count = Arc::new(Mutex::new(0usize));
            let last_emit = Arc::new(Mutex::new(0i64));
            let stream = futures::stream::iter(ports.into_iter().map(|p| {
                let module = module.clone();
                let token = token.clone();
                let target = target.clone();
                let completed = completed.clone();
                let open_count = open_count.clone();
                let last_emit = last_emit.clone();
                async move {
                    if token.is_cancelled() {
                        return;
                    }
                    let res = module
                        .probe_tcp_port_once(&target, i64::from(p), timeout_ms, Some(&token))
                        .await;
                    if token.is_cancelled() {
                        return;
                    }
                    let done = {
                        let mut c = completed.lock().unwrap_or_else(|e| e.into_inner());
                        *c += 1;
                        *c
                    };
                    if res.get("status").and_then(Value::as_str) == Some("open") {
                        *open_count.lock().unwrap_or_else(|e| e.into_inner()) += 1;
                    }
                    let mut payload = res;
                    payload["runId"] = json!(run_id);
                    module.ctx.emit("diag:port-result", payload);
                    let now = now_ms();
                    let should = {
                        let mut last = last_emit.lock().unwrap_or_else(|e| e.into_inner());
                        if now - *last >= 80 || done == total {
                            *last = now;
                            true
                        } else {
                            false
                        }
                    };
                    if should {
                        let opens = *open_count.lock().unwrap_or_else(|e| e.into_inner());
                        let percent = ((done as f64 / total as f64) * 100.0).round() as i64;
                        module.ctx.emit(
                            "diag:port-status",
                            json!({
                                "runId": run_id, "status": "scanning", "total": total,
                                "completed": done, "openCount": opens, "percent": percent,
                                "message": format!("正在探测 {target} ({done}/{total}) · 开放 {opens} 个"),
                            }),
                        );
                    }
                }
            }))
            .buffer_unordered(32)
            .collect::<Vec<_>>();
            stream.await;
            if !token.is_cancelled() {
                let opens = *open_count.lock().unwrap_or_else(|e| e.into_inner());
                module.ctx.emit(
                    "diag:port-status",
                    json!({
                        "runId": run_id, "status": "completed", "total": total,
                        "completed": total, "openCount": opens, "percent": 100,
                        "message": format!("探测完成 · 共 {total} 个端口，发现 {opens} 个开放"),
                    }),
                );
            }
            let mut s = module.port.lock().unwrap_or_else(|e| e.into_inner());
            if s.run_id == run_id {
                s.running = false;
                s.cancel = None;
            }
        });
    }

    async fn query_record(
        resolver: &hickory_resolver::TokioAsyncResolver,
        host: &str,
        rtype: &str,
    ) -> (Vec<Value>, Option<String>) {
        use hickory_resolver::proto::rr::RecordType;
        let record_type = match rtype {
            "A" => RecordType::A,
            "AAAA" => RecordType::AAAA,
            "CNAME" => RecordType::CNAME,
            "MX" => RecordType::MX,
            "TXT" => RecordType::TXT,
            "NS" => RecordType::NS,
            "PTR" => RecordType::PTR,
            _ => return (Vec::new(), Some(format!("不支持的 DNS 记录类型: {rtype}"))),
        };
        let mut records: Vec<Value> = Vec::new();
        let mut mx_list: Vec<(u16, String)> = Vec::new();
        let result: Result<(), String> = if rtype == "PTR" {
            match host.parse::<IpAddr>() {
                Ok(ip) => match resolver.reverse_lookup(ip).await {
                    Ok(lookup) => {
                        collect_records(lookup.as_lookup(), &mut records, &mut mx_list);
                        Ok(())
                    }
                    Err(e) => Err(e.to_string()),
                },
                Err(_) => match resolver.lookup(host, record_type).await {
                    Ok(lookup) => {
                        collect_records(&lookup, &mut records, &mut mx_list);
                        Ok(())
                    }
                    Err(e) => Err(e.to_string()),
                },
            }
        } else {
            match resolver.lookup(host, record_type).await {
                Ok(lookup) => {
                    collect_records(&lookup, &mut records, &mut mx_list);
                    Ok(())
                }
                Err(e) => Err(e.to_string()),
            }
        };
        if let Err(e) = result {
            return (Vec::new(), Some(e));
        }
        mx_list.sort_by_key(|(pref, _)| *pref);
        for (pref, exchange) in mx_list {
            records.push(
                json!({ "type": "MX", "value": exchange, "extra": format!("优先级 {pref}") }),
            );
        }
        (records, None)
    }

    /// DNS 查询（`ALL` 模式下并发查询多记录类型，支持取消）。
    pub async fn dns_lookup(&self, config: &Value, cancel: Option<&CancellationToken>) -> Value {
        if cancel.is_some_and(CancellationToken::is_cancelled) {
            return json!({ "ok": false, "cancelled": true, "error": "DNS 查询已取消", "records": [] });
        }
        let host = config
            .get("host")
            .and_then(Value::as_str)
            .unwrap_or("")
            .trim()
            .to_string();
        let record_type = config
            .get("type")
            .and_then(Value::as_str)
            .unwrap_or("ALL")
            .to_ascii_uppercase();
        let server = config
            .get("server")
            .and_then(Value::as_str)
            .unwrap_or("system")
            .to_string();
        if !core::is_valid_target(&host) {
            return json!({ "ok": false, "error": "无效的域名或 IP 地址", "records": [] });
        }
        if !core::is_valid_dns_record_type(&record_type) {
            return json!({ "ok": false, "error": format!("不支持的 DNS 记录类型: {record_type}"), "records": [] });
        }
        use hickory_resolver::TokioAsyncResolver;
        use hickory_resolver::config::{NameServerConfigGroup, ResolverConfig, ResolverOpts};
        let mut used_server = "系统默认".to_string();
        let mut opts = ResolverOpts::default();
        opts.timeout = Duration::from_millis(4000);
        opts.attempts = 1;
        let resolver = if server != "system" && !server.is_empty() {
            if !core::is_valid_ipv4(&server) {
                return json!({ "ok": false, "error": "无效的自定义 DNS 服务器 IP", "records": [] });
            }
            let ip: IpAddr = server.parse().unwrap_or(IpAddr::from([127, 0, 0, 1]));
            let group = NameServerConfigGroup::from_ips_clear(&[ip], 53, true);
            let cfg = ResolverConfig::from_parts(None, vec![], group);
            used_server = server.clone();
            TokioAsyncResolver::tokio(cfg, opts)
        } else {
            match hickory_resolver::system_conf::read_system_conf() {
                Ok((sys_cfg, mut sys_opts)) => {
                    sys_opts.timeout = Duration::from_millis(4000);
                    sys_opts.attempts = 1;
                    TokioAsyncResolver::tokio(sys_cfg, sys_opts)
                }
                Err(_) => match TokioAsyncResolver::tokio_from_system_conf() {
                    Ok(r) => r,
                    Err(e) => {
                        return json!({ "ok": false, "error": format!("无法读取系统 DNS 配置: {e}"), "records": [] });
                    }
                },
            }
        };
        let start = Instant::now();
        let types: Vec<&str> = if record_type == "ALL" {
            if core::is_valid_ipv4(&host) {
                vec!["PTR"]
            } else {
                vec!["A", "AAAA", "CNAME", "MX", "NS", "TXT"]
            }
        } else {
            vec![record_type.as_str()]
        };
        let query_fut = futures::future::join_all(
            types
                .into_iter()
                .map(|t| Self::query_record(&resolver, &host, t)),
        );
        let results = match cancel {
            Some(tok) => tokio::select! {
                _ = tok.cancelled() => {
                    return json!({
                        "ok": false, "cancelled": true, "host": host, "type": record_type,
                        "server": used_server, "durationMs": round1_ms(start.elapsed()),
                        "records": [], "error": "DNS 查询已取消",
                    });
                }
                r = query_fut => r,
            },
            None => query_fut.await,
        };
        let duration_ms = round1_ms(start.elapsed());
        let mut all_records: Vec<Value> = Vec::new();
        let mut first_err: Option<String> = None;
        for (records, err) in results {
            all_records.extend(records);
            if first_err.is_none() && err.is_some() {
                first_err = err;
            }
        }
        if all_records.is_empty() && first_err.is_some() {
            return json!({
                "ok": false, "host": host, "type": record_type, "server": used_server,
                "durationMs": duration_ms, "records": [], "error": first_err,
            });
        }
        json!({
            "ok": true, "host": host, "type": record_type, "server": used_server,
            "durationMs": duration_ms, "records": all_records, "error": Value::Null,
        })
    }

    fn stop_traceroute_with(&self, silent: bool) {
        let (was, rid, cancel) = {
            let mut s = self.trace.lock().unwrap_or_else(|e| e.into_inner());
            let was = s.running;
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
                "diag:trace-status",
                json!({ "runId": rid, "status": "stopped", "message": "路由追踪已停止" }),
            );
        }
    }

    /// 停止路由追踪。
    pub fn stop_traceroute(&self) {
        self.stop_traceroute_with(false);
    }

    async fn detect_trace_tool(&self) -> Option<String> {
        if platform() == "windows" {
            return Some("tracert".to_string());
        }
        for tool in ["traceroute", "tracepath"] {
            let res = run_command("which", &[tool.to_string()], Duration::from_millis(1500)).await;
            if res.ok && !res.output.trim().is_empty() {
                return Some(tool.to_string());
            }
        }
        None
    }

    /// 启动路由追踪。
    pub async fn start_traceroute(&self, config: &Value) {
        self.stop_traceroute_with(true);
        let target = config
            .get("target")
            .and_then(Value::as_str)
            .unwrap_or("")
            .trim()
            .to_string();
        if !core::is_valid_target(&target) {
            let rid = self.trace.lock().unwrap_or_else(|e| e.into_inner()).run_id;
            self.ctx.emit(
                "diag:trace-status",
                json!({ "runId": rid, "status": "failed", "message": "无效的路由追踪目标地址" }),
            );
            return;
        }
        let Some(tool) = self.detect_trace_tool().await else {
            let rid = self.trace.lock().unwrap_or_else(|e| e.into_inner()).run_id;
            let hint = if platform() == "linux" {
                "系统未安装 traceroute 或 tracepath。请先安装：Debian/Ubuntu 运行 sudo apt install traceroute（或 iputils-tracepath）；Arch 运行 sudo pacman -S traceroute；RHEL/Fedora 运行 sudo dnf install traceroute"
            } else {
                "未找到 traceroute 命令，请检查系统 PATH"
            };
            self.ctx.emit(
                "diag:trace-status",
                json!({ "runId": rid, "status": "error", "missingTool": true, "message": hint }),
            );
            return;
        };
        let spec = match core::traceroute_args(&target, config.get("maxHops"), platform(), &tool) {
            Ok(s) => s,
            Err(e) => {
                let rid = self.trace.lock().unwrap_or_else(|e| e.into_inner()).run_id;
                self.ctx.emit(
                    "diag:trace-status",
                    json!({ "runId": rid, "status": "error", "message": e }),
                );
                return;
            }
        };
        let (guard, cancel) = self.ctx.tasks().register("traceroute", &target);
        let run_id = {
            let mut s = self.trace.lock().unwrap_or_else(|e| e.into_inner());
            s.running = true;
            s.run_id += 1;
            s.cancel = Some(cancel.clone());
            s.run_id
        };
        self.ctx.emit(
            "diag:trace-status",
            json!({ "runId": run_id, "status": "running", "message": format!("正在追踪到 {target} 的路由 ({})...", spec.0) }),
        );
        let module = self.clone();
        let token = cancel.clone();
        tauri::async_runtime::spawn(async move {
            let _guard = guard;
            let mut cmd = new_command(&spec.0);
            cmd.args(&spec.1);
            if platform() != "windows" {
                cmd.env("LC_ALL", "C");
            }
            let mut child = match cmd.spawn() {
                Ok(c) => c,
                Err(e) => {
                    let missing = e.kind() == std::io::ErrorKind::NotFound;
                    module.ctx.emit(
                        "diag:trace-status",
                        json!({
                            "runId": run_id, "status": "error", "missingTool": missing,
                            "message": format!("无法启动系统命令 {}: {e}", spec.0),
                        }),
                    );
                    module.finish_trace(run_id);
                    return;
                }
            };
            let mut stdout = child.stdout.take().map(|s| ByteLineReader::new(s, false));
            let mut stderr = child.stderr.take().map(|s| ByteLineReader::new(s, false));
            let mut out_done = stdout.is_none();
            let mut err_done = stderr.is_none();
            let mut hop_count = 0i64;
            let mut last_stderr = String::new();
            loop {
                if out_done && err_done {
                    break;
                }
                tokio::select! {
                    _ = token.cancelled() => {
                        let _ = child.kill().await;
                        break;
                    }
                    line = next_byte_line(&mut stdout), if !out_done => match line {
                        Ok(Some(line)) => {
                            if let Some(hop) = core::parse_traceroute_line(&line) {
                                hop_count += 1;
                                let mut payload = hop;
                                payload["runId"] = json!(run_id);
                                module.ctx.emit("diag:trace-hop", payload);
                            }
                        }
                        _ => out_done = true,
                    },
                    line = next_byte_line(&mut stderr), if !err_done => match line {
                        Ok(Some(line)) => {
                            let t = line.trim();
                            if !t.is_empty() {
                                last_stderr = t.to_string();
                            }
                        }
                        _ => err_done = true,
                    }
                }
            }
            let code = child.wait().await.ok().and_then(|s| s.code());
            if token.is_cancelled() {
                module.finish_trace(run_id);
                return;
            }
            if code != Some(0) && hop_count == 0 && !last_stderr.is_empty() {
                module.ctx.emit(
                    "diag:trace-status",
                    json!({ "runId": run_id, "status": "error", "code": code, "message": last_stderr }),
                );
            } else {
                let msg = if hop_count > 0 {
                    format!("追踪完成 · 共经过 {hop_count} 跳")
                } else {
                    format!("追踪结束 (退出码 {})", code.unwrap_or(-1))
                };
                module.ctx.emit(
                    "diag:trace-status",
                    json!({ "runId": run_id, "status": "completed", "code": code, "hopCount": hop_count, "message": msg }),
                );
            }
            module.finish_trace(run_id);
        });
    }

    fn finish_trace(&self, run_id: u64) {
        let mut s = self.trace.lock().unwrap_or_else(|e| e.into_inner());
        if s.run_id == run_id {
            s.running = false;
            s.cancel = None;
        }
    }

    /// 一键分层网络诊断（注册至全局任务表，可被「全部停止」或外部令牌即时取消）。
    pub async fn run_layered_diagnosis(
        &self,
        config: &Value,
        external_cancel: Option<CancellationToken>,
    ) -> Value {
        let target = config
            .get("target")
            .and_then(Value::as_str)
            .unwrap_or("example.com")
            .trim()
            .to_string();
        if !core::is_valid_target(&target) {
            return json!({ "ok": false, "status": "failed", "verdict": "FAIL", "error": "请输入有效的目标 IP 或域名", "steps": [] });
        }
        let check_port = core::json_i64(config.get("port")).filter(|p| core::is_valid_port(*p));
        let (guard, reg_token) = self.ctx.tasks().register("layered-diag", &target);
        let _guard = guard;
        let token = CancellationToken::new();
        let cancel_id = self
            .layered_cancels
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(token.clone());
        let forward_reg = {
            let t = token.clone();
            let r = reg_token.clone();
            tauri::async_runtime::spawn(async move {
                r.cancelled().await;
                t.cancel();
            })
        };
        let forward_ext = external_cancel.map(|ext| {
            let t = token.clone();
            tauri::async_runtime::spawn(async move {
                ext.cancelled().await;
                t.cancel();
            })
        });

        let result = self.run_layered_inner(&target, check_port, &token).await;

        forward_reg.abort();
        if let Some(h) = forward_ext {
            h.abort();
        }
        self.layered_cancels
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(cancel_id);
        result
    }

    async fn run_layered_inner(
        &self,
        target: &str,
        check_port: Option<i64>,
        token: &CancellationToken,
    ) -> Value {
        let mut steps: Vec<Value> = Vec::new();
        let mut broken: Option<String> = None;
        let mut resolved_ip = if core::is_valid_ipv4(target) {
            target.to_string()
        } else {
            String::new()
        };
        if token.is_cancelled() {
            return cancelled_payload(target, &resolved_ip, &steps);
        }
        // L1/L2: 本地非回环网卡与默认网关
        let ifaces = tokio::select! {
            _ = token.cancelled() => return cancelled_payload(target, &resolved_ip, &steps),
            r = self.system.get_interfaces() => r,
        };
        let route_info = tokio::select! {
            _ = token.cancelled() => return cancelled_payload(target, &resolved_ip, &steps),
            r = self.system.get_routing_table() => r,
        };
        let gw = route_info
            .get("defaultGateway")
            .cloned()
            .filter(|v| !v.is_null());
        let l1_ok = !ifaces.is_empty();
        let detail = if l1_ok {
            let first = &ifaces[0];
            let gw_text = gw
                .as_ref()
                .map(|g| {
                    format!(
                        "{} ({})",
                        g.get("gateway").and_then(Value::as_str).unwrap_or(""),
                        g.get("iface").and_then(Value::as_str).unwrap_or("-")
                    )
                })
                .unwrap_or_else(|| "未检测到".to_string());
            format!(
                "活跃网卡 {} 个 ({}: {}) · 默认网关 {gw_text}",
                ifaces.len(),
                first.get("name").and_then(Value::as_str).unwrap_or(""),
                first.get("ip").and_then(Value::as_str).unwrap_or("")
            )
        } else {
            "未检测到活跃的非回环 IPv4 网卡".to_string()
        };
        steps.push(json!({ "layer": "L1 / L2 本机网卡与路由", "passed": l1_ok, "detail": detail }));
        if !l1_ok && broken.is_none() {
            broken = Some("本机网络接口未就绪，请检查网线/Wi-Fi 连接".to_string());
        }
        if token.is_cancelled() {
            return cancelled_payload(target, &resolved_ip, &steps);
        }
        // L3: 默认网关
        if let Some(gw_val) = gw.clone() {
            let gateway = gw_val
                .get("gateway")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string();
            if !gateway.is_empty() {
                let gw_ping = self.ping.probe_once(&gateway, 32, 2000, Some(token)).await;
                if token.is_cancelled()
                    || gw_ping.get("status").and_then(Value::as_str) == Some("cancelled")
                {
                    return cancelled_payload(target, &resolved_ip, &steps);
                }
                let ok = gw_ping.get("ok").and_then(Value::as_bool).unwrap_or(false);
                let detail = if ok {
                    let rtt = gw_ping
                        .get("rtt")
                        .and_then(Value::as_f64)
                        .map(|v| format!("{v:.1}"))
                        .unwrap_or_else(|| "<1".to_string());
                    format!("网关 {gateway} 可达 · RTT {rtt} ms")
                } else {
                    format!(
                        "网关 {gateway} 无响应 ({})",
                        gw_ping
                            .get("error")
                            .and_then(Value::as_str)
                            .unwrap_or("超时")
                    )
                };
                steps.push(json!({ "layer": "L3 局域网默认网关", "passed": ok, "detail": detail }));
                if !ok && broken.is_none() {
                    broken = Some(format!(
                        "无法连通默认网关 {gateway}，故障位于局域网链路或路由器侧"
                    ));
                }
            } else {
                steps.push(
                    json!({ "layer": "L3 局域网默认网关", "passed": true, "detail": "网关未知" }),
                );
            }
        } else {
            steps.push(json!({
                "layer": "L3 局域网默认网关", "passed": false,
                "detail": "未发现默认 IPv4 网关（可能处于离线或纯内网模式）",
            }));
        }
        if token.is_cancelled() {
            return cancelled_payload(target, &resolved_ip, &steps);
        }
        // L7: DNS
        if resolved_ip.is_empty() {
            let dns_cfg = json!({ "host": target, "type": "A", "server": "system" });
            let dns_res = self.dns_lookup(&dns_cfg, Some(token)).await;
            if token.is_cancelled()
                || dns_res.get("cancelled").and_then(Value::as_bool) == Some(true)
            {
                return cancelled_payload(target, &resolved_ip, &steps);
            }
            let first_a = dns_res
                .get("records")
                .and_then(Value::as_array)
                .and_then(|a| a.first())
                .and_then(|r| r.get("value"))
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string();
            let ok =
                dns_res.get("ok").and_then(Value::as_bool).unwrap_or(false) && !first_a.is_empty();
            if ok {
                resolved_ip = first_a.clone();
            }
            let detail = if ok {
                format!(
                    "{target} → {first_a} ({} ms)",
                    dns_res
                        .get("durationMs")
                        .and_then(Value::as_f64)
                        .unwrap_or(0.0)
                )
            } else {
                format!(
                    "DNS 解析失败: {}",
                    dns_res
                        .get("error")
                        .and_then(Value::as_str)
                        .unwrap_or("无 A 记录")
                )
            };
            steps.push(json!({ "layer": "L7 DNS 域名解析", "passed": ok, "detail": detail }));
            if !ok && broken.is_none() {
                broken = Some(format!(
                    "DNS 解析 {target} 失败，请检查系统 DNS 配置或外网连通性"
                ));
            }
        } else {
            steps.push(json!({
                "layer": "L7 DNS 域名解析", "passed": true,
                "detail": format!("目标本身为 IPv4 ({target})，无需域名解析"),
            }));
        }
        if token.is_cancelled() {
            return cancelled_payload(target, &resolved_ip, &steps);
        }
        // L3: ICMP
        let ping_target = if resolved_ip.is_empty() {
            target.to_string()
        } else {
            resolved_ip.clone()
        };
        let icmp = self
            .ping
            .probe_once(&ping_target, 32, 2500, Some(token))
            .await;
        if token.is_cancelled() || icmp.get("status").and_then(Value::as_str) == Some("cancelled") {
            return cancelled_payload(target, &resolved_ip, &steps);
        }
        let icmp_ok = icmp.get("ok").and_then(Value::as_bool).unwrap_or(false);
        let icmp_detail = if icmp_ok {
            let rtt = icmp
                .get("rtt")
                .and_then(Value::as_f64)
                .map(|v| format!("{v:.1}"))
                .unwrap_or_else(|| "<1".to_string());
            format!("{ping_target} ICMP 回复正常 · RTT {rtt} ms")
        } else {
            format!(
                "{ping_target} ICMP 无响应 ({})",
                icmp.get("error")
                    .and_then(Value::as_str)
                    .unwrap_or("可能禁 Ping 或路由不通")
            )
        };
        steps
            .push(json!({ "layer": "L3 目标主机 ICMP", "passed": icmp_ok, "detail": icmp_detail }));
        if !icmp_ok && broken.is_none() && check_port.is_none() {
            broken = Some(format!(
                "目标 {ping_target} ICMP 不可达（可能被防火墙禁 Ping 或中间链路丢弃）"
            ));
        }
        if token.is_cancelled() {
            return cancelled_payload(target, &resolved_ip, &steps);
        }
        // L4: TCP 端口
        if let Some(port) = check_port {
            let tcp = self
                .probe_tcp_port_once(&ping_target, port, 2500, Some(token))
                .await;
            if token.is_cancelled()
                || tcp.get("status").and_then(Value::as_str) == Some("cancelled")
            {
                return cancelled_payload(target, &resolved_ip, &steps);
            }
            let tcp_ok = tcp.get("status").and_then(Value::as_str) == Some("open");
            let detail = if tcp_ok {
                format!(
                    "{ping_target}:{port} ({}) 握手成功 · {} ms",
                    tcp.get("service").and_then(Value::as_str).unwrap_or(""),
                    tcp.get("latencyMs").and_then(Value::as_f64).unwrap_or(0.0)
                )
            } else {
                format!(
                    "{ping_target}:{port} 未开放 ({})",
                    tcp.get("status")
                        .and_then(Value::as_str)
                        .unwrap_or("unknown")
                )
            };
            steps.push(json!({ "layer": format!("L4 目标 TCP 端口 ({port})"), "passed": tcp_ok, "detail": detail }));
            if !tcp_ok && broken.is_none() {
                broken = Some(format!(
                    "网络可达但目标端口 {ping_target}:{port} 不可连接 ({})，请检查目标服务或防火墙",
                    tcp.get("status")
                        .and_then(Value::as_str)
                        .unwrap_or("unknown")
                ));
            }
        }
        if token.is_cancelled() {
            return cancelled_payload(target, &resolved_ip, &steps);
        }
        let verdict = broken.clone().unwrap_or_else(|| {
            format!("全链路正常：本地网卡、网关、解析及目标 {target} 均连通正常")
        });
        json!({
            "ok": true, "cancelled": false, "status": "completed",
            "target": target, "resolvedIp": resolved_ip,
            "passed": broken.is_none(), "verdict": verdict, "steps": steps,
        })
    }

    /// HTTP/HTTPS 调试：精确分阶段耗时（DNS/TCP/TLS/TTFB/下载）、跨来源重定向脱敏、2 MiB 安全截断与可取消。
    pub async fn http_check(
        &self,
        config: &Value,
        external_cancel: Option<&CancellationToken>,
    ) -> Value {
        let mut normalized = config
            .get("url")
            .and_then(Value::as_str)
            .unwrap_or("")
            .trim()
            .to_string();
        if !normalized.is_empty() && !regex_is_match("(?i)^https?://", &normalized) {
            normalized = format!("https://{normalized}");
        }
        if !core::is_valid_http_url(&normalized) {
            return json!({ "ok": false, "error": "请输入有效的 HTTP 或 HTTPS 地址 (如 https://example.com)" });
        }
        let method = config
            .get("method")
            .and_then(Value::as_str)
            .unwrap_or("GET")
            .to_ascii_uppercase();
        let safe_method =
            if ["GET", "POST", "PUT", "DELETE", "PATCH", "HEAD"].contains(&method.as_str()) {
                method
            } else {
                "GET".to_string()
            };
        let timeout_ms = core::clamp_int(config.get("timeout"), 500, 30000, 8000) as u64;
        let follow_redirects = config
            .get("followRedirects")
            .and_then(Value::as_bool)
            .unwrap_or(true);
        let ignore_cert = config
            .get("ignoreCert")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let max_redirects = core::clamp_int(config.get("maxRedirects"), 1, 20, 5);
        let mut current_headers = parse_custom_headers(config.get("headers"));
        let mut current_url = normalized.clone();
        let mut current_method = safe_method;
        let mut current_body = config
            .get("body")
            .and_then(Value::as_str)
            .map(str::to_string);
        let mut redirects: Vec<Value> = Vec::new();
        let mut security_warnings: Vec<String> = Vec::new();

        let (guard, reg_token) = self.ctx.tasks().register("http", &normalized);
        let _guard = guard;
        let token = CancellationToken::new();
        let cancel_id = self
            .http_cancels
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(token.clone());
        let forward_reg = {
            let t = token.clone();
            let r = reg_token.clone();
            tauri::async_runtime::spawn(async move {
                r.cancelled().await;
                t.cancel();
            })
        };
        let forward_ext = external_cancel.cloned().map(|ext| {
            let t = token.clone();
            tauri::async_runtime::spawn(async move {
                ext.cancelled().await;
                t.cancel();
            })
        });

        let outcome = async {
            for hop in 0..=max_redirects {
                if token.is_cancelled() {
                    return json!({
                        "ok": false, "cancelled": true, "status": "cancelled",
                        "url": current_url, "redirects": redirects,
                        "securityWarnings": security_warnings, "error": "请求已取消",
                    });
                }
                let res = match self
                    .single_http_probe(
                        &current_url,
                        &current_method,
                        timeout_ms,
                        ignore_cert,
                        &current_headers,
                        current_body.as_deref(),
                        &token,
                    )
                    .await
                {
                    Ok(v) => v,
                    Err(ProbeErr::Cancelled) => {
                        return json!({
                            "ok": false, "cancelled": true, "status": "cancelled",
                            "url": current_url, "redirects": redirects,
                            "securityWarnings": security_warnings, "error": "请求已取消",
                        });
                    }
                    Err(ProbeErr::Message(e)) => {
                        return json!({
                            "ok": false, "cancelled": false, "url": current_url,
                            "redirects": redirects, "securityWarnings": security_warnings, "error": e,
                        });
                    }
                };
                let status_code = res.get("statusCode").and_then(Value::as_i64).unwrap_or(0);
                let location = res
                    .get("headers")
                    .and_then(|h| h.get("location"))
                    .and_then(Value::as_str)
                    .map(str::to_string);
                let is_redirect = follow_redirects
                    && [301, 302, 303, 307, 308].contains(&status_code)
                    && location.as_ref().is_some_and(|l| !l.is_empty());
                if is_redirect {
                    if hop >= max_redirects {
                        return json!({
                            "ok": false, "code": "REDIRECT_LIMIT", "status": "failed",
                            "statusCode": status_code, "url": current_url,
                            "redirects": redirects, "securityWarnings": security_warnings,
                            "error": format!("重定向次数超过上限 ({max_redirects} 次) [REDIRECT_LIMIT]"),
                        });
                    }
                    let location = location.unwrap_or_default();
                    let next_url =
                        match url::Url::parse(&current_url).and_then(|base| base.join(&location)) {
                            Ok(u) => u.to_string(),
                            Err(_) => {
                                return json!({
                                    "ok": false, "code": "INVALID_REDIRECT_URL", "status": "failed",
                                    "statusCode": status_code, "url": current_url,
                                    "redirects": redirects, "securityWarnings": security_warnings,
                                    "error": format!("重定向目标地址非法或不支持的协议: {location}"),
                                });
                            }
                        };
                    if !core::is_valid_http_url(&next_url) {
                        return json!({
                            "ok": false, "code": "INVALID_REDIRECT_URL", "status": "failed",
                            "statusCode": status_code, "url": current_url,
                            "redirects": redirects, "securityWarnings": security_warnings,
                            "error": format!("重定向目标地址非法或不支持的协议: {location}"),
                        });
                    }
                    let headers_val = Value::Object(current_headers.clone());
                    let hop_info = core::prepare_redirect_headers(
                        &headers_val,
                        &current_url,
                        &next_url,
                        status_code,
                        &current_method,
                    );
                    redirects.push(json!({
                        "from": current_url,
                        "statusCode": status_code,
                        "to": next_url,
                        "crossOrigin": hop_info.get("crossOrigin").cloned().unwrap_or(json!(false)),
                        "downgraded": hop_info.get("downgraded").cloned().unwrap_or(json!(false)),
                        "strippedHeaders": hop_info.get("strippedHeaders").cloned().unwrap_or(json!([])),
                    }));
                    if let Some(warnings) = hop_info.get("warnings").and_then(Value::as_array) {
                        for w in warnings {
                            if let Some(s) = w.as_str() {
                                security_warnings.push(s.to_string());
                            }
                        }
                    }
                    if let Some(new_headers) = hop_info.get("headers").and_then(Value::as_object) {
                        current_headers = new_headers.clone();
                    }
                    if let Some(m) = hop_info.get("method").and_then(Value::as_str) {
                        current_method = m.to_string();
                    }
                    if hop_info
                        .get("dropBody")
                        .and_then(Value::as_bool)
                        .unwrap_or(false)
                    {
                        current_body = None;
                    }
                    current_url = next_url;
                    continue;
                }
                let mut out = res;
                out["ok"] = json!(true);
                out["redirects"] = json!(redirects);
                out["securityWarnings"] = json!(security_warnings);
                return out;
            }
            json!({
                "ok": false, "code": "REDIRECT_LIMIT", "status": "failed",
                "url": current_url, "redirects": redirects, "securityWarnings": security_warnings,
                "error": format!("重定向次数超过上限 ({max_redirects} 次) [REDIRECT_LIMIT]"),
            })
        }
        .await;

        forward_reg.abort();
        if let Some(h) = forward_ext {
            h.abort();
        }
        self.http_cancels
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(cancel_id);
        outcome
    }

    #[allow(clippy::too_many_arguments)]
    async fn single_http_probe(
        &self,
        raw_url: &str,
        method: &str,
        timeout_ms: u64,
        ignore_cert: bool,
        headers: &serde_json::Map<String, Value>,
        body: Option<&str>,
        token: &CancellationToken,
    ) -> Result<Value, ProbeErr> {
        let parsed_url = url::Url::parse(raw_url).map_err(|e| ProbeErr::Message(e.to_string()))?;
        let is_https = parsed_url.scheme() == "https";
        let host_raw = parsed_url
            .host_str()
            .ok_or_else(|| ProbeErr::Message("缺少目标主机名".to_string()))?;
        let host_clean = host_raw.trim_matches(['[', ']']);
        let port = parsed_url
            .port_or_known_default()
            .unwrap_or(if is_https { 443 } else { 80 });
        let path_and_query = match parsed_url.query() {
            Some(q) => format!("{}?{q}", parsed_url.path()),
            None => parsed_url.path().to_string(),
        };
        let host_header = if parsed_url.port().is_some() {
            format!("{host_raw}:{port}")
        } else {
            host_raw.to_string()
        };

        let deadline = Instant::now() + Duration::from_millis(timeout_ms);
        let remaining = || -> Result<Duration, ProbeErr> {
            let now = Instant::now();
            if now >= deadline {
                Err(ProbeErr::Message(format!("请求超时 ({timeout_ms} ms)")))
            } else {
                Ok(deadline - now)
            }
        };

        // 1. DNS 解析（精确测量 dnsMs）
        let t_start = Instant::now();
        let addr: SocketAddr = if let Ok(ip) = host_clean.parse::<IpAddr>() {
            SocketAddr::new(ip, port)
        } else {
            let rem = remaining()?;
            let lookup = tokio::select! {
                _ = token.cancelled() => return Err(ProbeErr::Cancelled),
                r = tokio::time::timeout(rem, tokio::net::lookup_host((host_clean, port))) => r,
            };
            match lookup {
                Ok(Ok(mut addrs)) => addrs
                    .next()
                    .ok_or_else(|| ProbeErr::Message(format!("DNS 未解析到地址: {host_clean}")))?,
                Ok(Err(e)) => return Err(ProbeErr::Message(format!("DNS 解析失败: {e}"))),
                Err(_) => return Err(ProbeErr::Message(format!("请求超时 ({timeout_ms} ms)"))),
            }
        };
        let t_dns_end = Instant::now();

        // 2. TCP 连接（精确测量 tcpMs）
        let tcp = {
            let rem = remaining()?;
            let conn = tokio::select! {
                _ = token.cancelled() => return Err(ProbeErr::Cancelled),
                r = tokio::time::timeout(rem, tokio::net::TcpStream::connect(addr)) => r,
            };
            match conn {
                Ok(Ok(s)) => s,
                Ok(Err(e)) => return Err(ProbeErr::Message(format!("TCP 连接失败: {e}"))),
                Err(_) => return Err(ProbeErr::Message(format!("请求超时 ({timeout_ms} ms)"))),
            }
        };
        let remote_address = addr.ip().to_string();
        let t_tcp_end = Instant::now();

        // 3. 构造 HTTP 请求
        let req_method = http::Method::from_bytes(method.as_bytes())
            .map_err(|e| ProbeErr::Message(e.to_string()))?;
        let mut req_builder = http::Request::builder()
            .method(req_method)
            .uri(&path_and_query);
        let mut has_host = false;
        let mut has_ua = false;
        let mut has_accept = false;
        let mut has_encoding = false;
        let mut has_connection = false;
        let mut has_content_len = false;
        for (k, v) in headers {
            let val = v.as_str().unwrap_or("");
            let lower = k.to_ascii_lowercase();
            match lower.as_str() {
                "host" => has_host = true,
                "user-agent" => has_ua = true,
                "accept" => has_accept = true,
                "accept-encoding" => has_encoding = true,
                "connection" => has_connection = true,
                "content-length" => has_content_len = true,
                _ => {}
            }
            req_builder = req_builder.header(k.as_str(), val);
        }
        if !has_host {
            req_builder = req_builder.header("Host", &host_header);
        }
        if !has_ua {
            req_builder = req_builder.header("User-Agent", "NetTestTool-Pro/1.7");
        }
        if !has_accept {
            req_builder = req_builder.header("Accept", "*/*");
        }
        if !has_encoding {
            req_builder = req_builder.header("Accept-Encoding", "identity");
        }
        if !has_connection {
            req_builder = req_builder.header("Connection", "close");
        }
        let body_bytes = if let Some(b) = body
            && method != "GET"
            && method != "HEAD"
        {
            if !has_content_len {
                req_builder = req_builder.header("Content-Length", b.len().to_string());
            }
            Bytes::from(b.as_bytes().to_vec())
        } else {
            Bytes::new()
        };
        let req = req_builder
            .body(Full::new(body_bytes))
            .map_err(|e| ProbeErr::Message(e.to_string()))?;

        // 4. TLS 握手（如为 HTTPS，精确测量 tlsMs）+ HTTP 收发（精确测量 ttfbMs / downloadMs）
        let (t_tls_end, peer_der, mut response_data) = if is_https {
            let mut tls_builder = native_tls::TlsConnector::builder();
            if ignore_cert {
                tls_builder.danger_accept_invalid_certs(true);
                tls_builder.danger_accept_invalid_hostnames(true);
            }
            let native = tls_builder
                .build()
                .map_err(|e| ProbeErr::Message(format!("TLS 初始化失败: {e}")))?;
            let connector = tokio_native_tls::TlsConnector::from(native);
            let rem = remaining()?;
            let tls_stream = match tokio::select! {
                _ = token.cancelled() => return Err(ProbeErr::Cancelled),
                r = tokio::time::timeout(rem, connector.connect(host_clean, tcp)) => r,
            } {
                Ok(Ok(s)) => s,
                Ok(Err(e)) => return Err(ProbeErr::Message(format!("TLS 握手失败: {e}"))),
                Err(_) => return Err(ProbeErr::Message(format!("请求超时 ({timeout_ms} ms)"))),
            };
            let t_tls = Instant::now();
            let peer_der = tls_stream
                .get_ref()
                .peer_certificate()
                .ok()
                .flatten()
                .and_then(|c| c.to_der().ok());
            let data = execute_http1(tls_stream, req, deadline, timeout_ms, token).await?;
            (t_tls, peer_der, data)
        } else {
            let data = execute_http1(tcp, req, deadline, timeout_ms, token).await?;
            (t_tcp_end, None, data)
        };

        let dns_ms = round1_ms(t_dns_end.saturating_duration_since(t_start));
        let tcp_ms = round1_ms(t_tcp_end.saturating_duration_since(t_dns_end));
        let tls_ms = if is_https {
            round1_ms(t_tls_end.saturating_duration_since(t_tcp_end))
        } else {
            0.0
        };
        let ttfb_ms = round1_ms(
            response_data
                .first_byte
                .saturating_duration_since(t_tls_end),
        );
        let download_ms = round1_ms(
            response_data
                .end
                .saturating_duration_since(response_data.first_byte),
        );
        let total_ms = round1_ms(response_data.end.saturating_duration_since(t_start));

        // 5. 在计时窗口之外补充 TLS 协议/套件与真实证书校验状态（绝不污染 downloadMs/totalMs，
        //    且 ignoreCert=true 时依然真实校验并标示未受信任/自签名状态）。
        let tls = if is_https {
            let host_owned = host_clean.to_string();
            let meta_timeout = Duration::from_millis(timeout_ms.min(2500));
            let meta_fut = tauri::async_runtime::spawn_blocking(move || {
                inspect_tls_details(
                    addr,
                    &host_owned,
                    peer_der.as_deref(),
                    ignore_cert,
                    meta_timeout,
                )
            });
            let meta = tokio::select! {
                _ = token.cancelled() => return Err(ProbeErr::Cancelled),
                r = meta_fut => r.unwrap_or(Value::Null),
            };
            Some(meta)
        } else {
            None
        };

        let body_preview = String::from_utf8_lossy(&response_data.preview).into_owned();
        response_data.preview.clear();

        Ok(json!({
            "url": raw_url,
            "method": method,
            "statusCode": response_data.status_code,
            "statusMessage": response_data.status_message,
            "httpVersion": response_data.http_version,
            "remoteAddress": remote_address,
            "bodyBytes": response_data.body_bytes,
            "bodyPreview": body_preview,
            "bodyTruncated": response_data.limit_exceeded || response_data.body_bytes > MAX_HTTP_PREVIEW_BYTES,
            "bodyLimitExceeded": response_data.limit_exceeded,
            "bodyTruncateReason": response_data.truncate_reason,
            "headers": Value::Object(response_data.headers),
            "timings": {
                "dnsMs": dns_ms,
                "tcpMs": tcp_ms,
                "tlsMs": tls_ms,
                "ttfbMs": ttfb_ms,
                "downloadMs": download_ms,
                "totalMs": total_ms,
            },
            "tls": tls,
        }))
    }

    /// 发送 Wake-on-LAN 魔术包。
    pub async fn send_wol(&self, config: &Value) -> Value {
        let mac = config.get("mac").and_then(Value::as_str).unwrap_or("");
        let packet = match core::build_wol_packet(mac) {
            Ok(p) => p,
            Err(e) => return json!({ "ok": false, "error": e }),
        };
        let broadcast_raw = config
            .get("broadcast")
            .and_then(Value::as_str)
            .unwrap_or("255.255.255.255");
        let target_ip = if core::is_valid_ipv4(broadcast_raw) {
            broadcast_raw
        } else {
            "255.255.255.255"
        };
        let target_port = core::clamp_int(config.get("port"), 1, 65535, 9) as u16;
        let socket = match tokio::net::UdpSocket::bind("0.0.0.0:0").await {
            Ok(s) => s,
            Err(e) => return json!({ "ok": false, "error": format!("发送失败: {e}") }),
        };
        if let Err(e) = socket.set_broadcast(true) {
            return json!({ "ok": false, "error": format!("发送失败: {e}") });
        }
        match socket.send_to(&packet, (target_ip, target_port)).await {
            Ok(_) => {
                let normalized = core::normalize_mac(mac);
                json!({
                    "ok": true,
                    "mac": normalized,
                    "broadcast": target_ip,
                    "port": target_port,
                    "message": format!("已向 {normalized} 发送 Wake-on-LAN 魔术包 ({target_ip}:{target_port})"),
                })
            }
            Err(e) => json!({ "ok": false, "error": format!("发送失败: {e}") }),
        }
    }

    /// 清理全部诊断任务（端口扫描、路由追踪、分层诊断与 HTTP 调试）。
    pub fn cleanup(&self) {
        self.stop_port_scan_with(true);
        self.stop_traceroute_with(true);
        self.layered_cancels
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .cancel_all();
        self.http_cancels
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .cancel_all();
    }
}

const MAX_HTTP_BODY_BYTES: usize = 2 * 1024 * 1024;
const MAX_HTTP_PREVIEW_BYTES: usize = 64 * 1024;

struct HttpResponseData {
    status_code: i32,
    status_message: String,
    http_version: String,
    headers: serde_json::Map<String, Value>,
    body_bytes: usize,
    preview: Vec<u8>,
    limit_exceeded: bool,
    truncate_reason: Option<String>,
    first_byte: Instant,
    end: Instant,
}

async fn execute_http1<S>(
    stream: S,
    req: http::Request<Full<Bytes>>,
    deadline: Instant,
    timeout_ms: u64,
    token: &CancellationToken,
) -> Result<HttpResponseData, ProbeErr>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let rem = || -> Result<Duration, ProbeErr> {
        let now = Instant::now();
        if now >= deadline {
            Err(ProbeErr::Message(format!("请求超时 ({timeout_ms} ms)")))
        } else {
            Ok(deadline - now)
        }
    };
    let io = TokioIo::new(stream);
    let handshake_res = tokio::select! {
        _ = token.cancelled() => return Err(ProbeErr::Cancelled),
        r = tokio::time::timeout(rem()?, hyper::client::conn::http1::handshake(io)) => r,
    };
    let (mut sender, conn) = match handshake_res {
        Ok(Ok(pair)) => pair,
        Ok(Err(e)) => return Err(ProbeErr::Message(format!("HTTP 握手失败: {e}"))),
        Err(_) => return Err(ProbeErr::Message(format!("请求超时 ({timeout_ms} ms)"))),
    };
    let conn_handle = tauri::async_runtime::spawn(async move {
        let _ = conn.await;
    });

    let resp_res = tokio::select! {
        _ = token.cancelled() => {
            conn_handle.abort();
            return Err(ProbeErr::Cancelled);
        }
        r = tokio::time::timeout(rem()?, sender.send_request(req)) => r,
    };
    let resp = match resp_res {
        Ok(Ok(r)) => r,
        Ok(Err(e)) => {
            conn_handle.abort();
            return Err(ProbeErr::Message(format!("HTTP 请求失败: {e}")));
        }
        Err(_) => {
            conn_handle.abort();
            return Err(ProbeErr::Message(format!("请求超时 ({timeout_ms} ms)")));
        }
    };
    let first_byte = Instant::now();
    let status_code = i32::from(resp.status().as_u16());
    let status_message = resp.status().canonical_reason().unwrap_or("").to_string();
    let http_version = format!("{:?}", resp.version())
        .to_lowercase()
        .replace("http/", "");

    // 同名响应头以 ", " 合并，避免 Set-Cookie 等多值头丢失
    let mut header_map = serde_json::Map::new();
    for (k, v) in resp.headers() {
        let key = k.as_str().to_string();
        let val = v.to_str().unwrap_or("").to_string();
        match header_map.get_mut(&key) {
            Some(Value::String(existing)) => {
                existing.push_str(", ");
                existing.push_str(&val);
            }
            _ => {
                header_map.insert(key, Value::String(val));
            }
        }
    }

    let mut body = resp.into_body();
    let mut body_bytes: usize = 0;
    let mut preview: Vec<u8> = Vec::new();
    let mut limit_exceeded = false;
    let mut truncate_reason: Option<String> = None;

    loop {
        let rem_dur = match rem() {
            Ok(d) => d,
            Err(e) => {
                conn_handle.abort();
                return Err(e);
            }
        };
        let next = tokio::select! {
            _ = token.cancelled() => {
                conn_handle.abort();
                return Err(ProbeErr::Cancelled);
            }
            r = tokio::time::timeout(rem_dur, body.frame()) => r,
        };
        match next {
            Err(_) => {
                conn_handle.abort();
                return Err(ProbeErr::Message(format!("请求超时 ({timeout_ms} ms)")));
            }
            Ok(None) => break,
            Ok(Some(Err(e))) => {
                conn_handle.abort();
                return Err(ProbeErr::Message(format!("HTTP 响应读取失败: {e}")));
            }
            Ok(Some(Ok(frame))) => {
                if let Some(data) = frame.data_ref() {
                    body_bytes += data.len();
                    if preview.len() < MAX_HTTP_PREVIEW_BYTES {
                        let take = (MAX_HTTP_PREVIEW_BYTES - preview.len()).min(data.len());
                        preview.extend_from_slice(&data[..take]);
                    }
                    if body_bytes > MAX_HTTP_BODY_BYTES {
                        limit_exceeded = true;
                        truncate_reason = Some(
                            "响应体超过 2 MiB 读取上限，已主动中止读取并保留前 64 KB 预览"
                                .to_string(),
                        );
                        break;
                    }
                }
            }
        }
    }
    let end = Instant::now();
    drop(body);
    conn_handle.abort();

    Ok(HttpResponseData {
        status_code,
        status_message,
        http_version,
        headers: header_map,
        body_bytes,
        preview,
        limit_exceeded,
        truncate_reason,
        first_byte,
        end,
    })
}

fn classify_connect_error(err: &std::io::Error) -> (&'static str, String) {
    use std::io::ErrorKind;
    match err.kind() {
        ErrorKind::ConnectionRefused => return ("closed", "ECONNREFUSED".to_string()),
        ErrorKind::TimedOut => return ("timeout", "ETIMEDOUT".to_string()),
        ErrorKind::HostUnreachable => return ("unreachable", "EHOSTUNREACH".to_string()),
        ErrorKind::NetworkUnreachable => return ("unreachable", "ENETUNREACH".to_string()),
        _ => {}
    }
    let text = err.to_string().to_lowercase();
    if text.contains("failed to lookup")
        || text.contains("name or service")
        || text.contains("no such host")
        || text.contains("getaddrinfo")
        || text.contains("temporary failure in name resolution")
        || text.contains("dns")
    {
        return ("dns_error", "ENOTFOUND".to_string());
    }
    if text.contains("network is unreachable") || text.contains("no route to host") {
        return ("unreachable", "EHOSTUNREACH".to_string());
    }
    ("filtered", format!("{:?}", err.kind()).to_uppercase())
}

fn cancelled_payload(target: &str, resolved_ip: &str, steps: &[Value]) -> Value {
    json!({
        "ok": false, "cancelled": true, "status": "cancelled", "verdict": "CANCELLED",
        "target": target, "resolvedIp": resolved_ip, "passed": false,
        "error": "分层诊断已取消", "steps": steps,
    })
}

fn parse_x509_fields(
    cert: &openssl::x509::X509Ref,
    authorized: bool,
    auth_error: Option<String>,
) -> Value {
    let subject = cert
        .subject_name()
        .entries()
        .find(|e| e.object().nid() == openssl::nid::Nid::COMMONNAME)
        .and_then(|e| e.data().to_string().ok())
        .unwrap_or_default();
    let issuer = cert
        .issuer_name()
        .entries()
        .find(|e| e.object().nid() == openssl::nid::Nid::ORGANIZATIONNAME)
        .and_then(|e| e.data().to_string().ok())
        .or_else(|| {
            cert.issuer_name()
                .entries()
                .find(|e| e.object().nid() == openssl::nid::Nid::COMMONNAME)
                .and_then(|e| e.data().to_string().ok())
        })
        .unwrap_or_default();
    let alt_names = cert
        .subject_alt_names()
        .map(|names| {
            (0..names.len())
                .filter_map(|i| names.get(i))
                .filter_map(|n| {
                    n.dnsname().map(str::to_string).or_else(|| {
                        n.ipaddress().map(|ip| {
                            ip.iter()
                                .map(|b| b.to_string())
                                .collect::<Vec<_>>()
                                .join(".")
                        })
                    })
                })
                .collect::<Vec<_>>()
                .join(", ")
        })
        .unwrap_or_default();
    let days_remaining = openssl::asn1::Asn1Time::days_from_now(0)
        .ok()
        .and_then(|now| now.diff(cert.not_after()).ok())
        .map(|d| d.days);
    json!({
        "subject": subject,
        "issuer": issuer,
        "altNames": alt_names,
        "validFrom": cert.not_before().to_string(),
        "validTo": cert.not_after().to_string(),
        "daysRemaining": days_remaining,
        "authorized": authorized,
        "authError": auth_error,
    })
}

fn inspect_tls_details(
    addr: SocketAddr,
    host: &str,
    peer_der: Option<&[u8]>,
    ignore_cert: bool,
    timeout: Duration,
) -> Value {
    use openssl::ssl::{SslConnector, SslMethod, SslVerifyMode};

    // 当 ignore_cert=false 时，主 HTTP 请求本身已通过系统证书链校验，直接认为受信任；
    // 当 ignore_cert=true 时，通过一次带 PEER 校验的独立握手判断真实证书链是否受信任（避免把自签名误报为受信任）。
    let mut authorized = !ignore_cert;
    let mut auth_error: Option<String> = None;
    let mut protocol: Option<String> = None;
    let mut cipher: Option<String> = None;
    let mut cert_from_probe: Option<openssl::x509::X509> = None;

    if let Ok(mut verify_builder) = SslConnector::builder(SslMethod::tls()) {
        verify_builder.set_verify(SslVerifyMode::PEER);
        let verify_connector = verify_builder.build();
        if let Ok(tcp) = std::net::TcpStream::connect_timeout(&addr, timeout) {
            let _ = tcp.set_read_timeout(Some(timeout));
            match verify_connector.connect(host, tcp) {
                Ok(stream) => {
                    authorized = true;
                    auth_error = None;
                    protocol = Some(stream.ssl().version_str().to_string());
                    cipher = stream.ssl().current_cipher().map(|c| c.name().to_string());
                    cert_from_probe = stream.ssl().peer_certificate();
                }
                Err(e) => {
                    if ignore_cert {
                        authorized = false;
                        auth_error = Some(e.to_string());
                        // 仅在校验失败且未拿到协议/套件时读取一次无校验握手元信息
                        if let Ok(mut raw_builder) = SslConnector::builder(SslMethod::tls()) {
                            raw_builder.set_verify(SslVerifyMode::NONE);
                            let raw_connector = raw_builder.build();
                            if let Ok(tcp2) = std::net::TcpStream::connect_timeout(&addr, timeout) {
                                let _ = tcp2.set_read_timeout(Some(timeout));
                                if let Ok(stream) = raw_connector.connect(host, tcp2) {
                                    protocol = Some(stream.ssl().version_str().to_string());
                                    cipher =
                                        stream.ssl().current_cipher().map(|c| c.name().to_string());
                                    cert_from_probe = stream.ssl().peer_certificate();
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    let cert_obj = peer_der
        .and_then(|der| openssl::x509::X509::from_der(der).ok())
        .or(cert_from_probe)
        .map(|c| parse_x509_fields(&c, authorized, auth_error))
        .unwrap_or(Value::Null);

    json!({
        "protocol": protocol,
        "cipher": cipher,
        "cert": cert_obj,
    })
}
