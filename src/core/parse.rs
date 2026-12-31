//! 各类命令输出解析：iPerf、Ping、ARP、路由追踪、监听端口、网卡统计、路由表。

use std::collections::HashSet;
use std::sync::LazyLock;

use regex::Regex;
use serde_json::{Value, json};

use super::format::to_bytes;
use super::format::{lookup_port_service, lookup_vendor, normalize_mac};
use super::validate::{is_valid_ipv4, is_valid_port};

fn re(pattern: &str) -> Regex {
    // 模式均为编译期常量，构造失败说明代码有误。
    Regex::new(pattern).expect("内置正则表达式有效")
}

fn f64_or_none(s: &str) -> Option<f64> {
    s.parse::<f64>().ok().filter(|v| v.is_finite())
}

/// 解析带宽文本（如 `1.23 Mbits/sec`）为 Mbps。
pub fn bandwidth_to_mbps(text: &str) -> Option<f64> {
    static RE: LazyLock<Regex> = LazyLock::new(|| re(r"(?i)([\d.]+)\s*([KMGT]?)bits?/sec"));
    let caps = RE.captures(text)?;
    let value = caps.get(1)?.as_str().parse::<f64>().ok()?;
    if !value.is_finite() {
        return None;
    }
    let unit = caps
        .get(2)
        .map(|m| m.as_str().to_ascii_uppercase())
        .unwrap_or_default();
    let scale = match unit.as_str() {
        "K" => 1.0 / 1000.0,
        "M" => 1.0,
        "G" => 1000.0,
        "T" => 1_000_000.0,
        _ => 1.0 / 1_000_000.0,
    };
    Some(value * scale)
}

/// 解析 iPerf 连接建立行，区分监听与收发流。
pub fn parse_iperf_connection_line(line: &str) -> Option<Value> {
    let trimmed = line.trim();
    static LISTEN: LazyLock<Regex> =
        LazyLock::new(|| re(r"(?i)Server listening on (?:TCP|UDP)?\s*port\s*(\d+)"));
    if let Some(caps) = LISTEN.captures(trimmed) {
        let port = caps.get(1)?.as_str().parse::<i64>().ok()?;
        return Some(json!({ "kind": "listen", "port": port }));
    }
    static CONN: LazyLock<Regex> = LazyLock::new(|| {
        re(
            r"(?i)\[\s*(\d+)\s*\]\s+local\s+([^\s]+)\s+port\s+(\d+)\s+connected with\s+([^\s]+)\s+port\s+(\d+)",
        )
    });
    let caps = CONN.captures(trimmed)?;
    Some(json!({
        "kind": "connected",
        "streamId": caps.get(1)?.as_str(),
        "localIp": caps.get(2)?.as_str(),
        "localPort": caps.get(3)?.as_str().parse::<i64>().ok()?,
        "peerIp": caps.get(4)?.as_str(),
        "peerPort": caps.get(5)?.as_str().parse::<i64>().ok()?,
    }))
}

/// iPerf 行解析上下文，用于区分周期样本、最终汇总与 TX/RX 方向。
#[derive(Default, Clone)]
pub struct IperfContext {
    /// 当前是否处于 Server Report 区块。
    pub in_server_report: bool,
    /// 已出现过的非零起点流 ID。
    pub seen_non_zero_stream_ids: HashSet<String>,
    /// 是否见过非零起点周期样本。
    pub seen_non_zero_interval: bool,
    /// 周期采样间隔（秒）。
    pub interval_sec: f64,
    /// 已识别的接收流 ID。
    pub rx_stream_ids: HashSet<String>,
    /// 已识别的发送流 ID。
    pub tx_stream_ids: HashSet<String>,
}

fn empty_iperf_line(message: Value) -> Value {
    json!({
        "message": message,
        "speed": Value::Null,
        "isSum": false,
        "streamId": Value::Null,
        "intervalStart": Value::Null,
        "intervalEnd": Value::Null,
        "intervalSpan": Value::Null,
        "isInterval": false,
        "isFinalSummary": false,
        "isServerReportHeader": false,
        "direction": "unknown",
        "jitterMs": Value::Null,
        "lostPackets": Value::Null,
        "totalPackets": Value::Null,
        "lossPct": Value::Null,
    })
}

/// 解析一行 iPerf 输出为结构化样本。
pub fn parse_iperf_line(line: &str, ctx: &IperfContext) -> Value {
    if line.trim().is_empty() {
        return empty_iperf_line(json!(line));
    }
    let trimmed = line.trim();
    static DASHES: LazyLock<Regex> = LazyLock::new(|| re(r"^-+$"));
    if DASHES.is_match(trimmed) {
        return empty_iperf_line(Value::Null);
    }
    static SERVER_REPORT: LazyLock<Regex> = LazyLock::new(|| re(r"(?i)Server Report:"));
    if SERVER_REPORT.is_match(trimmed) {
        let mut out = empty_iperf_line(json!(trimmed));
        out["isServerReportHeader"] = json!(true);
        return out;
    }
    static HEADER: LazyLock<Regex> = LazyLock::new(|| re(r"Interval"));
    static BANDWIDTH: LazyLock<Regex> = LazyLock::new(|| re(r"Bandwidth"));
    if HEADER.is_match(trimmed) && BANDWIDTH.is_match(trimmed) {
        return empty_iperf_line(json!(trimmed));
    }

    static DATA: LazyLock<Regex> = LazyLock::new(|| {
        re(
            r"(?i)\[\s*(SUM(?:-\d+)?|\d+)\s*\]\s+([\d.]+)-([\d.]+)\s+sec\s+([\d.]+\s+\w+Bytes)\s+([\d.]+\s+\w+bits/sec)",
        )
    });
    let Some(caps) = DATA.captures(trimmed) else {
        return empty_iperf_line(json!(trimmed));
    };
    let whole = caps.get(0).expect("整体匹配存在");
    let raw_id = caps
        .get(1)
        .map(|m| m.as_str().to_ascii_uppercase())
        .unwrap_or_default();
    let is_sum = raw_id == "SUM" || raw_id.starts_with("SUM-");
    let interval_start = caps
        .get(2)
        .and_then(|m| f64_or_none(m.as_str()))
        .unwrap_or(f64::NAN);
    let interval_end = caps
        .get(3)
        .and_then(|m| f64_or_none(m.as_str()))
        .unwrap_or(f64::NAN);
    let interval_span = if interval_start.is_finite() && interval_end.is_finite() {
        Some(((interval_end - interval_start) * 1000.0).round() / 1000.0)
    } else {
        None
    };
    let rest = &trimmed[whole.end()..];

    static UDP: LazyLock<Regex> =
        LazyLock::new(|| re(r"([\d.]+)\s*ms\s+(\d+)\s*/\s*(\d+)\s*\(\s*([\d.]+)%\s*\)"));
    let udp = UDP.captures(rest);

    static SENDER_WORD: LazyLock<Regex> = LazyLock::new(|| re(r"(?i)\bsender\b"));
    static SENDER_TAG: LazyLock<Regex> = LazyLock::new(|| re(r"(?i)\bTX-[CS]\b"));
    static RECEIVER_WORD: LazyLock<Regex> = LazyLock::new(|| re(r"(?i)\breceiver\b"));
    static RECEIVER_TAG: LazyLock<Regex> = LazyLock::new(|| re(r"(?i)\bRX-[CS]\b"));
    let has_sender = SENDER_WORD.is_match(rest) || SENDER_TAG.is_match(trimmed);
    let has_receiver = RECEIVER_WORD.is_match(rest) || RECEIVER_TAG.is_match(trimmed);

    let seen_non_zero =
        ctx.seen_non_zero_stream_ids.contains(&raw_id) || ctx.seen_non_zero_interval;
    let expected_interval = if ctx.interval_sec > 0.0 {
        ctx.interval_sec
    } else {
        1.0
    };

    let direction = if has_receiver || ctx.in_server_report || ctx.rx_stream_ids.contains(&raw_id) {
        "rx"
    } else if has_sender || ctx.tx_stream_ids.contains(&raw_id) {
        "tx"
    } else {
        "unknown"
    };

    let is_final_summary = has_sender
        || has_receiver
        || ctx.in_server_report
        || (interval_start == 0.0
            && interval_span.is_some_and(|span| {
                span > expected_interval * 1.5 || (seen_non_zero && span >= expected_interval * 0.9)
            }));

    let speed = caps.get(5).and_then(|m| bandwidth_to_mbps(m.as_str()));
    let mut out = empty_iperf_line(json!(trimmed));
    out["speed"] = json!(speed);
    out["isSum"] = json!(is_sum);
    out["streamId"] = json!(raw_id);
    out["intervalStart"] = json!(interval_start);
    out["intervalEnd"] = json!(interval_end);
    out["intervalSpan"] = json!(interval_span);
    out["isInterval"] = json!(speed.is_some() && !is_final_summary);
    out["isFinalSummary"] = json!(is_final_summary);
    out["direction"] = json!(direction);
    if let Some(u) = udp {
        out["jitterMs"] = json!(u.get(1).and_then(|m| f64_or_none(m.as_str())));
        out["lostPackets"] = json!(u.get(2).and_then(|m| m.as_str().parse::<i64>().ok()));
        out["totalPackets"] = json!(u.get(3).and_then(|m| m.as_str().parse::<i64>().ok()));
        out["lossPct"] = json!(u.get(4).and_then(|m| f64_or_none(m.as_str())));
    }
    out
}

/// 解析 `[Progress]` 行。
pub fn parse_progress_line(line: &str) -> Option<Value> {
    static FULL: LazyLock<Regex> = LazyLock::new(|| {
        re(
            r"(?i)\[Progress\]\s*([\d.]+)%\s*\|\s*([\d.]+)\s*([KMGT]?B)\s*/\s*([\d.]+)\s*([KMGT]?B)(?:\s*\|\s*Rate:\s*([\d.]+)\s*Mbps)?",
        )
    });
    if let Some(caps) = FULL.captures(line) {
        let percent = caps
            .get(1)
            .and_then(|m| f64_or_none(m.as_str()))
            .unwrap_or(0.0);
        let current = caps
            .get(2)
            .and_then(|m| f64_or_none(m.as_str()))
            .unwrap_or(0.0);
        let cur_unit = caps.get(3).map(|m| m.as_str()).unwrap_or("B");
        let total = caps
            .get(4)
            .and_then(|m| f64_or_none(m.as_str()))
            .unwrap_or(0.0);
        let tot_unit = caps.get(5).map(|m| m.as_str()).unwrap_or("B");
        let speed = caps
            .get(6)
            .and_then(|m| f64_or_none(m.as_str()))
            .unwrap_or(0.0);
        return Some(json!({
            "percent": percent,
            "currentBytes": to_bytes(current, cur_unit),
            "totalBytes": to_bytes(total, tot_unit),
            "speedMbps": speed,
        }));
    }
    static SIMPLE: LazyLock<Regex> = LazyLock::new(|| re(r"\[Progress\]\s*([\d.]+)%"));
    let caps = SIMPLE.captures(line)?;
    Some(json!({
        "percent": caps.get(1).and_then(|m| f64_or_none(m.as_str())).unwrap_or(0.0),
        "currentBytes": 0.0,
        "totalBytes": 0.0,
        "speedMbps": 0.0,
    }))
}

/// 从 Ping 原始输出提取 RTT（兼容中英文 Windows/Linux/macOS）。
pub fn parse_ping_rtt(output: &str) -> Value {
    static RE: LazyLock<Regex> =
        LazyLock::new(|| re(r"(?i)(?:time|时间)\s*([=<])\s*([\d.]+)\s*ms"));
    let Some(caps) = RE.captures(output) else {
        return json!({ "rtt": Value::Null, "subMs": false });
    };
    let val = caps.get(2).and_then(|m| f64_or_none(m.as_str()));
    match val {
        Some(v) => json!({ "rtt": v, "subMs": caps.get(1).map(|m| m.as_str()) == Some("<") }),
        None => json!({ "rtt": Value::Null, "subMs": false }),
    }
}

/// 解析 `arp -a` / `ip neigh` 输出。
pub fn parse_arp_output(text: &str) -> Vec<Value> {
    let mut seen: HashSet<String> = HashSet::new();
    let mut entries = Vec::new();
    static IP_NEIGH: LazyLock<Regex> = LazyLock::new(|| {
        re(
            r"^(\d{1,3}(?:\.\d{1,3}){3})\s+dev\s+(\S+)\s+lladdr\s+([0-9A-Fa-f]{2}(?::[0-9A-Fa-f]{2}){5})\s*(.*)$",
        )
    });
    static BSD_ARP: LazyLock<Regex> = LazyLock::new(|| {
        re(
            r"(?i)\((\d{1,3}(?:\.\d{1,3}){3})\)\s+at\s+([0-9A-Fa-f]{1,2}(?:[:-][0-9A-Fa-f]{1,2}){5})(?:.*?\bon\s+(\S+))?",
        )
    });
    static WIN_ARP: LazyLock<Regex> = LazyLock::new(|| {
        re(r"^(\d{1,3}(?:\.\d{1,3}){3})\s+([0-9A-Fa-f]{2}(?:-[0-9A-Fa-f]{2}){5})\s+(\S+)")
    });
    for raw in text.lines() {
        let line = raw.trim();
        if line.is_empty() {
            continue;
        }
        if let Some(caps) = IP_NEIGH.captures(line) {
            let ip = caps.get(1).map(|m| m.as_str()).unwrap_or("");
            if is_valid_ipv4(ip) && seen.insert(ip.to_string()) {
                let mac = normalize_mac(caps.get(3).map(|m| m.as_str()).unwrap_or(""));
                let state = caps
                    .get(4)
                    .map(|m| m.as_str().trim())
                    .filter(|s| !s.is_empty())
                    .unwrap_or("REACHABLE");
                entries.push(json!({
                    "ip": ip,
                    "mac": mac,
                    "iface": caps.get(2).map(|m| m.as_str()).unwrap_or("-"),
                    "state": state,
                    "vendor": lookup_vendor(&mac),
                }));
            }
            continue;
        }
        if let Some(caps) = BSD_ARP.captures(line) {
            let ip = caps.get(1).map(|m| m.as_str()).unwrap_or("");
            if is_valid_ipv4(ip) && seen.insert(ip.to_string()) {
                let raw_mac = caps.get(2).map(|m| m.as_str()).unwrap_or("");
                let padded = raw_mac
                    .split([':', '-'])
                    .map(|s| format!("{s:0>2}"))
                    .collect::<Vec<_>>()
                    .join(":")
                    .to_ascii_uppercase();
                entries.push(json!({
                    "ip": ip,
                    "mac": padded,
                    "iface": caps.get(3).map(|m| m.as_str()).unwrap_or("-"),
                    "state": "动态",
                    "vendor": lookup_vendor(&padded),
                }));
            }
            continue;
        }
        if let Some(caps) = WIN_ARP.captures(line) {
            let ip = caps.get(1).map(|m| m.as_str()).unwrap_or("");
            if is_valid_ipv4(ip) {
                let mac = normalize_mac(caps.get(2).map(|m| m.as_str()).unwrap_or(""));
                if mac == "FF:FF:FF:FF:FF:FF" || !seen.insert(ip.to_string()) {
                    continue;
                }
                entries.push(json!({
                    "ip": ip,
                    "mac": mac,
                    "iface": "-",
                    "state": caps.get(3).map(|m| m.as_str()).unwrap_or(""),
                    "vendor": lookup_vendor(&mac),
                }));
            }
        }
    }
    entries
}

/// 从逐行文本中提取单行或多行缩进 JSON 对象（HRUFT `--detailed` 汇总）。
#[derive(Default)]
pub struct JsonBlockExtractor {
    capturing: bool,
    depth: i64,
    in_string: bool,
    escape: bool,
    lines: Vec<String>,
    size: usize,
    max_bytes: usize,
}

/// JSON 块提取结果。
pub enum JsonBlockResult {
    /// 完整 JSON 对象。
    Json(Value),
    /// 正在累积多行 JSON。
    Buffering,
    /// 普通文本行。
    Text(String),
}

impl JsonBlockExtractor {
    /// 新建提取器，默认上限 256 KiB。
    pub fn new(max_bytes: usize) -> Self {
        Self {
            max_bytes,
            ..Self::default()
        }
    }

    /// 是否正在捕获 JSON 块。
    pub fn is_active(&self) -> bool {
        self.capturing
    }

    fn reset(&mut self) {
        self.capturing = false;
        self.depth = 0;
        self.in_string = false;
        self.escape = false;
        self.lines.clear();
        self.size = 0;
    }

    fn scan_braces(&mut self, text: &str) {
        for ch in text.chars() {
            if self.escape {
                self.escape = false;
                continue;
            }
            if ch == '\\' && self.in_string {
                self.escape = true;
                continue;
            }
            if ch == '"' {
                self.in_string = !self.in_string;
                continue;
            }
            if self.in_string {
                continue;
            }
            if ch == '{' {
                self.depth += 1;
            } else if ch == '}' {
                self.depth -= 1;
            }
        }
    }

    /// 喂入一行文本。
    pub fn feed(&mut self, raw_line: &str) -> JsonBlockResult {
        let line = raw_line.trim().to_string();
        if !self.capturing {
            if !line.starts_with('{') {
                return JsonBlockResult::Text(line);
            }
            self.capturing = true;
            self.depth = 0;
            self.in_string = false;
            self.escape = false;
            self.lines.clear();
            self.size = 0;
        }
        self.lines.push(line.clone());
        self.size += line.chars().count() + 1;
        self.scan_braces(&line);

        if self.size > self.max_bytes || self.depth < 0 {
            let raw = self.lines.join("\n");
            self.reset();
            return JsonBlockResult::Text(raw);
        }
        if self.depth == 0 {
            let raw = self.lines.join("\n");
            self.reset();
            return match serde_json::from_str(&raw) {
                Ok(v) => JsonBlockResult::Json(v),
                Err(_) => JsonBlockResult::Text(raw),
            };
        }
        JsonBlockResult::Buffering
    }
}

/// 解析 tracert / traceroute / tracepath 单行输出为结构化跳点。
pub fn parse_traceroute_line(raw_line: &str) -> Option<Value> {
    let line = raw_line.trim();
    if line.is_empty() {
        return None;
    }
    static LOCAL_PMTU: LazyLock<Regex> =
        LazyLock::new(|| re(r"(?i)^\d{1,2}\?:.*(\[LOCALHOST\]|pmtu)"));
    if LOCAL_PMTU.is_match(line) {
        return None;
    }
    static HEAD: LazyLock<Regex> = LazyLock::new(|| re(r"^(\d{1,2})\??:?\s+(.+)$"));
    let caps = HEAD.captures(line)?;
    let hop: i64 = caps.get(1)?.as_str().parse().ok()?;
    if !(1..=64).contains(&hop) {
        return None;
    }
    let rest = caps.get(2)?.as_str().trim();
    static NO_REPLY: LazyLock<Regex> = LazyLock::new(|| re(r"(?i)no reply"));
    static TIMEOUT: LazyLock<Regex> =
        LazyLock::new(|| re(r"(?i)^(\*\s*){1,4}(Request timed out\.?|请求超时。?)?$"));
    if NO_REPLY.is_match(rest) || TIMEOUT.is_match(rest) {
        return Some(
            json!({ "hop": hop, "host": "*", "rtts": [], "avgMs": Value::Null, "timeout": true }),
        );
    }
    static IP: LazyLock<Regex> = LazyLock::new(|| re(r"(\d{1,3}(?:\.\d{1,3}){3})"));
    let host = match IP.captures(rest) {
        Some(c) if is_valid_ipv4(c.get(1)?.as_str()) => c.get(1)?.as_str().to_string(),
        _ => rest.split_whitespace().next().unwrap_or("*").to_string(),
    };
    static RTT: LazyLock<Regex> = LazyLock::new(|| re(r"(?i)(?:<\s*)?([\d.]+)\s*ms"));
    let rtts: Vec<f64> = RTT
        .captures_iter(rest)
        .filter_map(|c| c.get(1).and_then(|m| f64_or_none(m.as_str())))
        .collect();
    let avg = if rtts.is_empty() {
        None
    } else {
        Some(rtts.iter().sum::<f64>() / rtts.len() as f64)
    };
    Some(json!({
        "hop": hop,
        "host": host,
        "rtts": rtts,
        "avgMs": avg,
        "timeout": host == "*" && rtts.is_empty(),
    }))
}

fn add_port_entry(
    seen: &mut HashSet<String>,
    list: &mut Vec<Value>,
    protocol: &str,
    address: &str,
    port: &str,
    pid: &str,
    process: &str,
) {
    let Ok(port_num) = port.parse::<i64>() else {
        return;
    };
    if !is_valid_port(port_num) {
        return;
    }
    let proto = protocol.to_ascii_uppercase();
    let proto = proto.trim_end_matches('6').to_string();
    let addr = address.trim_matches(['[', ']']);
    let addr = if addr.is_empty() { "*" } else { addr };
    let key = format!("{proto}:{addr}:{port_num}");
    if !seen.insert(key) {
        return;
    }
    let pid = if pid.is_empty() || pid == "-" {
        "-".to_string()
    } else {
        pid.to_string()
    };
    let process = if process.is_empty() || process == "-" {
        "-".to_string()
    } else {
        process.to_string()
    };
    list.push(json!({
        "protocol": proto,
        "address": addr,
        "port": port_num,
        "service": lookup_port_service(port_num),
        "pid": pid,
        "process": process,
    }));
}

/// 解析 Linux `ss`/`netstat`、Windows `netstat -ano`、macOS `lsof` 的监听端口输出。
pub fn parse_listening_ports(text: &str) -> Vec<Value> {
    let mut seen = HashSet::new();
    let mut list = Vec::new();
    static SS: LazyLock<Regex> = LazyLock::new(|| {
        re(r"(?i)^(tcp|udp|tcp6|udp6)\s+(LISTEN|UNCONN)\s+\d+\s+\d+\s+(\S+)\s+\S+(?:\s+(.*))?$")
    });
    static NETSTAT: LazyLock<Regex> = LazyLock::new(|| {
        re(r"(?i)^(tcp6?|udp6?)\s+\d+\s+\d+\s+(\S+)\s+\S+\s+(?:(LISTEN)\s+)?(\d+/\S+|-)?$")
    });
    static WIN: LazyLock<Regex> =
        LazyLock::new(|| re(r"(?i)^(TCP|UDP)\s+(\S+)\s+(\S+)\s+(?:(LISTENING)\s+)?(\d+)$"));
    static LSOF: LazyLock<Regex> = LazyLock::new(|| {
        re(
            r"(?i)^(\S+)\s+(\d+)\s+\S+\s+\S+\s+IPv[46]\s+\S+\s+\S+\s+(TCP|UDP)\s+(\S+)(?:\s+\(LISTEN\))?$",
        )
    });
    static NAME: LazyLock<Regex> = LazyLock::new(|| re(r#""([^"]+)""#));
    static PID: LazyLock<Regex> = LazyLock::new(|| re(r"pid=(\d+)"));

    for raw in text.lines() {
        let line = raw.trim();
        if line.is_empty() {
            continue;
        }
        if let Some(caps) = SS.captures(line) {
            let local = caps.get(3).map(|m| m.as_str()).unwrap_or("");
            if let Some((addr, port)) = local.rsplit_once(':') {
                let proc_info = caps.get(4).map(|m| m.as_str()).unwrap_or("");
                let name = NAME
                    .captures(proc_info)
                    .and_then(|c| c.get(1))
                    .map(|m| m.as_str())
                    .unwrap_or("-");
                let pid = PID
                    .captures(proc_info)
                    .and_then(|c| c.get(1))
                    .map(|m| m.as_str())
                    .unwrap_or("-");
                add_port_entry(
                    &mut seen,
                    &mut list,
                    caps.get(1).map(|m| m.as_str()).unwrap_or("TCP"),
                    addr,
                    port,
                    pid,
                    name,
                );
            }
            continue;
        }
        if let Some(caps) = NETSTAT.captures(line) {
            let proto = caps.get(1).map(|m| m.as_str()).unwrap_or("");
            if proto.to_ascii_lowercase().starts_with("tcp")
                && caps.get(3).map(|m| m.as_str()) != Some("LISTEN")
            {
                continue;
            }
            let local = caps.get(2).map(|m| m.as_str()).unwrap_or("");
            if let Some((addr, port)) = local.rsplit_once(':') {
                let mut pid = "-";
                let mut proc_name = "-";
                if let Some(pid_proc) = caps.get(4).map(|m| m.as_str())
                    && let Some((p, name)) = pid_proc.split_once('/')
                {
                    pid = p;
                    proc_name = name;
                }
                add_port_entry(&mut seen, &mut list, proto, addr, port, pid, proc_name);
            }
            continue;
        }
        if let Some(caps) = WIN.captures(line) {
            let proto = caps.get(1).map(|m| m.as_str()).unwrap_or("");
            if proto.eq_ignore_ascii_case("TCP")
                && !caps
                    .get(4)
                    .map(|m| m.as_str())
                    .is_some_and(|s| s.eq_ignore_ascii_case("LISTENING"))
            {
                continue;
            }
            let local = caps.get(2).map(|m| m.as_str()).unwrap_or("");
            if let Some((addr, port)) = local.rsplit_once(':') {
                add_port_entry(
                    &mut seen,
                    &mut list,
                    proto,
                    addr,
                    port,
                    caps.get(5).map(|m| m.as_str()).unwrap_or("-"),
                    "-",
                );
            }
            continue;
        }
        if let Some(caps) = LSOF.captures(line) {
            let local = caps.get(4).map(|m| m.as_str()).unwrap_or("");
            if let Some((addr, port)) = local.rsplit_once(':') {
                add_port_entry(
                    &mut seen,
                    &mut list,
                    caps.get(3).map(|m| m.as_str()).unwrap_or("TCP"),
                    addr,
                    port,
                    caps.get(2).map(|m| m.as_str()).unwrap_or("-"),
                    caps.get(1).map(|m| m.as_str()).unwrap_or("-"),
                );
            }
        }
    }
    list.sort_by(|a, b| {
        let pa = a.get("port").and_then(Value::as_i64).unwrap_or(0);
        let pb = b.get("port").and_then(Value::as_i64).unwrap_or(0);
        pa.cmp(&pb).then_with(|| {
            let sa = a.get("protocol").and_then(Value::as_str).unwrap_or("");
            let sb = b.get("protocol").and_then(Value::as_str).unwrap_or("");
            sa.cmp(sb)
        })
    });
    list
}

/// 解析 Linux `/proc/net/dev` 或 macOS `netstat -ibn` 网卡计数。
pub fn parse_nic_stats(text: &str, platform: &str) -> Value {
    let mut stats = serde_json::Map::new();
    if platform == "darwin" || platform == "macos" {
        for raw in text.lines() {
            let cols: Vec<&str> = raw.split_whitespace().collect();
            if cols.len() < 10 || cols[0] == "Name" {
                continue;
            }
            if !cols.get(2).is_some_and(|c| c.starts_with("<Link#")) {
                continue;
            }
            let has_addr = cols.len() >= 11;
            let offset = if has_addr { 4 } else { 3 };
            let num = |i: usize| cols.get(i).and_then(|s| s.parse::<i64>().ok()).unwrap_or(0);
            stats.insert(
                cols[0].to_string(),
                json!({
                    "mtu": cols[1].parse::<i64>().ok(),
                    "rxPackets": num(offset),
                    "rxErrors": num(offset + 1),
                    "rxBytes": num(offset + 2),
                    "txPackets": num(offset + 3),
                    "txErrors": num(offset + 4),
                    "txBytes": num(offset + 5),
                }),
            );
        }
        return Value::Object(stats);
    }
    for raw in text.lines() {
        let Some((name, rest)) = raw.split_once(':') else {
            continue;
        };
        let cols: Vec<&str> = rest.split_whitespace().collect();
        if cols.len() < 11 {
            continue;
        }
        let num = |i: usize| cols.get(i).and_then(|s| s.parse::<i64>().ok()).unwrap_or(0);
        stats.insert(
            name.trim().to_string(),
            json!({
                "rxBytes": num(0),
                "rxPackets": num(1),
                "rxErrors": num(2),
                "txBytes": num(8),
                "txPackets": num(9),
                "txErrors": num(10),
            }),
        );
    }
    Value::Object(stats)
}

/// 解析 Linux `ip route`、Windows `route print -4`、macOS `netstat -rn` 路由表。
pub fn parse_route_table(text: &str) -> Vec<Value> {
    let mut routes = Vec::new();
    static LINUX: LazyLock<Regex> =
        LazyLock::new(|| re(r"(?i)^(default|\d{1,3}(?:\.\d{1,3}){3}(?:/\d{1,2})?)\s+(via|dev)\s+"));
    static VIA: LazyLock<Regex> = LazyLock::new(|| re(r"(?i)\bvia\s+(\S+)"));
    static DEV: LazyLock<Regex> = LazyLock::new(|| re(r"(?i)\bdev\s+(\S+)"));
    static SRC: LazyLock<Regex> = LazyLock::new(|| re(r"(?i)\bsrc\s+(\S+)"));
    static METRIC: LazyLock<Regex> = LazyLock::new(|| re(r"(?i)\bmetric\s+(\d+)"));
    static WIN: LazyLock<Regex> = LazyLock::new(|| {
        re(
            r"^(\d{1,3}(?:\.\d{1,3}){3})\s+(\d{1,3}(?:\.\d{1,3}){3})\s+(\S+)\s+(\d{1,3}(?:\.\d{1,3}){3})\s+(\d+)$",
        )
    });
    static MAC: LazyLock<Regex> = LazyLock::new(|| {
        re(
            r"^(default|\d{1,3}(?:\.\d{1,3}){0,3}(?:/\d{1,2})?)\s+(\S+)\s+([A-Za-z]+)\s+(?:\d+\s+\d+\s+)?(\S+)$",
        )
    });
    for raw in text.lines() {
        let line = raw.trim();
        if line.is_empty() {
            continue;
        }
        if LINUX.is_match(line) {
            let dest = line.split_whitespace().next().unwrap_or("");
            let gateway = VIA
                .captures(line)
                .and_then(|c| c.get(1))
                .map(|m| m.as_str())
                .unwrap_or("直连 (On-link)");
            let iface = DEV
                .captures(line)
                .and_then(|c| c.get(1))
                .map(|m| m.as_str())
                .unwrap_or("-");
            let source = SRC
                .captures(line)
                .and_then(|c| c.get(1))
                .map(|m| m.as_str())
                .unwrap_or("");
            let metric = METRIC
                .captures(line)
                .and_then(|c| c.get(1))
                .and_then(|m| m.as_str().parse::<i64>().ok());
            routes.push(json!({
                "destination": if dest == "default" { "0.0.0.0/0" } else { dest },
                "gateway": gateway,
                "iface": iface,
                "source": source,
                "metric": metric,
                "isDefault": dest == "default" || dest == "0.0.0.0/0",
            }));
            continue;
        }
        if let Some(caps) = WIN.captures(line) {
            let d1 = caps.get(1).map(|m| m.as_str()).unwrap_or("");
            let d2 = caps.get(2).map(|m| m.as_str()).unwrap_or("");
            if is_valid_ipv4(d1) && is_valid_ipv4(d2) {
                let is_default = d1 == "0.0.0.0" && d2 == "0.0.0.0";
                let gw = caps.get(3).map(|m| m.as_str()).unwrap_or("");
                routes.push(json!({
                    "destination": if is_default { "0.0.0.0/0".to_string() } else { format!("{d1} ({d2})") },
                    "gateway": if is_valid_ipv4(gw) { gw } else { "直连 (On-link)" },
                    "iface": caps.get(4).map(|m| m.as_str()).unwrap_or("-"),
                    "source": caps.get(4).map(|m| m.as_str()).unwrap_or("-"),
                    "metric": caps.get(5).and_then(|m| m.as_str().parse::<i64>().ok()),
                    "isDefault": is_default,
                }));
                continue;
            }
        }
        if let Some(caps) = MAC.captures(line) {
            let flags = caps.get(3).map(|m| m.as_str()).unwrap_or("");
            if flags.chars().next().is_some_and(|c| {
                matches!(
                    c.to_ascii_uppercase(),
                    'U' | 'G' | 'R' | 'H' | 'L' | 'W' | 'S'
                )
            }) {
                let dest = caps.get(1).map(|m| m.as_str()).unwrap_or("");
                let is_default = dest == "default" || dest == "0.0.0.0/0";
                routes.push(json!({
                    "destination": if is_default { "0.0.0.0/0".to_string() } else { dest.to_string() },
                    "gateway": caps.get(2).map(|m| m.as_str()).unwrap_or(""),
                    "iface": caps.get(4).map(|m| m.as_str()).unwrap_or("-"),
                    "source": "",
                    "metric": Value::Null,
                    "isDefault": is_default,
                }));
            }
        }
    }
    routes
}

/// 从路由表中提取默认网关。
pub fn extract_default_gateway(routes: &[Value]) -> Option<Value> {
    routes.iter().find_map(|r| {
        let is_default = r.get("isDefault").and_then(Value::as_bool).unwrap_or(false);
        let gateway = r.get("gateway").and_then(Value::as_str).unwrap_or("");
        if is_default && is_valid_ipv4(gateway) {
            Some(json!({
                "gateway": gateway,
                "iface": r.get("iface").and_then(Value::as_str).unwrap_or("-"),
            }))
        } else {
            None
        }
    })
}
