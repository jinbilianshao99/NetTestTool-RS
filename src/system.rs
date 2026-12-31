//! 系统网络信息：网卡、主机信息、路由表、实时流量、监听端口与公网出口。

use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use serde_json::{Value, json};
use tokio_util::sync::CancellationToken;

use crate::core;
use crate::state::Ctx;
use crate::util::{decode_output, is_windows, node_platform, now_millis, platform, run_command};

#[derive(Default)]
struct NicState {
    prev: Option<HashMap<String, Value>>,
    prev_time: i64,
    cancel: Option<CancellationToken>,
    running: bool,
    run_id: u64,
    ifaces_cache: Option<(i64, Vec<Value>)>,
}

/// 系统信息模块。
#[derive(Clone)]
pub struct SystemModule {
    ctx: Ctx,
    state: Arc<Mutex<NicState>>,
}

fn prefix_to_netmask(prefix: u8) -> String {
    let prefix = prefix.min(32);
    let mask = if prefix == 0 {
        0
    } else {
        0xFFFF_FFFFu32 << (32 - prefix)
    };
    std::net::Ipv4Addr::from(mask).to_string()
}

fn is_loopback_iface(name: &str, ip: &str, scope: Option<&str>, flags: Option<&[Value]>) -> bool {
    if ip.starts_with("127.") || ip == "::1" {
        return true;
    }
    if scope == Some("host") {
        return true;
    }
    if let Some(flag_list) = flags
        && flag_list.iter().any(|f| {
            f.as_str()
                .is_some_and(|s| s.eq_ignore_ascii_case("LOOPBACK"))
        })
    {
        return true;
    }
    let lower = name.to_ascii_lowercase();
    lower == "lo" || lower == "lo0" || lower.contains("loopback")
}

fn json_to_vec(value: Option<&Value>) -> Vec<Value> {
    match value {
        Some(Value::Array(arr)) => arr.clone(),
        Some(Value::Null) | None => Vec::new(),
        Some(single) => vec![single.clone()],
    }
}

fn read_sys_net(iface: &str, attr: &str) -> String {
    std::fs::read_to_string(format!("/sys/class/net/{iface}/{attr}"))
        .map(|s| s.trim().to_string())
        .unwrap_or_default()
}

async fn run_tool(cmd: &str, args: &[&str], timeout_ms: u64) -> String {
    let args: Vec<String> = args.iter().map(|s| (*s).to_string()).collect();
    run_command(cmd, &args, Duration::from_millis(timeout_ms))
        .await
        .output
}

fn parse_windows_link_speed_mbps(raw: &str) -> Option<i64> {
    let mut parts = raw.split_whitespace();
    let val = parts.next()?.parse::<f64>().ok()?;
    let unit = parts.next().unwrap_or("").to_ascii_lowercase();
    let mbps = if unit.starts_with("gbps") {
        val * 1000.0
    } else if unit.starts_with("mbps") {
        val
    } else if unit.starts_with("kbps") {
        val / 1000.0
    } else {
        return None;
    };
    if mbps > 0.0 && mbps.is_finite() {
        Some(mbps.round() as i64)
    } else {
        None
    }
}

impl SystemModule {
    /// 新建系统信息模块。
    pub fn new(ctx: Ctx) -> Self {
        Self {
            ctx,
            state: Arc::new(Mutex::new(NicState::default())),
        }
    }

    /// 读取活跃的非回环 IPv4 网卡列表（与 Electron `os.networkInterfaces()` 过滤口径一致）。
    pub async fn get_interfaces(&self) -> Vec<Value> {
        match platform() {
            "linux" => self.interfaces_linux().await,
            "macos" => self.interfaces_macos().await,
            _ => self.interfaces_windows().await,
        }
    }

    async fn interfaces_linux(&self) -> Vec<Value> {
        let raw = run_tool("ip", &["-j", "addr", "show"], 4000).await;
        Self::parse_linux_interfaces_json(&raw)
    }

    /// 解析 Linux `ip -j addr show` 输出（纯函数，供测试复用）。
    pub fn parse_linux_interfaces_json(raw: &str) -> Vec<Value> {
        let Ok(Value::Array(devs)) = serde_json::from_str::<Value>(raw) else {
            return Vec::new();
        };
        let mut results = Vec::new();
        for dev in devs {
            let name = dev.get("ifname").and_then(Value::as_str).unwrap_or("");
            let flags = dev
                .get("flags")
                .and_then(Value::as_array)
                .map(Vec::as_slice);
            if is_loopback_iface(name, "", None, flags) {
                continue;
            }
            let mac = dev
                .get("address")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string();
            let mtu = dev.get("mtu").and_then(Value::as_i64);
            let operstate = dev.get("operstate").and_then(Value::as_str).unwrap_or("up");
            let speed_raw = read_sys_net(name, "speed");
            let speed = speed_raw.parse::<i64>().ok().filter(|v| *v > 0);
            let (is_virtual, virtual_type) = core::detect_virtual_interface(name, &mac);
            let mut ipv6 = String::new();
            let Some(addrs) = dev.get("addr_info").and_then(Value::as_array) else {
                continue;
            };
            for a in addrs {
                if a.get("family").and_then(Value::as_str) == Some("inet6")
                    && a.get("scope").and_then(Value::as_str) != Some("host")
                {
                    let candidate = a.get("local").and_then(Value::as_str).unwrap_or("");
                    if !candidate.is_empty() && candidate != "::1" && ipv6.is_empty() {
                        ipv6 = candidate.to_string();
                    }
                }
            }
            for a in addrs {
                if a.get("family").and_then(Value::as_str) != Some("inet") {
                    continue;
                }
                let ip = a.get("local").and_then(Value::as_str).unwrap_or("");
                let scope = a.get("scope").and_then(Value::as_str);
                if ip.is_empty() || is_loopback_iface(name, ip, scope, flags) {
                    continue;
                }
                let prefix = a.get("prefixlen").and_then(Value::as_u64).unwrap_or(24) as u8;
                results.push(json!({
                    "name": name,
                    "ip": ip,
                    "netmask": prefix_to_netmask(prefix),
                    "cidr": format!("{ip}/{prefix}"),
                    "mac": mac,
                    "ipv6": ipv6,
                    "isVirtual": is_virtual,
                    "virtualType": virtual_type,
                    "mtu": mtu,
                    "operstate": operstate,
                    "speedMbps": speed,
                }));
            }
        }
        results
    }

    async fn interfaces_macos(&self) -> Vec<Value> {
        let raw = run_tool("ifconfig", &["-a"], 4000).await;
        let mut results = Vec::new();
        let mut name = String::new();
        let mut mac = String::new();
        let mut mtu: Option<i64> = None;
        let mut ipv6 = String::new();
        let mut is_loopback = false;
        let mut current: Vec<(String, u8)> = Vec::new();
        let flush = |name: &str,
                     mac: &str,
                     mtu: Option<i64>,
                     ipv6: &str,
                     is_loopback: bool,
                     current: &mut Vec<(String, u8)>,
                     results: &mut Vec<Value>| {
            for (ip, prefix) in current.drain(..) {
                if is_loopback || is_loopback_iface(name, &ip, None, None) {
                    continue;
                }
                let (is_virtual, virtual_type) = core::detect_virtual_interface(name, mac);
                results.push(json!({
                    "name": name, "ip": ip, "netmask": prefix_to_netmask(prefix),
                    "cidr": format!("{ip}/{prefix}"), "mac": mac, "ipv6": ipv6,
                    "isVirtual": is_virtual, "virtualType": virtual_type,
                    "mtu": mtu, "operstate": "up", "speedMbps": Value::Null,
                }));
            }
        };
        for line in raw.lines() {
            if !line.starts_with(' ') && !line.starts_with('\t') && line.contains(':') {
                flush(
                    &name,
                    &mac,
                    mtu,
                    &ipv6,
                    is_loopback,
                    &mut current,
                    &mut results,
                );
                name = line.split(':').next().unwrap_or("").to_string();
                is_loopback = line.contains("LOOPBACK");
                mac.clear();
                mtu = None;
                ipv6.clear();
            } else if let Some(rest) = line.trim().strip_prefix("inet ") {
                let ip = rest.split_whitespace().next().unwrap_or("").to_string();
                let mut prefix = 24u8;
                if let Some(mask_hex) = line
                    .split("netmask")
                    .nth(1)
                    .and_then(|s| s.split_whitespace().next())
                    && let Ok(mask) = u32::from_str_radix(mask_hex.trim_start_matches("0x"), 16)
                {
                    prefix = mask.leading_ones() as u8;
                }
                if !ip.is_empty() {
                    current.push((ip, prefix));
                }
            } else if let Some(rest) = line.trim().strip_prefix("inet6 ") {
                let ip = rest
                    .split_whitespace()
                    .next()
                    .unwrap_or("")
                    .split('%')
                    .next()
                    .unwrap_or("");
                if !ip.is_empty() && ip != "::1" && ipv6.is_empty() {
                    ipv6 = ip.to_string();
                }
            } else if let Some(rest) = line.trim().strip_prefix("ether ") {
                mac = rest.split_whitespace().next().unwrap_or("").to_string();
            } else if let Some(pos) = line.find("mtu ") {
                mtu = line[pos + 4..]
                    .split_whitespace()
                    .next()
                    .and_then(|s| s.parse().ok());
            }
        }
        flush(
            &name,
            &mac,
            mtu,
            &ipv6,
            is_loopback,
            &mut current,
            &mut results,
        );
        results
    }

    async fn interfaces_windows(&self) -> Vec<Value> {
        let script = "$a = Get-NetAdapter | Select-Object Name,MacAddress,Status,LinkSpeed,MtuSize; $ip = Get-NetIPAddress -AddressFamily IPv4 | Select-Object InterfaceAlias,IPAddress,PrefixLength; $ip6 = Get-NetIPAddress -AddressFamily IPv6 | Select-Object InterfaceAlias,IPAddress; @{adapters=$a;ips=$ip;ips6=$ip6} | ConvertTo-Json -Compress";
        let raw = run_tool("powershell", &["-NoProfile", "-Command", script], 4000).await;
        Self::parse_windows_interfaces_json(&raw)
    }

    /// 解析 Windows PowerShell 网卡 JSON（兼容单对象与数组，过滤回环接口）。
    pub fn parse_windows_interfaces_json(raw: &str) -> Vec<Value> {
        let Ok(parsed) = serde_json::from_str::<Value>(raw) else {
            return Vec::new();
        };
        let mut results = Vec::new();
        let adapters = json_to_vec(parsed.get("adapters"));
        let ips = json_to_vec(parsed.get("ips"));
        let ips6 = json_to_vec(parsed.get("ips6"));
        for ip_entry in ips {
            let alias = ip_entry
                .get("InterfaceAlias")
                .and_then(Value::as_str)
                .unwrap_or("");
            let ip = ip_entry
                .get("IPAddress")
                .and_then(Value::as_str)
                .unwrap_or("");
            if ip.is_empty() || is_loopback_iface(alias, ip, None, None) {
                continue;
            }
            let prefix = ip_entry
                .get("PrefixLength")
                .and_then(Value::as_u64)
                .unwrap_or(24) as u8;
            let adapter = adapters
                .iter()
                .find(|a| a.get("Name").and_then(Value::as_str) == Some(alias));
            let mac = adapter
                .and_then(|a| a.get("MacAddress").and_then(Value::as_str))
                .unwrap_or("")
                .replace('-', ":")
                .to_ascii_uppercase();
            let mtu = adapter.and_then(|a| a.get("MtuSize").and_then(Value::as_i64));
            let operstate = adapter
                .and_then(|a| a.get("Status").and_then(Value::as_str))
                .map(|s| s.to_ascii_lowercase())
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| "up".to_string());
            let speed_mbps = adapter
                .and_then(|a| a.get("LinkSpeed").and_then(Value::as_str))
                .and_then(parse_windows_link_speed_mbps);
            let ipv6 = ips6
                .iter()
                .find(|e| {
                    e.get("InterfaceAlias").and_then(Value::as_str) == Some(alias)
                        && e.get("IPAddress")
                            .and_then(Value::as_str)
                            .is_some_and(|a| !a.is_empty() && a != "::1")
                })
                .and_then(|e| e.get("IPAddress").and_then(Value::as_str))
                .unwrap_or("");
            let (is_virtual, virtual_type) = core::detect_virtual_interface(alias, &mac);
            results.push(json!({
                "name": alias, "ip": ip, "netmask": prefix_to_netmask(prefix),
                "cidr": format!("{ip}/{prefix}"), "mac": mac, "ipv6": ipv6,
                "isVirtual": is_virtual, "virtualType": virtual_type,
                "mtu": mtu, "operstate": operstate, "speedMbps": speed_mbps,
            }));
        }
        results
    }

    async fn read_raw_nic_counters(&self) -> Value {
        match platform() {
            "linux" => {
                let raw = std::fs::read_to_string("/proc/net/dev").unwrap_or_default();
                core::parse_nic_stats(&raw, "linux")
            }
            "macos" => {
                let raw = run_tool("netstat", &["-ibn"], 2500).await;
                core::parse_nic_stats(&raw, "darwin")
            }
            _ => {
                let script = "Get-NetAdapterStatistics | Select-Object Name,ReceivedBytes,SentBytes,ReceivedUnicastPackets,SentUnicastPackets | ConvertTo-Json -Compress";
                let raw = run_tool("powershell", &["-NoProfile", "-Command", script], 3000).await;
                let Ok(parsed) = serde_json::from_str::<Value>(raw.trim()) else {
                    return json!({});
                };
                let arr = json_to_vec(Some(&parsed));
                let mut map = serde_json::Map::new();
                for item in arr {
                    let Some(name) = item.get("Name").and_then(Value::as_str) else {
                        continue;
                    };
                    map.insert(
                        name.to_string(),
                        json!({
                            "rxBytes": item.get("ReceivedBytes").and_then(Value::as_i64).unwrap_or(0),
                            "txBytes": item.get("SentBytes").and_then(Value::as_i64).unwrap_or(0),
                            "rxPackets": item.get("ReceivedUnicastPackets").and_then(Value::as_i64).unwrap_or(0),
                            "txPackets": item.get("SentUnicastPackets").and_then(Value::as_i64).unwrap_or(0),
                            "rxErrors": 0,
                            "txErrors": 0,
                        }),
                    );
                }
                Value::Object(map)
            }
        }
    }

    /// 采样一次网卡流量。
    pub async fn sample_nic_traffic(&self) -> Value {
        let now = now_millis();
        // 网卡拓扑变化很慢，3 秒内复用缓存，避免每次采样都启动 ip/PowerShell 子进程。
        let cached = {
            let s = self.state.lock().unwrap_or_else(|e| e.into_inner());
            s.ifaces_cache
                .clone()
                .filter(|(ts, _)| now - *ts < 3000)
                .map(|(_, list)| list)
        };
        let (raw_stats, ifaces) = match cached {
            Some(list) => (self.read_raw_nic_counters().await, list),
            None => {
                let (raw, list) = tokio::join!(self.read_raw_nic_counters(), self.get_interfaces());
                let mut s = self.state.lock().unwrap_or_else(|e| e.into_inner());
                s.ifaces_cache = Some((now, list.clone()));
                (raw, list)
            }
        };
        let (prev, prev_time) = {
            let s = self.state.lock().unwrap_or_else(|e| e.into_inner());
            (s.prev.clone(), s.prev_time)
        };
        let dt = if prev_time > 0 {
            ((now - prev_time) as f64 / 1000.0).max(0.1)
        } else {
            0.0
        };
        let mut items = Vec::new();
        for iface in &ifaces {
            let name = iface.get("name").and_then(Value::as_str).unwrap_or("");
            let cur = raw_stats.get(name).cloned().unwrap_or_else(|| {
                json!({ "rxBytes": 0, "txBytes": 0, "rxPackets": 0, "txPackets": 0, "rxErrors": 0, "txErrors": 0 })
            });
            let rx = cur.get("rxBytes").and_then(Value::as_i64).unwrap_or(0);
            let tx = cur.get("txBytes").and_then(Value::as_i64).unwrap_or(0);
            let old = prev.as_ref().and_then(|m| m.get(name));
            let old_rx = old.and_then(|v| v.get("rxBytes")).and_then(Value::as_i64);
            let old_tx = old.and_then(|v| v.get("txBytes")).and_then(Value::as_i64);
            let rx_bps = match old_rx {
                Some(o) if dt > 0.0 && rx >= o => (rx - o) as f64 / dt,
                _ => 0.0,
            };
            let tx_bps = match old_tx {
                Some(o) if dt > 0.0 && tx >= o => (tx - o) as f64 / dt,
                _ => 0.0,
            };
            let mtu = cur
                .get("mtu")
                .filter(|v| !v.is_null())
                .cloned()
                .or_else(|| iface.get("mtu").cloned())
                .unwrap_or(Value::Null);
            items.push(json!({
                "name": name,
                "ip": iface.get("ip").cloned().unwrap_or(Value::Null),
                "mtu": mtu,
                "operstate": iface.get("operstate").cloned().unwrap_or(Value::Null),
                "speedMbps": iface.get("speedMbps").cloned().unwrap_or(Value::Null),
                "isVirtual": iface.get("isVirtual").cloned().unwrap_or(json!(false)),
                "virtualType": iface.get("virtualType").cloned().unwrap_or(json!("")),
                "rxBytes": rx,
                "txBytes": tx,
                "rxBps": rx_bps,
                "txBps": tx_bps,
                "rxErrors": cur.get("rxErrors").and_then(Value::as_i64).unwrap_or(0),
                "txErrors": cur.get("txErrors").and_then(Value::as_i64).unwrap_or(0),
            }));
        }
        {
            let mut s = self.state.lock().unwrap_or_else(|e| e.into_inner());
            s.prev = raw_stats
                .as_object()
                .map(|m| m.iter().map(|(k, v)| (k.clone(), v.clone())).collect());
            s.prev_time = now;
        }
        json!({ "timestamp": now, "interfaces": items })
    }

    /// 启动网卡实时监控。
    pub fn start_nic_monitor(&self, interval_ms: Option<&Value>) -> Value {
        self.stop_nic_monitor();
        let step = core::clamp_int(interval_ms, 800, 10000, 1500) as u64;
        let (guard, cancel) = self.ctx.tasks().register("nic-monitor", "网卡流量监控");
        let run_id = {
            let mut s = self.state.lock().unwrap_or_else(|e| e.into_inner());
            s.running = true;
            s.run_id += 1;
            s.cancel = Some(cancel.clone());
            s.run_id
        };
        let module = self.clone();
        tauri::async_runtime::spawn(async move {
            let _guard = guard;
            loop {
                if cancel.is_cancelled() {
                    break;
                }
                let snap = tokio::select! {
                    _ = cancel.cancelled() => break,
                    s = module.sample_nic_traffic() => s,
                };
                if cancel.is_cancelled() {
                    break;
                }
                module.ctx.emit("nic-traffic-update", snap);
                tokio::select! {
                    _ = cancel.cancelled() => break,
                    _ = tokio::time::sleep(Duration::from_millis(step)) => {}
                }
            }
            let mut s = module.state.lock().unwrap_or_else(|e| e.into_inner());
            if s.run_id == run_id {
                s.running = false;
                s.cancel = None;
            }
        });
        json!({ "running": true })
    }

    /// 停止网卡实时监控。
    pub fn stop_nic_monitor(&self) -> Value {
        let mut s = self.state.lock().unwrap_or_else(|e| e.into_inner());
        s.run_id += 1;
        if let Some(c) = s.cancel.take() {
            c.cancel();
        }
        s.running = false;
        json!({ "running": false })
    }

    /// 读取路由表。
    pub async fn get_routing_table(&self) -> Value {
        let candidates: Vec<(&str, Vec<&str>)> = match platform() {
            "windows" => vec![("route", vec!["print", "-4"])],
            "macos" => vec![("netstat", vec!["-rn", "-f", "inet"])],
            _ => vec![("ip", vec!["route", "show"]), ("route", vec!["-n"])],
        };
        for (cmd, args) in candidates {
            let out = run_tool(cmd, &args, 3500).await;
            if !out.trim().is_empty() {
                let routes = core::parse_route_table(&out);
                if !routes.is_empty() {
                    let gw = core::extract_default_gateway(&routes);
                    return json!({ "routes": routes, "defaultGateway": gw });
                }
            }
        }
        json!({ "routes": [], "defaultGateway": Value::Null })
    }

    /// 读取主机信息。
    pub async fn get_host_info(&self) -> Value {
        let (dns_servers, rt, host, release) = tokio::join!(
            self.read_dns_servers(),
            self.get_routing_table(),
            hostname(),
            kernel_release(),
        );
        json!({
            "hostname": host,
            "platform": node_platform(),
            "release": release,
            "arch": std::env::consts::ARCH,
            "dnsServers": dns_servers,
            "defaultGateway": rt.get("defaultGateway").cloned().unwrap_or(Value::Null),
        })
    }

    async fn read_dns_servers(&self) -> Vec<String> {
        let mut seen = HashSet::new();
        let mut out = Vec::new();
        if is_windows() {
            let raw = run_tool(
                "powershell",
                &[
                    "-NoProfile",
                    "-Command",
                    "Get-DnsClientServerAddress -AddressFamily IPv4 | Select-Object -ExpandProperty ServerAddresses",
                ],
                3000,
            )
            .await;
            for line in raw.lines().map(str::trim) {
                if core::is_valid_ipv4(line) && seen.insert(line.to_string()) {
                    out.push(line.to_string());
                }
            }
            return out;
        }
        let raw = std::fs::read_to_string("/etc/resolv.conf").unwrap_or_default();
        for line in raw.lines() {
            if let Some(rest) = line.trim().strip_prefix("nameserver") {
                let ip = rest.split_whitespace().next().unwrap_or("");
                if !ip.is_empty() && seen.insert(ip.to_string()) {
                    out.push(ip.to_string());
                }
            }
        }
        if out.is_empty() && platform() == "macos" {
            let sc = run_tool("scutil", &["--dns"], 2000).await;
            for line in sc.lines() {
                if let Some((_, val)) = line.split_once("nameserver[")
                    && let Some((_, addr)) = val.split_once(':')
                {
                    let ip = addr.trim();
                    if !ip.is_empty() && seen.insert(ip.to_string()) {
                        out.push(ip.to_string());
                    }
                }
            }
        }
        out
    }

    /// 读取监听端口。
    pub async fn get_listening_ports(&self) -> Vec<Value> {
        let candidates: Vec<(&str, Vec<&str>)> = match platform() {
            "windows" => vec![("netstat", vec!["-ano"])],
            "macos" => vec![
                ("lsof", vec!["-nP", "-iTCP", "-sTCP:LISTEN"]),
                ("netstat", vec!["-anp", "tcp"]),
            ],
            _ => vec![("ss", vec!["-tulnp"]), ("netstat", vec!["-tulnp"])],
        };
        for (cmd, args) in candidates {
            let out = run_tool(cmd, &args, 4000).await;
            if !out.trim().is_empty() {
                let parsed = core::parse_listening_ports(&out);
                if !parsed.is_empty() {
                    return parsed;
                }
            }
        }
        Vec::new()
    }

    /// 查询公网出口 IP。
    pub async fn get_public_ip(&self) -> Value {
        let client = match reqwest::Client::builder()
            .timeout(Duration::from_millis(4500))
            .build()
        {
            Ok(c) => c,
            Err(e) => return json!({ "ok": false, "ip": "", "error": e.to_string() }),
        };
        let mut last_err = "无法连接公网探测服务".to_string();
        let endpoints = [
            ("https://api.ipify.org?format=json", true),
            ("https://ifconfig.me/ip", false),
        ];
        for (url, is_json) in endpoints {
            let start = std::time::Instant::now();
            match client
                .get(url)
                .header("User-Agent", "NetTestTool-Pro")
                .send()
                .await
            {
                Ok(resp) if resp.status().is_success() => {
                    let text = resp.text().await.unwrap_or_default();
                    let ip = if is_json {
                        serde_json::from_str::<Value>(&text)
                            .ok()
                            .and_then(|v| v.get("ip").and_then(Value::as_str).map(str::to_string))
                            .unwrap_or_default()
                    } else {
                        text.trim().to_string()
                    };
                    if !ip.is_empty() {
                        return json!({ "ok": true, "ip": ip, "latencyMs": start.elapsed().as_millis() as i64 });
                    }
                }
                Ok(resp) => last_err = format!("HTTP {}", resp.status().as_u16()),
                Err(e) => last_err = e.to_string(),
            }
        }
        json!({ "ok": false, "ip": "", "error": last_err })
    }

    /// 清理监控任务。
    pub fn cleanup(&self) {
        self.stop_nic_monitor();
    }
}

async fn hostname() -> String {
    if let Ok(name) = std::fs::read_to_string("/proc/sys/kernel/hostname") {
        let trimmed = name.trim();
        if !trimmed.is_empty() {
            return trimmed.to_string();
        }
    }
    for key in ["HOSTNAME", "COMPUTERNAME"] {
        if let Ok(v) = std::env::var(key)
            && !v.trim().is_empty()
        {
            return v;
        }
    }
    run_tool("hostname", &[], 1500).await.trim().to_string()
}

async fn kernel_release() -> String {
    if is_windows() {
        return run_tool(
            "powershell",
            &[
                "-NoProfile",
                "-Command",
                "[System.Environment]::OSVersion.Version.ToString()",
            ],
            2000,
        )
        .await
        .trim()
        .to_string();
    }
    run_tool("uname", &["-r"], 1500).await.trim().to_string()
}

/// 解码工具输出（供命令层使用）。
pub fn decode(bytes: &[u8]) -> String {
    decode_output(bytes)
}
