//! TCP / UDP 调试助手：TCP 客户端（含源地址绑定）、多客户端 TCP 服务端与 UDP 单播/广播/组播（reuseAddr）。

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use serde_json::{Value, json};
use socket2::{Domain, Protocol, Socket, Type};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpSocket, TcpStream, UdpSocket};
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

use crate::core;
use crate::state::Ctx;
use crate::util::now_time;

const WRITE_QUEUE_CAPACITY: usize = 256;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Mode {
    TcpClient,
    TcpServer,
    Udp,
}

struct ClientEntry {
    tx: mpsc::Sender<Vec<u8>>,
    addr: String,
    connected_at: String,
    cancel: CancellationToken,
}

#[derive(Default)]
struct Stats {
    tx_bytes: u64,
    rx_bytes: u64,
    tx_packets: u64,
    rx_packets: u64,
}

#[derive(Default)]
struct SocketState {
    mode: Option<Mode>,
    running: bool,
    conn_id: u64,
    client_tx: Option<mpsc::Sender<Vec<u8>>>,
    client_peer: String,
    client_cancel: Option<CancellationToken>,
    server_cancel: Option<CancellationToken>,
    clients: HashMap<String, ClientEntry>,
    client_seq: u64,
    udp: Option<Arc<UdpSocket>>,
    udp_cancel: Option<CancellationToken>,
    stats: Stats,
}

/// Socket 调试模块。
#[derive(Clone)]
pub struct SocketModule {
    ctx: Ctx,
    state: Arc<Mutex<SocketState>>,
}

fn encode_payload(payload: &str, format: &str, append_newline: &str) -> Result<Vec<u8>, String> {
    let mut buf = match format.to_ascii_lowercase().as_str() {
        "hex" => core::parse_hex_string(payload)?,
        "ascii" => payload.chars().map(|c| (c as u32 & 0xFF) as u8).collect(),
        _ => payload.as_bytes().to_vec(),
    };
    if append_newline == "crlf" {
        buf.extend_from_slice(b"\r\n");
    } else if append_newline == "lf" {
        buf.push(b'\n');
    }
    Ok(buf)
}

fn ascii_preview(buf: &[u8]) -> String {
    buf.iter()
        .map(|&b| {
            if (32..=126).contains(&b) || b == b'\t' || b == b'\n' || b == b'\r' {
                b as char
            } else {
                '.'
            }
        })
        .collect()
}

fn bind_udp_reusable(bind_ip: Ipv4Addr, port: u16) -> std::io::Result<UdpSocket> {
    let socket = Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP))?;
    socket.set_reuse_address(true)?;
    socket.set_nonblocking(true)?;
    let addr = SocketAddr::new(IpAddr::V4(bind_ip), port);
    socket.bind(&addr.into())?;
    let std_udp: std::net::UdpSocket = socket.into();
    UdpSocket::from_std(std_udp)
}

async fn connect_tcp_with_bind(
    host: &str,
    port: u16,
    local_bind: Option<Ipv4Addr>,
) -> std::io::Result<TcpStream> {
    let Some(bind_ip) = local_bind else {
        return TcpStream::connect((host, port)).await;
    };
    let mut addrs = tokio::net::lookup_host((host, port)).await?;
    let target = addrs.find(SocketAddr::is_ipv4).ok_or_else(|| {
        std::io::Error::new(
            std::io::ErrorKind::AddrNotAvailable,
            "未解析到 IPv4 目标地址",
        )
    })?;
    let sock = TcpSocket::new_v4()?;
    sock.bind(SocketAddr::new(IpAddr::V4(bind_ip), 0))?;
    sock.connect(target).await
}

impl SocketModule {
    /// 新建 Socket 调试模块。
    pub fn new(ctx: Ctx) -> Self {
        Self {
            ctx,
            state: Arc::new(Mutex::new(SocketState::default())),
        }
    }

    fn stats_payload(&self) -> Value {
        let s = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let is_udp = s.mode == Some(Mode::Udp);
        json!({
            "txBytes": s.stats.tx_bytes,
            "rxBytes": s.stats.rx_bytes,
            "txPackets": s.stats.tx_packets,
            "rxPackets": s.stats.rx_packets,
            "unitType": if is_udp { "datagram" } else { "chunk" },
            "txWrites": s.stats.tx_packets,
            "rxChunks": s.stats.rx_packets,
        })
    }

    /// 重置统计。
    pub fn reset_stats(&self) {
        {
            let mut s = self.state.lock().unwrap_or_else(|e| e.into_inner());
            s.stats = Stats::default();
        }
        let payload = self.stats_payload();
        self.ctx.emit("sock:stats", payload);
    }

    fn emit_clients(&self) {
        let list: Vec<Value> = {
            let s = self.state.lock().unwrap_or_else(|e| e.into_inner());
            s.clients
                .iter()
                .map(|(id, c)| json!({ "id": id, "addr": c.addr, "connectedAt": c.connected_at }))
                .collect()
        };
        self.ctx.emit("sock:clients", list);
    }

    fn emit_data(&self, direction: &str, peer: &str, buf: &[u8]) {
        let is_udp = {
            let mut s = self.state.lock().unwrap_or_else(|e| e.into_inner());
            if direction == "rx" {
                s.stats.rx_bytes += buf.len() as u64;
                s.stats.rx_packets += 1;
            } else {
                s.stats.tx_bytes += buf.len() as u64;
                s.stats.tx_packets += 1;
            }
            s.mode == Some(Mode::Udp)
        };
        let payload = json!({
            "direction": direction,
            "peer": peer,
            "bytes": buf.len(),
            "unitType": if is_udp { "datagram" } else { "chunk" },
            "hex": core::buffer_to_hex(buf, " "),
            "utf8": String::from_utf8_lossy(buf),
            "ascii": ascii_preview(buf),
            "timestamp": now_time(),
        });
        self.ctx.emit("sock:stats", self.stats_payload());
        self.ctx.emit("sock:data", payload);
    }

    /// 停止当前连接/服务并推送状态事件。
    pub fn stop(&self) {
        self.stop_with(false);
    }

    fn stop_with(&self, silent: bool) {
        let (was_running, cancels) = {
            let mut s = self.state.lock().unwrap_or_else(|e| e.into_inner());
            let was = s.running;
            s.running = false;
            s.mode = None;
            s.conn_id += 1;
            let mut cancels = Vec::new();
            if let Some(c) = s.client_cancel.take() {
                cancels.push(c);
            }
            if let Some(c) = s.server_cancel.take() {
                cancels.push(c);
            }
            if let Some(c) = s.udp_cancel.take() {
                cancels.push(c);
            }
            for (_, c) in s.clients.drain() {
                cancels.push(c.cancel);
            }
            s.client_tx = None;
            s.client_peer.clear();
            s.udp = None;
            (was, cancels)
        };
        for c in cancels {
            c.cancel();
        }
        self.emit_clients();
        if was_running && !silent {
            self.ctx.emit(
                "sock:status",
                json!({ "running": false, "mode": Value::Null, "message": "连接 / 服务已关闭" }),
            );
        }
    }

    /// 启动调试模式。
    pub async fn start(&self, config: &Value) -> Value {
        self.stop_with(true);
        let mode = config
            .get("mode")
            .and_then(Value::as_str)
            .unwrap_or("tcp-client");
        let host = config
            .get("host")
            .and_then(Value::as_str)
            .unwrap_or("127.0.0.1")
            .trim()
            .to_string();
        let port = core::json_i64(config.get("port")).unwrap_or(8080);
        let local_address = config
            .get("localAddress")
            .and_then(Value::as_str)
            .unwrap_or("")
            .trim();
        let local_port = core::json_i64(config.get("localPort")).unwrap_or(0);
        let udp_broadcast = config
            .get("udpBroadcast")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let multicast_group = config
            .get("multicastGroup")
            .and_then(Value::as_str)
            .unwrap_or("")
            .trim();
        let safe_bind_ip: Option<Ipv4Addr> =
            if !local_address.is_empty() && core::is_valid_ipv4(local_address) {
                local_address.parse::<Ipv4Addr>().ok()
            } else {
                None
            };
        match mode {
            "tcp-client" => {
                if !core::is_valid_target(&host) {
                    return json!({ "ok": false, "error": "无效的目标地址" });
                }
                if !core::is_valid_port(port) {
                    return json!({ "ok": false, "error": "无效的目标端口" });
                }
                let stream = match tokio::time::timeout(
                    Duration::from_millis(8000),
                    connect_tcp_with_bind(&host, port as u16, safe_bind_ip),
                )
                .await
                {
                    Ok(Ok(s)) => s,
                    Ok(Err(e)) => {
                        let msg = format!("TCP 客户端错误: {e}");
                        self.ctx.emit(
                            "sock:status",
                            json!({ "running": false, "mode": Value::Null, "error": msg }),
                        );
                        return json!({ "ok": false, "error": msg });
                    }
                    Err(_) => {
                        let msg = "TCP 客户端错误: TCP 连接超时".to_string();
                        self.ctx.emit(
                            "sock:status",
                            json!({ "running": false, "mode": Value::Null, "error": msg }),
                        );
                        return json!({ "ok": false, "error": msg });
                    }
                };
                let peer_addr = stream.peer_addr().ok();
                let peer = match peer_addr {
                    Some(a) => a.to_string(),
                    None => format!("{host}:{port}"),
                };
                let (mut reader, mut writer) = stream.into_split();
                let (tx, mut rx) = mpsc::channel::<Vec<u8>>(WRITE_QUEUE_CAPACITY);
                let (task_guard, cancel) = self
                    .ctx
                    .tasks()
                    .register("socket", &format!("TCP Client {peer}"));
                let conn_id = {
                    let mut s = self.state.lock().unwrap_or_else(|e| e.into_inner());
                    s.conn_id += 1;
                    s.running = true;
                    s.mode = Some(Mode::TcpClient);
                    s.client_tx = Some(tx);
                    s.client_peer = peer.clone();
                    s.client_cancel = Some(cancel.clone());
                    s.conn_id
                };
                let module = self.clone();
                let writer_cancel = cancel.clone();
                tauri::async_runtime::spawn(async move {
                    loop {
                        tokio::select! {
                            _ = writer_cancel.cancelled() => break,
                            msg = rx.recv() => match msg {
                                Some(buf) => {
                                    if let Err(e) = writer.write_all(&buf).await {
                                        module.ctx.emit(
                                            "sock:status",
                                            json!({ "running": false, "mode": Value::Null, "error": format!("TCP 客户端错误: {e}") }),
                                        );
                                        writer_cancel.cancel();
                                        break;
                                    }
                                }
                                None => break,
                            }
                        }
                    }
                    let _ = writer.shutdown().await;
                });
                let module = self.clone();
                let read_cancel = cancel.clone();
                let peer_for_read = peer.clone();
                tauri::async_runtime::spawn(async move {
                    let _guard = task_guard;
                    let mut buf = vec![0u8; 65536];
                    loop {
                        tokio::select! {
                            _ = read_cancel.cancelled() => break,
                            r = reader.read(&mut buf) => match r {
                                Ok(0) => break,
                                Ok(n) => module.emit_data("rx", &peer_for_read, &buf[..n]),
                                Err(e) => {
                                    let is_current = module
                                        .state
                                        .lock()
                                        .unwrap_or_else(|e| e.into_inner())
                                        .conn_id
                                        == conn_id;
                                    if is_current {
                                        module.ctx.emit(
                                            "sock:status",
                                            json!({ "running": false, "mode": Value::Null, "error": format!("TCP 客户端错误: {e}") }),
                                        );
                                    }
                                    break;
                                }
                            }
                        }
                    }
                    let was_cancelled = read_cancel.is_cancelled();
                    read_cancel.cancel();
                    let still_current = {
                        let mut s = module.state.lock().unwrap_or_else(|e| e.into_inner());
                        if s.conn_id == conn_id && s.mode == Some(Mode::TcpClient) {
                            s.running = false;
                            s.mode = None;
                            s.client_tx = None;
                            s.client_cancel = None;
                            true
                        } else {
                            false
                        }
                    };
                    if still_current && !was_cancelled {
                        module.ctx.emit(
                            "sock:status",
                            json!({ "running": false, "mode": Value::Null, "message": "TCP 连接已断开" }),
                        );
                    }
                });
                self.ctx.emit(
                    "sock:status",
                    json!({ "running": true, "mode": "tcp-client", "message": format!("已连接到 TCP {peer}") }),
                );
                json!({ "ok": true, "message": format!("已连接到 {peer}") })
            }
            "tcp-server" => {
                if !core::is_valid_port(port) {
                    return json!({ "ok": false, "error": "无效的监听端口" });
                }
                let bind_ip_str = safe_bind_ip
                    .map(|ip| ip.to_string())
                    .unwrap_or_else(|| "0.0.0.0".to_string());
                let bind_addr = format!("{bind_ip_str}:{port}");
                let listener = match TcpListener::bind(&bind_addr).await {
                    Ok(l) => l,
                    Err(e) => {
                        let msg = format!("TCP 服务启动失败: {e}");
                        self.ctx.emit(
                            "sock:status",
                            json!({ "running": false, "mode": Value::Null, "error": e.to_string() }),
                        );
                        return json!({ "ok": false, "error": msg });
                    }
                };
                let (task_guard, cancel) = self
                    .ctx
                    .tasks()
                    .register("socket", &format!("TCP Server {bind_addr}"));
                {
                    let mut s = self.state.lock().unwrap_or_else(|e| e.into_inner());
                    s.conn_id += 1;
                    s.running = true;
                    s.mode = Some(Mode::TcpServer);
                    s.server_cancel = Some(cancel.clone());
                }
                let module = self.clone();
                tauri::async_runtime::spawn(async move {
                    let _guard = task_guard;
                    loop {
                        tokio::select! {
                            _ = cancel.cancelled() => break,
                            accepted = listener.accept() => match accepted {
                                Ok((stream, addr)) => {
                                    module.handle_client(stream, addr, cancel.clone());
                                }
                                Err(e) => {
                                    module.ctx.emit(
                                        "sock:event",
                                        json!({ "message": format!("TCP 接受连接失败: {e}") }),
                                    );
                                    break;
                                }
                            }
                        }
                    }
                });
                self.ctx.emit(
                    "sock:status",
                    json!({ "running": true, "mode": "tcp-server", "message": format!("TCP 服务端监听中 {bind_addr}") }),
                );
                json!({ "ok": true, "message": format!("TCP 服务端已监听 {bind_addr}") })
            }
            "udp" => {
                let bind_port = if local_port > 0 {
                    core::clamp_int(config.get("localPort"), 0, 65535, 0) as u16
                } else {
                    0
                };
                let bind_ip = safe_bind_ip.unwrap_or(Ipv4Addr::UNSPECIFIED);
                let socket = match bind_udp_reusable(bind_ip, bind_port) {
                    Ok(s) => Arc::new(s),
                    Err(e) => {
                        let msg = format!("UDP 绑定失败: {e}");
                        self.ctx.emit(
                            "sock:status",
                            json!({ "running": false, "mode": Value::Null, "error": e.to_string() }),
                        );
                        return json!({ "ok": false, "error": msg });
                    }
                };
                if udp_broadcast && let Err(e) = socket.set_broadcast(true) {
                    let msg = format!("UDP 组播/广播设置失败: {e}");
                    self.ctx.emit(
                        "sock:status",
                        json!({ "running": false, "mode": Value::Null, "error": e.to_string() }),
                    );
                    return json!({ "ok": false, "error": msg });
                }
                let mut mc_group: Option<Ipv4Addr> = None;
                if !multicast_group.is_empty()
                    && core::is_valid_ipv4(multicast_group)
                    && let Ok(group) = multicast_group.parse::<Ipv4Addr>()
                {
                    if let Err(e) = socket.join_multicast_v4(group, bind_ip) {
                        let msg = format!("UDP 组播/广播设置失败: {e}");
                        self.ctx.emit(
                            "sock:status",
                            json!({ "running": false, "mode": Value::Null, "error": e.to_string() }),
                        );
                        return json!({ "ok": false, "error": msg });
                    }
                    mc_group = Some(group);
                }
                let bound_port = socket.local_addr().map(|a| a.port()).unwrap_or(0);
                let (task_guard, cancel) = self
                    .ctx
                    .tasks()
                    .register("socket", &format!("UDP :{bound_port}"));
                {
                    let mut s = self.state.lock().unwrap_or_else(|e| e.into_inner());
                    s.conn_id += 1;
                    s.running = true;
                    s.mode = Some(Mode::Udp);
                    s.udp = Some(socket.clone());
                    s.udp_cancel = Some(cancel.clone());
                }
                let module = self.clone();
                let recv_cancel = cancel.clone();
                tauri::async_runtime::spawn(async move {
                    let _guard = task_guard;
                    let mut buf = vec![0u8; 65535];
                    loop {
                        tokio::select! {
                            _ = recv_cancel.cancelled() => break,
                            r = socket.recv_from(&mut buf) => match r {
                                Ok((n, addr)) => module.emit_data("rx", &addr.to_string(), &buf[..n]),
                                Err(e) => {
                                    module.ctx.emit(
                                        "sock:event",
                                        json!({ "message": format!("UDP 接收错误: {e}") }),
                                    );
                                    break;
                                }
                            }
                        }
                    }
                    if let Some(group) = mc_group {
                        let _ = socket.leave_multicast_v4(group, bind_ip);
                    }
                });
                let mc_note = mc_group.map(|g| format!(" · 组播 {g}")).unwrap_or_default();
                let msg = format!(
                    "UDP 已绑定 {bind_ip}:{bound_port}{}{mc_note}",
                    if udp_broadcast { " · 广播" } else { "" }
                );
                self.ctx.emit(
                    "sock:status",
                    json!({ "running": true, "mode": "udp", "boundPort": bound_port, "message": msg }),
                );
                json!({ "ok": true, "boundPort": bound_port, "message": msg })
            }
            _ => json!({ "ok": false, "error": format!("不支持的调试模式: {mode}") }),
        }
    }

    fn handle_client(&self, stream: TcpStream, addr: SocketAddr, server_cancel: CancellationToken) {
        let id = {
            let mut s = self.state.lock().unwrap_or_else(|e| e.into_inner());
            s.client_seq += 1;
            format!("c{}", s.client_seq)
        };
        let connected_at = now_time();
        let (mut reader, mut writer) = stream.into_split();
        let (tx, mut rx) = mpsc::channel::<Vec<u8>>(WRITE_QUEUE_CAPACITY);
        let cancel = CancellationToken::new();
        let addr_str = addr.to_string();
        {
            let mut s = self.state.lock().unwrap_or_else(|e| e.into_inner());
            s.clients.insert(
                id.clone(),
                ClientEntry {
                    tx,
                    addr: addr_str.clone(),
                    connected_at,
                    cancel: cancel.clone(),
                },
            );
        }
        self.emit_clients();
        self.ctx.emit(
            "sock:event",
            json!({ "message": format!("客户端上线 [{id}] {addr_str}") }),
        );
        let cancel_writer = cancel.clone();
        let server_cancel_writer = server_cancel.clone();
        tauri::async_runtime::spawn(async move {
            loop {
                tokio::select! {
                    _ = cancel_writer.cancelled() => break,
                    _ = server_cancel_writer.cancelled() => break,
                    msg = rx.recv() => match msg {
                        Some(buf) => {
                            if writer.write_all(&buf).await.is_err() {
                                break;
                            }
                        }
                        None => break,
                    }
                }
            }
            let _ = writer.shutdown().await;
        });
        let module_read = self.clone();
        let id_read = id.clone();
        let cancel_read = cancel.clone();
        let peer_label = format!("[{id}] {addr_str}");
        tauri::async_runtime::spawn(async move {
            let mut buf = vec![0u8; 65536];
            loop {
                tokio::select! {
                    _ = cancel_read.cancelled() => break,
                    _ = server_cancel.cancelled() => break,
                    r = reader.read(&mut buf) => match r {
                        Ok(0) => break,
                        Ok(n) => module_read.emit_data("rx", &peer_label, &buf[..n]),
                        Err(_) => break,
                    }
                }
            }
            let removed = {
                let mut s = module_read.state.lock().unwrap_or_else(|e| e.into_inner());
                s.clients.remove(&id_read).is_some()
            };
            if removed {
                module_read.emit_clients();
                module_read.ctx.emit(
                    "sock:event",
                    json!({ "message": format!("客户端断开 [{id_read}] {addr_str}") }),
                );
            }
        });
    }

    /// 发送数据。
    pub async fn send(&self, config: &Value) -> Value {
        let (running, mode, has_client) = {
            let s = self.state.lock().unwrap_or_else(|e| e.into_inner());
            (s.running, s.mode, s.client_tx.is_some())
        };
        if !running {
            return json!({ "ok": false, "error": "请先建立连接或启动监听" });
        }
        let payload = config.get("payload").and_then(Value::as_str).unwrap_or("");
        let format = config
            .get("format")
            .and_then(Value::as_str)
            .unwrap_or("utf8");
        let append_newline = config
            .get("appendNewline")
            .and_then(Value::as_str)
            .unwrap_or("none");
        let buf = match encode_payload(payload, format, append_newline) {
            Ok(b) => b,
            Err(e) => return json!({ "ok": false, "error": e }),
        };
        if buf.is_empty() {
            return json!({ "ok": false, "error": "发送内容为空" });
        }
        match mode {
            Some(Mode::TcpClient) if has_client => {
                let (tx, peer) = {
                    let s = self.state.lock().unwrap_or_else(|e| e.into_inner());
                    (s.client_tx.clone(), s.client_peer.clone())
                };
                if let Some(tx) = tx
                    && tx.send(buf.clone()).await.is_ok()
                {
                    self.emit_data("tx", &peer, &buf);
                    return json!({ "ok": true, "bytes": buf.len() });
                }
                json!({ "ok": false, "error": "连接已关闭" })
            }
            Some(Mode::TcpServer) => {
                let target_client_id = config
                    .get("targetClientId")
                    .and_then(Value::as_str)
                    .unwrap_or("all");
                let targets: Vec<(String, mpsc::Sender<Vec<u8>>, String)> = {
                    let s = self.state.lock().unwrap_or_else(|e| e.into_inner());
                    if s.clients.is_empty() {
                        return json!({ "ok": false, "error": "当前没有已连接的客户端" });
                    }
                    if target_client_id == "all" {
                        s.clients
                            .iter()
                            .map(|(id, c)| (id.clone(), c.tx.clone(), c.addr.clone()))
                            .collect()
                    } else {
                        match s.clients.get(target_client_id) {
                            Some(c) => {
                                vec![(target_client_id.to_string(), c.tx.clone(), c.addr.clone())]
                            }
                            None => return json!({ "ok": false, "error": "目标客户端已断开" }),
                        }
                    }
                };
                let mut sent_count = 0usize;
                for (id, tx, addr) in targets {
                    if tx.send(buf.clone()).await.is_ok() {
                        sent_count += 1;
                        self.emit_data("tx", &format!("[{id}] {addr}"), &buf);
                    }
                }
                json!({ "ok": true, "bytes": buf.len(), "count": sent_count })
            }
            Some(Mode::Udp) => {
                let udp_host = config
                    .get("udpHost")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .trim();
                let udp_port = core::json_i64(config.get("udpPort")).unwrap_or(0);
                if !core::is_valid_target(udp_host) {
                    return json!({ "ok": false, "error": "无效的 UDP 目标地址" });
                }
                if !core::is_valid_port(udp_port) {
                    return json!({ "ok": false, "error": "无效的 UDP 目标端口" });
                }
                let socket = {
                    let s = self.state.lock().unwrap_or_else(|e| e.into_inner());
                    s.udp.clone()
                };
                let Some(socket) = socket else {
                    return json!({ "ok": false, "error": "当前状态不可发送" });
                };
                match socket.send_to(&buf, (udp_host, udp_port as u16)).await {
                    Ok(_) => {
                        self.emit_data("tx", &format!("{udp_host}:{udp_port}"), &buf);
                        json!({ "ok": true, "bytes": buf.len() })
                    }
                    Err(e) => json!({ "ok": false, "error": e.to_string() }),
                }
            }
            _ => json!({ "ok": false, "error": "当前状态不可发送" }),
        }
    }

    /// 踢出指定客户端。
    pub fn kick_client(&self, client_id: &str) -> Value {
        let removed = {
            let mut s = self.state.lock().unwrap_or_else(|e| e.into_inner());
            s.clients.remove(client_id)
        };
        match removed {
            Some(c) => {
                c.cancel.cancel();
                self.emit_clients();
                json!({ "ok": true })
            }
            None => json!({ "ok": false }),
        }
    }

    /// 清理。
    pub fn cleanup(&self) {
        self.stop_with(true);
    }
}
