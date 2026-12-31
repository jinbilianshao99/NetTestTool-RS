//! 外部命令参数构造与白名单校验（全部使用参数数组，不拼接 shell 字符串）。

use serde_json::Value;

use super::validate::{
    clamp_int, field_str, is_valid_ipv4, is_valid_port, is_valid_target, json_i64,
};

fn is_win_platform(platform: &str) -> bool {
    platform == "windows" || platform == "win32"
}

/// 单次 Ping 参数。
pub fn ping_args(
    target: &str,
    size: Option<&Value>,
    platform: &str,
) -> Result<Vec<String>, String> {
    if !is_valid_target(target) {
        return Err("无效的 Ping 目标地址".to_string());
    }
    let bytes = clamp_int(size, 1, 65500, 32);
    Ok(if is_win_platform(platform) {
        vec![
            "-n".into(),
            "1".into(),
            "-l".into(),
            bytes.to_string(),
            target.into(),
        ]
    } else {
        vec![
            "-c".into(),
            "1".into(),
            "-s".into(),
            bytes.to_string(),
            "-W".into(),
            "2".into(),
            target.into(),
        ]
    })
}

/// 网段扫描 Ping 参数。
pub fn scan_ping_args(
    ip: &str,
    timeout_ms: Option<&Value>,
    platform: &str,
) -> Result<Vec<String>, String> {
    if !is_valid_ipv4(ip) {
        return Err("无效的扫描 IP 地址".to_string());
    }
    let ms = clamp_int(timeout_ms, 50, 10000, 500);
    Ok(if is_win_platform(platform) {
        vec![
            "-n".into(),
            "1".into(),
            "-w".into(),
            ms.to_string(),
            ip.into(),
        ]
    } else {
        let secs = ((ms as f64) / 1000.0).ceil().max(1.0) as i64;
        vec![
            "-c".into(),
            "1".into(),
            "-W".into(),
            secs.to_string(),
            "-s".into(),
            "16".into(),
            ip.into(),
        ]
    })
}

/// iPerf 服务端参数。
pub fn iperf_server_args(
    port: i64,
    protocol: &str,
    version: &str,
    bind_address: Option<&str>,
) -> Result<Vec<String>, String> {
    if !is_valid_port(port) {
        return Err("无效的端口".to_string());
    }
    if protocol != "tcp" && protocol != "udp" {
        return Err("无效的协议".to_string());
    }
    if version != "iperf2" && version != "iperf3" {
        return Err("不支持的 iPerf 版本".to_string());
    }
    let mut args = vec![
        "-s".to_string(),
        "-p".into(),
        port.to_string(),
        "-i".into(),
        "1".into(),
    ];
    if version == "iperf2" && protocol == "udp" {
        args.push("-u".into());
    }
    if let Some(addr) = bind_address
        && is_valid_ipv4(addr)
    {
        args.push("-B".into());
        args.push(addr.to_string());
    }
    Ok(args)
}

/// iPerf 客户端参数（含多流、UDP 带宽、源绑定与双向模式）。
pub fn iperf_client_args(config: &Value) -> Result<Vec<String>, String> {
    let ip = field_str(config, "ip").unwrap_or("");
    let port = json_i64(config.get("port")).unwrap_or(0);
    let protocol = field_str(config, "protocol").unwrap_or("tcp");
    let version = field_str(config, "version").unwrap_or("iperf2");
    if !is_valid_target(ip) {
        return Err("无效的服务器地址".to_string());
    }
    if !is_valid_port(port) {
        return Err("无效的端口".to_string());
    }
    if protocol != "tcp" && protocol != "udp" {
        return Err("无效的协议".to_string());
    }
    if version != "iperf2" && version != "iperf3" {
        return Err("不支持的 iPerf 版本".to_string());
    }
    let duration = clamp_int(config.get("duration"), 1, 3600, 10);
    let bandwidth = clamp_int(config.get("bandwidth"), 1, 100000, 10);
    let streams = clamp_int(config.get("parallel"), 1, 16, 1);
    let mut args = vec![
        "-c".to_string(),
        ip.to_string(),
        "-p".into(),
        port.to_string(),
        "-t".into(),
        duration.to_string(),
        "-i".into(),
        "1".into(),
    ];
    if protocol == "udp" {
        args.push("-u".into());
        args.push("-b".into());
        args.push(format!("{bandwidth}M"));
    }
    if streams > 1 {
        args.push("-P".into());
        args.push(streams.to_string());
    }
    if let Some(addr) = field_str(config, "bindAddress")
        && is_valid_ipv4(addr)
    {
        args.push("-B".into());
        args.push(addr.to_string());
    }
    if version == "iperf2" {
        let bidir = field_str(config, "bidirMode").unwrap_or("none");
        if bidir == "dual" {
            args.push("-d".into());
        } else if bidir == "tradeoff" {
            args.push("-r".into());
        }
        if (bidir == "dual" || bidir == "tradeoff")
            && let Some(listen_port) = json_i64(config.get("listenPort"))
            && is_valid_port(listen_port)
        {
            args.push("-L".into());
            args.push(listen_port.to_string());
        }
    }
    Ok(args)
}

fn udt_args(args: &mut Vec<String>, udt_config: Option<&Value>) {
    let Some(cfg) = udt_config else { return };
    let mss = clamp_int(cfg.get("packetSize"), 64, 65535, 0);
    let win = clamp_int(cfg.get("windowSize"), 1024, 1024 * 1024 * 1024, 0);
    if mss > 0 {
        args.push("--mss".into());
        args.push(mss.to_string());
    }
    if win > 0 {
        args.push("--window".into());
        args.push(win.to_string());
    }
}

/// HRUFT 发送参数。
pub fn hruft_send_args(
    ip: &str,
    port: i64,
    file_path: &str,
    udt_config: Option<&Value>,
    fast_start: bool,
) -> Result<Vec<String>, String> {
    if !is_valid_target(ip) {
        return Err("无效的目标地址".to_string());
    }
    if !is_valid_port(port) {
        return Err("无效的端口".to_string());
    }
    if file_path.is_empty() {
        return Err("无效的文件路径".to_string());
    }
    let mut args = vec![
        "send".to_string(),
        ip.into(),
        port.to_string(),
        file_path.into(),
    ];
    udt_args(&mut args, udt_config);
    if fast_start {
        args.push("--fast-start".into());
    }
    args.push("--detailed".into());
    Ok(args)
}

/// HRUFT 接收参数。
pub fn hruft_recv_args(
    port: i64,
    save_path: &str,
    udt_config: Option<&Value>,
) -> Result<Vec<String>, String> {
    if !is_valid_port(port) {
        return Err("无效的端口".to_string());
    }
    if save_path.is_empty() {
        return Err("无效的保存路径".to_string());
    }
    let mut args = vec!["recv".to_string(), port.to_string(), save_path.into()];
    udt_args(&mut args, udt_config);
    args.push("--detailed".into());
    Ok(args)
}

/// 路由追踪参数：返回 (命令名, 参数列表)。
pub fn traceroute_args(
    target: &str,
    max_hops: Option<&Value>,
    platform: &str,
    tool: &str,
) -> Result<(String, Vec<String>), String> {
    if !is_valid_target(target) {
        return Err("无效的路由追踪目标地址".to_string());
    }
    let hops = clamp_int(max_hops, 1, 64, 30);
    if is_win_platform(platform) {
        return Ok((
            "tracert".into(),
            vec![
                "-d".into(),
                "-h".into(),
                hops.to_string(),
                "-w".into(),
                "1000".into(),
                target.into(),
            ],
        ));
    }
    if tool == "tracepath" {
        return Ok((
            "tracepath".into(),
            vec!["-n".into(), "-m".into(), hops.to_string(), target.into()],
        ));
    }
    Ok((
        "traceroute".into(),
        vec![
            "-n".into(),
            "-m".into(),
            hops.to_string(),
            "-w".into(),
            "2".into(),
            target.into(),
        ],
    ))
}
