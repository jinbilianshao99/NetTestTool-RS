//! 格式化与展示辅助：文件大小、端口服务名、OUI 厂商、退出码与错误提示。

use super::validate::is_valid_port;

/// 字节数 → 人类可读大小。
pub fn format_file_size(bytes: f64) -> String {
    if !bytes.is_finite() || bytes <= 0.0 {
        return "0 B".to_string();
    }
    let units = ["B", "KB", "MB", "GB", "TB"];
    let mut idx = ((bytes.ln() / 1024f64.ln()).floor() as usize).min(units.len() - 1);
    let mut value = bytes / 1024f64.powi(idx as i32);
    if value >= 1024.0 && idx < units.len() - 1 {
        idx += 1;
        value /= 1024.0;
    }
    format!("{value:.2} {}", units[idx])
}

/// 单位换算（B/KB/MB/GB/TB）。
pub fn to_bytes(value: f64, unit: &str) -> f64 {
    if !value.is_finite() || value < 0.0 {
        return 0.0;
    }
    let mult = match unit.to_ascii_uppercase().as_str() {
        "KB" => 1024f64,
        "MB" => 1024f64.powi(2),
        "GB" => 1024f64.powi(3),
        "TB" => 1024f64.powi(4),
        _ => 1.0,
    };
    value * mult
}

/// 常见端口服务名。
pub fn lookup_port_service(port: i64) -> &'static str {
    match port {
        20 => "FTP-Data",
        21 => "FTP",
        22 => "SSH",
        23 => "Telnet",
        25 => "SMTP",
        53 => "DNS",
        67 => "DHCP",
        80 => "HTTP",
        110 => "POP3",
        123 => "NTP",
        135 => "MSRPC",
        139 => "NetBIOS",
        143 => "IMAP",
        161 => "SNMP",
        389 => "LDAP",
        443 => "HTTPS",
        445 => "SMB",
        465 => "SMTPS",
        514 => "Syslog",
        554 => "RTSP",
        587 => "SMTP-Sub",
        636 => "LDAPS",
        873 => "rsync",
        993 => "IMAPS",
        995 => "POP3S",
        1080 => "SOCKS",
        1433 => "MSSQL",
        1521 => "Oracle",
        1883 => "MQTT",
        2049 => "NFS",
        2181 => "ZooKeeper",
        2375 => "Docker",
        2376 => "Docker-TLS",
        3000 => "Web/Dev",
        3128 => "Squid",
        3306 => "MySQL",
        3389 => "RDP",
        4369 => "EPMD",
        5000 => "UPnP/Dev",
        5173 => "Vite",
        5201 => "iPerf",
        5202 => "HRUFT",
        5432 => "PostgreSQL",
        5672 => "AMQP",
        5900 => "VNC",
        6379 => "Redis",
        6443 => "K8s-API",
        7000 => "FRP",
        8000 => "HTTP-Alt",
        8080 => "HTTP-Proxy",
        8443 => "HTTPS-Alt",
        8888 => "HTTP-Alt",
        9000 => "FastCGI/MinIO",
        9090 => "Prometheus",
        9200 => "Elasticsearch",
        11211 => "Memcached",
        27017 => "MongoDB",
        _ => "Unknown",
    }
}

/// 规范化 MAC 地址为 AA:BB:CC:DD:EE:FF。
pub fn normalize_mac(mac: &str) -> String {
    let hex: String = mac
        .chars()
        .filter(|c| c.is_ascii_hexdigit())
        .collect::<String>()
        .to_ascii_uppercase();
    if hex.len() != 12 {
        return mac.trim().to_string();
    }
    hex.as_bytes()
        .chunks(2)
        .map(|c| String::from_utf8_lossy(c).to_string())
        .collect::<Vec<_>>()
        .join(":")
}

const OUI_VENDORS: &[(&str, &str)] = &[
    ("000569", "VMware"),
    ("000C29", "VMware"),
    ("001C14", "VMware"),
    ("005056", "VMware"),
    ("080027", "VirtualBox"),
    ("525400", "QEMU / KVM"),
    ("00155D", "Microsoft Hyper-V"),
    ("00163E", "Xen / Cloud"),
    ("0242AC", "Docker"),
    ("000393", "Apple"),
    ("001B63", "Apple"),
    ("002500", "Apple"),
    ("28CFDA", "Apple"),
    ("3C0754", "Apple"),
    ("A483E7", "Apple"),
    ("ACBC32", "Apple"),
    ("BC926B", "Apple"),
    ("D02598", "Apple"),
    ("F01898", "Apple"),
    ("F45C89", "Apple"),
    ("F8FFC2", "Apple"),
    ("001B21", "Intel"),
    ("3C970E", "Intel"),
    ("4851B7", "Intel"),
    ("8C8D28", "Intel"),
    ("A4C494", "Intel"),
    ("D43D7E", "Intel"),
    ("F48C50", "Intel"),
    ("00E04C", "Realtek"),
    ("52544C", "Realtek"),
    ("74DA38", "Edimax / Realtek"),
    ("001018", "Broadcom"),
    ("B827EB", "Raspberry Pi"),
    ("DCA632", "Raspberry Pi"),
    ("E45F01", "Raspberry Pi"),
    ("28CDC1", "Raspberry Pi"),
    ("D83ADD", "Raspberry Pi"),
    ("000AEB", "TP-Link"),
    ("14CC20", "TP-Link"),
    ("50C7BF", "TP-Link"),
    ("60E327", "TP-Link"),
    ("98DED0", "TP-Link"),
    ("B0BE76", "TP-Link"),
    ("C025E9", "TP-Link"),
    ("F4F26D", "TP-Link"),
    ("001E10", "Huawei"),
    ("00464B", "Huawei"),
    ("2469A5", "Huawei"),
    ("4846FB", "Huawei"),
    ("70723C", "Huawei"),
    ("88CEFA", "Huawei"),
    ("C8D15E", "Huawei"),
    ("E0247F", "Huawei"),
    ("0017DF", "Cisco"),
    ("001E13", "Cisco"),
    ("002699", "Cisco"),
    ("F4CFE2", "Cisco"),
    ("00146C", "Netgear"),
    ("20E52A", "Netgear"),
    ("A00460", "Netgear"),
    ("C03F0E", "Netgear"),
    ("000C43", "ASUS / Ralink"),
    ("04D4C4", "ASUS"),
    ("1C872C", "ASUS"),
    ("2C4D54", "ASUS"),
    ("50465D", "ASUS"),
    ("AC9E17", "ASUS"),
    ("00156D", "Ubiquiti"),
    ("0418D6", "Ubiquiti"),
    ("24A43C", "Ubiquiti"),
    ("788A20", "Ubiquiti"),
    ("802AA8", "Ubiquiti"),
    ("F09FC2", "Ubiquiti"),
    ("4C5E0C", "MikroTik"),
    ("64D154", "MikroTik"),
    ("B869F4", "MikroTik"),
    ("D4CA6D", "MikroTik"),
    ("00179A", "D-Link"),
    ("1C7EE5", "D-Link"),
    ("C8BE19", "D-Link"),
    ("009EC8", "Xiaomi"),
    ("286C07", "Xiaomi"),
    ("34CE00", "Xiaomi"),
    ("640980", "Xiaomi"),
    ("7C1DD9", "Xiaomi"),
    ("F8A45F", "Xiaomi"),
    ("240AC4", "Espressif (ESP)"),
    ("30AEA4", "Espressif (ESP)"),
    ("84CCA8", "Espressif (ESP)"),
    ("A4CF12", "Espressif (ESP)"),
    ("C44F33", "Espressif (ESP)"),
    ("ECFABC", "Espressif (ESP)"),
    ("001132", "Synology"),
    ("9009D0", "Synology"),
    ("001422", "Dell"),
    ("18A99B", "Dell"),
    ("D4BED9", "Dell"),
    ("001CC4", "HP"),
    ("3CD92B", "HP"),
    ("9457A5", "HP"),
    ("0021CC", "Lenovo"),
    ("54EE75", "Lenovo"),
    ("C85B76", "Lenovo"),
    ("001599", "Samsung"),
    ("5C0A5B", "Samsung"),
    ("8C7712", "Samsung"),
    ("CC07AB", "Samsung"),
    ("3C5AB4", "Google"),
    ("546009", "Google"),
    ("F4F5D8", "Google"),
    ("2857BE", "Hikvision"),
    ("4419B6", "Hikvision"),
    ("C056E3", "Hikvision"),
];

/// 按 OUI 前缀识别厂商；本地管理地址（LAA）标记为随机/虚拟 MAC。
pub fn lookup_vendor(mac: &str) -> String {
    let hex: String = mac
        .chars()
        .filter(|c| c.is_ascii_hexdigit())
        .collect::<String>()
        .to_ascii_uppercase();
    if hex.len() < 6 {
        return "Unknown".to_string();
    }
    let prefix = &hex[..6];
    if let Some((_, vendor)) = OUI_VENDORS.iter().find(|(oui, _)| *oui == prefix) {
        return (*vendor).to_string();
    }
    if let Ok(first_byte) = u8::from_str_radix(&prefix[..2], 16)
        && (first_byte & 0x02) != 0
        && (first_byte & 0x01) == 0
    {
        return "随机 / 虚拟 MAC".to_string();
    }
    "Unknown".to_string()
}

/// 识别常见虚拟网卡类型（大小写不敏感，与 Electron 版规则一致）。
pub fn detect_virtual_interface(name: &str, mac: &str) -> (bool, String) {
    use std::sync::LazyLock;
    static PATTERNS: LazyLock<Vec<(regex::Regex, &'static str)>> = LazyLock::new(|| {
        [
            (r"(?i)^(lo|lo\d+|Loopback)", "环回接口"),
            (r"(?i)^(docker\d*|br-[0-9a-f]+|veth[0-9a-f]+)", "Docker / 容器"),
            (r"(?i)^(vmnet\d*|VMware)", "VMware"),
            (r"(?i)^(vboxnet\d*|VirtualBox)", "VirtualBox"),
            (r"(?i)^(vEthernet|Hyper-V|WSL)", "Hyper-V / WSL"),
            (r"(?i)^(virbr\d*|vnet\d*|tap\d*)", "KVM / 桥接"),
            (
                r"(?i)^(utun\d*|tun\d*|wg\d*|tailscale\d*|zt\w+|ppp\d*|WireGuard|OpenVPN|Clash|Meta)",
                "VPN / 隧道",
            ),
        ]
        .into_iter()
        .map(|(pat, label)| (regex::Regex::new(pat).expect("内置正则有效"), label))
        .collect()
    });
    for (re, label) in PATTERNS.iter() {
        if re.is_match(name) {
            return (true, (*label).to_string());
        }
    }
    let vendor = lookup_vendor(mac);
    if ["VMware", "VirtualBox", "QEMU", "Hyper-V", "Docker", "Xen"]
        .iter()
        .any(|v| vendor.contains(v))
    {
        return (true, vendor);
    }
    (false, String::new())
}

/// 自动更新状态 → 面向用户的一行提示。
pub fn updater_message(state: &str, version: Option<&str>) -> serde_json::Value {
    let message = match state {
        "downloaded" => format!(
            "新版本 {} 已就绪，退出应用时将自动安装",
            version.unwrap_or("")
        ),
        "available" => "发现新版本，正在后台下载…".to_string(),
        "up-to-date" => "已是最新版本".to_string(),
        "error" => format!("检查更新失败: {}", version.unwrap_or("未知错误")),
        _ => String::new(),
    };
    serde_json::json!({
        "state": if state.is_empty() { "unknown" } else { state },
        "version": version,
        "message": message,
    })
}

/// Windows NTSTATUS 致命退出码翻译。
pub fn format_native_exit_code(code: i64) -> String {
    if code == 0 {
        return String::new();
    }
    let unsigned = code as u32;
    match unsigned {
        0xC000_0135 => "缺少运行时依赖 DLL (0xC0000135 / STATUS_DLL_NOT_FOUND)".to_string(),
        0xC000_007B => {
            "二进制架构或运行时不兼容 (0xC000007B / STATUS_INVALID_IMAGE_FORMAT)".to_string()
        }
        0xC000_0142 => "DLL 初始化失败 (0xC0000142 / STATUS_DLL_INIT_FAILED)".to_string(),
        0xC000_0005 => "程序访问冲突崩溃 (0xC0000005 / STATUS_ACCESS_VIOLATION)".to_string(),
        _ => format!("退出码 {code}"),
    }
}

/// iPerf 错误文本 → 中文提示。
pub fn format_iperf_error(text: &str) -> Option<String> {
    let t = text.trim();
    if t.is_empty() {
        return None;
    }
    let hints: &[(&str, &str)] = &[
        (
            "Connection refused",
            "❌ 连接被拒绝 - 请检查服务端是否已启动",
        ),
        (
            "No route to host",
            "❌ 无法到达主机 - 请检查网络连接和IP地址",
        ),
        (
            "Address already in use",
            "❌ 端口已被占用 - 请更换端口或关闭占用该端口的程序",
        ),
        (
            "Permission denied",
            "❌ 权限不足 - 某些端口可能需要管理员权限或端口已被其他进程独占",
        ),
        (
            "Cannot assign requested address",
            "❌ 无法绑定指定的本地地址 - 请检查绑定 IP 是否属于本机网卡",
        ),
        (
            "expected reverse connect did not occur",
            "❌ 双向测试反向连接失败 - 请检查对端防火墙或指定独立的反向监听端口 (-L)",
        ),
        (
            "listener bind failed",
            "❌ 服务端端口绑定失败 - 请检查端口是否被占用或绑定 IP 是否有效",
        ),
        (
            "GLIBC_",
            "❌ 内置 iPerf 与当前系统 GLIBC 版本不兼容 - 请安装系统版 iperf (如 sudo apt install iperf)",
        ),
    ];
    for (needle, hint) in hints {
        if t.contains(needle) {
            return Some((*hint).to_string());
        }
    }
    Some(format!("⚠️ {t}"))
}

/// 端口服务名辅助（供校验层复用）。
pub fn is_known_service_port(port: i64) -> bool {
    is_valid_port(port) && lookup_port_service(port) != "Unknown"
}
