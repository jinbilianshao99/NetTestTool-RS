//! 网段计算、子网计算器、WoL 魔术包、URL 校验与重定向头安全处理。

use std::net::Ipv4Addr;

use serde_json::{Map, Value, json};

use super::validate::is_valid_ipv4;

fn ipv4_to_u32(ip: &str) -> Option<u32> {
    ip.parse::<Ipv4Addr>().ok().map(u32::from)
}

fn u32_to_ipv4(n: u32) -> String {
    Ipv4Addr::from(n).to_string()
}

/// 扫描范围描述。
pub struct ScanRange {
    /// 实际网段 CIDR。
    pub cidr: String,
    /// 实际扫描 CIDR。
    pub scan_cidr: String,
    /// 子网掩码。
    pub netmask: String,
    /// 前缀长度。
    pub prefix: u8,
    /// 首个扫描地址。
    pub first_ip: String,
    /// 最后一个扫描地址。
    pub last_ip: String,
    /// 原始主机数量。
    pub original_hosts: u64,
    /// 是否因范围过大而收敛到 /24。
    pub clamped: bool,
    /// 待扫描地址列表。
    pub ips: Vec<String>,
}

impl ScanRange {
    /// 转为前端 JSON 结构。
    pub fn to_json(&self, ip: &str) -> Value {
        json!({
            "ip": ip,
            "cidr": self.cidr,
            "scanCidr": self.scan_cidr,
            "netmask": self.netmask,
            "prefix": self.prefix,
            "firstIp": self.first_ip,
            "lastIp": self.last_ip,
            "count": self.ips.len(),
            "originalHosts": self.original_hosts,
            "clamped": self.clamped,
            "ips": self.ips,
        })
    }
}

fn parse_mask(netmask: &str) -> Result<Option<(u32, u8)>, String> {
    if netmask.is_empty() {
        return Ok(None);
    }
    if let Some(rest) = netmask.strip_prefix('/') {
        if rest.is_empty() || rest.len() > 2 || !rest.chars().all(|c| c.is_ascii_digit()) {
            return Err("无效的前缀长度".to_string());
        }
        let bits: u8 = rest.parse().map_err(|_| "无效的前缀长度".to_string())?;
        if bits > 32 {
            return Err("无效的前缀长度".to_string());
        }
        let mask = if bits == 0 {
            0
        } else {
            0xFFFF_FFFFu32 << (32 - bits)
        };
        return Ok(Some((mask, bits)));
    }
    let Some(parsed) = ipv4_to_u32(netmask) else {
        return Err("无效的子网掩码".to_string());
    };
    let inv = !parsed;
    if parsed != 0xFFFF_FFFF && inv.wrapping_add(1) & inv != 0 {
        return Err("无效的子网掩码".to_string());
    }
    let bits = parsed.leading_ones() as u8;
    Ok(Some((parsed, bits)))
}

/// 解析网段扫描范围（点分十进制掩码或 `/CIDR`，支持 /32 与 /31 边界）。
pub fn describe_scan_range(ip: &str, netmask: Option<&str>) -> Result<ScanRange, String> {
    let Some(ip_int) = ipv4_to_u32(ip) else {
        return Err("无效的 IP 地址".to_string());
    };
    let mut mask_int: u32 = 0xFFFF_FF00;
    let mut prefix: u8 = 24;
    if let Some(nm) = netmask.filter(|s| !s.is_empty()) {
        let (mask, bits) = parse_mask(nm)?.ok_or_else(|| "无效的子网掩码".to_string())?;
        mask_int = mask;
        prefix = bits;
    }
    let inv_mask = !mask_int;
    let host_count: u64 = if prefix == 0 {
        4_294_967_296
    } else {
        u64::from(inv_mask) + 1
    };
    let network = ip_int & mask_int;
    let real_cidr = format!("{}/{}", u32_to_ipv4(network), prefix);

    if host_count <= 256 {
        let start = if host_count > 2 {
            network.wrapping_add(1)
        } else {
            network
        };
        let end = if host_count > 2 {
            network.wrapping_add((host_count - 2) as u32)
        } else {
            network.wrapping_add((host_count - 1) as u32)
        };
        let mut ips = Vec::new();
        let mut n = start;
        loop {
            ips.push(u32_to_ipv4(n));
            if n == end {
                break;
            }
            n = n.wrapping_add(1);
        }
        let first = ips.first().cloned().unwrap_or_else(|| ip.to_string());
        let last = ips.last().cloned().unwrap_or_else(|| ip.to_string());
        return Ok(ScanRange {
            cidr: real_cidr.clone(),
            scan_cidr: real_cidr,
            netmask: u32_to_ipv4(mask_int),
            prefix,
            first_ip: first,
            last_ip: last,
            original_hosts: if host_count > 2 {
                host_count - 2
            } else {
                host_count
            },
            clamped: false,
            ips,
        });
    }

    // 大网段只扫描 IP 所在 /24 的 254 个地址。
    let slash24 = ip_int & 0xFFFF_FF00;
    let mut ips = Vec::with_capacity(254);
    for i in 1..=254u32 {
        ips.push(u32_to_ipv4(slash24 + i));
    }
    Ok(ScanRange {
        cidr: real_cidr,
        scan_cidr: format!("{}/24", u32_to_ipv4(slash24)),
        netmask: u32_to_ipv4(mask_int),
        prefix,
        first_ip: ips[0].clone(),
        last_ip: ips[253].clone(),
        original_hosts: host_count.saturating_sub(2),
        clamped: true,
        ips,
    })
}

/// 展开网段为待扫描地址列表。
pub fn expand_subnet(ip: &str, netmask: Option<&str>) -> Result<Vec<String>, String> {
    describe_scan_range(ip, netmask).map(|r| r.ips)
}

fn to_binary(n: u32) -> String {
    let octets = n.to_be_bytes();
    octets
        .iter()
        .map(|b| format!("{b:08b}"))
        .collect::<Vec<_>>()
        .join(".")
}

/// IPv4 / CIDR 子网计算器。
pub fn calculate_subnet(ip_or_cidr: &str, mask_input: Option<&str>) -> Result<Value, String> {
    let raw = ip_or_cidr.trim();
    if raw.is_empty() {
        return Err("请输入 IP 地址或 CIDR (如 192.168.1.1/24)".to_string());
    }
    let mut ip_part = raw.to_string();
    let mut mask_part = mask_input.unwrap_or("").trim().to_string();
    if raw.contains('/') {
        let parts: Vec<&str> = raw.split('/').collect();
        if parts.len() != 2 {
            return Err("无效的 CIDR 格式".to_string());
        }
        ip_part = parts[0].trim().to_string();
        if mask_part.is_empty() {
            mask_part = format!("/{}", parts[1].trim());
        }
    }
    if !is_valid_ipv4(&ip_part) {
        return Err("无效的 IPv4 地址".to_string());
    }
    let mut prefix: u8 = 24;
    if !mask_part.is_empty() {
        let digits = mask_part.trim_start_matches('/');
        if digits.chars().all(|c| c.is_ascii_digit()) && !digits.is_empty() && digits.len() <= 2 {
            let p: i64 = digits
                .parse()
                .map_err(|_| "前缀长度必须在 0–32 之间".to_string())?;
            if !(0..=32).contains(&p) {
                return Err("前缀长度必须在 0–32 之间".to_string());
            }
            prefix = p as u8;
        } else if is_valid_ipv4(&mask_part) {
            let m =
                ipv4_to_u32(&mask_part).ok_or_else(|| "无效的子网掩码或前缀长度".to_string())?;
            let inv = !m;
            if m != 0xFFFF_FFFF && inv.wrapping_add(1) & inv != 0 {
                return Err("子网掩码不是连续的有效掩码".to_string());
            }
            prefix = m.leading_ones() as u8;
        } else {
            return Err("无效的子网掩码或前缀长度".to_string());
        }
    }
    let ip_int = ipv4_to_u32(&ip_part).ok_or_else(|| "无效的 IPv4 地址".to_string())?;
    let mask_int = if prefix == 0 {
        0
    } else {
        0xFFFF_FFFFu32 << (32 - prefix)
    };
    let wildcard_int = !mask_int;
    let network_int = ip_int & mask_int;
    let broadcast_int = network_int | wildcard_int;
    let total_addresses: u64 = if prefix == 0 {
        4_294_967_296
    } else {
        u64::from(wildcard_int) + 1
    };
    let usable_hosts: u64 = match prefix {
        32 => 1,
        31 => 2,
        _ => total_addresses.saturating_sub(2),
    };
    let first_host_int = if prefix >= 31 {
        network_int
    } else {
        network_int.wrapping_add(1)
    };
    let last_host_int = if prefix >= 31 {
        broadcast_int
    } else {
        broadcast_int.wrapping_sub(1)
    };
    let first_octet = (ip_int >> 24) & 255;
    let second_octet = (ip_int >> 16) & 255;
    let ip_class = if (128..=191).contains(&first_octet) {
        "B"
    } else if (192..=223).contains(&first_octet) {
        "C"
    } else if (224..=239).contains(&first_octet) {
        "D (组播)"
    } else if first_octet >= 240 {
        "E (保留)"
    } else {
        "A"
    };
    let scope = if first_octet == 10
        || (first_octet == 172 && (16..=31).contains(&second_octet))
        || (first_octet == 192 && second_octet == 168)
    {
        "RFC 1918 私有局域网"
    } else if first_octet == 127 {
        "本机环回 (Loopback)"
    } else if first_octet == 169 && second_octet == 254 {
        "链路本地 (APIPA)"
    } else if first_octet == 100 && (64..=127).contains(&second_octet) {
        "CGNAT 共享地址 (RFC 6598)"
    } else if first_octet >= 224 {
        "组播 / 保留地址"
    } else {
        "公网地址"
    };
    let mut subnets = Vec::new();
    if prefix <= 30 {
        let split_bits = (32 - prefix).min(2);
        let new_prefix = prefix + split_bits;
        let count = 1u32 << split_bits;
        let step = 1u32 << (32 - new_prefix);
        for i in 0..count {
            let net_i = network_int.wrapping_add(i * step);
            let bc_i = net_i.wrapping_add(step - 1);
            let usable = match new_prefix {
                32 => 1,
                31 => 2,
                _ => step.saturating_sub(2) as u64,
            };
            let range = if new_prefix >= 31 {
                format!("{} – {}", u32_to_ipv4(net_i), u32_to_ipv4(bc_i))
            } else {
                format!(
                    "{} – {}",
                    u32_to_ipv4(net_i.wrapping_add(1)),
                    u32_to_ipv4(bc_i.wrapping_sub(1))
                )
            };
            subnets.push(json!({
                "cidr": format!("{}/{}", u32_to_ipv4(net_i), new_prefix),
                "range": range,
                "usable": usable,
            }));
        }
    }
    Ok(json!({
        "ip": ip_part,
        "prefix": prefix,
        "cidr": format!("{}/{}", u32_to_ipv4(network_int), prefix),
        "netmask": u32_to_ipv4(mask_int),
        "wildcard": u32_to_ipv4(wildcard_int),
        "network": u32_to_ipv4(network_int),
        "broadcast": u32_to_ipv4(broadcast_int),
        "firstHost": u32_to_ipv4(first_host_int),
        "lastHost": u32_to_ipv4(last_host_int),
        "totalAddresses": total_addresses,
        "usableHosts": usable_hosts,
        "ipClass": ip_class,
        "scope": scope,
        "binaryMask": to_binary(mask_int),
        "subnets": subnets,
    }))
}

/// 构造标准 102 字节 Wake-on-LAN 魔术包（6×0xFF + 16×MAC）。
pub fn build_wol_packet(mac: &str) -> Result<Vec<u8>, String> {
    let hex: String = mac.chars().filter(|c| c.is_ascii_hexdigit()).collect();
    if hex.len() != 12 {
        return Err("无效的 MAC 地址（需 12 位十六进制字符）".to_string());
    }
    let mac_bytes = hex::decode(&hex).map_err(|_| "无效的 MAC 地址".to_string())?;
    let mut packet = vec![0xFFu8; 6 + 16 * 6];
    for i in 0..16 {
        packet[6 + i * 6..6 + (i + 1) * 6].copy_from_slice(&mac_bytes);
    }
    Ok(packet)
}

/// 校验 HTTP/HTTPS URL。
pub fn is_valid_http_url(raw_url: &str) -> bool {
    let trimmed = raw_url.trim();
    if trimmed.is_empty() || trimmed.len() > 2048 {
        return false;
    }
    match url::Url::parse(trimmed) {
        Ok(u) => {
            matches!(u.scheme(), "http" | "https") && u.host_str().is_some_and(|h| !h.is_empty())
        }
        Err(_) => false,
    }
}

fn origin_of(u: &url::Url) -> String {
    match (u.scheme(), u.host_str()) {
        (scheme, Some(host)) => {
            let port = u
                .port_or_known_default()
                .map(|p| format!(":{p}"))
                .unwrap_or_default();
            format!("{scheme}://{host}{port}")
        }
        _ => String::new(),
    }
}

/// HTTP 重定向安全处理：跨来源或 HTTPS→HTTP 降级时剥离敏感头，按 RFC 9110 处理方法切换。
pub fn prepare_redirect_headers(
    headers: &Value,
    from_url: &str,
    to_url: &str,
    status_code: i64,
    method: &str,
) -> Value {
    let prev = url::Url::parse(from_url);
    let next = url::Url::parse(to_url);
    let (cross_origin, downgraded) = match (prev.as_ref(), next.as_ref()) {
        (Ok(p), Ok(n)) => (
            origin_of(p) != origin_of(n),
            p.scheme() == "https" && n.scheme() == "http",
        ),
        _ => (true, false),
    };
    let should_strip_sensitive = cross_origin || downgraded;
    let mut next_method = method.to_ascii_uppercase();
    let mut drop_body = false;
    if status_code == 303 || ((status_code == 301 || status_code == 302) && next_method == "POST") {
        next_method = "GET".to_string();
        drop_body = true;
    }
    let mut next_headers = Map::new();
    let mut stripped_headers: Vec<String> = Vec::new();
    if let Value::Object(map) = headers {
        for (k, v) in map {
            let lower = k.to_ascii_lowercase();
            if lower == "host" {
                continue;
            }
            if drop_body
                && matches!(
                    lower.as_str(),
                    "content-length" | "content-type" | "transfer-encoding"
                )
            {
                continue;
            }
            if should_strip_sensitive
                && matches!(
                    lower.as_str(),
                    "authorization" | "proxy-authorization" | "cookie" | "cookie2"
                )
            {
                stripped_headers.push(k.clone());
                continue;
            }
            next_headers.insert(k.clone(), v.clone());
        }
    }
    let mut warnings: Vec<String> = Vec::new();
    let prev_origin = prev.as_ref().map(origin_of).unwrap_or_default();
    let next_origin = next.as_ref().map(origin_of).unwrap_or_default();
    if downgraded {
        let suffix = if stripped_headers.is_empty() {
            String::new()
        } else {
            format!("，已自动移除敏感请求头 ({})", stripped_headers.join(", "))
        };
        warnings.push(format!(
            "检测到 HTTPS → HTTP 协议降级 ({prev_origin} → {next_origin})，后续明文传输存在风险{suffix}"
        ));
    } else if cross_origin && !stripped_headers.is_empty() {
        warnings.push(format!(
            "跨来源重定向 ({prev_origin} → {next_origin}) 已默认移除敏感请求头: {}",
            stripped_headers.join(", ")
        ));
    }
    json!({
        "headers": Value::Object(next_headers),
        "method": next_method,
        "dropBody": drop_body,
        "crossOrigin": cross_origin,
        "downgraded": downgraded,
        "strippedHeaders": stripped_headers,
        "warnings": warnings,
    })
}
