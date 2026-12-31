//! 输入校验与通用数值工具。

use serde_json::Value;

/// 严格 IPv4 点分十进制校验（拒绝前导零与越界）。
pub fn is_valid_ipv4(value: &str) -> bool {
    let parts: Vec<&str> = value.split('.').collect();
    if parts.len() != 4 {
        return false;
    }
    parts.iter().all(|part| {
        if part.is_empty() || part.len() > 3 || !part.chars().all(|c| c.is_ascii_digit()) {
            return false;
        }
        if part.len() > 1 && part.starts_with('0') {
            return false;
        }
        part.parse::<u16>().is_ok_and(|n| n <= 255)
    })
}

/// 主机名/域名校验：长度不超过 253，仅字母数字、点、连字符，首尾为字母数字，不允许连续点。
pub fn is_valid_host(value: &str) -> bool {
    if value.is_empty() || value.len() > 253 || value.contains("..") {
        return false;
    }
    let bytes = value.as_bytes();
    let edge = |b: u8| b.is_ascii_alphanumeric();
    if !edge(bytes[0]) || !edge(bytes[bytes.len() - 1]) {
        return false;
    }
    bytes
        .iter()
        .all(|b| b.is_ascii_alphanumeric() || *b == b'.' || *b == b'-')
}

/// 目标地址校验：合法 IPv4 或合法主机名。
pub fn is_valid_target(value: &str) -> bool {
    is_valid_ipv4(value) || is_valid_host(value)
}

/// 端口号校验（1..=65535 的整数）。
pub fn is_valid_port(value: i64) -> bool {
    (1..=65535).contains(&value)
}

/// 将 JSON 数字或非空数字字符串转为有限浮点数；`null` 与空字符串返回 `None`（由调用方回退默认值）。
pub fn json_number(value: Option<&Value>) -> Option<f64> {
    match value? {
        Value::Number(n) => n.as_f64().filter(|v| v.is_finite()),
        Value::String(s) => {
            let t = s.trim();
            if t.is_empty() {
                None
            } else {
                t.parse::<f64>().ok().filter(|v| v.is_finite())
            }
        }
        Value::Bool(b) => Some(if *b { 1.0 } else { 0.0 }),
        _ => None,
    }
}

/// 将 JSON 整数或整数字符串转为 `i64`（用于兼容前端传入数字或字符串端口号）。
pub fn json_i64(value: Option<&Value>) -> Option<i64> {
    match value? {
        Value::Number(n) => n.as_i64().or_else(|| {
            n.as_f64()
                .filter(|v| v.is_finite() && v.fract() == 0.0)
                .map(|v| v as i64)
        }),
        Value::String(s) => {
            let t = s.trim();
            if t.is_empty() {
                None
            } else {
                t.parse::<i64>().ok()
            }
        }
        _ => None,
    }
}

/// 整数夹逼：空值或非数值回退到 `fallback`，否则截断并限制在 `[min, max]`。
pub fn clamp_int(value: Option<&Value>, min: i64, max: i64, fallback: i64) -> i64 {
    match json_number(value) {
        Some(n) if n.is_finite() => (n.trunc() as i64).clamp(min, max),
        _ => fallback,
    }
}

/// 浮点夹逼：空值或非数值回退到 `fallback`。
pub fn clamp_num(value: Option<&Value>, min: f64, max: f64, fallback: f64) -> f64 {
    match json_number(value) {
        Some(n) if n.is_finite() => n.clamp(min, max),
        _ => fallback,
    }
}

/// 从 JSON 对象取字符串字段。
pub fn field_str<'a>(obj: &'a Value, key: &str) -> Option<&'a str> {
    obj.get(key).and_then(Value::as_str)
}

/// 净化远端文件名，拒绝路径穿越与 Windows 保留设备名。
pub fn safe_file_name(name: &str, fallback: &str) -> String {
    let fallback = if fallback.is_empty() {
        "received.bin"
    } else {
        fallback
    };
    let truncated: String = name.chars().take(255).collect();
    let mut base: String = truncated
        .chars()
        .map(|c| match c {
            '/' | '\\' => '_',
            '\0' => '\0',
            other => other,
        })
        .filter(|c| *c != '\0')
        .collect();
    // 去掉开头的点，连续点折叠为下划线，与 Electron 版一致。
    while base.starts_with('.') {
        base.remove(0);
    }
    while base.contains("..") {
        base = base.replace("..", "_");
    }
    let base = base.trim().to_string();
    if base.is_empty() || base == "." || base == ".." || is_windows_reserved(&base) {
        return fallback.to_string();
    }
    base
}

fn is_windows_reserved(name: &str) -> bool {
    let upper = name.to_ascii_uppercase();
    let stem = upper.split('.').next().unwrap_or("");
    matches!(stem, "CON" | "PRN" | "AUX" | "NUL")
        || (stem.starts_with("COM") && stem.len() == 4 && matches!(stem.as_bytes()[3], b'1'..=b'9'))
        || (stem.starts_with("LPT") && stem.len() == 4 && matches!(stem.as_bytes()[3], b'1'..=b'9'))
}

/// 解析端口表达式（如 `22, 80, 443, 8000-8010`），去重升序返回。
pub fn parse_port_spec(spec: &Value, max_ports: usize) -> Result<Vec<u16>, String> {
    let tokens: Vec<String> = match spec {
        Value::Array(items) => items
            .iter()
            .map(|v| match v {
                Value::String(s) => s.clone(),
                other => other.to_string(),
            })
            .collect(),
        Value::String(s) => s
            .split([',', ';', ' ', '\t', '\n', '\r'])
            .filter(|t| !t.is_empty())
            .map(str::to_string)
            .collect(),
        Value::Null => Vec::new(),
        other => other
            .to_string()
            .split([',', ';', ' ', '\t', '\n', '\r'])
            .filter(|t| !t.is_empty())
            .map(str::to_string)
            .collect(),
    };
    if tokens.is_empty() {
        return Err("请输入至少一个端口号或端口范围".to_string());
    }
    let mut set = std::collections::BTreeSet::new();
    for token in tokens {
        if token.chars().all(|c| c.is_ascii_digit()) && !token.is_empty() {
            let p: i64 = token.parse().map_err(|_| format!("无效端口号: {token}"))?;
            if !is_valid_port(p) {
                return Err(format!("无效端口号: {token}"));
            }
            set.insert(p as u16);
        } else if let Some((a, b)) = token.split_once('-')
            && a.chars().all(|c| c.is_ascii_digit())
            && b.chars().all(|c| c.is_ascii_digit())
            && !a.is_empty()
            && !b.is_empty()
        {
            let start: i64 = a.parse().map_err(|_| format!("无效端口范围: {token}"))?;
            let end: i64 = b.parse().map_err(|_| format!("无效端口范围: {token}"))?;
            if !is_valid_port(start) || !is_valid_port(end) || start > end {
                return Err(format!("无效端口范围: {token}"));
            }
            if set.len() + (end - start + 1) as usize > max_ports {
                return Err(format!("单次最多探测 {max_ports} 个端口"));
            }
            for p in start..=end {
                set.insert(p as u16);
            }
        } else {
            return Err(format!("无法识别的端口格式: {token}"));
        }
        if set.len() > max_ports {
            return Err(format!("单次最多探测 {max_ports} 个端口"));
        }
    }
    Ok(set.into_iter().collect())
}

/// 支持的 DNS 记录类型。
pub const DNS_RECORD_TYPES: [&str; 8] = ["A", "AAAA", "CNAME", "MX", "TXT", "NS", "PTR", "ALL"];

/// DNS 记录类型是否合法（大小写不敏感）。
pub fn is_valid_dns_record_type(value: &str) -> bool {
    let upper = value.to_ascii_uppercase();
    DNS_RECORD_TYPES.contains(&upper.as_str())
}

/// 解析 HEX 字符串（允许空格、逗号、冒号、连字符、分号、下划线与 `0x` 前缀）。
pub fn parse_hex_string(input: &str) -> Result<Vec<u8>, String> {
    let mut cleaned = input.replace("0x", "").replace("0X", "");
    cleaned.retain(|c| !matches!(c, ' ' | ',' | ':' | '-' | '_' | ';' | '\t' | '\n' | '\r'));
    if cleaned.is_empty() {
        return Ok(Vec::new());
    }
    if !cleaned.chars().all(|c| c.is_ascii_hexdigit()) {
        return Err("HEX 包含非法字符（仅允许 0-9, A-F 与空格/逗号/0x 前缀）".to_string());
    }
    if !cleaned.len().is_multiple_of(2) {
        return Err("HEX 字节长度必须为偶数（例如 0A 1B）".to_string());
    }
    hex::decode(&cleaned).map_err(|e| format!("HEX 解析失败: {e}"))
}

/// 字节数组转大写 HEX，默认空格分隔。
pub fn buffer_to_hex(buf: &[u8], sep: &str) -> String {
    if buf.is_empty() {
        return String::new();
    }
    let upper = hex::encode_upper(buf);
    if sep.is_empty() {
        return upper;
    }
    upper
        .as_bytes()
        .chunks(2)
        .map(|c| String::from_utf8_lossy(c).to_string())
        .collect::<Vec<_>>()
        .join(sep)
}

/// 百分位数（P50/P95/P99），空数组返回 None。
pub fn compute_percentile(values: &[f64], percentile: f64) -> Option<f64> {
    let mut nums: Vec<f64> = values.iter().copied().filter(|v| v.is_finite()).collect();
    if nums.is_empty() {
        return None;
    }
    nums.sort_by(|a, b| a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal));
    if nums.len() == 1 {
        return Some(nums[0]);
    }
    let p = percentile.clamp(0.0, 100.0);
    let idx = ((p / 100.0) * nums.len() as f64).ceil() as isize - 1;
    let idx = idx.clamp(0, nums.len() as isize - 1) as usize;
    Some(nums[idx])
}
