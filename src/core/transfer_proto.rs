//! TCP 文件传输协议元数据与 ACK 的编解码（协议版本 v2，兼容 v1）。

use serde_json::{Value, json};

use super::validate::safe_file_name;

/// 元数据结束标记。
pub const MARKER: &[u8] = b"###END_METADATA###";
/// ACK 结束标记。
pub const ACK_MARKER: &[u8] = b"###END_ACK###";
/// 元数据最大长度。
pub const MAX_META_BYTES: usize = 64 * 1024;
/// 当前协议版本。
pub const TCP_PROTOCOL_VERSION: i64 = 2;
/// 最低兼容协议版本。
pub const TCP_PROTOCOL_MIN_VERSION: i64 = 1;

fn is_sha256_hex(value: &str) -> bool {
    value.len() == 64 && value.chars().all(|c| c.is_ascii_hexdigit())
}

/// 构造元数据帧：JSON 行 + 换行 + `###END_METADATA###`。
pub fn create_metadata(file_name: &str, file_size: i64, extra: Option<&Value>) -> Vec<u8> {
    let mut meta = serde_json::Map::new();
    meta.insert(
        "fileName".into(),
        json!(safe_file_name(file_name, "received.bin")),
    );
    meta.insert("fileSize".into(), json!(file_size));
    let protocol_version = match extra.and_then(|e| e.get("protocolVersion")) {
        Some(Value::Null) => None,
        Some(v) => v.as_i64(),
        None => Some(TCP_PROTOCOL_VERSION),
    };
    if let Some(pv) = protocol_version {
        meta.insert("protocolVersion".into(), json!(pv));
    }
    if let Some(sha) = extra.and_then(|e| e.get("sha256")).and_then(Value::as_str)
        && is_sha256_hex(sha)
    {
        meta.insert("sha256".into(), json!(sha.to_ascii_lowercase()));
    }
    let mut out = serde_json::to_vec(&Value::Object(meta)).unwrap_or_else(|_| b"{}".to_vec());
    out.push(b'\n');
    out.extend_from_slice(MARKER);
    out
}

/// 构造 ACK 帧：JSON 行 + 换行 + `###END_ACK###` + 换行。
pub fn create_transfer_ack(payload: &Value) -> Vec<u8> {
    let mut body = payload.clone();
    if let Value::Object(map) = &mut body {
        map.entry("protocolVersion")
            .or_insert_with(|| json!(TCP_PROTOCOL_VERSION));
    }
    let mut out = serde_json::to_vec(&body).unwrap_or_else(|_| b"{}".to_vec());
    out.push(b'\n');
    out.extend_from_slice(ACK_MARKER);
    out.push(b'\n');
    out
}

/// 解析 ACK 帧，缺失 `protocolVersion` 时按 v1 处理。
pub fn parse_transfer_ack(buf: &[u8]) -> Option<Value> {
    if buf.is_empty() {
        return None;
    }
    let idx = find_subslice(buf, ACK_MARKER)?;
    let text = String::from_utf8_lossy(&buf[..idx]);
    let mut parsed: Value = serde_json::from_str(text.trim()).ok()?;
    if parsed.is_object() {
        if let Value::Object(map) = &mut parsed {
            map.entry("protocolVersion").or_insert_with(|| json!(1));
        }
        Some(parsed)
    } else {
        None
    }
}

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || haystack.len() < needle.len() {
        return None;
    }
    haystack.windows(needle.len()).position(|w| w == needle)
}

/// 增量元数据解析器：分块喂入字节，直到遇到结束标记。
#[derive(Default)]
pub struct MetadataParser {
    buffer: Vec<u8>,
    done: bool,
    failed: bool,
    meta: Option<Value>,
    remainder: Vec<u8>,
}

impl MetadataParser {
    /// 新建解析器。
    pub fn new() -> Self {
        Self::default()
    }

    /// 是否已完成解析。
    pub fn is_done(&self) -> bool {
        self.done
    }

    /// 是否解析失败。
    pub fn is_failed(&self) -> bool {
        self.failed
    }

    /// 解析出的元数据。
    pub fn meta(&self) -> Option<&Value> {
        self.meta.as_ref()
    }

    /// 元数据之后剩余的负载字节。
    pub fn remainder(&self) -> &[u8] {
        &self.remainder
    }

    /// 喂入一块数据；完成时返回剩余负载（可能为空），未完成返回空切片。
    pub fn push(&mut self, chunk: &[u8]) -> Result<Vec<u8>, String> {
        if self.done {
            return Ok(chunk.to_vec());
        }
        self.buffer.extend_from_slice(chunk);
        let Some(idx) = find_subslice(&self.buffer, MARKER) else {
            if self.buffer.len() > MAX_META_BYTES + MARKER.len() {
                self.failed = true;
                self.done = true;
                return Err("元数据过长".to_string());
            }
            return Ok(Vec::new());
        };
        let head = String::from_utf8_lossy(&self.buffer[..idx]);
        let mut meta: Value = match serde_json::from_str(head.trim()) {
            Ok(v) => v,
            Err(e) => {
                self.failed = true;
                self.done = true;
                return Err(format!("元数据解析失败: {e}"));
            }
        };
        let Some(obj) = meta.as_object_mut() else {
            self.failed = true;
            self.done = true;
            return Err("元数据解析失败: 不是 JSON 对象".to_string());
        };
        let file_size = obj
            .get("fileSize")
            .and_then(Value::as_f64)
            .unwrap_or(f64::NAN);
        if !file_size.is_finite() || file_size < 0.0 {
            self.failed = true;
            self.done = true;
            return Err("元数据解析失败: 无效文件大小".to_string());
        }
        let file_name = obj.get("fileName").and_then(Value::as_str).unwrap_or("");
        let fallback = format!("recv_{}.bin", now_millis());
        let safe = safe_file_name(file_name, &fallback);
        obj.insert("fileName".into(), json!(safe));
        match obj.get("protocolVersion") {
            None => {
                obj.insert("protocolVersion".into(), json!(1));
                obj.insert("legacyProtocol".into(), json!(true));
            }
            Some(v) => {
                let pv = v.as_f64().unwrap_or(f64::NAN);
                if !pv.is_finite() || pv.fract() != 0.0 || (pv as i64) < TCP_PROTOCOL_MIN_VERSION {
                    self.failed = true;
                    self.done = true;
                    return Err("元数据解析失败: 无效协议版本".to_string());
                }
                let pv = pv as i64;
                obj.insert("protocolVersion".into(), json!(pv));
                obj.insert("legacyProtocol".into(), json!(pv < TCP_PROTOCOL_VERSION));
            }
        }
        let sha_valid = obj
            .get("sha256")
            .map(|v| v.as_str().is_some_and(is_sha256_hex))
            .unwrap_or(true);
        if !sha_valid {
            obj.remove("sha256");
        }
        let start = idx + MARKER.len();
        let mut remainder = self.buffer[start..].to_vec();
        if remainder.first() == Some(&b'\n') {
            remainder.remove(0);
        }
        self.remainder = remainder;
        self.buffer.clear();
        self.done = true;
        self.meta = Some(meta);
        Ok(self.remainder.clone())
    }
}

fn now_millis() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}
