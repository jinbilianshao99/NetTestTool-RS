//! 本地持久化存储：设备收藏、传输历史、测试历史与自动化方案。

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use serde_json::{Value, json};

use crate::util::{make_id, now_iso, now_time};

/// 存储模块（可克隆，内部共享缓存）。
#[derive(Clone)]
pub struct Storage {
    dir: PathBuf,
    cache: Arc<Mutex<HashMap<String, Value>>>,
}

fn default_suites() -> Value {
    json!([
        {
            "id": "builtin-lan-check",
            "name": "基础网络连通性验收",
            "description": "依次检测 DNS 解析、ICMP 延迟与 HTTP 服务响应，适合日常巡检",
            "repeat": 1,
            "steps": [
                { "id": "s1", "type": "ping", "name": "ICMP 延迟与丢包检测", "target": "127.0.0.1", "count": 3, "maxAvgMs": 50, "maxLossPct": 0 },
                { "id": "s2", "type": "port", "name": "常用端口连通检测", "target": "127.0.0.1", "port": 80, "expectOpen": false, "timeoutMs": 1000 },
                { "id": "s3", "type": "dns", "name": "DNS 解析校验", "target": "example.com", "recordType": "A", "server": "system" }
            ]
        }
    ])
}

fn value_string(v: Option<&Value>, default: &str) -> String {
    match v {
        Some(Value::String(s)) => s.clone(),
        Some(Value::Null) | None => default.to_string(),
        Some(other) => other.to_string(),
    }
}

impl Storage {
    /// 新建存储模块。
    pub fn new(base_dir: PathBuf) -> Self {
        Self {
            dir: base_dir.join("ntt-store"),
            cache: Arc::new(Mutex::new(HashMap::new())),
        }
    }

    /// 数据目录。
    pub fn data_dir(&self) -> String {
        self.dir.to_string_lossy().to_string()
    }

    fn ensure_dir(&self) {
        let _ = std::fs::create_dir_all(&self.dir);
    }

    fn read_json(&self, file_name: &str, fallback: Value) -> Value {
        if let Some(v) = self
            .cache
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(file_name)
        {
            return v.clone();
        }
        self.ensure_dir();
        let path = self.dir.join(file_name);
        let Ok(raw) = std::fs::read_to_string(&path) else {
            return fallback;
        };
        let Ok(parsed) = serde_json::from_str::<Value>(&raw) else {
            return fallback;
        };
        if parsed.is_null() {
            return fallback;
        }
        self.cache
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(file_name.to_string(), parsed.clone());
        parsed
    }

    fn write_json(&self, file_name: &str, data: Value) -> Result<(), String> {
        self.ensure_dir();
        let path = self.dir.join(file_name);
        let tmp = self.dir.join(format!(
            "{file_name}.{}.{}.tmp",
            std::process::id(),
            chrono::Utc::now().timestamp_millis()
        ));
        let text = serde_json::to_string_pretty(&data).map_err(|e| e.to_string())?;
        std::fs::write(&tmp, text).map_err(|e| e.to_string())?;
        if std::fs::rename(&tmp, &path).is_err() {
            let _ = std::fs::copy(&tmp, &path);
            let _ = std::fs::remove_file(&tmp);
        }
        self.cache
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(file_name.to_string(), data);
        Ok(())
    }

    // --- 1. 设备收藏库 ---

    /// 列出设备。
    pub fn list_devices(&self) -> Value {
        let list = self.read_json("devices.json", json!([]));
        if list.is_array() { list } else { json!([]) }
    }

    /// 保存设备（按 id 或 ip 去重）。
    pub fn save_device(&self, device: &Value) -> Value {
        let mut list = self.list_devices().as_array().cloned().unwrap_or_default();
        let now = now_iso();
        let id = device
            .get("id")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .unwrap_or_else(|| make_id("dev"));
        let ip = value_string(device.get("ip"), "").trim().to_string();
        let name_raw = device
            .get("name")
            .and_then(Value::as_str)
            .filter(|s| !s.trim().is_empty())
            .unwrap_or(if ip.is_empty() {
                "未命名设备"
            } else {
                &ip
            });
        let group = {
            let g = value_string(device.get("group"), "默认分组")
                .trim()
                .to_string();
            if g.is_empty() {
                "默认分组".to_string()
            } else {
                g
            }
        };
        let clean = json!({
            "id": id,
            "name": truncate_chars(name_raw.trim(), 80),
            "ip": ip,
            "mac": value_string(device.get("mac"), "").trim().to_ascii_uppercase(),
            "vendor": truncate_chars(value_string(device.get("vendor"), "").trim(), 60),
            "group": truncate_chars(&group, 40),
            "notes": truncate_chars(value_string(device.get("notes"), "").trim(), 300),
            "updatedAt": now,
        });
        let clean_id = clean
            .get("id")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        let clean_ip = clean
            .get("ip")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        let device_id = device.get("id").and_then(Value::as_str).unwrap_or("");
        let idx = list.iter().position(|d| {
            let d_id = d.get("id").and_then(Value::as_str).unwrap_or("");
            let d_ip = d.get("ip").and_then(Value::as_str).unwrap_or("");
            d_id == clean_id
                || (!clean_ip.is_empty()
                    && d_ip == clean_ip
                    && (device_id.is_empty() || d_id == device_id))
        });
        let mut clean = clean;
        if let Some(i) = idx {
            if let Some(existing_id) = list[i].get("id").and_then(Value::as_str) {
                clean["id"] = json!(existing_id);
            }
            list[i] = clean.clone();
        } else {
            list.insert(0, clean.clone());
        }
        list.truncate(500);
        let _ = self.write_json("devices.json", Value::Array(list));
        clean
    }

    /// 删除设备。
    pub fn delete_device(&self, id: &str) -> Value {
        let list: Vec<Value> = self
            .list_devices()
            .as_array()
            .cloned()
            .unwrap_or_default()
            .into_iter()
            .filter(|d| d.get("id").and_then(Value::as_str) != Some(id))
            .collect();
        let _ = self.write_json("devices.json", Value::Array(list.clone()));
        Value::Array(list)
    }

    // --- 2. 文件传输历史 ---

    /// 列出传输历史。
    pub fn list_transfer_history(&self) -> Value {
        let list = self.read_json("transfer-history.json", json!([]));
        if list.is_array() { list } else { json!([]) }
    }

    /// 追加传输历史。
    pub fn append_transfer_history(&self, entry: &Value) -> Value {
        let mut list = self
            .list_transfer_history()
            .as_array()
            .cloned()
            .unwrap_or_default();
        let ok = entry.get("ok").and_then(Value::as_bool).unwrap_or(false);
        let rec = json!({
            "id": entry.get("id").and_then(Value::as_str).filter(|s| !s.is_empty()).map(str::to_string).unwrap_or_else(|| make_id("xfer")),
            "direction": value_string(entry.get("direction"), "接收"),
            "fileName": value_string(entry.get("fileName"), "未知文件"),
            "fileSize": entry.get("fileSize").and_then(Value::as_f64).unwrap_or(0.0),
            "filePath": value_string(entry.get("filePath"), ""),
            "savedPath": value_string(entry.get("savedPath"), ""),
            "ip": value_string(entry.get("ip"), ""),
            "port": entry.get("port").and_then(Value::as_f64).unwrap_or(0.0),
            "protocol": value_string(entry.get("protocol"), "HRUFT"),
            "speedMbps": entry.get("speedMbps").and_then(Value::as_f64).unwrap_or(0.0),
            "duration": entry.get("duration").and_then(Value::as_f64).unwrap_or(0.0),
            "ok": ok,
            "resultText": value_string(entry.get("resultText"), if ok { "完成" } else { "失败" }),
            "error": value_string(entry.get("error"), ""),
            "time": entry.get("time").and_then(Value::as_str).filter(|s| !s.is_empty()).map(str::to_string).unwrap_or_else(now_time),
            "timestamp": entry.get("timestamp").and_then(Value::as_str).filter(|s| !s.is_empty()).map(str::to_string).unwrap_or_else(now_iso),
        });
        list.insert(0, rec.clone());
        list.truncate(100);
        let _ = self.write_json("transfer-history.json", Value::Array(list));
        rec
    }

    /// 清空传输历史。
    pub fn clear_transfer_history(&self) -> Value {
        let _ = self.write_json("transfer-history.json", json!([]));
        json!([])
    }

    // --- 3. 综合测试历史与报告 ---

    /// 列出测试历史。
    pub fn list_test_history(&self) -> Value {
        let list = self.read_json("test-history.json", json!([]));
        if list.is_array() { list } else { json!([]) }
    }

    /// 追加测试历史。
    pub fn append_test_history(&self, entry: &Value) -> Value {
        let mut list = self
            .list_test_history()
            .as_array()
            .cloned()
            .unwrap_or_default();
        let is_cancelled = entry
            .get("cancelled")
            .and_then(Value::as_bool)
            .unwrap_or(false)
            || entry.get("status").and_then(Value::as_str) == Some("cancelled")
            || entry.get("verdict").and_then(Value::as_str) == Some("CANCELLED");
        let passed = if is_cancelled {
            false
        } else {
            entry.get("passed").and_then(Value::as_bool).unwrap_or(true)
        };
        let verdict = entry
            .get("verdict")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .unwrap_or_else(|| {
                if is_cancelled {
                    "CANCELLED".to_string()
                } else if passed {
                    "PASS".to_string()
                } else {
                    "FAIL".to_string()
                }
            });
        let status = entry
            .get("status")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .unwrap_or_else(|| {
                if is_cancelled {
                    "cancelled".to_string()
                } else if passed {
                    "completed".to_string()
                } else {
                    "failed".to_string()
                }
            });
        let opt_num = |key: &str| -> Value {
            entry
                .get(key)
                .and_then(Value::as_f64)
                .map(|n| json!(n))
                .unwrap_or(Value::Null)
        };
        let logs = match entry.get("logs") {
            Some(Value::Array(lines)) => {
                let start = lines.len().saturating_sub(200);
                Value::Array(lines[start..].to_vec())
            }
            Some(Value::String(s)) => json!(truncate_chars(s, 20000)),
            _ => json!(""),
        };
        let rec = json!({
            "id": entry.get("id").and_then(Value::as_str).filter(|s| !s.is_empty()).map(str::to_string).unwrap_or_else(|| make_id("rpt")),
            "runId": value_string(entry.get("runId"), ""),
            "category": value_string(entry.get("category"), "测试"),
            "title": truncate_chars(&value_string(entry.get("title"), "测试记录"), 120),
            "timestamp": entry.get("timestamp").and_then(Value::as_str).filter(|s| !s.is_empty()).map(str::to_string).unwrap_or_else(now_iso),
            "passed": passed,
            "cancelled": is_cancelled,
            "status": status,
            "verdict": verdict,
            "plannedTotal": opt_num("plannedTotal"),
            "executedTotal": opt_num("executedTotal"),
            "completedTotal": opt_num("completedTotal"),
            "summary": truncate_chars(&value_string(entry.get("summary"), ""), 240),
            "params": entry.get("params").cloned().unwrap_or_else(|| json!({})),
            "metrics": entry.get("metrics").cloned().unwrap_or_else(|| json!({})),
            "steps": entry.get("steps").and_then(Value::as_array).cloned().unwrap_or_default(),
            "logs": logs,
        });
        list.insert(0, rec.clone());
        list.truncate(200);
        let _ = self.write_json("test-history.json", Value::Array(list));
        rec
    }

    /// 删除测试历史。
    pub fn delete_test_history(&self, id: &str) -> Value {
        let list: Vec<Value> = self
            .list_test_history()
            .as_array()
            .cloned()
            .unwrap_or_default()
            .into_iter()
            .filter(|r| r.get("id").and_then(Value::as_str) != Some(id))
            .collect();
        let _ = self.write_json("test-history.json", Value::Array(list.clone()));
        Value::Array(list)
    }

    /// 清空测试历史。
    pub fn clear_test_history(&self) -> Value {
        let _ = self.write_json("test-history.json", json!([]));
        json!([])
    }

    // --- 4. 自动化测试方案 ---

    /// 列出方案（空时返回内置方案）。
    pub fn list_suites(&self) -> Value {
        let list = self.read_json("automation-suites.json", Value::Null);
        if list.as_array().is_some_and(|a| !a.is_empty()) {
            list
        } else {
            default_suites()
        }
    }

    /// 保存方案。
    pub fn save_suite(&self, suite: &Value) -> Value {
        let mut list = self.list_suites().as_array().cloned().unwrap_or_default();
        let id = suite
            .get("id")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .unwrap_or_else(|| make_id("suite"));
        let repeat = suite
            .get("repeat")
            .and_then(Value::as_f64)
            .map(|n| (n as i64).clamp(1, 20))
            .unwrap_or(1);
        let steps = suite
            .get("steps")
            .and_then(Value::as_array)
            .map(|a| a.iter().take(30).cloned().collect::<Vec<_>>())
            .unwrap_or_default();
        let clean = json!({
            "id": id,
            "name": truncate_chars(value_string(suite.get("name"), "未命名方案").trim(), 80),
            "description": truncate_chars(value_string(suite.get("description"), "").trim(), 200),
            "repeat": repeat,
            "steps": steps,
        });
        let idx = list
            .iter()
            .position(|s| s.get("id").and_then(Value::as_str) == Some(&id));
        if let Some(i) = idx {
            list[i] = clean.clone();
        } else {
            list.insert(0, clean.clone());
        }
        list.truncate(50);
        let _ = self.write_json("automation-suites.json", Value::Array(list));
        clean
    }

    /// 删除方案。
    pub fn delete_suite(&self, id: &str) -> Value {
        let list: Vec<Value> = self
            .list_suites()
            .as_array()
            .cloned()
            .unwrap_or_default()
            .into_iter()
            .filter(|s| s.get("id").and_then(Value::as_str) != Some(id))
            .collect();
        let _ = self.write_json("automation-suites.json", Value::Array(list.clone()));
        Value::Array(list)
    }
}

fn truncate_chars(s: &str, max: usize) -> String {
    s.chars().take(max).collect()
}
