//! 本地持久化存储：设备收藏、传输历史、测试历史与自动化方案。

use std::fs::{self, File};
use std::io::{self, BufWriter, Write};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use serde_json::{Value, json};

use crate::util::{make_id, now_iso, now_time};

/// 存储模块（可克隆，内部共享缓存）。
#[derive(Clone)]
pub struct Storage {
    dir: PathBuf,
    devices: Arc<JsonList>,
    transfers: Arc<JsonList>,
    tests: Arc<JsonList>,
    suites: Arc<JsonList>,
}

// 同一文件的读、修改和原子提交共用一把锁，不同文件互不阻塞。
struct JsonList {
    path: PathBuf,
    cache: Mutex<Option<Vec<Value>>>,
}

impl JsonList {
    fn new(path: PathBuf) -> Arc<Self> {
        Arc::new(Self {
            path,
            cache: Mutex::new(None),
        })
    }

    fn load<'a>(&self, cache: &'a mut Option<Vec<Value>>) -> Result<&'a mut Vec<Value>, String> {
        if cache.is_none() {
            let list = match fs::read(&self.path) {
                Ok(raw) => serde_json::from_slice(&raw)
                    .map_err(|e| format!("无法解析 {}: {e}", self.path.display()))?,
                Err(e) if e.kind() == io::ErrorKind::NotFound => Vec::new(),
                Err(e) => return Err(format!("无法读取 {}: {e}", self.path.display())),
            };
            *cache = Some(list);
        }
        Ok(cache.as_mut().expect("列表已加载"))
    }

    fn list(&self) -> Result<Value, String> {
        let mut cache = self.cache.lock().unwrap_or_else(|e| e.into_inner());
        Ok(Value::Array(self.load(&mut cache)?.clone()))
    }

    fn update(&self, edit: impl FnOnce(&mut Vec<Value>) -> Value) -> Result<Value, String> {
        let mut cache = self.cache.lock().unwrap_or_else(|e| e.into_inner());
        let list = self.load(&mut cache)?;
        let result = edit(list);
        if let Err(e) = self.persist(list) {
            // 丢弃未提交的变更，下次从原文件恢复，无需在每次追加前深拷贝全部历史。
            *cache = None;
            return Err(format!("无法保存 {}: {e}", self.path.display()));
        }
        Ok(result)
    }

    fn persist(&self, list: &[Value]) -> io::Result<()> {
        fs::create_dir_all(self.path.parent().expect("存储文件位于 ntt-store"))?;
        let tmp = self
            .path
            .with_extension(format!("{}.tmp", uuid::Uuid::new_v4()));
        let file = File::create_new(&tmp)?;
        let result = (|| {
            let mut writer = BufWriter::new(file);
            serde_json::to_writer(&mut writer, list)?;
            writer.flush()?;
            drop(writer);
            fs::rename(&tmp, &self.path)
        })();
        if result.is_err() {
            let _ = fs::remove_file(tmp);
        }
        result
    }

    fn delete(&self, id: &str) -> Result<Value, String> {
        self.update(|list| {
            list.retain(|item| item.get("id").and_then(Value::as_str) != Some(id));
            Value::Array(list.clone())
        })
    }

    fn clear(&self) -> Result<Value, String> {
        self.update(|list| {
            list.clear();
            json!([])
        })
    }
}

fn default_suites() -> Vec<Value> {
    vec![json!(
        {
            "id": "builtin-lan-check",
            "name": "基础网络连通性验收",
            "description": "依次检测 ICMP 延迟、TCP 端口与 DNS 解析，适合日常巡检",
            "repeat": 1,
            "steps": [
                { "id": "s1", "type": "ping", "name": "ICMP 延迟与丢包检测", "target": "127.0.0.1", "count": 3, "maxAvgMs": 50, "maxLossPct": 0 },
                { "id": "s2", "type": "port", "name": "常用端口连通检测", "target": "127.0.0.1", "port": 80, "expectOpen": false, "timeoutMs": 1000 },
                { "id": "s3", "type": "dns", "name": "DNS 解析校验", "target": "example.com", "recordType": "A", "server": "system" }
            ]
        }
    )]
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
        let dir = base_dir.join("ntt-store");
        Self {
            devices: JsonList::new(dir.join("devices.json")),
            transfers: JsonList::new(dir.join("transfer-history.json")),
            tests: JsonList::new(dir.join("test-history.json")),
            suites: JsonList::new(dir.join("automation-suites.json")),
            dir,
        }
    }

    /// 数据目录。
    pub fn data_dir(&self) -> String {
        self.dir.to_string_lossy().to_string()
    }

    // --- 1. 设备收藏库 ---

    /// 列出设备。
    pub fn list_devices(&self) -> Result<Value, String> {
        self.devices.list()
    }

    /// 保存设备（按 id 或 ip 去重）。
    pub fn save_device(&self, device: &Value) -> Result<Value, String> {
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
        self.devices.update(|list| {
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
            clean
        })
    }

    /// 删除设备。
    pub fn delete_device(&self, id: &str) -> Result<Value, String> {
        self.devices.delete(id)
    }

    // --- 2. 文件传输历史 ---

    /// 列出传输历史。
    pub fn list_transfer_history(&self) -> Result<Value, String> {
        self.transfers.list()
    }

    /// 追加传输历史。
    pub fn append_transfer_history(&self, entry: &Value) -> Result<Value, String> {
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
        self.transfers.update(|list| {
            list.insert(0, rec.clone());
            list.truncate(100);
            rec
        })
    }

    /// 清空传输历史。
    pub fn clear_transfer_history(&self) -> Result<Value, String> {
        self.transfers.clear()
    }

    // --- 3. 综合测试历史与报告 ---

    /// 列出测试历史。
    pub fn list_test_history(&self) -> Result<Value, String> {
        self.tests.list()
    }

    /// 追加测试历史。
    pub fn append_test_history(&self, entry: &Value) -> Result<Value, String> {
        let is_cancelled = entry
            .get("cancelled")
            .and_then(Value::as_bool)
            .unwrap_or(false)
            || entry.get("status").and_then(Value::as_str) == Some("cancelled")
            || entry.get("verdict").and_then(Value::as_str) == Some("CANCELLED");
        let supplied_verdict = entry
            .get("verdict")
            .and_then(Value::as_str)
            .filter(|v| !v.is_empty());
        let supplied_status = entry
            .get("status")
            .and_then(Value::as_str)
            .filter(|v| !v.is_empty());
        let passed = !is_cancelled
            && supplied_status != Some("failed")
            && supplied_verdict.is_none_or(|v| v == "PASS")
            && entry.get("passed").and_then(Value::as_bool).unwrap_or(true);
        let (verdict, status) = if is_cancelled {
            ("CANCELLED", "cancelled")
        } else if passed {
            ("PASS", supplied_status.unwrap_or("completed"))
        } else {
            (
                supplied_verdict.filter(|v| *v != "PASS").unwrap_or("FAIL"),
                supplied_status.unwrap_or("failed"),
            )
        };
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
        self.tests.update(|list| {
            list.insert(0, rec.clone());
            list.truncate(200);
            rec
        })
    }

    /// 删除测试历史。
    pub fn delete_test_history(&self, id: &str) -> Result<Value, String> {
        self.tests.delete(id)
    }

    /// 清空测试历史。
    pub fn clear_test_history(&self) -> Result<Value, String> {
        self.tests.clear()
    }

    // --- 4. 自动化测试方案 ---

    /// 列出方案（空时返回内置方案）。
    pub fn list_suites(&self) -> Result<Value, String> {
        let list = self.suites.list()?;
        if list.as_array().is_some_and(|a| !a.is_empty()) {
            Ok(list)
        } else {
            Ok(Value::Array(default_suites()))
        }
    }

    /// 保存方案。
    pub fn save_suite(&self, suite: &Value) -> Result<Value, String> {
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
        self.suites.update(|list| {
            if list.is_empty() {
                *list = default_suites();
            }
            let idx = list
                .iter()
                .position(|s| s.get("id").and_then(Value::as_str) == Some(&id));
            if let Some(i) = idx {
                list[i] = clean.clone();
            } else {
                list.insert(0, clean.clone());
            }
            list.truncate(50);
            clean
        })
    }

    /// 删除方案。
    pub fn delete_suite(&self, id: &str) -> Result<Value, String> {
        self.suites.delete(id)
    }
}

fn truncate_chars(s: &str, max: usize) -> String {
    s.chars().take(max).collect()
}
