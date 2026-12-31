//! 运行时：随包二进制定位、环境自检、探活缓存与命令探测。

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use serde_json::{Value, json};

use crate::core::format_native_exit_code;
use crate::util::{is_windows, node_platform, platform, run_command, run_command_in_dir};

/// 运行时上下文（可克隆，内置探测结果缓存）。
#[derive(Clone)]
pub struct Runtime {
    resource_dir: Option<PathBuf>,
    bin_dir_override: Option<PathBuf>,
    probe_cache: Arc<Mutex<HashMap<String, Value>>>,
}

impl Runtime {
    /// 新建运行时。
    pub fn new(resource_dir: Option<PathBuf>) -> Self {
        Self {
            resource_dir,
            bin_dir_override: None,
            probe_cache: Arc::new(Mutex::new(HashMap::new())),
        }
    }

    /// 指定固定随包二进制目录构建运行时（供测试或自定义部署使用）。
    pub fn with_bin_dir(bin_dir: PathBuf) -> Self {
        Self {
            resource_dir: None,
            bin_dir_override: Some(bin_dir),
            probe_cache: Arc::new(Mutex::new(HashMap::new())),
        }
    }

    /// 内部平台标识（`windows`/`linux`/`macos`）。
    pub fn platform(&self) -> &'static str {
        platform()
    }

    /// 随包二进制目录。
    pub fn bin_dir(&self) -> PathBuf {
        if let Some(dir) = &self.bin_dir_override {
            return dir.clone();
        }
        if let Ok(dir) = std::env::var("NTT_BIN_DIR")
            && !dir.trim().is_empty()
        {
            return PathBuf::from(dir);
        }
        let plat = match platform() {
            "windows" => "windows",
            "macos" => "mac",
            _ => "linux",
        };
        let mut candidates = vec![
            PathBuf::from(env!("CARGO_MANIFEST_DIR"))
                .join("resources")
                .join("bin")
                .join(plat),
        ];
        if let Some(res) = &self.resource_dir {
            candidates.push(res.join("bin").join(plat));
            candidates.push(res.join("bin"));
            candidates.push(res.join("resources").join("bin").join(plat));
        }
        if let Ok(exe) = std::env::current_exe()
            && let Some(dir) = exe.parent()
        {
            candidates.push(dir.join("resources").join("bin").join(plat));
            candidates.push(dir.join("bin").join(plat));
        }
        for c in &candidates {
            if c.exists() {
                return c.clone();
            }
        }
        candidates.into_iter().next().unwrap_or_default()
    }

    /// 解析随包可执行文件路径（Unix 自动补齐可执行权限）。
    pub fn exec_path(&self, name: &str) -> Option<PathBuf> {
        let p = self.bin_dir().join(name);
        if p.exists() {
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                if let Ok(meta) = std::fs::metadata(&p) {
                    let mode = meta.permissions().mode();
                    if mode & 0o111 == 0 {
                        let _ =
                            std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o755));
                    }
                }
            }
            Some(p)
        } else {
            None
        }
    }

    /// 在 PATH 中查找可执行文件。
    pub async fn find_in_path(&self, candidates: &[&str]) -> Option<String> {
        let cmd = if is_windows() { "where" } else { "which" };
        for name in candidates {
            let res = run_command(cmd, &[(*name).to_string()], Duration::from_millis(1500)).await;
            if res.ok
                && let Some(line) = res.output.lines().next()
            {
                let found = line.trim();
                if !found.is_empty() {
                    return Some(found.to_string());
                }
            }
        }
        None
    }

    /// 探测二进制是否可运行（按路径+参数缓存，工作目录设为二进制所在目录以解析同级 DLL）。
    pub async fn probe_binary(&self, path: &Path, args: &[&str]) -> Value {
        let cache_key = format!("probe:{}:{}", path.to_string_lossy(), args.join(" "));
        if let Some(cached) = self
            .probe_cache
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(&cache_key)
            .cloned()
        {
            return cached;
        }
        let arg_list: Vec<String> = args.iter().map(|s| (*s).to_string()).collect();
        let res = run_command_in_dir(
            &path.to_string_lossy(),
            &arg_list,
            Duration::from_millis(2500),
            path.parent(),
        )
        .await;
        let combined = format!("{}\n{}", res.output, res.stderr).trim().to_string();
        let result = if res.spawn_error.is_none() && res.ok {
            json!({ "ok": true, "output": combined, "status": 0, "error": Value::Null })
        } else if let Some(spawn_err) = res.spawn_error {
            json!({ "ok": false, "output": combined, "status": res.code, "error": spawn_err })
        } else {
            let first_line = combined.lines().next().unwrap_or("").trim().to_string();
            let exit_desc = res
                .code
                .map(|c| format_native_exit_code(i64::from(c)))
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| format!("退出码 {:?}", res.code));
            let error = if first_line.is_empty() {
                exit_desc
            } else {
                first_line
            };
            json!({ "ok": false, "output": combined, "status": res.code, "error": error })
        };
        self.probe_cache
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(cache_key, result.clone());
        result
    }

    /// 诊断 iPerf 可执行文件。
    pub async fn diagnose_iperf(&self, version: &str) -> Value {
        let name = if is_windows() {
            format!("{version}.exe")
        } else {
            version.to_string()
        };
        let bundled = self.exec_path(&name);
        let sys_candidates: Vec<&str> = if version == "iperf2" {
            vec!["iperf", "iperf2"]
        } else {
            vec![version]
        };
        if let Some(bundled_path) = &bundled {
            let probe = self.probe_binary(bundled_path, &["--version"]).await;
            if probe.get("ok").and_then(Value::as_bool) == Some(true) {
                let version_text = probe
                    .get("output")
                    .and_then(Value::as_str)
                    .and_then(|s| s.lines().next())
                    .filter(|s| !s.is_empty())
                    .unwrap_or(version)
                    .to_string();
                return json!({
                    "ok": true,
                    "path": bundled_path.to_string_lossy(),
                    "source": "bundled",
                    "versionText": version_text,
                    "error": Value::Null,
                    "hint": "",
                });
            }
            if let Some(sys_bin) = self.find_in_path(&sys_candidates).await
                && Path::new(&sys_bin) != bundled_path.as_path()
            {
                let sys_probe = self.probe_binary(Path::new(&sys_bin), &["--version"]).await;
                if sys_probe.get("ok").and_then(Value::as_bool) == Some(true) {
                    let version_text = sys_probe
                        .get("output")
                        .and_then(Value::as_str)
                        .and_then(|s| s.lines().next())
                        .filter(|s| !s.is_empty())
                        .unwrap_or(&sys_bin)
                        .to_string();
                    let probe_error = probe.get("error").and_then(Value::as_str).unwrap_or("");
                    return json!({
                        "ok": true,
                        "path": sys_bin,
                        "source": "system",
                        "versionText": version_text,
                        "error": Value::Null,
                        "hint": format!("内置二进制不可用 ({probe_error})，已自动回退到系统 {sys_bin}"),
                    });
                }
            }
            let error = probe
                .get("error")
                .and_then(Value::as_str)
                .unwrap_or("内置二进制无法运行");
            let hint = if platform() == "linux" {
                "内置 iPerf2 与当前系统不兼容，请安装系统版 iperf (如 sudo apt install iperf 或 sudo pacman -S iperf2)"
            } else if is_windows() {
                "内置 iPerf2 无法在当前 Windows 环境下启动（可能缺少依赖 DLL 或被安全软件拦截），请重新安装最新版 NetTestTool 或将系统版 iperf2.exe 加入 PATH"
            } else {
                "请重新准备 iPerf2 二进制"
            };
            return json!({
                "ok": false,
                "path": Value::Null,
                "source": "incompatible",
                "versionText": "",
                "error": error,
                "hint": hint,
            });
        }
        if let Some(sys_bin) = self.find_in_path(&sys_candidates).await {
            let sys_probe = self.probe_binary(Path::new(&sys_bin), &["--version"]).await;
            if sys_probe.get("ok").and_then(Value::as_bool) == Some(true) {
                let version_text = sys_probe
                    .get("output")
                    .and_then(Value::as_str)
                    .and_then(|s| s.lines().next())
                    .filter(|s| !s.is_empty())
                    .unwrap_or(&sys_bin)
                    .to_string();
                return json!({
                    "ok": true,
                    "path": sys_bin,
                    "source": "system",
                    "versionText": version_text,
                    "error": Value::Null,
                    "hint": "",
                });
            }
        }
        let hint = if platform() == "linux" {
            "请安装系统版 iperf (sudo apt install iperf) 或补齐随包二进制"
        } else if is_windows() {
            "未找到内置 iperf2.exe，请重新安装 NetTestTool 或将系统版 iperf2.exe 加入 PATH"
        } else {
            "请补齐随包二进制文件"
        };
        json!({
            "ok": false,
            "path": Value::Null,
            "source": "missing",
            "versionText": "",
            "error": format!("未找到 {version} 可执行文件"),
            "hint": hint,
        })
    }

    /// 解析 HRUFT 路径。
    pub fn hruft_path(&self) -> (Option<PathBuf>, String) {
        let name = if is_windows() { "hruft.exe" } else { "hruft" };
        (self.exec_path(name), name.to_string())
    }

    /// 环境自检。
    pub async fn environment_health(&self) -> Value {
        let iperf = self.diagnose_iperf("iperf2").await;
        let (hruft_path, _) = self.hruft_path();
        let mut hruft_ok = hruft_path.is_some();
        let mut hruft_err: Value = if hruft_ok {
            Value::Null
        } else {
            json!("未找到 HRUFT 二进制文件")
        };
        if let Some(p) = &hruft_path {
            let probe = self.probe_binary(p, &["--version"]).await;
            let status = probe.get("status").and_then(Value::as_i64);
            let fatal = status.is_some_and(|s| {
                matches!(
                    s as u32,
                    0xC000_0135 | 0xC000_007B | 0xC000_0142 | 0xC000_0005
                )
            });
            let error = probe
                .get("error")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string();
            let upper = error.to_ascii_uppercase();
            let fatal_error = upper.contains("GLIBC")
                || upper.contains("ENOENT")
                || upper.contains("EACCES")
                || upper.contains("0XC0000135")
                || upper.contains("0XC000007B")
                || upper.contains("0XC0000142");
            if fatal || fatal_error {
                hruft_ok = false;
                hruft_err = json!(error);
            }
        }
        let trace_tool = if is_windows() {
            Some("tracert".to_string())
        } else {
            self.find_in_path(&["traceroute", "tracepath"]).await
        };
        let ping_tool = if is_windows() {
            Some("ping".to_string())
        } else {
            self.find_in_path(&["ping"]).await
        };
        json!({
            "platform": node_platform(),
            "arch": std::env::consts::ARCH,
            "iperf": iperf,
            "hruft": {
                "ok": hruft_ok,
                "path": hruft_path.map(|p| p.to_string_lossy().to_string()),
                "error": hruft_err,
            },
            "ping": { "ok": ping_tool.is_some(), "path": ping_tool },
            "traceroute": {
                "ok": trace_tool.is_some(),
                "path": trace_tool,
                "hint": if trace_tool.is_some() {
                    ""
                } else if platform() == "linux" {
                    "未检测到 traceroute / tracepath，请运行 sudo apt install traceroute 或 sudo apt install iputils-tracepath"
                } else {
                    ""
                },
            },
        })
    }
}
