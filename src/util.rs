//! 通用异步工具：外部命令执行、跨平台编码行读取、时间与正则缓存。

use std::process::Stdio;
use std::sync::LazyLock;
use std::time::Duration;

use regex::Regex;
use tokio::io::{AsyncRead, AsyncReadExt};

/// 内部平台标识：`windows` / `linux` / `macos`。
pub fn platform() -> &'static str {
    if cfg!(target_os = "windows") {
        "windows"
    } else if cfg!(target_os = "macos") {
        "macos"
    } else {
        "linux"
    }
}

/// 与 Electron `process.platform` 兼容的平台标识：`win32` / `darwin` / `linux`。
pub fn node_platform() -> &'static str {
    if cfg!(target_os = "windows") {
        "win32"
    } else if cfg!(target_os = "macos") {
        "darwin"
    } else {
        "linux"
    }
}

/// 是否 Windows。
pub fn is_windows() -> bool {
    cfg!(target_os = "windows")
}

/// 按平台解码命令输出（Windows 使用 GBK/CP936 无 BOM 嗅探解码，其余使用 UTF-8 容错解码）。
pub fn decode_output(bytes: &[u8]) -> String {
    if is_windows() {
        let (text, _) = encoding_rs::GBK.decode_without_bom_handling(bytes);
        text.into_owned()
    } else {
        String::from_utf8_lossy(bytes).into_owned()
    }
}

/// 构造统一配置的外部子进程命令：关闭控制台弹窗（Windows）、管道化输出、drop 时终止。
pub fn new_command(program: &str) -> tokio::process::Command {
    let mut command = tokio::process::Command::new(program);
    command
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);
    #[cfg(target_os = "windows")]
    command.creation_flags(0x0800_0000);
    command
}

/// 编译并缓存正则，判断文本是否匹配。
pub fn regex_is_match(pattern: &str, text: &str) -> bool {
    static CACHE: LazyLock<std::sync::Mutex<std::collections::HashMap<String, Regex>>> =
        LazyLock::new(|| std::sync::Mutex::new(std::collections::HashMap::new()));
    let mut cache = CACHE.lock().unwrap_or_else(|e| e.into_inner());
    let re = cache.entry(pattern.to_string()).or_insert_with(|| {
        Regex::new(pattern).unwrap_or_else(|_| Regex::new("$^").expect("兜底正则有效"))
    });
    re.is_match(text)
}

/// 编译并缓存正则，提取捕获组（不含整体匹配 group 0）。
pub fn regex_capture(pattern: &str, text: &str) -> Option<Vec<String>> {
    static CACHE: LazyLock<std::sync::Mutex<std::collections::HashMap<String, Regex>>> =
        LazyLock::new(|| std::sync::Mutex::new(std::collections::HashMap::new()));
    let mut cache = CACHE.lock().unwrap_or_else(|e| e.into_inner());
    let re = cache.entry(pattern.to_string()).or_insert_with(|| {
        Regex::new(pattern).unwrap_or_else(|_| Regex::new("$^").expect("兜底正则有效"))
    });
    let caps = re.captures(text)?;
    let mut out = Vec::with_capacity(caps.len().saturating_sub(1));
    for i in 1..caps.len() {
        out.push(
            caps.get(i)
                .map(|m| m.as_str().to_string())
                .unwrap_or_default(),
        );
    }
    Some(out)
}

/// 命令执行结果。
#[derive(Debug, Clone)]
pub struct CommandOutput {
    /// 是否成功（退出码 0）。
    pub ok: bool,
    /// 解码后的标准输出。
    pub output: String,
    /// 解码后的标准错误。
    pub stderr: String,
    /// 启动或超时错误（仅在 spawn 失败或超时时填充；正常退出由 `ok`/`code`/`stderr` 表达）。
    pub spawn_error: Option<String>,
    /// 面向调用方的错误文本（非 0 退出、超时或启动失败时填充）。
    pub error: Option<String>,
    /// 退出码。
    pub code: Option<i32>,
}

/// 执行外部命令并等待完成，超时后终止子进程。
pub async fn run_command(cmd: &str, args: &[String], timeout: Duration) -> CommandOutput {
    run_command_in_dir(cmd, args, timeout, None).await
}

/// 在指定工作目录执行外部命令并等待完成。
pub async fn run_command_in_dir(
    cmd: &str,
    args: &[String],
    timeout: Duration,
    cwd: Option<&std::path::Path>,
) -> CommandOutput {
    let mut command = new_command(cmd);
    command.args(args);
    if !is_windows() {
        command.env("LC_ALL", "C");
    }
    if let Some(dir) = cwd {
        command.current_dir(dir);
    }
    let child = match command.spawn() {
        Ok(c) => c,
        Err(e) => {
            let msg = e.to_string();
            return CommandOutput {
                ok: false,
                output: String::new(),
                stderr: String::new(),
                spawn_error: Some(msg.clone()),
                error: Some(msg),
                code: None,
            };
        }
    };
    match tokio::time::timeout(timeout, child.wait_with_output()).await {
        Ok(Ok(out)) => {
            let stdout = decode_output(&out.stdout);
            let stderr = decode_output(&out.stderr);
            let ok = out.status.success();
            let error = if ok {
                None
            } else if !stderr.trim().is_empty() {
                Some(stderr.trim().to_string())
            } else {
                Some(format!("退出码 {:?}", out.status.code()))
            };
            CommandOutput {
                ok,
                output: stdout,
                stderr,
                spawn_error: None,
                error,
                code: out.status.code(),
            }
        }
        Ok(Err(e)) => {
            let msg = e.to_string();
            CommandOutput {
                ok: false,
                output: String::new(),
                stderr: String::new(),
                spawn_error: Some(msg.clone()),
                error: Some(msg),
                code: None,
            }
        }
        Err(_) => CommandOutput {
            ok: false,
            output: String::new(),
            stderr: String::new(),
            spawn_error: Some("timeout".to_string()),
            error: Some("timeout".to_string()),
            code: None,
        },
    }
}

/// 跨平台流式行读取器：
/// - 按原始字节读取并用 `decode_output` 解码（Windows CP936 不会因非 UTF-8 报错中断）；
/// - 同时支持 `\r\n`、`\n` 与独立 `\r`（适配 HRUFT 等终端进度条实时刷新）。
pub struct ByteLineReader<R> {
    reader: R,
    buf: Vec<u8>,
    eof: bool,
    split_cr: bool,
}

impl<R: AsyncRead + Unpin> ByteLineReader<R> {
    /// 新建行读取器；`split_cr` 为 true 时把独立 `\r` 也作为行分隔符。
    pub fn new(reader: R, split_cr: bool) -> Self {
        Self {
            reader,
            buf: Vec::with_capacity(4096),
            eof: false,
            split_cr,
        }
    }

    fn take_buffered_line(&mut self) -> Option<String> {
        let pos = if self.split_cr {
            self.buf.iter().position(|&b| b == b'\n' || b == b'\r')
        } else {
            self.buf.iter().position(|&b| b == b'\n')
        };
        if let Some(idx) = pos {
            let sep = self.buf[idx];
            let mut end = idx;
            if sep == b'\n' && end > 0 && self.buf[end - 1] == b'\r' {
                end -= 1;
            }
            let line = decode_output(&self.buf[..end]);
            let consume = if sep == b'\r' && self.buf.get(idx + 1) == Some(&b'\n') {
                idx + 2
            } else {
                idx + 1
            };
            self.buf.drain(..consume);
            return Some(line);
        }
        if self.eof && !self.buf.is_empty() {
            let raw = std::mem::take(&mut self.buf);
            let trimmed = raw.strip_suffix(b"\r").unwrap_or(&raw);
            return Some(decode_output(trimmed));
        }
        None
    }

    /// 读取下一行；到达 EOF 返回 `Ok(None)`。
    pub async fn next_line(&mut self) -> std::io::Result<Option<String>> {
        loop {
            if let Some(line) = self.take_buffered_line() {
                return Ok(Some(line));
            }
            if self.eof {
                return Ok(None);
            }
            let mut chunk = [0u8; 4096];
            let n = self.reader.read(&mut chunk).await?;
            if n == 0 {
                self.eof = true;
            } else {
                self.buf.extend_from_slice(&chunk[..n]);
                // 防御异常超长无换行输出造成内存无限增长
                if self.buf.len() > 1024 * 1024 {
                    let raw = std::mem::take(&mut self.buf);
                    return Ok(Some(decode_output(&raw)));
                }
            }
        }
    }
}

/// 从可选的 `ByteLineReader` 中读取下一行。
pub async fn next_byte_line<R: AsyncRead + Unpin>(
    reader: &mut Option<ByteLineReader<R>>,
) -> std::io::Result<Option<String>> {
    match reader {
        Some(r) => r.next_line().await,
        None => Ok(None),
    }
}

/// 当前 UTC ISO8601 时间。
pub fn now_iso() -> String {
    chrono::Utc::now().to_rfc3339()
}

/// 当前本地时间 `HH:MM:SS`。
pub fn now_time() -> String {
    chrono::Local::now().format("%H:%M:%S").to_string()
}

/// 当前毫秒时间戳。
pub fn now_millis() -> i64 {
    chrono::Utc::now().timestamp_millis()
}

/// 生成带前缀的短 ID。
pub fn make_id(prefix: &str) -> String {
    let ts = now_millis();
    let ts36 = base36(ts as u64);
    let rand_hex = uuid::Uuid::new_v4().simple().to_string();
    format!("{prefix}-{ts36}-{}", &rand_hex[..6])
}

fn base36(mut n: u64) -> String {
    const DIGITS: &[u8] = b"0123456789abcdefghijklmnopqrstuvwxyz";
    if n == 0 {
        return "0".to_string();
    }
    let mut out = Vec::new();
    while n > 0 {
        out.push(DIGITS[(n % 36) as usize]);
        n /= 36;
    }
    out.reverse();
    String::from_utf8_lossy(&out).into_owned()
}
