//! 全模块后端集成测试与故障注入回归套件。
//! 覆盖存储、任务注册表、运行时、系统信息、Ping、扫描、Socket 调试、
//! TCP v2 / HRUFT 文件传输、iPerf2 吞吐量、HTTP/TLS/端口/分层诊断及自动化编排。

use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use nettesttool_rs_lib::core;
use nettesttool_rs_lib::state::{AppState, Ctx, EventSink};
use nettesttool_rs_lib::storage::Storage;
use nettesttool_rs_lib::tasks::TaskRegistry;
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio_util::sync::CancellationToken;

#[derive(Default, Clone)]
struct RecordingEventSink {
    events: Arc<Mutex<Vec<(String, Value)>>>,
}

impl EventSink for RecordingEventSink {
    fn emit(&self, channel: &str, payload: Value) {
        self.events
            .lock()
            .unwrap()
            .push((channel.to_string(), payload));
    }
}

impl RecordingEventSink {
    fn snapshot(&self) -> Vec<(String, Value)> {
        self.events.lock().unwrap().clone()
    }

    fn of(&self, channel: &str) -> Vec<Value> {
        self.events
            .lock()
            .unwrap()
            .iter()
            .filter(|(c, _)| c == channel)
            .map(|(_, v)| v.clone())
            .collect()
    }

    async fn wait_for<F>(&self, channel: &str, timeout: Duration, pred: F) -> Option<Value>
    where
        F: Fn(&Value) -> bool,
    {
        let deadline = Instant::now() + timeout;
        loop {
            if let Some(found) = self
                .events
                .lock()
                .unwrap()
                .iter()
                .filter(|(c, _)| c == channel)
                .map(|(_, v)| v)
                .find(|v| pred(v))
                .cloned()
            {
                return Some(found);
            }
            if Instant::now() >= deadline {
                return None;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }
}

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(prefix: &str) -> Self {
        let dir = std::env::temp_dir().join(format!(
            "ntt-rs-{prefix}-{}-{}",
            std::process::id(),
            uuid::Uuid::new_v4()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        Self { path: dir }
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.path);
    }
}

struct TestHarness {
    _dir: TempDir,
    state: AppState,
    sink: RecordingEventSink,
}

impl TestHarness {
    fn new(name: &str) -> Self {
        let dir = TempDir::new(name);
        let sink = RecordingEventSink::default();
        let ctx = Ctx::with_parts(dir.path().to_path_buf(), None, Arc::new(sink.clone()));
        let state = AppState::new(ctx);
        Self {
            _dir: dir,
            state,
            sink,
        }
    }

    fn with_bin_dir(name: &str, bin_dir: PathBuf) -> Self {
        let dir = TempDir::new(name);
        let sink = RecordingEventSink::default();
        let ctx = Ctx::with_bin_dir(dir.path().to_path_buf(), bin_dir, Arc::new(sink.clone()));
        let state = AppState::new(ctx);
        Self {
            _dir: dir,
            state,
            sink,
        }
    }

    fn data_dir(&self) -> &Path {
        self._dir.path()
    }
}

impl Drop for TestHarness {
    fn drop(&mut self) {
        self.state.ctx.tasks().cancel_all();
        self.state.ping.cleanup();
        self.state.scan.cleanup();
        self.state.system.cleanup();
        self.state.throughput.cleanup();
        self.state.transfer.cleanup();
        self.state.diagnostics.cleanup();
        self.state.socket.cleanup();
        self.state.automation.cleanup();
    }
}

static NEXT_TEST_PORT: std::sync::atomic::AtomicU16 = std::sync::atomic::AtomicU16::new(24100);

async fn free_tcp_port() -> u16 {
    for _ in 0..500 {
        let port = NEXT_TEST_PORT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        if TcpListener::bind(("127.0.0.1", port)).await.is_ok() {
            return port;
        }
    }
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    listener.local_addr().unwrap().port()
}

/// 在各平台内核临时端口段（Linux 32768..60999 / Win & macOS 49152..65535）之外挑选确定返回 ECONNREFUSED 的关闭端口，
/// 避免并发 `:0` 监听测试抢占，同时兼容 Linux / Windows（回环 RST 需 ~1-2s 重试）/ macOS。
async fn find_closed_tcp_port(range_start: u16) -> u16 {
    for port in range_start..range_start + 100 {
        if let Ok(Err(e)) = tokio::time::timeout(
            Duration::from_millis(3500),
            TcpStream::connect(("127.0.0.1", port)),
        )
        .await
            && e.kind() == std::io::ErrorKind::ConnectionRefused
        {
            return port;
        }
    }
    panic!(
        "未在端口段 {range_start}..{} 找到可用关闭端口",
        range_start + 100
    );
}

async fn free_udp_port() -> u16 {
    for _ in 0..500 {
        let port = NEXT_TEST_PORT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        if UdpSocket::bind(("127.0.0.1", port)).await.is_ok() {
            return port;
        }
    }
    let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    sock.local_addr().unwrap().port()
}

fn bundled_linux_bin_dir() -> Option<PathBuf> {
    if !cfg!(target_os = "linux") {
        return None;
    }
    let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("resources/bin/linux");
    dir.exists().then_some(dir)
}

fn deterministic_bytes(len: usize, seed: u8) -> Vec<u8> {
    let mut out = Vec::with_capacity(len);
    let mut x = seed.wrapping_add(17);
    for i in 0..len {
        x = x
            .wrapping_mul(31)
            .wrapping_add((i & 0xFF) as u8)
            .wrapping_add(7);
        out.push(x);
    }
    out
}

// ==================== 1. Storage / TaskRegistry / Runtime ====================

#[test]
fn storage_persists_across_restarts() {
    let dir = TempDir::new("storage");
    let s1 = Storage::new(dir.path().to_path_buf());

    // 设备收藏库：新增 + 同 IP 去重更新 + 删除
    let d1 = s1
        .save_device(&json!({
            "name": "Core Switch",
            "ip": "192.168.1.1",
            "mac": "aa:bb:cc:dd:ee:ff",
            "group": "机房"
        }))
        .unwrap();
    let d1_id = d1["id"].as_str().unwrap().to_string();
    let d1_dup = s1
        .save_device(&json!({
            "name": "Core Switch Updated",
            "ip": "192.168.1.1",
            "group": "核心层"
        }))
        .unwrap();
    assert_eq!(d1_dup["id"].as_str().unwrap(), d1_id);
    assert_eq!(s1.list_devices().unwrap().as_array().unwrap().len(), 1);

    // 传输历史
    s1.append_transfer_history(&json!({
        "direction": "发送",
        "fileName": "demo.bin",
        "fileSize": 1024,
        "ok": true,
        "protocol": "TCP"
    }))
    .unwrap();

    // 测试历史：取消态强制 passed=false, verdict=CANCELLED
    let r_cancel = s1
        .append_test_history(&json!({
            "title": "中断测试", "verdict": "PASS", "status": "completed",
            "cancelled": true,
            "passed": true
        }))
        .unwrap();
    assert_eq!(r_cancel["passed"], false);
    assert_eq!(r_cancel["verdict"], "CANCELLED");
    assert_eq!(r_cancel["status"], "cancelled");

    // 自动化方案：默认内置 + 自定义保存
    assert!(!s1.list_suites().unwrap().as_array().unwrap().is_empty());
    let custom = s1
        .save_suite(&json!({
            "name": "自定义巡检",
            "repeat": 2,
            "steps": [{ "type": "port", "target": "127.0.0.1", "port": 80 }]
        }))
        .unwrap();
    let custom_id = custom["id"].as_str().unwrap().to_string();

    // 重新构造 Storage 实例验证真正落盘持久化
    let s2 = Storage::new(dir.path().to_path_buf());
    assert_eq!(s2.list_devices().unwrap()[0]["name"], "Core Switch Updated");
    assert_eq!(s2.list_devices().unwrap()[0]["group"], "核心层");
    assert_eq!(
        s2.list_transfer_history().unwrap()[0]["fileName"],
        "demo.bin"
    );
    assert_eq!(s2.list_test_history().unwrap()[0]["verdict"], "CANCELLED");
    assert!(
        s2.list_suites()
            .unwrap()
            .as_array()
            .unwrap()
            .iter()
            .any(|s| s["id"] == custom_id)
    );

    s2.delete_device(&d1_id).unwrap();
    assert!(s2.list_devices().unwrap().as_array().unwrap().is_empty());
    s2.clear_transfer_history().unwrap();
    assert!(
        s2.list_transfer_history()
            .unwrap()
            .as_array()
            .unwrap()
            .is_empty()
    );
    s2.delete_test_history(r_cancel["id"].as_str().unwrap())
        .unwrap();
    assert!(
        s2.list_test_history()
            .unwrap()
            .as_array()
            .unwrap()
            .is_empty()
    );
    s2.delete_suite(&custom_id).unwrap();
    assert!(
        !s2.list_suites()
            .unwrap()
            .as_array()
            .unwrap()
            .iter()
            .any(|s| s["id"] == custom_id)
    );
}

#[test]
fn storage_does_not_count_unknown_or_failed_reports_as_passed() {
    let dir = TempDir::new("verdict");
    let store = Storage::new(dir.path().to_path_buf());
    let unknown = store
        .append_test_history(&json!({"verdict": "UNKNOWN"}))
        .unwrap();
    assert_eq!(unknown["passed"], false);
    assert_eq!(unknown["verdict"], "UNKNOWN");
    let failed = store
        .append_test_history(&json!({"status": "failed", "passed": true}))
        .unwrap();
    assert_eq!(failed["passed"], false);
    assert_eq!(failed["verdict"], "FAIL");
}

#[test]
fn storage_keeps_concurrent_appends_on_disk() {
    let dir = TempDir::new("concurrent");
    let store = Storage::new(dir.path().to_path_buf());
    let barrier = std::sync::Barrier::new(8);
    std::thread::scope(|scope| {
        for worker in 0..8 {
            let store = store.clone();
            let barrier = &barrier;
            scope.spawn(move || {
                barrier.wait();
                for i in 0..8 {
                    store
                        .append_transfer_history(&json!({"id": format!("{worker}-{i}")}))
                        .unwrap();
                }
            });
        }
    });
    let disk = Storage::new(dir.path().to_path_buf())
        .list_transfer_history()
        .unwrap();
    assert_eq!(disk, store.list_transfer_history().unwrap());
    let ids: std::collections::HashSet<_> = disk
        .as_array()
        .unwrap()
        .iter()
        .map(|item| item["id"].as_str().unwrap())
        .collect();
    assert_eq!(ids.len(), 64);
}

#[test]
fn storage_failed_commit_invalidates_cache_and_cleans_temp_file() {
    let dir = TempDir::new("failed-commit");
    let store = Storage::new(dir.path().to_path_buf());
    let original = store
        .append_test_history(&json!({"title": "原记录"}))
        .unwrap();
    let path = PathBuf::from(store.data_dir()).join("test-history.json");
    let backup = dir.path().join("backup.json");
    std::fs::rename(&path, &backup).unwrap();
    std::fs::create_dir(&path).unwrap();
    assert!(
        store
            .append_test_history(&json!({"title": "失败记录"}))
            .is_err()
    );
    assert_eq!(std::fs::read_dir(store.data_dir()).unwrap().count(), 1);
    std::fs::remove_dir(&path).unwrap();
    std::fs::rename(backup, path).unwrap();
    assert_eq!(store.list_test_history().unwrap(), json!([original]));
}

#[test]
fn storage_preserves_unreadable_json() {
    let dir = TempDir::new("corrupt");
    let store = Storage::new(dir.path().to_path_buf());
    std::fs::create_dir_all(store.data_dir()).unwrap();
    let path = PathBuf::from(store.data_dir()).join("devices.json");
    for raw in ["[", "{}"] {
        std::fs::write(&path, raw).unwrap();
        assert!(store.save_device(&json!({"ip":"127.0.0.1"})).is_err());
        assert_eq!(std::fs::read_to_string(&path).unwrap(), raw);
    }
}

#[test]
fn task_registry_tracks_and_cancels() {
    let reg = TaskRegistry::new();
    let (g1, t1) = reg.register("ping", "127.0.0.1");
    let (g2, t2) = reg.register("http", "http://127.0.0.1");
    assert_eq!(reg.list_active().len(), 2);
    assert_eq!(reg.cancel_all(), 2);
    assert!(t1.is_cancelled());
    assert!(t2.is_cancelled());
    assert!(reg.list_active().is_empty());
    drop(g1);
    drop(g2);
}

#[tokio::test]
async fn runtime_environment_health_and_exit_code_diagnosis() {
    let h = TestHarness::new("runtime");
    let health = h.state.ctx.runtime().environment_health().await;
    let expected_plat = if cfg!(target_os = "windows") {
        "win32"
    } else if cfg!(target_os = "macos") {
        "darwin"
    } else {
        "linux"
    };
    assert_eq!(health["platform"], expected_plat);
    if bundled_linux_bin_dir().is_some() {
        assert_eq!(health["iperf"]["ok"], true);
        assert_eq!(health["hruft"]["ok"], true);
    }

    // 模拟无 stderr 的非零退出二进制：probe_binary 不应返回空错误
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let fake_dir = TempDir::new("fake-bin");
        let fake = fake_dir.path().join("fail-silent");
        std::fs::write(&fake, "#!/bin/sh\nexit 7\n").unwrap();
        std::fs::set_permissions(&fake, std::fs::Permissions::from_mode(0o755)).unwrap();
        let probe = h
            .state
            .ctx
            .runtime()
            .probe_binary(&fake, &["--version"])
            .await;
        assert_eq!(probe["ok"], false);
        let err = probe["error"].as_str().unwrap_or("");
        assert!(!err.is_empty(), "非零退出时 error 不应为空");
        // 第二次应命中缓存
        let probe2 = h
            .state
            .ctx
            .runtime()
            .probe_binary(&fake, &["--version"])
            .await;
        assert_eq!(probe, probe2);
    }
}

// ==================== 2. System / Ping / Scan ====================

#[tokio::test]
async fn system_interfaces_host_info_and_nic_monitor() {
    let h = TestHarness::new("system");
    let ifaces = h.state.system.get_interfaces().await;
    for iface in &ifaces {
        let name = iface["name"].as_str().unwrap_or("");
        let ip = iface["ip"].as_str().unwrap_or("");
        assert!(name != "lo" && name != "lo0", "不应返回回环网卡: {iface}");
        assert!(!ip.starts_with("127."), "不应返回 127.x 地址: {iface}");
    }

    let info = h.state.system.get_host_info().await;
    assert!(!info["hostname"].as_str().unwrap_or("").is_empty());
    let expected_plat = if cfg!(target_os = "windows") {
        "win32"
    } else if cfg!(target_os = "macos") {
        "darwin"
    } else {
        "linux"
    };
    assert_eq!(info["platform"], expected_plat);

    // 启动网卡监控收到至少 1 次更新并停止（Windows 冷启动 PowerShell 需数秒，给予 12s 宽限）
    let started = h.state.system.start_nic_monitor(Some(&json!(800)));
    assert_eq!(started["running"], true);
    let sample = h
        .sink
        .wait_for("nic-traffic-update", Duration::from_secs(12), |_| true)
        .await;
    assert!(sample.is_some(), "应收到 nic-traffic-update 事件");
    let stopped = h.state.system.stop_nic_monitor();
    assert_eq!(stopped["running"], false);

    // 监听端口检测：绑定临时端口并校验（若系统存在 ss/netstat）
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let ports = h.state.system.get_listening_ports().await;
    if !ports.is_empty() {
        assert!(
            ports
                .iter()
                .any(|p| p["port"].as_u64() == Some(u64::from(port))),
            "监听端口列表应包含临时绑定的端口 {port}"
        );
    }
    drop(listener);
}

#[tokio::test]
async fn ping_cancellation_and_invalid_target_handling() {
    let h = TestHarness::new("ping");
    // 预取消令牌必须立即返回 cancelled
    let cancel = CancellationToken::new();
    cancel.cancel();
    let res = h
        .state
        .ping
        .probe_once("127.0.0.1", 32, 1000, Some(&cancel))
        .await;
    assert_eq!(res["ok"], false);
    assert_eq!(res["status"], "cancelled");

    // 非法目标在 start 时立即发出 failed 状态
    h.state.ping.start(&json!({ "target": "bad target host" }));
    let ev = h
        .sink
        .wait_for("ping-status", Duration::from_secs(1), |v| {
            v["status"] == "failed"
        })
        .await;
    assert!(ev.is_some(), "非法目标应触发 ping-status failed");

    // Multi-ping 空目标
    h.state.ping.start_multi(&json!({ "targets": [] }));
    let m_ev = h
        .sink
        .wait_for("ping-multi-status", Duration::from_secs(1), |v| {
            v["running"] == false && v["error"].is_string()
        })
        .await;
    assert!(m_ev.is_some());

    // 若本机环境允许 ICMP ping 回环，则再验证一次完整 2 包 ping
    let probe = h.state.ping.probe_once("127.0.0.1", 32, 1500, None).await;
    if probe["ok"] == true {
        let h2 = TestHarness::new("ping-ok");
        h2.state
            .ping
            .start(&json!({ "target": "127.0.0.1", "count": 2, "interval": 0.2 }));
        let done = h2
            .sink
            .wait_for("ping-status", Duration::from_secs(8), |v| {
                v["status"] == "completed"
            })
            .await;
        assert!(done.is_some(), "2 包回环 Ping 应正常完成");
        let replies = h2.sink.of("ping-reply");
        assert!(
            replies
                .iter()
                .all(|v| !v.as_str().unwrap_or("").contains("时间<=1ms")),
            "不应出现错误的 '时间<=1ms' 文案"
        );
    }
}

#[tokio::test]
async fn ping_fast_interval_native_icmp() {
    if surge_ping::Client::new(&surge_ping::Config::default()).is_err() {
        // 当前环境不支持非特权原生 ICMP（如 Windows 非管理员 / 部分 Linux 发行版），快 Ping 会回退系统 ping
        return;
    }
    let h = TestHarness::new("ping-fast");
    let probe = h.state.ping.probe_once("127.0.0.1", 32, 1500, None).await;
    if probe["ok"] != true {
        return;
    }
    let start = Instant::now();
    h.state.ping.start(&json!({
        "target": "127.0.0.1", "count": 100, "interval": 0.001, "size": 32
    }));
    let done = h
        .sink
        .wait_for("ping-status", Duration::from_secs(5), |v| {
            v["status"] == "completed"
        })
        .await;
    assert!(done.is_some(), "快 Ping 应在 5 秒内完成 100 包");
    let elapsed = start.elapsed();
    assert!(
        elapsed < Duration::from_millis(2500),
        "100 包 1ms 间隔应明显快于顺序系统 ping，实际耗时 {elapsed:?}"
    );
    let samples = h.sink.of("ping-sample");
    assert_eq!(samples.len(), 100, "应产生 100 个 ping-sample");
    let ok = samples.iter().filter(|s| s["ok"] == true).count();
    assert!(ok >= 90, "回环快 Ping 应绝大多数成功，实际 {ok}/100");
    let replies: Vec<String> = h
        .sink
        .of("ping-reply")
        .iter()
        .filter_map(|v| v.as_str().map(str::to_string))
        .collect();
    assert!(
        replies.iter().all(|r| !r.contains("来自 127.0.0.1 的回复")),
        "高频快 Ping 不应逐包刷日志"
    );
    assert!(
        replies.iter().any(|r| r.contains("快 Ping")),
        "快 Ping 应输出汇总日志"
    );
}

#[tokio::test]
async fn ping_fast_sustained_stress() {
    if surge_ping::Client::new(&surge_ping::Config::default()).is_err() {
        return;
    }
    let h = TestHarness::new("ping-stress");
    let probe = h.state.ping.probe_once("127.0.0.1", 32, 1500, None).await;
    if probe["ok"] != true {
        return;
    }
    let start = Instant::now();
    h.state.ping.start(&json!({
        "target": "127.0.0.1", "count": 1000, "interval": 0.001, "size": 32
    }));
    let done = h
        .sink
        .wait_for("ping-status", Duration::from_secs(10), |v| {
            v["status"] == "completed"
        })
        .await;
    assert!(done.is_some(), "1000 包 1ms 快 Ping 应在 10 秒内完成");
    let elapsed = start.elapsed();
    // Windows CI 管理员环境原生 ICMP 可用，但回环调度开销大于 Linux，放宽上限。
    let bound = if cfg!(windows) {
        Duration::from_secs(15)
    } else {
        Duration::from_secs(6)
    };
    assert!(
        elapsed < bound,
        "1000 包 1ms 间隔耗时过长: {elapsed:?}（上限 {bound:?}）"
    );
    let samples = h.sink.of("ping-sample");
    assert_eq!(samples.len(), 1000, "应产生 1000 个 ping-sample");
    let mut sequences: Vec<_> = samples.iter().map(|s| s["seq"].as_i64().unwrap()).collect();
    sequences.sort_unstable();
    assert_eq!(sequences, (1..=1000).collect::<Vec<_>>());
    assert_eq!(
        h.sink
            .of("ping-reply")
            .iter()
            .filter(|r| r.as_str().unwrap_or("").contains("已发 1000 "))
            .count(),
        1
    );
    let ok = samples.iter().filter(|s| s["ok"] == true).count();
    assert!(ok >= 990, "回环 1000 包应至少 990 成功，实际 {ok}");
}

#[tokio::test]
async fn scan_invalid_input_and_single_host_completion() {
    let h = TestHarness::new("scan");
    h.state.scan.start(&json!({ "ip": "999.999.1.1" }));
    let failed = h
        .sink
        .wait_for("scan-status", Duration::from_secs(1), |v| {
            v["status"] == "failed"
        })
        .await;
    assert!(failed.is_some());

    let h2 = TestHarness::new("scan-single");
    h2.state
        .scan
        .start(&json!({ "ip": "127.0.0.1", "netmask": "/32", "timeout": 300 }));
    let done = h2
        .sink
        .wait_for("scan-status", Duration::from_secs(6), |v| {
            v["status"] == "completed"
        })
        .await;
    assert!(done.is_some(), "/32 单主机扫描应在超时内完成");
    let found = h2.sink.of("scan-device-found");
    assert!(
        found.iter().any(|v| v["ip"] == "127.0.0.1"),
        "扫描应发现本机回环地址"
    );
}

// ==================== 3. Socket 调试 ====================

#[tokio::test]
async fn socket_tcp_server_client_local_address_kick_and_stop_status() {
    let srv = TestHarness::new("sock-srv");
    let cli = TestHarness::new("sock-cli");
    let port = free_tcp_port().await;

    let started = srv
        .state
        .socket
        .start(&json!({
            "mode": "tcp-server",
            "localAddress": "127.0.0.1",
            "port": port
        }))
        .await;
    assert_eq!(started["ok"], true, "TCP Server 启动失败: {started}");

    // TCP Client 使用显式 localAddress 绑定连接
    let connected = cli
        .state
        .socket
        .start(&json!({
            "mode": "tcp-client",
            "localAddress": "127.0.0.1",
            "host": "127.0.0.1",
            "port": port
        }))
        .await;
    assert_eq!(connected["ok"], true, "TCP Client 启动失败: {connected}");

    // 等待服务端登记客户端
    let clients_ev = srv
        .sink
        .wait_for("sock:clients", Duration::from_secs(3), |v| {
            v.as_array().is_some_and(|a| a.len() == 1)
        })
        .await
        .expect("服务端应收到客户端连接事件");
    let client_id = clients_ev[0]["id"].as_str().unwrap().to_string();

    // Client -> Server UTF-8
    let send_res = cli
        .state
        .socket
        .send(&json!({ "payload": "hello-socket", "format": "utf8" }))
        .await;
    assert_eq!(send_res["ok"], true);
    let rx = srv
        .sink
        .wait_for("sock:data", Duration::from_secs(3), |v| {
            v["direction"] == "rx" && v["utf8"] == "hello-socket"
        })
        .await;
    assert!(rx.is_some(), "服务端应收到 UTF-8 数据");

    // Server -> Client HEX
    let srv_send = srv
        .state
        .socket
        .send(&json!({
            "payload": "DE AD BE EF",
            "format": "hex",
            "targetClientId": client_id
        }))
        .await;
    assert_eq!(srv_send["ok"], true);
    let cli_rx = cli
        .sink
        .wait_for("sock:data", Duration::from_secs(3), |v| {
            v["direction"] == "rx" && v["hex"] == "DE AD BE EF"
        })
        .await;
    assert!(cli_rx.is_some(), "客户端应收到 HEX 数据");

    let stats_ev = srv
        .sink
        .wait_for("sock:stats", Duration::from_secs(1), |v| {
            v["unitType"] == "chunk"
        })
        .await;
    assert!(stats_ev.is_some(), "TCP 统计应标记 unitType=chunk");

    // 踢除客户端
    let kick = srv.state.socket.kick_client(&client_id);
    assert_eq!(kick["ok"], true);
    let after_kick = srv
        .sink
        .wait_for("sock:clients", Duration::from_secs(3), |v| {
            v.as_array().is_some_and(|a| a.is_empty())
        })
        .await;
    assert!(after_kick.is_some(), "踢除后客户端列表应清空");

    // 主动 stop() 必须推送 sock:status { running: false }
    srv.state.socket.stop();
    let stopped = srv
        .sink
        .wait_for("sock:status", Duration::from_secs(2), |v| {
            v["running"] == false
        })
        .await;
    assert!(stopped.is_some(), "stop() 应发出 running=false 状态事件");
}

#[tokio::test]
async fn socket_udp_loopback_and_reuse_addr() {
    let a = TestHarness::new("udp-a");
    let b = TestHarness::new("udp-b");
    let port_a = free_udp_port().await;
    let port_b = free_udp_port().await;

    assert_eq!(
        a.state
            .socket
            .start(&json!({
                "mode": "udp",
                "localAddress": "127.0.0.1",
                "localPort": port_a
            }))
            .await["ok"],
        true
    );
    assert_eq!(
        b.state
            .socket
            .start(&json!({
                "mode": "udp",
                "localAddress": "127.0.0.1",
                "localPort": port_b
            }))
            .await["ok"],
        true
    );

    assert_eq!(
        a.state
            .socket
            .send(&json!({
                "payload": "udp-ping",
                "format": "utf8",
                "udpHost": "127.0.0.1",
                "udpPort": port_b
            }))
            .await["ok"],
        true
    );
    let rx = b
        .sink
        .wait_for("sock:data", Duration::from_secs(3), |v| {
            v["direction"] == "rx" && v["utf8"] == "udp-ping"
        })
        .await;
    assert!(rx.is_some(), "UDP 对端应收到数据报");

    let stats = b
        .sink
        .wait_for("sock:stats", Duration::from_secs(1), |v| {
            v["unitType"] == "datagram"
        })
        .await;
    assert!(stats.is_some(), "UDP 统计应标记 unitType=datagram");
}

// ==================== 4. 文件传输（TCP v2 故障注入 + HRUFT 连续接收） ====================

async fn send_raw_tcp_and_read_ack(port: u16, bytes: &[u8]) -> Option<Value> {
    let mut stream = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    stream.write_all(bytes).await.unwrap();
    let _ = stream.shutdown().await;
    let mut buf = Vec::new();
    let _ = tokio::time::timeout(Duration::from_secs(5), stream.read_to_end(&mut buf)).await;
    core::parse_transfer_ack(&buf)
}

#[tokio::test]
async fn transfer_tcp_v2_happy_path_and_history() {
    let recv = TestHarness::new("xfer-recv");
    let send = TestHarness::new("xfer-send");
    let save_dir = TempDir::new("xfer-save");
    let src_dir = TempDir::new("xfer-src");
    let payload = deterministic_bytes(256 * 1024, 3);
    let src_file = src_dir.path().join("sample.bin");
    std::fs::write(&src_file, &payload).unwrap();

    let port = free_tcp_port().await;
    let start_msg = recv
        .state
        .transfer
        .start_server(&json!({
            "protocol": "tcp",
            "port": port,
            "savePath": save_dir.path().to_string_lossy(),
            "conflictPolicy": "overwrite"
        }))
        .await;
    assert!(
        start_msg.contains("已启动"),
        "TCP 接收端启动失败: {start_msg}"
    );

    let ok = send
        .state
        .transfer
        .run_send_queue(&json!({
            "protocol": "tcp",
            "ip": "127.0.0.1",
            "port": port,
            "filePath": src_file.to_string_lossy()
        }))
        .await;
    assert!(ok, "TCP v2 发送应成功");

    let saved = save_dir.path().join("sample.bin");
    assert_eq!(std::fs::read(&saved).unwrap(), payload);
    assert!(
        !recv
            .state
            .ctx
            .storage()
            .list_transfer_history()
            .unwrap()
            .as_array()
            .unwrap()
            .is_empty()
    );
    assert!(
        !send
            .state
            .ctx
            .storage()
            .list_transfer_history()
            .unwrap()
            .as_array()
            .unwrap()
            .is_empty()
    );
}

#[tokio::test]
async fn transfer_tcp_v2_overwrite_interrupt_preserves_existing_and_cleans_part() {
    let recv = TestHarness::new("xfer-ow");
    let save_dir = TempDir::new("xfer-ow-save");
    let existing = save_dir.path().join("important.bin");
    std::fs::write(&existing, b"ORIGINAL-CONTENT-MUST-SURVIVE").unwrap();

    let port = free_tcp_port().await;
    recv.state
        .transfer
        .start_server(&json!({
            "protocol": "tcp",
            "port": port,
            "savePath": save_dir.path().to_string_lossy(),
            "conflictPolicy": "overwrite"
        }))
        .await;

    let mut frame = core::create_metadata("important.bin", 4096, None);
    frame.extend_from_slice(&[b'A'; 200]); // 故意在未发完时断连
    let ack = send_raw_tcp_and_read_ack(port, &frame).await;
    if let Some(a) = ack {
        assert_eq!(a["ok"], false);
    }

    // 等待服务端完成清理
    tokio::time::sleep(Duration::from_millis(150)).await;
    assert_eq!(
        std::fs::read(&existing).unwrap(),
        b"ORIGINAL-CONTENT-MUST-SURVIVE"
    );
    let leftover_parts: Vec<_> = std::fs::read_dir(save_dir.path())
        .unwrap()
        .filter_map(Result::ok)
        .filter(|e| e.file_name().to_string_lossy().contains(".part"))
        .collect();
    assert!(leftover_parts.is_empty(), "中断后不应残留 .part 临时文件");
}

#[tokio::test]
async fn transfer_tcp_v2_skip_policy_large_file_receives_structured_ack() {
    let recv = TestHarness::new("xfer-skip-r");
    let send = TestHarness::new("xfer-skip-s");
    let save_dir = TempDir::new("xfer-skip-save");
    let src_dir = TempDir::new("xfer-skip-src");
    let existing = save_dir.path().join("large.bin");
    std::fs::write(&existing, b"KEEP-ME").unwrap();

    // 2 MiB 大文件，验证发送端并发读取 ACK 捕获 SKIPPED 而非仅报 Broken pipe
    let src_file = src_dir.path().join("large.bin");
    std::fs::write(&src_file, deterministic_bytes(2 * 1024 * 1024, 9)).unwrap();

    let port = free_tcp_port().await;
    recv.state
        .transfer
        .start_server(&json!({
            "protocol": "tcp",
            "port": port,
            "savePath": save_dir.path().to_string_lossy(),
            "conflictPolicy": "skip"
        }))
        .await;

    let ok = send
        .state
        .transfer
        .run_send_queue(&json!({
            "protocol": "tcp",
            "ip": "127.0.0.1",
            "port": port,
            "filePath": src_file.to_string_lossy()
        }))
        .await;
    assert!(!ok, "skip 策略拒绝时发送应判定失败");
    assert_eq!(std::fs::read(&existing).unwrap(), b"KEEP-ME");

    let errs = send.sink.of("file-send-error");
    let err_msg = errs.last().and_then(|v| v["error"].as_str()).unwrap_or("");
    assert!(
        err_msg.contains("跳过") || err_msg.contains("已存在"),
        "大文件被 skip 拒绝时应捕获结构化 ACK 原因而非 Broken pipe，实际: {err_msg}"
    );
}

#[tokio::test]
async fn transfer_tcp_v2_rename_policy_creates_unique_file() {
    let recv = TestHarness::new("xfer-ren-r");
    let send = TestHarness::new("xfer-ren-s");
    let save_dir = TempDir::new("xfer-ren-save");
    let src_dir = TempDir::new("xfer-ren-src");
    std::fs::write(save_dir.path().join("dup.bin"), b"OLD").unwrap();
    let src_file = src_dir.path().join("dup.bin");
    std::fs::write(&src_file, b"NEW-DATA").unwrap();

    let port = free_tcp_port().await;
    recv.state
        .transfer
        .start_server(&json!({
            "protocol": "tcp",
            "port": port,
            "savePath": save_dir.path().to_string_lossy(),
            "conflictPolicy": "rename"
        }))
        .await;

    assert!(
        send.state
            .transfer
            .run_send_queue(&json!({
                "protocol": "tcp",
                "ip": "127.0.0.1",
                "port": port,
                "filePath": src_file.to_string_lossy()
            }))
            .await
    );
    assert_eq!(
        std::fs::read(save_dir.path().join("dup.bin")).unwrap(),
        b"OLD"
    );
    assert_eq!(
        std::fs::read(save_dir.path().join("dup (1).bin")).unwrap(),
        b"NEW-DATA"
    );
}

#[tokio::test]
async fn transfer_tcp_v2_strict_size_and_protocol_version_checks() {
    let recv = TestHarness::new("xfer-strict");
    let save_dir = TempDir::new("xfer-strict-save");
    let port = free_tcp_port().await;
    recv.state
        .transfer
        .start_server(&json!({
            "protocol": "tcp",
            "port": port,
            "savePath": save_dir.path().to_string_lossy(),
            "conflictPolicy": "overwrite"
        }))
        .await;

    // 1. 声明 3 B 实际发 10 B -> SIZE_EXCEEDED
    let mut oversize = core::create_metadata("over.bin", 3, None);
    oversize.extend_from_slice(b"0123456789");
    let ack = send_raw_tcp_and_read_ack(port, &oversize).await.unwrap();
    assert_eq!(ack["ok"], false);
    assert_eq!(ack["code"], "SIZE_EXCEEDED");
    assert!(!save_dir.path().join("over.bin").exists());

    // 2. 声明 0 B 实际发 5 B -> SIZE_EXCEEDED
    let mut zero_over = core::create_metadata("zero-over.bin", 0, None);
    zero_over.extend_from_slice(b"12345");
    let ack = send_raw_tcp_and_read_ack(port, &zero_over).await.unwrap();
    assert_eq!(ack["ok"], false);
    assert_eq!(ack["code"], "SIZE_EXCEEDED");

    // 3. 声明 0 B 实际发 0 B -> 成功
    let zero_ok = core::create_metadata("empty.bin", 0, None);
    let ack = send_raw_tcp_and_read_ack(port, &zero_ok).await.unwrap();
    assert_eq!(ack["ok"], true);
    assert_eq!(
        std::fs::metadata(save_dir.path().join("empty.bin"))
            .unwrap()
            .len(),
        0
    );

    // 4. 旧版 v1 协议兼容
    let mut legacy = b"{\"fileName\":\"v1.bin\",\"fileSize\":4}\n###END_METADATA###".to_vec();
    legacy.extend_from_slice(b"ABCD");
    let ack = send_raw_tcp_and_read_ack(port, &legacy).await.unwrap();
    assert_eq!(ack["ok"], true);
    assert_eq!(
        std::fs::read(save_dir.path().join("v1.bin")).unwrap(),
        b"ABCD"
    );

    // 5. 不支持的未来协议版本 v99 -> PROTOCOL_UNSUPPORTED
    let v99 =
        b"{\"protocolVersion\":99,\"fileName\":\"v99.bin\",\"fileSize\":1}\n###END_METADATA###X";
    let ack = send_raw_tcp_and_read_ack(port, v99).await.unwrap();
    assert_eq!(ack["ok"], false);
    assert_eq!(ack["code"], "PROTOCOL_UNSUPPORTED");
}

#[tokio::test]
async fn transfer_tcp_v2_sender_fails_on_immediate_peer_close() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let server_task = tokio::spawn(async move {
        if let Ok((sock, _)) = listener.accept().await {
            drop(sock); // 立即断开，不回 ACK
        }
    });

    let send = TestHarness::new("xfer-drop");
    let src_dir = TempDir::new("xfer-drop-src");
    let src_file = src_dir.path().join("big.bin");
    std::fs::write(&src_file, deterministic_bytes(1024 * 1024, 5)).unwrap();

    let ok = send
        .state
        .transfer
        .run_send_queue(&json!({
            "protocol": "tcp",
            "ip": "127.0.0.1",
            "port": port,
            "filePath": src_file.to_string_lossy()
        }))
        .await;
    let _ = server_task.await;
    assert!(!ok, "对端断连无 ACK 时发送绝不能假成功");
    assert!(!send.sink.of("file-send-error").is_empty());
}

#[tokio::test]
async fn transfer_tcp_v2_require_confirm_accept_reject_and_timeout() {
    let recv = TestHarness::new("xfer-cfm-r");
    let send = TestHarness::new("xfer-cfm-s");
    let save_dir = TempDir::new("xfer-cfm-save");
    let src_dir = TempDir::new("xfer-cfm-src");
    std::fs::write(save_dir.path().join("doc.txt"), b"EXIST").unwrap();
    let src_file = src_dir.path().join("doc.txt");
    std::fs::write(&src_file, b"INCOMING").unwrap();

    let port = free_tcp_port().await;
    recv.state
        .transfer
        .start_server(&json!({
            "protocol": "tcp",
            "port": port,
            "savePath": save_dir.path().to_string_lossy(),
            "conflictPolicy": "overwrite",
            "requireConfirm": true,
            "confirmTimeoutMs": 1200
        }))
        .await;

    // 1. 接受并覆盖策略为 rename，且验证 remoteAddress 为真实来源 127.0.0.1
    let send_cfg = json!({
        "protocol": "tcp",
        "ip": "127.0.0.1",
        "port": port,
        "filePath": src_file.to_string_lossy()
    });
    let send_fut = send.state.transfer.run_send_queue(&send_cfg);
    let recv_mod = recv.state.transfer.clone();
    let sink_c = recv.sink.clone();
    let responder = tokio::spawn(async move {
        let req = sink_c
            .wait_for(
                "file-receive-confirm-request",
                Duration::from_secs(3),
                |_| true,
            )
            .await
            .expect("应发出接收确认请求");
        assert_eq!(req["remoteAddress"], "127.0.0.1");
        assert_eq!(req["exists"], true);
        let req_id = req["reqId"].as_str().unwrap();
        let res = recv_mod.confirm_receive(req_id, true, Some("rename"));
        assert_eq!(res["ok"], true);
    });
    assert!(send_fut.await);
    responder.await.unwrap();
    assert_eq!(
        std::fs::read(save_dir.path().join("doc.txt")).unwrap(),
        b"EXIST"
    );
    assert_eq!(
        std::fs::read(save_dir.path().join("doc (1).txt")).unwrap(),
        b"INCOMING"
    );

    // 2. 拒绝接收 -> REJECTED
    let prev_count = recv.sink.of("file-receive-confirm-request").len();
    let reject_frame = {
        let mut f = core::create_metadata("rej.txt", 3, None);
        f.extend_from_slice(b"123");
        f
    };
    let recv_mod = recv.state.transfer.clone();
    let sink_c = recv.sink.clone();
    let rejecter = tokio::spawn(async move {
        let deadline = Instant::now() + Duration::from_secs(3);
        loop {
            let list = sink_c.of("file-receive-confirm-request");
            if list.len() > prev_count {
                let req_id = list.last().unwrap()["reqId"].as_str().unwrap();
                recv_mod.confirm_receive(req_id, false, None);
                break;
            }
            assert!(Instant::now() < deadline);
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    });
    let ack = send_raw_tcp_and_read_ack(port, &reject_frame)
        .await
        .unwrap();
    rejecter.await.unwrap();
    assert_eq!(ack["ok"], false);
    assert_eq!(ack["code"], "REJECTED");

    // 3. 确认超时 -> CONFIRM_TIMEOUT
    let timeout_frame = {
        let mut f = core::create_metadata("to.txt", 3, None);
        f.extend_from_slice(b"123");
        f
    };
    let ack = send_raw_tcp_and_read_ack(port, &timeout_frame)
        .await
        .unwrap();
    assert_eq!(ack["ok"], false);
    assert_eq!(ack["code"], "CONFIRM_TIMEOUT");
}

#[cfg(unix)]
#[tokio::test]
async fn transfer_tcp_v2_readonly_dir_reports_eacces() {
    use std::os::unix::fs::PermissionsExt;
    // root 用户无视目录只读权限，跳过
    if std::process::Command::new("id")
        .arg("-u")
        .output()
        .ok()
        .and_then(|o| String::from_utf8(o.stdout).ok())
        .is_some_and(|s| s.trim() == "0")
    {
        return;
    }

    let recv = TestHarness::new("xfer-ro");
    let save_dir = TempDir::new("xfer-ro-save");
    std::fs::set_permissions(save_dir.path(), std::fs::Permissions::from_mode(0o555)).unwrap();

    let port = free_tcp_port().await;
    recv.state
        .transfer
        .start_server(&json!({
            "protocol": "tcp",
            "port": port,
            "savePath": save_dir.path().to_string_lossy(),
            "conflictPolicy": "overwrite"
        }))
        .await;

    let mut frame = core::create_metadata("deny.bin", 4, None);
    frame.extend_from_slice(b"1234");
    let ack = send_raw_tcp_and_read_ack(port, &frame).await.unwrap();
    std::fs::set_permissions(save_dir.path(), std::fs::Permissions::from_mode(0o755)).unwrap();
    assert_eq!(ack["ok"], false);
    assert_eq!(ack["code"], "EACCES");
}

#[tokio::test]
async fn transfer_invalid_target_unlocks_send_queue() {
    let h = TestHarness::new("xfer-bad-ip");
    let ok = h
        .state
        .transfer
        .run_send_queue(&json!({
            "protocol": "tcp",
            "ip": "invalid ip",
            "port": 5202,
            "filePath": "/tmp/nonexistent"
        }))
        .await;
    assert!(!ok);
    let q_events = h.sink.of("file-send-queue");
    assert!(
        q_events.iter().any(|v| v["active"] == false),
        "参数非法时也必须推送 file-send-queue active=false 解锁前端按钮"
    );
}

#[tokio::test]
async fn transfer_hruft_continuous_multi_file_receive() {
    let Some(bin_dir) = bundled_linux_bin_dir() else {
        return;
    };
    if !bin_dir.join("hruft").exists() {
        return;
    }

    let recv = TestHarness::with_bin_dir("hruft-recv", bin_dir.clone());
    let send = TestHarness::with_bin_dir("hruft-send", bin_dir);
    let save_dir = TempDir::new("hruft-save");
    let src_dir = TempDir::new("hruft-src");

    let f1 = src_dir.path().join("hruft_one.bin");
    let f2 = src_dir.path().join("hruft_two.bin");
    let data1 = deterministic_bytes(64 * 1024, 1);
    let data2 = deterministic_bytes(96 * 1024, 2);
    std::fs::write(&f1, &data1).unwrap();
    std::fs::write(&f2, &data2).unwrap();

    let port = free_udp_port().await;
    let start_res = recv
        .state
        .transfer
        .start_server(&json!({
            "protocol": "hruft",
            "port": port,
            "savePath": save_dir.path().to_string_lossy()
        }))
        .await;
    assert!(
        start_res.contains("已启动"),
        "HRUFT 接收服务应成功启动: {start_res}"
    );

    let status = recv
        .sink
        .wait_for("transfer-server-status", Duration::from_secs(2), |v| {
            v["running"] == true
        })
        .await;
    assert!(status.is_some(), "HRUFT 监听成功后应推送 running=true");

    // 连续发送 2 个文件，验证单次接收后自动重启监听机制（修复 P0 #1）
    let ok = send
        .state
        .transfer
        .run_send_queue(&json!({
            "protocol": "hruft",
            "ip": "127.0.0.1",
            "port": port,
            "fastStart": true,
            "files": [
                { "path": f1.to_string_lossy() },
                { "path": f2.to_string_lossy() }
            ]
        }))
        .await;
    assert!(ok, "HRUFT 连续双文件发送应全部成功");

    // 等待落盘完成
    tokio::time::sleep(Duration::from_millis(250)).await;
    assert_eq!(
        std::fs::read(save_dir.path().join("hruft_one.bin")).unwrap(),
        data1
    );
    assert_eq!(
        std::fs::read(save_dir.path().join("hruft_two.bin")).unwrap(),
        data2
    );
}

// ==================== 5. iPerf2 吞吐量 ====================

#[tokio::test]
async fn throughput_iperf2_loopback_clean_stop_and_cancel() {
    let Some(bin_dir) = bundled_linux_bin_dir() else {
        return;
    };
    if !bin_dir.join("iperf2").exists() {
        return;
    }

    let h = TestHarness::with_bin_dir("tp-loop", bin_dir);
    let port = free_tcp_port().await;
    let msg = h
        .state
        .throughput
        .start_server(&json!({
            "port": port,
            "protocol": "tcp",
            "bindAddress": "127.0.0.1"
        }))
        .await;
    assert!(msg.contains("已启动"), "iPerf2 服务端启动失败: {msg}");

    // 1 秒回环压测
    let res = h
        .state
        .throughput
        .run_client_once_bg(
            &json!({
                "ip": "127.0.0.1",
                "port": port,
                "protocol": "tcp",
                "duration": 1,
                "parallel": 1
            }),
            CancellationToken::new(),
        )
        .await;
    assert_eq!(res["ok"], true, "iPerf2 压测失败: {res}");
    assert!(res["avgMbps"].as_f64().unwrap_or(0.0) > 0.0);
    assert_eq!(h.state.throughput.active_client_count(), 0);

    // 可取消的长时间客户端
    let cancel = CancellationToken::new();
    let cancel_bg = cancel.clone();
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(400)).await;
        cancel_bg.cancel();
    });
    let t0 = Instant::now();
    let cancelled = h
        .state
        .throughput
        .run_client_once_bg(
            &json!({
                "ip": "127.0.0.1",
                "port": port,
                "protocol": "tcp",
                "duration": 15
            }),
            cancel,
        )
        .await;
    assert_eq!(cancelled["cancelled"], true);
    assert!(t0.elapsed() < Duration::from_secs(4));

    // 手动停止服务端后不应出现“异常退出”误报
    h.state.throughput.stop_server();
    tokio::time::sleep(Duration::from_millis(250)).await;
    let logs = h.sink.of("tp-log");
    assert!(
        logs.iter()
            .all(|v| !v.as_str().unwrap_or("").contains("异常退出")),
        "手动停止 iPerf2 服务端不应误报异常退出"
    );
}

// ==================== 6. HTTP / TLS / 端口 / 分层诊断 ====================

async fn spawn_mock_http_server<F, Fut>(handler: F) -> (SocketAddr, tokio::task::JoinHandle<()>)
where
    F: Fn(String, TcpStream) -> Fut + Send + Sync + 'static,
    Fut: std::future::Future<Output = ()> + Send + 'static,
{
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let handler = Arc::new(handler);
    let handle = tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            let h = Arc::clone(&handler);
            tokio::spawn(async move {
                let mut req_buf = Vec::new();
                let mut chunk = [0u8; 4096];
                loop {
                    match tokio::time::timeout(Duration::from_secs(2), stream.read(&mut chunk))
                        .await
                    {
                        Ok(Ok(0)) | Err(_) => break,
                        Ok(Ok(n)) => {
                            req_buf.extend_from_slice(&chunk[..n]);
                            if req_buf.windows(4).any(|w| w == b"\r\n\r\n") {
                                break;
                            }
                        }
                        Ok(Err(_)) => return,
                    }
                }
                let raw = String::from_utf8_lossy(&req_buf).into_owned();
                h(raw, stream).await;
            });
        }
    });
    (addr, handle)
}

#[tokio::test]
async fn diagnostics_http_timings_post_duplicate_headers_and_redirects() {
    let h = TestHarness::new("diag-http");

    // 后端服务 B（用于跨源重定向与回显请求头）
    let (addr_b, srv_b) = spawn_mock_http_server(|req, mut stream| async move {
        let mut lines = req.lines();
        let req_line = lines.next().unwrap_or("");
        let path = req_line.split_whitespace().nth(1).unwrap_or("/");
        if path == "/echo-headers" {
            let body = json!({ "raw": req }).to_string();
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            let _ = stream.write_all(resp.as_bytes()).await;
        }
    })
    .await;

    // 主模拟服务 A
    let port_b = addr_b.port();
    let (addr_a, srv_a) = spawn_mock_http_server(move |req, mut stream| async move {
        let first_line = req.lines().next().unwrap_or("");
        let mut parts = first_line.split_whitespace();
        let method = parts.next().unwrap_or("GET");
        let path = parts.next().unwrap_or("/");

        if path == "/post-dup" {
            tokio::time::sleep(Duration::from_millis(25)).await;
            let body = format!("method={method}");
            let resp = format!(
                "HTTP/1.1 200 OK\r\nX-Dup: alpha\r\nX-Dup: beta\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            let _ = stream.write_all(resp.as_bytes()).await;
        } else if path == "/cross-origin" {
            let resp = format!(
                "HTTP/1.1 302 Found\r\nLocation: http://127.0.0.1:{port_b}/echo-headers\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
            );
            let _ = stream.write_all(resp.as_bytes()).await;
        } else if let Some(n_str) = path.strip_prefix("/hop/") {
            let n: u32 = n_str.parse().unwrap_or(0);
            if n < 5 {
                let next = n + 1;
                let resp = format!(
                    "HTTP/1.1 302 Found\r\nLocation: /hop/{next}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                );
                let _ = stream.write_all(resp.as_bytes()).await;
            } else {
                let resp = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok";
                let _ = stream.write_all(resp.as_bytes()).await;
            }
        } else if path == "/loop" {
            let resp = "HTTP/1.1 302 Found\r\nLocation: /loop\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
            let _ = stream.write_all(resp.as_bytes()).await;
        } else if path == "/huge" {
            let header = "HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nConnection: close\r\n\r\n";
            let _ = stream.write_all(header.as_bytes()).await;
            let block = vec![b'Z'; 64 * 1024];
            for _ in 0..64 {
                if stream.write_all(&block).await.is_err() {
                    break;
                }
            }
        } else if path == "/stall" {
            tokio::time::sleep(Duration::from_secs(10)).await;
        }
    })
    .await;

    // 1. POST + 重复响应头合并 + 真实阶段耗时
    let res = h
        .state
        .diagnostics
        .http_check(
            &json!({
                "url": format!("http://{addr_a}/post-dup"),
                "method": "POST",
                "headers": { "X-Custom": "1" },
                "body": "k=v"
            }),
            None,
        )
        .await;
    assert_eq!(res["ok"], true, "POST 探测失败: {res}");
    assert_eq!(res["statusCode"], 200);
    assert_eq!(res["headers"]["x-dup"], "alpha, beta");
    assert_eq!(res["bodyPreview"], "method=POST");
    assert!(res["timings"]["ttfbMs"].as_f64().unwrap() >= 20.0);
    assert!(res["timings"]["totalMs"].as_f64().unwrap() >= 20.0);

    // 2. 跨源 302 自动剥离 Authorization / Cookie 并保留安全头
    let redir = h
        .state
        .diagnostics
        .http_check(
            &json!({
                "url": format!("http://{addr_a}/cross-origin"),
                "headers": {
                    "Authorization": "Bearer topsecret",
                    "Cookie": "sid=abc",
                    "X-Safe": "keep-me"
                }
            }),
            None,
        )
        .await;
    assert_eq!(redir["ok"], true);
    let echoed = redir["bodyPreview"]
        .as_str()
        .unwrap_or("")
        .to_ascii_lowercase();
    assert!(
        !echoed.contains("topsecret"),
        "跨源重定向不应泄露 Authorization"
    );
    assert!(!echoed.contains("sid=abc"), "跨源重定向不应泄露 Cookie");
    assert!(echoed.contains("keep-me"), "安全请求头应保留");
    assert!(!redir["securityWarnings"].as_array().unwrap().is_empty());

    // 3. 5 跳成功，循环重定向返回 REDIRECT_LIMIT
    let five = h
        .state
        .diagnostics
        .http_check(&json!({ "url": format!("http://{addr_a}/hop/0") }), None)
        .await;
    assert_eq!(five["ok"], true);
    assert_eq!(five["redirects"].as_array().unwrap().len(), 5);

    let loop_res = h
        .state
        .diagnostics
        .http_check(&json!({ "url": format!("http://{addr_a}/loop") }), None)
        .await;
    assert_eq!(loop_res["ok"], false);
    assert_eq!(loop_res["code"], "REDIRECT_LIMIT");

    // 4. >2 MiB 流式响应安全截断且不挂死
    let huge = h
        .state
        .diagnostics
        .http_check(
            &json!({ "url": format!("http://{addr_a}/huge"), "timeout": 5000 }),
            None,
        )
        .await;
    assert_eq!(huge["ok"], true);
    assert_eq!(huge["bodyLimitExceeded"], true);
    assert_eq!(huge["bodyTruncated"], true);
    assert!(huge["bodyPreview"].as_str().unwrap().len() <= 64 * 1024);

    // 5. 外部取消令牌立即中止挂起请求
    let cancel = CancellationToken::new();
    let cancel_bg = cancel.clone();
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(180)).await;
        cancel_bg.cancel();
    });
    let t0 = Instant::now();
    let stalled = h
        .state
        .diagnostics
        .http_check(
            &json!({ "url": format!("http://{addr_a}/stall"), "timeout": 10000 }),
            Some(&cancel),
        )
        .await;
    assert_eq!(stalled["cancelled"], true);
    assert!(t0.elapsed() < Duration::from_secs(2));

    srv_a.abort();
    srv_b.abort();
}

#[tokio::test]
async fn diagnostics_https_self_signed_reports_unauthorized_even_when_ignore_cert() {
    use openssl::asn1::Asn1Time;
    use openssl::hash::MessageDigest;
    use openssl::pkey::PKey;
    use openssl::rsa::Rsa;
    use openssl::ssl::{Ssl, SslAcceptor, SslMethod};
    use openssl::x509::{X509Builder, X509NameBuilder};

    // 内存生成自签名证书（CN=127.0.0.1）
    let rsa = Rsa::generate(2048).unwrap();
    let pkey = PKey::from_rsa(rsa).unwrap();
    let mut name = X509NameBuilder::new().unwrap();
    name.append_entry_by_text("CN", "127.0.0.1").unwrap();
    let name = name.build();
    let mut builder = X509Builder::new().unwrap();
    builder.set_version(2).unwrap();
    builder.set_subject_name(&name).unwrap();
    builder.set_issuer_name(&name).unwrap();
    builder.set_pubkey(&pkey).unwrap();
    builder
        .set_not_before(Asn1Time::days_from_now(0).unwrap().as_ref())
        .unwrap();
    builder
        .set_not_after(Asn1Time::days_from_now(1).unwrap().as_ref())
        .unwrap();
    builder.sign(&pkey, MessageDigest::sha256()).unwrap();
    let cert = builder.build();

    let mut acc_builder = SslAcceptor::mozilla_intermediate(SslMethod::tls()).unwrap();
    acc_builder.set_private_key(&pkey).unwrap();
    acc_builder.set_certificate(&cert).unwrap();
    let acceptor = Arc::new(acc_builder.build());

    // 阻塞线程受理 TLS 连接（支持测试内多次握手）
    let std_listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = std_listener.local_addr().unwrap();
    let stop_flag = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let stop_clone = Arc::clone(&stop_flag);
    std_listener.set_nonblocking(true).unwrap();
    let srv_thread = std::thread::spawn(move || {
        use std::io::{Read, Write};
        while !stop_clone.load(std::sync::atomic::Ordering::Relaxed) {
            match std_listener.accept() {
                Ok((stream, _)) => {
                    let _ = stream.set_nonblocking(false);
                    let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
                    let acc = Arc::clone(&acceptor);
                    std::thread::spawn(move || {
                        let Ok(ssl) = Ssl::new(acc.context()) else {
                            return;
                        };
                        let Ok(mut tls) = ssl.accept(stream) else {
                            return;
                        };
                        let mut buf = [0u8; 2048];
                        let _ = tls.read(&mut buf);
                        let _ = tls.write_all(
                            b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nConnection: close\r\n\r\nhttps",
                        );
                        let _ = tls.shutdown();
                    });
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    std::thread::sleep(Duration::from_millis(10));
                }
                Err(_) => break,
            }
        }
    });

    let h = TestHarness::new("diag-tls");
    // ignoreCert=false 必须拒绝自签名证书
    let strict = h
        .state
        .diagnostics
        .http_check(
            &json!({
                "url": format!("https://{addr}/"),
                "ignoreCert": false,
                "timeout": 4000
            }),
            None,
        )
        .await;
    assert_eq!(strict["ok"], false, "未忽略证书时自签名证书应被拒绝");

    // ignoreCert=true 允许连通，但 tls.authorized 仍须真实报告 false 且携带 authError
    let relaxed = h
        .state
        .diagnostics
        .http_check(
            &json!({
                "url": format!("https://{addr}/"),
                "ignoreCert": true,
                "timeout": 4000
            }),
            None,
        )
        .await;
    assert_eq!(relaxed["ok"], true, "ignoreCert=true 应成功返回: {relaxed}");
    assert_eq!(relaxed["statusCode"], 200);
    assert_eq!(relaxed["bodyPreview"], "https");
    assert_eq!(relaxed["tls"]["cert"]["authorized"], false);
    assert!(
        !relaxed["tls"]["cert"]["authError"]
            .as_str()
            .unwrap_or("")
            .is_empty(),
        "自签名证书应提供 authError"
    );
    assert_eq!(relaxed["tls"]["cert"]["subject"], "127.0.0.1");

    stop_flag.store(true, std::sync::atomic::Ordering::Relaxed);
    let _ = srv_thread.join();
}

#[tokio::test]
async fn diagnostics_port_probe_and_layered_cancellation() {
    let h = TestHarness::new("diag-port");
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let open_port = i64::from(listener.local_addr().unwrap().port());
    let closed_port = i64::from(find_closed_tcp_port(18950).await);

    let open = h
        .state
        .diagnostics
        .probe_tcp_port_once("127.0.0.1", open_port, 1000, None)
        .await;
    assert_eq!(open["status"], "open");

    let closed = h
        .state
        .diagnostics
        .probe_tcp_port_once("127.0.0.1", closed_port, 3500, None)
        .await;
    assert_eq!(closed["status"], "closed");
    assert_eq!(closed["errorCode"], "ECONNREFUSED");

    let invalid = h
        .state
        .diagnostics
        .probe_tcp_port_once("bad host", 80, 500, None)
        .await;
    assert_eq!(invalid["status"], "invalid_target");

    // 批量端口扫描应发出开放端口结果与 completed 状态
    h.state.diagnostics.start_port_scan(&json!({
        "target": "127.0.0.1",
        "ports": format!("{open_port},{closed_port}"),
        "timeout": 800
    }));
    let scan_done = h
        .sink
        .wait_for("diag:port-status", Duration::from_secs(4), |v| {
            v["status"] == "completed"
        })
        .await;
    assert!(scan_done.is_some(), "端口扫描应正常完成");
    let found_open = h
        .sink
        .of("diag:port-result")
        .into_iter()
        .any(|v| v["port"] == open_port && v["status"] == "open");
    assert!(found_open, "端口扫描结果应包含已监听端口");

    // 分层诊断被预取消令牌取消
    let cancel = CancellationToken::new();
    cancel.cancel();
    let layered = h
        .state
        .diagnostics
        .run_layered_diagnosis(&json!({ "target": "127.0.0.1" }), Some(cancel))
        .await;
    assert_eq!(layered["cancelled"], true);
    assert_eq!(layered["status"], "cancelled");
    drop(listener);
}

// ==================== 7. 自动化编排（严格判定与取消/重启隔离） ====================

#[tokio::test]
async fn automation_strict_port_closed_verdict_and_persistence() {
    let h = TestHarness::new("auto-strict");
    let open_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let open_port = open_listener.local_addr().unwrap().port();
    let closed_port = find_closed_tcp_port(19050).await;

    let (http_addr, http_srv) = spawn_mock_http_server(|_, mut stream| async move {
        let _ = stream
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
            .await;
    })
    .await;

    let res = h
        .state
        .automation
        .run_suite(&json!({
            "name": "严格端口语义测试",
            "repeat": 1,
            "steps": [
                { "type": "http", "name": "HTTP 200", "target": format!("http://{http_addr}/"), "expectStatus": 200 },
                { "type": "port", "name": "端口开放", "target": "127.0.0.1", "port": open_port, "expectOpen": true },
                { "type": "port", "name": "真实关闭", "target": "127.0.0.1", "port": closed_port, "expectOpen": false, "timeoutMs": 3500 },
                { "type": "port", "name": "非法目标非误判", "target": "bad host!!", "port": 80, "expectOpen": false },
                { "type": "port", "name": "不可解析非误判", "target": "nonexistent.invalid", "port": 80, "expectOpen": false, "timeoutMs": 800 }
            ]
        }))
        .await;

    http_srv.abort();
    drop(open_listener);

    let report = &res["report"];
    let steps = report["steps"].as_array().unwrap();
    assert_eq!(steps.len(), 5);
    assert_eq!(steps[0]["verdict"], "PASS");
    assert_eq!(steps[1]["verdict"], "PASS");
    assert_eq!(steps[2]["verdict"], "PASS");
    assert_eq!(
        steps[3]["verdict"], "FAIL",
        "非法目标绝不能误判为端口关闭 PASS"
    );
    assert_eq!(
        steps[4]["verdict"], "UNKNOWN",
        "DNS 失败/超时绝不能误判为端口关闭 PASS: {}",
        steps[4]
    );
    assert_eq!(report["passed"], false);

    // 持久化到 test-history.json
    let hist = h.state.ctx.storage().list_test_history().unwrap();
    assert_eq!(hist.as_array().unwrap().len(), 1);
    assert!(
        hist[0]["title"]
            .as_str()
            .unwrap_or("")
            .starts_with("严格端口语义测试")
    );
    assert!(!h.data_dir().as_os_str().is_empty());
}

#[tokio::test]
async fn automation_cancel_and_immediate_restart_isolation() {
    let h = TestHarness::new("auto-cancel");
    let (stall_addr, stall_srv) = spawn_mock_http_server(|_, stream| async move {
        let _keep_open = stream;
        tokio::time::sleep(Duration::from_secs(10)).await;
    })
    .await;
    let open_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let open_port = open_listener.local_addr().unwrap().port();

    let auto1 = h.state.automation.clone();
    let run1 = tokio::spawn(async move {
        auto1
            .run_suite(&json!({
                "name": "长耗时任务1",
                "steps": [
                    { "type": "http", "target": format!("http://{stall_addr}/stall"), "timeoutMs": 10000 }
                ]
            }))
            .await
    });

    let started1 = h
        .sink
        .wait_for("auto:status", Duration::from_secs(2), |v| {
            v["running"] == true
        })
        .await
        .expect("任务 1 应进入 running 状态");
    let run1_id = started1["runId"].as_u64().unwrap();

    // 停止任务 1 后立即启动任务 2，验证旧任务取消且不向新任务泄漏事件
    h.state.automation.stop();
    let res2 = h
        .state
        .automation
        .run_suite(&json!({
            "name": "快速任务2",
            "steps": [
                { "type": "port", "target": "127.0.0.1", "port": open_port, "expectOpen": true }
            ]
        }))
        .await;
    let res1 = run1.await.unwrap();

    stall_srv.abort();
    drop(open_listener);

    let rep1 = &res1["report"];
    let rep2 = &res2["report"];
    assert_eq!(rep1["cancelled"], true);
    assert_eq!(rep1["verdict"], "CANCELLED");
    assert_eq!(rep1["passed"], false);
    assert_eq!(rep2["passed"], true);
    assert_eq!(rep2["verdict"], "PASS");

    let run2_id = res2["runId"].as_u64().unwrap();
    assert_ne!(run1_id, run2_id);

    // 任务 2 开始后，事件流中不应再出现任何带 run1_id 的事件
    let all = h.sink.snapshot();
    let pos_run2_start = all
        .iter()
        .position(|(ch, v)| ch == "auto:status" && v["runId"].as_u64() == Some(run2_id))
        .expect("事件流应包含任务 2 开始事件");
    let leaked: Vec<_> = all[pos_run2_start..]
        .iter()
        .filter(|(ch, v)| {
            (ch == "auto:status" || ch == "auto:step-result")
                && v["runId"].as_u64() == Some(run1_id)
        })
        .collect();
    assert!(
        leaked.is_empty(),
        "旧任务事件不应泄漏到新任务启动之后: {leaked:?}"
    );
}

#[tokio::test]
async fn automation_cancel_without_restart_delivers_final_cancelled_report() {
    let h = TestHarness::new("auto-cancel-report");
    let (stall_addr, stall_srv) = spawn_mock_http_server(|_, stream| async move {
        let _keep_open = stream;
        tokio::time::sleep(Duration::from_secs(10)).await;
    })
    .await;

    let auto = h.state.automation.clone();
    let handle = tokio::spawn(async move {
        auto.run_suite(&json!({
            "name": "单独取消回传报告测试",
            "steps": [
                { "type": "http", "target": format!("http://{stall_addr}/stall"), "timeoutMs": 10000 }
            ]
        }))
        .await
    });

    let _ = h
        .sink
        .wait_for("auto:status", Duration::from_secs(2), |v| {
            v["running"] == true
        })
        .await
        .expect("应进入 running 状态");

    h.state.automation.stop();
    let res = handle.await.unwrap();
    stall_srv.abort();

    assert_eq!(res["cancelled"], true);
    assert_eq!(res["report"]["verdict"], "CANCELLED");

    // 未启动新方案时，auto:status 必须把取消态报告推送到前端
    let final_ev = h
        .sink
        .wait_for("auto:status", Duration::from_secs(2), |v| {
            v["running"] == false && v["status"] == "cancelled" && v["report"].is_object()
        })
        .await;
    assert!(
        final_ev.is_some(),
        "单独取消时 auto:status 应携带取消态 report 供前端展示"
    );
}

#[tokio::test]
async fn throughput_compare_emits_final_status_and_batch_cancels_cleanly() {
    let Some(bin_dir) = bundled_linux_bin_dir() else {
        return;
    };
    if !bin_dir.join("iperf2").exists() {
        return;
    }

    let h = TestHarness::with_bin_dir("tp-batch", bin_dir);
    let port = free_tcp_port().await;
    let msg = h
        .state
        .throughput
        .start_server(&json!({
            "port": port,
            "protocol": "tcp",
            "bindAddress": "127.0.0.1"
        }))
        .await;
    assert!(msg.contains("已启动"), "iPerf2 服务端启动失败: {msg}");

    // 并行流对比（单档 1s，验证完成后必定推送最终 tp-client-status running=false）
    h.state.throughput.start_compare(&json!({
        "ip": "127.0.0.1",
        "port": port,
        "protocol": "tcp",
        "duration": 1,
        "parallels": [1]
    }));
    let batch_done = h
        .sink
        .wait_for("tp-client-status", Duration::from_secs(8), |v| {
            v["running"] == false && v["status"] == "completed"
        })
        .await;
    assert!(
        batch_done.is_some(),
        "start_compare 完成后应推送最终 completed 状态"
    );
    assert!(
        !h.sink.of("tp-batch-result").is_empty(),
        "start_compare 应推送 tp-batch-result"
    );

    // 阶梯测速启动后手动停止，验证 batch_cancel 能及时终止
    h.state.throughput.start_rate_ladder(&json!({
        "ip": "127.0.0.1",
        "port": port,
        "protocol": "tcp",
        "duration": 5,
        "rates": [10, 20, 50]
    }));
    let _ = h
        .sink
        .wait_for("tp-client-status", Duration::from_secs(3), |v| {
            v["running"] == true
        })
        .await;
    tokio::time::sleep(Duration::from_millis(250)).await;
    let t0 = Instant::now();
    h.state.throughput.stop_client(false);
    let stopped = h
        .sink
        .wait_for("tp-client-status", Duration::from_secs(4), |v| {
            v["running"] == false && v["status"] == "stopped"
        })
        .await;
    assert!(stopped.is_some(), "手动停止阶梯测速应发出 stopped 状态");
    assert!(t0.elapsed() < Duration::from_secs(4));
    h.state.throughput.stop_server();
}

#[tokio::test]
async fn diagnostics_dns_validation_cancel_and_wol() {
    let h = TestHarness::new("diag-dns-wol");
    let bad_dns = h
        .state
        .diagnostics
        .dns_lookup(&json!({ "host": "bad host!!" }), None)
        .await;
    assert_eq!(bad_dns["ok"], false);

    let cancel = CancellationToken::new();
    cancel.cancel();
    let cancelled_dns = h
        .state
        .diagnostics
        .dns_lookup(&json!({ "host": "example.com" }), Some(&cancel))
        .await;
    assert_eq!(cancelled_dns["cancelled"], true);

    let bad_wol = h
        .state
        .diagnostics
        .send_wol(&json!({ "mac": "not-a-mac" }))
        .await;
    assert_eq!(bad_wol["ok"], false);

    let udp_recv = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let wol_port = udp_recv.local_addr().unwrap().port();
    let ok_wol = h
        .state
        .diagnostics
        .send_wol(&json!({
            "mac": "AA:BB:CC:DD:EE:FF",
            "broadcast": "127.0.0.1",
            "port": wol_port
        }))
        .await;
    assert_eq!(ok_wol["ok"], true);
    let mut pkt = [0u8; 256];
    let (n, _) = tokio::time::timeout(Duration::from_secs(2), udp_recv.recv_from(&mut pkt))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(n, 102);
    assert!(pkt[..6].iter().all(|&b| b == 0xFF));
}

#[test]
fn transfer_expand_paths_recurses_and_deduplicates() {
    use nettesttool_rs_lib::transfer::expand_paths_to_files;

    let root = TempDir::new("expand-paths");
    let sub = root.path().join("nested");
    std::fs::create_dir_all(&sub).unwrap();
    let f1 = root.path().join("a.txt");
    let f2 = sub.join("b.txt");
    std::fs::write(&f1, b"123").unwrap();
    std::fs::write(&f2, b"4567").unwrap();

    // 重复传入目录和单个文件，结果应去重且包含 2 个文件
    let expanded = expand_paths_to_files(
        &json!([
            root.path().to_string_lossy(),
            f1.to_string_lossy(),
            "/nonexistent-path-ntt"
        ]),
        200,
    );
    assert_eq!(expanded.len(), 2);
    // 验证 limit 截断生效
    let limited = expand_paths_to_files(&json!([root.path().to_string_lossy()]), 1);
    assert_eq!(limited.len(), 1);
}
