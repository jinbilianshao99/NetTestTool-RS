//! 吞吐量测试（iPerf 2/3）：服务端、客户端、速率阶梯与 TCP/UDP 对比。

use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use serde_json::{Value, json};
use tokio_util::sync::CancellationToken;

use crate::core;
use crate::state::Ctx;
use crate::util::{
    ByteLineReader, new_command, next_byte_line, now_millis, now_time, regex_capture,
    regex_is_match,
};

#[derive(Clone, Default)]
struct IntervalSample {
    start: Option<f64>,
    speed: f64,
}

#[derive(Default)]
struct StreamEntry {
    intervals: Vec<IntervalSample>,
    final_mbps: Option<f64>,
}

struct Session {
    run_id: u64,
    protocol: String,
    target: String,
    target_port: i64,
    reverse_listen_port: Option<i64>,
    tx_stream_ids: HashSet<String>,
    rx_stream_ids: HashSet<String>,
    tx_streams: HashMap<String, StreamEntry>,
    rx_streams: HashMap<String, StreamEntry>,
    seen_non_zero_stream_ids: HashSet<String>,
    in_server_report: bool,
    interval_sec: f64,
    parallel: i64,
    bidir_mode: String,
    start_time: i64,
    intervals: Vec<f64>,
    sum_intervals: Vec<IntervalSample>,
    final_mbps: Option<f64>,
    sum_final_mbps: Option<f64>,
    sum_tx_final_mbps: Option<f64>,
    sum_rx_final_mbps: Option<f64>,
    udp_server_report_rx_mbps: Option<f64>,
    stderr_fatal: Option<String>,
    jitter_ms: Option<f64>,
    lost_packets: Option<i64>,
    total_packets: Option<i64>,
    loss_pct: Option<f64>,
    manual_stop: bool,
    cancelled: bool,
    last_err: String,
}

impl Session {
    fn new(config: &Value, run_id: u64) -> Self {
        let protocol = config
            .get("protocol")
            .and_then(Value::as_str)
            .unwrap_or("tcp")
            .to_uppercase();
        let ip = config.get("ip").and_then(Value::as_str).unwrap_or("");
        let port = core::clamp_int(config.get("port"), 1, 65535, 5201);
        let parallel = core::clamp_int(config.get("parallel"), 1, 16, 1);
        let bidir_mode = config
            .get("bidirMode")
            .and_then(Value::as_str)
            .unwrap_or("none")
            .to_string();
        Self {
            run_id,
            protocol,
            target: format!("{ip}:{port}"),
            target_port: port,
            reverse_listen_port: None,
            tx_stream_ids: HashSet::new(),
            rx_stream_ids: HashSet::new(),
            tx_streams: HashMap::new(),
            rx_streams: HashMap::new(),
            seen_non_zero_stream_ids: HashSet::new(),
            in_server_report: false,
            interval_sec: 1.0,
            parallel,
            bidir_mode,
            start_time: now_millis(),
            intervals: Vec::new(),
            sum_intervals: Vec::new(),
            final_mbps: None,
            sum_final_mbps: None,
            sum_tx_final_mbps: None,
            sum_rx_final_mbps: None,
            udp_server_report_rx_mbps: None,
            stderr_fatal: None,
            jitter_ms: None,
            lost_packets: None,
            total_packets: None,
            loss_pct: None,
            manual_stop: false,
            cancelled: false,
            last_err: String::new(),
        }
    }

    fn is_bidir(&self) -> bool {
        self.bidir_mode == "dual" || self.bidir_mode == "tradeoff"
    }
}

#[derive(Default)]
struct ThroughputState {
    server_run_id: u64,
    server_cancel: Option<CancellationToken>,
    client_run_id: u64,
    bg_task_id: u64,
    cancel_seq: u64,
    active: HashMap<u64, (CancellationToken, bool)>,
    batch_cancelled: bool,
    batch_running: bool,
    batch_run_id: u64,
    batch_cancel: Option<CancellationToken>,
}

/// 吞吐量模块。
#[derive(Clone)]
pub struct ThroughputModule {
    ctx: Ctx,
    state: Arc<Mutex<ThroughputState>>,
}

fn round2(v: f64) -> f64 {
    (v * 100.0).round() / 100.0
}

fn mean_rounded(values: &[f64]) -> Option<f64> {
    if values.is_empty() {
        return None;
    }
    Some(round2(values.iter().sum::<f64>() / values.len() as f64))
}

fn max_rounded(values: &[f64]) -> Option<f64> {
    values.iter().copied().reduce(f64::max).map(round2)
}

fn upsert_stream<'a>(
    map: &'a mut HashMap<String, StreamEntry>,
    stream_id: &str,
) -> &'a mut StreamEntry {
    map.entry(stream_id.to_string()).or_default()
}

fn empty_summary(status: &str, error: &str, task_id: &str, cancelled: bool) -> Value {
    json!({
        "ok": false, "status": status, "cancelled": cancelled, "manualStop": cancelled,
        "taskId": task_id, "code": Value::Null,
        "avgMbps": 0.0, "peakMbps": 0.0, "txAvgMbps": Value::Null, "rxAvgMbps": Value::Null,
        "sumAvgMbps": Value::Null, "jitterMs": Value::Null, "lossPct": Value::Null,
        "error": error,
    })
}

fn compute_directional(session: &Session, dir: &str) -> (Option<f64>, Option<f64>, bool, usize) {
    let is_bidir = session.is_bidir();
    let stream_map = if dir == "rx" {
        &session.rx_streams
    } else {
        &session.tx_streams
    };
    let streams: Vec<&StreamEntry> = stream_map.values().collect();
    let official = if dir == "tx" {
        session.sum_tx_final_mbps
    } else {
        session.sum_rx_final_mbps
    };
    let can_use_unidir_sum = !is_bidir
        && dir == "tx"
        && session.rx_stream_ids.is_empty()
        && session.rx_streams.is_empty();

    let mut avg: Option<f64> = None;
    let mut has_summary = false;

    if let Some(v) = official {
        avg = Some(round2(v));
        has_summary = true;
    } else if can_use_unidir_sum && session.sum_final_mbps.is_some() {
        avg = session.sum_final_mbps.map(round2);
        has_summary = true;
    } else if !streams.is_empty() {
        let mut total = 0.0;
        let mut valid = 0usize;
        let mut all_final = true;
        for s in &streams {
            if let Some(f) = s.final_mbps {
                total += f;
                valid += 1;
            } else {
                all_final = false;
                let speeds: Vec<f64> = s.intervals.iter().map(|iv| iv.speed).collect();
                if let Some(m) = mean_rounded(&speeds) {
                    total += m;
                    valid += 1;
                }
            }
        }
        if valid > 0 {
            avg = Some(round2(total));
            has_summary = all_final;
        } else if can_use_unidir_sum && !session.sum_intervals.is_empty() {
            let speeds: Vec<f64> = session.sum_intervals.iter().map(|iv| iv.speed).collect();
            avg = mean_rounded(&speeds);
        }
    } else if can_use_unidir_sum && !session.sum_intervals.is_empty() {
        let speeds: Vec<f64> = session.sum_intervals.iter().map(|iv| iv.speed).collect();
        avg = mean_rounded(&speeds);
    } else if dir == "rx"
        && let Some(v) = session.udp_server_report_rx_mbps
    {
        avg = Some(round2(v));
        has_summary = true;
    }

    let mut peak: Option<f64> = None;
    if can_use_unidir_sum && !session.sum_intervals.is_empty() {
        let speeds: Vec<f64> = session.sum_intervals.iter().map(|iv| iv.speed).collect();
        peak = max_rounded(&speeds);
    } else if !streams.is_empty() {
        let mut buckets: HashMap<String, f64> = HashMap::new();
        for s in &streams {
            for (idx, iv) in s.intervals.iter().enumerate() {
                let key = match iv.start {
                    Some(st) => format!("t:{}", (st * 10.0).round() as i64),
                    None => format!("i:{idx}"),
                };
                *buckets.entry(key).or_insert(0.0) += iv.speed;
            }
        }
        if !buckets.is_empty() {
            let vals: Vec<f64> = buckets.values().copied().collect();
            peak = max_rounded(&vals);
        }
    }
    if peak.is_none() && avg.is_some() {
        peak = avg;
    }
    (avg, peak, has_summary, streams.len())
}

fn summarize_session(session: &Session) -> Value {
    let is_bidir = session.is_bidir();
    let (tx_avg, tx_peak, tx_has, tx_count) = compute_directional(session, "tx");
    let (rx_avg, rx_peak, rx_has, rx_count) = compute_directional(session, "rx");
    let sum_speeds: Vec<f64> = session.sum_intervals.iter().map(|iv| iv.speed).collect();
    let sum_avg = session
        .sum_final_mbps
        .map(round2)
        .or_else(|| mean_rounded(&sum_speeds));

    let mut primary_avg = 0.0;
    let primary_peak: f64;
    let mut source = "none";
    if session.bidir_mode == "dual" {
        if let Some(s) = sum_avg {
            primary_avg = s;
            source = if session.sum_final_mbps.is_some() {
                "summary"
            } else {
                "intervals"
            };
        } else if tx_avg.is_some() || rx_avg.is_some() {
            primary_avg = round2(tx_avg.unwrap_or(0.0) + rx_avg.unwrap_or(0.0));
            source = if tx_has && rx_has {
                "summary"
            } else {
                "intervals"
            };
        }
        primary_peak = max_rounded(&sum_speeds).unwrap_or_else(|| {
            tx_peak
                .unwrap_or(0.0)
                .max(rx_peak.unwrap_or(0.0))
                .max(primary_avg)
        });
    } else if session.bidir_mode == "tradeoff" {
        if let (Some(t), Some(r)) = (tx_avg, rx_avg) {
            primary_avg = round2((t + r) / 2.0);
            source = if tx_has && rx_has {
                "summary"
            } else {
                "intervals"
            };
        } else if tx_avg.is_some() || rx_avg.is_some() {
            primary_avg = tx_avg.unwrap_or(rx_avg.unwrap_or(0.0));
            source = if tx_has || rx_has {
                "summary"
            } else {
                "intervals"
            };
        }
        primary_peak = tx_peak
            .unwrap_or(0.0)
            .max(rx_peak.unwrap_or(0.0))
            .max(primary_avg);
    } else if session.parallel > 1 {
        primary_avg = sum_avg.or(tx_avg).unwrap_or(0.0);
        primary_peak = max_rounded(&sum_speeds).or(tx_peak).unwrap_or(primary_avg);
        source = if session.sum_final_mbps.is_some() || tx_has {
            "summary"
        } else if primary_avg > 0.0 {
            "intervals"
        } else {
            "none"
        };
    } else {
        if let Some(t) = tx_avg {
            primary_avg = t;
            source = if tx_has { "summary" } else { "intervals" };
        } else if let Some(f) = session.final_mbps {
            primary_avg = round2(f);
            source = "summary";
        } else if let Some(r) = rx_avg {
            primary_avg = r;
            source = if rx_has { "summary" } else { "intervals" };
        } else if !session.intervals.is_empty() {
            primary_avg = mean_rounded(&session.intervals).unwrap_or(0.0);
            source = "intervals";
        }
        primary_peak = tx_peak
            .or(rx_peak)
            .or_else(|| max_rounded(&session.intervals))
            .unwrap_or(primary_avg);
    }

    let mut missing: Vec<&str> = Vec::new();
    if is_bidir {
        if tx_avg.is_none() {
            missing.push("TX");
        }
        if rx_avg.is_none() {
            missing.push("RX");
        }
    }
    let tx_samples: usize = session.tx_streams.values().map(|s| s.intervals.len()).sum();
    let rx_samples: usize = session.rx_streams.values().map(|s| s.intervals.len()).sum();
    let sample_count = if !session.intervals.is_empty() {
        session.intervals.len()
    } else if !sum_speeds.is_empty() {
        sum_speeds.len()
    } else if tx_samples > 0 {
        tx_samples
    } else {
        rx_samples
    };
    let has_data = sample_count > 0
        || tx_avg.is_some()
        || rx_avg.is_some()
        || sum_avg.is_some()
        || session.final_mbps.is_some();
    json!({
        "hasData": has_data,
        "source": source,
        "sampleCount": sample_count,
        "avgMbps": round2(primary_avg),
        "peakMbps": round2(primary_peak),
        "txAvgMbps": tx_avg,
        "txPeakMbps": tx_avg.map(|_| tx_peak.unwrap_or(0.0)),
        "rxAvgMbps": rx_avg,
        "rxPeakMbps": rx_avg.map(|_| rx_peak.unwrap_or(0.0)),
        "sumAvgMbps": sum_avg,
        "txStreamCount": tx_count,
        "rxStreamCount": rx_count,
        "missingDirections": missing,
    })
}

impl ThroughputModule {
    /// 新建吞吐量模块。
    pub fn new(ctx: Ctx) -> Self {
        Self {
            ctx,
            state: Arc::new(Mutex::new(ThroughputState::default())),
        }
    }

    /// 诊断 iPerf。
    pub async fn get_diagnostics(&self) -> Value {
        self.ctx.runtime().diagnose_iperf("iperf2").await
    }

    /// 活跃客户端任务数（测试观测用）。
    pub fn active_client_count(&self) -> usize {
        self.state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .active
            .len()
    }

    fn stop_server_with(&self, silent: bool) {
        let (cancel, run_id) = {
            let mut s = self.state.lock().unwrap_or_else(|e| e.into_inner());
            let c = s.server_cancel.take();
            let rid = s.server_run_id;
            if c.is_some() {
                s.server_run_id += 1;
            }
            (c, rid)
        };
        if let Some(c) = cancel {
            c.cancel();
            self.ctx.emit(
                "tp-server-status",
                json!({ "runId": run_id, "running": false, "status": "stopped" }),
            );
            if !silent {
                self.ctx.emit("tp-log", "🛑 服务端已手动停止");
            }
        }
    }

    /// 停止服务端。
    pub fn stop_server(&self) {
        self.stop_server_with(false);
    }

    fn stop_client_with(&self, silent: bool, include_background: bool) {
        let (ended_run_id, tokens, batch_cancel, was_batch) = {
            let mut s = self.state.lock().unwrap_or_else(|e| e.into_inner());
            let ended = s.client_run_id;
            let was_batch = s.batch_running;
            s.batch_cancelled = true;
            s.batch_running = false;
            s.batch_run_id += 1;
            s.client_run_id += 1;
            let bc = s.batch_cancel.take();
            let mut to_cancel = Vec::new();
            let mut keep = HashMap::new();
            for (id, (token, is_ui)) in s.active.drain() {
                if include_background || is_ui {
                    to_cancel.push(token);
                } else {
                    keep.insert(id, (token, is_ui));
                }
            }
            s.active = keep;
            (ended, to_cancel, bc, was_batch)
        };
        if let Some(bc) = batch_cancel {
            bc.cancel();
        }
        let had = !tokens.is_empty();
        for t in tokens {
            t.cancel();
        }
        if had {
            self.ctx.emit(
                "tp-client-status",
                json!({ "runId": ended_run_id, "running": false, "status": "stopped" }),
            );
            if !silent {
                self.ctx.emit("tp-log", "🛑 测试已手动停止");
            }
        } else if was_batch {
            self.ctx.emit(
                "tp-client-status",
                json!({ "runId": ended_run_id, "running": false, "status": "stopped" }),
            );
            if !silent {
                self.ctx.emit("tp-log", "🛑 批量测速已停止");
            }
        }
    }

    /// 停止客户端/批量测试。
    pub fn stop_client(&self, include_background: bool) {
        self.stop_client_with(false, include_background);
    }

    fn register_active(&self, token: CancellationToken, is_ui: bool) -> u64 {
        let mut s = self.state.lock().unwrap_or_else(|e| e.into_inner());
        s.cancel_seq += 1;
        let id = s.cancel_seq;
        s.active.insert(id, (token, is_ui));
        id
    }

    fn unregister_active(&self, id: u64) {
        let mut s = self.state.lock().unwrap_or_else(|e| e.into_inner());
        s.active.remove(&id);
    }

    fn handle_client_line(
        &self,
        line: &str,
        session: &mut Session,
        emit_ui: bool,
    ) -> (Option<String>, Option<Value>) {
        if let Some(conn) = core::parse_iperf_connection_line(line)
            && let Some(kind) = conn.get("kind").and_then(Value::as_str)
        {
            if kind == "listen" {
                session.reverse_listen_port = conn.get("port").and_then(Value::as_i64);
            } else if kind == "connected" {
                let stream_id = conn
                    .get("streamId")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_string();
                let local_port = conn.get("localPort").and_then(Value::as_i64);
                let peer_port = conn.get("peerPort").and_then(Value::as_i64);
                if session.reverse_listen_port.is_some()
                    && local_port == session.reverse_listen_port
                {
                    session.rx_stream_ids.insert(stream_id.clone());
                    upsert_stream(&mut session.rx_streams, &stream_id);
                } else if peer_port == Some(session.target_port) {
                    session.tx_stream_ids.insert(stream_id.clone());
                    upsert_stream(&mut session.tx_streams, &stream_id);
                }
            }
        }
        let ctx = core::IperfContext {
            in_server_report: session.in_server_report,
            seen_non_zero_stream_ids: session.seen_non_zero_stream_ids.clone(),
            seen_non_zero_interval: false,
            interval_sec: session.interval_sec,
            rx_stream_ids: session.rx_stream_ids.clone(),
            tx_stream_ids: session.tx_stream_ids.clone(),
        };
        let parsed = core::parse_iperf_line(line, &ctx);
        if parsed.get("message").is_none_or(Value::is_null) {
            return (None, None);
        }
        let text = parsed
            .get("message")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        if parsed.get("isServerReportHeader").and_then(Value::as_bool) == Some(true) {
            session.in_server_report = true;
            return (Some(text), None);
        }
        let stream_id = parsed
            .get("streamId")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        let interval_start = parsed.get("intervalStart").and_then(Value::as_f64);
        if !stream_id.is_empty() && interval_start.is_some_and(|v| v > 0.0) {
            session.seen_non_zero_stream_ids.insert(stream_id.clone());
        }
        if text.contains("Connecting to host")
            && let Some(caps) = regex_capture(r"Connecting to host ([^,]+), port (\d+)", &text)
        {
            return (Some(format!("🔗 正在连接 {}:{}…", caps[0], caps[1])), None);
        }
        let jitter = parsed.get("jitterMs").and_then(Value::as_f64);
        let loss_pct = parsed.get("lossPct").and_then(Value::as_f64);
        if jitter.is_some() || loss_pct.is_some() {
            session.jitter_ms = jitter;
            session.lost_packets = parsed.get("lostPackets").and_then(Value::as_i64);
            session.total_packets = parsed.get("totalPackets").and_then(Value::as_i64);
            session.loss_pct = loss_pct;
            if emit_ui {
                self.ctx.emit(
                    "tp-metrics",
                    json!({
                        "runId": session.run_id,
                        "direction": parsed.get("direction").and_then(Value::as_str).unwrap_or("rx"),
                        "isFinal": parsed.get("isFinalSummary").and_then(Value::as_bool).unwrap_or(false),
                        "jitterMs": jitter,
                        "lostPackets": session.lost_packets,
                        "totalPackets": session.total_packets,
                        "lossPct": loss_pct,
                    }),
                );
            }
        }
        let speed = parsed.get("speed").and_then(Value::as_f64);
        let is_sum = parsed
            .get("isSum")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let is_final = parsed
            .get("isFinalSummary")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let is_interval = parsed
            .get("isInterval")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let parsed_dir = parsed
            .get("direction")
            .and_then(Value::as_str)
            .unwrap_or("unknown");

        if (text.contains("sender") || text.contains("receiver"))
            && regex_is_match(r"(?i)\[\s*(?:SUM|\d+)\s*\]", &text)
            && let Some(caps) = regex_capture(
                r"(?i)\[\s*(SUM|\d+)\s*\]\s+([\d.]+)-([\d.]+)\s+sec\s+([\d.]+\s+\w+Bytes)\s+([\d.]+\s+\w+bits/sec)\s+(sender|receiver)",
                &text,
            )
        {
            let raw_id = caps[0].to_ascii_uppercase();
            let role = caps[5].to_ascii_lowercase();
            let speed_val = core::bandwidth_to_mbps(&caps[4]);
            if let Some(v) = speed_val {
                if raw_id == "SUM" {
                    if role == "sender" {
                        session.sum_tx_final_mbps = Some(v);
                    } else {
                        session.sum_rx_final_mbps = Some(v);
                    }
                } else if role == "sender" {
                    upsert_stream(&mut session.tx_streams, &raw_id).final_mbps = Some(v);
                } else {
                    upsert_stream(&mut session.rx_streams, &raw_id).final_mbps = Some(v);
                }
            }
            let role_label = if role == "sender" {
                "📤 发送端 (TX)"
            } else {
                "📥 接收端 (RX)"
            };
            return (
                Some(format!(
                    "\n{}\n{role_label} 最终汇总 ({}-{}s)\n   总传输: {}  平均: {}\n{}",
                    "━".repeat(60),
                    caps[1],
                    caps[2],
                    caps[3],
                    caps[4],
                    "━".repeat(60)
                )),
                None,
            );
        }

        let mut chart_point: Option<Value> = None;
        if let Some(sp) = speed {
            let is_bidir = session.is_bidir();
            let dir = if parsed_dir != "unknown" {
                parsed_dir
            } else if !is_sum && !is_bidir {
                "tx"
            } else {
                "unknown"
            };
            if is_final {
                if is_sum {
                    session.sum_final_mbps = Some(sp);
                    if dir == "tx" {
                        session.sum_tx_final_mbps = Some(sp);
                    } else if dir == "rx" {
                        session.sum_rx_final_mbps = Some(sp);
                    }
                } else if session.in_server_report {
                    session.udp_server_report_rx_mbps = Some(sp);
                } else if dir == "rx" {
                    upsert_stream(&mut session.rx_streams, &stream_id).final_mbps = Some(sp);
                } else if dir == "tx" {
                    upsert_stream(&mut session.tx_streams, &stream_id).final_mbps = Some(sp);
                } else {
                    session.final_mbps = Some(sp);
                }
                if emit_ui {
                    let live = summarize_session(session);
                    self.ctx.emit(
                        "tp-metrics",
                        json!({
                            "runId": session.run_id,
                            "isFinal": true,
                            "direction": if is_sum { "sum" } else { dir },
                            "finalMbps": live.get("avgMbps").cloned().unwrap_or(json!(0.0)),
                            "txFinalMbps": live.get("txAvgMbps").cloned().unwrap_or(Value::Null),
                            "rxFinalMbps": live.get("rxAvgMbps").cloned().unwrap_or(Value::Null),
                            "sumFinalMbps": live.get("sumAvgMbps").cloned().unwrap_or(Value::Null),
                        }),
                    );
                }
            } else if is_interval {
                let sample = IntervalSample {
                    start: interval_start,
                    speed: sp,
                };
                if is_sum {
                    session.sum_intervals.push(sample);
                    if session.parallel > 1 || session.bidir_mode == "dual" {
                        session.intervals.push(sp);
                        chart_point = Some(
                            json!({ "speed": format!("{sp:.2}"), "direction": "sum", "isInterval": true }),
                        );
                    }
                } else if dir == "rx" {
                    upsert_stream(&mut session.rx_streams, &stream_id)
                        .intervals
                        .push(sample);
                    if session.parallel <= 1 && session.bidir_mode == "tradeoff" {
                        chart_point = Some(
                            json!({ "speed": format!("{sp:.2}"), "direction": "rx", "isInterval": true }),
                        );
                    }
                } else if dir == "tx" {
                    upsert_stream(&mut session.tx_streams, &stream_id)
                        .intervals
                        .push(sample);
                    if session.parallel <= 1 && session.bidir_mode != "dual" {
                        session.intervals.push(sp);
                        chart_point = Some(
                            json!({ "speed": format!("{sp:.2}"), "direction": "tx", "isInterval": true }),
                        );
                    }
                } else {
                    session.intervals.push(sp);
                    chart_point = Some(
                        json!({ "speed": format!("{sp:.2}"), "direction": "unknown", "isInterval": true }),
                    );
                }
                if emit_ui && is_bidir {
                    let live = summarize_session(session);
                    self.ctx.emit(
                        "tp-metrics",
                        json!({
                            "runId": session.run_id,
                            "isFinal": false,
                            "txAvgMbps": live.get("txAvgMbps").cloned().unwrap_or(Value::Null),
                            "rxAvgMbps": live.get("rxAvgMbps").cloned().unwrap_or(Value::Null),
                        }),
                    );
                }
            }
        }
        if regex_is_match(r"([\d.]+)\s*/\s*([\d.]+)\s*\(([\d.]+)%\)\s*$", &text)
            && regex_is_match(r"(?i)datagrams|Jitter|Lost|ms", &text)
        {
            let loss = regex_capture(r"\(([\d.]+)%\)\s*$", &text)
                .and_then(|c| c[0].parse::<f64>().ok())
                .unwrap_or(0.0);
            let emoji = if loss < 1.0 {
                "✅"
            } else if loss < 5.0 {
                "⚠️"
            } else {
                "❌"
            };
            return (
                Some(format!("{emoji} UDP 服务端接收汇总 (RX): {text}")),
                None,
            );
        }
        (Some(text), chart_point)
    }

    async fn run_client_once(
        &self,
        config: &Value,
        emit_ui: bool,
        title: &str,
        part_of_batch: bool,
        run_id_override: Option<u64>,
        token: CancellationToken,
    ) -> Value {
        let ui_run_id = if emit_ui {
            Some(run_id_override.unwrap_or_else(|| {
                let mut s = self.state.lock().unwrap_or_else(|e| e.into_inner());
                s.client_run_id += 1;
                s.client_run_id
            }))
        } else {
            None
        };
        let task_id = if emit_ui {
            format!("ui-{}", ui_run_id.unwrap_or(0))
        } else {
            let mut s = self.state.lock().unwrap_or_else(|e| e.into_inner());
            s.bg_task_id += 1;
            format!("bg-{}", s.bg_task_id)
        };
        if token.is_cancelled() {
            return empty_summary("cancelled", "测试已取消", &task_id, true);
        }
        let version = config
            .get("version")
            .and_then(Value::as_str)
            .unwrap_or("iperf2")
            .to_string();
        let diag = self.ctx.runtime().diagnose_iperf(&version).await;
        if diag.get("ok").and_then(Value::as_bool) != Some(true) {
            let err = diag
                .get("error")
                .and_then(Value::as_str)
                .unwrap_or("未找到 iperf");
            let hint = diag.get("hint").and_then(Value::as_str).unwrap_or("");
            let msg = if hint.is_empty() {
                format!("❌ {err}")
            } else {
                format!("❌ {err} — {hint}")
            };
            if emit_ui {
                self.ctx.emit("tp-log", msg.clone());
                self.ctx.emit(
                    "tp-client-status",
                    json!({ "runId": ui_run_id, "running": false, "status": "failed", "error": msg }),
                );
            }
            return empty_summary("failed", &msg, &task_id, false);
        }
        let path = diag
            .get("path")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        let mut merged = config.clone();
        if let Some(obj) = merged.as_object_mut() {
            obj.entry("protocol").or_insert_with(|| json!("tcp"));
            obj.entry("duration").or_insert_with(|| json!(5));
            obj.entry("version").or_insert_with(|| json!("iperf2"));
        }
        let args = match core::iperf_client_args(&merged) {
            Ok(a) => a,
            Err(e) => {
                let msg = format!("❌ 错误: {e}");
                if emit_ui {
                    self.ctx.emit("tp-log", msg.clone());
                    self.ctx.emit(
                        "tp-client-status",
                        json!({ "runId": ui_run_id, "running": false, "status": "failed", "error": msg }),
                    );
                }
                return empty_summary("failed", &msg, &task_id, false);
            }
        };
        let mut session = Session::new(&merged, ui_run_id.unwrap_or(0));
        let mut cmd = new_command(&path);
        cmd.args(&args);
        if let Some(dir) = std::path::Path::new(&path).parent() {
            cmd.current_dir(dir);
        }
        let mut child = match cmd.spawn() {
            Ok(c) => c,
            Err(e) => {
                let msg = format!("❌ 无法启动 {version}: {e}");
                if emit_ui {
                    self.ctx.emit("tp-log", msg.clone());
                    self.ctx.emit(
                        "tp-client-status",
                        json!({ "runId": ui_run_id, "running": false, "status": "failed", "error": msg }),
                    );
                }
                return empty_summary("failed", &msg, &task_id, false);
            }
        };
        let (task_guard, reg_token) = self.ctx.tasks().register(
            if emit_ui {
                "throughput"
            } else {
                "throughput-bg"
            },
            &format!("{} {}", session.protocol, session.target),
        );
        let _task_guard = task_guard;
        let active_id = self.register_active(token.clone(), emit_ui);
        if emit_ui {
            self.ctx.emit(
                "tp-client-status",
                json!({ "runId": ui_run_id, "running": true, "status": "running" }),
            );
            self.ctx.emit("tp-log", format_client_start(&merged, title));
        }
        let mut out_lines = child.stdout.take().map(|s| ByteLineReader::new(s, false));
        let mut err_lines = child.stderr.take().map(|s| ByteLineReader::new(s, false));
        let mut out_done = out_lines.is_none();
        let mut err_done = err_lines.is_none();
        loop {
            if out_done && err_done {
                break;
            }
            tokio::select! {
                _ = token.cancelled() => {
                    session.cancelled = true;
                    session.manual_stop = true;
                    let _ = child.kill().await;
                    break;
                }
                _ = reg_token.cancelled() => {
                    session.cancelled = true;
                    session.manual_stop = true;
                    let _ = child.kill().await;
                    break;
                }
                line = next_byte_line(&mut out_lines), if !out_done => {
                    match line {
                        Ok(Some(text)) => {
                            let (msg, point) = self.handle_client_line(&text, &mut session, emit_ui);
                            if emit_ui {
                                if let Some(m) = msg { self.ctx.emit("tp-log", m); }
                                if let Some(p) = point {
                                    let mut payload = p;
                                    payload["runId"] = json!(ui_run_id);
                                    self.ctx.emit("tp-data", payload);
                                }
                            }
                        }
                        _ => out_done = true,
                    }
                }
                line = next_byte_line(&mut err_lines), if !err_done => {
                    match line {
                        Ok(Some(text)) => {
                            if !text.trim().is_empty() {
                                self.handle_stderr_line(&text, &mut session, emit_ui);
                            }
                        }
                        _ => err_done = true,
                    }
                }
            }
        }
        self.unregister_active(active_id);
        let code = if session.cancelled {
            None
        } else {
            child.wait().await.ok().and_then(|status| status.code())
        };
        let metrics = summarize_session(&session);
        let has_data = metrics
            .get("hasData")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let bidir_incomplete = session.is_bidir()
            && (metrics.get("txAvgMbps").is_none_or(Value::is_null)
                || metrics.get("rxAvgMbps").is_none_or(Value::is_null)
                || session.stderr_fatal.is_some());
        let ok = code == Some(0)
            && !session.manual_stop
            && !session.cancelled
            && has_data
            && !bidir_incomplete;
        let status = if session.cancelled {
            "cancelled"
        } else if session.manual_stop {
            "stopped"
        } else if ok {
            "completed"
        } else {
            "failed"
        };
        let error_msg: Option<String> = if ok {
            None
        } else if session.cancelled {
            Some("测试已取消".to_string())
        } else if session.manual_stop {
            Some("已手动停止".to_string())
        } else if bidir_incomplete {
            let missing = metrics
                .get("missingDirections")
                .and_then(Value::as_array)
                .map(|a| {
                    a.iter()
                        .filter_map(Value::as_str)
                        .collect::<Vec<_>>()
                        .join("/")
                })
                .unwrap_or_default();
            let label = if missing.is_empty() {
                "反向连接异常".to_string()
            } else {
                format!("缺少 {missing} 方向数据")
            };
            let last = if session.last_err.is_empty() {
                String::new()
            } else {
                format!("：{}", session.last_err)
            };
            Some(format!("双向测试失败（{label}）{last}"))
        } else {
            let exit_desc = code
                .map(|c| core::format_native_exit_code(i64::from(c)))
                .unwrap_or_default();
            if !session.last_err.is_empty() {
                Some(session.last_err.clone())
            } else if !exit_desc.is_empty() && code != Some(0) {
                Some(exit_desc)
            } else if has_data {
                Some(format!("退出码 {}", code.unwrap_or(-1)))
            } else {
                Some("未采集到有效速率数据".to_string())
            }
        };
        let duration_sec = ((now_millis() - session.start_time) as f64 / 1000.0)
            .max(0.0)
            .round();
        if emit_ui {
            self.ctx.emit(
                "tp-log",
                format_client_close(code, &session, &metrics, ok, error_msg.as_deref()),
            );
        }
        let summary = json!({
            "ok": ok, "status": status, "cancelled": session.cancelled,
            "taskId": task_id, "code": code, "manualStop": session.manual_stop,
            "protocol": session.protocol, "bidirMode": session.bidir_mode,
            "target": session.target,
            "targetBandwidth": config.get("bandwidth").cloned().unwrap_or(Value::Null),
            "avgMbps": metrics.get("avgMbps").cloned().unwrap_or(json!(0.0)),
            "peakMbps": metrics.get("peakMbps").cloned().unwrap_or(json!(0.0)),
            "txAvgMbps": metrics.get("txAvgMbps").cloned().unwrap_or(Value::Null),
            "txPeakMbps": metrics.get("txPeakMbps").cloned().unwrap_or(Value::Null),
            "rxAvgMbps": metrics.get("rxAvgMbps").cloned().unwrap_or(Value::Null),
            "rxPeakMbps": metrics.get("rxPeakMbps").cloned().unwrap_or(Value::Null),
            "sumAvgMbps": metrics.get("sumAvgMbps").cloned().unwrap_or(Value::Null),
            "txStreamCount": metrics.get("txStreamCount").cloned().unwrap_or(json!(0)),
            "rxStreamCount": metrics.get("rxStreamCount").cloned().unwrap_or(json!(0)),
            "missingDirections": metrics.get("missingDirections").cloned().unwrap_or(json!([])),
            "metricSource": metrics.get("source").cloned().unwrap_or(json!("none")),
            "sampleCount": metrics.get("sampleCount").cloned().unwrap_or(json!(0)),
            "jitterMs": session.jitter_ms,
            "lostPackets": session.lost_packets,
            "totalPackets": session.total_packets,
            "lossPct": session.loss_pct,
            "durationSec": duration_sec,
            "error": error_msg,
        });
        if emit_ui
            && !part_of_batch
            && self
                .state
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .client_run_id
                == ui_run_id.unwrap_or(u64::MAX)
        {
            self.ctx.emit(
                "tp-client-status",
                json!({ "runId": ui_run_id, "running": false, "status": status, "code": code, "summary": summary }),
            );
        }
        summary
    }

    fn handle_stderr_line(&self, raw_line: &str, session: &mut Session, emit_ui: bool) {
        let Some(msg) = core::format_iperf_error(raw_line) else {
            return;
        };
        session.last_err = msg.clone();
        if regex_is_match(
            r"(?i)listener bind failed|bind failed|address already in use|unable to start listener|connect failed|connection refused|expected reverse connect did not occur|cannot assign requested address|failed:",
            raw_line,
        ) {
            session.stderr_fatal = Some(msg.clone());
        }
        if emit_ui {
            self.ctx.emit("tp-log", msg);
        }
    }

    /// 供自动化引擎或测试调用的后台测速入口（不向 UI 输出，不影响前台 runId）。
    pub async fn run_client_once_bg(&self, config: &Value, token: CancellationToken) -> Value {
        self.run_client_once(config, false, "🚀 开始吞吐量测试", false, None, token)
            .await
    }

    /// 启动客户端（前台）。
    pub fn start_client(&self, config: &Value) {
        self.stop_client_with(true, false);
        {
            let mut s = self.state.lock().unwrap_or_else(|e| e.into_inner());
            s.batch_cancelled = false;
        }
        let module = self.clone();
        let config = config.clone();
        let token = CancellationToken::new();
        tauri::async_runtime::spawn(async move {
            module
                .run_client_once(&config, true, "🚀 开始吞吐量测试", false, None, token)
                .await;
        });
    }

    /// 启动速率阶梯测试。
    pub fn start_rate_ladder(&self, config: &Value) {
        self.stop_client_with(true, false);
        let steps: Vec<i64> = match config.get("steps") {
            Some(Value::Array(items)) => items
                .iter()
                .filter_map(|v| core::json_number(Some(v)))
                .map(|n| n as i64)
                .collect(),
            Some(Value::String(s)) => s
                .split([',', ';', ' ', '\t', '\n'])
                .filter_map(|t| t.trim().parse::<i64>().ok())
                .collect(),
            _ => vec![10, 50, 100, 200],
        };
        let steps: Vec<i64> = steps
            .into_iter()
            .filter(|n| (1..=100000).contains(n))
            .take(10)
            .collect();
        if steps.is_empty() {
            self.ctx
                .emit("tp-log", "❌ 请填写至少一个有效的阶梯速率 (Mbps)");
            let rid = self
                .state
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .client_run_id;
            self.ctx.emit(
                "tp-client-status",
                json!({ "runId": rid, "running": false, "status": "failed" }),
            );
            return;
        }
        let step_duration = core::clamp_int(config.get("stepDuration"), 1, 60, 3);
        let batch_cancel = CancellationToken::new();
        let (batch_run_id, ui_run_id) = {
            let mut s = self.state.lock().unwrap_or_else(|e| e.into_inner());
            s.batch_cancelled = false;
            s.batch_running = true;
            s.batch_run_id += 1;
            s.client_run_id += 1;
            s.batch_cancel = Some(batch_cancel.clone());
            (s.batch_run_id, s.client_run_id)
        };
        self.ctx.emit(
            "tp-client-status",
            json!({ "runId": ui_run_id, "running": true, "status": "running" }),
        );
        self.ctx.emit(
            "tp-log",
            format!(
                "🪜 开始 UDP 速率阶梯测试: [{}] Mbps，每档 {step_duration}s",
                steps
                    .iter()
                    .map(i64::to_string)
                    .collect::<Vec<_>>()
                    .join(" → ")
            ),
        );
        let module = self.clone();
        let base = config.clone();
        tauri::async_runtime::spawn(async move {
            let mut results: Vec<Value> = Vec::new();
            let total = steps.len();
            for (i, bw) in steps.iter().enumerate() {
                {
                    let s = module.state.lock().unwrap_or_else(|e| e.into_inner());
                    if s.batch_cancelled
                        || s.batch_run_id != batch_run_id
                        || batch_cancel.is_cancelled()
                    {
                        break;
                    }
                }
                let mut cfg = base.clone();
                if let Some(obj) = cfg.as_object_mut() {
                    obj.insert("protocol".into(), json!("udp"));
                    obj.insert("bandwidth".into(), json!(bw));
                    obj.insert("duration".into(), json!(step_duration));
                    obj.insert("version".into(), json!("iperf2"));
                }
                let title = format!("🪜 阶梯档位 ({}/{total}): 目标 {bw} Mbps", i + 1);
                let res = module
                    .run_client_once(
                        &cfg,
                        true,
                        &title,
                        true,
                        Some(ui_run_id),
                        batch_cancel.child_token(),
                    )
                    .await;
                {
                    let s = module.state.lock().unwrap_or_else(|e| e.into_inner());
                    if s.batch_run_id != batch_run_id {
                        return;
                    }
                }
                let mut row = res;
                if let Some(obj) = row.as_object_mut() {
                    obj.insert("label".into(), json!(format!("{bw} Mbps")));
                    obj.insert("targetBandwidth".into(), json!(bw));
                }
                results.push(row);
                module.ctx.emit(
                    "tp-batch-result",
                    json!({ "runId": ui_run_id, "mode": "ladder", "results": results }),
                );
                if i + 1 < total {
                    tokio::select! {
                        _ = batch_cancel.cancelled() => break,
                        _ = tokio::time::sleep(Duration::from_millis(400)) => {}
                    }
                }
            }
            let cancelled = {
                let mut s = module.state.lock().unwrap_or_else(|e| e.into_inner());
                if s.batch_run_id == batch_run_id {
                    s.batch_running = false;
                    s.batch_cancel = None;
                    s.batch_cancelled || batch_cancel.is_cancelled()
                } else {
                    return;
                }
            };
            module.ctx.emit(
                "tp-client-status",
                json!({
                    "runId": ui_run_id, "running": false,
                    "status": if cancelled { "stopped" } else { "completed" },
                    "batchMode": "ladder", "results": results,
                }),
            );
        });
    }

    /// 启动 TCP/UDP 对比测试。
    pub fn start_compare(&self, config: &Value) {
        self.stop_client_with(true, false);
        let duration = core::clamp_int(config.get("duration"), 1, 60, 5);
        let udp_bw = core::clamp_int(config.get("bandwidth"), 1, 100000, 100);
        let batch_cancel = CancellationToken::new();
        let (batch_run_id, ui_run_id) = {
            let mut s = self.state.lock().unwrap_or_else(|e| e.into_inner());
            s.batch_cancelled = false;
            s.batch_running = true;
            s.batch_run_id += 1;
            s.client_run_id += 1;
            s.batch_cancel = Some(batch_cancel.clone());
            (s.batch_run_id, s.client_run_id)
        };
        self.ctx.emit(
            "tp-client-status",
            json!({ "runId": ui_run_id, "running": true, "status": "running" }),
        );
        self.ctx.emit(
            "tp-log",
            format!(
                "⚖️ 开始 TCP vs UDP 对比测试 (各 {duration}s，UDP 目标 {udp_bw} Mbps，请确保对端同时开启 TCP/UDP 服务或同端口服务端)"
            ),
        );
        let module = self.clone();
        let base = config.clone();
        tauri::async_runtime::spawn(async move {
            let mut results: Vec<Value> = Vec::new();
            let mut tcp_cfg = base.clone();
            if let Some(obj) = tcp_cfg.as_object_mut() {
                obj.insert("protocol".into(), json!("tcp"));
                obj.insert("duration".into(), json!(duration));
                obj.insert("version".into(), json!("iperf2"));
            }
            let tcp_res = module
                .run_client_once(
                    &tcp_cfg,
                    true,
                    "⚖️ 对比 1/2: TCP 吞吐量",
                    true,
                    Some(ui_run_id),
                    batch_cancel.child_token(),
                )
                .await;
            let keep_going = {
                let s = module.state.lock().unwrap_or_else(|e| e.into_inner());
                if s.batch_run_id != batch_run_id {
                    return;
                }
                !s.batch_cancelled && !batch_cancel.is_cancelled()
            };
            let mut row = tcp_res;
            if let Some(obj) = row.as_object_mut() {
                obj.insert("label".into(), json!("TCP"));
            }
            results.push(row);
            module.ctx.emit(
                "tp-batch-result",
                json!({ "runId": ui_run_id, "mode": "compare", "results": results }),
            );

            if keep_going {
                let woken = tokio::select! {
                    _ = batch_cancel.cancelled() => false,
                    _ = tokio::time::sleep(Duration::from_millis(500)) => true,
                };
                let still_active = woken && {
                    let s = module.state.lock().unwrap_or_else(|e| e.into_inner());
                    s.batch_run_id == batch_run_id
                        && !s.batch_cancelled
                        && !batch_cancel.is_cancelled()
                };
                if still_active {
                    let mut udp_cfg = base.clone();
                    if let Some(obj) = udp_cfg.as_object_mut() {
                        obj.insert("protocol".into(), json!("udp"));
                        obj.insert("bandwidth".into(), json!(udp_bw));
                        obj.insert("duration".into(), json!(duration));
                        obj.insert("version".into(), json!("iperf2"));
                    }
                    let udp_res = module
                        .run_client_once(
                            &udp_cfg,
                            true,
                            &format!("⚖️ 对比 2/2: UDP ({udp_bw} Mbps)"),
                            true,
                            Some(ui_run_id),
                            batch_cancel.child_token(),
                        )
                        .await;
                    {
                        let s = module.state.lock().unwrap_or_else(|e| e.into_inner());
                        if s.batch_run_id != batch_run_id {
                            return;
                        }
                    }
                    let mut row = udp_res;
                    if let Some(obj) = row.as_object_mut() {
                        obj.insert("label".into(), json!(format!("UDP ({udp_bw}M)")));
                    }
                    results.push(row);
                    module.ctx.emit(
                        "tp-batch-result",
                        json!({ "runId": ui_run_id, "mode": "compare", "results": results }),
                    );
                }
            }
            let cancelled = {
                let mut s = module.state.lock().unwrap_or_else(|e| e.into_inner());
                if s.batch_run_id == batch_run_id {
                    s.batch_running = false;
                    s.batch_cancel = None;
                    s.batch_cancelled || batch_cancel.is_cancelled()
                } else {
                    return;
                }
            };
            module.ctx.emit(
                "tp-client-status",
                json!({
                    "runId": ui_run_id, "running": false,
                    "status": if cancelled { "stopped" } else { "completed" },
                    "batchMode": "compare", "results": results,
                }),
            );
        });
    }

    /// 启动 iPerf 服务端，返回就绪/失败提示文本。
    pub async fn start_server(&self, config: &Value) -> String {
        self.stop_server_with(true);
        let port = core::json_i64(config.get("port")).unwrap_or(0);
        let protocol = config
            .get("protocol")
            .and_then(Value::as_str)
            .unwrap_or("tcp")
            .to_string();
        let version = config
            .get("version")
            .and_then(Value::as_str)
            .unwrap_or("iperf2")
            .to_string();
        let bind_address = config
            .get("bindAddress")
            .and_then(Value::as_str)
            .filter(|s| !s.trim().is_empty())
            .map(|s| s.trim().to_string());
        let diag = self.ctx.runtime().diagnose_iperf(&version).await;
        if diag.get("ok").and_then(Value::as_bool) != Some(true) {
            let err = diag
                .get("error")
                .and_then(Value::as_str)
                .unwrap_or("未找到 iperf");
            let hint = diag.get("hint").and_then(Value::as_str).unwrap_or("");
            let rid = self
                .state
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .server_run_id;
            self.ctx.emit(
                "tp-server-status",
                json!({ "runId": rid, "running": false, "status": "failed" }),
            );
            return if hint.is_empty() {
                format!("❌ {err}")
            } else {
                format!("❌ {err} — {hint}")
            };
        }
        let path = diag
            .get("path")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        let args = match core::iperf_server_args(port, &protocol, &version, bind_address.as_deref())
        {
            Ok(a) => a,
            Err(e) => {
                let rid = self
                    .state
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .server_run_id;
                self.ctx.emit(
                    "tp-server-status",
                    json!({ "runId": rid, "running": false, "status": "failed" }),
                );
                return format!("❌ 错误: {e}");
            }
        };
        let mut cmd = new_command(&path);
        cmd.args(&args);
        if let Some(dir) = std::path::Path::new(&path).parent() {
            cmd.current_dir(dir);
        }
        let mut child = match cmd.spawn() {
            Ok(c) => c,
            Err(e) => {
                let rid = self
                    .state
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .server_run_id;
                self.ctx.emit(
                    "tp-server-status",
                    json!({ "runId": rid, "running": false, "status": "failed" }),
                );
                return format!("❌ 无法启动 {version}: {e}");
            }
        };
        let (task_guard, cancel) = self.ctx.tasks().register(
            "throughput-server",
            &format!("{} :{port}", protocol.to_uppercase()),
        );
        let run_id = {
            let mut s = self.state.lock().unwrap_or_else(|e| e.into_inner());
            s.server_run_id += 1;
            s.server_cancel = Some(cancel.clone());
            s.server_run_id
        };
        let bind_note = bind_address
            .as_deref()
            .map(|b| format!(" · 绑定 {b}"))
            .unwrap_or_default();
        let ready_msg = format!(
            "✅ {} 服务端已启动 · 端口 {port} · {}{bind_note} · 等待客户端…",
            if version == "iperf3" {
                "iPerf3"
            } else {
                "iPerf2"
            },
            protocol.to_uppercase()
        );
        let (tx, mut rx) = tokio::sync::oneshot::channel::<Result<String, String>>();
        let module = self.clone();
        let ready_msg_clone = ready_msg.clone();
        let server_start = now_millis();
        tauri::async_runtime::spawn(async move {
            let _task_guard = task_guard;
            let mut tx = Some(tx);
            let mut stdout = child.stdout.take().map(|s| ByteLineReader::new(s, false));
            let mut stderr = child.stderr.take().map(|s| ByteLineReader::new(s, false));
            let mut out_done = stdout.is_none();
            let mut err_done = stderr.is_none();
            let mut ready = false;
            let mut last_err = String::new();
            let mut startup_failed = false;
            let start_deadline = tokio::time::sleep(Duration::from_millis(450));
            tokio::pin!(start_deadline);
            loop {
                if out_done && err_done {
                    break;
                }
                tokio::select! {
                    _ = cancel.cancelled() => {
                        let _ = child.kill().await;
                        break;
                    }
                    _ = &mut start_deadline, if !ready && !startup_failed => {
                        if last_err.is_empty() {
                            ready = true;
                            if let Some(sender) = tx.take() {
                                let _ = sender.send(Ok(ready_msg_clone.clone()));
                            }
                            module.ctx.emit("tp-server-status", json!({ "runId": run_id, "running": true, "status": "running" }));
                        }
                    }
                    line = next_byte_line(&mut stdout), if !out_done => {
                        match line {
                            Ok(Some(text)) => {
                                let parsed = core::parse_iperf_line(&text, &core::IperfContext { interval_sec: 1.0, ..Default::default() });
                                if let Some(msg) = parsed.get("message").and_then(Value::as_str) {
                                    if msg.contains("Server listening") {
                                        let port_text = regex_capture(r"(?i)listening on (?:TCP|UDP)?\s*port\s*(\d+)|listening on (\d+)", msg)
                                            .map(|c| c.iter().find(|s| !s.is_empty()).cloned().unwrap_or_default())
                                            .unwrap_or_else(|| "unknown".to_string());
                                        module.ctx.emit("tp-log", format!("\n{}\n🎯 服务器监听中 | 端口: {port_text}\n{}", "━".repeat(40), "━".repeat(40)));
                                        if !ready && !startup_failed {
                                            ready = true;
                                            if let Some(sender) = tx.take() {
                                                let _ = sender.send(Ok(ready_msg_clone.clone()));
                                            }
                                            module.ctx.emit("tp-server-status", json!({ "runId": run_id, "running": true, "status": "running" }));
                                        }
                                    } else if msg.contains("Accepted connection")
                                        && let Some(caps) = regex_capture(r"from ([0-9.]+), port (\d+)", msg)
                                    {
                                        module.ctx.emit(
                                            "tp-log",
                                            format!("\n📥 客户端已连接\n   来源: {}:{}\n   时间: {}", caps[0], caps[1], now_time()),
                                        );
                                    } else {
                                        module.ctx.emit("tp-log", msg);
                                    }
                                    if parsed.get("isInterval").and_then(Value::as_bool) == Some(true)
                                        && let Some(speed) = parsed.get("speed").and_then(Value::as_f64)
                                    {
                                        module.ctx.emit("tp-data", json!({ "runId": run_id, "speed": format!("{speed:.2}"), "direction": "rx", "isInterval": true }));
                                    }
                                    let jitter = parsed.get("jitterMs").and_then(Value::as_f64);
                                    let loss_pct = parsed.get("lossPct").and_then(Value::as_f64);
                                    if jitter.is_some() || loss_pct.is_some() {
                                        module.ctx.emit(
                                            "tp-metrics",
                                            json!({
                                                "runId": run_id,
                                                "direction": "rx",
                                                "isFinal": parsed.get("isFinalSummary").and_then(Value::as_bool).unwrap_or(false),
                                                "jitterMs": jitter,
                                                "lostPackets": parsed.get("lostPackets").cloned().unwrap_or(Value::Null),
                                                "totalPackets": parsed.get("totalPackets").cloned().unwrap_or(Value::Null),
                                                "lossPct": loss_pct,
                                            }),
                                        );
                                    }
                                }
                            }
                            _ => out_done = true,
                        }
                    }
                    line = next_byte_line(&mut stderr), if !err_done => {
                        match line {
                            Ok(Some(text)) => {
                                if !text.trim().is_empty()
                                    && let Some(msg) = core::format_iperf_error(&text)
                                {
                                    last_err = msg.clone();
                                    module.ctx.emit("tp-log", msg.clone());
                                    if !ready
                                        && regex_is_match(
                                            r"(?i)listener bind failed|bind failed|address already in use|permission denied|cannot assign requested address|unable to start listener|socket\(\) failed|failed:",
                                            &text,
                                        )
                                    {
                                        startup_failed = true;
                                        let _ = child.kill().await;
                                        if let Some(sender) = tx.take() {
                                            let fail = if msg.starts_with('❌') { msg } else { format!("❌ 服务端启动失败: {}", msg.trim_start_matches("⚠️ ")) };
                                            let _ = sender.send(Err(fail));
                                        }
                                        module.ctx.emit("tp-server-status", json!({ "runId": run_id, "running": false, "status": "failed" }));
                                        break;
                                    }
                                }
                            }
                            _ => err_done = true,
                        }
                    }
                }
            }
            let code = child.wait().await.ok().and_then(|s| s.code());
            {
                let mut s = module.state.lock().unwrap_or_else(|e| e.into_inner());
                if s.server_run_id == run_id {
                    s.server_cancel = None;
                }
            }
            if cancel.is_cancelled() {
                return;
            }
            if !ready && !startup_failed {
                let exit_desc = code
                    .map(|c| core::format_native_exit_code(i64::from(c)))
                    .unwrap_or_default();
                let err_text = if !last_err.is_empty() {
                    if last_err.starts_with('❌') {
                        last_err
                    } else {
                        format!("❌ 服务端启动失败: {}", last_err.trim_start_matches("⚠️ "))
                    }
                } else if exit_desc.is_empty() {
                    format!("❌ 服务端启动失败 (退出码: {})", code.unwrap_or(-1))
                } else {
                    format!("❌ 服务端启动失败 ({exit_desc})")
                };
                if let Some(sender) = tx.take() {
                    let _ = sender.send(Err(err_text));
                }
                module.ctx.emit(
                    "tp-server-status",
                    json!({ "runId": run_id, "running": false, "status": "failed" }),
                );
            } else if !startup_failed {
                let duration = ((now_millis() - server_start) as f64 / 1000.0)
                    .max(0.0)
                    .round() as i64;
                let status_str = if code == Some(0) {
                    "✅ 正常关闭".to_string()
                } else {
                    let desc = code
                        .map(|c| core::format_native_exit_code(i64::from(c)))
                        .filter(|s| !s.is_empty())
                        .unwrap_or_else(|| format!("代码: {}", code.unwrap_or(-1)));
                    format!("⚠️ 异常退出 ({desc})")
                };
                module.ctx.emit(
                    "tp-log",
                    format!(
                        "\n{}\n🛑 服务端已停止\n   运行时长: {duration}s  状态: {status_str}  结束: {}\n{}",
                        "━".repeat(40),
                        now_time(),
                        "━".repeat(40)
                    ),
                );
                module.ctx.emit(
                    "tp-server-status",
                    json!({ "runId": run_id, "running": false, "status": if code == Some(0) { "completed" } else { "failed" } }),
                );
            }
        });
        match tokio::time::timeout(Duration::from_millis(700), &mut rx).await {
            Ok(Ok(Ok(msg))) => msg,
            Ok(Ok(Err(msg))) => msg,
            _ => ready_msg,
        }
    }

    /// 清理全部吞吐量任务。
    pub fn cleanup(&self) {
        self.stop_client_with(true, true);
        self.stop_server_with(true);
    }
}

fn format_client_start(config: &Value, title: &str) -> String {
    let ip = config.get("ip").and_then(Value::as_str).unwrap_or("");
    let port = core::json_i64(config.get("port")).unwrap_or(0);
    let protocol = config
        .get("protocol")
        .and_then(Value::as_str)
        .unwrap_or("tcp");
    let duration = core::clamp_int(config.get("duration"), 1, 3600, 5);
    let bandwidth = core::clamp_int(config.get("bandwidth"), 1, 100000, 10);
    let version = config
        .get("version")
        .and_then(Value::as_str)
        .unwrap_or("iperf2");
    let parallel = core::clamp_int(config.get("parallel"), 1, 16, 1);
    let bind_address = config
        .get("bindAddress")
        .and_then(Value::as_str)
        .unwrap_or("");
    let bidir_mode = config
        .get("bidirMode")
        .and_then(Value::as_str)
        .unwrap_or("none");
    let bidir_label = match bidir_mode {
        "dual" => " | 双向并发 (-d)",
        "tradeoff" => " | 双向交替 (-r)",
        _ => "",
    };
    let bind_label = if bind_address.is_empty() {
        String::new()
    } else {
        format!(" | 源地址 {bind_address}")
    };
    let mut proto_line = format!("   协议: {}", protocol.to_uppercase());
    if protocol == "udp" {
        proto_line.push_str(&format!(" | 目标带宽 {bandwidth} Mbps"));
    }
    if parallel > 1 {
        proto_line.push_str(&format!(" | 并行流 {parallel}"));
    }
    proto_line.push_str(bidir_label);
    [
        "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━".to_string(),
        title.to_string(),
        "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━".to_string(),
        format!(
            "   目标: {ip}:{port}{}{bind_label}",
            if version == "iperf3" {
                " (iPerf3)"
            } else {
                " (iPerf2)"
            }
        ),
        proto_line,
        format!("   时长: {duration} 秒 | 开始: {}", now_time()),
    ]
    .join("\n")
}

fn format_client_close(
    code: Option<i32>,
    session: &Session,
    metrics: &Value,
    ok: bool,
    error_msg: Option<&str>,
) -> String {
    let duration = ((now_millis() - session.start_time) as f64 / 1000.0)
        .max(0.0)
        .round() as i64;
    let mut lines = vec![
        "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━".to_string(),
        if ok {
            "📊 测试完成".to_string()
        } else {
            "📊 测试结束".to_string()
        },
    ];
    let has_data = metrics
        .get("hasData")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    if has_data {
        let mut extra = String::new();
        if let Some(j) = session.jitter_ms {
            extra.push_str(&format!("  抖动: {j:.3} ms"));
        }
        if let Some(l) = session.loss_pct {
            extra.push_str(&format!("  丢包: {l:.2}%"));
        }
        let source_tag = if metrics.get("source").and_then(Value::as_str) == Some("summary") {
            "官方汇总"
        } else {
            "周期均值"
        };
        let tx_avg = metrics.get("txAvgMbps").and_then(Value::as_f64);
        let rx_avg = metrics.get("rxAvgMbps").and_then(Value::as_f64);
        if let (Some(tx), Some(rx)) = (tx_avg, rx_avg) {
            lines.push(format!(
                "   总时长: {duration}s  发送(TX): {tx:.2} Mbps (峰值 {:.2})  |  接收(RX): {rx:.2} Mbps (峰值 {:.2}){extra}",
                metrics.get("txPeakMbps").and_then(Value::as_f64).unwrap_or(0.0),
                metrics.get("rxPeakMbps").and_then(Value::as_f64).unwrap_or(0.0),
            ));
            if let Some(sum) = metrics.get("sumAvgMbps").and_then(Value::as_f64) {
                lines.push(format!("   双向合计 ({source_tag}): {sum:.2} Mbps"));
            }
        } else {
            lines.push(format!(
                "   总时长: {duration}s  平均 ({source_tag}): {:.2} Mbps  周期峰值: {:.2} Mbps{extra}",
                metrics.get("avgMbps").and_then(Value::as_f64).unwrap_or(0.0),
                metrics.get("peakMbps").and_then(Value::as_f64).unwrap_or(0.0),
            ));
        }
    } else {
        lines.push(format!("   总时长: {duration}s  无有效速率数据"));
    }
    let status_str = if session.cancelled {
        "🛑 已取消".to_string()
    } else if session.manual_stop {
        "🛑 已手动停止".to_string()
    } else if ok {
        "✅ 正常完成".to_string()
    } else if let Some(e) = error_msg {
        format!("❌ 失败 ({e})")
    } else {
        format!("❌ 失败 (代码: {})", code.unwrap_or(-1))
    };
    lines.push(format!("   状态: {status_str}  结束: {}", now_time()));
    lines.push("━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━".to_string());
    lines.join("\n")
}
