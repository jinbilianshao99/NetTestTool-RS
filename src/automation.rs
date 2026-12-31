//! 自动化测试方案执行引擎：多步骤、多轮次、严格验收口径与独立 runId 隔离。

use std::sync::{Arc, Mutex};

use serde_json::{Value, json};
use tokio_util::sync::CancellationToken;

use crate::core;
use crate::diagnostics::DiagnosticsModule;
use crate::ping::PingModule;
use crate::state::Ctx;
use crate::throughput::ThroughputModule;
use crate::util::{now_iso, now_millis};

#[derive(Clone)]
struct ActiveRun {
    run_id: u64,
    cancel: CancellationToken,
}

#[derive(Default)]
struct AutoState {
    seq: u64,
    active_run_id: u64,
    active: Option<ActiveRun>,
}

/// 自动化模块。
#[derive(Clone)]
pub struct AutomationModule {
    ctx: Ctx,
    ping: PingModule,
    diagnostics: DiagnosticsModule,
    throughput: ThroughputModule,
    state: Arc<Mutex<AutoState>>,
}

impl AutomationModule {
    /// 新建自动化模块。
    pub fn new(
        ctx: Ctx,
        ping: PingModule,
        diagnostics: DiagnosticsModule,
        throughput: ThroughputModule,
    ) -> Self {
        Self {
            ctx,
            ping,
            diagnostics,
            throughput,
            state: Arc::new(Mutex::new(AutoState::default())),
        }
    }

    fn stop_with(&self, emit_ui: bool, reason: &str) {
        let (run, is_current) = {
            let mut s = self.state.lock().unwrap_or_else(|e| e.into_inner());
            let run = s.active.take();
            let is_current = run.as_ref().is_some_and(|r| r.run_id == s.active_run_id);
            (run, is_current)
        };
        if let Some(run) = run {
            run.cancel.cancel();
            if emit_ui && is_current {
                self.ctx.emit(
                    "auto:status",
                    json!({ "runId": run.run_id, "running": false, "status": "cancelled", "message": reason }),
                );
            }
        }
    }

    /// 停止当前自动化运行。
    pub fn stop(&self) {
        self.stop_with(true, "自动化测试已手动取消");
    }

    async fn run_step(&self, step: &Value, token: &CancellationToken) -> Value {
        let step_type = step
            .get("type")
            .and_then(Value::as_str)
            .unwrap_or("ping")
            .to_lowercase();
        let start = now_millis();
        let explicit_name = step
            .get("name")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string);
        let target = step
            .get("target")
            .or_else(|| step.get("url"))
            .and_then(Value::as_str)
            .unwrap_or("")
            .trim()
            .to_string();
        if token.is_cancelled() {
            return json!({
                "type": step_type,
                "name": explicit_name.unwrap_or_else(|| step_type.clone()),
                "target": target,
                "passed": false,
                "cancelled": true,
                "status": "cancelled",
                "verdict": "CANCELLED",
                "durationMs": 0,
                "summary": "已取消",
            });
        }
        match step_type.as_str() {
            "ping" => {
                let step_name = explicit_name.unwrap_or_else(|| {
                    format!(
                        "Ping {}",
                        if target.is_empty() {
                            "未知目标"
                        } else {
                            &target
                        }
                    )
                });
                if !core::is_valid_target(&target) {
                    return json!({
                        "type": "ping", "name": step_name,
                        "target": target, "passed": false, "status": "failed", "verdict": "FAIL",
                        "durationMs": 0, "summary": format!("目标地址非法: \"{}\"", if target.is_empty() { "(空)" } else { &target }),
                    });
                }
                let count = core::clamp_int(step.get("count"), 1, 20, 4);
                let max_avg_ms = core::json_number(step.get("maxAvgMs"))
                    .filter(|v| *v > 0.0)
                    .unwrap_or(200.0);
                let max_loss_pct = core::json_number(step.get("maxLossPct")).unwrap_or(0.0);
                let mut ok_count = 0i64;
                let mut sum_ms = 0.0f64;
                for _ in 0..count {
                    if token.is_cancelled() {
                        break;
                    }
                    let res = self.ping.probe_once(&target, 32, 2500, Some(token)).await;
                    if token.is_cancelled()
                        || res.get("status").and_then(Value::as_str) == Some("cancelled")
                    {
                        break;
                    }
                    if res.get("ok").and_then(Value::as_bool) == Some(true)
                        && let Some(rtt) = res.get("rtt").and_then(Value::as_f64)
                    {
                        ok_count += 1;
                        sum_ms += rtt;
                    }
                }
                if token.is_cancelled() {
                    return json!({
                        "type": "ping", "name": step_name,
                        "target": target, "passed": false, "cancelled": true, "status": "cancelled",
                        "verdict": "CANCELLED", "durationMs": now_millis() - start, "summary": "步骤已取消",
                    });
                }
                let loss_pct =
                    (((count - ok_count) as f64 / count as f64) * 100.0 * 10.0).round() / 10.0;
                let avg_ms = if ok_count > 0 {
                    Some((sum_ms / ok_count as f64 * 10.0).round() / 10.0)
                } else {
                    None
                };
                let passed = ok_count > 0
                    && loss_pct <= max_loss_pct
                    && avg_ms.is_some_and(|a| a <= max_avg_ms);
                let summary = if let Some(avg) = avg_ms {
                    format!("平均 {avg} ms (≤{max_avg_ms}) · 丢包 {loss_pct}% (≤{max_loss_pct}%)")
                } else {
                    "全部超时 (丢包 100%)".to_string()
                };
                json!({
                    "type": "ping", "name": step_name,
                    "target": target, "passed": passed,
                    "status": if passed { "completed" } else { "failed" },
                    "verdict": if passed { "PASS" } else { "FAIL" },
                    "durationMs": now_millis() - start, "summary": summary,
                })
            }
            "port" => {
                let port = core::clamp_int(step.get("port"), 1, 65535, 80);
                let timeout_ms = core::clamp_int(step.get("timeoutMs"), 100, 10000, 1500) as u64;
                let expect_open = step
                    .get("expectOpen")
                    .and_then(Value::as_bool)
                    .unwrap_or(true);
                let step_name = explicit_name.unwrap_or_else(|| {
                    format!(
                        "端口 {}:{port}",
                        if target.is_empty() {
                            "未知目标"
                        } else {
                            &target
                        }
                    )
                });
                if !core::is_valid_target(&target) {
                    return json!({
                        "type": "port", "name": step_name,
                        "target": format!("{target}:{port}"), "passed": false, "status": "failed",
                        "verdict": "FAIL", "actualStatus": "invalid_target", "durationMs": 0,
                        "summary": format!("目标地址非法: \"{}\" · 期望: {}", if target.is_empty() { "(空)" } else { &target }, if expect_open { "开放" } else { "关闭" }),
                    });
                }
                let res = self
                    .diagnostics
                    .probe_tcp_port_once(&target, port, timeout_ms, Some(token))
                    .await;
                if token.is_cancelled()
                    || res.get("status").and_then(Value::as_str) == Some("cancelled")
                {
                    return json!({
                        "type": "port", "name": step_name,
                        "target": format!("{target}:{port}"), "passed": false, "cancelled": true,
                        "status": "cancelled", "verdict": "CANCELLED", "durationMs": now_millis() - start, "summary": "步骤已取消",
                    });
                }
                let actual = res
                    .get("status")
                    .and_then(Value::as_str)
                    .unwrap_or("unknown")
                    .to_string();
                let (passed, step_status, verdict, reason_note) = if expect_open {
                    let p = actual == "open";
                    (
                        p,
                        if p { "completed" } else { "failed" },
                        if p { "PASS" } else { "FAIL" },
                        "",
                    )
                } else if actual == "closed" {
                    (true, "completed", "PASS", "")
                } else if actual == "open" {
                    (false, "failed", "FAIL", "")
                } else if actual == "invalid_target" {
                    (false, "failed", "FAIL", "（目标地址非法）")
                } else {
                    (
                        false,
                        "unknown",
                        "UNKNOWN",
                        "（非 ECONNREFUSED，无法确认端口真实关闭）",
                    )
                };
                let latency = res.get("latencyMs").and_then(Value::as_f64);
                let latency_text = latency.map(|l| format!(" ({l} ms)")).unwrap_or_default();
                json!({
                    "type": "port", "name": step_name,
                    "target": format!("{target}:{port}"), "passed": passed, "status": step_status,
                    "verdict": verdict, "actualStatus": actual,
                    "durationMs": now_millis() - start,
                    "summary": format!("实际: {actual}{latency_text}{reason_note} · 期望: {}", if expect_open { "开放" } else { "关闭" }),
                })
            }
            "dns" => {
                let record_type = step
                    .get("recordType")
                    .and_then(Value::as_str)
                    .unwrap_or("A")
                    .to_string();
                let server = step
                    .get("server")
                    .and_then(Value::as_str)
                    .unwrap_or("system")
                    .to_string();
                let step_name = explicit_name.unwrap_or_else(|| format!("DNS {target}"));
                let dns_cfg = json!({ "host": target, "type": record_type, "server": server });
                let res = self.diagnostics.dns_lookup(&dns_cfg, Some(token)).await;
                if token.is_cancelled()
                    || res.get("cancelled").and_then(Value::as_bool) == Some(true)
                {
                    return json!({
                        "type": "dns", "name": step_name,
                        "target": format!("{target} ({record_type})"), "passed": false, "cancelled": true,
                        "status": "cancelled", "verdict": "CANCELLED", "durationMs": now_millis() - start, "summary": "步骤已取消",
                    });
                }
                let records = res
                    .get("records")
                    .and_then(Value::as_array)
                    .cloned()
                    .unwrap_or_default();
                let ok =
                    res.get("ok").and_then(Value::as_bool).unwrap_or(false) && !records.is_empty();
                let summary = if ok {
                    format!(
                        "解析到 {} 条 ({}) · {} ms",
                        records.len(),
                        records
                            .first()
                            .and_then(|r| r.get("value"))
                            .and_then(Value::as_str)
                            .unwrap_or(""),
                        res.get("durationMs").and_then(Value::as_f64).unwrap_or(0.0)
                    )
                } else {
                    format!(
                        "解析失败: {}",
                        res.get("error").and_then(Value::as_str).unwrap_or("无记录")
                    )
                };
                json!({
                    "type": "dns", "name": step_name,
                    "target": format!("{target} ({record_type})"), "passed": ok,
                    "status": if ok { "completed" } else { "failed" },
                    "verdict": if ok { "PASS" } else { "FAIL" },
                    "durationMs": now_millis() - start, "summary": summary,
                })
            }
            "http" => {
                let url = target.clone();
                let step_name = explicit_name.unwrap_or_else(|| format!("HTTP {url}"));
                let expect_status = core::clamp_int(step.get("expectStatus"), 100, 599, 200);
                let max_total_ms = core::json_number(step.get("maxTotalMs"))
                    .filter(|v| *v > 0.0)
                    .unwrap_or(3000.0);
                let method = step
                    .get("method")
                    .and_then(Value::as_str)
                    .unwrap_or("GET")
                    .to_string();
                let ignore_cert = step
                    .get("ignoreCert")
                    .and_then(Value::as_bool)
                    .unwrap_or(false);
                let mut http_cfg = json!({ "url": url, "method": method, "followRedirects": true, "ignoreCert": ignore_cert });
                if let Some(t) = step.get("timeoutMs").or_else(|| step.get("timeout")) {
                    http_cfg["timeout"] = t.clone();
                }
                let res = self.diagnostics.http_check(&http_cfg, Some(token)).await;
                if token.is_cancelled()
                    || res.get("cancelled").and_then(Value::as_bool) == Some(true)
                {
                    return json!({
                        "type": "http", "name": step_name,
                        "target": url, "passed": false, "cancelled": true, "status": "cancelled",
                        "verdict": "CANCELLED", "durationMs": now_millis() - start, "summary": "步骤已取消",
                    });
                }
                let status_code = res.get("statusCode").and_then(Value::as_i64).unwrap_or(0);
                let total_ms = res
                    .get("timings")
                    .and_then(|t| t.get("totalMs"))
                    .and_then(Value::as_f64)
                    .unwrap_or(0.0);
                let ok = res.get("ok").and_then(Value::as_bool).unwrap_or(false);
                let passed = ok && status_code == expect_status && total_ms <= max_total_ms;
                let summary = if ok {
                    format!(
                        "HTTP {status_code} (期望 {expect_status}) · {total_ms} ms (≤{max_total_ms} ms)"
                    )
                } else {
                    format!(
                        "请求失败: {}",
                        res.get("error")
                            .and_then(Value::as_str)
                            .unwrap_or("未知错误")
                    )
                };
                json!({
                    "type": "http", "name": step_name,
                    "target": url, "passed": passed,
                    "status": if passed { "completed" } else { "failed" },
                    "verdict": if passed { "PASS" } else { "FAIL" },
                    "durationMs": now_millis() - start, "summary": summary,
                })
            }
            "iperf" => {
                let port = core::clamp_int(step.get("port"), 1, 65535, 5201);
                let duration = core::clamp_int(step.get("duration"), 1, 60, 3);
                let min_mbps = core::json_number(step.get("minMbps"))
                    .filter(|v| *v > 0.0)
                    .unwrap_or(10.0);
                let protocol = if step.get("protocol").and_then(Value::as_str) == Some("udp") {
                    "udp"
                } else {
                    "tcp"
                };
                let step_name = explicit_name.unwrap_or_else(|| {
                    format!(
                        "iPerf {}:{port}",
                        if target.is_empty() {
                            "未知目标"
                        } else {
                            &target
                        }
                    )
                });
                if !core::is_valid_target(&target) {
                    return json!({
                        "type": "iperf", "name": step_name,
                        "target": format!("{target}:{port} ({})", protocol.to_uppercase()), "passed": false,
                        "status": "failed", "verdict": "FAIL", "durationMs": 0,
                        "summary": format!("目标地址非法: \"{}\"", if target.is_empty() { "(空)" } else { &target }),
                    });
                }
                let cfg = json!({
                    "ip": target, "port": port, "protocol": protocol, "duration": duration,
                    "bandwidth": step.get("bandwidth").cloned().unwrap_or(json!(100)),
                    "parallel": step.get("parallel").cloned().unwrap_or(json!(1)),
                    "bidirMode": step.get("bidirMode").cloned().unwrap_or(json!("none")),
                    "listenPort": step.get("listenPort").cloned().unwrap_or(Value::Null),
                    "version": "iperf2",
                });
                let res = self
                    .throughput
                    .run_client_once_bg(&cfg, token.clone())
                    .await;
                if token.is_cancelled()
                    || res.get("cancelled").and_then(Value::as_bool) == Some(true)
                    || res.get("manualStop").and_then(Value::as_bool) == Some(true)
                {
                    return json!({
                        "type": "iperf", "name": step_name,
                        "target": format!("{target}:{port} ({})", protocol.to_uppercase()), "passed": false,
                        "cancelled": true, "status": "cancelled", "verdict": "CANCELLED",
                        "durationMs": now_millis() - start, "summary": "步骤已取消",
                    });
                }
                let ok = res.get("ok").and_then(Value::as_bool).unwrap_or(false);
                let avg = res.get("avgMbps").and_then(Value::as_f64).unwrap_or(0.0);
                let passed = ok && avg >= min_mbps;
                let summary = if ok {
                    format!(
                        "平均 {avg} Mbps (≥{min_mbps} Mbps) · 峰值 {} Mbps",
                        res.get("peakMbps").and_then(Value::as_f64).unwrap_or(0.0)
                    )
                } else {
                    format!(
                        "测速失败: {}",
                        res.get("error")
                            .and_then(Value::as_str)
                            .unwrap_or("无有效速率")
                    )
                };
                json!({
                    "type": "iperf", "name": step_name,
                    "target": format!("{target}:{port} ({})", protocol.to_uppercase()), "passed": passed,
                    "status": if passed { "completed" } else { "failed" },
                    "verdict": if passed { "PASS" } else { "FAIL" },
                    "durationMs": now_millis() - start, "summary": summary,
                })
            }
            _ => json!({
                "type": step_type,
                "name": explicit_name.unwrap_or_else(|| step_type.clone()),
                "target": target,
                "passed": false,
                "status": "failed",
                "verdict": "FAIL",
                "durationMs": 0,
                "summary": format!("不支持的步骤类型: {step_type}"),
            }),
        }
    }

    /// 执行自动化方案。
    pub async fn run_suite(&self, suite: &Value) -> Value {
        let steps = suite
            .get("steps")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default();
        if steps.is_empty() {
            return json!({ "ok": false, "status": "failed", "error": "测试方案至少需要包含 1 个步骤" });
        }
        let repeat = core::clamp_int(suite.get("repeat"), 1, 20, 1);
        let planned_total = steps.len() as i64 * repeat;
        let suite_name = suite
            .get("name")
            .and_then(Value::as_str)
            .filter(|s| !s.trim().is_empty())
            .unwrap_or("测试方案")
            .to_string();
        let (task_guard, cancel) = self.ctx.tasks().register("automation", &suite_name);
        let run_id = {
            let mut s = self.state.lock().unwrap_or_else(|e| e.into_inner());
            if s.active.is_some() {
                drop(s);
                drop(task_guard);
                return json!({ "ok": false, "status": "failed", "error": "当前已有自动化测试正在运行" });
            }
            s.seq += 1;
            let rid = s.seq;
            s.active_run_id = rid;
            s.active = Some(ActiveRun {
                run_id: rid,
                cancel: cancel.clone(),
            });
            rid
        };
        let _task_guard = task_guard;

        // 仅按 active_run_id 隔离：取消后仍允许回传本轮终态报告，但一旦启动新方案则彻底屏蔽旧事件
        let emit_if_current = |channel: &str, mut payload: Value| {
            let is_current = self
                .state
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .active_run_id
                == run_id;
            if is_current {
                payload["runId"] = json!(run_id);
                self.ctx.emit(channel, payload);
            }
        };

        emit_if_current(
            "auto:status",
            json!({
                "running": true, "status": "running", "percent": 0,
                "message": format!("开始执行「{suite_name}」（共 {repeat} 轮 × {} 步）", steps.len()),
            }),
        );
        let mut results: Vec<Value> = Vec::new();
        let mut completed = 0i64;
        let started_at = now_millis();
        'outer: for round in 1..=repeat {
            if cancel.is_cancelled() {
                break;
            }
            for (idx, step) in steps.iter().enumerate() {
                if cancel.is_cancelled() {
                    break 'outer;
                }
                emit_if_current(
                    "auto:status",
                    json!({
                        "running": true, "status": "running",
                        "percent": ((completed as f64 / planned_total as f64) * 100.0).round() as i64,
                        "message": format!(
                            "第 {round}/{repeat} 轮 · 执行步骤 {}/{}: {}",
                            idx + 1,
                            steps.len(),
                            step.get("name").and_then(Value::as_str).or_else(|| step.get("type").and_then(Value::as_str)).unwrap_or("step")
                        ),
                    }),
                );
                let mut res = self.run_step(step, &cancel).await;
                res["round"] = json!(round);
                res["runId"] = json!(run_id);
                if cancel.is_cancelled()
                    || res.get("cancelled").and_then(Value::as_bool) == Some(true)
                {
                    res["passed"] = json!(false);
                    res["cancelled"] = json!(true);
                    res["status"] = json!("cancelled");
                    res["verdict"] = json!("CANCELLED");
                    results.push(res.clone());
                    emit_if_current("auto:step-result", res);
                    break 'outer;
                }
                results.push(res.clone());
                completed += 1;
                emit_if_current("auto:step-result", res);
            }
        }
        let was_cancelled = cancel.is_cancelled();
        let passed_count = results
            .iter()
            .filter(|s| {
                s.get("passed").and_then(Value::as_bool) == Some(true)
                    && s.get("cancelled").and_then(Value::as_bool) != Some(true)
            })
            .count() as i64;
        let executed_count = results.len() as i64;
        let overall_passed = !was_cancelled
            && planned_total > 0
            && completed == planned_total
            && passed_count == planned_total;
        let final_status = if was_cancelled {
            "cancelled"
        } else if overall_passed {
            "completed"
        } else {
            "failed"
        };
        let verdict = if was_cancelled {
            "CANCELLED"
        } else if overall_passed {
            "PASS"
        } else {
            "FAIL"
        };
        let duration_sec = ((now_millis() - started_at) as f64 / 1000.0 * 100.0).round() / 100.0;
        let title = if was_cancelled {
            format!("{suite_name} (已取消 {completed}/{planned_total})")
        } else {
            format!("{suite_name} ({passed_count}/{planned_total} 通过)")
        };
        let summary = if was_cancelled {
            format!("已取消 · 完成 {completed}/{planned_total} 步 · 耗时 {duration_sec}s")
        } else {
            format!("{passed_count}/{planned_total} 项通过 · 耗时 {duration_sec}s")
        };
        let report = json!({
            "runId": run_id, "category": "自动化验收", "title": title,
            "timestamp": now_iso(), "passed": overall_passed, "cancelled": was_cancelled,
            "status": final_status, "verdict": verdict,
            "plannedTotal": planned_total, "executedTotal": executed_count, "completedTotal": completed,
            "summary": summary,
            "params": {
                "方案名称": suite.get("name").and_then(Value::as_str).unwrap_or("未命名"),
                "重复轮数": repeat,
                "计划步骤数": planned_total,
            },
            "metrics": {
                "通过项": format!("{passed_count} / {planned_total}"),
                "完成进度": format!("{completed} / {planned_total}"),
                "通过率": if planned_total > 0 { format!("{:.1}%", (passed_count as f64 / planned_total as f64) * 100.0) } else { "0%".to_string() },
                "总耗时": format!("{duration_sec} s"),
                "最终结论": verdict,
            },
            "steps": results,
        });
        let (saved, storage_error) = match self.ctx.storage().append_test_history(&report) {
            Ok(saved) => (saved, None),
            Err(e) => (report, Some(e)),
        };
        emit_if_current(
            "auto:status",
            json!({
                "running": false, "status": final_status,
                "percent": if was_cancelled { ((completed as f64 / planned_total as f64) * 100.0).round() as i64 } else { 100 },
                "report": saved, "storageError": storage_error,
                "message": if was_cancelled {
                    format!("已取消 · 已完成 {completed}/{planned_total} 步")
                } else {
                    format!("执行完成 · {passed_count}/{planned_total} 通过 ({})", if overall_passed { "验收通过" } else { "存在未通过项" })
                },
            }),
        );
        {
            let mut s = self.state.lock().unwrap_or_else(|e| e.into_inner());
            if s.active.as_ref().is_some_and(|a| a.run_id == run_id) {
                s.active = None;
            }
        }
        json!({
            "ok": !was_cancelled, "cancelled": was_cancelled, "status": final_status,
            "runId": run_id, "report": saved, "storageError": storage_error,
        })
    }

    /// 清理。
    pub fn cleanup(&self) {
        self.stop_with(false, "自动化测试已取消");
    }
}
