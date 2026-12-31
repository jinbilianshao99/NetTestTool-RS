//! Tauri 命令层：把前端 `window.api` 调用映射到各功能模块。

use serde_json::{Value, json};
use tauri::{AppHandle, Manager, State};
use tauri_plugin_dialog::DialogExt;
use tauri_plugin_opener::OpenerExt;

use crate::core;
use crate::state::AppState;
use crate::transfer::expand_paths_to_files;

type CmdResult<T> = Result<T, String>;

fn err_value(e: String) -> Value {
    json!({ "ok": false, "error": e })
}

// ==================== 应用级 ====================

#[tauri::command]
pub fn app_version(app: AppHandle) -> String {
    app.package_info().version.to_string()
}

#[tauri::command]
pub async fn app_env_health(state: State<'_, AppState>) -> CmdResult<Value> {
    Ok(state.ctx.runtime().environment_health().await)
}

#[tauri::command]
pub fn app_stop_all(state: State<'_, AppState>) -> Value {
    state.ctx.tasks().cancel_all();
    state.ping.cleanup();
    state.scan.cleanup();
    state.system.cleanup();
    state.throughput.cleanup();
    state.transfer.cleanup();
    state.diagnostics.cleanup();
    state.socket.cleanup();
    state.automation.cleanup();
    json!({ "ok": true })
}

#[tauri::command]
pub fn app_devtools(app: AppHandle) {
    if let Some(window) = app.get_webview_window("main") {
        window.open_devtools();
    }
}

// ==================== 系统信息 ====================

#[tauri::command]
pub async fn net_interfaces(state: State<'_, AppState>) -> CmdResult<Value> {
    Ok(json!(state.system.get_interfaces().await))
}

#[tauri::command]
pub async fn net_host_info(state: State<'_, AppState>) -> CmdResult<Value> {
    Ok(state.system.get_host_info().await)
}

#[tauri::command]
pub async fn net_routes(state: State<'_, AppState>) -> CmdResult<Value> {
    Ok(state.system.get_routing_table().await)
}

#[tauri::command]
pub async fn net_nic_sample(state: State<'_, AppState>) -> CmdResult<Value> {
    Ok(state.system.sample_nic_traffic().await)
}

#[tauri::command]
pub fn net_nic_start(state: State<'_, AppState>, interval_ms: Option<Value>) -> Value {
    state.system.start_nic_monitor(interval_ms.as_ref())
}

#[tauri::command]
pub fn net_nic_stop(state: State<'_, AppState>) -> Value {
    state.system.stop_nic_monitor()
}

#[tauri::command]
pub async fn net_listening_ports(state: State<'_, AppState>) -> CmdResult<Value> {
    Ok(json!(state.system.get_listening_ports().await))
}

#[tauri::command]
pub async fn net_public_ip(state: State<'_, AppState>) -> CmdResult<Value> {
    Ok(state.system.get_public_ip().await)
}

#[tauri::command]
pub async fn net_arp(state: State<'_, AppState>) -> CmdResult<String> {
    Ok(state.arp.get_table().await)
}

#[tauri::command]
pub async fn net_arp_entries(state: State<'_, AppState>) -> CmdResult<Value> {
    Ok(json!(state.arp.get_entries().await))
}

#[tauri::command]
pub fn net_scan_preview(config: Option<Value>) -> Value {
    let ip = config
        .as_ref()
        .and_then(|c| c.get("ip"))
        .and_then(Value::as_str)
        .unwrap_or("");
    let netmask = config
        .as_ref()
        .and_then(|c| c.get("netmask"))
        .and_then(Value::as_str);
    match core::describe_scan_range(ip, netmask) {
        Ok(range) => {
            let mut data = range.to_json(ip);
            if let Some(obj) = data.as_object_mut() {
                obj.remove("ips");
            }
            json!({ "ok": true, "data": data })
        }
        Err(e) => json!({ "ok": false, "error": e }),
    }
}

// ==================== Ping ====================

#[tauri::command]
pub fn ping_start(state: State<'_, AppState>, config: Option<Value>) {
    state.ping.start(&config.unwrap_or_else(|| json!({})));
}

#[tauri::command]
pub fn ping_stop(state: State<'_, AppState>) {
    state.ping.stop();
}

#[tauri::command]
pub fn ping_multi_start(state: State<'_, AppState>, config: Option<Value>) {
    state.ping.start_multi(&config.unwrap_or_else(|| json!({})));
}

#[tauri::command]
pub fn ping_multi_stop(state: State<'_, AppState>) {
    state.ping.stop_multi();
}

#[tauri::command]
pub fn stability_start(state: State<'_, AppState>, config: Option<Value>) {
    state
        .ping
        .start_stability(&config.unwrap_or_else(|| json!({})));
}

#[tauri::command]
pub fn stability_stop(state: State<'_, AppState>) {
    state.ping.stop_stability();
}

// ==================== 扫描 ====================

#[tauri::command]
pub fn scan_start(state: State<'_, AppState>, config: Option<Value>) {
    state.scan.start(&config.unwrap_or_else(|| json!({})));
}

#[tauri::command]
pub fn scan_stop(state: State<'_, AppState>) {
    state.scan.stop();
}

// ==================== 吞吐量 ====================

#[tauri::command]
pub async fn tp_diag(state: State<'_, AppState>) -> CmdResult<Value> {
    Ok(state.throughput.get_diagnostics().await)
}

#[tauri::command]
pub async fn tp_server_start(
    state: State<'_, AppState>,
    config: Option<Value>,
) -> CmdResult<String> {
    Ok(state
        .throughput
        .start_server(&config.unwrap_or_else(|| json!({})))
        .await)
}

#[tauri::command]
pub fn tp_server_stop(state: State<'_, AppState>) {
    state.throughput.stop_server();
}

#[tauri::command]
pub fn tp_client_start(state: State<'_, AppState>, config: Option<Value>) {
    state
        .throughput
        .start_client(&config.unwrap_or_else(|| json!({})));
}

#[tauri::command]
pub fn tp_ladder_start(state: State<'_, AppState>, config: Option<Value>) {
    state
        .throughput
        .start_rate_ladder(&config.unwrap_or_else(|| json!({})));
}

#[tauri::command]
pub fn tp_compare_start(state: State<'_, AppState>, config: Option<Value>) {
    state
        .throughput
        .start_compare(&config.unwrap_or_else(|| json!({})));
}

#[tauri::command]
pub fn tp_stop(state: State<'_, AppState>) {
    state.throughput.stop_client(false);
}

// ==================== 文件传输 ====================

#[tauri::command]
pub async fn file_select_save_path(app: AppHandle) -> CmdResult<Option<String>> {
    let path =
        tauri::async_runtime::spawn_blocking(move || app.dialog().file().blocking_pick_folder())
            .await
            .map_err(|e| e.to_string())?;
    Ok(path
        .and_then(|p| p.into_path().ok())
        .map(|p| p.to_string_lossy().to_string()))
}

#[tauri::command]
pub async fn file_select_send_file(app: AppHandle) -> CmdResult<Option<Value>> {
    let path =
        tauri::async_runtime::spawn_blocking(move || app.dialog().file().blocking_pick_file())
            .await
            .map_err(|e| e.to_string())?;
    let Some(path) = path.and_then(|p| p.into_path().ok()) else {
        return Ok(None);
    };
    let list = expand_paths_to_files(&json!([path.to_string_lossy()]), 200);
    Ok(list.into_iter().next())
}

#[tauri::command]
pub async fn file_select_send_files(app: AppHandle) -> CmdResult<Value> {
    let paths =
        tauri::async_runtime::spawn_blocking(move || app.dialog().file().blocking_pick_files())
            .await
            .map_err(|e| e.to_string())?;
    let raw: Vec<String> = paths
        .unwrap_or_default()
        .into_iter()
        .filter_map(|p| p.into_path().ok())
        .map(|p| p.to_string_lossy().to_string())
        .collect();
    Ok(json!(expand_paths_to_files(&json!(raw), 200)))
}

#[tauri::command]
pub async fn file_select_send_folder(app: AppHandle) -> CmdResult<Value> {
    let paths =
        tauri::async_runtime::spawn_blocking(move || app.dialog().file().blocking_pick_folders())
            .await
            .map_err(|e| e.to_string())?;
    let raw: Vec<String> = paths
        .unwrap_or_default()
        .into_iter()
        .filter_map(|p| p.into_path().ok())
        .map(|p| p.to_string_lossy().to_string())
        .collect();
    Ok(json!(expand_paths_to_files(&json!(raw), 200)))
}

#[tauri::command]
pub fn file_expand_paths(paths: Option<Value>) -> CmdResult<Value> {
    let raw = paths.unwrap_or_else(|| json!([]));
    Ok(json!(expand_paths_to_files(&raw, 200)))
}

#[tauri::command]
pub fn file_confirm_receive(state: State<'_, AppState>, config: Option<Value>) -> Value {
    let config = config.unwrap_or_else(|| json!({}));
    let req_id = config.get("reqId").and_then(Value::as_str).unwrap_or("");
    let accept = config
        .get("accept")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let policy = config.get("policy").and_then(Value::as_str);
    state.transfer.confirm_receive(req_id, accept, policy)
}

#[tauri::command]
pub async fn file_open_folder(app: AppHandle, target_path: Option<String>) -> Value {
    let Some(target) = target_path.filter(|p| !p.trim().is_empty()) else {
        return json!({ "ok": false, "error": "路径为空" });
    };
    let resolved = std::path::Path::new(&target);
    match std::fs::metadata(resolved) {
        Ok(meta) if meta.is_dir() => match app
            .opener()
            .open_path(resolved.to_string_lossy().to_string(), None::<&str>)
        {
            Ok(()) => json!({ "ok": true }),
            Err(e) => json!({ "ok": false, "error": e.to_string() }),
        },
        Ok(_) => match app.opener().reveal_item_in_dir(resolved) {
            Ok(()) => json!({ "ok": true }),
            Err(e) => json!({ "ok": false, "error": e.to_string() }),
        },
        Err(e) => json!({ "ok": false, "error": format!("路径不存在或不可访问: {e}") }),
    }
}

#[tauri::command]
pub async fn file_start_server(
    state: State<'_, AppState>,
    config: Option<Value>,
) -> CmdResult<String> {
    Ok(state
        .transfer
        .start_server(&config.unwrap_or_else(|| json!({})))
        .await)
}

#[tauri::command]
pub fn file_stop_server(state: State<'_, AppState>) {
    state.transfer.stop_server();
}

#[tauri::command]
pub fn file_send(state: State<'_, AppState>, config: Option<Value>) {
    state.transfer.send(&config.unwrap_or_else(|| json!({})));
}

#[tauri::command]
pub fn file_cancel_transfer(state: State<'_, AppState>, transfer_id: Option<String>) {
    state
        .transfer
        .cancel_transfer(transfer_id.as_deref().unwrap_or(""));
}

// ==================== Socket 调试 ====================

#[tauri::command]
pub async fn sock_start(state: State<'_, AppState>, config: Option<Value>) -> CmdResult<Value> {
    Ok(state
        .socket
        .start(&config.unwrap_or_else(|| json!({})))
        .await)
}

#[tauri::command]
pub fn sock_stop(state: State<'_, AppState>) -> Value {
    state.socket.stop();
    json!({ "ok": true })
}

#[tauri::command]
pub async fn sock_send(state: State<'_, AppState>, config: Option<Value>) -> CmdResult<Value> {
    Ok(state
        .socket
        .send(&config.unwrap_or_else(|| json!({})))
        .await)
}

#[tauri::command]
pub fn sock_kick(state: State<'_, AppState>, client_id: Option<String>) -> Value {
    state.socket.kick_client(client_id.as_deref().unwrap_or(""))
}

#[tauri::command]
pub fn sock_reset_stats(state: State<'_, AppState>) {
    state.socket.reset_stats();
}

// ==================== 诊断工具箱 ====================

#[tauri::command]
pub fn diag_port_start(state: State<'_, AppState>, config: Option<Value>) {
    state
        .diagnostics
        .start_port_scan(&config.unwrap_or_else(|| json!({})));
}

#[tauri::command]
pub fn diag_port_stop(state: State<'_, AppState>) {
    state.diagnostics.stop_port_scan();
}

#[tauri::command]
pub async fn diag_dns_lookup(
    state: State<'_, AppState>,
    config: Option<Value>,
) -> CmdResult<Value> {
    Ok(state
        .diagnostics
        .dns_lookup(&config.unwrap_or_else(|| json!({})), None)
        .await)
}

#[tauri::command]
pub async fn diag_trace_start(state: State<'_, AppState>, config: Option<Value>) -> CmdResult<()> {
    state
        .diagnostics
        .start_traceroute(&config.unwrap_or_else(|| json!({})))
        .await;
    Ok(())
}

#[tauri::command]
pub fn diag_trace_stop(state: State<'_, AppState>) {
    state.diagnostics.stop_traceroute();
}

#[tauri::command]
pub async fn diag_layered(state: State<'_, AppState>, config: Option<Value>) -> CmdResult<Value> {
    Ok(state
        .diagnostics
        .run_layered_diagnosis(&config.unwrap_or_else(|| json!({})), None)
        .await)
}

#[tauri::command]
pub async fn diag_http_check(
    state: State<'_, AppState>,
    config: Option<Value>,
) -> CmdResult<Value> {
    Ok(state
        .diagnostics
        .http_check(&config.unwrap_or_else(|| json!({})), None)
        .await)
}

#[tauri::command]
pub async fn diag_wol(state: State<'_, AppState>, config: Option<Value>) -> CmdResult<Value> {
    Ok(state
        .diagnostics
        .send_wol(&config.unwrap_or_else(|| json!({})))
        .await)
}

#[tauri::command]
pub fn diag_subnet_calc(config: Option<Value>) -> Value {
    let config = config.unwrap_or_else(|| json!({}));
    let input = config.get("input").and_then(Value::as_str).unwrap_or("");
    let mask = config.get("mask").and_then(Value::as_str);
    match core::calculate_subnet(input, mask) {
        Ok(data) => json!({ "ok": true, "data": data }),
        Err(e) => err_value(e),
    }
}

#[tauri::command]
pub fn tool_convert_format(config: Option<Value>) -> Value {
    let config = config.unwrap_or_else(|| json!({}));
    let input = config.get("input").and_then(Value::as_str).unwrap_or("");
    let from = config.get("from").and_then(Value::as_str).unwrap_or("utf8");
    let to = config.get("to").and_then(Value::as_str).unwrap_or("hex");
    match core::convert_data_format(input, from, to) {
        Ok(v) => v,
        Err(e) => err_value(e),
    }
}

#[tauri::command]
pub fn tool_endian_swap(config: Option<Value>) -> Value {
    let config = config.unwrap_or_else(|| json!({}));
    let input = config.get("input").and_then(Value::as_str).unwrap_or("");
    let word_size = config.get("wordSize").and_then(Value::as_i64).unwrap_or(2);
    match core::swap_endian(input, word_size) {
        Ok(swapped) => {
            let decoded = core::decode_binary_numbers(input).unwrap_or(Value::Null);
            json!({ "ok": true, "swapped": swapped, "decoded": decoded })
        }
        Err(e) => err_value(e),
    }
}

#[tauri::command]
pub fn tool_checksum(config: Option<Value>) -> Value {
    let config = config.unwrap_or_else(|| json!({}));
    let input = config.get("input").and_then(Value::as_str).unwrap_or("");
    let encoding = config
        .get("encoding")
        .and_then(Value::as_str)
        .unwrap_or("hex");
    match core::compute_checksums(input, encoding) {
        Ok(data) => json!({ "ok": true, "data": data }),
        Err(e) => err_value(e),
    }
}

#[tauri::command]
pub fn tool_packet_analyze(config: Option<Value>) -> Value {
    match core::analyze_packet_bundle(&config.unwrap_or_else(|| json!({}))) {
        Ok(v) => v,
        Err(e) => err_value(e),
    }
}

#[tauri::command]
pub fn tool_html_report(record: Option<Value>) -> Value {
    let record = record.unwrap_or_else(|| json!({}));
    json!({ "ok": true, "html": core::generate_html_report(&record) })
}

// ==================== 本地存储 ====================

#[tauri::command]
pub fn store_devices_list(state: State<'_, AppState>) -> CmdResult<Value> {
    state.ctx.storage().list_devices()
}

#[tauri::command]
pub fn store_devices_save(state: State<'_, AppState>, device: Option<Value>) -> CmdResult<Value> {
    state
        .ctx
        .storage()
        .save_device(&device.unwrap_or_else(|| json!({})))
}

#[tauri::command]
pub fn store_devices_delete(state: State<'_, AppState>, id: Option<String>) -> CmdResult<Value> {
    state
        .ctx
        .storage()
        .delete_device(id.as_deref().unwrap_or(""))
}

#[tauri::command]
pub fn store_transfer_history_list(state: State<'_, AppState>) -> CmdResult<Value> {
    state.ctx.storage().list_transfer_history()
}

#[tauri::command]
pub fn store_transfer_history_clear(state: State<'_, AppState>) -> CmdResult<Value> {
    state.ctx.storage().clear_transfer_history()
}

#[tauri::command]
pub fn store_test_history_list(state: State<'_, AppState>) -> CmdResult<Value> {
    state.ctx.storage().list_test_history()
}

#[tauri::command]
pub fn store_test_history_save(
    state: State<'_, AppState>,
    record: Option<Value>,
) -> CmdResult<Value> {
    state
        .ctx
        .storage()
        .append_test_history(&record.unwrap_or_else(|| json!({})))
}

#[tauri::command]
pub fn store_test_history_delete(
    state: State<'_, AppState>,
    id: Option<String>,
) -> CmdResult<Value> {
    state
        .ctx
        .storage()
        .delete_test_history(id.as_deref().unwrap_or(""))
}

#[tauri::command]
pub fn store_test_history_clear(state: State<'_, AppState>) -> CmdResult<Value> {
    state.ctx.storage().clear_test_history()
}

#[tauri::command]
pub fn store_suites_list(state: State<'_, AppState>) -> CmdResult<Value> {
    state.ctx.storage().list_suites()
}

#[tauri::command]
pub fn store_suites_save(state: State<'_, AppState>, suite: Option<Value>) -> CmdResult<Value> {
    state
        .ctx
        .storage()
        .save_suite(&suite.unwrap_or_else(|| json!({})))
}

#[tauri::command]
pub fn store_suites_delete(state: State<'_, AppState>, id: Option<String>) -> CmdResult<Value> {
    state
        .ctx
        .storage()
        .delete_suite(id.as_deref().unwrap_or(""))
}

// ==================== 自动化 ====================

#[tauri::command]
pub async fn auto_run(state: State<'_, AppState>, suite: Option<Value>) -> CmdResult<Value> {
    Ok(state
        .automation
        .run_suite(&suite.unwrap_or_else(|| json!({})))
        .await)
}

#[tauri::command]
pub fn auto_stop(state: State<'_, AppState>) {
    state.automation.stop();
}

/// 数据目录（诊断/测试辅助）。
#[tauri::command]
pub fn app_data_dir(state: State<'_, AppState>) -> String {
    state.ctx.storage().data_dir()
}
