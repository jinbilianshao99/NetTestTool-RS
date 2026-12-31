//! NetTestTool-RS 库入口：模块装配与 Tauri 命令注册。

pub mod automation;
pub mod commands;
pub mod core;
pub mod diagnostics;
pub mod ping;
pub mod runtime;
pub mod scan;
pub mod socket_debug;
pub mod state;
pub mod storage;
pub mod system;
pub mod tasks;
pub mod throughput;
pub mod transfer;
pub mod util;

use tauri::Manager;

/// 启动桌面应用。
pub fn run() {
    let builder = tauri::Builder::default()
        .plugin(tauri_plugin_dialog::init())
        .plugin(tauri_plugin_opener::init())
        .setup(|app| {
            let ctx = state::Ctx::new(app.handle().clone());
            app.manage(state::AppState::new(ctx));
            Ok(())
        })
        .invoke_handler(tauri::generate_handler![
            commands::app_version,
            commands::app_env_health,
            commands::app_stop_all,
            commands::app_devtools,
            commands::app_data_dir,
            commands::net_interfaces,
            commands::net_host_info,
            commands::net_routes,
            commands::net_nic_sample,
            commands::net_nic_start,
            commands::net_nic_stop,
            commands::net_listening_ports,
            commands::net_public_ip,
            commands::net_arp,
            commands::net_arp_entries,
            commands::net_scan_preview,
            commands::ping_start,
            commands::ping_stop,
            commands::ping_multi_start,
            commands::ping_multi_stop,
            commands::stability_start,
            commands::stability_stop,
            commands::scan_start,
            commands::scan_stop,
            commands::tp_diag,
            commands::tp_server_start,
            commands::tp_server_stop,
            commands::tp_client_start,
            commands::tp_ladder_start,
            commands::tp_compare_start,
            commands::tp_stop,
            commands::file_select_save_path,
            commands::file_select_send_file,
            commands::file_select_send_files,
            commands::file_select_send_folder,
            commands::file_expand_paths,
            commands::file_confirm_receive,
            commands::file_open_folder,
            commands::file_start_server,
            commands::file_stop_server,
            commands::file_send,
            commands::file_cancel_transfer,
            commands::sock_start,
            commands::sock_stop,
            commands::sock_send,
            commands::sock_kick,
            commands::sock_reset_stats,
            commands::diag_port_start,
            commands::diag_port_stop,
            commands::diag_dns_lookup,
            commands::diag_trace_start,
            commands::diag_trace_stop,
            commands::diag_layered,
            commands::diag_http_check,
            commands::diag_wol,
            commands::diag_subnet_calc,
            commands::tool_convert_format,
            commands::tool_endian_swap,
            commands::tool_checksum,
            commands::tool_packet_analyze,
            commands::tool_html_report,
            commands::store_devices_list,
            commands::store_devices_save,
            commands::store_devices_delete,
            commands::store_transfer_history_list,
            commands::store_transfer_history_clear,
            commands::store_test_history_list,
            commands::store_test_history_save,
            commands::store_test_history_delete,
            commands::store_test_history_clear,
            commands::store_suites_list,
            commands::store_suites_save,
            commands::store_suites_delete,
            commands::auto_run,
            commands::auto_stop,
        ]);
    builder
        .build(tauri::generate_context!())
        .expect("构建 NetTestTool-RS 应用失败")
        .run(|app_handle, event| {
            if let tauri::RunEvent::Exit = event
                && let Some(state) = app_handle.try_state::<state::AppState>()
            {
                state.ctx.tasks().cancel_all();
                state.ping.cleanup();
                state.scan.cleanup();
                state.system.cleanup();
                state.throughput.cleanup();
                state.transfer.cleanup();
                state.diagnostics.cleanup();
                state.socket.cleanup();
                state.automation.cleanup();
            }
        });
}
