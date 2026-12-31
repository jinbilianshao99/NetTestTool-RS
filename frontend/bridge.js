/*
 * bridge.js — 用 Tauri v2 IPC 实现原 Electron preload 暴露的 window.api 契约。
 * 渲染层模块无需修改即可通过 window.api.* 调用 Rust 后端。
 */
(() => {
  'use strict';
  const tauri = window.__TAURI__;
  if (!tauri) {
    console.error('[bridge] window.__TAURI__ 不可用，请确认 withGlobalTauri 已启用');
    return;
  }
  const invoke = tauri.core.invoke;
  const listen = tauri.event.listen;
  const listeners = new Map();

  function bindSingleListener(channel, callback) {
    const prev = listeners.get(channel);
    if (prev) {
      prev.then((unlisten) => { try { unlisten(); } catch (e) {} }).catch(() => {});
    }
    const p = listen(channel, (event) => callback(event.payload));
    listeners.set(channel, p);
    return p;
  }

  function unlistenAll() {
    for (const p of listeners.values()) {
      p.then((unlisten) => { try { unlisten(); } catch (e) {} }).catch(() => {});
    }
    listeners.clear();
  }

  // 存储命令成功时始终返回对象或数组；失败时保留界面现状。
  async function invokeStore(command, args) {
    try {
      return await invoke(command, args);
    } catch (error) {
      window.NTT?.showToast?.(`本地存储失败：${error}`, 'error', 5000);
      return null;
    }
  }

  window.api = {
    // ==================== 1. 系统网络信息与网卡监控 ====================
    getVersion: () => invoke('app_version'),
    getEnvironmentHealth: () => invoke('app_env_health'),
    getInterfaces: () => invoke('net_interfaces'),
    getHostInfo: () => invoke('net_host_info'),
    getRoutingTable: () => invoke('net_routes'),
    sampleNicTraffic: () => invoke('net_nic_sample'),
    startNicMonitor: (intervalMs) => invoke('net_nic_start', { intervalMs }),
    stopNicMonitor: () => invoke('net_nic_stop'),
    onNicTrafficUpdate: (cb) => bindSingleListener('nic-traffic-update', cb),
    getListeningPorts: () => invoke('net_listening_ports'),
    getPublicIp: () => invoke('net_public_ip'),
    getArp: () => invoke('net_arp'),
    getArpEntries: () => invoke('net_arp_entries'),

    // ==================== 2. Ping 与稳定性监控 ====================
    startPing: (config) => invoke('ping_start', { config }),
    stopPing: () => invoke('ping_stop'),
    onPingReply: (cb) => bindSingleListener('ping-reply', cb),
    onPingSample: (cb) => bindSingleListener('ping-sample', cb),
    onPingStatus: (cb) => bindSingleListener('ping-status', cb),

    startMultiPing: (config) => invoke('ping_multi_start', { config }),
    stopMultiPing: () => invoke('ping_multi_stop'),
    onMultiPingReply: (cb) => bindSingleListener('ping-multi-reply', cb),
    onMultiPingStatus: (cb) => bindSingleListener('ping-multi-status', cb),

    startStability: (config) => invoke('stability_start', { config }),
    stopStability: () => invoke('stability_stop'),
    onStabilityStatus: (cb) => bindSingleListener('stability-status', cb),
    onStabilityTick: (cb) => bindSingleListener('stability-tick', cb),
    onStabilityEvent: (cb) => bindSingleListener('stability-event', cb),

    // ==================== 3. 网段扫描 ====================
    previewScanRange: (config) => invoke('net_scan_preview', { config }),
    startScan: (config) => invoke('scan_start', { config }),
    stopScan: () => invoke('scan_stop'),
    onScanStatus: (cb) => bindSingleListener('scan-status', cb),
    onScanDeviceFound: (cb) => bindSingleListener('scan-device-found', cb),

    // ==================== 4. 吞吐量测试 (iPerf 2) ====================
    getIperfDiagnostics: () => invoke('tp_diag'),
    startServer: (config) => invoke('tp_server_start', { config }),
    stopServer: () => invoke('tp_server_stop'),
    startClient: (config) => invoke('tp_client_start', { config }),
    startRateLadder: (config) => invoke('tp_ladder_start', { config }),
    startTpCompare: (config) => invoke('tp_compare_start', { config }),
    stopClient: () => invoke('tp_stop'),
    onTpData: (cb) => bindSingleListener('tp-data', cb),
    onTpLog: (cb) => bindSingleListener('tp-log', cb),
    onTpMetrics: (cb) => bindSingleListener('tp-metrics', cb),
    onTpBatchResult: (cb) => bindSingleListener('tp-batch-result', cb),
    onTpServerStatus: (cb) => bindSingleListener('tp-server-status', cb),
    onTpClientStatus: (cb) => bindSingleListener('tp-client-status', cb),

    // ==================== 5. 文件传输中心 ====================
    selectSavePath: () => invoke('file_select_save_path'),
    selectSendFile: () => invoke('file_select_send_file'),
    selectSendFiles: () => invoke('file_select_send_files'),
    selectSendFolder: () => invoke('file_select_send_folder'),
    expandPaths: (paths) => invoke('file_expand_paths', { paths }),
    confirmReceive: (payload) => invoke('file_confirm_receive', { config: payload }),
    openFolder: (targetPath) => invoke('file_open_folder', { targetPath }),
    getPathForFile: () => '',
    startTransferServer: (config) => invoke('file_start_server', { config }),
    stopTransferServer: () => invoke('file_stop_server'),
    sendFile: (config) => invoke('file_send', { config }),
    sendFiles: (config) => invoke('file_send', { config }),
    cancelTransfer: (transferId) => invoke('file_cancel_transfer', { transferId }),
    onTransferLog: (cb) => bindSingleListener('transfer-log', cb),
    onTransferServerStatus: (cb) => bindSingleListener('transfer-server-status', cb),
    onTransferHistoryUpdated: (cb) => bindSingleListener('transfer-history-updated', cb),
    onFileReceiveConfirmRequest: (cb) => bindSingleListener('file-receive-confirm-request', cb),
    onFileSendQueue: (cb) => bindSingleListener('file-send-queue', cb),
    onFileSendStart: (cb) => bindSingleListener('file-send-start', cb),
    onFileSendProgress: (cb) => bindSingleListener('file-send-progress', cb),
    onFileSendComplete: (cb) => bindSingleListener('file-send-complete', cb),
    onFileSendError: (cb) => bindSingleListener('file-send-error', cb),
    onFileTransferStart: (cb) => bindSingleListener('file-transfer-start', cb),
    onFileTransferProgress: (cb) => bindSingleListener('file-transfer-progress', cb),
    onFileTransferComplete: (cb) => bindSingleListener('file-transfer-complete', cb),
    onFileTransferError: (cb) => bindSingleListener('file-transfer-error', cb),

    // ==================== 6. TCP / UDP 调试助手 ====================
    socketStart: (config) => invoke('sock_start', { config }),
    socketStop: () => invoke('sock_stop'),
    socketSend: (config) => invoke('sock_send', { config }),
    socketKickClient: (clientId) => invoke('sock_kick', { clientId }),
    socketResetStats: () => invoke('sock_reset_stats'),
    onSocketStatus: (cb) => bindSingleListener('sock:status', cb),
    onSocketData: (cb) => bindSingleListener('sock:data', cb),
    onSocketClients: (cb) => bindSingleListener('sock:clients', cb),
    onSocketStats: (cb) => bindSingleListener('sock:stats', cb),
    onSocketEvent: (cb) => bindSingleListener('sock:event', cb),

    // ==================== 7. 网络诊断、HTTP 调试与报文辅助 ====================
    startPortScan: (config) => invoke('diag_port_start', { config }),
    stopPortScan: () => invoke('diag_port_stop'),
    onPortResult: (cb) => bindSingleListener('diag:port-result', cb),
    onPortStatus: (cb) => bindSingleListener('diag:port-status', cb),
    dnsLookup: (config) => invoke('diag_dns_lookup', { config }),
    startTraceroute: (config) => invoke('diag_trace_start', { config }),
    stopTraceroute: () => invoke('diag_trace_stop'),
    onTraceHop: (cb) => bindSingleListener('diag:trace-hop', cb),
    onTraceStatus: (cb) => bindSingleListener('diag:trace-status', cb),
    runLayeredDiagnosis: (config) => invoke('diag_layered', { config }),
    httpCheck: (config) => invoke('diag_http_check', { config }),
    sendWol: (config) => invoke('diag_wol', { config }),
    calcSubnet: (config) => invoke('diag_subnet_calc', { config }),
    convertFormat: (config) => invoke('tool_convert_format', { config }),
    swapEndian: (config) => invoke('tool_endian_swap', { config }),
    computeChecksum: (config) => invoke('tool_checksum', { config }),
    analyzePacket: (config) => invoke('tool_packet_analyze', { config }),
    generateHtmlReport: (record) => invoke('tool_html_report', { record }),

    // ==================== 8. 本地持久化存储 ====================
    listDevices: () => invokeStore('store_devices_list'),
    saveDevice: (device) => invokeStore('store_devices_save', { device }),
    deleteDevice: (id) => invokeStore('store_devices_delete', { id }),
    listTransferHistory: () => invokeStore('store_transfer_history_list'),
    clearTransferHistory: () => invokeStore('store_transfer_history_clear'),
    listTestHistory: () => invokeStore('store_test_history_list'),
    saveTestHistory: (record) => invokeStore('store_test_history_save', { record }),
    deleteTestHistory: (id) => invokeStore('store_test_history_delete', { id }),
    clearTestHistory: () => invokeStore('store_test_history_clear'),
    listSuites: () => invokeStore('store_suites_list'),
    saveSuite: (suite) => invokeStore('store_suites_save', { suite }),
    deleteSuite: (id) => invokeStore('store_suites_delete', { id }),

    // ==================== 9. 自动化测试 ====================
    runAutomationSuite: (suite) => invoke('auto_run', { suite }),
    stopAutomationSuite: () => invoke('auto_stop'),
    onAutoStatus: (cb) => bindSingleListener('auto:status', cb),
    onAutoStepResult: (cb) => bindSingleListener('auto:step-result', cb),

    // ==================== 10. 应用级控制与清理 ====================
    onUpdaterStatus: (cb) => bindSingleListener('updater-status', cb),
    stopAllTasks: () => invoke('app_stop_all'),
    openDevTools: () => invoke('app_devtools'),

    removeAllListeners: () => unlistenAll(),
  };

  // Tauri 原生文件拖拽 → 转发给渲染层（不纳入 listeners Map，避免 removeAllListeners 误移除）。
  listen('tauri://drag-drop', (event) => {
    const payload = event?.payload;
    const paths = Array.isArray(payload?.paths) ? payload.paths : [];
    window.dispatchEvent(new CustomEvent('ntt-drop-paths', { detail: paths }));
  }).catch(() => {});
})();
