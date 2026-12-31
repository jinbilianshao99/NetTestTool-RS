//! 纯逻辑层单元测试：校验、参数构造、协议解析、子网、报文与报告。

use nettesttool_rs_lib::core;
use serde_json::json;

#[test]
fn validates_ipv4_host_target_port() {
    assert!(core::is_valid_ipv4("192.168.1.1"));
    assert!(core::is_valid_ipv4("0.0.0.0"));
    assert!(!core::is_valid_ipv4("256.1.1.1"));
    assert!(!core::is_valid_ipv4("01.2.3.4"));
    assert!(!core::is_valid_ipv4("1.2.3"));
    assert!(core::is_valid_host("example.com"));
    assert!(core::is_valid_host("a"));
    assert!(!core::is_valid_host("bad..host"));
    assert!(!core::is_valid_host("-bad.com"));
    assert!(core::is_valid_target("example.com"));
    assert!(core::is_valid_target("10.0.0.1"));
    assert!(!core::is_valid_target("bad host"));
    assert!(core::is_valid_port(1));
    assert!(core::is_valid_port(65535));
    assert!(!core::is_valid_port(0));
    assert!(!core::is_valid_port(65536));
}

#[test]
fn clamps_numeric_inputs() {
    assert_eq!(core::clamp_int(Some(&json!(5)), 1, 10, 3), 5);
    assert_eq!(core::clamp_int(Some(&json!(99)), 1, 10, 3), 10);
    assert_eq!(core::clamp_int(Some(&json!("abc")), 1, 10, 3), 3);
    assert_eq!(core::clamp_int(None, 1, 10, 3), 3);
    assert_eq!(core::clamp_num(Some(&json!(0.5)), 0.1, 2.0, 1.0), 0.5);
}

#[test]
fn builds_ping_and_scan_args() {
    assert_eq!(
        core::ping_args("127.0.0.1", Some(&json!(32)), "linux").unwrap(),
        vec!["-c", "1", "-s", "32", "-W", "2", "127.0.0.1"]
    );
    assert_eq!(
        core::ping_args("127.0.0.1", Some(&json!(64)), "windows").unwrap(),
        vec!["-n", "1", "-l", "64", "127.0.0.1"]
    );
    assert!(core::ping_args("bad target", None, "linux").is_err());
    let args = core::scan_ping_args("192.168.1.5", Some(&json!(500)), "linux").unwrap();
    assert_eq!(args, vec!["-c", "1", "-W", "1", "-s", "16", "192.168.1.5"]);
    let win = core::scan_ping_args("192.168.1.5", Some(&json!(800)), "windows").unwrap();
    assert_eq!(win, vec!["-n", "1", "-w", "800", "192.168.1.5"]);
}

#[test]
fn builds_iperf_args() {
    let server = core::iperf_server_args(5201, "udp", "iperf2", Some("192.168.1.2")).unwrap();
    assert_eq!(
        server,
        vec!["-s", "-p", "5201", "-i", "1", "-u", "-B", "192.168.1.2"]
    );
    let client = core::iperf_client_args(&json!({
        "ip": "10.0.0.2", "port": 5201, "protocol": "udp", "duration": 5,
        "bandwidth": 100, "version": "iperf2", "parallel": 4,
        "bindAddress": "192.168.1.2", "bidirMode": "dual", "listenPort": 5202
    }))
    .unwrap();
    assert!(client.contains(&"-u".to_string()));
    assert!(client.contains(&"-P".to_string()));
    assert!(client.contains(&"-d".to_string()));
    assert!(client.contains(&"-L".to_string()));
    assert!(core::iperf_client_args(&json!({ "ip": "bad host", "port": 1 })).is_err());
}

#[test]
fn builds_hruft_args() {
    let send = core::hruft_send_args(
        "10.0.0.2",
        5202,
        "/tmp/a.bin",
        Some(&json!({ "packetSize": 1400, "windowSize": 1048576 })),
        true,
    )
    .unwrap();
    assert_eq!(send[0], "send");
    assert!(send.contains(&"--fast-start".to_string()));
    assert!(send.contains(&"--detailed".to_string()));
    assert!(send.contains(&"--mss".to_string()));
    let recv = core::hruft_recv_args(5202, "/tmp/save", None).unwrap();
    assert_eq!(recv, vec!["recv", "5202", "/tmp/save", "--detailed"]);
}

#[test]
fn sanitizes_file_names() {
    assert_eq!(
        core::safe_file_name("../evil.txt", "fallback.bin"),
        "_evil.txt"
    );
    assert_eq!(
        core::safe_file_name("a/b\\c.txt", "fallback.bin"),
        "a_b_c.txt"
    );
    assert_eq!(core::safe_file_name("CON", "fallback.bin"), "fallback.bin");
    assert_eq!(core::safe_file_name("..", "fallback.bin"), "fallback.bin");
    assert_eq!(
        core::safe_file_name("normal.bin", "fallback.bin"),
        "normal.bin"
    );
}

#[test]
fn parses_port_spec() {
    assert_eq!(
        core::parse_port_spec(&json!("22, 80, 443"), 1024).unwrap(),
        vec![22, 80, 443]
    );
    assert_eq!(
        core::parse_port_spec(&json!("8000-8002"), 1024).unwrap(),
        vec![8000, 8001, 8002]
    );
    assert!(core::parse_port_spec(&json!(""), 1024).is_err());
    assert!(core::parse_port_spec(&json!("0"), 1024).is_err());
    assert!(core::parse_port_spec(&json!("10-5"), 1024).is_err());
    assert!(core::parse_port_spec(&json!("1-100"), 10).is_err());
}

#[test]
fn describes_scan_range_boundaries() {
    let r = core::describe_scan_range("192.168.1.10", Some("255.255.255.255")).unwrap();
    assert_eq!(r.prefix, 32);
    assert_eq!(r.ips, vec!["192.168.1.10"]);
    assert!(!r.clamped);
    let r = core::describe_scan_range("192.168.1.10", Some("/30")).unwrap();
    assert_eq!(r.ips, vec!["192.168.1.9", "192.168.1.10"]);
    let r = core::describe_scan_range("10.1.2.3", Some("255.255.0.0")).unwrap();
    assert!(r.clamped);
    assert_eq!(r.scan_cidr, "10.1.2.0/24");
    assert_eq!(r.ips.len(), 254);
    assert!(core::describe_scan_range("999.1.1.1", None).is_err());
}

#[test]
fn calculates_subnet() {
    let r = core::calculate_subnet("192.168.1.35/26", None).unwrap();
    assert_eq!(r["prefix"], 26);
    assert_eq!(r["cidr"], "192.168.1.0/26");
    assert_eq!(r["netmask"], "255.255.255.192");
    assert_eq!(r["broadcast"], "192.168.1.63");
    assert_eq!(r["firstHost"], "192.168.1.1");
    assert_eq!(r["lastHost"], "192.168.1.62");
    assert_eq!(r["usableHosts"], 62);
    assert_eq!(r["scope"], "RFC 1918 私有局域网");
    assert_eq!(r["subnets"].as_array().unwrap().len(), 4);
    let r = core::calculate_subnet("10.0.0.1", Some("255.255.0.0")).unwrap();
    assert_eq!(r["prefix"], 16);
    assert!(core::calculate_subnet("bad", None).is_err());
}

#[test]
fn builds_wol_packet() {
    let packet = core::build_wol_packet("AA:BB:CC:DD:EE:FF").unwrap();
    assert_eq!(packet.len(), 102);
    assert!(packet[..6].iter().all(|b| *b == 0xFF));
    assert_eq!(&packet[6..12], &[0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF]);
    assert!(core::build_wol_packet("zz").is_err());
}

#[test]
fn metadata_and_ack_round_trip() {
    let frame = core::create_metadata("demo.bin", 123, Some(&json!({ "sha256": "a".repeat(64) })));
    let mut parser = core::MetadataParser::new();
    let remainder = parser.push(&frame).unwrap();
    assert!(parser.is_done());
    assert!(remainder.is_empty());
    let meta = parser.meta().unwrap();
    assert_eq!(meta["fileName"], "demo.bin");
    assert_eq!(meta["fileSize"], 123);
    assert_eq!(meta["protocolVersion"], 2);
    let ack = core::create_transfer_ack(&json!({ "ok": true, "savedBytes": 123 }));
    let parsed = core::parse_transfer_ack(&ack).unwrap();
    assert_eq!(parsed["ok"], true);
    assert_eq!(parsed["protocolVersion"], 2);
    // v1 兼容：缺失 protocolVersion 时按 1 处理
    let legacy = b"{\"fileName\":\"a.bin\",\"fileSize\":1}\n###END_METADATA###";
    let mut parser = core::MetadataParser::new();
    parser.push(legacy).unwrap();
    let meta = parser.meta().unwrap();
    assert_eq!(meta["protocolVersion"], 1);
    assert_eq!(meta["legacyProtocol"], true);
    let old_ack = b"{\"ok\":true,\"savedBytes\":1}\n###END_ACK###\n";
    assert_eq!(
        core::parse_transfer_ack(old_ack).unwrap()["protocolVersion"],
        1
    );
    assert!(core::parse_transfer_ack(b"garbage").is_none());
}

#[test]
fn rejects_oversized_metadata() {
    let mut parser = core::MetadataParser::new();
    let big = vec![b'x'; core::MAX_META_BYTES + 1024];
    assert!(parser.push(&big).is_err());
    assert!(parser.is_failed());
}

#[test]
fn parses_iperf_lines() {
    let ctx = core::IperfContext::default();
    let line = "[  3]  0.0-1.0 sec  1.25 MBytes  10.5 Mbits/sec";
    let parsed = core::parse_iperf_line(line, &ctx);
    assert_eq!(parsed["isInterval"], true);
    assert_eq!(parsed["isFinalSummary"], false);
    assert_eq!(parsed["streamId"], "3");
    assert!((parsed["speed"].as_f64().unwrap() - 10.5).abs() < 1e-6);
    let sum = "[SUM]  0.0-10.0 sec  12.5 MBytes  10.5 Mbits/sec";
    let parsed = core::parse_iperf_line(sum, &ctx);
    assert_eq!(parsed["isSum"], true);
    assert_eq!(parsed["isFinalSummary"], true);
    let sender = "[  1]  0.0-5.0 sec  1.00 MBytes  1.68 Mbits/sec  sender";
    let parsed = core::parse_iperf_line(
        sender,
        &core::IperfContext {
            interval_sec: 1.0,
            ..Default::default()
        },
    );
    assert_eq!(parsed["isFinalSummary"], true);
    assert_eq!(parsed["direction"], "tx");
    let udp = "[  1]  0.0-1.0 sec  1.00 MBytes  8.39 Mbits/sec  0.123 ms  0/100 (0%)";
    let parsed = core::parse_iperf_line(udp, &ctx);
    assert!((parsed["jitterMs"].as_f64().unwrap() - 0.123).abs() < 1e-9);
    assert_eq!(parsed["totalPackets"], 100);
    let conn = core::parse_iperf_connection_line(
        "[  1] local 127.0.0.1 port 34316 connected with 127.0.0.1 port 15221",
    )
    .unwrap();
    assert_eq!(conn["kind"], "connected");
    assert_eq!(conn["streamId"], "1");
    let listen = core::parse_iperf_connection_line("Server listening on TCP port 5201").unwrap();
    assert_eq!(listen["kind"], "listen");
    assert_eq!(listen["port"], 5201);
    assert!(core::parse_iperf_connection_line("random text").is_none());
}

#[test]
fn parses_progress_and_ping_rtt() {
    let p = core::parse_progress_line("[Progress] 50.0% | 512 KB / 1 MB | Rate: 8.5 Mbps").unwrap();
    assert_eq!(p["percent"], 50.0);
    assert_eq!(p["currentBytes"], 524288.0);
    assert_eq!(p["speedMbps"], 8.5);
    let r = core::parse_ping_rtt("64 bytes from 1.1.1.1: icmp_seq=1 ttl=57 time=12.3 ms");
    assert_eq!(r["rtt"], 12.3);
    let r = core::parse_ping_rtt("时间<1ms");
    assert_eq!(r["subMs"], true);
    assert!(
        core::parse_ping_rtt("no reply")
            .get("rtt")
            .unwrap()
            .is_null()
    );
}

#[test]
fn parses_arp_output() {
    let entries = core::parse_arp_output("192.168.1.1 dev eth0 lladdr 00:1b:21:aa:bb:cc REACHABLE");
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0]["mac"], "00:1B:21:AA:BB:CC");
    assert_eq!(entries[0]["vendor"], "Intel");
    let entries = core::parse_arp_output("? (192.168.1.2) at aa:bb:cc:dd:ee:ff [ether] on eth0");
    assert_eq!(entries[0]["iface"], "eth0");
    let entries = core::parse_arp_output("192.168.1.3           aa-bb-cc-dd-ee-ff     dynamic");
    assert_eq!(entries[0]["state"], "dynamic");
    assert_eq!(entries[0]["mac"], "AA:BB:CC:DD:EE:FF");
}

#[test]
fn parses_traceroute_and_listening_ports() {
    let hop = core::parse_traceroute_line(" 1  192.168.1.1  1.2 ms  1.3 ms  1.4 ms").unwrap();
    assert_eq!(hop["hop"], 1);
    assert_eq!(hop["host"], "192.168.1.1");
    assert_eq!(hop["rtts"].as_array().unwrap().len(), 3);
    let timeout = core::parse_traceroute_line(" 2  * * *").unwrap();
    assert_eq!(timeout["timeout"], true);
    assert!(core::parse_traceroute_line("traceroute to example.com").is_none());
    let ports = core::parse_listening_ports(
        "tcp   LISTEN 0 0 127.0.0.1:38091 0.0.0.0:* users:((\"node\",pid=123,fd=13))",
    );
    assert_eq!(ports.len(), 1);
    assert_eq!(ports[0]["port"], 38091);
    assert_eq!(ports[0]["process"], "node");
    let win =
        core::parse_listening_ports("  TCP    0.0.0.0:135     0.0.0.0:0      LISTENING       912");
    assert_eq!(win[0]["port"], 135);
    assert_eq!(win[0]["pid"], "912");
    let mac = core::parse_listening_ports(
        "node    12345 user   22u  IPv4 0x1  0t0  TCP 127.0.0.1:3000 (LISTEN)",
    );
    assert_eq!(mac[0]["port"], 3000);
}

#[test]
fn parses_nic_stats_and_routes() {
    let stats = core::parse_nic_stats(
        "Inter-|   Receive\n eth0: 100 2 0 0 0 0 0 0 200 3 1 0 0 0 0 0",
        "linux",
    );
    assert_eq!(stats["eth0"]["rxBytes"], 100);
    assert_eq!(stats["eth0"]["txBytes"], 200);
    assert_eq!(stats["eth0"]["txErrors"], 1);
    let routes = core::parse_route_table("default via 192.168.1.1 dev eth0 proto dhcp metric 100");
    assert_eq!(routes.len(), 1);
    assert_eq!(routes[0]["isDefault"], true);
    let gw = core::extract_default_gateway(&routes).unwrap();
    assert_eq!(gw["gateway"], "192.168.1.1");
    let win =
        core::parse_route_table("0.0.0.0          0.0.0.0      192.168.1.1    192.168.1.24     25");
    assert_eq!(win[0]["isDefault"], true);
}

#[test]
fn converts_formats_and_computes_checksums() {
    let hex = core::convert_data_format("hello", "utf8", "hex").unwrap();
    assert_eq!(hex["output"], "68 65 6C 6C 6F");
    assert_eq!(hex["byteLength"], 5);
    let b64 = core::convert_data_format("hello", "utf8", "base64").unwrap();
    assert_eq!(b64["output"], "aGVsbG8=");
    let back = core::convert_data_format("aGVsbG8=", "base64", "utf8").unwrap();
    assert_eq!(back["output"], "hello");
    assert!(core::convert_data_format("!!", "hex", "utf8").is_err());
    assert_eq!(core::swap_endian("01 02 03 04", 2).unwrap(), "02 01 04 03");
    assert!(core::swap_endian("01 02 03", 2).is_err());
    let decoded = core::decode_binary_numbers("01 00").unwrap();
    assert_eq!(decoded["uint16BE"], 256);
    assert_eq!(decoded["uint16LE"], 1);
    // 标准校验向量："123456789"
    let sums = core::compute_checksums("31 32 33 34 35 36 37 38 39", "hex").unwrap();
    assert_eq!(sums["crc8"], "0xF4");
    assert_eq!(sums["crc16Modbus"], "0x4B37");
    assert_eq!(sums["crc16Ccitt"], "0x29B1");
    assert_eq!(sums["crc32"], "0xCBF43926");
}

#[test]
fn computes_percentile_and_packet_bundle() {
    assert_eq!(
        core::compute_percentile(&[1.0, 2.0, 3.0, 4.0], 50.0),
        Some(2.0)
    );
    assert_eq!(
        core::compute_percentile(&[1.0, 2.0, 3.0, 4.0], 95.0),
        Some(4.0)
    );
    assert_eq!(core::compute_percentile(&[], 95.0), None);
    let bundle = core::analyze_packet_bundle(
        &json!({ "input": "01 02", "from": "hex", "to": "base64", "wordSize": 2 }),
    )
    .unwrap();
    assert_eq!(bundle["converted"]["output"], "AQI=");
    assert_eq!(bundle["endian"]["swapped"], "02 01");
    assert_eq!(bundle["endian"]["decoded"]["uint16BE"], 258);
}

#[test]
fn prepares_redirect_headers_safely() {
    let headers = json!({
        "Authorization": "Bearer secret",
        "Cookie": "a=b",
        "Host": "old.example",
        "X-Trace": "1",
    });
    let out = core::prepare_redirect_headers(
        &headers,
        "https://a.example/x",
        "https://b.example/y",
        302,
        "GET",
    );
    assert_eq!(out["crossOrigin"], true);
    assert!(out["headers"].get("Authorization").is_none());
    assert!(out["headers"].get("Cookie").is_none());
    assert!(out["headers"].get("Host").is_none());
    assert_eq!(out["headers"]["X-Trace"], "1");
    assert!(!out["warnings"].as_array().unwrap().is_empty());
    let out = core::prepare_redirect_headers(
        &headers,
        "https://a.example/x",
        "http://a.example/y",
        301,
        "POST",
    );
    assert_eq!(out["downgraded"], true);
    assert_eq!(out["method"], "GET");
    assert_eq!(out["dropBody"], true);
    assert!(out["headers"].get("Authorization").is_none());
    let same = core::prepare_redirect_headers(
        &json!({"Authorization": "x"}),
        "https://a.example/x",
        "https://a.example/y",
        302,
        "GET",
    );
    assert_eq!(same["headers"]["Authorization"], "x");
    assert_eq!(same["crossOrigin"], false);
}

#[test]
fn generates_escaped_html_report() {
    let html = core::generate_html_report(&json!({
        "title": "<script>alert(1)</script>",
        "passed": false,
        "params": { "目标": "<b>x</b>" },
        "metrics": { "延迟": "10 ms" },
        "steps": [{ "name": "ping", "target": "a&b", "passed": true, "summary": "ok" }],
        "logs": ["line1", "<img>"]
    }));
    assert!(html.contains("&lt;script&gt;alert(1)&lt;/script&gt;"));
    assert!(html.contains("&lt;b&gt;x&lt;/b&gt;"));
    assert!(!html.contains("<script>"));
    assert!(html.contains("未通过 (FAIL)"));
    let cancelled = core::generate_html_report(
        &json!({ "cancelled": true, "steps": [{ "name": "x", "status": "cancelled", "verdict": "CANCELLED" }] }),
    );
    assert!(cancelled.contains("已取消 (CANCELLED)"));
    let unknown = core::generate_html_report(
        &json!({ "steps": [{ "name": "x", "status": "unknown", "verdict": "UNKNOWN" }] }),
    );
    assert!(unknown.contains("UNKNOWN"));
}

#[test]
fn formats_misc_values() {
    assert_eq!(core::format_file_size(0.0), "0 B");
    assert_eq!(core::format_file_size(1536.0), "1.50 KB");
    assert!(core::format_native_exit_code(0xC000_0135u32 as i64).contains("STATUS_DLL_NOT_FOUND"));
    assert_eq!(core::lookup_port_service(443), "HTTPS");
    assert_eq!(core::normalize_mac("aabbccddeeff"), "AA:BB:CC:DD:EE:FF");
    assert_eq!(core::lookup_vendor("00:0C:29:11:22:33"), "VMware");
    assert_eq!(core::lookup_vendor("02:00:00:00:00:01"), "随机 / 虚拟 MAC");
    assert!(
        core::format_iperf_error("Connection refused")
            .unwrap()
            .contains("连接被拒绝")
    );
    assert_eq!(
        core::updater_message("up-to-date", None)["message"],
        "已是最新版本"
    );
}

#[test]
fn extracts_json_blocks() {
    let mut ex = core::JsonBlockExtractor::new(1024);
    assert!(matches!(
        ex.feed("plain text"),
        core::JsonBlockResult::Text(_)
    ));
    assert!(matches!(
        ex.feed("{\"a\": 1,"),
        core::JsonBlockResult::Buffering
    ));
    match ex.feed("\"b\": 2}") {
        core::JsonBlockResult::Json(v) => assert_eq!(v["b"], 2),
        _ => panic!("应解析为 JSON"),
    }
    assert!(!ex.is_active());
}

#[test]
fn validates_http_url() {
    assert!(core::is_valid_http_url("https://example.com/path"));
    assert!(core::is_valid_http_url("http://127.0.0.1:8080"));
    assert!(!core::is_valid_http_url("ftp://example.com"));
    assert!(!core::is_valid_http_url("not a url"));
    assert!(!core::is_valid_http_url(""));
}

#[test]
fn clamp_treats_blank_and_null_as_fallback() {
    assert_eq!(core::clamp_int(Some(&json!("")), 64, 65535, 1400), 1400);
    assert_eq!(core::clamp_int(Some(&json!("   ")), 64, 65535, 1400), 1400);
    assert_eq!(core::clamp_int(Some(&json!(null)), 64, 65535, 1400), 1400);
    assert_eq!(core::clamp_int(Some(&json!("5201")), 1, 65535, 5000), 5201);
    assert_eq!(core::clamp_num(Some(&json!("")), 0.1, 10.0, 1.5), 1.5);
    assert_eq!(core::clamp_num(Some(&json!("  ")), 0.1, 10.0, 1.5), 1.5);
    assert_eq!(core::clamp_num(Some(&json!(null)), 0.1, 10.0, 1.5), 1.5);
}

#[test]
fn hruft_args_omit_blank_udt_config_and_accept_win32_platform() {
    let send = core::hruft_send_args(
        "127.0.0.1",
        5202,
        "/tmp/a.bin",
        Some(&json!({ "packetSize": "", "windowSize": null })),
        false,
    )
    .unwrap();
    assert!(!send.contains(&"--mss".to_string()));
    assert!(!send.contains(&"--window".to_string()));
    let recv = core::hruft_recv_args(
        5202,
        "/tmp/out",
        Some(&json!({ "packetSize": "   ", "windowSize": "" })),
    )
    .unwrap();
    assert_eq!(recv, vec!["recv", "5202", "/tmp/out", "--detailed"]);
    assert_eq!(
        core::ping_args("127.0.0.1", Some(&json!(32)), "win32").unwrap(),
        vec!["-n", "1", "-l", "32", "127.0.0.1"]
    );
    assert_eq!(
        core::scan_ping_args("127.0.0.1", Some(&json!(500)), "win32").unwrap(),
        vec!["-n", "1", "-w", "500", "127.0.0.1"]
    );
    let iperf = core::iperf_client_args(&json!({
        "ip": "10.0.0.2", "port": "5201", "listenPort": "5202", "bidirMode": "dual"
    }))
    .unwrap();
    assert!(iperf.contains(&"5201".to_string()));
    assert!(iperf.contains(&"5202".to_string()));
}

#[test]
fn rejects_out_of_range_cidr_prefix_without_underflow() {
    assert!(core::describe_scan_range("192.168.1.10", Some("/33")).is_err());
    assert!(core::describe_scan_range("192.168.1.10", Some("/99")).is_err());
    assert!(core::describe_scan_range("192.168.1.10", Some("/")).is_err());
    assert!(core::calculate_subnet("192.168.1.10/33", None).is_err());
    assert!(core::calculate_subnet("192.168.1.10", Some("/64")).is_err());
}

#[test]
fn detects_virtual_interfaces_case_insensitively() {
    assert!(core::detect_virtual_interface("Loopback Pseudo-Interface 1", "").0);
    assert!(core::detect_virtual_interface("vEthernet (WSL)", "").0);
    assert!(core::detect_virtual_interface("Docker0", "").0);
    assert!(core::detect_virtual_interface("Tailscale0", "").0);
    assert!(core::detect_virtual_interface("utun3", "").0);
    assert!(core::detect_virtual_interface("VMware Network Adapter VMnet8", "").0);
    assert!(core::detect_virtual_interface("eth0", "00:0C:29:11:22:33").0);
    assert!(!core::detect_virtual_interface("eth0", "00:1B:21:11:22:33").0);
    assert!(!core::detect_virtual_interface("enp3s0", "").0);
    assert!(!core::detect_virtual_interface("以太网", "").0);
}

#[test]
fn parses_darwin_and_macos_nic_stats_and_lowercase_routes() {
    let sample = "Name  Mtu   Network       Address            Ipkts Ierrs     Ibytes    Opkts Oerrs     Obytes  Coll\n\
                  en0   1500  <Link#4>      aa:bb:cc:dd:ee:ff    100     1       2048      200     2       4096     0\n";
    let darwin = core::parse_nic_stats(sample, "darwin");
    let macos = core::parse_nic_stats(sample, "macos");
    assert_eq!(darwin["en0"]["rxBytes"], 2048);
    assert_eq!(darwin["en0"]["txBytes"], 4096);
    assert_eq!(darwin, macos);

    let routes =
        core::parse_route_table("default            192.168.1.1        ugsc           en0");
    assert_eq!(routes.len(), 1);
    assert_eq!(routes[0]["isDefault"], true);
    assert_eq!(routes[0]["gateway"], "192.168.1.1");
}

#[test]
fn parses_linux_and_windows_interface_json_filtering_loopback() {
    use nettesttool_rs_lib::system::SystemModule;

    let linux_raw = serde_json::to_string(&json!([
        {
            "ifname": "lo",
            "flags": ["LOOPBACK", "UP", "LOWER_UP"],
            "mtu": 65536,
            "address": "00:00:00:00:00:00",
            "addr_info": [
                { "family": "inet", "local": "127.0.0.1", "prefixlen": 8, "scope": "host" }
            ]
        },
        {
            "ifname": "eth0",
            "flags": ["BROADCAST", "MULTICAST", "UP", "LOWER_UP"],
            "mtu": 1500,
            "address": "00:1b:21:11:22:33",
            "addr_info": [
                { "family": "inet", "local": "192.168.1.20", "prefixlen": 24, "scope": "global" },
                { "family": "inet6", "local": "fe80::1", "prefixlen": 64, "scope": "link" }
            ]
        }
    ]))
    .unwrap();
    let linux_ifaces = SystemModule::parse_linux_interfaces_json(&linux_raw);
    assert_eq!(linux_ifaces.len(), 1);
    assert_eq!(linux_ifaces[0]["name"], "eth0");
    assert_eq!(linux_ifaces[0]["ip"], "192.168.1.20");
    assert_eq!(linux_ifaces[0]["netmask"], "255.255.255.0");
    assert_eq!(linux_ifaces[0]["ipv6"], "fe80::1");

    // Windows PowerShell 单网卡时 adapters/ips/ips6 为单个 JSON 对象而非数组
    let win_single = serde_json::to_string(&json!({
        "adapters": {
            "Name": "以太网",
            "MacAddress": "AA-BB-CC-DD-EE-FF",
            "Status": "Up",
            "LinkSpeed": "1 Gbps",
            "MtuSize": 1500
        },
        "ips": {
            "InterfaceAlias": "以太网",
            "IPAddress": "10.0.0.8",
            "PrefixLength": 24
        },
        "ips6": {
            "InterfaceAlias": "以太网",
            "IPAddress": "fe80::2"
        }
    }))
    .unwrap();
    let win_ifaces = SystemModule::parse_windows_interfaces_json(&win_single);
    assert_eq!(win_ifaces.len(), 1);
    assert_eq!(win_ifaces[0]["name"], "以太网");
    assert_eq!(win_ifaces[0]["ip"], "10.0.0.8");
    assert_eq!(win_ifaces[0]["netmask"], "255.255.255.0");
    assert_eq!(win_ifaces[0]["ipv6"], "fe80::2");

    // Windows 过滤 Loopback / 127.x
    let win_arr = serde_json::to_string(&json!({
        "adapters": [
            { "Name": "Loopback Pseudo-Interface 1", "MacAddress": "", "Status": "Up" },
            { "Name": "WLAN", "MacAddress": "00-1B-21-AA-BB-CC", "Status": "Up", "LinkSpeed": "866 Mbps" }
        ],
        "ips": [
            { "InterfaceAlias": "Loopback Pseudo-Interface 1", "IPAddress": "127.0.0.1", "PrefixLength": 8 },
            { "InterfaceAlias": "WLAN", "IPAddress": "192.168.2.5", "PrefixLength": 24 }
        ],
        "ips6": []
    }))
    .unwrap();
    let win_filtered = SystemModule::parse_windows_interfaces_json(&win_arr);
    assert_eq!(win_filtered.len(), 1);
    assert_eq!(win_filtered[0]["name"], "WLAN");
}

#[tokio::test]
async fn byte_line_reader_splits_cr_lf_and_handles_non_utf8() {
    use nettesttool_rs_lib::util::ByteLineReader;

    // 真实 GBK 字节 (\xd6\xd0\xce\xc4 = "中文") + 异常字节，验证 Windows GBK 与 Unix UTF-8 容错均不中断
    let raw: &[u8] = b"line1\r\nprogress1\rprogress2\n\xd6\xd0\xce\xc4 invalid-utf8";
    let mut reader = ByteLineReader::new(raw, true);
    let mut lines = Vec::new();
    while let Some(line) = reader.next_line().await.unwrap() {
        lines.push(line);
    }
    assert_eq!(lines.len(), 4);
    assert_eq!(lines[0], "line1");
    assert_eq!(lines[1], "progress1");
    assert_eq!(lines[2], "progress2");
    assert!(lines[3].contains("invalid-utf8"));
    if cfg!(target_os = "windows") {
        assert!(lines[3].contains("中文"));
    }

    // split_cr = false 时，独立 \r 保留在行内
    let raw2: &[u8] = b"a\rb\nc\r\n";
    let mut reader2 = ByteLineReader::new(raw2, false);
    assert_eq!(reader2.next_line().await.unwrap().as_deref(), Some("a\rb"));
    assert_eq!(reader2.next_line().await.unwrap().as_deref(), Some("c"));
    assert_eq!(reader2.next_line().await.unwrap(), None);
}

#[tokio::test]
async fn byte_line_reader_preserves_split_crlf_and_empty_lines() {
    use nettesttool_rs_lib::util::ByteLineReader;
    let prefix = "x".repeat(4095);
    let data = format!("{prefix}\r\n\nnext\rfinal");
    for split_cr in [true, false] {
        let mut reader = ByteLineReader::new(data.as_bytes(), split_cr);
        assert_eq!(reader.next_line().await.unwrap().unwrap(), prefix);
        assert_eq!(reader.next_line().await.unwrap().as_deref(), Some(""));
        if split_cr {
            assert_eq!(reader.next_line().await.unwrap().as_deref(), Some("next"));
            assert_eq!(reader.next_line().await.unwrap().as_deref(), Some("final"));
        } else {
            assert_eq!(
                reader.next_line().await.unwrap().as_deref(),
                Some("next\rfinal")
            );
        }
        assert_eq!(reader.next_line().await.unwrap(), None);
    }
}

#[tokio::test]
async fn byte_line_reader_resumes_after_cancelled_read() {
    use nettesttool_rs_lib::util::ByteLineReader;
    use tokio::io::AsyncWriteExt;
    let (mut tx, rx) = tokio::io::duplex(128);
    let mut reader = ByteLineReader::new(rx, true);
    tx.write_all(b"part").await.unwrap();
    assert!(
        tokio::time::timeout(std::time::Duration::from_millis(10), reader.next_line())
            .await
            .is_err()
    );
    tx.write_all(b"ial\r").await.unwrap();
    assert_eq!(
        reader.next_line().await.unwrap().as_deref(),
        Some("partial")
    );
    tx.write_all(b"\nend\n").await.unwrap();
    assert_eq!(reader.next_line().await.unwrap().as_deref(), Some("end"));
}
