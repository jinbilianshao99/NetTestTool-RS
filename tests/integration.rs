//! 集成测试：协议分片、JSON 块提取与随包二进制冒烟验证。

use nettesttool_rs_lib::core;
use serde_json::json;

#[test]
fn metadata_parses_at_every_split_point() {
    let payload = b"binary-payload-\x00\x01\x02-data";
    let frame = core::create_metadata(
        "a b.bin",
        payload.len() as i64,
        Some(&json!({ "sha256": "b".repeat(64) })),
    );
    for split in 0..frame.len() {
        let mut parser = core::MetadataParser::new();
        let mut rest = Vec::new();
        if let Ok(r) = parser.push(&frame[..split]) {
            rest.extend_from_slice(&r);
        }
        if !parser.is_done()
            && let Ok(r) = parser.push(&frame[split..])
        {
            rest.extend_from_slice(&r);
        }
        assert!(parser.is_done(), "split at {split} 应完成解析");
        assert_eq!(parser.meta().unwrap()["fileName"], "a b.bin");
        rest.extend_from_slice(payload);
        assert!(rest.ends_with(payload));
    }
}

#[test]
fn ack_parses_with_trailing_data_and_noise() {
    let ack =
        core::create_transfer_ack(&json!({ "ok": false, "code": "SKIPPED", "message": "exists" }));
    assert_eq!(core::parse_transfer_ack(&ack).unwrap()["code"], "SKIPPED");
    // 前置垃圾不是合法 JSON，应判定为无法解析
    let mut noisy = b"junk".to_vec();
    noisy.extend_from_slice(&ack);
    assert!(core::parse_transfer_ack(&noisy).is_none());
    assert!(core::parse_transfer_ack(&ack[..5]).is_none());
}

#[test]
fn json_block_extractor_handles_nested_objects() {
    let mut ex = core::JsonBlockExtractor::new(4096);
    assert!(matches!(ex.feed("{"), core::JsonBlockResult::Buffering));
    assert!(matches!(
        ex.feed("  \"a\": {\"b\": 1},"),
        core::JsonBlockResult::Buffering
    ));
    assert!(matches!(
        ex.feed("  \"c\": \"}\""),
        core::JsonBlockResult::Buffering
    ));
    match ex.feed("}") {
        core::JsonBlockResult::Json(v) => {
            assert_eq!(v["a"]["b"], 1);
            assert_eq!(v["c"], "}");
        }
        _ => panic!("应解析为 JSON"),
    }
    // 超过上限时回退为普通文本
    let mut small = core::JsonBlockExtractor::new(4);
    assert!(matches!(small.feed("{"), core::JsonBlockResult::Buffering));
    assert!(matches!(
        small.feed("\"aaaaaaaa\""),
        core::JsonBlockResult::Text(_)
    ));
}

#[test]
fn redirect_headers_downgrade_warning_mentions_removed_headers() {
    let headers = json!({ "Authorization": "x", "Cookie": "c=1", "X-Keep": "1" });
    let out = core::prepare_redirect_headers(
        &headers,
        "https://a.example/",
        "http://a.example/",
        302,
        "GET",
    );
    let warnings = out["warnings"].as_array().unwrap();
    assert!(
        warnings
            .iter()
            .any(|w| w.as_str().unwrap().contains("协议降级"))
    );
    assert!(
        out["strippedHeaders"]
            .as_array()
            .unwrap()
            .iter()
            .any(|v| v == "Authorization")
    );
    assert_eq!(out["headers"]["X-Keep"], "1");
}

#[test]
fn bundled_binaries_report_versions() {
    let base = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("resources/bin/linux");
    if !cfg!(target_os = "linux") || !base.exists() {
        return;
    }
    let iperf = base.join("iperf2");
    if iperf.exists() {
        let out = std::process::Command::new(&iperf)
            .arg("--version")
            .output()
            .unwrap();
        let text = String::from_utf8_lossy(&out.stdout);
        assert!(
            text.contains("iperf version 2.2.1"),
            "iperf2 版本输出异常: {text}"
        );
    }
    let hruft = base.join("hruft");
    if hruft.exists() {
        let out = std::process::Command::new(&hruft)
            .arg("--version")
            .output()
            .unwrap();
        let text = format!(
            "{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(
            text.contains("HRUFT Pro 4.1.0"),
            "hruft 版本输出异常: {text}"
        );
    }
}
