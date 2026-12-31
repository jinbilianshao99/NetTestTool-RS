//! 报文辅助工具：编码转换、大小端翻转、数值解码与 CRC/校验和。

use base64::Engine;
use serde_json::{Value, json};

use super::validate::{buffer_to_hex, parse_hex_string};

fn bytes_from_ascii(src: &str) -> Vec<u8> {
    src.chars().map(|c| (c as u32 & 0xFF) as u8).collect()
}

fn decode_base64(src: &str) -> Result<Vec<u8>, String> {
    let norm: String = src.chars().filter(|c| !c.is_whitespace()).collect();
    if norm.is_empty() {
        return Ok(Vec::new());
    }
    let valid = norm
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '/' | '='));
    if !valid || norm.matches('=').count() > 2 || norm.trim_end_matches('=').contains('=') {
        return Err("无效的 Base64 字符串".to_string());
    }
    let mut padded = norm.trim_end_matches('=').to_string();
    while !padded.len().is_multiple_of(4) {
        padded.push('=');
    }
    base64::engine::general_purpose::STANDARD
        .decode(padded.as_bytes())
        .map_err(|_| "无效的 Base64 字符串".to_string())
}

fn ascii_preview(buf: &[u8]) -> String {
    buf.iter()
        .map(|&b| {
            if (32..=126).contains(&b) || b == b'\t' || b == b'\n' || b == b'\r' {
                b as char
            } else {
                '.'
            }
        })
        .collect()
}

/// 数据格式转换：支持 utf8 / ascii / hex / base64 互转。
pub fn convert_data_format(
    input: &str,
    from_format: &str,
    to_format: &str,
) -> Result<Value, String> {
    let buf: Vec<u8> = match from_format.to_ascii_lowercase().as_str() {
        "hex" => parse_hex_string(input)?,
        "base64" => decode_base64(input)?,
        "ascii" => bytes_from_ascii(input),
        _ => input.as_bytes().to_vec(),
    };
    let byte_length = buf.len();
    let output = match to_format.to_ascii_lowercase().as_str() {
        "hex" => buffer_to_hex(&buf, " "),
        "base64" => base64::engine::general_purpose::STANDARD.encode(&buf),
        "ascii" => ascii_preview(&buf),
        _ => String::from_utf8_lossy(&buf).into_owned(),
    };
    Ok(json!({ "ok": true, "output": output, "byteLength": byte_length }))
}

/// 按 2/4/8 字节字宽翻转字节序。
pub fn swap_endian(hex_input: &str, word_size: i64) -> Result<String, String> {
    let size = match word_size {
        2 | 4 | 8 => word_size as usize,
        _ => 2,
    };
    let buf = parse_hex_string(hex_input)?;
    if buf.is_empty() {
        return Ok(String::new());
    }
    if buf.len() % size != 0 {
        return Err(format!(
            "字节数 ({}) 必须是 {} 字节的整数倍",
            buf.len(),
            size
        ));
    }
    let mut swapped = Vec::with_capacity(buf.len());
    for chunk in buf.chunks(size) {
        swapped.extend(chunk.iter().rev().copied());
    }
    Ok(buffer_to_hex(&swapped, " "))
}

fn round_sig(value: f32, digits: i32) -> f64 {
    let v = value as f64;
    if v == 0.0 || !v.is_finite() {
        return v;
    }
    let exp = v.abs().log10().floor();
    let scale = 10f64.powi(digits - 1 - exp as i32);
    (v * scale).round() / scale
}

/// 解码前几个字节为 16/32 位整数与浮点数（大小端）。
pub fn decode_binary_numbers(hex_input: &str) -> Result<Value, String> {
    let buf = parse_hex_string(hex_input)?;
    let mut result = serde_json::Map::new();
    result.insert("byteLength".into(), json!(buf.len()));
    if buf.len() >= 2 {
        let b = [buf[0], buf[1]];
        result.insert("uint16BE".into(), json!(u16::from_be_bytes(b)));
        result.insert("uint16LE".into(), json!(u16::from_le_bytes(b)));
        result.insert("int16BE".into(), json!(i16::from_be_bytes(b)));
        result.insert("int16LE".into(), json!(i16::from_le_bytes(b)));
    }
    if buf.len() >= 4 {
        let b = [buf[0], buf[1], buf[2], buf[3]];
        result.insert("uint32BE".into(), json!(u32::from_be_bytes(b)));
        result.insert("uint32LE".into(), json!(u32::from_le_bytes(b)));
        result.insert("int32BE".into(), json!(i32::from_be_bytes(b)));
        result.insert("int32LE".into(), json!(i32::from_le_bytes(b)));
        result.insert(
            "float32BE".into(),
            json!(round_sig(f32::from_be_bytes(b), 7)),
        );
        result.insert(
            "float32LE".into(),
            json!(round_sig(f32::from_le_bytes(b), 7)),
        );
    }
    Ok(Value::Object(result))
}

/// 计算 CRC-8、CRC-16/MODBUS、CRC-16/CCITT-FALSE、CRC-32、Sum8 与 XOR8。
pub fn compute_checksums(input: &str, encoding: &str) -> Result<Value, String> {
    let buf: Vec<u8> = if encoding.eq_ignore_ascii_case("hex") {
        parse_hex_string(input)?
    } else {
        input.as_bytes().to_vec()
    };
    let mut crc8: u8 = 0x00;
    let mut crc16_modbus: u16 = 0xFFFF;
    let mut crc16_ccitt: u16 = 0xFFFF;
    let mut crc32: u32 = 0xFFFF_FFFF;
    let mut sum8: u8 = 0;
    let mut xor8: u8 = 0;
    for &b in &buf {
        sum8 = sum8.wrapping_add(b);
        xor8 ^= b;
        crc8 ^= b;
        for _ in 0..8 {
            crc8 = if crc8 & 0x80 != 0 {
                (crc8 << 1) ^ 0x07
            } else {
                crc8 << 1
            };
        }
        crc16_modbus ^= u16::from(b);
        for _ in 0..8 {
            crc16_modbus = if crc16_modbus & 1 != 0 {
                (crc16_modbus >> 1) ^ 0xA001
            } else {
                crc16_modbus >> 1
            };
        }
        crc16_ccitt ^= u16::from(b) << 8;
        for _ in 0..8 {
            crc16_ccitt = if crc16_ccitt & 0x8000 != 0 {
                (crc16_ccitt << 1) ^ 0x1021
            } else {
                crc16_ccitt << 1
            };
        }
        crc32 ^= u32::from(b);
        for _ in 0..8 {
            crc32 = if crc32 & 1 != 0 {
                (crc32 >> 1) ^ 0xEDB8_8320
            } else {
                crc32 >> 1
            };
        }
    }
    crc32 ^= 0xFFFF_FFFF;
    let hex2 = |n: u8| format!("{n:02X}");
    let hex4 = |n: u16| format!("{n:04X}");
    let hex8 = |n: u32| format!("{n:08X}");
    let modbus_lo = hex2((crc16_modbus & 0xFF) as u8);
    let modbus_hi = hex2((crc16_modbus >> 8) as u8);
    Ok(json!({
        "byteLength": buf.len(),
        "crc8": format!("0x{}", hex2(crc8)),
        "crc16Modbus": format!("0x{}", hex4(crc16_modbus)),
        "crc16ModbusLE": format!("{modbus_lo} {modbus_hi}"),
        "crc16Ccitt": format!("0x{}", hex4(crc16_ccitt)),
        "crc32": format!("0x{}", hex8(crc32)),
        "sum8": format!("0x{}", hex2(sum8)),
        "xor8": format!("0x{}", hex2(xor8)),
    }))
}

/// 单次解析完成格式转换 + 全套校验和 + 字节序翻转与数值解码。
pub fn analyze_packet_bundle(opts: &Value) -> Result<Value, String> {
    let input = opts.get("input").and_then(Value::as_str).unwrap_or("");
    let from = opts.get("from").and_then(Value::as_str).unwrap_or("hex");
    let to = opts.get("to").and_then(Value::as_str).unwrap_or("base64");
    let word_size = opts.get("wordSize").and_then(Value::as_i64).unwrap_or(2);
    let converted = convert_data_format(input, from, to)?;
    let hex_out = if from.eq_ignore_ascii_case("hex") {
        buffer_to_hex(&parse_hex_string(input)?, " ")
    } else {
        convert_data_format(input, from, "hex")?
            .get("output")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string()
    };
    let checksums = compute_checksums(&hex_out, "hex")?;
    let mut endian = json!({
        "ok": false,
        "swapped": "",
        "decoded": Value::Null,
        "error": Value::Null,
    });
    if !hex_out.is_empty() {
        match swap_endian(&hex_out, word_size) {
            Ok(swapped) => {
                endian = json!({
                    "ok": true,
                    "swapped": swapped,
                    "decoded": decode_binary_numbers(&hex_out).unwrap_or(Value::Null),
                    "error": Value::Null,
                });
            }
            Err(err) => {
                endian = json!({
                    "ok": false,
                    "swapped": "",
                    "decoded": decode_binary_numbers(&hex_out).unwrap_or(Value::Null),
                    "error": err,
                });
            }
        }
    }
    Ok(json!({
        "ok": true,
        "converted": converted,
        "hex": hex_out,
        "checksums": checksums,
        "endian": endian,
    }))
}
