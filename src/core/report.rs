//! 可离线浏览/打印的独立 HTML 测试报告（严格转义防 XSS）。

use serde_json::Value;

fn esc(value: &Value) -> String {
    let text = match value {
        Value::Null => String::new(),
        Value::String(s) => s.clone(),
        other => other.to_string(),
    };
    text.chars()
        .map(|ch| match ch {
            '&' => "&amp;".to_string(),
            '<' => "&lt;".to_string(),
            '>' => "&gt;".to_string(),
            '"' => "&quot;".to_string(),
            '\'' => "&#39;".to_string(),
            other => other.to_string(),
        })
        .collect()
}

fn esc_str(value: &str) -> String {
    esc(&Value::String(value.to_string()))
}

/// 生成 HTML 测试报告。
pub fn generate_html_report(report: &Value) -> String {
    let r = report;
    let title = r
        .get("title")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .unwrap_or("NetTestTool Pro 测试报告");
    let title_html = esc_str(title);
    let created_at = r
        .get("timestamp")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .unwrap_or_else(|| chrono::Utc::now().to_rfc3339());
    let cancelled = r.get("cancelled").and_then(Value::as_bool).unwrap_or(false)
        || r.get("status").and_then(Value::as_str) == Some("cancelled")
        || r.get("verdict").and_then(Value::as_str) == Some("CANCELLED");
    let passed = r.get("passed").and_then(Value::as_bool);
    let status_text = if cancelled {
        "已取消 (CANCELLED)".to_string()
    } else if passed == Some(false) {
        "未通过 (FAIL)".to_string()
    } else if passed == Some(true) {
        "通过 (PASS)".to_string()
    } else {
        "已完成".to_string()
    };
    let status_color = if cancelled {
        "#f59e0b"
    } else if passed == Some(false) {
        "#ef4444"
    } else {
        "#10b981"
    };

    let mut meta_rows = String::new();
    if let Some(Value::Object(params)) = r.get("params") {
        for (k, v) in params {
            let val = match v {
                Value::Object(_) | Value::Array(_) => v.to_string(),
                Value::String(s) => s.clone(),
                other => other.to_string(),
            };
            meta_rows.push_str(&format!(
                "<tr><th>{}</th><td>{}</td></tr>",
                esc_str(k),
                esc_str(&val)
            ));
        }
    }
    let mut metric_rows = String::new();
    if let Some(Value::Object(metrics)) = r.get("metrics") {
        for (k, v) in metrics {
            let val = match v {
                Value::String(s) => s.clone(),
                other => other.to_string(),
            };
            metric_rows.push_str(&format!(
                "<div class=\"kpi\"><div class=\"kpi-k\">{}</div><div class=\"kpi-v\">{}</div></div>",
                esc_str(k),
                esc_str(&val)
            ));
        }
    }

    let mut step_rows = String::new();
    if let Some(Value::Array(steps)) = r.get("steps")
        && !steps.is_empty()
    {
        let mut rows = String::new();
        for (idx, s) in steps.iter().enumerate() {
            let step_cancelled = s.get("cancelled").and_then(Value::as_bool).unwrap_or(false)
                || s.get("status").and_then(Value::as_str) == Some("cancelled")
                || s.get("verdict").and_then(Value::as_str) == Some("CANCELLED");
            let step_unknown = s.get("status").and_then(Value::as_str) == Some("unknown")
                || s.get("verdict").and_then(Value::as_str) == Some("UNKNOWN");
            let step_passed = s.get("passed").and_then(Value::as_bool).unwrap_or(false);
            let step_color = if step_cancelled || step_unknown {
                "#f59e0b"
            } else if step_passed {
                "#10b981"
            } else {
                "#ef4444"
            };
            let step_label = if step_cancelled {
                "CANCELLED"
            } else if step_unknown {
                "UNKNOWN"
            } else if step_passed {
                "PASS"
            } else {
                "FAIL"
            };
            let name = s
                .get("name")
                .or_else(|| s.get("type"))
                .map(esc)
                .unwrap_or_default();
            rows.push_str(&format!(
                "<tr><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td style=\"color:{step_color};font-weight:600\">{step_label}</td></tr>",
                idx + 1,
                name,
                s.get("target").map(esc).unwrap_or_default(),
                s.get("summary").map(esc).unwrap_or_default(),
            ));
        }
        step_rows = format!(
            "<h2>执行明细</h2><table><thead><tr><th>#</th><th>测试项</th><th>目标 / 参数</th><th>结果摘要</th><th>验收</th></tr></thead><tbody>{rows}</tbody></table>"
        );
    }

    let log_block = match r.get("logs") {
        Some(Value::Array(lines)) => {
            let joined = lines
                .iter()
                .map(|v| match v {
                    Value::String(s) => s.clone(),
                    other => other.to_string(),
                })
                .collect::<Vec<_>>()
                .join("\n");
            format!("<h2>原始日志</h2><pre>{}</pre>", esc_str(&joined))
        }
        Some(Value::String(s)) => format!("<h2>原始日志</h2><pre>{}</pre>", esc_str(s)),
        _ => String::new(),
    };

    let category = r
        .get("category")
        .and_then(Value::as_str)
        .unwrap_or("测试记录");
    let metrics_section = if metric_rows.is_empty() {
        String::new()
    } else {
        format!("<h2>核心指标</h2><div class=\"kpis\">{metric_rows}</div>")
    };
    let meta_section = if meta_rows.is_empty() {
        String::new()
    } else {
        format!("<h2>测试参数</h2><table><tbody>{meta_rows}</tbody></table>")
    };

    format!(
        "<!DOCTYPE html>\n<html lang=\"zh-CN\">\n<head>\n<meta charset=\"UTF-8\">\n<title>{}</title>\n<style>\n  body {{ font-family: -apple-system, BlinkMacSystemFont, \"Segoe UI\", sans-serif; background: #0b0f14; color: #e6edf3; margin: 0; padding: 32px; line-height: 1.6; }}\n  .wrap {{ max-width: 960px; margin: 0 auto; background: #141a22; border: 1px solid #263140; border-radius: 12px; padding: 28px 32px; }}\n  .head {{ display: flex; justify-content: space-between; align-items: center; border-bottom: 1px solid #263140; padding-bottom: 16px; margin-bottom: 20px; }}\n  h1 {{ margin: 0; font-size: 20px; }}\n  .meta {{ color: #8b949e; font-size: 13px; margin-top: 4px; }}\n  .badge {{ padding: 4px 12px; border-radius: 999px; font-weight: 600; font-size: 13px; color: #fff; background: {status_color}; }}\n  h2 {{ font-size: 15px; margin: 22px 0 10px; color: #22b8cf; }}\n  .kpis {{ display: grid; grid-template-columns: repeat(auto-fill, minmax(180px, 1fr)); gap: 12px; }}\n  .kpi {{ background: #0e1319; border: 1px solid #263140; border-radius: 8px; padding: 12px 14px; }}\n  .kpi-k {{ font-size: 12px; color: #8b949e; }}\n  .kpi-v {{ font-size: 17px; font-weight: 600; font-family: monospace; margin-top: 4px; }}\n  table {{ width: 100%; border-collapse: collapse; font-size: 13px; }}\n  th, td {{ border: 1px solid #263140; padding: 8px 12px; text-align: left; }}\n  th {{ background: #10161e; color: #9aa7b4; }}\n  pre {{ background: #0a0e13; border: 1px solid #263140; border-radius: 8px; padding: 14px; overflow-x: auto; font-size: 12px; color: #c9d1d9; }}\n  @media print {{ body {{ background: #fff; color: #111; }} .wrap {{ border: none; background: #fff; }} .kpi, pre, th {{ background: #f6f8fa; color: #111; }} }}\n</style>\n</head>\n<body>\n<div class=\"wrap\">\n  <div class=\"head\">\n    <div><h1>{title_html}</h1><div class=\"meta\">类型: {} · 生成时间: {}</div></div>\n    <span class=\"badge\">{status_text}</span>\n  </div>\n  {metrics_section}\n  {meta_section}\n  {step_rows}\n  {log_block}\n</div>\n</body>\n</html>",
        esc_str(title),
        esc_str(category),
        esc_str(&created_at),
    )
}
