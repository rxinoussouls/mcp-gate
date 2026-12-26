use anyhow::{Context, Result};
use serde_json::{Map, Value, json};

use crate::config::FoldingSettings;
use crate::storage::Storage;
use crate::types::FoldChunk;

const PREVIEW_HEAD_BYTES: usize = 600;
const PREVIEW_TAIL_BYTES: usize = 400;

#[derive(Debug, Clone)]
pub struct FoldResult {
    pub returned_value: Value,
    pub raw_bytes: usize,
    pub returned_bytes: usize,
    pub fold_id: Option<String>,
    pub stripped_blobs: usize,
}

pub struct ContextFolder;

impl ContextFolder {
    pub fn fold_value(
        storage: &Storage,
        cfg: &FoldingSettings,
        server: &str,
        tool: &str,
        value: &Value,
    ) -> Result<FoldResult> {
        let raw_serialized =
            serde_json::to_string(value).context("failed to serialize raw tool output")?;
        let raw_bytes = raw_serialized.len();

        let mut stripped_blobs = 0usize;
        let sanitized = if cfg.strip_base64_blobs {
            strip_base64_recursive(value, None, cfg.min_base64_chars, &mut stripped_blobs)
        } else {
            value.clone()
        };

        let sanitized_serialized = serde_json::to_string(&sanitized)
            .context("failed to serialize sanitized tool output")?;
        let sanitized_bytes = sanitized_serialized.len();

        if !cfg.enabled || sanitized_bytes <= cfg.max_inline_bytes {
            return Ok(FoldResult {
                returned_value: sanitized,
                raw_bytes,
                returned_bytes: sanitized_bytes,
                fold_id: None,
                stripped_blobs,
            });
        }

        let readable_text = extract_readable_text(&sanitized, &sanitized_serialized);
        let chunk_size = cfg.chunk_bytes.max(64);
        let chunks = chunk_utf8_text(&readable_text, chunk_size);
        let preview_text = build_head_tail_preview(&readable_text);

        let payload = storage.store_folded(
            server,
            tool,
            raw_bytes,
            stripped_blobs,
            &preview_text,
            &chunks,
        )?;

        let summary_text = format!(
            "[MCP-Gate Folded Output]\n\
             fold_id: {}\n\
             source: {}:{}\n\
             raw_bytes: {} | stripped_blobs: {} | chunks: {}\n\
             recall: call gate_recall_context(fold_id=\"{}\", query=\"<keywords>\", offset=0, limit=3)\n\n\
             --- Preview ---\n{}",
            payload.fold_id,
            server,
            tool,
            raw_bytes,
            stripped_blobs,
            payload.chunk_count,
            payload.fold_id,
            preview_text
        );

        let is_error = value
            .get("isError")
            .and_then(Value::as_bool)
            .unwrap_or(false);

        let mut returned_value = json!({
            "content": [
                {
                    "type": "text",
                    "text": summary_text
                }
            ],
            "_meta": {
                "folded": true,
                "fold_id": payload.fold_id,
                "raw_bytes": raw_bytes,
                "stripped_blobs": stripped_blobs,
                "chunk_count": payload.chunk_count
            }
        });
        if is_error && let Some(obj) = returned_value.as_object_mut() {
            obj.insert("isError".to_string(), Value::Bool(true));
        }

        let returned_bytes = serde_json::to_string(&returned_value)
            .context("failed to serialize folded summary")?
            .len();

        Ok(FoldResult {
            returned_value,
            raw_bytes,
            returned_bytes,
            fold_id: Some(payload.fold_id),
            stripped_blobs,
        })
    }
}

fn strip_base64_recursive(
    value: &Value,
    key_hint: Option<&str>,
    min_chars: usize,
    stripped_count: &mut usize,
) -> Value {
    match value {
        Value::String(s) => {
            Value::String(strip_base64_string(s, key_hint, min_chars, stripped_count))
        }
        Value::Array(arr) => Value::Array(
            arr.iter()
                .map(|v| strip_base64_recursive(v, None, min_chars, stripped_count))
                .collect(),
        ),
        Value::Object(map) => {
            let is_media_object = map
                .get("type")
                .and_then(Value::as_str)
                .is_some_and(|t| matches!(t, "image" | "audio" | "blob" | "binary"))
                || map.contains_key("mimeType");

            let mut out = Map::with_capacity(map.len());
            for (k, v) in map {
                let hint = if is_media_object && k == "data" {
                    Some("media_data")
                } else {
                    Some(k.as_str())
                };
                out.insert(
                    k.clone(),
                    strip_base64_recursive(v, hint, min_chars, stripped_count),
                );
            }
            Value::Object(out)
        }
        _ => value.clone(),
    }
}

fn strip_base64_string(
    s: &str,
    key_hint: Option<&str>,
    min_chars: usize,
    stripped_count: &mut usize,
) -> String {
    let threshold = min_chars.max(1);
    if s.len() < threshold {
        return s.to_string();
    }

    if let Some((mime, payload)) = parse_standalone_data_uri(s)
        && non_ws_len(payload) >= threshold
        && is_base64_charset(payload)
    {
        *stripped_count += 1;
        return format!(
            "[base64 data-uri stripped: {}, {} chars]",
            mime,
            payload.len()
        );
    }

    let is_blob_key = key_hint.is_some_and(|k| {
        let kl = k.to_ascii_lowercase();
        matches!(
            kl.as_str(),
            "media_data" | "data" | "base64" | "blob" | "image" | "audio" | "bytes" | "binary"
        )
    });

    if is_likely_raw_base64(s, threshold, is_blob_key) {
        *stripped_count += 1;
        return format!("[base64 blob stripped: {} chars]", s.len());
    }

    if s.contains(";base64,") {
        return strip_embedded_data_uris(s, threshold, stripped_count);
    }

    s.to_string()
}

fn parse_standalone_data_uri(s: &str) -> Option<(&str, &str)> {
    let trimmed = s.trim();
    let rest = trimmed
        .strip_prefix("data:")
        .or_else(|| trimmed.strip_prefix("DATA:"))?;
    let marker = ";base64,";
    let idx = rest.find(marker)?;
    let mime = &rest[..idx];
    let payload = &rest[idx + marker.len()..];
    Some((
        if mime.is_empty() {
            "application/octet-stream"
        } else {
            mime
        },
        payload,
    ))
}

fn strip_embedded_data_uris(s: &str, threshold: usize, stripped_count: &mut usize) -> String {
    let mut result = String::with_capacity(s.len());
    let mut cursor = 0usize;

    while let Some(rel_data) = s[cursor..].find("data:") {
        let start = cursor + rel_data;
        let after_data = &s[start + 5..];
        let Some(rel_b64) = after_data.find(";base64,") else {
            result.push_str(&s[cursor..start + 5]);
            cursor = start + 5;
            continue;
        };

        // Guard against false match far away from `data:`
        if rel_b64 > 128 {
            result.push_str(&s[cursor..start + 5]);
            cursor = start + 5;
            continue;
        }

        let mime = &after_data[..rel_b64];
        let payload_start = start + 5 + rel_b64 + 8;
        let payload_len = s[payload_start..]
            .bytes()
            .take_while(|&b| is_base64_byte(b))
            .count();

        if payload_len >= threshold {
            result.push_str(&s[cursor..start]);
            *stripped_count += 1;
            let mime_label = if mime.is_empty() {
                "application/octet-stream"
            } else {
                mime
            };
            result.push_str(&format!(
                "[base64 data-uri stripped: {}, {} chars]",
                mime_label, payload_len
            ));
            cursor = payload_start + payload_len;
        } else {
            result.push_str(&s[cursor..payload_start + payload_len]);
            cursor = payload_start + payload_len;
        }
    }

    result.push_str(&s[cursor..]);
    result
}

fn non_ws_len(s: &str) -> usize {
    s.bytes().filter(|&b| b != b'\r' && b != b'\n').count()
}

fn is_base64_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'=' | b'-' | b'_')
}

fn is_base64_charset(s: &str) -> bool {
    let mut has_b64 = false;
    for b in s.bytes() {
        if b == b'\r' || b == b'\n' {
            continue;
        }
        if !is_base64_byte(b) {
            return false;
        }
        has_b64 = true;
    }
    has_b64
}

fn is_likely_raw_base64(s: &str, threshold: usize, is_blob_key: bool) -> bool {
    let mut count = 0usize;
    let mut has_upper = false;
    let mut has_lower = false;
    let mut has_digit = false;
    let mut has_symbol = false;

    for b in s.bytes() {
        if b == b'\r' || b == b'\n' {
            continue;
        }
        if !is_base64_byte(b) {
            return false;
        }
        count += 1;
        if b.is_ascii_uppercase() {
            has_upper = true;
        } else if b.is_ascii_lowercase() {
            has_lower = true;
        } else if b.is_ascii_digit() {
            has_digit = true;
        } else {
            has_symbol = true;
        }
    }

    if count < threshold {
        return false;
    }

    if is_blob_key {
        return true;
    }

    let classes = usize::from(has_upper)
        + usize::from(has_lower)
        + usize::from(has_digit)
        + usize::from(has_symbol);
    classes >= 2
}

fn extract_readable_text(value: &Value, fallback_json: &str) -> String {
    if let Some(content) = value.get("content").and_then(Value::as_array)
        && !content.is_empty()
    {
        let mut parts = Vec::with_capacity(content.len());
        let mut extracted_any_text = false;
        for item in content {
            if item.get("type").and_then(Value::as_str) == Some("text")
                && let Some(text) = item.get("text").and_then(Value::as_str)
            {
                parts.push(text.to_string());
                extracted_any_text = true;
            } else if let Ok(s) = serde_json::to_string_pretty(item) {
                parts.push(s);
            }
        }
        if extracted_any_text {
            return parts.join("\n\n");
        }
    }

    serde_json::to_string_pretty(value).unwrap_or_else(|_| fallback_json.to_string())
}

fn chunk_utf8_text(text: &str, max_chunk_bytes: usize) -> Vec<FoldChunk> {
    if text.is_empty() {
        return Vec::new();
    }

    let limit = max_chunk_bytes.max(1);
    let mut chunks = Vec::new();
    let mut offset = 0usize;
    let mut chunk_index = 0usize;

    while offset < text.len() {
        let remaining = text.len() - offset;
        if remaining <= limit {
            chunks.push(FoldChunk {
                chunk_index,
                content: text[offset..].to_string(),
                byte_offset: offset,
            });
            break;
        }

        let target_end = offset + limit;
        let mut end = floor_char_boundary(text, target_end);

        // Ensure forward progress even if limit < single UTF-8 char width
        if end <= offset {
            end = next_char_boundary(text, offset);
        } else {
            // Prefer splitting on a newline near the end of the chunk (last 20%)
            let min_soft = floor_char_boundary(text, offset + (limit * 4) / 5);
            if min_soft > offset
                && min_soft < end
                && let Some(rel_nl) = text[min_soft..end].rfind('\n')
            {
                let candidate = min_soft + rel_nl + 1;
                if candidate > offset && text.is_char_boundary(candidate) {
                    end = candidate;
                }
            }
        }

        chunks.push(FoldChunk {
            chunk_index,
            content: text[offset..end].to_string(),
            byte_offset: offset,
        });

        offset = end;
        chunk_index += 1;
    }

    chunks
}

fn build_head_tail_preview(text: &str) -> String {
    if text.len() <= PREVIEW_HEAD_BYTES + PREVIEW_TAIL_BYTES + 64 {
        return text.to_string();
    }

    let head_end = floor_char_boundary(text, PREVIEW_HEAD_BYTES);
    let tail_start = ceil_char_boundary(text, text.len().saturating_sub(PREVIEW_TAIL_BYTES));

    if head_end >= tail_start {
        return text.to_string();
    }

    let omitted = tail_start.saturating_sub(head_end);
    format!(
        "{}\n\n... [{} bytes omitted] ...\n\n{}",
        &text[..head_end],
        omitted,
        &text[tail_start..]
    )
}

fn floor_char_boundary(s: &str, mut idx: usize) -> usize {
    if idx >= s.len() {
        return s.len();
    }
    while idx > 0 && !s.is_char_boundary(idx) {
        idx -= 1;
    }
    idx
}

fn ceil_char_boundary(s: &str, mut idx: usize) -> usize {
    if idx >= s.len() {
        return s.len();
    }
    while idx < s.len() && !s.is_char_boundary(idx) {
        idx += 1;
    }
    idx
}

fn next_char_boundary(s: &str, offset: usize) -> usize {
    s[offset..]
        .chars()
        .next()
        .map_or(s.len(), |ch| offset + ch.len_utf8())
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use super::*;

    fn test_cfg() -> FoldingSettings {
        FoldingSettings {
            enabled: true,
            max_inline_bytes: 512,
            chunk_bytes: 200,
            strip_base64_blobs: true,
            min_base64_chars: 128,
        }
    }

    #[test]
    fn small_payload_passes_through_unfolded() -> Result<()> {
        let storage = Storage::open(Path::new(":memory:"))?;
        let cfg = test_cfg();
        let val = json!({
            "content": [{ "type": "text", "text": "hello world" }]
        });

        let res = ContextFolder::fold_value(&storage, &cfg, "demo", "ping", &val)?;
        assert!(res.fold_id.is_none());
        assert_eq!(res.stripped_blobs, 0);
        assert_eq!(res.returned_value, val);
        assert_eq!(res.raw_bytes, res.returned_bytes);
        Ok(())
    }

    #[test]
    fn strips_raw_and_data_uri_base64_blobs() -> Result<()> {
        let storage = Storage::open(Path::new(":memory:"))?;
        let cfg = test_cfg();

        let raw_b64 = "A".repeat(256);
        let data_uri = format!("data:image/png;base64,{}", "iVBORw0KGgo".repeat(30));
        let val = json!({
            "content": [
                { "type": "image", "mimeType": "image/png", "data": raw_b64 },
                { "type": "text", "text": format!("Preview: {}", data_uri) }
            ]
        });

        let res = ContextFolder::fold_value(&storage, &cfg, "browser", "screenshot", &val)?;
        assert_eq!(res.stripped_blobs, 2);
        assert!(res.fold_id.is_none());
        assert!(res.returned_bytes < res.raw_bytes);

        let serialized = serde_json::to_string(&res.returned_value)?;
        assert!(serialized.contains("base64 blob stripped"));
        assert!(serialized.contains("base64 data-uri stripped: image/png"));
        Ok(())
    }

    #[test]
    fn oversized_payload_folds_and_recalls_via_fts5() -> Result<()> {
        let storage = Storage::open(Path::new(":memory:"))?;
        let cfg = test_cfg();

        let mut lines = Vec::new();
        for i in 0..80 {
            if i == 42 {
                lines.push("Line 42: CRITICAL_NEEDLE_TOKEN found in subsystem alpha".to_string());
            } else {
                lines.push(format!(
                    "Line {i}: routine diagnostic heartbeat payload data"
                ));
            }
        }
        let big_text = lines.join("\n");
        let val = json!({
            "content": [{ "type": "text", "text": big_text }]
        });

        let res = ContextFolder::fold_value(&storage, &cfg, "logs", "dump", &val)?;
        let fold_id = res
            .fold_id
            .as_deref()
            .ok_or_else(|| anyhow::anyhow!("expected fold_id"))?;
        assert!(res.returned_bytes < res.raw_bytes);
        assert_eq!(res.returned_value["_meta"]["folded"], json!(true));
        assert_eq!(res.returned_value["_meta"]["fold_id"], json!(fold_id));

        let summary_text = res.returned_value["content"][0]["text"]
            .as_str()
            .ok_or_else(|| anyhow::anyhow!("expected summary text"))?;
        assert!(summary_text.contains(fold_id));
        assert!(summary_text.contains("gate_recall_context"));

        let hits = storage.recall_folded(fold_id, Some("CRITICAL_NEEDLE_TOKEN"), 0, 5)?;
        assert_eq!(hits.len(), 1);
        assert!(hits[0].content.contains("Line 42"));
        Ok(())
    }

    #[test]
    fn utf8_multibyte_thai_and_emoji_chunking_never_panics() -> Result<()> {
        let storage = Storage::open(Path::new(":memory:"))?;
        let cfg = FoldingSettings {
            enabled: true,
            max_inline_bytes: 200,
            chunk_bytes: 73, // deliberately not divisible by 3 (Thai) or 4 (emoji)
            strip_base64_blobs: true,
            min_base64_chars: 128,
        };

        let thai_text = "สวัสดีครับ ทดสอบการตัดข้อความภาษาไทยและอิโมจิ 🚀🔥✨ ".repeat(40);
        let val = json!({
            "content": [{ "type": "text", "text": thai_text }]
        });

        let res = ContextFolder::fold_value(&storage, &cfg, "i18n", "thai_doc", &val)?;
        let fold_id = res
            .fold_id
            .as_deref()
            .ok_or_else(|| anyhow::anyhow!("expected fold_id for oversized Thai text"))?;

        let all_chunks = storage.recall_folded(fold_id, None, 0, 1000)?;
        assert!(all_chunks.len() > 2);

        let reassembled: String = all_chunks.iter().map(|c| c.content.as_str()).collect();
        assert_eq!(reassembled, thai_text);

        for chunk in &all_chunks {
            assert!(thai_text.is_char_boundary(chunk.byte_offset));
        }

        let tiny_chunks = chunk_utf8_text("กข🚀ค", 2);
        let joined: String = tiny_chunks.iter().map(|c| c.content.as_str()).collect();
        assert_eq!(joined, "กข🚀ค");
        Ok(())
    }

    #[test]
    fn folded_oversized_error_preserves_is_error_true() -> Result<()> {
        let storage = Storage::open(Path::new(":memory:"))?;
        let cfg = test_cfg();

        let big_error = "FATAL: upstream stack trace frame\n".repeat(60);
        let val = json!({
            "isError": true,
            "content": [{ "type": "text", "text": big_error }]
        });

        let res = ContextFolder::fold_value(&storage, &cfg, "svc", "fail_loudly", &val)?;
        assert!(res.fold_id.is_some());
        assert_eq!(res.returned_value["_meta"]["folded"], json!(true));
        assert_eq!(res.returned_value["isError"], json!(true));
        Ok(())
    }
}
