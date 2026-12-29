use serde::Serialize;
use std::path::Path;
use std::process::{Command, Output};

#[cfg(windows)]
use std::os::windows::process::CommandExt;

#[cfg(windows)]
const CREATE_NO_WINDOW: u32 = 0x08000000;

#[derive(Serialize)]
pub struct LogEntry {
    pub record_id: u64,
    pub timestamp: String,
    pub level: u8,
    pub event_id: String,
    pub provider: String,
    pub message: Option<String>,
    pub raw_json: String,
}

fn decode_cp866(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len());
    for &b in bytes {
        let ch = match b {
            0x00..=0x7F => b as char,
            0x80..=0x9F => char::from_u32(0x0410 + (b - 0x80) as u32).unwrap_or('\u{FFFD}'),
            0xA0..=0xAF => char::from_u32(0x0430 + (b - 0xA0) as u32).unwrap_or('\u{FFFD}'),
            0xE0..=0xEF => char::from_u32(0x0440 + (b - 0xE0) as u32).unwrap_or('\u{FFFD}'),
            0xF0 => '\u{0401}',
            0xF1 => '\u{0451}',
            0xFC => '\u{2116}',
            _ => ' ',
        };
        out.push(ch);
    }
    out
}

fn decode_windows_bytes(bytes: &[u8]) -> String {
    if bytes.starts_with(&[0xFF, 0xFE]) {
        let units: Vec<u16> = bytes[2..]
            .chunks_exact(2)
            .map(|c| u16::from_le_bytes([c[0], c[1]]))
            .collect();
        return String::from_utf16_lossy(&units);
    }
    if bytes.len() >= 2 && bytes.iter().take(64).any(|&b| b == 0) {
        let units: Vec<u16> = bytes
            .chunks_exact(2)
            .map(|c| u16::from_le_bytes([c[0], c[1]]))
            .collect();
        return String::from_utf16_lossy(&units);
    }
    match std::str::from_utf8(bytes) {
        Ok(s) => s.to_string(),
        Err(_) => decode_cp866(bytes),
    }
}

fn unescape_xml(input: &str) -> String {
    input
        .replace("&#xD;&#xA;", "\n")
        .replace("&#13;&#10;", "\n")
        .replace("&#xA;", "\n")
        .replace("&#10;", "\n")
        .replace("&#xD;", "")
        .replace("&#13;", "")
        .replace("&quot;", "\"")
        .replace("&apos;", "'")
        .replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&amp;", "&")
        .replace(['\u{200E}', '\u{200F}'], "")
}

fn find_open_tag(xml: &str, tag: &str) -> Option<(usize, usize)> {
    let needle = format!("<{}", tag);
    let mut offset = 0;
    while let Some(pos) = xml[offset..].find(&needle) {
        let abs = offset + pos;
        let after = abs + needle.len();
        if let Some(next) = xml.as_bytes().get(after) {
            if matches!(next, b'>' | b' ' | b'\t' | b'\r' | b'\n' | b'/') {
                let gt_rel = xml[after..].find('>')?;
                return Some((abs, after + gt_rel));
            }
        }
        offset = after;
    }
    None
}

fn extract_tag<'a>(xml: &'a str, tag: &str) -> Option<&'a str> {
    let (_, gt_idx) = find_open_tag(xml, tag)?;
    if gt_idx > 0 && xml.as_bytes()[gt_idx - 1] == b'/' {
        return None;
    }
    let content_start = &xml[gt_idx + 1..];
    let close = format!("</{}>", tag);
    let end_idx = content_start.find(&close)?;
    Some(&content_start[..end_idx])
}

fn extract_attr_from_header<'a>(header: &'a str, attr: &str) -> Option<&'a str> {
    for quote in ['"', '\''] {
        let key = format!("{}={}", attr, quote);
        let mut offset = 0;
        while let Some(pos) = header[offset..].find(&key) {
            let abs = offset + pos;
            if abs > 0 && header.as_bytes()[abs - 1].is_ascii_whitespace() {
                let val_start = &header[abs + key.len()..];
                let end = val_start.find(quote)?;
                return Some(&val_start[..end]);
            }
            offset = abs + key.len();
        }
    }
    None
}

fn extract_attr<'a>(xml: &'a str, tag: &str, attr: &str) -> Option<&'a str> {
    let (start_idx, gt_idx) = find_open_tag(xml, tag)?;
    extract_attr_from_header(&xml[start_idx..gt_idx], attr)
}

fn extract_event_data(event_xml: &str) -> Option<String> {
    let block = extract_tag(event_xml, "EventData")?;
    let mut parts = Vec::new();
    let mut cursor = block;

    while let Some((start_idx, gt_idx)) = find_open_tag(cursor, "Data") {
        if gt_idx > 0 && cursor.as_bytes()[gt_idx - 1] == b'/' {
            cursor = &cursor[gt_idx + 1..];
            continue;
        }
        let header = &cursor[start_idx..gt_idx];
        let name_attr = extract_attr_from_header(header, "Name");
        let after_open = &cursor[gt_idx + 1..];
        let Some(end_idx) = after_open.find("</Data>") else {
            break;
        };
        let raw_val = unescape_xml(after_open[..end_idx].trim());
        if !raw_val.is_empty() {
            match name_attr {
                Some(name) if !name.is_empty() => parts.push(format!("{}: {}", name, raw_val)),
                _ => parts.push(raw_val),
            }
        }
        cursor = &after_open[end_idx + "</Data>".len()..];
    }

    if parts.is_empty() {
        None
    } else {
        Some(parts.join("\n"))
    }
}

fn parse_events_xml(raw: &str) -> Vec<LogEntry> {
    let mut entries = Vec::new();
    let mut cursor = raw;

    while let Some(start) = cursor.find("<Event ") {
        let slice = &cursor[start..];
        let Some(end_rel) = slice.find("</Event>") else {
            break;
        };
        let end_idx = end_rel + "</Event>".len();
        let event_xml = &slice[..end_idx];
        cursor = &slice[end_idx..];

        let record_id = extract_tag(event_xml, "EventRecordID")
            .and_then(|v| v.trim().parse::<u64>().ok())
            .unwrap_or(0);

        let timestamp = extract_attr(event_xml, "TimeCreated", "SystemTime")
            .unwrap_or("")
            .to_string();

        let level = extract_tag(event_xml, "Level")
            .and_then(|v| v.trim().parse::<u8>().ok())
            .unwrap_or(4);

        let event_id = extract_tag(event_xml, "EventID")
            .unwrap_or("0")
            .trim()
            .to_string();

        let provider = extract_attr(event_xml, "Provider", "Name")
            .map(unescape_xml)
            .unwrap_or_else(|| "\u{041D}еизвестно".to_string());

        let message = extract_tag(event_xml, "Message")
            .map(|m| unescape_xml(m.trim()))
            .filter(|m| !m.is_empty())
            .or_else(|| extract_event_data(event_xml));

        entries.push(LogEntry {
            record_id,
            timestamp,
            level,
            event_id,
            provider,
            message,
            raw_json: event_xml.to_string(),
        });
    }

    entries
}

fn validate_target(log_name: &str) -> Result<bool, String> {
    let trimmed = log_name.trim();
    if trimmed.is_empty() {
        return Err("\u{0418}мя журнала не может быть пустым".to_string());
    }
    if trimmed.to_lowercase().ends_with(".evtx") {
        if !Path::new(trimmed).is_file() {
            return Err(format!("\u{0424}айл не найден: {}", trimmed));
        }
        return Ok(true);
    }
    let valid = !trimmed.starts_with('/') && trimmed
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '/' | ' ' | '.'));
    if !valid {
        return Err("\u{041D}едопустимое имя журнала".to_string());
    }
    Ok(false)
}

fn run_wevtutil(target: &str, is_file: bool, limit: usize, format: &str) -> Result<Output, String> {
    let mut cmd = Command::new("wevtutil");
    cmd.arg("qe").arg(target);
    if is_file {
        cmd.arg("/lf:true");
    }
    cmd.arg(format!("/c:{}", limit))
        .arg("/rd:true")
        .arg(format!("/f:{}", format))
        .arg("/uni:true");

    #[cfg(windows)]
    cmd.creation_flags(CREATE_NO_WINDOW);

    cmd.output()
        .map_err(|e| format!("\u{041D}е удалось запустить wevtutil: {}", e))
}

#[tauri::command]
async fn load_logs(log_name: String, limit: usize) -> Result<Vec<LogEntry>, String> {
    let clamped_limit = limit.clamp(1, 2000);
    let trimmed = log_name.trim().to_string();
    let is_file = validate_target(&trimmed)?;

    tauri::async_runtime::spawn_blocking(move || {
        let output = run_wevtutil(&trimmed, is_file, clamped_limit, "RenderedXml")?;
        let stdout = decode_windows_bytes(&output.stdout);
        let stderr = decode_windows_bytes(&output.stderr).trim().to_string();
        let entries = parse_events_xml(&stdout);

        let trailing = stdout.rfind("</Event>").map(|i| &stdout[i + "</Event>".len()..]).unwrap_or(&stdout);
        let render_error = trailing.contains("Failed to render")
            || stderr.contains("Failed to render")
            || (output.status.success() && entries.is_empty() && !stdout.trim().is_empty());

        if output.status.success() && !render_error {
            return Ok(entries);
        }

        let access_denied = {
            let low = stderr.to_lowercase();
            low.contains("\u{043E}тказано в доступе") || low.contains("access is denied")
        };

        if render_error || (!output.status.success() && !access_denied && is_file) {
            let fallback = run_wevtutil(&trimmed, is_file, clamped_limit, "xml")?;
            if fallback.status.success() {
                let fb_stdout = decode_windows_bytes(&fallback.stdout);
                let fb_entries = parse_events_xml(&fb_stdout);
                if !fb_entries.is_empty() || fb_stdout.trim().is_empty() {
                    return Ok(fb_entries);
                }
            }
        }

        if !output.status.success() {
            return Err(if stderr.is_empty() {
                "\u{041E}шибка чтения журнала (возможно, требуются права администратора)".to_string()
            } else {
                stderr
            });
        }

        Err(stdout.trim().to_string())
    })
    .await
    .map_err(|e| format!("\u{041E}шибка фонового потока: {}", e))?
}

#[tauri::command]
async fn pick_evtx_file() -> Result<Option<String>, String> {
    tauri::async_runtime::spawn_blocking(|| {
        rfd::FileDialog::new()
            .set_title("\u{041E}ткрыть файл журнала (.evtx)")
            .add_filter("\u{0416}урналы событий Windows", &["evtx"])
            .pick_file()
            .map(|p| p.to_string_lossy().into_owned())
    })
    .await
    .map_err(|e| format!("\u{041E}шибка фонового потока: {}", e))
}

#[tauri::command]
async fn restart_as_admin(app: tauri::AppHandle) -> Result<(), String> {
    #[cfg(windows)]
    {
        let exe = std::env::current_exe()
            .map_err(|e| format!("\u{041D}е удалось определить путь к приложению: {}", e))?;

        let status = tauri::async_runtime::spawn_blocking(move || {
            Command::new("powershell")
                .args([
                    "-NoProfile",
                    "-NonInteractive",
                    "-WindowStyle",
                    "Hidden",
                    "-Command",
                    "Start-Process -FilePath $env:EVENT_RADAR_EXE -Verb RunAs -ErrorAction Stop",
                ])
                .env("EVENT_RADAR_EXE", exe)
                .creation_flags(CREATE_NO_WINDOW)
                .status()
                .map_err(|e| format!("\u{041D}е удалось перезапустить с правами администратора: {}", e))
        })
        .await
        .map_err(|e| format!("\u{041E}шибка фонового потока: {}", e))??;

        if !status.success() {
            return Err("\u{0417}апрос прав администратора отменён".to_string());
        }

        app.exit(0);
        Ok(())
    }
    #[cfg(not(windows))]
    {
        let _ = app;
        Err("\u{041F}ерезапуск от администратора доступен только на Windows".to_string())
    }
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    tauri::Builder::default()
        .plugin(tauri_plugin_opener::init())
        .invoke_handler(tauri::generate_handler![load_logs, pick_evtx_file, restart_as_admin])
        .run(tauri::generate_context!())
        .expect("error while running tauri application");
}