use std::error::Error;
use std::fs;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;
use std::thread;
use std::time::Duration;

const DASHBOARD_HTML: &str = include_str!("../assets/dashboard.html");

#[derive(Debug, Clone)]
pub struct WebOptions {
    pub dir: PathBuf,
    pub host: String,
    pub port: u16,
    pub open: bool,
}

pub fn run(opts: WebOptions) -> Result<(), Box<dyn Error>> {
    let addr = format!("{}:{}", opts.host, opts.port);
    let listener = TcpListener::bind(&addr)?;
    let url = format!("http://{addr}/");
    println!("WiFi Atlas live dashboard: {url}");
    println!("Watching: {}", opts.dir.display());
    println!("Press Ctrl+C to stop.");
    if opts.open {
        open_browser(&url);
    }
    let dir = Arc::new(opts.dir);
    for stream in listener.incoming() {
        match stream {
            Ok(stream) => {
                let dir = Arc::clone(&dir);
                thread::spawn(move || handle_connection(stream, &dir));
            }
            Err(error) => eprintln!("connection error: {error}"),
        }
    }
    Ok(())
}

fn open_browser(url: &str) {
    #[cfg(target_os = "macos")]
    let _ = Command::new("open").arg(url).spawn();
    #[cfg(target_os = "windows")]
    let _ = Command::new("cmd").args(["/C", "start", url]).spawn();
    #[cfg(all(unix, not(target_os = "macos")))]
    let _ = Command::new("xdg-open").arg(url).spawn();
}

fn tail_file(path: &Path, max_lines: usize) -> Vec<u8> {
    let text = fs::read_to_string(path).unwrap_or_default();
    let lines: Vec<&str> = text.lines().collect();
    let start = lines.len().saturating_sub(max_lines);
    lines[start..].join("\n").into_bytes()
}

fn merge_state_with_control(state_bytes: &[u8], dir: &Path) -> Vec<u8> {
    let Ok(mut state) = serde_json::from_slice::<serde_json::Value>(state_bytes) else {
        return state_bytes.to_vec();
    };
    let Ok(control_bytes) = fs::read(dir.join("control.json")) else {
        return state_bytes.to_vec();
    };
    let Ok(control) = serde_json::from_slice::<serde_json::Value>(&control_bytes) else {
        return state_bytes.to_vec();
    };
    if let Some(object) = state.as_object_mut() {
        if let Some(value) = control.get("deauth_enabled").and_then(|v| v.as_bool()) {
            object.insert("deauth_enabled".to_string(), serde_json::json!(value));
        }
        if let Some(value) = control.get("cracking_enabled").and_then(|v| v.as_bool()) {
            object.insert("cracking_enabled".to_string(), serde_json::json!(value));
        }
        if let Some(excluded) = control.get("excluded").and_then(|v| v.as_array()) {
            object.insert("excluded".to_string(), serde_json::json!(excluded));
            if let Some(networks) = object.get_mut("networks").and_then(|v| v.as_array_mut()) {
                for network in networks.iter_mut() {
                    if let Some(net) = network.as_object_mut() {
                        let ssid = net
                            .get("ssid")
                            .and_then(|v| v.as_str())
                            .unwrap_or("")
                            .to_lowercase();
                        let bssid = net
                            .get("bssid")
                            .and_then(|v| v.as_str())
                            .unwrap_or("")
                            .to_lowercase();
                        let is_excluded = excluded.iter().any(|entry| {
                            entry
                                .as_str()
                                .map(|value| {
                                    let value = value.trim().to_lowercase();
                                    value == ssid || value == bssid
                                })
                                .unwrap_or(false)
                        });
                        net.insert("is_excluded".to_string(), serde_json::json!(is_excluded));
                        if is_excluded {
                            net.insert("is_selected".to_string(), serde_json::json!(false));
                        }
                    }
                }
            }
        }
    }
    serde_json::to_vec(&state).unwrap_or_else(|_| state_bytes.to_vec())
}

fn content_length(headers: &str) -> usize {
    headers
        .lines()
        .find_map(|line| {
            let lower = line.to_ascii_lowercase();
            lower
                .strip_prefix("content-length:")
                .and_then(|value| value.trim().parse::<usize>().ok())
        })
        .unwrap_or(0)
}

fn handle_connection(mut stream: TcpStream, dir: &Path) {
    let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
    let mut raw = Vec::new();
    let mut buffer = [0u8; 4096];
    let mut header_end = None;
    loop {
        let read = stream.read(&mut buffer).unwrap_or(0);
        if read == 0 {
            break;
        }
        raw.extend_from_slice(&buffer[..read]);
        if header_end.is_none() {
            header_end = raw
                .windows(4)
                .position(|window| window == b"\r\n\r\n")
                .map(|position| position + 4);
        }
        if let Some(end) = header_end {
            let headers = String::from_utf8_lossy(&raw[..end]);
            if raw.len() >= end + content_length(&headers) {
                break;
            }
        }
        if raw.len() > 1_048_576 {
            break;
        }
    }
    let header_end = header_end.unwrap_or(raw.len());
    let headers = String::from_utf8_lossy(&raw[..header_end]);
    let first_line = headers.lines().next().unwrap_or("");
    let mut parts = first_line.split_whitespace();
    let method = parts.next().unwrap_or("GET");
    let target = parts.next().unwrap_or("/");
    let path = target.split('?').next().unwrap_or("/");
    let request_body = &raw[header_end..];
    let (status, content_type, body): (&str, &str, Vec<u8>) = match (method, path) {
        ("POST", "/api/control") => {
            if serde_json::from_slice::<serde_json::Value>(request_body).is_ok() {
                let tmp = dir.join("control.json.tmp");
                if fs::write(&tmp, request_body).is_ok()
                    && fs::rename(&tmp, dir.join("control.json")).is_ok()
                {
                    (
                        "200 OK",
                        "application/json; charset=utf-8",
                        b"{\"ok\":true}".to_vec(),
                    )
                } else {
                    (
                        "500 Internal Server Error",
                        "application/json; charset=utf-8",
                        b"{\"ok\":false,\"error\":\"write failed\"}".to_vec(),
                    )
                }
            } else {
                (
                    "400 Bad Request",
                    "application/json; charset=utf-8",
                    b"{\"ok\":false,\"error\":\"invalid json\"}".to_vec(),
                )
            }
        }
        (_, "/") => (
            "200 OK",
            "text/html; charset=utf-8",
            DASHBOARD_HTML.as_bytes().to_vec(),
        ),
        (_, "/api/state") => {
            let state_path = dir.join("state.json");
            match fs::read(&state_path) {
                Ok(bytes) => (
                    "200 OK",
                    "application/json; charset=utf-8",
                    merge_state_with_control(&bytes, dir),
                ),
                Err(_) => (
                    "200 OK",
                    "application/json; charset=utf-8",
                    br#"{"phase":"waiting","round":0,"networks":[],"hash_count":0}"#.to_vec(),
                ),
            }
        }
        (_, "/api/control") => {
            let control_path = dir.join("control.json");
            match fs::read(&control_path) {
                Ok(bytes) => ("200 OK", "application/json; charset=utf-8", bytes),
                Err(_) => (
                    "200 OK",
                    "application/json; charset=utf-8",
                    br#"{"deauth_enabled":true,"cracking_enabled":true,"excluded":[]}"#.to_vec(),
                ),
            }
        }
        (_, "/api/log") => (
            "200 OK",
            "text/plain; charset=utf-8",
            tail_file(&dir.join("hunt.log"), 180),
        ),
        (_, "/api/found") => {
            let found_path = dir.join("FOUND.txt");
            match fs::read(&found_path) {
                Ok(bytes) => ("200 OK", "text/plain; charset=utf-8", bytes),
                Err(_) => (
                    "404 Not Found",
                    "text/plain; charset=utf-8",
                    b"No key found yet\n".to_vec(),
                ),
            }
        }
        (_, "/api/hashes") => {
            let hash_path = dir.join("hunt.hc22000");
            match fs::read(&hash_path) {
                Ok(bytes) => ("200 OK", "text/plain; charset=utf-8", bytes),
                Err(_) => ("200 OK", "text/plain; charset=utf-8", Vec::new()),
            }
        }
        (_, "/favicon.ico") => ("204 No Content", "image/x-icon", Vec::new()),
        _ => (
            "404 Not Found",
            "text/plain; charset=utf-8",
            b"Not found\n".to_vec(),
        ),
    };
    let header = format!(
        "HTTP/1.1 {status}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nCache-Control: no-store\r\nConnection: close\r\n\r\n",
        body.len()
    );
    let _ = stream.write_all(header.as_bytes());
    let _ = stream.write_all(&body);
}
