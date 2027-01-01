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

fn handle_connection(mut stream: TcpStream, dir: &Path) {
    let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
    let mut request = [0u8; 4096];
    let read = stream.read(&mut request).unwrap_or(0);
    let request_text = String::from_utf8_lossy(&request[..read]);
    let target = request_text
        .lines()
        .next()
        .and_then(|line| line.split_whitespace().nth(1))
        .unwrap_or("/");
    let path = target.split('?').next().unwrap_or("/");
    let (status, content_type, body): (&str, &str, Vec<u8>) = match path {
        "/" => (
            "200 OK",
            "text/html; charset=utf-8",
            DASHBOARD_HTML.as_bytes().to_vec(),
        ),
        "/api/state" => {
            let state_path = dir.join("state.json");
            match fs::read(&state_path) {
                Ok(bytes) => ("200 OK", "application/json; charset=utf-8", bytes),
                Err(_) => (
                    "200 OK",
                    "application/json; charset=utf-8",
                    br#"{"phase":"waiting","round":0,"networks":[],"hash_count":0}"#.to_vec(),
                ),
            }
        }
        "/api/log" => (
            "200 OK",
            "text/plain; charset=utf-8",
            tail_file(&dir.join("hunt.log"), 180),
        ),
        "/api/found" => {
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
        "/api/hashes" => {
            let hash_path = dir.join("hunt.hc22000");
            match fs::read(&hash_path) {
                Ok(bytes) => ("200 OK", "text/plain; charset=utf-8", bytes),
                Err(_) => ("200 OK", "text/plain; charset=utf-8", Vec::new()),
            }
        }
        "/favicon.ico" => ("204 No Content", "image/x-icon", Vec::new()),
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
