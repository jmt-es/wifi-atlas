use std::fs;
use std::path::PathBuf;
use std::process::Command;

fn atlas_bin() -> &'static str {
    env!("CARGO_BIN_EXE_atlas")
}

fn temp_output(name: &str) -> PathBuf {
    std::env::temp_dir().join(format!("atlas-cli-{name}-{}", std::process::id()))
}

#[test]
fn demo_requires_authorization() {
    let output = Command::new(atlas_bin())
        .args(["demo", "--scope", "test network"])
        .output()
        .expect("run atlas demo");
    assert!(!output.status.success());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("authorization"), "stderr: {stderr}");
}

#[test]
fn demo_writes_authorized_reports() {
    let dir = temp_output("demo");
    let _ = fs::remove_dir_all(&dir);
    let output = Command::new(atlas_bin())
        .args([
            "demo",
            "--authorized",
            "--scope",
            "Test lab network",
            "--written-permission",
            "--output",
            dir.to_str().unwrap(),
        ])
        .output()
        .expect("run atlas demo");
    assert!(
        output.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("AUTHORIZED USE ONLY"));
    let markdown = fs::read_to_string(dir.join("report.md")).expect("report.md");
    assert!(markdown.contains("AUTHORIZED USE ONLY"));
    assert!(markdown.contains("Test lab network"));
    let json = fs::read_to_string(dir.join("report.json")).expect("report.json");
    assert!(json.contains("\"schema_version\": 1"));
    assert!(json.contains("Test lab network"));
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn platform_reports_os() {
    let output = Command::new(atlas_bin())
        .arg("platform")
        .output()
        .expect("run atlas platform");
    assert!(output.status.success());
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("OS:"));
    assert!(stdout.contains("Native USB capture:"));
}

fn pcapng_block(block_type: u32, body: &[u8]) -> Vec<u8> {
    let mut padded = body.to_vec();
    while padded.len() % 4 != 0 {
        padded.push(0);
    }
    let total = (12 + padded.len()) as u32;
    let mut out = Vec::new();
    out.extend_from_slice(&block_type.to_le_bytes());
    out.extend_from_slice(&total.to_le_bytes());
    out.extend_from_slice(&padded);
    out.extend_from_slice(&total.to_le_bytes());
    out
}

fn synthetic_beacon_pcapng() -> Vec<u8> {
    let mut frame = vec![0u8; 36];
    frame[0] = 0x80;
    frame[10..16].copy_from_slice(&[0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0x01]);
    frame[16..22].copy_from_slice(&[0x10, 0x20, 0x30, 0x40, 0x50, 0x60]);
    frame[34] = 0x01;
    frame.extend_from_slice(&[0, 6, b'H', b'u', b'e', b'r', b't', b'a', 3, 1, 6]);
    let mut radiotap = vec![0u8; 8];
    radiotap[2..4].copy_from_slice(&8u16.to_le_bytes());
    radiotap.extend_from_slice(&frame);
    let mut epb = vec![0u8; 20];
    epb[12..16].copy_from_slice(&(radiotap.len() as u32).to_le_bytes());
    epb[16..20].copy_from_slice(&(radiotap.len() as u32).to_le_bytes());
    epb.extend_from_slice(&radiotap);

    let mut file = Vec::new();
    file.extend_from_slice(&pcapng_block(0x0A0D_0D0A, &[0x4D, 0x3C, 0x2B, 0x1A]));
    let mut idb = vec![0u8; 8];
    idb[0..2].copy_from_slice(&127u16.to_le_bytes());
    file.extend_from_slice(&pcapng_block(1, &idb));
    file.extend_from_slice(&pcapng_block(6, &epb));
    file
}

#[test]
fn parse_pcap_requires_authorization_and_writes_report() {
    let base = temp_output("pcap");
    let _ = fs::remove_dir_all(&base);
    fs::create_dir_all(&base).unwrap();
    let input = base.join("sample.pcapng");
    let output_dir = base.join("out");
    fs::write(&input, synthetic_beacon_pcapng()).unwrap();

    let unauthorized = Command::new(atlas_bin())
        .args(["parse-pcap", input.to_str().unwrap()])
        .output()
        .expect("run unauthorized parse-pcap");
    assert!(!unauthorized.status.success());

    let authorized = Command::new(atlas_bin())
        .args([
            "parse-pcap",
            input.to_str().unwrap(),
            "--authorized",
            "--scope",
            "Test capture",
            "--output",
            output_dir.to_str().unwrap(),
        ])
        .output()
        .expect("run authorized parse-pcap");
    assert!(
        authorized.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&authorized.stderr)
    );
    let stdout = String::from_utf8_lossy(&authorized.stdout);
    assert!(stdout.contains("unique networks: 1"));
    let json = fs::read_to_string(output_dir.join("report.json")).unwrap();
    assert!(json.contains("Huerta"));
    assert!(json.contains("\"bssid\": \"10:20:30:40:50:60\""));
    let _ = fs::remove_dir_all(&base);
}

#[test]
fn parse_pcap_rejects_missing_file() {
    let output = Command::new(atlas_bin())
        .args([
            "parse-pcap",
            "/tmp/does-not-exist-atlas.pcapng",
            "--authorized",
        ])
        .output()
        .expect("run parse-pcap on missing file");
    assert!(!output.status.success());
    assert!(String::from_utf8_lossy(&output.stderr).contains("error"));
}

#[test]
fn auto_requires_authorization_before_touching_usb() {
    let output = Command::new(atlas_bin())
        .args(["auto", "--scope", "test auto"])
        .output()
        .expect("run atlas auto");
    assert!(!output.status.success());
    assert!(String::from_utf8_lossy(&output.stderr).contains("authorization"));
}

#[test]
fn hunt_requires_authorization_before_touching_usb() {
    let output = Command::new(atlas_bin())
        .args(["hunt", "--scope", "test hunt"])
        .output()
        .expect("run atlas hunt");
    assert!(!output.status.success());
    assert!(String::from_utf8_lossy(&output.stderr).contains("authorization"));
}
