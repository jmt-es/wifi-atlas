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
