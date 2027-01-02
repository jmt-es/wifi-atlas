mod auto;
mod hunt;
mod web;

use atlas_core::{
    build_report, parse_gga, scan_capture, Authorization, AuthorizationBasis, AUTHORIZED_USE_BANNER,
};
use atlas_radio::{current_platform, discover_native_adapters, RadioBackend, SimulatedRadio};
use clap::{Args, Parser, Subcommand};
use std::error::Error;
use std::fs;
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

#[derive(Parser, Debug)]
#[command(
    name = "atlas",
    version,
    about = "WiFi Atlas — open-source authorized Wi-Fi auditing workbench",
    long_about = "WiFi Atlas is an authorized-use-only Wi-Fi auditing workbench. Audit only networks you own or have explicit written permission to test."
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand, Debug)]
enum Commands {
    /// Run a deterministic authorized demo using the simulated radio and synthetic GPS
    Demo(DemoArgs),
    /// Show platform capabilities and detected native wireless interfaces
    Platform,
    /// Parse an authorized pcapng monitor capture offline and summarize its beacons
    ParsePcap(ParsePcapArgs),
    /// Full native auto flow: USB adapter -> monitor scan -> capture -> attacks -> export -> report
    Auto(AutoArgs),
    /// Persistent directed attack loop until a PSK is recovered (default: until success)
    Hunt(HuntArgs),
    /// Unattended automatic strategy loop (all vectors, lockout-aware, until success)
    Unattended(HuntArgs),
    /// Serve the localhost visual dashboard for a live hunt directory
    Web(WebArgs),
}

#[derive(Args, Debug)]
struct DemoArgs {
    /// Declare that you own the network or have explicit written permission to test it
    #[arg(long)]
    authorized: bool,
    /// Human-readable authorization scope included in the report
    #[arg(long, default_value = "my own lab")]
    scope: String,
    /// Mark the declared scope as covered by explicit written permission
    #[arg(long)]
    written_permission: bool,
    /// Directory where report.md and report.json are written
    #[arg(long, default_value = "runs/demo")]
    output: PathBuf,
}

#[derive(Args, Debug)]
struct ParsePcapArgs {
    /// Declare that the capture covers networks you own or may audit in writing
    #[arg(long)]
    authorized: bool,
    /// Human-readable authorization scope included in the report
    #[arg(long, default_value = "captured authorized networks")]
    scope: String,
    /// Mark the declared scope as covered by explicit written permission
    #[arg(long)]
    written_permission: bool,
    /// Optional directory where report.md and report.json are written
    #[arg(long)]
    output: Option<PathBuf>,
    /// Path to a pcapng capture with radiotap/IEEE 802.11 monitor frames
    #[arg(value_name = "PCAPNG")]
    input: PathBuf,
}

#[derive(Args, Debug)]
struct AutoArgs {
    /// Declare that every audited network is owned by you or covered by written permission
    #[arg(long)]
    authorized: bool,
    /// Authorization scope embedded in the generated report
    #[arg(long, default_value = "my authorized networks")]
    scope: String,
    /// Mark the scope as covered by explicit written permission
    #[arg(long)]
    written_permission: bool,
    /// Directory for capture.pcap, reports and exports
    #[arg(long, default_value = "runs/auto")]
    output: PathBuf,
    /// Seconds to scan 2.4/5 GHz channels
    #[arg(long, default_value_t = 12)]
    scan_seconds: u64,
    /// Dwell time in ms per channel
    #[arg(long, default_value_t = 250)]
    dwell_ms: u64,
    /// Restrict active attacks to this SSID or BSSID (all eligible if omitted)
    #[arg(long)]
    target: Option<String>,
    /// Per-phase timeout in seconds for PMKID
    #[arg(long, default_value_t = 20)]
    pmkid_timeout_secs: u64,
    /// Per-phase timeout in seconds for WPS
    #[arg(long, default_value_t = 20)]
    wps_timeout_secs: u64,
    /// Duration in seconds for the deauth phase
    #[arg(long, default_value_t = 1)]
    deauth_seconds: u64,
    /// Skip the PMKID phase
    #[arg(long)]
    skip_pmkid: bool,
    /// Skip the WPS phase
    #[arg(long)]
    skip_wps: bool,
    /// Skip the deauth phase
    #[arg(long)]
    skip_deauth: bool,
}

#[derive(Args, Debug)]
struct HuntArgs {
    /// Declare that every audited network is owned by you or covered by written permission
    #[arg(long)]
    authorized: bool,
    /// Authorization scope embedded in the generated report / log
    #[arg(long, default_value = "my authorized networks")]
    scope: String,
    /// Mark the scope as covered by explicit written permission
    #[arg(long)]
    written_permission: bool,
    /// Directory for hunt logs, captures, candidate lists and FOUND.txt
    #[arg(long, default_value = "runs/hunt")]
    output: PathBuf,
    /// Initial scan warm-up seconds before the first attack round
    #[arg(long, default_value_t = 8)]
    scan_seconds: u64,
    /// Dwell time in ms per channel
    #[arg(long, default_value_t = 250)]
    dwell_ms: u64,
    /// Optional comma-separated scan channel list (e.g. 1,6,11,36,100)
    #[arg(long)]
    channels: Option<String>,
    /// Restrict attacks to this SSID or BSSID (all visible if omitted)
    #[arg(long)]
    target: Option<String>,
    /// Optional channel for a blind BSSID target that is not currently beaconing
    #[arg(long)]
    target_channel: Option<u8>,
    /// Optional SSID for a blind BSSID target
    #[arg(long)]
    target_ssid: Option<String>,
    /// Exclude an SSID or BSSID from all attacks (repeatable; e.g. your own AP)
    #[arg(long = "exclude")]
    exclude: Vec<String>,
    /// Number of rounds (0 = infinite until a key is found)
    #[arg(long, default_value_t = 0)]
    max_rounds: u64,
    /// Timeout per PMKID phase in seconds
    #[arg(long, default_value_t = 35)]
    pmkid_timeout_secs: u64,
    /// Timeout per WPS phase in seconds
    #[arg(long, default_value_t = 35)]
    wps_timeout_secs: u64,
    /// WPS attack mode: auto, pixie, brute, computed, null
    #[arg(long, default_value = "auto")]
    wps_mode: String,
    /// Test one explicit WPS PIN end-to-end
    #[arg(long)]
    wps_pin: Option<String>,
    /// Max PIN attempts for WPS brute force (0 = all 11000)
    #[arg(long, default_value_t = 0)]
    wps_max_attempts: u32,
    /// Starting PIN for WPS brute force resume
    #[arg(long)]
    wps_start_pin: Option<String>,
    /// Delay between PIN attempts in milliseconds
    #[arg(long, default_value_t = 1500)]
    wps_attempt_delay_ms: u64,
    /// Lockout wait duration in seconds
    #[arg(long, default_value_t = 60)]
    wps_lockout_secs: u64,
    /// Rotate source MAC address between PIN attempts
    #[arg(long)]
    wps_rotate_mac: bool,
    /// Per-message EAP timeout in milliseconds during WPS exchanges
    #[arg(long, default_value_t = 1500)]
    wps_eap_timeout_ms: u64,
    /// Duration of each per-target deauth burst in seconds
    #[arg(long, default_value_t = 1)]
    deauth_seconds: u64,
    /// Wait after deauth bursts so clients can reconnect and produce handshakes
    #[arg(long, default_value_t = 3)]
    deauth_settle_secs: u64,
    /// Targeted deauth mapping `BSSID=CLIENT` (repeatable)
    #[arg(long = "deauth-client")]
    deauth_clients: Vec<String>,
    #[arg(long)]
    skip_pmkid: bool,
    #[arg(long)]
    skip_wps: bool,
    #[arg(long)]
    skip_deauth: bool,
    /// Dictionary wordlist; one is rotated per round (repeatable)
    #[arg(long = "wordlist")]
    wordlists: Vec<PathBuf>,
    /// Existing hc22000 file(s) to include in every crack pass (repeatable)
    #[arg(long = "include-hashes")]
    include_hashes: Vec<PathBuf>,
    /// Public SSID/PSK list file(s), one `ssid<tab|,|;|>|key` per line (repeatable)
    #[arg(long = "ssid-key-file")]
    ssid_key_files: Vec<PathBuf>,
    /// Hashcat mask(s) for async cracking (repeatable; unattended mode adds defaults)
    #[arg(long = "mask")]
    masks: Vec<String>,
    /// Enable unattended automatic strategy mode (also available as `atlas unattended`)
    #[arg(long)]
    unattended: bool,
}

#[derive(Args, Debug)]
struct WebArgs {
    /// Hunt output directory containing state.json, hunt.log and FOUND.txt
    #[arg(long, default_value = "runs/hunt")]
    dir: PathBuf,
    /// Local bind host (use 127.0.0.1 to keep it local)
    #[arg(long, default_value = "127.0.0.1")]
    host: String,
    /// Local port
    #[arg(long, default_value_t = 8787)]
    port: u16,
    /// Open the dashboard in the default browser
    #[arg(long)]
    open: bool,
}

fn main() {
    let cli = Cli::parse();
    println!("{AUTHORIZED_USE_BANNER}");
    if let Err(error) = run(cli) {
        eprintln!("error: {error}");
        std::process::exit(2);
    }
}

fn run(cli: Cli) -> Result<(), Box<dyn Error>> {
    match cli.command {
        Commands::Demo(args) => run_demo(args),
        Commands::Platform => {
            let platform = current_platform();
            println!("OS: {}", platform.os);
            println!("Architecture: {}", platform.arch);
            println!(
                "Internal Wi-Fi monitor mode: {}",
                platform.internal_wifi_monitor_mode
            );
            println!("Native USB capture: {}", platform.native_usb_capture);
            println!("USB monitor backend: {}", platform.usb_monitor_backend);
            println!("Simulation available: {}", platform.simulation_available);
            let adapters = discover_native_adapters();
            if adapters.is_empty() {
                println!("Native wireless interfaces detected: 0 (simulated adapter available)");
            } else {
                println!("Native wireless interfaces detected:");
                for adapter in adapters {
                    println!(
                        "  - {} ({}, driver: {}, monitor: {})",
                        adapter.id,
                        adapter.backend,
                        adapter.driver.as_deref().unwrap_or("unknown"),
                        adapter.monitor_mode
                    );
                }
            }
            Ok(())
        }
        Commands::ParsePcap(args) => run_parse_pcap(args),
        Commands::Auto(args) => run_auto(args),
        Commands::Hunt(args) => {
            let unattended = args.unattended;
            run_hunt(args, unattended)
        }
        Commands::Unattended(args) => run_hunt(args, true),
        Commands::Web(args) => web::run(web::WebOptions {
            dir: args.dir,
            host: args.host,
            port: args.port,
            open: args.open,
        }),
    }
}

fn run_hunt(args: HuntArgs, unattended: bool) -> Result<(), Box<dyn Error>> {
    let wps_timeout_secs = if unattended { args.wps_timeout_secs.max(90) } else { args.wps_timeout_secs };
    hunt::run(hunt::HuntOptions {
        authorized: args.authorized,
        scope: args.scope,
        written_permission: args.written_permission,
        output: args.output,
        scan_seconds: args.scan_seconds,
        dwell_ms: args.dwell_ms,
        channels: args.channels,
        target: args.target,
        target_channel: args.target_channel,
        target_ssid: args.target_ssid,
        exclude: args.exclude,
        max_rounds: args.max_rounds,
        pmkid_timeout_secs: args.pmkid_timeout_secs,
        wps_timeout_secs,
        wps_mode: args.wps_mode,
        wps_pin: args.wps_pin,
        wps_max_attempts: args.wps_max_attempts,
        wps_start_pin: args.wps_start_pin,
        wps_attempt_delay_ms: args.wps_attempt_delay_ms,
        wps_lockout_secs: args.wps_lockout_secs,
        wps_rotate_mac: args.wps_rotate_mac,
        wps_eap_timeout_ms: args.wps_eap_timeout_ms,
        deauth_seconds: args.deauth_seconds,
        deauth_settle_secs: args.deauth_settle_secs,
        deauth_clients: args.deauth_clients,
        skip_pmkid: args.skip_pmkid,
        skip_wps: args.skip_wps,
        skip_deauth: args.skip_deauth,
        wordlists: args.wordlists,
        include_hashes: args.include_hashes,
        ssid_key_files: args.ssid_key_files,
        masks: args.masks,
        unattended,
    })
}

fn run_auto(args: AutoArgs) -> Result<(), Box<dyn Error>> {
    auto::run(auto::AutoOptions {
        authorized: args.authorized,
        scope: args.scope,
        written_permission: args.written_permission,
        output: args.output,
        scan_seconds: args.scan_seconds,
        dwell_ms: args.dwell_ms,
        target: args.target,
        pmkid_timeout_secs: args.pmkid_timeout_secs,
        wps_timeout_secs: args.wps_timeout_secs,
        deauth_seconds: args.deauth_seconds,
        skip_pmkid: args.skip_pmkid,
        skip_wps: args.skip_wps,
        skip_deauth: args.skip_deauth,
    })
}

fn authorization_from_args(
    scope: String,
    written_permission: bool,
    authorized: bool,
) -> Authorization {
    let basis = if written_permission {
        AuthorizationBasis::WrittenPermission
    } else {
        AuthorizationBasis::Owned
    };
    Authorization::new(scope, basis, authorized)
}

fn run_parse_pcap(args: ParsePcapArgs) -> Result<(), Box<dyn Error>> {
    let authorization =
        authorization_from_args(args.scope, args.written_permission, args.authorized);
    authorization.assert_authorized()?;
    let bytes = fs::read(&args.input)?;
    let scan = scan_capture(&bytes)?;
    println!(
        "Packets: {} | parsed management: {} | probe requests: {} | ignored frames: {} | parse errors: {} | unique networks: {}",
        scan.packets,
        scan.parsed_frames,
        scan.probe_requests,
        scan.ignored_frames,
        scan.parse_errors,
        scan.networks.len()
    );
    for ap in scan.networks.iter().take(15) {
        println!(
            "  {}  {}  ch {}  {}  PMF {}  WPS {}  observations {}",
            ap.bssid,
            ap.display_ssid(),
            ap.channel,
            ap.security,
            ap.pmf,
            if ap.wps.enabled { "yes" } else { "no" },
            ap.observations
        );
    }
    if let Some(output) = args.output {
        let generated_at_unix = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|duration| duration.as_secs())
            .unwrap_or(0);
        let report = build_report(scan.networks, vec![], authorization, generated_at_unix)?;
        fs::create_dir_all(&output)?;
        let markdown_path = output.join("report.md");
        let json_path = output.join("report.json");
        fs::write(&markdown_path, report.to_markdown())?;
        fs::write(&json_path, report.to_json_pretty()?)?;
        println!(
            "Report: {} | JSON: {}",
            markdown_path.display(),
            json_path.display()
        );
    }
    Ok(())
}

fn run_demo(args: DemoArgs) -> Result<(), Box<dyn Error>> {
    let authorization =
        authorization_from_args(args.scope, args.written_permission, args.authorized);
    authorization.assert_authorized()?;

    let mut radio = SimulatedRadio::with_demo_networks();
    let networks = radio.scan()?;
    let gps_fix = parse_gga("$GPGGA,123519,4807.038,N,01131.000,E,1,08,0.9,545.4,M,46.9,M,,*47")?;
    let generated_at_unix = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_secs())
        .unwrap_or(0);
    let report = build_report(networks, vec![gps_fix], authorization, generated_at_unix)?;

    fs::create_dir_all(&args.output)?;
    let markdown_path = args.output.join("report.md");
    let json_path = args.output.join("report.json");
    fs::write(&markdown_path, report.to_markdown())?;
    fs::write(&json_path, report.to_json_pretty()?)?;

    println!(
        "Demo scan complete: {} networks, {} findings ({} high, {} medium)",
        report.summary.networks,
        report.findings.len(),
        report.summary.findings_high,
        report.summary.findings_medium
    );
    println!("Report: {}", markdown_path.display());
    println!("JSON:   {}", json_path.display());
    Ok(())
}
