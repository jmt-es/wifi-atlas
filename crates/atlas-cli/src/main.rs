use atlas_core::{
    build_report, parse_gga, Authorization, AuthorizationBasis, AUTHORIZED_USE_BANNER,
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
    }
}

fn run_demo(args: DemoArgs) -> Result<(), Box<dyn Error>> {
    let basis = if args.written_permission {
        AuthorizationBasis::WrittenPermission
    } else {
        AuthorizationBasis::Owned
    };
    let authorization = Authorization::new(args.scope, basis, args.authorized);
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
