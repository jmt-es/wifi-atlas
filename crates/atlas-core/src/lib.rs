//! Hardware-independent core for WiFi Atlas.
//!
//! This crate contains the authorized-use model, 802.11
//! beacon/probe parsing, NMEA GPS parsing and report generation.

pub mod auth;
pub mod gps;
pub mod model;
pub mod parser;
pub mod pcapng;
pub mod report;
pub mod router_keys;

pub use auth::{Authorization, AuthorizationBasis, AuthorizationError};
pub use gps::{parse_gga, GpsError, GpsFix};
pub use model::{AccessPoint, Band, CapabilityFlags, MacAddr, PmfState, Security, Ssid, WpsInfo};
pub use parser::{
    parse_frame, parse_ies, Ie, ParseError, ParsedBeacon, ParsedFrame, ParsedProbeRequest,
};
pub use pcapng::{
    ieee80211_payload, parse_radiotap, scan_capture, scan_pcap, scan_pcapng, visit_pcapng,
    PcapError, PcapScan, PcapngPacket, RadiotapInfo,
};
pub use report::{
    analyze, build_report, summarize, AuditReport, ReportSummary, RiskFinding, Severity,
};
pub use router_keys::{router_algorithms, ssid_key_candidates};

pub const AUTHORIZED_USE_BANNER: &str =
    "WiFi Atlas — AUTHORIZED USE ONLY: audit networks you own or have written permission to test.";
