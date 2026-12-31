//! Hardware-independent core for WiFi Atlas.
//!
//! This crate contains the authorized-use model, 802.11
//! beacon/probe parsing, NMEA GPS parsing and report generation.

pub mod auth;
pub mod gps;
pub mod model;
pub mod parser;
pub mod report;

pub use auth::{Authorization, AuthorizationBasis, AuthorizationError};
pub use gps::{parse_gga, GpsError, GpsFix};
pub use model::{AccessPoint, Band, CapabilityFlags, MacAddr, PmfState, Security, Ssid, WpsInfo};
pub use parser::{
    parse_frame, parse_ies, Ie, ParseError, ParsedBeacon, ParsedFrame, ParsedProbeRequest,
};
pub use report::{
    analyze, build_report, summarize, AuditReport, ReportSummary, RiskFinding, Severity,
};

pub const AUTHORIZED_USE_BANNER: &str =
    "WiFi Atlas — AUTHORIZED USE ONLY: audit networks you own or have written permission to test.";
