use crate::auth::{Authorization, AuthorizationError};
use crate::gps::GpsFix;
use crate::model::{AccessPoint, PmfState, Security};
use serde::{Deserialize, Serialize};
use std::fmt::Write as _;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Severity {
    High,
    Medium,
    Low,
    Info,
}

impl Severity {
    pub fn label(self) -> &'static str {
        match self {
            Self::High => "HIGH",
            Self::Medium => "MEDIUM",
            Self::Low => "LOW",
            Self::Info => "INFO",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RiskFinding {
    pub severity: Severity,
    pub code: String,
    pub title: String,
    pub detail: String,
    pub bssid: Option<String>,
    pub remediation: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReportSummary {
    pub networks: usize,
    pub open_networks: usize,
    pub wep_networks: usize,
    pub wps_enabled: usize,
    pub pmf_required: usize,
    pub findings_high: usize,
    pub findings_medium: usize,
    pub findings_low: usize,
    pub findings_info: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditReport {
    pub schema_version: u32,
    pub generated_at_unix: u64,
    pub authorization: Authorization,
    pub gps_fixes: Vec<GpsFix>,
    pub summary: ReportSummary,
    pub networks: Vec<AccessPoint>,
    pub findings: Vec<RiskFinding>,
}

impl AuditReport {
    pub fn to_markdown(&self) -> String {
        let mut out = String::new();
        out.push_str("# WiFi Atlas — Wi-Fi audit report\n\n");
        let _ = writeln!(
            out,
            "**AUTHORIZED USE ONLY.** Scope: `{}` ({})  ",
            self.authorization.scope,
            self.authorization.basis.label()
        );
        let _ = writeln!(out, "Generated at Unix time: {}", self.generated_at_unix);
        out.push('\n');
        out.push_str("## Summary\n\n");
        let _ = writeln!(out, "- Networks observed: {}", self.summary.networks);
        let _ = writeln!(out, "- Open networks: {}", self.summary.open_networks);
        let _ = writeln!(out, "- WEP networks: {}", self.summary.wep_networks);
        let _ = writeln!(out, "- WPS enabled: {}", self.summary.wps_enabled);
        let _ = writeln!(out, "- PMF required: {}", self.summary.pmf_required);
        let _ = writeln!(
            out,
            "- Findings: {} high, {} medium, {} low, {} info",
            self.summary.findings_high,
            self.summary.findings_medium,
            self.summary.findings_low,
            self.summary.findings_info
        );
        out.push('\n');

        if !self.gps_fixes.is_empty() {
            out.push_str("## GPS fixes\n\n");
            for fix in &self.gps_fixes {
                let _ = writeln!(
                    out,
                    "- {:.6}, {:.6}, altitude {:?} m, time {}, {} satellites, HDOP {:?}",
                    fix.latitude_deg,
                    fix.longitude_deg,
                    fix.altitude_m,
                    fix.time_utc,
                    fix.satellites
                        .map(|value| value.to_string())
                        .unwrap_or_else(|| "?".to_string()),
                    fix.hdop
                );
            }
            out.push('\n');
        }

        out.push_str("## Networks\n\n");
        out.push_str("| SSID | BSSID | Ch | Band | RSSI | Security | PMF | WPS |\n");
        out.push_str("|---|---|---:|---|---:|---|---|---|\n");
        for ap in &self.networks {
            let _ = writeln!(
                out,
                "| {} | {} | {} | {} | {} | {} | {} | {} |",
                escape_table(ap.display_ssid()),
                ap.bssid,
                ap.channel,
                ap.band.label(),
                ap.rssi_dbm
                    .map(|value| format!("{value} dBm"))
                    .unwrap_or_else(|| "—".to_string()),
                ap.security,
                ap.pmf,
                if ap.wps.enabled { "yes" } else { "no" }
            );
        }
        out.push('\n');

        out.push_str("## Findings\n\n");
        if self.findings.is_empty() {
            out.push_str("No findings for the current rule set.\n");
        } else {
            for finding in &self.findings {
                let target = finding
                    .bssid
                    .as_deref()
                    .map(|value| format!(" — `{value}`"))
                    .unwrap_or_default();
                let _ = writeln!(
                    out,
                    "- **[{}] {}** (`{}`){}: {} Remedy: {}",
                    finding.severity.label(),
                    finding.title,
                    finding.code,
                    target,
                    finding.detail,
                    finding.remediation
                );
            }
        }
        out.push('\n');
        out.push_str(
            "> Authorized-use reminder: audit only networks you own or may test in writing.\n",
        );
        out
    }

    pub fn to_json_pretty(&self) -> Result<String, serde_json::Error> {
        serde_json::to_string_pretty(self)
    }
}

fn escape_table(value: String) -> String {
    value.replace('|', "\\|")
}

pub fn analyze(networks: &[AccessPoint]) -> Vec<RiskFinding> {
    let mut findings = Vec::new();
    for ap in networks {
        let bssid = Some(ap.bssid.to_string());
        match ap.security {
            Security::Open => findings.push(RiskFinding {
                severity: Severity::High,
                code: "open-network".to_string(),
                title: "Open network".to_string(),
                detail: format!("{} is open; traffic is not protected by Wi-Fi encryption.", ap.ssid),
                bssid: bssid.clone(),
                remediation: "Enable WPA2/WPA3-Personal or enterprise authentication if the network is not intentionally public.".to_string(),
            }),
            Security::Wep => findings.push(RiskFinding {
                severity: Severity::High,
                code: "wep".to_string(),
                title: "Legacy WEP encryption".to_string(),
                detail: format!("{} uses WEP, which is broken.", ap.ssid),
                bssid: bssid.clone(),
                remediation: "Upgrade the AP to WPA2/WPA3.".to_string(),
            }),
            Security::Wpa => findings.push(RiskFinding {
                severity: Severity::High,
                code: "legacy-wpa".to_string(),
                title: "Legacy WPA".to_string(),
                detail: format!("{} uses first-generation WPA.", ap.ssid),
                bssid: bssid.clone(),
                remediation: "Migrate to WPA2/WPA3.".to_string(),
            }),
            _ => {}
        }
        if ap.wps.enabled {
            findings.push(RiskFinding {
                severity: Severity::Medium,
                code: "wps-enabled".to_string(),
                title: "WPS enabled".to_string(),
                detail: format!(
                    "{} advertises WPS and may be exposed to Pixie Dust or PIN weaknesses.",
                    ap.ssid
                ),
                bssid: bssid.clone(),
                remediation: "Disable WPS on the AP or upgrade firmware.".to_string(),
            });
        }
        if matches!(
            ap.security,
            Security::Wpa2 | Security::Transition | Security::Wpa3
        ) && ap.pmf == PmfState::Disabled
        {
            findings.push(RiskFinding {
                severity: Severity::Low,
                code: "pmf-not-required".to_string(),
                title: "PMF not required".to_string(),
                detail: format!("{} does not require protected management frames.", ap.ssid),
                bssid: bssid.clone(),
                remediation:
                    "Enable PMF (required where clients support it, capable during transition)."
                        .to_string(),
            });
        }
        if ap.ssid.is_hidden() {
            findings.push(RiskFinding {
                severity: Severity::Info,
                code: "hidden-ssid".to_string(),
                title: "Hidden SSID".to_string(),
                detail: format!(
                    "{} hides its SSID; this is obscurity, not a security control.",
                    ap.bssid
                ),
                bssid: bssid.clone(),
                remediation:
                    "Treat hidden SSID as cosmetic and protect the network with WPA2/WPA3."
                        .to_string(),
            });
        }
    }
    findings
}

pub fn summarize(networks: &[AccessPoint], findings: &[RiskFinding]) -> ReportSummary {
    let mut summary = ReportSummary {
        networks: networks.len(),
        ..ReportSummary::default()
    };
    for ap in networks {
        match ap.security {
            Security::Open => summary.open_networks += 1,
            Security::Wep => summary.wep_networks += 1,
            _ => {}
        }
        if ap.wps.enabled {
            summary.wps_enabled += 1;
        }
        if ap.pmf == PmfState::Required {
            summary.pmf_required += 1;
        }
    }
    for finding in findings {
        match finding.severity {
            Severity::High => summary.findings_high += 1,
            Severity::Medium => summary.findings_medium += 1,
            Severity::Low => summary.findings_low += 1,
            Severity::Info => summary.findings_info += 1,
        }
    }
    summary
}

pub fn build_report(
    networks: Vec<AccessPoint>,
    gps_fixes: Vec<GpsFix>,
    authorization: Authorization,
    generated_at_unix: u64,
) -> Result<AuditReport, AuthorizationError> {
    authorization.assert_authorized()?;
    let findings = analyze(&networks);
    let summary = summarize(&networks, &findings);
    Ok(AuditReport {
        schema_version: 1,
        generated_at_unix,
        authorization,
        gps_fixes,
        summary,
        networks,
        findings,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{Band, MacAddr, Ssid, WpsInfo};

    fn ap(ssid: &str, security: Security, pmf: PmfState, wps: bool) -> AccessPoint {
        AccessPoint {
            bssid: MacAddr::new([0x10, 0x20, 0x30, 0x40, 0x50, 0x60]),
            ssid: Ssid::new(ssid),
            channel: 5,
            band: Band::Ghz24,
            rssi_dbm: Some(-52),
            security,
            pmf,
            wps: WpsInfo {
                enabled: wps,
                ..WpsInfo::default()
            },
            capabilities: Default::default(),
            observations: 1,
            first_seen_unix: Some(100),
            last_seen_unix: Some(100),
            vendor: None,
        }
    }

    #[test]
    fn builds_findings_for_risky_network() {
        let networks = vec![
            ap("Huerta", Security::Wpa2, PmfState::Disabled, true),
            ap("OpenGuest", Security::Open, PmfState::Unknown, false),
        ];
        let report =
            build_report(networks, vec![], Authorization::owned("lab"), 1_700_000_000).unwrap();
        assert_eq!(report.summary.networks, 2);
        assert_eq!(report.summary.open_networks, 1);
        assert_eq!(report.summary.wps_enabled, 1);
        assert!(report.findings.iter().any(|f| f.code == "open-network"));
        assert!(report.findings.iter().any(|f| f.code == "wps-enabled"));
        assert!(report.findings.iter().any(|f| f.code == "pmf-not-required"));
        let markdown = report.to_markdown();
        assert!(markdown.contains("AUTHORIZED USE ONLY"));
        assert!(markdown.contains("Huerta"));
        let json = report.to_json_pretty().unwrap();
        assert!(json.contains("\"schema_version\": 1"));
    }

    #[test]
    fn unauthorized_report_fails() {
        let err = build_report(
            vec![],
            vec![],
            Authorization::new("lab", crate::AuthorizationBasis::Owned, false),
            0,
        )
        .unwrap_err();
        assert_eq!(err, AuthorizationError::NotDeclared);
    }

    #[test]
    fn open_table_pipes_are_escaped() {
        let report = build_report(
            vec![ap("A|B", Security::Wpa2, PmfState::Required, false)],
            vec![],
            Authorization::owned("lab"),
            0,
        )
        .unwrap();
        assert!(report.to_markdown().contains("A\\|B"));
    }

    #[test]
    fn flags_wep_legacy_wpa_and_hidden_ssid() {
        let mut hidden = ap("", Security::Wpa, PmfState::Disabled, false);
        hidden.bssid = MacAddr::new([0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF]);
        let networks = vec![
            ap("OldWEP", Security::Wep, PmfState::Unknown, false),
            hidden,
        ];
        let report = build_report(vec![], vec![], Authorization::owned("lab"), 0).unwrap();
        let findings = analyze(&networks);
        assert!(findings.iter().any(|f| f.code == "wep"));
        assert!(findings.iter().any(|f| f.code == "legacy-wpa"));
        assert!(findings.iter().any(|f| f.code == "hidden-ssid"));
        assert!(report.to_markdown().contains("No findings"));
    }

    #[test]
    fn report_json_uses_mac_string_and_round_trips() {
        let report = build_report(
            vec![ap("Huerta", Security::Wpa2, PmfState::Disabled, false)],
            vec![],
            Authorization::owned("lab"),
            42,
        )
        .unwrap();
        let json = report.to_json_pretty().unwrap();
        assert!(json.contains("\"bssid\": \"10:20:30:40:50:60\""));
        assert!(json.contains("\"findings_low\": 1"));
        let decoded: AuditReport = serde_json::from_str(&json).unwrap();
        assert_eq!(decoded.schema_version, 1);
        assert_eq!(decoded.summary.networks, 1);
        assert_eq!(decoded.networks[0].bssid.to_string(), "10:20:30:40:50:60");
    }
}
