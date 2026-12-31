use crate::adapter::{AdapterInfo, RadioBackend, RadioError};
use atlas_core::{AccessPoint, Band, CapabilityFlags, MacAddr, PmfState, Security, Ssid, WpsInfo};

#[derive(Debug, Clone)]
pub struct SimulatedRadio {
    channel: Option<u8>,
    networks: Vec<AccessPoint>,
}

impl SimulatedRadio {
    pub fn with_demo_networks() -> Self {
        Self {
            channel: None,
            networks: demo_networks(),
        }
    }

    pub fn current_channel(&self) -> Option<u8> {
        self.channel
    }
}

impl Default for SimulatedRadio {
    fn default() -> Self {
        Self::with_demo_networks()
    }
}

fn ap(
    bssid: [u8; 6],
    ssid: &str,
    channel: u8,
    rssi: i8,
    security: Security,
    pmf: PmfState,
    wps: bool,
) -> AccessPoint {
    AccessPoint {
        bssid: MacAddr::new(bssid),
        ssid: Ssid::new(ssid),
        channel,
        band: Band::from_channel(channel),
        rssi_dbm: Some(rssi),
        security,
        pmf,
        wps: WpsInfo {
            enabled: wps,
            version: wps.then(|| "2.0".to_string()),
            configured: wps.then_some(true),
            locked: wps.then_some(false),
        },
        capabilities: CapabilityFlags {
            privacy: security != Security::Open,
            ..CapabilityFlags::default()
        },
        observations: 3,
        first_seen_unix: Some(1_790_000_000),
        last_seen_unix: Some(1_790_000_060),
        vendor: None,
    }
}

fn demo_networks() -> Vec<AccessPoint> {
    vec![
        ap(
            [0x2A, 0x16, 0x9D, 0xFC, 0x52, 0x94],
            "Huerta",
            5,
            -52,
            Security::Transition,
            PmfState::Required,
            true,
        ),
        ap(
            [0x3A, 0x16, 0x9D, 0xA4, 0xEA, 0x12],
            "Huerta_IoT",
            5,
            -62,
            Security::Wpa2,
            PmfState::Disabled,
            false,
        ),
        ap(
            [0x0A, 0x65, 0xBF, 0x2D, 0x47, 0x5B],
            "STARLINK",
            11,
            -57,
            Security::Wpa2,
            PmfState::Capable,
            false,
        ),
        ap(
            [0x68, 0x67, 0x25, 0x34, 0xA0, 0xDD],
            "Wifi_SRSFPVVKVZ",
            5,
            -67,
            Security::Open,
            PmfState::Unknown,
            false,
        ),
        ap(
            [0xB8, 0xFB, 0xB3, 0x65, 0xE3, 0x11],
            "",
            1,
            -58,
            Security::Wpa2,
            PmfState::Disabled,
            true,
        ),
        ap(
            [0x0A, 0x65, 0xBF, 0x3D, 0x47, 0x5B],
            "STARLINK_5G",
            108,
            -64,
            Security::Transition,
            PmfState::Required,
            false,
        ),
    ]
}

impl RadioBackend for SimulatedRadio {
    fn info(&self) -> AdapterInfo {
        AdapterInfo {
            id: "sim0".to_string(),
            name: "WiFi Atlas simulated adapter".to_string(),
            backend: "simulated".to_string(),
            vendor_id: Some(0x2357),
            product_id: Some(0x012D),
            driver: Some("simulated".to_string()),
            monitor_mode: true,
            injection: true,
            bands: vec![Band::Ghz24, Band::Ghz5, Band::Ghz6],
        }
    }

    fn scan(&mut self) -> Result<Vec<AccessPoint>, RadioError> {
        Ok(self.networks.clone())
    }

    fn set_channel(&mut self, channel: u8) -> Result<(), RadioError> {
        if (1..=233).contains(&channel) {
            self.channel = Some(channel);
            Ok(())
        } else {
            Err(RadioError::InvalidChannel(channel))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn simulated_scan_returns_demo_networks() {
        let mut radio = SimulatedRadio::with_demo_networks();
        let info = radio.info();
        assert!(info.monitor_mode);
        assert!(info.injection);
        let networks = radio.scan().unwrap();
        assert_eq!(networks.len(), 6);
        assert!(networks.iter().any(|ap| ap.ssid.as_str() == "Huerta"));
        assert!(networks.iter().any(|ap| ap.security == Security::Open));
    }

    #[test]
    fn simulated_channel_validation() {
        let mut radio = SimulatedRadio::default();
        radio.set_channel(48).unwrap();
        assert_eq!(radio.current_channel(), Some(48));
        assert_eq!(radio.set_channel(0), Err(RadioError::InvalidChannel(0)));
        assert_eq!(radio.set_channel(234), Err(RadioError::InvalidChannel(234)));
    }

    #[test]
    fn demo_networks_cover_security_and_band_cases() {
        let mut radio = SimulatedRadio::default();
        let networks = radio.scan().unwrap();
        assert!(networks
            .iter()
            .any(|ap| ap.security == Security::Transition && ap.pmf == PmfState::Required));
        assert!(networks.iter().any(|ap| ap.wps.enabled));
        assert!(networks.iter().any(|ap| ap.ssid.is_hidden()));
        assert!(networks.iter().any(|ap| ap.band == Band::Ghz5));
        assert_eq!(radio.info().bands.len(), 3);
        assert_eq!(
            RadioError::Unsupported("injection").to_string(),
            "radio backend does not support injection"
        );
    }
}
