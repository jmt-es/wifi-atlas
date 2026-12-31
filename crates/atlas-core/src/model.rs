use serde::{Deserialize, Deserializer, Serialize, Serializer};
use std::fmt;
use std::str::FromStr;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct MacAddr(pub [u8; 6]);

impl Serialize for MacAddr {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.to_string())
    }
}

impl<'de> Deserialize<'de> for MacAddr {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let text = String::deserialize(deserializer)?;
        MacAddr::parse(&text).map_err(serde::de::Error::custom)
    }
}

impl MacAddr {
    pub const fn new(bytes: [u8; 6]) -> Self {
        Self(bytes)
    }

    pub fn parse(input: &str) -> Result<Self, String> {
        let normalized = input.trim().replace('-', ":");
        let parts: Vec<&str> = normalized.split(':').collect();
        if parts.len() != 6 {
            return Err(format!("invalid MAC address {input:?}: expected 6 octets"));
        }
        let mut bytes = [0u8; 6];
        for (index, part) in parts.iter().enumerate() {
            if part.len() != 2 {
                return Err(format!(
                    "invalid MAC address {input:?}: octet {index} is not 2 hex digits"
                ));
            }
            bytes[index] = u8::from_str_radix(part, 16)
                .map_err(|_| format!("invalid MAC address {input:?}: bad hex octet {part:?}"))?;
        }
        Ok(Self(bytes))
    }

    pub fn is_unicast(&self) -> bool {
        self.0[0] & 0x01 == 0
    }

    pub fn is_locally_administered(&self) -> bool {
        self.0[0] & 0x02 != 0
    }

    pub fn is_zero(&self) -> bool {
        self.0 == [0u8; 6]
    }
}

impl FromStr for MacAddr {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse(s)
    }
}

impl fmt::Display for MacAddr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{:02X}:{:02X}:{:02X}:{:02X}:{:02X}:{:02X}",
            self.0[0], self.0[1], self.0[2], self.0[3], self.0[4], self.0[5]
        )
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct Ssid(String);

impl Ssid {
    pub const MAX_BYTES: usize = 32;

    pub fn new(value: impl Into<String>) -> Self {
        let mut text = value.into();
        if text.len() > Self::MAX_BYTES {
            text.truncate(Self::MAX_BYTES);
        }
        Self(text)
    }

    pub fn from_bytes(bytes: &[u8]) -> Self {
        let end = bytes.len().min(Self::MAX_BYTES);
        let text = String::from_utf8_lossy(&bytes[..end]);
        let cleaned = text.split('\0').next().unwrap_or("");
        Self(cleaned.to_string())
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }

    pub fn is_hidden(&self) -> bool {
        self.0.is_empty()
    }
}

impl fmt::Display for Ssid {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.is_hidden() {
            write!(f, "<hidden>")
        } else {
            write!(f, "{}", self.0)
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Band {
    Ghz24,
    Ghz5,
    Ghz6,
    Unknown,
}

impl Band {
    pub fn from_frequency_mhz(frequency_mhz: u32) -> Self {
        match frequency_mhz {
            2400..=2500 => Self::Ghz24,
            4900..=5900 => Self::Ghz5,
            5925..=7125 => Self::Ghz6,
            _ => Self::Unknown,
        }
    }

    pub fn from_channel(channel: u8) -> Self {
        match channel {
            1..=14 => Self::Ghz24,
            32..=177 => Self::Ghz5,
            _ => Self::Unknown,
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::Ghz24 => "2.4 GHz",
            Self::Ghz5 => "5 GHz",
            Self::Ghz6 => "6 GHz",
            Self::Unknown => "unknown",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Security {
    Open,
    Wep,
    Wpa,
    Wpa2,
    Wpa3,
    Transition,
    Enterprise,
    Unknown,
}

impl fmt::Display for Security {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let label = match self {
            Self::Open => "open",
            Self::Wep => "WEP",
            Self::Wpa => "WPA",
            Self::Wpa2 => "WPA2",
            Self::Wpa3 => "WPA3",
            Self::Transition => "WPA2/WPA3 transition",
            Self::Enterprise => "enterprise",
            Self::Unknown => "unknown",
        };
        write!(f, "{label}")
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PmfState {
    Required,
    Capable,
    Disabled,
    Unknown,
}

impl fmt::Display for PmfState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let label = match self {
            Self::Required => "required",
            Self::Capable => "capable",
            Self::Disabled => "disabled",
            Self::Unknown => "unknown",
        };
        write!(f, "{label}")
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct WpsInfo {
    pub enabled: bool,
    pub version: Option<String>,
    pub configured: Option<bool>,
    pub locked: Option<bool>,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CapabilityFlags {
    pub privacy: bool,
    pub short_slot_time: bool,
    pub radio_measurement: bool,
    pub spectrum_management: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AccessPoint {
    pub bssid: MacAddr,
    pub ssid: Ssid,
    pub channel: u8,
    pub band: Band,
    pub rssi_dbm: Option<i8>,
    pub security: Security,
    pub pmf: PmfState,
    pub wps: WpsInfo,
    pub capabilities: CapabilityFlags,
    pub observations: u32,
    pub first_seen_unix: Option<u64>,
    pub last_seen_unix: Option<u64>,
    pub vendor: Option<String>,
}

impl AccessPoint {
    pub fn display_ssid(&self) -> String {
        self.ssid.to_string()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mac_round_trip_and_flags() {
        let mac = MacAddr::parse("b8-fb:b3:65:e3:11").unwrap();
        assert_eq!(mac.to_string(), "B8:FB:B3:65:E3:11");
        assert!(mac.is_unicast());
        assert!(!mac.is_locally_administered());

        let random = MacAddr::parse("2A:16:9D:FC:52:94").unwrap();
        assert!(random.is_unicast());
        assert!(random.is_locally_administered());
        assert!(MacAddr::parse("nope").is_err());
    }

    #[test]
    fn ssid_hidden_and_truncated() {
        assert!(Ssid::from_bytes(&[]).is_hidden());
        assert!(Ssid::from_bytes(&[0u8; 4]).is_hidden());
        assert_eq!(Ssid::from_bytes(b"Huerta").as_str(), "Huerta");
        let long = "x".repeat(40);
        assert_eq!(Ssid::new(long).as_str().len(), Ssid::MAX_BYTES);
    }

    #[test]
    fn band_mapping() {
        assert_eq!(Band::from_frequency_mhz(2412), Band::Ghz24);
        assert_eq!(Band::from_frequency_mhz(5180), Band::Ghz5);
        assert_eq!(Band::from_frequency_mhz(6135), Band::Ghz6);
        assert_eq!(Band::from_frequency_mhz(100), Band::Unknown);
        assert_eq!(Band::from_channel(6), Band::Ghz24);
        assert_eq!(Band::from_channel(48), Band::Ghz5);
        assert_eq!(Band::from_channel(233), Band::Unknown);
        assert_eq!(Band::Ghz6.label(), "6 GHz");
    }

    #[test]
    fn mac_edge_cases_and_json_round_trip() {
        assert!(MacAddr::parse("00:00:00:00:00:00").unwrap().is_zero());
        assert!(!MacAddr::parse("FF:FF:FF:FF:FF:FF").unwrap().is_unicast());
        assert!(MacAddr::parse("1:2:3:4:5:6").is_err());
        assert!(MacAddr::parse("GG:00:00:00:00:00").is_err());
        let mac = MacAddr::parse("2a:16:9d:fc:52:94").unwrap();
        let json = serde_json::to_string(&mac).unwrap();
        assert_eq!(json, "\"2A:16:9D:FC:52:94\"");
        let round: MacAddr = serde_json::from_str(&json).unwrap();
        assert_eq!(round, mac);
        assert!(serde_json::from_str::<MacAddr>("\"nope\"").is_err());
    }

    #[test]
    fn ssid_invalid_utf8_and_nul_handling() {
        assert_eq!(Ssid::from_bytes(b"abc\0def").as_str(), "abc");
        assert!(!Ssid::from_bytes(&[0xFF, 0xFE]).as_str().is_empty());
        assert_eq!(Security::Wpa3.to_string(), "WPA3");
        assert_eq!(PmfState::Required.to_string(), "required");
    }
}
