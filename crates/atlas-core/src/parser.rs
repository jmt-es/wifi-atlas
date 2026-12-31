use crate::model::{Band, CapabilityFlags, MacAddr, PmfState, Security, Ssid, WpsInfo};
use thiserror::Error;

#[derive(Debug, Error, PartialEq, Eq)]
pub enum ParseError {
    #[error("frame too short: need at least {need} bytes, got {got}")]
    TooShort { need: usize, got: usize },
    #[error("not a management frame (type {frame_type})")]
    NotManagement { frame_type: u8 },
    #[error("unsupported management subtype {0}")]
    UnsupportedSubtype(u8),
    #[error("malformed information element at byte offset {offset}")]
    MalformedIe { offset: usize },
    #[error("malformed RSN/WPA field: {0}")]
    MalformedRsn(&'static str),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Ie<'a> {
    pub id: u8,
    pub data: &'a [u8],
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedBeacon {
    pub bssid: MacAddr,
    pub transmitter: MacAddr,
    pub ssid: Ssid,
    pub channel: Option<u8>,
    pub band: Band,
    pub rssi_dbm: Option<i8>,
    pub security: Security,
    pub pmf: PmfState,
    pub wps: WpsInfo,
    pub capabilities: CapabilityFlags,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedProbeRequest {
    pub transmitter: MacAddr,
    pub ssid: Ssid,
    pub channel: Option<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ParsedFrame {
    Beacon(ParsedBeacon),
    ProbeRequest(ParsedProbeRequest),
}

pub fn parse_ies(mut data: &[u8]) -> Result<Vec<Ie<'_>>, ParseError> {
    let mut result = Vec::new();
    let mut offset = 0usize;
    while !data.is_empty() {
        if data.len() < 2 {
            return Err(ParseError::MalformedIe { offset });
        }
        let id = data[0];
        let length = data[1] as usize;
        if data.len() < 2 + length {
            return Err(ParseError::MalformedIe { offset });
        }
        result.push(Ie {
            id,
            data: &data[2..2 + length],
        });
        data = &data[2 + length..];
        offset += 2 + length;
    }
    Ok(result)
}

pub fn parse_frame(bytes: &[u8]) -> Result<ParsedFrame, ParseError> {
    if bytes.is_empty() {
        return Err(ParseError::TooShort { need: 1, got: 0 });
    }
    let frame_type = (bytes[0] >> 2) & 0x03;
    if frame_type != 0 {
        return Err(ParseError::NotManagement { frame_type });
    }
    if bytes.len() < 24 {
        return Err(ParseError::TooShort {
            need: 24,
            got: bytes.len(),
        });
    }
    let subtype = bytes[0] >> 4;
    match subtype {
        8 | 5 => Ok(ParsedFrame::Beacon(parse_beacon_like(bytes)?)),
        4 => Ok(ParsedFrame::ProbeRequest(parse_probe_request(bytes)?)),
        _ => Err(ParseError::UnsupportedSubtype(subtype)),
    }
}

fn mac_at(bytes: &[u8], offset: usize) -> MacAddr {
    let mut raw = [0u8; 6];
    raw.copy_from_slice(&bytes[offset..offset + 6]);
    MacAddr::new(raw)
}

fn parse_beacon_like(bytes: &[u8]) -> Result<ParsedBeacon, ParseError> {
    if bytes.len() < 36 {
        return Err(ParseError::TooShort {
            need: 36,
            got: bytes.len(),
        });
    }
    let transmitter = mac_at(bytes, 10);
    let bssid = mac_at(bytes, 16);
    let capability_raw = u16::from_le_bytes([bytes[34], bytes[35]]);
    let capabilities = CapabilityFlags {
        privacy: capability_raw & 0x0010 != 0,
        short_slot_time: capability_raw & 0x0400 != 0,
        radio_measurement: capability_raw & 0x1000 != 0,
        spectrum_management: capability_raw & 0x0100 != 0,
    };

    let ies = parse_ies(&bytes[36..])?;
    let mut ssid = None;
    let mut ds_channel = None;
    let mut ht_channel = None;
    let mut rsn_security = None;
    let mut rsn_pmf = None;
    let mut wpa_security = None;
    let mut wps = WpsInfo::default();

    for ie in ies {
        match ie.id {
            0 if ssid.is_none() => ssid = Some(Ssid::from_bytes(ie.data)),
            3 if ie.data.len() == 1 => ds_channel = Some(ie.data[0]),
            48 => {
                let info = parse_rsn(ie.data)?;
                rsn_security = Some(info.security);
                rsn_pmf = Some(info.pmf);
            }
            61 if !ie.data.is_empty() => ht_channel = Some(ie.data[0]),
            221 if ie.data.len() >= 4 && ie.data[0..3] == [0x00, 0x50, 0xF2] => match ie.data[3] {
                1 => {
                    parse_rsn(&ie.data[4..])?;
                    wpa_security = Some(Security::Wpa);
                }
                4 => wps = parse_wps(&ie.data[4..]),
                _ => {}
            },
            _ => {}
        }
    }

    let ssid = ssid.unwrap_or_else(|| Ssid::new(""));
    let channel = ds_channel.or(ht_channel);
    let band = channel.map(Band::from_channel).unwrap_or(Band::Unknown);
    let security = if let Some(security) = rsn_security {
        security
    } else if wpa_security.is_some() {
        Security::Wpa
    } else if capabilities.privacy {
        Security::Wep
    } else {
        Security::Open
    };
    let pmf = rsn_pmf.unwrap_or(match security {
        Security::Open | Security::Wep => PmfState::Unknown,
        _ => PmfState::Disabled,
    });

    Ok(ParsedBeacon {
        bssid,
        transmitter,
        ssid,
        channel,
        band,
        rssi_dbm: None,
        security,
        pmf,
        wps,
        capabilities,
    })
}

fn parse_probe_request(bytes: &[u8]) -> Result<ParsedProbeRequest, ParseError> {
    let transmitter = mac_at(bytes, 10);
    let ies = parse_ies(&bytes[24..])?;
    let mut ssid = Ssid::new("");
    let mut channel = None;
    for ie in ies {
        match ie.id {
            0 => ssid = Ssid::from_bytes(ie.data),
            3 if ie.data.len() == 1 => channel = Some(ie.data[0]),
            _ => {}
        }
    }
    Ok(ParsedProbeRequest {
        transmitter,
        ssid,
        channel,
    })
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct RsnInfo {
    security: Security,
    pmf: PmfState,
}

fn le16(data: &[u8], offset: usize, field: &'static str) -> Result<u16, ParseError> {
    if offset + 2 > data.len() {
        return Err(ParseError::MalformedRsn(field));
    }
    Ok(u16::from_le_bytes([data[offset], data[offset + 1]]))
}

fn parse_rsn(data: &[u8]) -> Result<RsnInfo, ParseError> {
    if data.len() < 8 {
        return Err(ParseError::MalformedRsn("RSN body shorter than 8 bytes"));
    }
    let pairwise_count = le16(data, 6, "pairwise cipher count")? as usize;
    let mut pos = 8usize;
    let pairwise_bytes = pairwise_count
        .checked_mul(4)
        .ok_or(ParseError::MalformedRsn("pairwise cipher count overflow"))?;
    pos = pos
        .checked_add(pairwise_bytes)
        .ok_or(ParseError::MalformedRsn("pairwise cipher offset overflow"))?;
    if pos + 2 > data.len() {
        return Err(ParseError::MalformedRsn("missing AKM count"));
    }
    let akm_count = le16(data, pos, "AKM count")? as usize;
    pos += 2;
    let akm_bytes = akm_count
        .checked_mul(4)
        .ok_or(ParseError::MalformedRsn("AKM count overflow"))?;
    if pos
        .checked_add(akm_bytes)
        .map(|end| end > data.len())
        .unwrap_or(true)
    {
        return Err(ParseError::MalformedRsn("AKM suites exceed IE"));
    }

    let mut has_psk = false;
    let mut has_sae = false;
    let mut has_enterprise = false;
    for index in 0..akm_count {
        let suite = &data[pos + index * 4..pos + index * 4 + 4];
        if suite[0..3] != [0x00, 0x0F, 0xAC] {
            continue;
        }
        match suite[3] {
            1 | 3 | 5 | 11 | 12 | 13 | 14 | 15 | 16 | 17 => has_enterprise = true,
            2 | 4 | 6 => has_psk = true,
            8 | 9 | 18 => has_sae = true,
            _ => {}
        }
    }
    pos += akm_bytes;

    let pmf = if pos + 2 <= data.len() {
        let caps = le16(data, pos, "RSN capabilities")?;
        let capable = caps & 0x0040 != 0;
        let required = caps & 0x0080 != 0;
        if required {
            PmfState::Required
        } else if capable {
            PmfState::Capable
        } else {
            PmfState::Disabled
        }
    } else {
        PmfState::Disabled
    };

    let security = if has_psk && has_sae {
        Security::Transition
    } else if has_sae {
        Security::Wpa3
    } else if has_enterprise {
        Security::Enterprise
    } else if has_psk {
        Security::Wpa2
    } else {
        Security::Unknown
    };

    Ok(RsnInfo { security, pmf })
}

fn parse_wps(data: &[u8]) -> WpsInfo {
    let mut info = WpsInfo {
        enabled: true,
        ..WpsInfo::default()
    };
    let mut pos = 0usize;
    while pos + 4 <= data.len() {
        let tlv_type = u16::from_be_bytes([data[pos], data[pos + 1]]);
        let length = u16::from_be_bytes([data[pos + 2], data[pos + 3]]) as usize;
        pos += 4;
        if pos + length > data.len() {
            break;
        }
        let value = &data[pos..pos + length];
        match tlv_type {
            0x104A => {
                info.version = value.first().map(|byte| match byte {
                    0x10 => "1.0".to_string(),
                    0x20 => "2.0".to_string(),
                    other => format!("0x{other:02X}"),
                });
            }
            0x1044 => {
                info.configured = value.first().map(|byte| *byte == 0x02);
            }
            0x1057 => {
                info.locked = value.first().map(|byte| *byte == 0x01);
            }
            _ => {}
        }
        pos += length;
    }
    info
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ie(id: u8, data: &[u8]) -> Vec<u8> {
        let mut out = vec![id, data.len() as u8];
        out.extend_from_slice(data);
        out
    }

    fn rsn_ie(akms: &[u8], caps: u16) -> Vec<u8> {
        let mut rsn = vec![1, 0]; // version 1
        rsn.extend_from_slice(&[0x00, 0x0F, 0xAC, 0x04]); // group cipher CCMP
        rsn.extend_from_slice(&[1, 0]); // one pairwise cipher
        rsn.extend_from_slice(&[0x00, 0x0F, 0xAC, 0x04]); // CCMP
        rsn.extend_from_slice(&(akms.len() as u16).to_le_bytes());
        for akm in akms {
            rsn.extend_from_slice(&[0x00, 0x0F, 0xAC, *akm]);
        }
        rsn.extend_from_slice(&caps.to_le_bytes());
        ie(48, &rsn)
    }

    fn beacon_header() -> Vec<u8> {
        let mut frame = vec![0u8; 36];
        frame[0] = 0x80; // beacon
        frame[10..16].copy_from_slice(&[0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0x01]); // transmitter
        frame[16..22].copy_from_slice(&[0x10, 0x20, 0x30, 0x40, 0x50, 0x60]); // BSSID
        frame[34] = 0x01; // ESS
        frame
    }

    fn build_beacon(ssid: &[u8], channel: u8, privacy: bool, extra_ies: &[Vec<u8>]) -> Vec<u8> {
        let mut frame = beacon_header();
        if privacy {
            frame[34] |= 0x10;
        }
        let mut ies = Vec::new();
        ies.extend(ie(0, ssid));
        ies.extend(ie(3, &[channel]));
        for extra in extra_ies {
            ies.extend_from_slice(extra);
        }
        frame.extend_from_slice(&ies);
        frame
    }

    #[test]
    fn parses_open_beacon() {
        let frame = build_beacon(b"Huerta_Open", 6, false, &[]);
        let ParsedFrame::Beacon(parsed) = parse_frame(&frame).unwrap() else {
            panic!("expected beacon");
        };
        assert_eq!(parsed.ssid.as_str(), "Huerta_Open");
        assert_eq!(parsed.channel, Some(6));
        assert_eq!(parsed.band, Band::Ghz24);
        assert_eq!(parsed.security, Security::Open);
        assert_eq!(parsed.pmf, PmfState::Unknown);
        assert!(!parsed.wps.enabled);
        assert_eq!(parsed.bssid.to_string(), "10:20:30:40:50:60");
    }

    #[test]
    fn parses_wpa2_psk_beacon() {
        let frame = build_beacon(b"Huerta", 5, true, &[rsn_ie(&[2], 0x0000)]);
        let ParsedFrame::Beacon(parsed) = parse_frame(&frame).unwrap() else {
            panic!("expected beacon");
        };
        assert_eq!(parsed.security, Security::Wpa2);
        assert_eq!(parsed.pmf, PmfState::Disabled);
        assert_eq!(parsed.channel, Some(5));
    }

    #[test]
    fn parses_wpa2_wpa3_transition_with_required_pmf() {
        let frame = build_beacon(b"Huerta_Mesh", 48, true, &[rsn_ie(&[2, 8], 0x00C0)]);
        let ParsedFrame::Beacon(parsed) = parse_frame(&frame).unwrap() else {
            panic!("expected beacon");
        };
        assert_eq!(parsed.security, Security::Transition);
        assert_eq!(parsed.pmf, PmfState::Required);
        assert_eq!(parsed.band, Band::Ghz5);
    }

    #[test]
    fn parses_wps_ie() {
        let mut wps = Vec::new();
        wps.extend_from_slice(&[0x00, 0x50, 0xF2, 4]); // WPS vendor IE header
        wps.extend_from_slice(&[0x10, 0x4A, 0x00, 0x01, 0x20]);
        wps.extend_from_slice(&[0x10, 0x57, 0x00, 0x01, 0x01]);
        let frame = build_beacon(b"Huerta_AP", 5, true, &[ie(221, &wps)]);
        let ParsedFrame::Beacon(parsed) = parse_frame(&frame).unwrap() else {
            panic!("expected beacon");
        };
        assert!(parsed.wps.enabled);
        assert_eq!(parsed.wps.version.as_deref(), Some("2.0"));
        assert_eq!(parsed.wps.locked, Some(true));
    }

    #[test]
    fn hidden_ssid_and_ht_channel_fallback() {
        let mut ht = vec![0u8; 22];
        ht[0] = 44;
        let frame = build_beacon(b"", 5, true, &[ie(61, &ht)]);
        let ParsedFrame::Beacon(parsed) = parse_frame(&frame).unwrap() else {
            panic!("expected beacon");
        };
        assert!(parsed.ssid.is_hidden());
        assert_eq!(parsed.channel, Some(5));
    }

    #[test]
    fn parses_probe_request() {
        let mut frame = vec![0u8; 24];
        frame[0] = 0x40; // probe request subtype 4
        frame[10..16].copy_from_slice(&[1, 2, 3, 4, 5, 6]);
        frame.extend(ie(0, b"Huerta"));
        frame.extend(ie(3, &[11]));
        let ParsedFrame::ProbeRequest(parsed) = parse_frame(&frame).unwrap() else {
            panic!("expected probe request");
        };
        assert_eq!(parsed.ssid.as_str(), "Huerta");
        assert_eq!(parsed.channel, Some(11));
    }

    #[test]
    fn rejects_truncated_and_non_management_frames() {
        assert!(matches!(
            parse_frame(&[0u8; 10]),
            Err(ParseError::TooShort { .. })
        ));
        let mut data = vec![0u8; 24];
        data[0] = 0x08; // data frame
        assert!(matches!(
            parse_frame(&data),
            Err(ParseError::NotManagement { .. })
        ));
        // Short control frames (e.g. ACK) are not management frames.
        assert!(matches!(
            parse_frame(&[0xD4, 0x00]),
            Err(ParseError::NotManagement { .. })
        ));
    }

    #[test]
    fn rejects_bad_ie_length() {
        let frame = vec![0u8; 40];
        let mut bad = frame.clone();
        bad[0] = 0x80;
        bad.extend_from_slice(&[0, 10, b'a']);
        assert!(matches!(
            parse_frame(&bad),
            Err(ParseError::MalformedIe { .. })
        ));
    }

    fn wpa_vendor_ie(akms: &[u8]) -> Vec<u8> {
        let mut body = Vec::new();
        body.extend_from_slice(&[0x00, 0x50, 0xF2, 0x01]);
        body.extend_from_slice(&[1, 0]);
        body.extend_from_slice(&[0x00, 0x0F, 0xAC, 0x02]); // TKIP
        body.extend_from_slice(&[1, 0]);
        body.extend_from_slice(&[0x00, 0x0F, 0xAC, 0x02]);
        body.extend_from_slice(&(akms.len() as u16).to_le_bytes());
        for akm in akms {
            body.extend_from_slice(&[0x00, 0x0F, 0xAC, *akm]);
        }
        ie(221, &body)
    }

    #[test]
    fn parses_wpa1_vendor_ie() {
        let frame = build_beacon(b"OldWPA", 1, true, &[wpa_vendor_ie(&[2])]);
        let ParsedFrame::Beacon(parsed) = parse_frame(&frame).unwrap() else {
            panic!("expected beacon");
        };
        assert_eq!(parsed.security, Security::Wpa);
        assert_eq!(parsed.pmf, PmfState::Disabled);
    }

    #[test]
    fn privacy_without_rsn_is_wep() {
        let frame = build_beacon(b"OldWEP", 11, true, &[]);
        let ParsedFrame::Beacon(parsed) = parse_frame(&frame).unwrap() else {
            panic!("expected beacon");
        };
        assert_eq!(parsed.security, Security::Wep);
        assert_eq!(parsed.pmf, PmfState::Unknown);
        assert_eq!(parsed.band, Band::Ghz24);
    }

    #[test]
    fn parses_wpa3_sae_enterprise_and_pmf_capable() {
        let sae = build_beacon(b"WPA3Only", 44, true, &[rsn_ie(&[8], 0x00C0)]);
        let ParsedFrame::Beacon(sae) = parse_frame(&sae).unwrap() else {
            panic!("expected beacon");
        };
        assert_eq!(sae.security, Security::Wpa3);
        assert_eq!(sae.pmf, PmfState::Required);

        let enterprise = build_beacon(b"Corp", 44, true, &[rsn_ie(&[1], 0x0000)]);
        let ParsedFrame::Beacon(enterprise) = parse_frame(&enterprise).unwrap() else {
            panic!("expected beacon");
        };
        assert_eq!(enterprise.security, Security::Enterprise);

        let capable = build_beacon(b"Capable", 6, true, &[rsn_ie(&[2], 0x0040)]);
        let ParsedFrame::Beacon(capable) = parse_frame(&capable).unwrap() else {
            panic!("expected beacon");
        };
        assert_eq!(capable.pmf, PmfState::Capable);
    }

    #[test]
    fn parses_probe_response_subtype_five() {
        let mut frame = build_beacon(b"ProbeResp", 6, false, &[]);
        frame[0] = 0x50; // probe response subtype 5
        let ParsedFrame::Beacon(parsed) = parse_frame(&frame).unwrap() else {
            panic!("expected beacon/probe response");
        };
        assert_eq!(parsed.ssid.as_str(), "ProbeResp");
    }

    #[test]
    fn rejects_truncated_or_inconsistent_rsn() {
        let short = build_beacon(b"BadRSN", 6, true, &[ie(48, &[1, 0, 0, 0])]);
        assert!(matches!(
            parse_frame(&short),
            Err(ParseError::MalformedRsn(_))
        ));

        let mut body = vec![1, 0];
        body.extend_from_slice(&[0x00, 0x0F, 0xAC, 0x04]);
        body.extend_from_slice(&[0, 0]); // zero pairwise
        body.extend_from_slice(&[1, 0]); // claims one AKM
        body.extend_from_slice(&[0x00, 0x0F]); // truncated AKM
        let bad = build_beacon(b"BadAKM", 6, true, &[ie(48, &body)]);
        assert!(matches!(
            parse_frame(&bad),
            Err(ParseError::MalformedRsn(_))
        ));
    }

    #[test]
    fn wps_configured_flag_is_parsed() {
        let mut wps = Vec::new();
        wps.extend_from_slice(&[0x00, 0x50, 0xF2, 4]);
        wps.extend_from_slice(&[0x10, 0x44, 0x00, 0x01, 0x02]);
        let frame = build_beacon(b"Configured", 6, true, &[ie(221, &wps)]);
        let ParsedFrame::Beacon(parsed) = parse_frame(&frame).unwrap() else {
            panic!("expected beacon");
        };
        assert_eq!(parsed.wps.configured, Some(true));
    }

    #[test]
    fn arbitrary_bytes_never_panic_the_frame_parser() {
        let mut state: u64 = 0x9E37_79B9_7F4A_7C15;
        for len in 0..=160usize {
            for _ in 0..6 {
                let mut bytes = vec![0u8; len];
                for byte in &mut bytes {
                    state ^= state << 13;
                    state ^= state >> 7;
                    state ^= state << 17;
                    *byte = (state & 0xFF) as u8;
                }
                let _ = parse_frame(&bytes);
            }
        }
    }
}
