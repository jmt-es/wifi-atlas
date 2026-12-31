use crate::model::{AccessPoint, Security};
use crate::parser::{parse_frame, ParseError, ParsedFrame};
use thiserror::Error;

#[derive(Debug, Error, PartialEq, Eq)]
pub enum PcapError {
    #[error("truncated pcapng block at offset {0}")]
    Truncated(usize),
    #[error("invalid pcapng block at offset {0}: total length {1}")]
    BadBlock(usize, u32),
    #[error("packet references unknown interface {0}")]
    UnknownInterface(u32),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PcapngPacket<'a> {
    pub interface_id: u32,
    pub link_type: u16,
    pub timestamp_units: Option<u64>,
    pub data: &'a [u8],
}

fn le_u16(data: &[u8], offset: usize) -> Option<u16> {
    let bytes = data.get(offset..offset + 2)?;
    Some(u16::from_le_bytes([bytes[0], bytes[1]]))
}

fn le_u32(data: &[u8], offset: usize) -> Option<u32> {
    let bytes = data.get(offset..offset + 4)?;
    Some(u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
}

/// Walk every packet in a pcapng byte buffer without allocating per packet.
pub fn visit_pcapng<'a, F>(bytes: &'a [u8], mut visitor: F) -> Result<(), PcapError>
where
    F: FnMut(PcapngPacket<'a>) -> Result<(), PcapError>,
{
    let mut offset = 0usize;
    let mut interfaces: Vec<u16> = Vec::new();
    while offset < bytes.len() {
        if offset + 12 > bytes.len() {
            return Err(PcapError::Truncated(offset));
        }
        let block_type = le_u32(bytes, offset).unwrap_or(0);
        let total_len = le_u32(bytes, offset + 4).unwrap_or(0);
        if total_len < 12 || total_len % 4 != 0 {
            return Err(PcapError::BadBlock(offset, total_len));
        }
        let total_len_usize = total_len as usize;
        let end = offset
            .checked_add(total_len_usize)
            .filter(|end| *end <= bytes.len())
            .ok_or(PcapError::Truncated(offset))?;
        let trailing_len = le_u32(bytes, end - 4).unwrap_or(0);
        if trailing_len != total_len {
            return Err(PcapError::BadBlock(offset, total_len));
        }
        let body = &bytes[offset + 8..end - 4];
        match block_type {
            0x0A0D_0D0A => {
                interfaces.clear();
            }
            0x0000_0001 => {
                let link_type = le_u16(body, 0).ok_or(PcapError::BadBlock(offset, total_len))?;
                interfaces.push(link_type);
            }
            0x0000_0006 => {
                if body.len() < 20 {
                    return Err(PcapError::BadBlock(offset, total_len));
                }
                let interface_id = le_u32(body, 0).unwrap_or(0);
                let link_type = *interfaces
                    .get(interface_id as usize)
                    .ok_or(PcapError::UnknownInterface(interface_id))?;
                let ts_high = le_u32(body, 4).unwrap_or(0) as u64;
                let ts_low = le_u32(body, 8).unwrap_or(0) as u64;
                let cap_len = le_u32(body, 12).unwrap_or(0) as usize;
                let packet_len = le_u32(body, 16).unwrap_or(0) as usize;
                let captured = cap_len.min(packet_len);
                let data = body
                    .get(20..20 + captured)
                    .ok_or(PcapError::BadBlock(offset, total_len))?;
                visitor(PcapngPacket {
                    interface_id,
                    link_type,
                    timestamp_units: Some((ts_high << 32) | ts_low),
                    data,
                })?;
            }
            0x0000_0003 => {
                if body.len() < 4 || interfaces.is_empty() {
                    return Err(PcapError::BadBlock(offset, total_len));
                }
                let original_len = le_u32(body, 0).unwrap_or(0) as usize;
                let available = body.len() - 4;
                let captured = original_len.min(available);
                visitor(PcapngPacket {
                    interface_id: 0,
                    link_type: interfaces[0],
                    timestamp_units: None,
                    data: &body[4..4 + captured],
                })?;
            }
            _ => {}
        }
        offset = end;
    }
    Ok(())
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct RadiotapInfo {
    pub flags: Option<u8>,
    pub rssi_dbm: Option<i8>,
}

fn align(offset: usize, alignment: usize) -> Option<usize> {
    let mask = alignment - 1;
    offset.checked_add(mask).map(|value| value & !mask)
}

/// Parse the first fields of a radiotap header (flags and antenna signal).
/// Only fields before the signal field are skipped; extended present words are
/// accounted for because fields are ordered by radiotap bit number.
pub fn parse_radiotap(data: &[u8]) -> Option<(usize, RadiotapInfo)> {
    if data.len() < 8 {
        return None;
    }
    let header_len = u16::from_le_bytes([data[2], data[3]]) as usize;
    if header_len < 8 || header_len > data.len() {
        return None;
    }
    let first_present = le_u32(data, 4)?;
    let mut present_words = 1usize;
    let mut word = first_present;
    while word & 0x8000_0000 != 0 {
        word = le_u32(data, 4 + present_words * 4)?;
        present_words += 1;
        if present_words > 8 {
            return None;
        }
    }
    let mut offset = 4 + present_words * 4;
    let mut info = RadiotapInfo::default();
    if first_present & (1 << 0) != 0 {
        offset = align(offset, 8)?;
        offset += 8;
    }
    if first_present & (1 << 1) != 0 {
        info.flags = data.get(offset).copied();
        offset += 1;
    }
    if first_present & (1 << 2) != 0 {
        offset += 1;
    }
    if first_present & (1 << 3) != 0 {
        offset = align(offset, 2)?;
        offset += 4;
    }
    if first_present & (1 << 4) != 0 {
        offset = align(offset, 2)?;
        offset += 2;
    }
    if first_present & (1 << 5) != 0 {
        info.rssi_dbm = data.get(offset).map(|byte| *byte as i8);
    }
    if offset > header_len {
        return None;
    }
    Some((header_len, info))
}

/// Strip the link-layer header and return the 802.11 frame when the link type
/// is supported (radiotap or raw IEEE 802.11). Radiotap FCS trailers are removed
/// when the flags field reports them.
pub fn ieee80211_payload(link_type: u16, data: &[u8]) -> Option<&[u8]> {
    match link_type {
        127 => {
            let (header_len, info) = parse_radiotap(data)?;
            let mut payload = &data[header_len..];
            if info.flags.unwrap_or(0) & 0x10 != 0 && payload.len() >= 4 {
                payload = &payload[..payload.len() - 4];
            }
            Some(payload)
        }
        105 => Some(data),
        _ => None,
    }
}

#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct PcapScan {
    pub packets: u64,
    pub parsed_frames: u64,
    pub ignored_frames: u64,
    pub parse_errors: u64,
    pub probe_requests: u64,
    pub networks: Vec<AccessPoint>,
}

/// Scan a pcapng file with monitor-mode 802.11 frames and aggregate beacons.
pub fn scan_pcapng(bytes: &[u8]) -> Result<PcapScan, PcapError> {
    let mut scan = PcapScan::default();
    visit_pcapng(bytes, |packet| {
        scan.packets += 1;
        let (payload, rssi) = match packet.link_type {
            127 => {
                let Some((header_len, info)) = parse_radiotap(packet.data) else {
                    return Ok(());
                };
                let mut payload = &packet.data[header_len..];
                if info.flags.unwrap_or(0) & 0x10 != 0 && payload.len() >= 4 {
                    payload = &payload[..payload.len() - 4];
                }
                (payload, info.rssi_dbm)
            }
            105 => (packet.data, None),
            _ => return Ok(()),
        };
        match parse_frame(payload) {
            Ok(ParsedFrame::Beacon(beacon)) => {
                scan.parsed_frames += 1;
                let channel = beacon.channel.unwrap_or(0);
                let observation = AccessPoint {
                    bssid: beacon.bssid,
                    ssid: beacon.ssid,
                    channel,
                    band: beacon.band,
                    rssi_dbm: rssi.or(beacon.rssi_dbm),
                    security: beacon.security,
                    pmf: beacon.pmf,
                    wps: beacon.wps,
                    capabilities: beacon.capabilities,
                    observations: 1,
                    first_seen_unix: packet.timestamp_units,
                    last_seen_unix: packet.timestamp_units,
                    vendor: None,
                };
                if let Some(existing) = scan
                    .networks
                    .iter_mut()
                    .find(|ap| ap.bssid == observation.bssid)
                {
                    existing.observations += 1;
                    if existing.ssid.is_hidden() && !observation.ssid.is_hidden() {
                        existing.ssid = observation.ssid;
                    }
                    if existing.channel == 0 && observation.channel != 0 {
                        existing.channel = observation.channel;
                        existing.band = observation.band;
                    }
                    if existing.security == Security::Unknown {
                        existing.security = observation.security;
                        existing.pmf = observation.pmf;
                    }
                    if observation.wps.enabled {
                        existing.wps = observation.wps;
                    }
                    existing.capabilities = observation.capabilities;
                    existing.rssi_dbm = match (existing.rssi_dbm, observation.rssi_dbm) {
                        (Some(old), Some(new)) => Some(old.max(new)),
                        (None, new) => new,
                        (old, None) => old,
                    };
                    existing.last_seen_unix = observation.last_seen_unix;
                } else {
                    scan.networks.push(observation);
                }
            }
            Ok(ParsedFrame::ProbeRequest(_)) => {
                scan.parsed_frames += 1;
                scan.probe_requests += 1;
            }
            Err(ParseError::NotManagement { .. }) | Err(ParseError::UnsupportedSubtype(_)) => {
                scan.ignored_frames += 1;
            }
            Err(_) => {
                scan.parse_errors += 1;
            }
        }
        Ok(())
    })?;
    scan.networks.sort_by_key(|ap| ap.bssid.to_string());
    Ok(scan)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn block(block_type: u32, body: &[u8]) -> Vec<u8> {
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

    fn synthetic_beacon() -> Vec<u8> {
        let mut frame = vec![0u8; 36];
        frame[0] = 0x80;
        frame[10..16].copy_from_slice(&[0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0x01]);
        frame[16..22].copy_from_slice(&[0x10, 0x20, 0x30, 0x40, 0x50, 0x60]);
        frame[34] = 0x11;
        frame.extend_from_slice(&[0, 6, b'H', b'u', b'e', b'r', b't', b'a']);
        frame.extend_from_slice(&[3, 1, 5]);
        frame
    }

    #[test]
    fn scan_synthetic_pcapng_with_radiotap() {
        let mut file = Vec::new();
        file.extend_from_slice(&block(0x0A0D_0D0A, &[0x4D, 0x3C, 0x2B, 0x1A]));
        let mut idb = vec![0u8; 8];
        idb[0..2].copy_from_slice(&127u16.to_le_bytes());
        file.extend_from_slice(&block(1, &idb));

        let frame = synthetic_beacon();
        let mut radiotap = vec![0u8; 8];
        radiotap[2..4].copy_from_slice(&8u16.to_le_bytes());
        radiotap.extend_from_slice(&frame);
        let mut epb = vec![0u8; 20];
        epb[12..16].copy_from_slice(&(radiotap.len() as u32).to_le_bytes());
        epb[16..20].copy_from_slice(&(radiotap.len() as u32).to_le_bytes());
        epb.extend_from_slice(&radiotap);
        file.extend_from_slice(&block(6, &epb));

        let scan = scan_pcapng(&file).unwrap();
        assert_eq!(scan.packets, 1);
        assert_eq!(scan.parsed_frames, 1);
        assert_eq!(scan.parse_errors, 0);
        assert_eq!(scan.networks.len(), 1);
        assert_eq!(scan.networks[0].ssid.as_str(), "Huerta");
        assert_eq!(scan.networks[0].channel, 5);
    }

    #[test]
    fn strips_fcs_when_radiotap_flags_report_it() {
        let mut radiotap = vec![0u8; 12];
        radiotap[2..4].copy_from_slice(&12u16.to_le_bytes());
        radiotap[4..8].copy_from_slice(&(1u32 << 1).to_le_bytes()); // flags present
        radiotap[8] = 0x10; // FCS at end
        let mut packet = radiotap;
        let beacon = synthetic_beacon();
        packet.extend_from_slice(&beacon);
        packet.extend_from_slice(&[0xDE, 0xAD, 0xBE, 0xEF]); // FCS

        let parsed = ieee80211_payload(127, &packet).unwrap();
        assert_eq!(parsed.len(), beacon.len());
        let ParsedFrame::Beacon(frame) = parse_frame(parsed).unwrap() else {
            panic!("expected beacon");
        };
        assert_eq!(frame.ssid.as_str(), "Huerta");
        let (header_len, info) = parse_radiotap(&packet).unwrap();
        assert_eq!(header_len, 12);
        assert_eq!(info.flags, Some(0x10));
    }

    #[test]
    fn rejects_truncated_and_bad_lengths() {
        assert_eq!(
            visit_pcapng(&[0u8; 4], |_| Ok(())),
            Err(PcapError::Truncated(0))
        );
        let mut bad = Vec::new();
        bad.extend_from_slice(&1u32.to_le_bytes());
        bad.extend_from_slice(&13u32.to_le_bytes());
        bad.extend_from_slice(&[0u8; 5]);
        assert!(matches!(
            visit_pcapng(&bad, |_| Ok(())),
            Err(PcapError::BadBlock(_, _))
        ));
    }

    fn epb(interface_id: u32, packet: &[u8]) -> Vec<u8> {
        let mut body = vec![0u8; 20];
        body[0..4].copy_from_slice(&interface_id.to_le_bytes());
        body[4..8].copy_from_slice(&1u32.to_le_bytes()); // timestamp high
        body[8..12].copy_from_slice(&2u32.to_le_bytes()); // timestamp low
        body[12..16].copy_from_slice(&(packet.len() as u32).to_le_bytes());
        body[16..20].copy_from_slice(&(packet.len() as u32).to_le_bytes());
        body.extend_from_slice(packet);
        block(6, &body)
    }

    fn radiotap_plain() -> Vec<u8> {
        let mut rt = vec![0u8; 8];
        rt[2..4].copy_from_slice(&8u16.to_le_bytes());
        rt
    }

    fn radiotap_with_rssi(rssi: i8) -> Vec<u8> {
        let mut rt = vec![0u8; 12];
        rt[2..4].copy_from_slice(&12u16.to_le_bytes());
        rt[4..8].copy_from_slice(&(1u32 << 5).to_le_bytes()); // signal present
        rt[8] = rssi as u8;
        rt
    }

    fn pcapng_with_epbs(link_type: u16, packets: &[Vec<u8>]) -> Vec<u8> {
        let mut file = Vec::new();
        file.extend_from_slice(&block(0x0A0D_0D0A, &[0x4D, 0x3C, 0x2B, 0x1A]));
        let mut idb = vec![0u8; 8];
        idb[0..2].copy_from_slice(&link_type.to_le_bytes());
        file.extend_from_slice(&block(1, &idb));
        for packet in packets {
            file.extend_from_slice(&epb(0, packet));
        }
        file
    }

    #[test]
    fn parses_simple_packet_block() {
        let mut file = Vec::new();
        file.extend_from_slice(&block(0x0A0D_0D0A, &[0x4D, 0x3C, 0x2B, 0x1A]));
        let mut idb = vec![0u8; 8];
        idb[0..2].copy_from_slice(&105u16.to_le_bytes());
        file.extend_from_slice(&block(1, &idb));
        let frame = synthetic_beacon();
        let mut spb = Vec::new();
        spb.extend_from_slice(&(frame.len() as u32).to_le_bytes());
        spb.extend_from_slice(&frame);
        file.extend_from_slice(&block(3, &spb));
        let scan = scan_pcapng(&file).unwrap();
        assert_eq!(scan.networks.len(), 1);
        assert_eq!(scan.networks[0].ssid.as_str(), "Huerta");
    }

    #[test]
    fn aggregates_duplicate_beacons_and_keeps_best_rssi() {
        let mut hidden = synthetic_beacon();
        hidden.truncate(36);
        hidden.extend_from_slice(&[0, 0, 3, 1, 5]); // hidden SSID + channel 5
        let visible = synthetic_beacon();
        let mut first = radiotap_with_rssi(-80);
        first.extend_from_slice(&hidden);
        let mut second = radiotap_with_rssi(-50);
        second.extend_from_slice(&visible);
        let file = pcapng_with_epbs(127, &[first, second]);
        let scan = scan_pcapng(&file).unwrap();
        assert_eq!(scan.networks.len(), 1);
        assert_eq!(scan.networks[0].observations, 2);
        assert_eq!(scan.networks[0].ssid.as_str(), "Huerta");
        assert_eq!(scan.networks[0].rssi_dbm, Some(-50));
    }

    #[test]
    fn parses_extended_present_words_flags_and_rssi() {
        let mut rt = vec![0u8; 34];
        rt[2..4].copy_from_slice(&34u16.to_le_bytes());
        let present0 = (1u32 << 31) | (1 << 0) | (1 << 1) | (1 << 2) | (1 << 3) | (1 << 5);
        rt[4..8].copy_from_slice(&present0.to_le_bytes());
        rt[8..12].copy_from_slice(&0u32.to_le_bytes()); // second present word terminates
        rt[16..24].copy_from_slice(&123u64.to_le_bytes()); // TSFT
        rt[24] = 0x10; // flags: FCS
        rt[25] = 2; // rate
        rt[26..30].copy_from_slice(&[0x80, 0x09, 0xA0, 0x00]); // channel 2432 MHz
        rt[30] = (-79i8) as u8;
        let (header_len, info) = parse_radiotap(&rt).unwrap();
        assert_eq!(header_len, 34);
        assert_eq!(info.flags, Some(0x10));
        assert_eq!(info.rssi_dbm, Some(-79));
    }

    #[test]
    fn resets_interfaces_between_sections_and_errors_on_unknown_interface() {
        let mut file = Vec::new();
        file.extend_from_slice(&block(0x0A0D_0D0A, &[0x4D, 0x3C, 0x2B, 0x1A]));
        let mut idb = vec![0u8; 8];
        idb[0..2].copy_from_slice(&105u16.to_le_bytes());
        file.extend_from_slice(&block(1, &idb));
        file.extend_from_slice(&epb(0, &synthetic_beacon()));
        // New section, new interface table (radiotap).
        file.extend_from_slice(&block(0x0A0D_0D0A, &[0x4D, 0x3C, 0x2B, 0x1A]));
        idb[0..2].copy_from_slice(&127u16.to_le_bytes());
        file.extend_from_slice(&block(1, &idb));
        let mut packet = radiotap_plain();
        packet.extend_from_slice(&synthetic_beacon());
        file.extend_from_slice(&epb(0, &packet));
        let scan = scan_pcapng(&file).unwrap();
        assert_eq!(scan.networks.len(), 1);
        assert_eq!(scan.networks[0].observations, 2);

        let bad = pcapng_with_epbs(105, &[]);
        let mut with_unknown = bad.clone();
        with_unknown.extend_from_slice(&epb(3, &synthetic_beacon()));
        assert_eq!(
            scan_pcapng(&with_unknown),
            Err(PcapError::UnknownInterface(3))
        );
    }

    #[test]
    fn malformed_radiotap_and_random_bytes_do_not_panic() {
        assert!(parse_radiotap(&[0u8; 3]).is_none());
        let mut short_header = vec![0u8; 8];
        short_header[2..4].copy_from_slice(&2u16.to_le_bytes());
        assert!(parse_radiotap(&short_header).is_none());
        let mut state: u64 = 0xD1B5_4A32_D192_ED03;
        for len in 0..64usize {
            for _ in 0..4 {
                let mut bytes = vec![0u8; len];
                for byte in &mut bytes {
                    state ^= state << 13;
                    state ^= state >> 7;
                    state ^= state << 17;
                    *byte = (state & 0xFF) as u8;
                }
                let _ = scan_pcapng(&bytes);
            }
        }
    }

    #[test]
    fn unsupported_link_types_are_ignored() {
        let file = pcapng_with_epbs(1, &[vec![0u8; 64]]);
        let scan = scan_pcapng(&file).unwrap();
        assert_eq!(scan.packets, 1);
        assert_eq!(scan.networks.len(), 0);
        assert_eq!(scan.parse_errors, 0);
    }
}
