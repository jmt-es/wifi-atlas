//! Offline default-key candidates for Spanish routers and other public router algorithms.
//!
//! Algorithms adapted from Router Keygen (GPLv3) and Py_XXXX:
//! Comtrend CT-5365/AR-5381U (Movistar/Jazztel), ZyXEL P660HW / WLAN_XXXX,
//! Wlan2/Wlan6, Arcadyan/Vodafone EasyBox, D-Link, TP-Link, Tecom, Huawei
//! Infinitum and ONO P1XXXXXX0000X.

use crate::model::MacAddr;
use md5::{Digest as _, Md5};
use sha1::Sha1;
use std::collections::HashSet;

fn hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push_str(&format!("{byte:02x}"));
    }
    out
}

fn md5_hex(input: &[u8]) -> String {
    let mut hasher = Md5::new();
    hasher.update(input);
    hex(&hasher.finalize())
}

fn sha1_hex(input: &[u8]) -> String {
    let mut hasher = Sha1::new();
    hasher.update(input);
    hex(&hasher.finalize())
}

fn push_unique(out: &mut Vec<String>, seen: &mut HashSet<String>, key: String) {
    if (8..=63).contains(&key.len()) && seen.insert(key.clone()) {
        out.push(key);
    }
}

pub fn ssid_key_candidates(ssid: &str, bssid: &MacAddr) -> Vec<String> {
    let mut out = Vec::new();
    let mut seen = HashSet::new();
    let mac = format!(
        "{:02X}{:02X}{:02X}{:02X}{:02X}{:02X}",
        bssid.0[0], bssid.0[1], bssid.0[2], bssid.0[3], bssid.0[4], bssid.0[5]
    );
    let upper_ssid = ssid.to_uppercase();
    let lower_ssid = ssid.to_lowercase();
    let _last4 = if ssid.len() >= 4 {
        &ssid[ssid.len() - 4..]
    } else {
        ""
    };
    let wlan_xxxx_suffix = upper_ssid
        .strip_prefix("WLAN_")
        .or_else(|| upper_ssid.strip_prefix("JAZZTEL_"))
        .unwrap_or("");
    let is_wlan_xxxx =
        wlan_xxxx_suffix.len() == 4 && wlan_xxxx_suffix.chars().all(|c| c.is_ascii_hexdigit());

    // Common defaults / vendor defaults.
    for candidate in [
        "12345678",
        "1234567890",
        "12345670",
        "00000000",
        "11111111",
        "88888888",
        "87654321",
        "admin123",
        "password",
        "00000001",
        "123456789",
        "1234567a",
    ] {
        push_unique(&mut out, &mut seen, candidate.to_string());
    }
    if (8..=63).contains(&ssid.len()) {
        push_unique(&mut out, &mut seen, ssid.to_string());
        push_unique(&mut out, &mut seen, upper_ssid.clone());
        push_unique(&mut out, &mut seen, lower_ssid.clone());
    }
    if mac.len() >= 8 {
        push_unique(&mut out, &mut seen, mac.clone());
        push_unique(&mut out, &mut seen, mac[mac.len() - 8..].to_string());
        push_unique(&mut out, &mut seen, mac[mac.len() - 6..].to_string());
        push_unique(&mut out, &mut seen, mac[mac.len() - 8..].to_lowercase());
    }

    // Comtrend CT-5365 / AR-5381U (Movistar/Jazztel WLAN_XXXX / JAZZTEL_XXXX).
    if is_wlan_xxxx {
        if mac.starts_with("001A2B") {
            let ssid_id = wlan_xxxx_suffix;
            for i in 0..512usize {
                let magic2 = if i < 256 { "64680C" } else { "3872C0" };
                let xx = format!("{:02X}", if i < 256 { i } else { i - 256 });
                let input = format!("bcgbghgg{magic2}{xx}{ssid_id}{mac}");
                push_unique(
                    &mut out,
                    &mut seen,
                    md5_hex(input.as_bytes())[..20].to_string(),
                );
            }
        } else {
            let mac_mod = format!("{}{}", &mac[..8], wlan_xxxx_suffix);
            let input = format!("bcgbghgg{mac_mod}{mac}");
            push_unique(
                &mut out,
                &mut seen,
                md5_hex(input.as_bytes())[..20].to_string(),
            );
        }

        // ZyXEL P660HW / WLAN_XXXX (lowercase md5 input, uppercase output).
        let mac_mod = format!(
            "{}{}",
            &mac[..8].to_lowercase(),
            wlan_xxxx_suffix.to_lowercase()
        );
        let zyxel = md5_hex(mac_mod.as_bytes())[..20].to_uppercase();
        push_unique(&mut out, &mut seen, zyxel);
    }

    // WLAN_XX (Kampanita).
    if upper_ssid.starts_with("WLAN_") && upper_ssid.len() == 7 {
        let m: Vec<char> = mac.chars().collect();
        let mut key = vec!['0'; 26];
        let order = [
            10, 11, 0, 1, 8, 9, 2, 3, 4, 5, 6, 7, 10, 11, 8, 9, 2, 3, 4, 5, 6, 7, 0, 1, 4, 5,
        ];
        for (index, source) in order.iter().enumerate() {
            key[index] = m[*source];
        }
        let first_ssid = &upper_ssid[5..6];
        if first_ssid
            .chars()
            .next()
            .and_then(|c| c.to_digit(16))
            .unwrap_or(0)
            > 9
        {
            let pair: String = key[..2].iter().collect();
            if let Ok(value) = u8::from_str_radix(&pair, 16) {
                let adjusted: Vec<char> =
                    format!("{:02X}", value.saturating_sub(1)).chars().collect();
                key[0] = adjusted[0];
                key[1] = adjusted[1];
            }
        }
        push_unique(&mut out, &mut seen, key.into_iter().collect());
    }

    // WLANxxxxxx / WiFixxxxxx / YaComxxxxxx.
    if (upper_ssid.starts_with("WLAN")
        || upper_ssid.starts_with("WIFI")
        || upper_ssid.starts_with("YACOM"))
        && ssid.len() >= 10
    {
        let ssid_sub: Vec<u8> = ssid[ssid.len() - 6..]
            .bytes()
            .map(|b| {
                if b.is_ascii_digit() {
                    b - b'0'
                } else {
                    b.to_ascii_uppercase().saturating_sub(b'A') + 10
                }
            })
            .collect();
        if ssid_sub.len() == 6 && ssid_sub.iter().all(|v| *v < 16) {
            let last_bytes = [
                (mac.as_bytes()[10] as char).to_digit(16).unwrap_or(0) as u8,
                (mac.as_bytes()[11] as char).to_digit(16).unwrap_or(0) as u8,
            ];
            for i in 0..10u8 {
                let aux = i + (ssid_sub[3] & 0xf) + (last_bytes[0] & 0xf) + (last_bytes[1] & 0xf);
                let aux1 = (ssid_sub[1] & 0xf)
                    + (ssid_sub[2] & 0xf)
                    + (ssid_sub[4] & 0xf)
                    + (ssid_sub[5] & 0xf);
                let second = aux ^ (ssid_sub[5] & 0xf);
                let sixth = aux ^ (ssid_sub[4] & 0xf);
                let tenth = aux ^ (ssid_sub[3] & 0xf);
                let third = aux1 ^ (ssid_sub[2] & 0xf);
                let seventh = aux1 ^ (last_bytes[0] & 0xf);
                let eleventh = aux1 ^ (last_bytes[1] & 0xf);
                let fourth = (last_bytes[0] & 0xf) ^ (ssid_sub[5] & 0xf);
                let eighth = (last_bytes[1] & 0xf) ^ (ssid_sub[4] & 0xf);
                let twelfth = aux ^ aux1;
                let fifth = second ^ eighth;
                let ninth = seventh ^ eleventh;
                let thirteenth = third ^ tenth;
                let first = twelfth ^ sixth;
                let key = format!(
                    "{:X}{:X}{:X}{:X}{:X}{:X}{:X}{:X}{:X}{:X}{:X}{:X}{:X}",
                    first & 0xf,
                    second & 0xf,
                    third & 0xf,
                    fourth & 0xf,
                    fifth & 0xf,
                    sixth & 0xf,
                    seventh & 0xf,
                    eighth & 0xf,
                    ninth & 0xf,
                    tenth & 0xf,
                    eleventh & 0xf,
                    twelfth & 0xf,
                    thirteenth & 0xf,
                );
                push_unique(&mut out, &mut seen, key);
            }
        }
    }

    // Tecom AH-4021/AH-4222.
    if upper_ssid.starts_with("TECOM-AH4") {
        push_unique(
            &mut out,
            &mut seen,
            sha1_hex(ssid.as_bytes())[..26].to_string(),
        );
    }

    // Arcadyan / EasyBox / Vodafone / Arcor: 9 hex chars derived from MAC tail.
    if let Ok(c1_value) = u32::from_str_radix(&mac[8..12], 16) {
        let c1 = format!("{c1_value:05}");
        let s: Vec<char> = c1.chars().collect();
        let m: Vec<char> = mac.chars().collect();
        let hex_val = |c: char| c.to_digit(16).unwrap_or(0) as u8;
        let k1 = ((hex_val(s[1]) + hex_val(s[2]) + hex_val(m[10]) + hex_val(m[11])) & 0xf) as u8;
        let k2 = ((hex_val(m[8]) + hex_val(m[9]) + hex_val(s[3]) + hex_val(s[4])) & 0xf) as u8;
        let x1 = k1 ^ hex_val(s[4]);
        let x2 = k1 ^ hex_val(s[3]);
        let x3 = k1 ^ hex_val(s[2]);
        let y1 = k2 ^ hex_val(m[9]);
        let y2 = k2 ^ hex_val(m[10]);
        let y3 = k2 ^ hex_val(m[11]);
        let z1 = hex_val(m[10]) ^ hex_val(s[4]);
        let z2 = hex_val(m[11]) ^ hex_val(s[3]);
        let z3 = k1 ^ k2;
        let key = format!("{x1:X}{y1:X}{z1:X}{x2:X}{y2:X}{z2:X}{x3:X}{y3:X}{z3:X}");
        push_unique(&mut out, &mut seen, key.clone());
        if key.contains('0') {
            push_unique(&mut out, &mut seen, key.replace('0', "1"));
        }
    }

    // D-Link default key.
    if mac.len() == 12 {
        let map = [
            'X', 'r', 'q', 'a', 'H', 'N', 'p', 'd', 'S', 'Y', 'w', '8', '6', '2', '1', '5',
        ];
        let m: Vec<char> = mac.chars().collect();
        let order = [
            11, 0, 10, 1, 9, 2, 8, 3, 7, 4, 6, 5, 1, 6, 8, 9, 11, 2, 4, 10,
        ];
        let mut dlink = String::new();
        for index in order {
            if let Some(value) = m[index].to_digit(16) {
                if let Some(ch) = map.get(value as usize) {
                    dlink.push(*ch);
                }
            }
        }
        if dlink.len() == 20 {
            push_unique(&mut out, &mut seen, dlink);
        }
    }

    // TP-Link last 8 hex chars.
    if mac.len() >= 8 {
        push_unique(&mut out, &mut seen, mac[4..].to_uppercase());
    }

    // Huawei / Infinitum (1be2 test vector algorithm).
    for key in huawei_candidates(&mac) {
        push_unique(&mut out, &mut seen, key);
    }

    // ONO P1XXXXXX0000X (old WEP/WPA defaults).
    if ssid.len() == 13 && (ssid.starts_with('P') || ssid.starts_with('p')) {
        if let Ok(last) = ssid[11..].parse::<u32>() {
            let suffix = format!("{:02}", last + 1);
            let val = format!("{}{}", &ssid[..11], suffix);
            if val.len() == 13 {
                let mut seed = [0u32; 4];
                for (i, byte) in val.bytes().enumerate() {
                    seed[i % 4] ^= byte as u32;
                }
                let mut rand_number = seed[0] | (seed[1] << 8) | (seed[2] << 16) | (seed[3] << 24);
                let mut key = String::new();
                for _ in 0..5 {
                    rand_number = rand_number.wrapping_mul(0x343fd).wrapping_add(0x269ec3);
                    let tmp = ((rand_number >> 16) & 0xff) as u8;
                    key.push_str(&format!("{tmp:02X}"));
                }
                push_unique(&mut out, &mut seen, key);
                let mut padded = String::new();
                while padded.len() < 64 {
                    padded.push_str(&val);
                }
                padded.truncate(64);
                let digest = md5_hex(padded.as_bytes());
                push_unique(&mut out, &mut seen, digest[..26].to_uppercase());
            }
        }
    }

    out
}

/// Names of public router-default algorithms whose SSID/MAC pattern matches.
/// An empty list means only generic defaults/SSID/MAC forms apply.
pub fn router_algorithms(ssid: &str, bssid: &MacAddr) -> Vec<&'static str> {
    let upper = ssid.to_uppercase();
    let mac = format!(
        "{:02X}{:02X}{:02X}{:02X}{:02X}{:02X}",
        bssid.0[0], bssid.0[1], bssid.0[2], bssid.0[3], bssid.0[4], bssid.0[5]
    );
    let mut hints = Vec::new();
    let wlan_xxxx = upper
        .strip_prefix("WLAN_")
        .or_else(|| upper.strip_prefix("JAZZTEL_"))
        .map(|suffix| suffix.len() == 4 && suffix.chars().all(|c| c.is_ascii_hexdigit()))
        .unwrap_or(false);
    if wlan_xxxx {
        hints.push("Comtrend/ZyXEL");
    }
    if upper.starts_with("WLAN_") && upper.len() == 7 {
        hints.push("Wlan2");
    }
    if (upper.starts_with("WLAN") || upper.starts_with("WIFI") || upper.starts_with("YACOM"))
        && ssid.len() >= 10
    {
        hints.push("Wlan6");
    }
    if upper.starts_with("TECOM-AH4") {
        hints.push("Tecom");
    }
    if ssid.len() == 13 && (ssid.starts_with('P') || ssid.starts_with('p')) {
        let rest: String = ssid.chars().skip(1).collect();
        if rest.chars().all(|c| c.is_ascii_digit()) {
            hints.push("ONO");
        }
    }
    if (upper.starts_with("ARCOR-")
        || upper.starts_with("EASYBOX")
        || upper.starts_with("VODAFONE")
        || upper.starts_with("WLAN-")
        || upper.starts_with("WLAN "))
        && ssid.len() >= 10
    {
        hints.push("Arcadyan/Vodafone");
    }
    if upper.starts_with("DLINK-") || upper.starts_with("D-LINK") {
        hints.push("D-Link");
    }
    if mac.starts_with("F8D111") || upper.starts_with("TP-LINK") {
        hints.push("TP-Link");
    }
    if upper.starts_with("INFINITUM") || mac.starts_with("6416F0") {
        hints.push("Huawei");
    }
    hints
}

fn huawei_candidates(mac: &str) -> Vec<String> {
    if mac.len() != 12 || !mac.chars().all(|c| c.is_ascii_hexdigit()) {
        return Vec::new();
    }
    let a0 = [0u8; 16];
    let a1 = [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15];
    let a2 = [0, 13, 10, 7, 5, 8, 15, 2, 10, 7, 0, 13, 15, 2, 5, 8];
    let a3 = [0, 1, 3, 2, 7, 6, 4, 5, 15, 14, 12, 13, 8, 9, 11, 10];
    let a4 = [0, 5, 11, 14, 7, 2, 12, 9, 15, 10, 4, 1, 8, 13, 3, 6];
    let a5 = [0, 4, 8, 12, 0, 4, 8, 12, 0, 4, 8, 12, 0, 4, 8, 12];
    let a6 = [0, 1, 3, 2, 6, 7, 5, 4, 12, 13, 15, 14, 10, 11, 9, 8];
    let a7 = [0, 8, 0, 8, 1, 9, 1, 9, 2, 10, 2, 10, 3, 11, 3, 11];
    let a8 = [0, 5, 11, 14, 6, 3, 13, 8, 12, 9, 7, 2, 10, 15, 1, 4];
    let a9 = [0, 9, 2, 11, 5, 12, 7, 14, 10, 3, 8, 1, 15, 6, 13, 4];
    let a10 = [0, 14, 13, 3, 11, 5, 6, 8, 6, 8, 11, 5, 13, 3, 0, 14];
    let a11 = [0, 12, 8, 4, 1, 13, 9, 5, 2, 14, 10, 6, 3, 15, 11, 7];
    let a12 = [0, 4, 9, 13, 2, 6, 11, 15, 4, 0, 13, 9, 6, 2, 15, 11];
    let a13 = [0, 8, 1, 9, 3, 11, 2, 10, 6, 14, 7, 15, 5, 13, 4, 12];
    let a14 = [0, 1, 3, 2, 7, 6, 4, 5, 14, 15, 13, 12, 9, 8, 10, 11];
    let a15 = [0, 1, 3, 2, 6, 7, 5, 4, 13, 12, 14, 15, 11, 10, 8, 9];
    let n1 = [0, 14, 10, 4, 8, 6, 2, 12, 0, 14, 10, 4, 8, 6, 2, 12];
    let n2 = [0, 8, 0, 8, 3, 11, 3, 11, 6, 14, 6, 14, 5, 13, 5, 13];
    let n3 = [0, 0, 3, 3, 2, 2, 1, 1, 4, 4, 7, 7, 6, 6, 5, 5];
    let n4 = [0, 11, 12, 7, 15, 4, 3, 8, 14, 5, 2, 9, 1, 10, 13, 6];
    let n5 = [0, 5, 1, 4, 6, 3, 7, 2, 12, 9, 13, 8, 10, 15, 11, 14];
    let n6 = [0, 14, 4, 10, 11, 5, 15, 1, 6, 8, 2, 12, 13, 3, 9, 7];
    let n7 = [0, 9, 0, 9, 5, 12, 5, 12, 10, 3, 10, 3, 15, 6, 15, 6];
    let n8 = [0, 5, 11, 14, 2, 7, 9, 12, 12, 9, 7, 2, 14, 11, 5, 0];
    let n9 = [0, 0, 0, 0, 4, 4, 4, 4, 0, 0, 0, 0, 4, 4, 4, 4];
    let n10 = [0, 8, 1, 9, 3, 11, 2, 10, 5, 13, 4, 12, 6, 14, 7, 15];
    let n11 = [0, 14, 13, 3, 9, 7, 4, 10, 6, 8, 11, 5, 15, 1, 2, 12];
    let n12 = [0, 13, 10, 7, 4, 9, 14, 3, 10, 7, 0, 13, 14, 3, 4, 9];
    let n13 = [0, 1, 3, 2, 6, 7, 5, 4, 15, 14, 12, 13, 9, 8, 10, 11];
    let n14 = [0, 1, 3, 2, 4, 5, 7, 6, 12, 13, 15, 14, 8, 9, 11, 10];
    let n15 = [0, 6, 12, 10, 9, 15, 5, 3, 2, 4, 14, 8, 11, 13, 7, 1];
    let n16 = [0, 11, 6, 13, 13, 6, 11, 0, 11, 0, 13, 6, 6, 13, 0, 11];
    let n17 = [0, 12, 8, 4, 1, 13, 9, 5, 3, 15, 11, 7, 2, 14, 10, 6];
    let n18 = [0, 12, 9, 5, 2, 14, 11, 7, 5, 9, 12, 0, 7, 11, 14, 2];
    let n19 = [0, 6, 13, 11, 10, 12, 7, 1, 5, 3, 8, 14, 15, 9, 2, 4];
    let n20 = [0, 9, 3, 10, 7, 14, 4, 13, 14, 7, 13, 4, 9, 0, 10, 3];
    let n21 = [0, 4, 8, 12, 1, 5, 9, 13, 2, 6, 10, 14, 3, 7, 11, 15];
    let n22 = [0, 1, 2, 3, 5, 4, 7, 6, 11, 10, 9, 8, 14, 15, 12, 13];
    let n23 = [0, 7, 15, 8, 14, 9, 1, 6, 12, 11, 3, 4, 2, 5, 13, 10];
    let n24 = [0, 5, 10, 15, 4, 1, 14, 11, 8, 13, 2, 7, 12, 9, 6, 3];
    let n25 = [0, 11, 6, 13, 13, 6, 11, 0, 10, 1, 12, 7, 7, 12, 1, 10];
    let n26 = [0, 13, 10, 7, 4, 9, 14, 3, 8, 5, 2, 15, 12, 1, 6, 11];
    let n27 = [0, 4, 9, 13, 2, 6, 11, 15, 5, 1, 12, 8, 7, 3, 14, 10];
    let n28 = [0, 14, 12, 2, 8, 6, 4, 10, 0, 14, 12, 2, 8, 6, 4, 10];
    let n29 = [0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3];
    let n30 = [0, 15, 14, 1, 12, 3, 2, 13, 8, 7, 6, 9, 4, 11, 10, 5];
    let n31 = [0, 10, 4, 14, 9, 3, 13, 7, 2, 8, 6, 12, 11, 1, 15, 5];
    let n32 = [0, 10, 5, 15, 11, 1, 14, 4, 6, 12, 3, 9, 13, 7, 8, 2];
    let n33 = [0, 4, 9, 13, 3, 7, 10, 14, 7, 3, 14, 10, 4, 0, 13, 9];
    let key = [
        30u8, 31, 32, 33, 34, 35, 36, 37, 38, 39, 61, 62, 63, 64, 65, 66,
    ];
    let m: Vec<usize> = mac
        .chars()
        .map(|c| c.to_digit(16).unwrap_or(0) as usize)
        .collect();
    let s1 = n1[m[0]]
        ^ a4[m[1]]
        ^ a6[m[2]]
        ^ a1[m[3]]
        ^ a11[m[4]]
        ^ n20[m[5]]
        ^ a10[m[6]]
        ^ a4[m[7]]
        ^ a8[m[8]]
        ^ a2[m[9]]
        ^ a5[m[10]]
        ^ a9[m[11]]
        ^ 5;
    let s2 = n2[m[0]]
        ^ n8[m[1]]
        ^ n15[m[2]]
        ^ n17[m[3]]
        ^ a12[m[4]]
        ^ n21[m[5]]
        ^ n24[m[6]]
        ^ a9[m[7]]
        ^ n27[m[8]]
        ^ n29[m[9]]
        ^ a11[m[10]]
        ^ n32[m[11]]
        ^ 10;
    let s3 = n3[m[0]]
        ^ n9[m[1]]
        ^ a5[m[2]]
        ^ a9[m[3]]
        ^ n19[m[4]]
        ^ n22[m[5]]
        ^ a12[m[6]]
        ^ n25[m[7]]
        ^ a11[m[8]]
        ^ a13[m[9]]
        ^ n30[m[10]]
        ^ n33[m[11]]
        ^ 11;
    let s4 = n4[m[0]]
        ^ n10[m[1]]
        ^ n16[m[2]]
        ^ n18[m[3]]
        ^ a13[m[4]]
        ^ n23[m[5]]
        ^ a1[m[6]]
        ^ n26[m[7]]
        ^ n28[m[8]]
        ^ a3[m[9]]
        ^ a6[m[10]]
        ^ a0[m[11]]
        ^ 10;
    let ya = a2[m[0]]
        ^ n11[m[1]]
        ^ a7[m[2]]
        ^ a8[m[3]]
        ^ a14[m[4]]
        ^ a5[m[5]]
        ^ a5[m[6]]
        ^ a2[m[7]]
        ^ a0[m[8]]
        ^ a1[m[9]]
        ^ a15[m[10]]
        ^ a0[m[11]]
        ^ 13;
    let yb = n5[m[0]]
        ^ n12[m[1]]
        ^ a5[m[2]]
        ^ a7[m[3]]
        ^ a2[m[4]]
        ^ a14[m[5]]
        ^ a1[m[6]]
        ^ a5[m[7]]
        ^ a0[m[8]]
        ^ a0[m[9]]
        ^ n31[m[10]]
        ^ a15[m[11]]
        ^ 4;
    let yc = a3[m[0]]
        ^ a5[m[1]]
        ^ a2[m[2]]
        ^ a10[m[3]]
        ^ a7[m[4]]
        ^ a8[m[5]]
        ^ a14[m[6]]
        ^ a5[m[7]]
        ^ a5[m[8]]
        ^ a2[m[9]]
        ^ a0[m[10]]
        ^ a1[m[11]]
        ^ 7;
    let yd = n6[m[0]]
        ^ n13[m[1]]
        ^ a8[m[2]]
        ^ a2[m[3]]
        ^ a5[m[4]]
        ^ a7[m[5]]
        ^ a2[m[6]]
        ^ a14[m[7]]
        ^ a1[m[8]]
        ^ a5[m[9]]
        ^ a0[m[10]]
        ^ a0[m[11]]
        ^ 14;
    let ye = n7[m[0]]
        ^ n14[m[1]]
        ^ a3[m[2]]
        ^ a5[m[3]]
        ^ a2[m[4]]
        ^ a10[m[5]]
        ^ a7[m[6]]
        ^ a8[m[7]]
        ^ a14[m[8]]
        ^ a5[m[9]]
        ^ a5[m[10]]
        ^ a2[m[11]]
        ^ 7;
    let ssid = [
        '0', '1', '2', '3', '4', '5', '6', '7', '8', '9', 'a', 'b', 'c', 'd', 'e', 'f',
    ];
    let expected_ssid = format!(
        "{}{}{}{}",
        ssid[(s1 & 0xf) as usize],
        ssid[(s2 & 0xf) as usize],
        ssid[(s3 & 0xf) as usize],
        ssid[(s4 & 0xf) as usize]
    );
    let _ = expected_ssid; // Kept for parity with the reference algorithm; callers use all candidates.
    let code = format!(
        "{}{}{}{}{}",
        key[(ya & 15) as usize],
        key[(yb & 15) as usize],
        key[(yc & 15) as usize],
        key[(yd & 15) as usize],
        key[(ye & 15) as usize]
    );
    vec![code]
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mac(value: &str) -> MacAddr {
        MacAddr::parse(value).unwrap()
    }

    #[test]
    fn arcadyan_reference_vectors() {
        let keys = ssid_key_candidates("Arcor-910B02", &mac("00:12:BF:91:0B:EC"));
        assert!(keys.contains(&"F9C8C9DEF".to_string()));
        let keys = ssid_key_candidates("VodafoneGG11", &mac("74:31:70:33:00:11"));
        assert!(keys.contains(&"58639029A".to_string()));
        assert!(keys.contains(&"58639129A".to_string()));
    }

    #[test]
    fn comtrend_reference_vectors() {
        let keys = ssid_key_candidates("JAZZTEL_1234", &mac("00:1A:2B:11:22:33"));
        assert!(keys.contains(&"9e701814299bf841e288".to_string()));
        assert!(keys.contains(&"cb20cce51c5bc7457e08".to_string()));
    }

    #[test]
    fn dlink_huawei_and_wlan6_reference_vectors() {
        let keys = ssid_key_candidates("DLink-123456", &mac("12:34:56:78:9A:BC"));
        assert!(keys.contains(&"6r8qwaYHSNdpqdYw6aN8".to_string()));
        let keys = ssid_key_candidates("INFINITUM1be2", &mac("64:16:F0:35:1C:FD"));
        assert!(keys.contains(&"3432333133".to_string()));
        let keys = ssid_key_candidates("WLAN123456", &mac("11:22:33:44:55:66"));
        assert!(keys.contains(&"5630556304607".to_string()));
        assert!(keys.contains(&"5730446305616".to_string()));
        assert!(keys.contains(&"5E30DD630C68F".to_string()));
    }

    #[test]
    fn always_includes_common_and_ssid_candidates_without_duplicates() {
        let keys = ssid_key_candidates("MOVISTAR_2AD4", &mac("7C:DB:98:B7:2A:D5"));
        assert!(keys.contains(&"12345678".to_string()));
        assert!(keys.contains(&"MOVISTAR_2AD4".to_string()));
        let unique: HashSet<_> = keys.iter().collect();
        assert_eq!(unique.len(), keys.len());
        assert!(router_algorithms("MOVISTAR_2AD4", &mac("7C:DB:98:B7:2A:D5")).is_empty());
        assert_eq!(
            router_algorithms("JAZZTEL_1234", &mac("00:1A:2B:11:22:33")),
            vec!["Comtrend/ZyXEL"]
        );
        assert_eq!(
            router_algorithms("WLAN123456", &mac("11:22:33:44:55:66")),
            vec!["Wlan6"]
        );
        assert_eq!(
            router_algorithms("VodafoneGG11", &mac("74:31:70:33:00:11")),
            vec!["Arcadyan/Vodafone"]
        );
    }
}
