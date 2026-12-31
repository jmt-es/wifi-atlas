use serde::{Deserialize, Serialize};
use thiserror::Error;

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct GpsFix {
    pub latitude_deg: f64,
    pub longitude_deg: f64,
    pub altitude_m: Option<f64>,
    pub time_utc: String,
    pub quality: u8,
    pub satellites: Option<u8>,
    pub hdop: Option<f32>,
}

#[derive(Debug, Error, PartialEq, Eq)]
pub enum GpsError {
    #[error("NMEA sentence must start with '$' and contain a valid *XX checksum")]
    InvalidSyntax,
    #[error("NMEA checksum mismatch")]
    ChecksumMismatch,
    #[error("only GGA sentences are supported by this parser")]
    UnsupportedSentence,
    #[error("GGA sentence is missing a coordinate or time field")]
    MissingField,
    #[error("GGA coordinate is malformed: {0}")]
    MalformedCoordinate(String),
}

/// Parse an NMEA 0183 GGA sentence such as
/// `$GPGGA,123519,4807.038,N,01131.000,E,1,08,0.9,545.4,M,46.9,M,,*47`.
pub fn parse_gga(sentence: &str) -> Result<GpsFix, GpsError> {
    let trimmed = sentence.trim();
    if !trimmed.starts_with('$') {
        return Err(GpsError::InvalidSyntax);
    }
    let star = trimmed.rfind('*').ok_or(GpsError::InvalidSyntax)?;
    if star + 3 > trimmed.len() {
        return Err(GpsError::InvalidSyntax);
    }
    let body_with_dollar = &trimmed[..star];
    let body = &body_with_dollar[1..];
    let expected = u8::from_str_radix(&trimmed[star + 1..star + 3], 16)
        .map_err(|_| GpsError::InvalidSyntax)?;
    let checksum = body.as_bytes().iter().fold(0u8, |acc, byte| acc ^ byte);
    if checksum != expected {
        return Err(GpsError::ChecksumMismatch);
    }

    let fields: Vec<&str> = body.split(',').collect();
    if fields.is_empty() || !fields[0].ends_with("GGA") {
        return Err(GpsError::UnsupportedSentence);
    }
    if fields.len() < 10 {
        return Err(GpsError::MissingField);
    }
    let time_utc = fields[1];
    let lat_raw = fields[2];
    let lat_hemisphere = fields[3];
    let lon_raw = fields[4];
    let lon_hemisphere = fields[5];
    if time_utc.is_empty() || lat_raw.is_empty() || lon_raw.is_empty() {
        return Err(GpsError::MissingField);
    }

    let latitude_deg = parse_coordinate(lat_raw, lat_hemisphere, true)?;
    let longitude_deg = parse_coordinate(lon_raw, lon_hemisphere, false)?;
    let quality = fields[6].parse::<u8>().unwrap_or(0);
    let satellites = fields[7].parse::<u8>().ok();
    let hdop = fields[8].parse::<f32>().ok();
    let altitude_m = fields[9].parse::<f64>().ok();

    Ok(GpsFix {
        latitude_deg,
        longitude_deg,
        altitude_m,
        time_utc: time_utc.to_string(),
        quality,
        satellites,
        hdop,
    })
}

fn parse_coordinate(raw: &str, hemisphere: &str, latitude: bool) -> Result<f64, GpsError> {
    let degree_digits = if latitude { 2 } else { 3 };
    if raw.len() <= degree_digits {
        return Err(GpsError::MalformedCoordinate(raw.to_string()));
    }
    let degrees = raw[..degree_digits]
        .parse::<f64>()
        .map_err(|_| GpsError::MalformedCoordinate(raw.to_string()))?;
    let minutes = raw[degree_digits..]
        .parse::<f64>()
        .map_err(|_| GpsError::MalformedCoordinate(raw.to_string()))?;
    if !(0.0..60.0).contains(&minutes) {
        return Err(GpsError::MalformedCoordinate(raw.to_string()));
    }
    let mut value = degrees + minutes / 60.0;
    match hemisphere {
        "S" | "W" => value = -value,
        "N" if latitude => {}
        "E" if !latitude => {}
        _ => return Err(GpsError::MalformedCoordinate(raw.to_string())),
    }
    Ok(value)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn with_checksum(body: &str) -> String {
        let sum = body.as_bytes().iter().fold(0u8, |acc, byte| acc ^ byte);
        format!("${body}*{sum:02X}")
    }

    #[test]
    fn parses_madrid_gga() {
        let sentence = "$GPGGA,123519,4807.038,N,01131.000,E,1,08,0.9,545.4,M,46.9,M,,*47";
        let fix = parse_gga(sentence).unwrap();
        assert!((fix.latitude_deg - 48.1173).abs() < 0.0001);
        assert!((fix.longitude_deg - 11.516666).abs() < 0.0001);
        assert_eq!(fix.altitude_m, Some(545.4));
        assert_eq!(fix.satellites, Some(8));
        assert_eq!(fix.quality, 1);
    }

    #[test]
    fn parses_southern_western_signed_coordinate() {
        let body = "GNGGA,000001,3352.500,S,07038.500,W,1,12,1.0,12.3,M,0.0,M,,";
        let sentence = with_checksum(body);
        let fix = parse_gga(&sentence).unwrap();
        assert!(fix.latitude_deg < -33.0);
        assert!(fix.longitude_deg < -70.0);
    }

    #[test]
    fn rejects_bad_checksum() {
        let sentence = "$GPGGA,123519,4807.038,N,01131.000,E,1,08,0.9,545.4,M,46.9,M,,*00";
        assert_eq!(parse_gga(sentence), Err(GpsError::ChecksumMismatch));
    }

    #[test]
    fn rejects_non_gga() {
        let body = "GPGSV,3,1,11,03,03,111,00,04,15,270,00,06,01,010,00,13,06,292,00";
        let sentence = with_checksum(body);
        assert_eq!(parse_gga(&sentence), Err(GpsError::UnsupportedSentence));
    }

    #[test]
    fn parses_no_fix_with_empty_optional_fields() {
        let body = "GNGGA,000001,4807.038,N,01131.000,E,0,,,,M,,M,,";
        let fix = parse_gga(&with_checksum(body)).unwrap();
        assert_eq!(fix.quality, 0);
        assert_eq!(fix.satellites, None);
        assert_eq!(fix.hdop, None);
        assert_eq!(fix.altitude_m, None);
    }

    #[test]
    fn rejects_bad_minutes_and_hemisphere() {
        let bad_minutes =
            with_checksum("GPGGA,120000,4860.000,N,01131.000,E,1,08,0.9,10.0,M,0.0,M,,");
        assert!(matches!(
            parse_gga(&bad_minutes),
            Err(GpsError::MalformedCoordinate(_))
        ));
        let bad_hemisphere =
            with_checksum("GPGGA,120000,4807.038,N,01131.000,N,1,08,0.9,10.0,M,0.0,M,,");
        assert!(matches!(
            parse_gga(&bad_hemisphere),
            Err(GpsError::MalformedCoordinate(_))
        ));
        let negative_lat =
            with_checksum("GPGGA,120000,3352.500,S,07038.500,W,1,08,0.9,10.0,M,0.0,M,,");
        let fix = parse_gga(&negative_lat).unwrap();
        assert!(fix.latitude_deg < 0.0 && fix.longitude_deg < 0.0);
    }

    #[test]
    fn rejects_malformed_sentences_and_fields() {
        assert_eq!(parse_gga("GPGGA,1"), Err(GpsError::InvalidSyntax));
        assert_eq!(
            parse_gga("$GPGGA,120000,4807.038,N,01131.000,E,1,08,0.9,10.0,M,0.0,M,,"),
            Err(GpsError::InvalidSyntax)
        );
        assert_eq!(
            parse_gga(&with_checksum("GPGGA,120000")),
            Err(GpsError::MissingField)
        );
        let missing_time = with_checksum("GPGGA,,4807.038,N,01131.000,E,1,08,0.9,10.0,M,0.0,M,,");
        assert_eq!(parse_gga(&missing_time), Err(GpsError::MissingField));
    }
}
