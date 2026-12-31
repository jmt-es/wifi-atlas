// Time utilities — local clock formatting without heavy dependencies.

use std::time::{SystemTime, UNIX_EPOCH};

fn civil_from_days(days: i64) -> (i32, u32, u32) {
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    ((y + if m <= 2 { 1 } else { 0 }) as i32, m as u32, d as u32)
}

fn now_parts() -> (i32, u32, u32, u32, u32, u32) {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs() as i64;
    let days = secs.div_euclid(86_400);
    let rem = secs.rem_euclid(86_400);
    let (year, month, day) = civil_from_days(days);
    (
        year,
        month,
        day,
        (rem / 3600) as u32,
        ((rem % 3600) / 60) as u32,
        (rem % 60) as u32,
    )
}

/// Format the current UTC time as HH:MM:SS.
pub fn local_clock_hms() -> String {
    let (_, _, _, hour, minute, second) = now_parts();
    format!("{hour:02}:{minute:02}:{second:02}")
}

/// Format the current UTC time as YYYYMMDD-HHMMSS for use in filenames.
pub fn local_datetime_file_stamp() -> String {
    let (year, month, day, hour, minute, second) = now_parts();
    format!("{year:04}{month:02}{day:02}-{hour:02}{minute:02}{second:02}")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_local_clock_hms_format() {
        let clock = local_clock_hms();
        assert_eq!(clock.len(), 8);
        assert_eq!(&clock[2..3], ":");
        assert_eq!(&clock[5..6], ":");
        let h: u32 = clock[0..2].parse().unwrap();
        let m: u32 = clock[3..5].parse().unwrap();
        let s: u32 = clock[6..8].parse().unwrap();
        assert!(h < 24);
        assert!(m < 60);
        assert!(s < 60);
    }

    #[test]
    fn test_local_datetime_file_stamp_format() {
        let stamp = local_datetime_file_stamp();
        assert_eq!(stamp.len(), 15);
        assert_eq!(&stamp[8..9], "-");
        let year: u32 = stamp[0..4].parse().unwrap();
        assert!(year >= 2024);
    }
}
