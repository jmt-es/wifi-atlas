use atlas_core::parse_frame;
use std::hint::black_box;
use std::time::Instant;

fn beacon_bytes() -> Vec<u8> {
    let mut frame = vec![0u8; 36];
    frame[0] = 0x80;
    frame[10..16].copy_from_slice(&[0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0x01]);
    frame[16..22].copy_from_slice(&[0x10, 0x20, 0x30, 0x40, 0x50, 0x60]);
    frame[34] = 0x11; // ESS + Privacy
    let mut ssid = vec![0, 7];
    ssid.extend_from_slice(b"Huerta!");
    frame.extend_from_slice(&ssid);
    frame.extend_from_slice(&[3, 1, 6]);
    let mut rsn = vec![48, 24];
    rsn.extend_from_slice(&[1, 0]);
    rsn.extend_from_slice(&[0x00, 0x0F, 0xAC, 0x04]);
    rsn.extend_from_slice(&[1, 0]);
    rsn.extend_from_slice(&[0x00, 0x0F, 0xAC, 0x04]);
    rsn.extend_from_slice(&[1, 0]);
    rsn.extend_from_slice(&[0x00, 0x0F, 0xAC, 0x02]);
    rsn.extend_from_slice(&[0x00, 0x00]);
    frame.extend_from_slice(&rsn);
    frame
}

fn main() {
    let frame = beacon_bytes();
    let iterations: u64 = std::env::args()
        .nth(1)
        .and_then(|value| value.parse().ok())
        .unwrap_or(200_000);
    let warmup = iterations / 10;
    for _ in 0..warmup {
        black_box(parse_frame(black_box(&frame)).expect("valid beacon"));
    }
    let start = Instant::now();
    for _ in 0..iterations {
        black_box(parse_frame(black_box(&frame)).expect("valid beacon"));
    }
    let elapsed = start.elapsed();
    let per_iter = elapsed.as_secs_f64() / iterations as f64;
    println!(
        "atlas-bench rust parse_frame: {} iterations in {:.3} ms ({:.1} ns/op, {:.2} MiB/s)",
        iterations,
        elapsed.as_secs_f64() * 1000.0,
        per_iter * 1e9,
        (iterations as f64 * frame.len() as f64 / (1024.0 * 1024.0)) / elapsed.as_secs_f64()
    );
}
