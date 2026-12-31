use std::hint::black_box;
use std::time::Instant;

fn ie_sum(data: &[u8]) -> u64 {
    let mut i = 0usize;
    let mut sum = 0u64;
    while i + 2 <= data.len() {
        let id = data[i] as u64;
        let len = data[i + 1] as u64;
        if i + 2 + len as usize > data.len() {
            break;
        }
        sum += id * 31 + len;
        i += 2 + len as usize;
    }
    sum
}

fn main() {
    let iterations: u64 = std::env::args()
        .nth(1)
        .and_then(|value| value.parse().ok())
        .unwrap_or(200_000);
    let data: [u8; 36] = [
        0, 7, 72, 101, 117, 114, 116, 97, 33, 3, 1, 6, 48, 24, 1, 0, 0, 15, 172, 4, 1, 0, 0, 15,
        172, 4, 1, 0, 0, 15, 172, 2, 0, 0, 0, 0,
    ];
    let warmup = iterations / 10;
    let mut acc = 0u64;
    for _ in 0..warmup {
        acc += ie_sum(black_box(&data));
    }
    let start = Instant::now();
    for _ in 0..iterations {
        acc += ie_sum(black_box(&data));
    }
    let elapsed = start.elapsed();
    println!(
        "atlas-bench rust ie_sum: iterations={} elapsed_ns={} acc={}",
        iterations,
        elapsed.as_nanos(),
        acc
    );
}
