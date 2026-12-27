//! Fuzz bằng cách đột biến mẫu, dùng trong test. libFuzzer không chạy được với toolchain windows-gnu, nên đây
//! không phải fuzz có dẫn đường theo độ phủ.
//!
//! `FUZZ_SECONDS` đặt thời gian, `FUZZ_SEED` chạy lại đúng một lô. Mỗi lô in hạt giống trước khi chạy, để tiến
//! trình bị hủy (hết bộ nhớ, tràn ngăn xếp) vẫn biết lô nào gây ra.

use std::{
    io::Write,
    time::{Duration, Instant},
};

const BATCH: u64 = 2_000;
const SLOWEST: Duration = Duration::from_secs(5);

struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        // SplitMix64
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    fn below(&mut self, n: usize) -> usize {
        (self.next() % n.max(1) as u64) as usize
    }
}

fn mutate(r: &mut Rng, seeds: &[Vec<u8>], words: &[&str]) -> Vec<u8> {
    const NUMBERS: [u64; 12] = [0, 1, 0x7F, 0x80, 0xFF, 0x7FFF, 0xFFFF, 0x7FFF_FFFF, 0xFFFF_FFFF, 1 << 32, i64::MAX as u64, u64::MAX];
    let mut b = seeds[r.below(seeds.len())].clone();
    for _ in 0..=r.below(8) {
        let at = r.below(b.len() + 1);
        let some = |r: &mut Rng, b: &[u8]| at + r.below((b.len() - at).min(64) + 1);
        match r.below(9) {
            0 if at < b.len() => b[at] ^= 1 << r.below(8),
            1 if at < b.len() => b[at] = r.next() as u8,
            2 => {
                let n = NUMBERS[r.below(NUMBERS.len())].to_le_bytes();
                let width = [1, 2, 4, 8][r.below(4)];
                b.iter_mut().skip(at).zip(&n[..width]).for_each(|(x, y)| *x = *y);
            }
            3 => {
                let end = some(r, &b);
                b.drain(at..end);
            }
            4 => {
                let end = some(r, &b);
                let most = if r.below(50) == 0 { 200 } else { 3 };
                let piece = b[at..end].repeat(1 + r.below(most));
                b.splice(at..at, piece);
            }
            5 => b.truncate(at),
            6 => {
                let other = &seeds[r.below(seeds.len())];
                let from = r.below(other.len() + 1);
                b.splice(at.., other[from..].iter().copied());
            }
            _ if !words.is_empty() => {
                let w = words[r.below(words.len())];
                b.splice(at..at, w.bytes());
            }
            _ => {}
        }
        b.truncate(256 << 10);
    }
    b
}

/// Chạy `case` với dữ liệu hỏng cho tới hết giờ. Hỏng khi `case` panic hoặc một lần chạy quá 5 giây.
pub fn run(name: &str, seeds: &[Vec<u8>], words: &[&str], case: impl Fn(&[u8])) {
    let number = |n: &str| std::env::var(n).ok().and_then(|v| v.parse::<u64>().ok());
    let limit = Duration::from_secs(number("FUZZ_SECONDS").unwrap_or(10));
    let only = number("FUZZ_SEED");
    let start = Instant::now();
    let mut seed = only.unwrap_or_else(|| std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(1, |d| d.as_nanos() as u64));
    let (mut done, mut slowest) = (0u64, Duration::ZERO);
    seeds.iter().for_each(|s| case(s));
    while start.elapsed() < limit {
        print!("\r{name} seed={seed} đã chạy {done}   ");
        let _ = std::io::stdout().flush();
        let mut r = Rng(seed);
        for _ in 0..BATCH {
            let input = mutate(&mut r, seeds, words);
            let t = Instant::now();
            case(&input);
            slowest = slowest.max(t.elapsed());
            assert!(slowest < SLOWEST, "một lần chạy mất {slowest:?}, FUZZ_SEED={seed}");
        }
        done += BATCH;
        if only.is_some() {
            break;
        }
        seed = Rng(seed).next();
    }
    println!("\nFUZZ {name}: {done} mẫu trong {:.0?}, chậm nhất {slowest:.1?}, không lỗi", start.elapsed());
}
