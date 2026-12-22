// The Rust side of the libinjection benchmark; interface: ../c/bench.c.
// `diff` prints P for a value the port panicked on; `alloc` prints the mean
// allocations per value.
use libinjectionrs::{detect_sqli, detect_xss};
use std::alloc::{GlobalAlloc, Layout, System};
use std::hint::black_box;
use std::io::{BufWriter, Write};
use std::panic::catch_unwind;
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
use std::time::{Duration, Instant};

struct Counting;
static ALLOCS: AtomicU64 = AtomicU64::new(0);
unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, l: Layout) -> *mut u8 {
        if cfg!(feature_count) { ALLOCS.fetch_add(1, Relaxed); }
        System.alloc(l)
    }
    unsafe fn dealloc(&self, p: *mut u8, l: Layout) { System.dealloc(p, l) }
}
#[global_allocator]
static A: Counting = Counting;

fn load(path: &str) -> Vec<Vec<u8>> {
    let d = std::fs::read(path).expect("read corpus");
    let (mut v, mut p) = (Vec::new(), 0);
    while p < d.len() {
        let l = u32::from_le_bytes(d[p..p + 4].try_into().unwrap()) as usize;
        v.push(d[p + 4..p + 4 + l].to_vec());
        p += 4 + l;
    }
    assert!(!v.is_empty(), "empty corpus");
    v
}
fn sqli(b: &[u8]) -> bool { detect_sqli(black_box(b)).is_injection() }
fn xss(b: &[u8]) -> bool { detect_xss(black_box(b)).is_injection() }

fn pass(v: &[Vec<u8>], f: fn(&[u8]) -> bool) { for b in v { black_box(f(b)); } }
fn thr(v: &[Vec<u8>], f: fn(&[u8]) -> bool, budget: Duration) -> f64 {
    pass(v, f);
    let (t0, mut n) = (Instant::now(), 0u32);
    loop {
        pass(v, f);
        n += 1;
        let t = t0.elapsed();
        if t >= budget { return t.as_nanos() as f64 / n as f64 / v.len() as f64; }
    }
}
fn lat(v: &[Vec<u8>], f: fn(&[u8]) -> bool, budget: Duration) -> Vec<u128> {
    let mut best = vec![u128::MAX; v.len()];
    let t0 = Instant::now();
    loop {
        for (b, m) in v.iter().zip(best.iter_mut()) {
            let t = Instant::now();
            black_box(f(b));
            *m = (*m).min(t.elapsed().as_nanos());
        }
        if t0.elapsed() >= budget { return best; }
    }
}
fn main() {
    let a: Vec<String> = std::env::args().collect();
    let v = load(&a[2]);
    let b = Duration::from_secs_f64(a.get(3).map_or(0.2, |s| s.parse().unwrap()));
    let mut o = BufWriter::new(std::io::stdout().lock());
    match a[1].as_str() {
        "diff" => {
            std::panic::set_hook(Box::new(|_| {}));
            for x in &v {
                let s = catch_unwind(|| {
                    let r = detect_sqli(x);
                    if r.is_injection() { format!("1 {}", r.fingerprint.map(|f| f.to_string()).unwrap_or_default()) } else { "0 -".into() }
                }).unwrap_or("P -".into());
                let h = catch_unwind(|| if xss(x) { "1" } else { "0" }).unwrap_or("P");
                writeln!(o, "{s} {h}").unwrap();
            }
        }
        "thr" => { let s = thr(&v, sqli, b); let x = thr(&v, xss, b); writeln!(o, "{s:.2} {x:.2}").unwrap() }
        "lat" => { let s = lat(&v, sqli, b); let x = lat(&v, xss, b); for (s, x) in s.iter().zip(&x) { writeln!(o, "{s} {x}").unwrap() } }
        "alloc" => {
            assert!(cfg!(feature_count), "built without --cfg feature_count");
            let mut r = [0.0; 2];
            for (i, f) in [sqli as fn(&[u8]) -> bool, xss].into_iter().enumerate() {
                let c = ALLOCS.load(Relaxed); pass(&v, f);
                r[i] = (ALLOCS.load(Relaxed) - c) as f64 / v.len() as f64;
            }
            writeln!(o, "{:.2} {:.2}", r[0], r[1]).unwrap()
        }
        m => panic!("unknown mode {m}"),
    }
}
