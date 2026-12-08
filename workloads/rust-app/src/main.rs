use std::env;
use std::ffi::c_void;
use std::fs;
use std::io::{self, Write};
use std::time::Instant;

const MAX_DIGESTS: usize = 4096;

unsafe extern "C" {
    fn qsort(
        base: *mut c_void,
        nmemb: usize,
        size: usize,
        compar: unsafe extern "C" fn(*const c_void, *const c_void) -> i32,
    );
}

/* ---------- SHA-256 (FIPS 180-4) ---------- */

const SHA256_K: [u32; 64] = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
];

struct Sha256 {
    state: [u32; 8],
    bitlen: u64,
    data: [u8; 64],
    datalen: usize,
}

#[inline(always)]
fn sha256_ch(x: u32, y: u32, z: u32) -> u32 {
    (x & y) ^ (!x & z)
}

#[inline(always)]
fn sha256_maj(x: u32, y: u32, z: u32) -> u32 {
    (x & y) ^ (x & z) ^ (y & z)
}

#[inline(always)]
fn sha256_ep0(x: u32) -> u32 {
    x.rotate_right(2) ^ x.rotate_right(13) ^ x.rotate_right(22)
}

#[inline(always)]
fn sha256_ep1(x: u32) -> u32 {
    x.rotate_right(6) ^ x.rotate_right(11) ^ x.rotate_right(25)
}

#[inline(always)]
fn sha256_sig0(x: u32) -> u32 {
    x.rotate_right(7) ^ x.rotate_right(18) ^ (x >> 3)
}

#[inline(always)]
fn sha256_sig1(x: u32) -> u32 {
    x.rotate_right(17) ^ x.rotate_right(19) ^ (x >> 10)
}

impl Sha256 {
    fn new() -> Self {
        Self {
            state: [
                0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
                0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
            ],
            bitlen: 0,
            data: [0u8; 64],
            datalen: 0,
        }
    }

    #[inline(never)]
    fn compress(&mut self, block: &[u8; 64]) {
        let mut w = [0u32; 64];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([
                block[i * 4],
                block[i * 4 + 1],
                block[i * 4 + 2],
                block[i * 4 + 3],
            ]);
        }
        for i in 16..64 {
            w[i] = sha256_sig1(w[i - 2])
                .wrapping_add(w[i - 7])
                .wrapping_add(sha256_sig0(w[i - 15]))
                .wrapping_add(w[i - 16]);
        }

        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = self.state;
        for i in 0..64 {
            let t1 = h
                .wrapping_add(sha256_ep1(e))
                .wrapping_add(sha256_ch(e, f, g))
                .wrapping_add(SHA256_K[i])
                .wrapping_add(w[i]);
            let t2 = sha256_ep0(a).wrapping_add(sha256_maj(a, b, c));
            h = g;
            g = f;
            f = e;
            e = d.wrapping_add(t1);
            d = c;
            c = b;
            b = a;
            a = t1.wrapping_add(t2);
        }

        self.state[0] = self.state[0].wrapping_add(a);
        self.state[1] = self.state[1].wrapping_add(b);
        self.state[2] = self.state[2].wrapping_add(c);
        self.state[3] = self.state[3].wrapping_add(d);
        self.state[4] = self.state[4].wrapping_add(e);
        self.state[5] = self.state[5].wrapping_add(f);
        self.state[6] = self.state[6].wrapping_add(g);
        self.state[7] = self.state[7].wrapping_add(h);
    }

    fn update(&mut self, bytes: &[u8]) {
        for &b in bytes {
            self.data[self.datalen] = b;
            self.datalen += 1;
            if self.datalen == 64 {
                let block = self.data;
                self.compress(&block);
                self.bitlen = self.bitlen.wrapping_add(512);
                self.datalen = 0;
            }
        }
    }

    fn finalize(mut self) -> [u8; 32] {
        let mut i = self.datalen;
        self.data[i] = 0x80;
        i += 1;
        if i > 56 {
            while i < 64 {
                self.data[i] = 0;
                i += 1;
            }
            let block = self.data;
            self.compress(&block);
            i = 0;
        }
        while i < 56 {
            self.data[i] = 0;
            i += 1;
        }

        self.bitlen = self.bitlen.wrapping_add((self.datalen as u64) * 8);
        self.data[56..64].copy_from_slice(&self.bitlen.to_be_bytes());
        let block = self.data;
        self.compress(&block);

        let mut out = [0u8; 32];
        for (idx, word) in self.state.iter().enumerate() {
            out[idx * 4..idx * 4 + 4].copy_from_slice(&word.to_be_bytes());
        }
        out
    }
}

/* ---------- Mixing & JSON Recursive Descent Parser ---------- */

#[inline(always)]
fn mix64(mut x: u64) -> u64 {
    x = x.wrapping_add(0x9e3779b97f4a7c15);
    x = (x ^ (x >> 30)).wrapping_mul(0xbf58476d1ce4e5b9);
    x = (x ^ (x >> 27)).wrapping_mul(0x94d049bb133111eb);
    x ^ (x >> 31)
}

struct Parser<'a> {
    buf: &'a [u8],
    pos: usize,
    digests: [u64; MAX_DIGESTS],
    digest_count: usize,
}

impl<'a> Parser<'a> {
    #[inline(always)]
    fn skip_ws(&mut self) {
        while self.pos < self.buf.len() {
            match self.buf[self.pos] {
                b' ' | b'\t' | b'\n' | b'\r' => self.pos += 1,
                _ => break,
            }
        }
    }

    #[inline(always)]
    fn push_digest(&mut self, v: u64) {
        if self.digest_count < MAX_DIGESTS {
            self.digests[self.digest_count] = v;
            self.digest_count += 1;
        }
    }
}

#[inline(never)]
fn digest_string_node(s: &[u8], depth: u32) -> u64 {
    let d = [(depth & 0xff) as u8];
    let mut ctx = Sha256::new();
    ctx.update(s);
    ctx.update(&d);
    let first = ctx.finalize();

    let mut ctx2 = Sha256::new();
    ctx2.update(&first);
    ctx2.update(s);
    let out = ctx2.finalize();

    u64::from_le_bytes([
        out[0], out[1], out[2], out[3], out[4], out[5], out[6], out[7],
    ])
}

#[inline(never)]
fn parse_string(p: &mut Parser<'_>, depth: u32) -> u64 {
    if p.pos >= p.buf.len() || p.buf[p.pos] != b'"' {
        return 0;
    }
    p.pos += 1;
    let start = p.pos;
    while p.pos < p.buf.len() && p.buf[p.pos] != b'"' {
        if p.buf[p.pos] == b'\\' && p.pos + 1 < p.buf.len() {
            p.pos += 2;
        } else {
            p.pos += 1;
        }
    }
    let end = p.pos;
    if p.pos < p.buf.len() && p.buf[p.pos] == b'"' {
        p.pos += 1;
    }
    digest_string_node(&p.buf[start..end], depth)
}

#[inline(never)]
fn parse_number(p: &mut Parser<'_>, depth: u32) -> u64 {
    let mut neg = false;
    if p.pos < p.buf.len() && p.buf[p.pos] == b'-' {
        neg = true;
        p.pos += 1;
    }
    let mut val: u64 = 0;
    while p.pos < p.buf.len() && p.buf[p.pos].is_ascii_digit() {
        val = val
            .wrapping_mul(10)
            .wrapping_add((p.buf[p.pos] - b'0') as u64);
        p.pos += 1;
    }
    let signed_bits = if neg {
        (-(val as i64)) as u64
    } else {
        val
    };
    mix64(signed_bits ^ (depth as u64).wrapping_mul(0x9e3779b97f4a7c15))
}

#[inline(never)]
fn parse_array(p: &mut Parser<'_>, depth: u32) -> u64 {
    p.pos += 1;
    p.skip_ws();
    let mut acc = mix64(0x1111111111111111u64 ^ (depth as u64));
    if p.pos < p.buf.len() && p.buf[p.pos] == b']' {
        p.pos += 1;
        p.push_digest(acc);
        return acc;
    }
    while p.pos < p.buf.len() {
        p.skip_ws();
        let elem = parse_value(p, depth + 1);
        acc = mix64(acc ^ elem);
        p.skip_ws();
        if p.pos < p.buf.len() && p.buf[p.pos] == b',' {
            p.pos += 1;
        } else if p.pos < p.buf.len() && p.buf[p.pos] == b']' {
            p.pos += 1;
            break;
        } else {
            break;
        }
    }
    p.push_digest(acc);
    acc
}

#[inline(never)]
fn parse_object(p: &mut Parser<'_>, depth: u32) -> u64 {
    p.pos += 1;
    p.skip_ws();
    let mut acc = mix64(0x2222222222222222u64 ^ (depth as u64));
    if p.pos < p.buf.len() && p.buf[p.pos] == b'}' {
        p.pos += 1;
        p.push_digest(acc);
        return acc;
    }
    while p.pos < p.buf.len() {
        p.skip_ws();
        let k = parse_string(p, depth + 1);
        p.skip_ws();
        if p.pos < p.buf.len() && p.buf[p.pos] == b':' {
            p.pos += 1;
        }
        p.skip_ws();
        let v = parse_value(p, depth + 1);
        acc = mix64(acc ^ mix64(k ^ v));
        p.skip_ws();
        if p.pos < p.buf.len() && p.buf[p.pos] == b',' {
            p.pos += 1;
        } else if p.pos < p.buf.len() && p.buf[p.pos] == b'}' {
            p.pos += 1;
            break;
        } else {
            break;
        }
    }
    p.push_digest(acc);
    acc
}

#[inline(never)]
fn parse_value(p: &mut Parser<'_>, depth: u32) -> u64 {
    p.skip_ws();
    if p.pos >= p.buf.len() {
        return 0;
    }
    match p.buf[p.pos] {
        b'{' => parse_object(p, depth),
        b'[' => parse_array(p, depth),
        b'"' => parse_string(p, depth),
        b'-' | b'0'..=b'9' => parse_number(p, depth),
        b't' if p.pos + 4 <= p.buf.len() => {
            p.pos += 4;
            mix64(0x74727565u64 ^ (depth as u64))
        }
        b'f' if p.pos + 5 <= p.buf.len() => {
            p.pos += 5;
            mix64(0x66616c7365u64 ^ (depth as u64))
        }
        b'n' if p.pos + 4 <= p.buf.len() => {
            p.pos += 4;
            mix64(0x6e756c6cu64 ^ (depth as u64))
        }
        _ => {
            p.pos += 1;
            0
        }
    }
}

/* Callback invoked from Wolfi libc.so.6 qsort() -> exercises rust-app -> libc -> rust-app unwinding */
#[inline(never)]
unsafe extern "C" fn cmp_u64_asc(a: *const c_void, b: *const c_void) -> i32 {
    let va = unsafe { *(a as *const u64) };
    let vb = unsafe { *(b as *const u64) };
    if va < vb {
        -1
    } else if va > vb {
        1
    } else {
        0
    }
}

#[inline(never)]
fn stage_sort_digests(digests: &mut [u64]) {
    unsafe {
        qsort(
            digests.as_mut_ptr() as *mut c_void,
            digests.len(),
            std::mem::size_of::<u64>(),
            cmp_u64_asc,
        );
    }
}

#[inline(never)]
fn stage_finalize_iter(
    digests: &[u64],
    root_hash: u64,
    iter_idx: u64,
    running: &mut [u8; 32],
) {
    let mut ctx = Sha256::new();
    ctx.update(running);
    for &v in digests {
        ctx.update(&v.to_le_bytes());
    }
    ctx.update(&root_hash.to_le_bytes());
    ctx.update(&iter_idx.to_le_bytes());
    *running = ctx.finalize();
}

#[inline(never)]
fn stage_parse_and_eval(corpus: &[u8], iter_idx: u64, running: &mut [u8; 32]) {
    let mut p = Parser {
        buf: corpus,
        pos: 0,
        digests: [0u64; MAX_DIGESTS],
        digest_count: 0,
    };
    let root = parse_value(&mut p, 0);
    let count = p.digest_count;
    stage_sort_digests(&mut p.digests[..count]);
    stage_finalize_iter(&p.digests[..count], root, iter_idx, running);
}

#[inline(never)]
fn process_batch(corpus: &[u8], iter_idx: u64, running: &mut [u8; 32]) {
    stage_parse_and_eval(corpus, iter_idx, running);
}

#[inline(never)]
fn run_benchmark_loop(
    corpus: &[u8],
    max_iters: u64,
    duration_s: f64,
    running: &mut [u8; 32],
) -> u64 {
    let start = Instant::now();
    let mut iter: u64 = 0;
    while iter < max_iters {
        process_batch(corpus, iter, running);
        iter += 1;
        if duration_s > 0.0 && (iter & 7) == 0 {
            if start.elapsed().as_secs_f64() >= duration_s {
                break;
            }
        }
    }
    iter
}

fn main() {
    let args: Vec<String> = env::args().collect();
    let mut corpus_path = String::from("/corpus/payload.json");
    let mut iterations: u64 = 0;
    let mut duration_s: f64 = 0.0;

    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "--corpus" if i + 1 < args.len() => {
                corpus_path = args[i + 1].clone();
                i += 2;
            }
            "--iterations" if i + 1 < args.len() => {
                iterations = args[i + 1].parse().expect("valid --iterations");
                i += 2;
            }
            "--duration" if i + 1 < args.len() => {
                duration_s = args[i + 1].parse().expect("valid --duration");
                i += 2;
            }
            _ => i += 1,
        }
    }
    if iterations == 0 && duration_s <= 0.0 {
        iterations = 100;
    }
    if iterations == 0 {
        iterations = u64::MAX;
    }

    let corpus = fs::read(&corpus_path).expect("failed to read corpus file");

    println!("READY pid={}", std::process::id());
    io::stdout().flush().unwrap();

    let mut running = [0u8; 32];
    let t0 = Instant::now();
    let done = run_benchmark_loop(&corpus, iterations, duration_s, &mut running);
    let elapsed_ms = t0.elapsed().as_secs_f64() * 1000.0;
    let ops_s = if elapsed_ms > 0.0 {
        (done as f64) / (elapsed_ms / 1000.0)
    } else {
        0.0
    };

    let mut hex = String::with_capacity(64);
    for b in running {
        hex.push_str(&format!("{:02x}", b));
    }

    println!(
        "DONE iterations={} elapsed_ms={:.2} ops_per_sec={:.2} checksum={}",
        done, elapsed_ms, ops_s, hex
    );
    io::stdout().flush().unwrap();
}
