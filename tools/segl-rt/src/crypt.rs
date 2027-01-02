//! `Crypto` on the side of the program (`T52` to `T56`, `J76`).
//!
//! Shared with the compiler like `io.rs`. This file holds no cryptography.
#![allow(dead_code)]

use crate::io::{byte, part, put, utf8, word};

pub const REFUSED: u32 = 1;
pub const INVALID: u32 = 2;
pub const TOO_LARGE: u32 = 3;
pub const LIMIT: u32 = 4;
pub const UNAVAILABLE: u32 = 5;
pub const FAILED: u32 = 6;

pub const NEW_KEY: u8 = 1;
pub const PASSWORD: u8 = 2;
pub const RANDOM: u8 = 3;
pub const SEAL: u8 = 4;
pub const OPEN: u8 = 5;
pub const SALT: u8 = 6;

pub const MAX_FILE: usize = 1 << 20;
const EXTRA: usize = 120;
const MAX_CONTENT: usize = MAX_FILE - EXTRA;

pub struct Call<'a> {
    pub op: u8,
    pub kind: u8,
    pub what: u8,
    pub key: &'a [u8],
    pub ctx: &'a [u8],
    pub data: &'a [u8],
    pub count: u64,
}

fn key_len(kind: u8) -> usize {
    if kind == 2 {
        48
    } else {
        32
    }
}

impl Call<'_> {
    /// Operation, kind of key and kind of content.
    pub fn decode(code: usize) -> (u8, u8, u8) {
        (
            code as u8 & 15,
            (code >> 4) as u8 & 3,
            (code >> 8) as u8 & 7,
        )
    }

    /// `T55`. Zero when the call may be sent.
    pub fn check(&self) -> u32 {
        match self.op {
            PASSWORD if self.key.is_empty() || self.data.len() != 16 => INVALID,
            PASSWORD if self.key.len() > 1024 => TOO_LARGE,
            RANDOM if self.count == 0 => INVALID,
            RANDOM if self.count > 1024 => TOO_LARGE,
            SEAL | OPEN if self.ctx.is_empty() => INVALID,
            SEAL | OPEN if self.ctx.len() > 256 => TOO_LARGE,
            SEAL if self.data.len() > MAX_CONTENT => TOO_LARGE,
            // No sealed data is longer than a file.
            OPEN | SALT if self.data.len() > MAX_FILE => REFUSED,
            _ => 0,
        }
    }

    /// The header of `J76`.
    pub fn head(&self) -> [u8; 24] {
        let mut h = [0u8; 24];
        put(&mut h, 0, b"SGC1");
        h[4] = self.op;
        h[5] = self.kind;
        h[6] = self.what;
        put(&mut h, 8, &(self.key.len() as u16).to_le_bytes());
        put(&mut h, 10, &(self.ctx.len() as u16).to_le_bytes());
        put(&mut h, 12, &(self.data.len() as u32).to_le_bytes());
        put(&mut h, 16, &(self.count as u32).to_le_bytes());
        h
    }

    /// Status and length of an answer, or `None` when it is malformed.
    pub fn answer(&self, h: &[u8; 12]) -> Option<(u32, usize)> {
        let (status, len) = (word(h, 4), word(h, 8) as usize);
        let n = self.data.len();
        let fits = if status != 0 {
            status <= FAILED && status != UNAVAILABLE && len == 0
        } else {
            match self.op {
                NEW_KEY => len == 32,
                PASSWORD => len == 48,
                RANDOM => len as u64 == self.count,
                SEAL => len == n + EXTRA,
                OPEN => n >= EXTRA && len == n - EXTRA && (self.what != 4 || len == 32),
                _ => len == 16,
            }
        };
        (word(h, 0) == word(b"SGA1", 0) && fits).then_some((status, len))
    }

    pub fn content_ok(&self, x: &[u8]) -> bool {
        self.op != OPEN || !matches!(self.what, 1 | 3) || utf8(x)
    }
}

// The stand-in of `T56`. It encrypts nothing. Only the interpreter and the
// runtime for tests contain it.

#[cfg(any(count, not(runtime)))]
mod fake {
    use super::*;
    use crate::io::same;

    const MARK: &[u8] = b"FAKE-NOT-ENCRYPTED";
    const KEPT: usize = 256;
    const MOST: usize = 16 << 20;
    pub const MEMORY: usize = MOST;

    #[derive(Clone, Copy)]
    struct Kept {
        key: [u8; 48],
        ctx: [u8; 256],
        ctx_len: usize,
        at: usize,
        len: usize,
    }

    #[derive(Clone, Copy)]
    struct Word {
        text: [u8; 1024],
        len: usize,
    }

    /// All zero bytes are a valid, fresh stand-in.
    pub struct Fake {
        counter: u64,
        requests: u64,
        passwords: u64,
        total: u64,
        stored: usize,
        count: usize,
        kept: [Kept; KEPT],
        words: usize,
        word: [Word; 100],
    }

    impl Fake {
        pub const fn new() -> Fake {
            Fake {
                counter: 0,
                requests: 0,
                passwords: 0,
                total: 0,
                stored: 0,
                count: 0,
                kept: [Kept {
                    key: [0; 48],
                    ctx: [0; 256],
                    ctx_len: 0,
                    at: 0,
                    len: 0,
                }; KEPT],
                words: 0,
                word: [Word {
                    text: [0; 1024],
                    len: 0,
                }; 100],
            }
        }

        /// Writes the next counter value into `out`, eight bytes at a time.
        fn next(&mut self, out: &mut [u8]) {
            let mut i = 0;
            while i < out.len() {
                self.counter += 1;
                let n = (out.len() - i).min(8);
                put(out, i, part(&self.counter.to_le_bytes(), 0, n));
                i += 8;
            }
        }

        fn charge(&mut self, n: usize) -> bool {
            let t = self.total + n as u64;
            if t > 256 << 20 {
                return false;
            }
            self.total = t;
            true
        }

        fn find(&self, mem: &[u8], d: &[u8]) -> Option<&Kept> {
            let mut i = 0;
            while i < self.count {
                if let Some(k) = self.kept.get(i) {
                    if k.len == d.len() && same(part(mem, k.at, k.len), d) {
                        return Some(k);
                    }
                }
                i += 1;
            }
            None
        }

        pub fn serve(&mut self, mem: &mut [u8], c: &Call, give: &mut dyn FnMut(&[u8])) -> u32 {
            let bad = c.check();
            if bad != 0 {
                return bad;
            }
            if mem.len() < MEMORY {
                return FAILED;
            }
            if self.requests >= 100_000 {
                return LIMIT;
            }
            self.requests += 1;
            if !self.charge(c.key.len() + c.ctx.len() + c.data.len()) {
                return LIMIT;
            }
            let mut small = [0u8; 1024];
            let n;
            match c.op {
                NEW_KEY | RANDOM => {
                    n = if c.op == NEW_KEY {
                        32
                    } else {
                        c.count as usize
                    };
                    if let Some(o) = small.get_mut(..n) {
                        self.next(o);
                    }
                }
                PASSWORD => {
                    if self.passwords >= 100 {
                        return LIMIT;
                    }
                    self.passwords += 1;
                    // The same password and salt get the same number.
                    let mut id = 0;
                    let mut i = 0;
                    while i < self.words {
                        if let Some(w) = self.word.get(i) {
                            if same(part(&w.text, 0, w.len), c.key) {
                                id = i + 1;
                            }
                        }
                        i += 1;
                    }
                    if id == 0 {
                        if let Some(w) = self.word.get_mut(self.words) {
                            put(&mut w.text, 0, c.key);
                            w.len = c.key.len();
                        }
                        self.words += 1;
                        id = self.words;
                    }
                    put(&mut small, 0, b"fake password key");
                    put(&mut small, 24, &(id as u64).to_le_bytes());
                    put(&mut small, 32, c.data);
                    n = 48;
                }
                SEAL => {
                    let len = EXTRA + c.data.len();
                    if self.count >= KEPT || self.stored + len > MOST || !self.charge(len) {
                        return LIMIT;
                    }
                    let at = self.stored;
                    let Some(o) = mem.get_mut(at..at + len) else {
                        return FAILED;
                    };
                    put(o, 0, MARK);
                    put(o, 18, &[c.kind, c.what]);
                    if c.kind == 2 {
                        put(o, 20, part(c.key, 32, 16));
                    }
                    if let Some(x) = o.get_mut(36..44) {
                        self.next(x);
                    }
                    put(o, EXTRA, c.data);
                    if let Some(k) = self.kept.get_mut(self.count) {
                        put(&mut k.key, 0, c.key);
                        put(&mut k.ctx, 0, c.ctx);
                        k.ctx_len = c.ctx.len();
                        (k.at, k.len) = (at, len);
                    }
                    self.count += 1;
                    self.stored += len;
                    give(part(mem, at, len));
                    return 0;
                }
                OPEN => {
                    let Some(k) = self.find(mem, c.data) else {
                        return REFUSED;
                    };
                    let d = part(mem, k.at, k.len);
                    if byte(d, 18) != c.kind
                        || byte(d, 19) != c.what
                        || !same(part(&k.key, 0, key_len(c.kind)), c.key)
                        || !same(part(&k.ctx, 0, k.ctx_len), c.ctx)
                    {
                        return REFUSED;
                    }
                    let (at, len) = (k.at + EXTRA, k.len - EXTRA);
                    if !self.charge(len) {
                        return LIMIT;
                    }
                    give(part(mem, at, len));
                    return 0;
                }
                _ => {
                    let Some(k) = self.find(mem, c.data) else {
                        return REFUSED;
                    };
                    if byte(mem, k.at + 18) != 2 {
                        return REFUSED;
                    }
                    put(&mut small, 0, part(mem, k.at + 20, 16));
                    n = 16;
                }
            }
            if !self.charge(n) {
                return LIMIT;
            }
            give(part(&small, 0, n));
            0
        }
    }
}
#[cfg(any(count, not(runtime)))]
pub use fake::*;
