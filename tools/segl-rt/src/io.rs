//! `Console` and `Storage` on the side of the program (`T42` to `T49`).
//!
//! The compiler includes this file too, so that the interpreter and native
//! code use the same imitation of the broker. It needs no heap, and it uses
//! no part of `core` that is not inlined, because the runtime links without it.
#![allow(dead_code)]

pub const TIMEOUT: u32 = 2;
pub const TOO_LARGE: u32 = 3;
pub const INVALID_TEXT: u32 = 4;
pub const INVALID_NAME: u32 = 5;
pub const NOT_FOUND: u32 = 6;
pub const EXISTS: u32 = 7;
pub const LIMIT: u32 = 10;
pub const END_OF_INPUT: u32 = 11;
pub const UNAVAILABLE: u32 = 12;
pub const FAILED: u32 = 13;

pub const SHOW: u8 = 1;
pub const LINE: u8 = 2;
pub const READ: u8 = 3;
pub const CREATE: u8 = 4;
pub const REPLACE: u8 = 5;
pub const SECRET: u8 = 6;
pub const TEST_INPUT: u8 = 7;
pub const TEST_OUTPUT: u8 = 8;
pub const TEST_FILE: u8 = 9;

/// Operations 16 to 18 are 3 to 5 for bytes (`J42`).
pub const READ_BYTES: u8 = 16;
pub const CREATE_BYTES: u8 = 17;
pub const REPLACE_BYTES: u8 = 18;

pub fn is_bytes(op: u8) -> bool {
    matches!(op, READ_BYTES | CREATE_BYTES | REPLACE_BYTES)
}

/// The operation for text that `op` follows.
fn base(op: u8) -> u8 {
    if cfg!(any(crypt, not(runtime))) && is_bytes(op) {
        op - 13
    } else {
        op
    }
}

const MAX_FILE: usize = 1 << 20;
const MAX_LINE: usize = 1 << 16;
const MAX_NAME: usize = 1024;

pub fn part(b: &[u8], at: usize, len: usize) -> &[u8] {
    b.get(at..at + len).unwrap_or(&[])
}
pub fn byte(b: &[u8], i: usize) -> u8 {
    b.get(i).copied().unwrap_or(0)
}
pub fn put(b: &mut [u8], at: usize, x: &[u8]) {
    if let Some(d) = b.get_mut(at..at + x.len()) {
        d.copy_from_slice(x);
    }
}
/// Moves `len` bytes down from `from` to `to`.
fn down(b: &mut [u8], from: usize, to: usize, len: usize) {
    let mut i = 0;
    while from > to && i < len {
        let mut t = [0u8; 256];
        let n = (len - i).min(256);
        put(&mut t, 0, part(b, from + i, n));
        put(b, to + i, part(&t, 0, n));
        i += n;
    }
}
pub fn same(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && crate::compare(a, b) == 0
}
fn find(b: &[u8], x: u8) -> Option<usize> {
    let mut i = 0;
    while i < b.len() {
        if byte(b, i) == x {
            return Some(i);
        }
        i += 1;
    }
    None
}

/// The character at `i` and its length, or `None` when it is not UTF-8.
fn decode(b: &[u8], i: usize) -> Option<(u32, usize)> {
    let c = byte(b, i) as u32;
    let (n, mut v, least) = match c {
        0..=0x7f => return Some((c, 1)),
        0xc2..=0xdf => (2, c & 0x1f, 0x80),
        0xe0..=0xef => (3, c & 0x0f, 0x800),
        0xf0..=0xf4 => (4, c & 0x07, 0x10000),
        _ => return None,
    };
    if i + n > b.len() {
        return None;
    }
    let mut k = 1;
    while k < n {
        let x = byte(b, i + k) as u32;
        if x & 0xc0 != 0x80 {
            return None;
        }
        v = (v << 6) | (x & 0x3f);
        k += 1;
    }
    (v >= least && v <= 0x10ffff && !(0xd800..=0xdfff).contains(&v)).then_some((v, n))
}

pub fn utf8(b: &[u8]) -> bool {
    let mut i = 0;
    while i < b.len() {
        match decode(b, i) {
            Some((_, n)) => i += n,
            None => return false,
        }
    }
    true
}

fn control(c: u32) -> bool {
    c < 0x20 || (0x7f..=0x9f).contains(&c)
}

pub struct Request<'a> {
    pub op: u8,
    pub area: &'a [u8],
    pub name: &'a [u8],
    pub data: &'a [u8],
    pub limit: u64,
    pub timeout: u64,
}

pub fn word(b: &[u8], i: usize) -> u32 {
    u32::from_le_bytes([byte(b, i), byte(b, i + 1), byte(b, i + 2), byte(b, i + 3)])
}

impl Request<'_> {
    /// `T45`. Zero when the request may be sent.
    pub fn check(&self) -> u32 {
        let big = match base(self.op) {
            SHOW => self.data.len() > MAX_LINE,
            LINE | SECRET => self.limit > MAX_LINE as u64,
            READ => self.limit > MAX_FILE as u64,
            CREATE | REPLACE | TEST_FILE => self.data.len() > MAX_FILE,
            _ => false,
        };
        if big {
            TOO_LARGE
        } else if self.name.len() > MAX_NAME {
            INVALID_NAME
        } else {
            0
        }
    }

    /// The header of `J42`.
    pub fn head(&self, timeout: u64) -> [u8; 32] {
        let mut h = [0u8; 32];
        put(&mut h, 0, b"SGB1");
        h[4] = self.op;
        put(&mut h, 8, &(self.area.len() as u16).to_le_bytes());
        put(&mut h, 10, &(self.name.len() as u16).to_le_bytes());
        put(&mut h, 12, &(self.data.len() as u32).to_le_bytes());
        put(&mut h, 16, &(self.limit as u32).to_le_bytes());
        put(&mut h, 24, &timeout.to_le_bytes());
        h
    }

    /// Status and length of an answer header (`J43`), or `None` when it is malformed.
    pub fn answer(&self, h: &[u8; 12]) -> Option<(u32, usize)> {
        let (status, len) = (word(h, 4), word(h, 8) as u64);
        let most = if status == 0 && matches!(base(self.op), LINE | SECRET | READ) {
            self.limit
        } else {
            0
        };
        (word(h, 0) == word(b"SGR1", 0) && status <= FAILED && status != UNAVAILABLE && len <= most)
            .then_some((status, len as usize))
    }
}

/// `J47`.
fn name_ok(n: &[u8]) -> bool {
    if n.is_empty() || n.len() > MAX_NAME {
        return false;
    }
    let mut i = 0;
    while i < n.len() {
        match decode(n, i) {
            Some((c, k)) if !control(c) => i += k,
            _ => return false,
        }
    }
    let mut at = 0;
    loop {
        let rest = part(n, at, n.len() - at);
        let end = find(rest, b'/');
        let p = part(rest, 0, end.unwrap_or(rest.len()));
        if p.is_empty() || p.len() > 255 || same(p, b".") || same(p, b"..") {
            return false;
        }
        match end {
            Some(e) => at += e + 1,
            None => return !same(part(p, 0, 6), b".segl-"),
        }
    }
}

/// `J50`. Writes to `out` from `at` when there is room, and returns the length.
fn clean(s: &[u8], out: &mut [u8], at: usize) -> usize {
    let mut n = 0;
    let mut i = 0;
    let mut start = true;
    while i < s.len() {
        let (c, k) = decode(s, i).unwrap_or((0xfffd, 1));
        if start {
            put(out, at + n, b"| ");
            n += 2;
        }
        start = c == 10;
        let hidden = matches!(c, 0x61c | 0x200e | 0x200f | 0x2028..=0x202e | 0x2066..=0x2069);
        if c == 0xfffd || hidden || (control(c) && c != 10 && c != 9) {
            put(out, at + n, &[0xef, 0xbf, 0xbd]);
            n += 3;
        } else {
            put(out, at + n, part(s, i, k));
            n += k;
        }
        i += k;
    }
    if !start {
        put(out, at + n, b"\n");
        n += 1;
    }
    n
}

const FILES: usize = 256;
const MOST: usize = 16 << 20;
const OUTPUT: usize = MOST;
const STORE: usize = 2 * MOST;
/// Bytes of memory that an imitation needs.
pub const MEMORY: usize = 3 * MOST;

#[derive(Clone, Copy)]
struct File {
    area: [u8; 64],
    area_len: usize,
    name: [u8; 255],
    name_len: usize,
    at: usize,
    len: usize,
}

/// The imitation of `T48`. All zero bytes are a valid, empty imitation.
pub struct Imitation {
    input: usize,
    taken: usize,
    output: usize,
    stored: usize,
    count: usize,
    files: [File; FILES],
}

impl Imitation {
    pub const fn new() -> Imitation {
        Imitation {
            input: 0,
            taken: 0,
            output: 0,
            stored: 0,
            count: 0,
            files: [File {
                area: [0; 64],
                area_len: 0,
                name: [0; 255],
                name_len: 0,
                at: 0,
                len: 0,
            }; FILES],
        }
    }

    /// Answers `r`. `mem` has `MEMORY` bytes and belongs to this imitation.
    /// The data of the answer goes to `give`, once and only on success.
    pub fn serve(&mut self, mem: &mut [u8], r: &Request, give: &mut dyn FnMut(&[u8])) -> u32 {
        let bad = r.check();
        if bad != 0 {
            return bad;
        }
        if mem.len() < MEMORY {
            return FAILED;
        }
        match base(r.op) {
            SHOW => {
                if self.output + clean(r.data, &mut [], 0) > MOST {
                    return LIMIT;
                }
                self.output += clean(r.data, mem, OUTPUT + self.output);
                0
            }
            TEST_OUTPUT => {
                give(part(mem, OUTPUT, self.output));
                self.output = 0;
                0
            }
            TEST_INPUT => {
                down(mem, self.taken, 0, self.input - self.taken);
                self.input -= self.taken;
                self.taken = 0;
                if r.data.len() > MOST - self.input {
                    return LIMIT;
                }
                put(mem, self.input, r.data);
                self.input += r.data.len();
                0
            }
            LINE | SECRET => {
                let rest = part(mem, self.taken, self.input - self.taken);
                if rest.is_empty() {
                    return END_OF_INPUT;
                }
                let end = find(rest, b'\n').unwrap_or(rest.len());
                let from = self.taken;
                self.taken += (end + 1).min(rest.len());
                let mut len = end;
                if len > 0 && byte(rest, len - 1) == b'\r' {
                    len -= 1;
                }
                let status = if len as u64 > r.limit {
                    TOO_LARGE
                } else {
                    give(part(rest, 0, len));
                    0
                };
                if r.op == SECRET {
                    let mut i = from;
                    while i < self.taken {
                        if let Some(b) = mem.get_mut(i) {
                            *b = core::hint::black_box(0);
                        }
                        i += 1;
                    }
                }
                status
            }
            READ | CREATE | REPLACE | TEST_FILE => match mem.get_mut(STORE..) {
                Some(m) => self.file(m, r, give),
                None => FAILED,
            },
            _ => UNAVAILABLE,
        }
    }

    fn file(&mut self, mem: &mut [u8], r: &Request, give: &mut dyn FnMut(&[u8])) -> u32 {
        if !name_ok(r.name) || r.area.len() > 64 {
            return INVALID_NAME;
        }
        if find(r.name, b'/').is_some() {
            return NOT_FOUND;
        }
        let mut found = None;
        let mut i = 0;
        while i < self.count {
            if let Some(f) = self.files.get(i) {
                if same(part(&f.area, 0, f.area_len), r.area)
                    && same(part(&f.name, 0, f.name_len), r.name)
                {
                    found = Some(i);
                    break;
                }
            }
            i += 1;
        }
        let (at, old) = match found.and_then(|i| self.files.get(i)) {
            Some(f) => (f.at, f.len),
            None => (0, 0),
        };
        if base(r.op) == READ {
            if found.is_none() {
                return NOT_FOUND;
            }
            if old as u64 > r.limit {
                return TOO_LARGE;
            }
            if cfg!(any(crypt, not(runtime))) && r.op == READ && !utf8(part(mem, at, old)) {
                return INVALID_TEXT;
            }
            give(part(mem, at, old));
            return 0;
        }
        match found {
            Some(_) if base(r.op) == CREATE => return EXISTS,
            None if self.count >= FILES => return LIMIT,
            _ => {}
        }
        if self.stored - old + r.data.len() > MOST {
            return LIMIT;
        }
        let i = match found {
            Some(i) => {
                down(mem, at + old, at, self.stored - at - old);
                self.stored -= old;
                let mut k = 0;
                while k < self.count {
                    if let Some(f) = self.files.get_mut(k) {
                        if f.at > at {
                            f.at -= old;
                        }
                    }
                    k += 1;
                }
                i
            }
            None => {
                self.count += 1;
                self.count - 1
            }
        };
        let Some(f) = self.files.get_mut(i) else {
            return FAILED;
        };
        put(&mut f.area, 0, r.area);
        f.area_len = r.area.len();
        put(&mut f.name, 0, r.name);
        f.name_len = r.name.len();
        f.at = self.stored;
        f.len = r.data.len();
        put(mem, f.at, r.data);
        self.stored += f.len;
        0
    }
}
