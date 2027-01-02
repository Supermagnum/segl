//! The crypto broker (sections 11.8 and 14.12). Every algorithm is Botan's.
//! The format needs review by a cryptographer.
#![allow(dead_code)]

use botan_sys as ffi;
use std::io::{Read, Write};

pub const REFUSED: u32 = 1;
pub const LIMIT: u32 = 4;
pub const FAILED: u32 = 6;

const MAX_FILE: usize = 1 << 20;
/// The part of the header that the derivation covers (`K33`).
const BOUND: usize = 72;
const HEAD: usize = 104;
const TAG: usize = 16;
const MAX_CONTENT: usize = MAX_FILE - HEAD - TAG;
const MAX_REQUESTS: u64 = 100_000;
const MAX_PASSWORDS: u64 = 100;
const MAX_TOTAL: u64 = 256 << 20;
const MARK: &[u8; 8] = b"SEGLCRY2";
const LABEL: &[u8] = b"segl-crypto-2 message\0";
/// `K34`: KiB, passes, lanes.
const ARGON: [u32; 3] = [65536, 3, 4];

/// Bytes that are overwritten when dropped. The buffer never grows.
pub struct Wiped(pub Vec<u8>);

impl Wiped {
    pub fn new(n: usize) -> Wiped {
        Wiped(vec![0; n])
    }
}
impl Drop for Wiped {
    fn drop(&mut self) {
        let n = self.0.capacity();
        self.0.resize(n, 0);
        segl_loader::wipe(&mut self.0);
    }
}

pub type Answer = Result<Wiped, u32>;

fn ok(r: i32) -> Result<(), u32> {
    if r == 0 {
        Ok(())
    } else {
        Err(FAILED)
    }
}

/// ChaCha20-Poly1305. The result goes into `out`, which has exactly the right length.
pub fn aead(
    seal: bool,
    key: &[u8],
    nonce: &[u8],
    ad: &[u8],
    input: &[u8],
    out: &mut [u8],
) -> Result<(), u32> {
    let want = if seal {
        Some(input.len() + TAG)
    } else {
        input.len().checked_sub(TAG)
    };
    if key.len() != 32 || nonce.len() != 12 || want != Some(out.len()) {
        return Err(FAILED);
    }
    let mut c: ffi::botan_cipher_t = std::ptr::null_mut();
    // SAFETY: every pointer is valid for the length given with it, and `c`
    // is destroyed once.
    unsafe {
        ok(ffi::botan_cipher_init(
            &mut c,
            c"ChaCha20Poly1305".as_ptr(),
            (!seal) as u32,
        ))?;
        let r = (|| {
            ok(ffi::botan_cipher_set_key(c, key.as_ptr(), key.len()))?;
            ok(ffi::botan_cipher_set_associated_data(
                c,
                ad.as_ptr(),
                ad.len(),
            ))?;
            ok(ffi::botan_cipher_start(c, nonce.as_ptr(), nonce.len()))?;
            let (mut wrote, mut took) = (0usize, 0usize);
            // Flag 1 finishes the message.
            let r = ffi::botan_cipher_update(
                c,
                1,
                out.as_mut_ptr(),
                out.len(),
                &mut wrote,
                input.as_ptr(),
                input.len(),
                &mut took,
            );
            if !seal && r == ffi::BOTAN_FFI_ERROR_BAD_MAC {
                return Err(REFUSED);
            }
            ok(r)?;
            if wrote != out.len() || took != input.len() {
                return Err(FAILED);
            }
            Ok(())
        })();
        ffi::botan_cipher_destroy(c);
        r
    }
}

pub fn hkdf(key: &[u8], salt: &[u8], info: &[u8], out: &mut [u8]) -> Result<(), u32> {
    kdf(c"HKDF(SHA-3(512))", key, salt, info, out)
}

/// Only `segl-crypto-vectors` passes another name (`J80`).
pub fn kdf(
    name: &std::ffi::CStr,
    key: &[u8],
    salt: &[u8],
    info: &[u8],
    out: &mut [u8],
) -> Result<(), u32> {
    // SAFETY: every pointer is valid for the length given with it.
    ok(unsafe {
        ffi::botan_kdf(
            name.as_ptr(),
            out.as_mut_ptr(),
            out.len(),
            key.as_ptr(),
            key.len(),
            salt.as_ptr(),
            salt.len(),
            info.as_ptr(),
            info.len(),
        )
    })
}

fn argon(m: [u32; 3], pw: &[u8], salt: &[u8], out: &mut [u8]) -> Result<(), u32> {
    // Botan reads an empty password as a C string.
    if pw.is_empty() {
        return Err(FAILED);
    }
    // SAFETY: every pointer is valid for the length given with it.
    ok(unsafe {
        ffi::botan_pwdhash(
            c"Argon2id".as_ptr(),
            m[0] as usize,
            m[1] as usize,
            m[2] as usize,
            out.as_mut_ptr(),
            out.len(),
            pw.as_ptr().cast(),
            pw.len(),
            salt.as_ptr(),
            salt.len(),
        )
    })
}

#[derive(Clone, Copy, Debug)]
pub struct Head {
    pub op: u8,
    pub kind: u8,
    pub what: u8,
    pub key: usize,
    pub ctx: usize,
    pub data: usize,
    pub count: usize,
}

impl Head {
    pub fn fields(b: &[u8; 24]) -> Option<Head> {
        let u16_at = |i: usize| u16::from_le_bytes([b[i], b[i + 1]]) as usize;
        let u32_at = |i: usize| u32::from_le_bytes([b[i], b[i + 1], b[i + 2], b[i + 3]]) as usize;
        (&b[..4] == b"SGC1" && b[7] == 0 && b[20..] == [0; 4]).then(|| Head {
            op: b[4],
            kind: b[5],
            what: b[6],
            key: u16_at(8),
            ctx: u16_at(10),
            data: u32_at(12),
            count: u32_at(16),
        })
    }
    /// `J76`.
    fn valid(&self) -> bool {
        let plain = self.kind == 0 && self.what == 0 && self.ctx == 0;
        let bare = plain && self.key == 0;
        match self.op {
            1 => bare && self.data == 0 && self.count == 0,
            2 => plain && (1..=1024).contains(&self.key) && self.data == 16 && self.count == 0,
            3 => bare && self.data == 0 && (1..=1024).contains(&self.count),
            4 | 5 => {
                matches!((self.kind, self.key), (1, 32) | (2, 48))
                    && (1..=4).contains(&self.what)
                    && (1..=256).contains(&self.ctx)
                    && self.count == 0
                    && if self.op == 4 {
                        self.data <= MAX_CONTENT && (self.what != 4 || self.data == 32)
                    } else {
                        self.data <= MAX_FILE
                    }
            }
            6 => bare && self.data <= MAX_FILE && self.count == 0,
            _ => false,
        }
    }
    pub fn len(&self) -> usize {
        self.key + self.ctx + self.data
    }
}

fn utf8(b: &[u8]) -> bool {
    std::str::from_utf8(b).is_ok()
}

fn fits(what: u8, d: &[u8]) -> bool {
    match what {
        1 | 3 => utf8(d),
        4 => d.len() == 32,
        _ => true,
    }
}

/// The first 40 bytes of a header (`K32`, `K34`).
fn prefix(kind: u8, what: u8, salt: &[u8]) -> [u8; 40] {
    let mut h = [0u8; 40];
    h[..8].copy_from_slice(MARK);
    (h[8], h[9]) = (kind, what);
    if kind == 2 {
        for (i, v) in ARGON.iter().enumerate() {
            h[12 + 4 * i..16 + 4 * i].copy_from_slice(&v.to_le_bytes());
        }
        h[24..40].copy_from_slice(salt);
    }
    h
}

/// `K33`: the message key, then the check value.
fn derive(key: &[u8], head: &[u8], ctx: &[u8]) -> Result<Wiped, u32> {
    let info = [LABEL, &head[..BOUND], ctx].concat();
    let mut k = Wiped::new(64);
    hkdf(key, &head[40..BOUND], &info, &mut k.0)?;
    Ok(k)
}

fn seal(key: &[u8], head: &mut [u8], ctx: &[u8], data: &[u8], out: &mut [u8]) -> Result<(), u32> {
    let k = derive(key, head, ctx)?;
    head[BOUND..].copy_from_slice(&k.0[32..]);
    aead(
        true,
        &k.0[..32],
        &[0; 12],
        &[&*head, ctx].concat(),
        data,
        out,
    )
}

pub struct Broker {
    random: fn(&mut [u8]) -> bool,
    requests: u64,
    passwords: u64,
    total: u64,
}

impl Broker {
    pub fn new(random: fn(&mut [u8]) -> bool) -> Broker {
        Broker {
            random,
            requests: 0,
            passwords: 0,
            total: 0,
        }
    }

    fn fill(&self, b: &mut [u8]) -> Result<(), u32> {
        if (self.random)(b) {
            Ok(())
        } else {
            Err(FAILED)
        }
    }

    fn charge(&mut self, n: usize) -> Result<(), u32> {
        let t = self.total + n as u64;
        if t > MAX_TOTAL {
            return Err(LIMIT);
        }
        self.total = t;
        Ok(())
    }

    /// `None` for a damaged request.
    fn answer(&mut self, h: &Head, body: &[u8]) -> Option<Answer> {
        let (key, rest) = body.split_at(h.key);
        let (ctx, data) = rest.split_at(h.ctx);
        if (h.op == 2 && !utf8(key)) || !utf8(ctx) || (h.op == 4 && !fits(h.what, data)) {
            return None;
        }
        Some(self.serve(h, key, ctx, data).and_then(|a| {
            self.charge(a.0.len())?;
            Ok(a)
        }))
    }

    fn serve(&mut self, h: &Head, key: &[u8], ctx: &[u8], data: &[u8]) -> Answer {
        if self.requests >= MAX_REQUESTS {
            return Err(LIMIT);
        }
        self.requests += 1;
        self.charge(h.len())?;
        match h.op {
            1 | 3 => {
                let mut o = Wiped::new(if h.op == 1 { 32 } else { h.count });
                self.fill(&mut o.0)?;
                Ok(o)
            }
            2 => {
                if self.passwords >= MAX_PASSWORDS {
                    return Err(LIMIT);
                }
                self.passwords += 1;
                let mut o = Wiped::new(48);
                argon(ARGON, key, data, &mut o.0[..32])?;
                o.0[32..].copy_from_slice(data);
                Ok(o)
            }
            4 => {
                let mut o = Wiped::new(HEAD + data.len() + TAG);
                let (head, out) = o.0.split_at_mut(HEAD);
                head[..40].copy_from_slice(&prefix(h.kind, h.what, &key[32..]));
                self.fill(&mut head[40..BOUND])?;
                seal(&key[..32], head, ctx, data, out)?;
                Ok(o)
            }
            5 => {
                // `K34`: checked before any memory is reserved for the content.
                if data.len() < HEAD + TAG || data[..40] != prefix(h.kind, h.what, &key[32..]) {
                    return Err(REFUSED);
                }
                let (head, sealed) = data.split_at(HEAD);
                let k = derive(&key[..32], head, ctx)?;
                // `K35`: compared before anything is decrypted.
                if !botan::const_time_compare(&head[BOUND..], &k.0[32..]) {
                    return Err(REFUSED);
                }
                let ad = [head, ctx].concat();
                let mut o = Wiped::new(sealed.len() - TAG);
                aead(false, &k.0[..32], &[0; 12], &ad, sealed, &mut o.0)?;
                if !fits(h.what, &o.0) {
                    return Err(REFUSED);
                }
                Ok(o)
            }
            _ => {
                if data.len() < HEAD + TAG
                    || !(1..=4).contains(&data[9])
                    || data[..40] != prefix(2, data[9], &data[24..40])
                {
                    return Err(REFUSED);
                }
                Ok(Wiped(data[24..40].to_vec()))
            }
        }
    }
}

/// Further operations, only for `segl-crypto-vectors` (`J80`).
pub type Extra = fn(&Head, &[u8], &[u8], &[u8]) -> Answer;

fn read_full(i: &mut impl Read, mut b: &mut [u8]) -> Option<usize> {
    let mut got = 0;
    while !b.is_empty() {
        match i.read(b).ok()? {
            0 => break,
            n => {
                got += n;
                b = &mut b[n..];
            }
        }
    }
    Some(got)
}

/// Lets Botan set itself up before the sandbox closes. Only fixed public data is used.
fn warm() -> Result<(), u32> {
    let mut o = [0u8; 32];
    argon([32, 1, 4], b"warm", &[0; 16], &mut o)?;
    hkdf(&[0; 32], &[0; 32], b"warm", &mut o)?;
    if !botan::const_time_compare(&o, &o) {
        return Err(FAILED);
    }
    let mut s = [0u8; 17];
    aead(true, &[0; 32], &[0; 12], b"a", b"b", &mut s)?;
    aead(false, &[0; 32], &[0; 12], b"a", &s, &mut o[..1])?;
    s[0] ^= 1;
    let _ = aead(false, &[0; 32], &[0; 12], b"a", &s, &mut o[..1]);
    Ok(())
}

pub fn run(seconds: u64, extra: Option<Extra>) -> ! {
    let v = botan::Version::current()
        .ok()
        .map(|v| (v.major, v.minor, v.patch));
    if v != Some((3, 14, 1)) || warm().is_err() {
        std::process::exit(5);
    }
    let Ok(busy) = segl_loader::confine_crypto(seconds) else {
        segl_loader::end_helper(5)
    };
    let mut io = segl_loader::HelperPipe;
    if io.write_all(b"SEGLCRY!").is_err() {
        segl_loader::end_helper(5);
    }
    let mut b = Broker::new(segl_loader::os_random);
    loop {
        let mut raw = [0u8; 24];
        // The clock starts with the first byte of a request.
        match read_full(&mut io, &mut raw[..1]) {
            Some(1) => busy.begin(),
            _ => segl_loader::end_helper(0),
        }
        match read_full(&mut io, &mut raw[1..]) {
            Some(23) => {}
            Some(_) => segl_loader::end_helper(2),
            None => segl_loader::end_helper(0),
        }
        let Some(h) = Head::fields(&raw) else {
            segl_loader::end_helper(2)
        };
        let other = extra.filter(|_| h.op >= 100 && h.data <= MAX_FILE);
        if other.is_none() && !h.valid() {
            segl_loader::end_helper(2);
        }
        let mut body = Wiped::new(h.len());
        match read_full(&mut io, &mut body.0) {
            Some(n) if n == h.len() => {}
            Some(_) => segl_loader::end_helper(2),
            None => segl_loader::end_helper(0),
        }
        let r = match other {
            Some(f) => {
                let (key, rest) = body.0.split_at(h.key);
                let (ctx, data) = rest.split_at(h.ctx);
                f(&h, key, ctx, data)
            }
            None => b
                .answer(&h, &body.0)
                .unwrap_or_else(|| segl_loader::end_helper(2)),
        };
        drop(body);
        let (status, out) = match r {
            Ok(o) => (0u32, o),
            Err(e) => (e, Wiped(Vec::new())),
        };
        let mut head = [0u8; 12];
        head[..4].copy_from_slice(b"SGA1");
        head[4..8].copy_from_slice(&status.to_le_bytes());
        head[8..].copy_from_slice(&(out.0.len() as u32).to_le_bytes());
        let sent = io
            .write_all(&head)
            .and_then(|_| io.write_all(&out.0))
            .is_ok();
        drop(out);
        busy.end();
        if !sent {
            segl_loader::end_helper(0);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ask(
        b: &mut Broker,
        (op, kind, what): (u8, u8, u8),
        key: &[u8],
        ctx: &[u8],
        data: &[u8],
        count: usize,
    ) -> Result<Vec<u8>, u32> {
        let h = Head {
            op,
            kind,
            what,
            key: key.len(),
            ctx: ctx.len(),
            data: data.len(),
            count,
        };
        assert!(h.valid());
        b.answer(&h, &[key, ctx, data].concat())
            .unwrap()
            .map(|w| w.0.clone())
    }

    #[test]
    fn cr12_no_random_bytes_is_failed() {
        let mut b = Broker::new(|_| false);
        assert_eq!(ask(&mut b, (1, 0, 0), b"", b"", b"", 0), Err(FAILED));
        assert_eq!(ask(&mut b, (3, 0, 0), b"", b"", b"", 8), Err(FAILED));
        assert_eq!(ask(&mut b, (4, 1, 1), &[1; 32], b"c", b"d", 0), Err(FAILED));
    }

    #[test]
    fn j77_limits() {
        let mut b = Broker::new(segl_loader::os_random);
        b.passwords = MAX_PASSWORDS;
        assert_eq!(ask(&mut b, (2, 0, 0), b"p", b"", &[0; 16], 0), Err(LIMIT));
        b.requests = MAX_REQUESTS;
        assert_eq!(ask(&mut b, (1, 0, 0), b"", b"", b"", 0), Err(LIMIT));
    }

    #[test]
    fn k35_content_of_the_wrong_form_is_refused() {
        let mut b = Broker::new(segl_loader::os_random);
        for what in [1, 3, 4] {
            let mut d = vec![0u8; HEAD + 1 + TAG];
            d[..40].copy_from_slice(&prefix(1, what, b""));
            let (head, out) = d.split_at_mut(HEAD);
            seal(&[1; 32], head, b"c", &[0xff], out).unwrap();
            assert_eq!(
                ask(&mut b, (5, 1, what), &[1; 32], b"c", &d, 0),
                Err(REFUSED)
            );
        }
    }
}
