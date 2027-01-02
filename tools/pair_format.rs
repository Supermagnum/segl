// Key pairs and signature entries of container format 2 (sections 9.2 and 10.4).
// The container tool and the test signer both include this file.

#![allow(dead_code)]

use sha3::{Digest, Sha3_512};

pub type Id = [u8; 64];
pub const PGP_KEY: usize = 147;
pub const XMSS_KEY: usize = 68;
pub const XMSS_SIG: usize = 2692;
pub const MAX_PGP_SIG: usize = 512;
pub const XMSS_LIMIT: u32 = 65536;
pub const PAIR_FILE: usize = 8 + PGP_KEY + XMSS_KEY;
pub const MAX_ENTRY: usize = 64 + 4 + MAX_PGP_SIG + 4 + XMSS_SIG;
const PAIR_MAGIC: &[u8; 8] = b"SEGLKEY2";
/// Algorithm 19 (ECDSA), the identifier of brainpoolP512r1, and a 1027-bit point.
const PGP_PREFIX: [u8; 14] = [
    19, 9, 0x2b, 0x24, 0x03, 0x03, 0x02, 0x08, 0x01, 0x01, 0x0d, 0x04, 0x03, 0x04,
];

pub const CONTAINER_ECDSA: &str = "segl-container-2 ecdsa";
pub const CONTAINER_XMSS: &str = "segl-container-2 xmss";
pub const POLICY_ECDSA: &str = "segl-policy-2 ecdsa";
pub const POLICY_XMSS: &str = "segl-policy-2 xmss";

pub fn sha3_512(parts: &[&[u8]]) -> Id {
    let mut h = Sha3_512::new();
    for p in parts {
        h.update(p);
    }
    let mut out = [0u8; 64];
    out.copy_from_slice(&h.finalize());
    out
}

/// The bytes one part signs (`K17`).
pub fn signed_bytes(purpose: &str, body: &[u8]) -> Vec<u8> {
    [purpose.as_bytes(), &[0], body].concat()
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Pair {
    /// Body of the OpenPGP public key packet.
    pub pgp: Vec<u8>,
    pub xmss: Vec<u8>,
    pub id: Id,
}

impl Pair {
    pub fn new(pgp: &[u8], xmss: &[u8]) -> Option<Pair> {
        if pgp.len() != PGP_KEY || pgp[0] != 4 || pgp[5..19] != PGP_PREFIX {
            return None;
        }
        if xmss.len() != XMSS_KEY || xmss[..4] != [0, 0, 0, 0x11] {
            return None;
        }
        // K26
        let id = sha3_512(&[
            b"segl-key-2",
            &[0],
            &(PGP_KEY as u32).to_le_bytes(),
            pgp,
            xmss,
        ]);
        Some(Pair {
            pgp: pgp.to_vec(),
            xmss: xmss.to_vec(),
            id,
        })
    }
    pub fn point(&self) -> &[u8] {
        &self.pgp[18..]
    }
    pub fn to_file(&self) -> Vec<u8> {
        [&PAIR_MAGIC[..], &self.pgp, &self.xmss].concat()
    }
    pub fn from_file(b: &[u8]) -> Option<Pair> {
        if b.len() != PAIR_FILE || &b[..8] != PAIR_MAGIC {
            return None;
        }
        Pair::new(&b[8..8 + PGP_KEY], &b[8 + PGP_KEY..])
    }
}

/// Both parts of one signature.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Entry {
    pub id: Id,
    pub pgp: Vec<u8>,
    pub xmss: Vec<u8>,
}

fn take<'a>(b: &mut &'a [u8], n: usize) -> Option<&'a [u8]> {
    if n > b.len() {
        return None;
    }
    let (a, rest) = b.split_at(n);
    *b = rest;
    Some(a)
}

fn length(b: &mut &[u8]) -> Option<usize> {
    Some(u32::from_le_bytes(take(b, 4)?.try_into().ok()?) as usize)
}

impl Entry {
    /// Reads one entry and returns it with the bytes after it.
    pub fn read(mut b: &[u8]) -> Option<(Entry, &[u8])> {
        let id: Id = take(&mut b, 64)?.try_into().ok()?;
        let n = length(&mut b)?;
        if n == 0 || n > MAX_PGP_SIG {
            return None;
        }
        let pgp = take(&mut b, n)?;
        if length(&mut b)? != XMSS_SIG {
            return None;
        }
        let xmss = take(&mut b, XMSS_SIG)?;
        Some((
            Entry {
                id,
                pgp: pgp.to_vec(),
                xmss: xmss.to_vec(),
            },
            b,
        ))
    }
    pub fn from_file(b: &[u8]) -> Option<Entry> {
        if b.len() > MAX_ENTRY {
            return None;
        }
        match Entry::read(b)? {
            (e, []) => Some(e),
            _ => None,
        }
    }
    pub fn encode(&self) -> Vec<u8> {
        [
            &self.id[..],
            &(self.pgp.len() as u32).to_le_bytes(),
            &self.pgp,
            &(self.xmss.len() as u32).to_le_bytes(),
            &self.xmss,
        ]
        .concat()
    }
    pub fn number(&self) -> u32 {
        u32::from_be_bytes([self.xmss[0], self.xmss[1], self.xmss[2], self.xmss[3]])
    }
}

pub fn upper(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02X}")).collect()
}

#[derive(Clone, Debug)]
pub struct TestKey {
    pub id: String,
    pub key_id: String,
    pub public: String,
    pub secret: String,
    pub xmss_secret: String,
    /// Numbers below this one were used for the stored test signatures.
    pub first_number: u32,
}

/// Reads `tests/keys/test-keys.toml` (`K10`).
pub fn parse_test_keys(text: &str) -> Option<Vec<TestKey>> {
    const NAMES: [&str; 6] = [
        "id",
        "key_id",
        "public",
        "secret",
        "xmss_secret",
        "first_number",
    ];
    let mut out = Vec::new();
    let mut cur: Option<Vec<String>> = None;
    let mut finish = |v: Vec<String>| -> Option<()> {
        let [id, key_id, public, secret, xmss_secret, first] = <[String; 6]>::try_from(v).ok()?;
        if key_id.len() != 128
            || !key_id
                .bytes()
                .all(|b| matches!(b, b'0'..=b'9' | b'A'..=b'F'))
        {
            return None;
        }
        let plain = |s: &str| {
            !s.is_empty()
                && !s.starts_with('.')
                && s.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b))
        };
        if ![&id, &public, &secret, &xmss_secret]
            .iter()
            .all(|s| plain(s))
        {
            return None;
        }
        let first_number = first.parse().ok().filter(|n| *n <= XMSS_LIMIT)?;
        out.push(TestKey {
            id,
            key_id,
            public,
            secret,
            xmss_secret,
            first_number,
        });
        Some(())
    };
    for l in text.lines().map(str::trim) {
        if l.is_empty() || l.starts_with('#') {
            continue;
        }
        if l == "[[key]]" {
            if let Some(v) = cur.replace(Vec::new()) {
                finish(v)?;
            }
            continue;
        }
        let v = cur.as_mut()?;
        let (k, val) = l.split_once(" = ")?;
        if NAMES.get(v.len()) != Some(&k) {
            return None;
        }
        v.push(val.strip_prefix('"')?.strip_suffix('"')?.to_string());
    }
    finish(cur?)?;
    Some(out)
}
