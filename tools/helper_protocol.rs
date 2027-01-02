// Messages between the container tool and `segl-crypto-helper` (J32).
// Both include this file. One process answers one request.

#![allow(dead_code)]

/// Sent by the helper after its sandbox is in place.
pub const READY: &[u8; 8] = b"SEGLRDY1";
pub const MAGIC: &[u8; 8] = b"SEGLREQ1";
pub const GOOD: &[u8; 8] = b"SEGLGOOD";
pub const BAD: &[u8; 8] = b"SEGLBAD!";
pub const OP_ECDSA: u8 = 1;
pub const OP_XMSS: u8 = 2;
/// Purpose text, zero byte, header and the largest manifest.
pub const MAX_MESSAGE: usize = 64 + 64 + 262_144;
pub const HEAD: usize = 13;

/// Lengths of key and signature, and the largest message.
pub fn sizes(op: u8) -> Option<(usize, usize, usize)> {
    match op {
        OP_ECDSA => Some((129, 128, 64)),
        OP_XMSS => Some((68, 2692, MAX_MESSAGE)),
        _ => None,
    }
}

pub fn request(op: u8, key: &[u8], msg: &[u8], sig: &[u8]) -> Option<Vec<u8>> {
    let (k, s, m) = sizes(op)?;
    if key.len() != k || sig.len() != s || msg.len() > m || (op == OP_ECDSA && msg.len() != m) {
        return None;
    }
    Some(
        [
            &MAGIC[..],
            &[op],
            &(msg.len() as u32).to_le_bytes(),
            key,
            sig,
            msg,
        ]
        .concat(),
    )
}

/// Reads the fixed head: operation and the lengths of key, signature and message.
pub fn head(h: &[u8; HEAD]) -> Option<(u8, usize, usize, usize)> {
    if &h[..8] != MAGIC {
        return None;
    }
    let op = h[8];
    let len = u32::from_le_bytes([h[9], h[10], h[11], h[12]]) as usize;
    let (k, s, m) = sizes(op)?;
    if len > m || (op == OP_ECDSA && len != m) {
        return None;
    }
    Some((op, k, s, len))
}

pub fn answer(a: &[u8]) -> Option<bool> {
    if a == GOOD {
        Some(true)
    } else if a == BAD {
        Some(false)
    } else {
        None
    }
}

/// The 68-byte XMSS public key in the DER form Botan reads.
pub fn xmss_spki(raw: &[u8]) -> Vec<u8> {
    let prefix = [
        0x30, 0x56, 0x30, 0x0b, 0x06, 0x09, 0x04, 0x00, 0x7f, 0x00, 0x0f, 0x01, 0x01, 0x0d, 0x00,
        0x03, 0x47, 0x00, 0x04, 0x44,
    ];
    [&prefix[..], raw].concat()
}
