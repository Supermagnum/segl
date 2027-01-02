//! Helpers for the library trial. Not part of any release.
//! Each trial is its own test program, so that one program links one Botan.
#![forbid(unsafe_code)]

pub fn unhex(s: &str) -> Vec<u8> {
    let s = s.trim();
    assert!(s.len() % 2 == 0);
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

/// Reads a `name = hex` line.
pub fn field(text: &str, name: &str) -> Vec<u8> {
    text.lines()
        .filter_map(|l| l.split_once(" = "))
        .find(|(k, _)| *k == name)
        .map(|(_, v)| unhex(v))
        .unwrap_or_else(|| panic!("missing field {name}"))
}

pub fn der(tag: u8, body: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    let n = body.len();
    if n < 128 {
        out.push(n as u8);
    } else if n < 256 {
        out.extend([0x81, n as u8]);
    } else {
        assert!(n < 65536);
        out.extend([0x82, (n >> 8) as u8, n as u8]);
    }
    out.extend(body);
    out
}

/// DER form of the object identifier that Botan uses for XMSS, 0.4.0.127.0.15.1.1.13.0.
pub const XMSS_OID: &[u8] = &[0x04, 0x00, 0x7f, 0x00, 0x0f, 0x01, 0x01, 0x0d, 0x00];
/// DER form of Botan's identifier for FrodoKEM-1344-SHAKE, 1.3.6.1.4.1.25258.1.14.3.
pub const FRODO_OID: &[u8] = &[
    0x2b, 0x06, 0x01, 0x04, 0x01, 0x81, 0xc5, 0x2a, 0x01, 0x0e, 0x03,
];

pub fn spki(oid: &[u8], bits: &[u8]) -> Vec<u8> {
    let alg = der(0x30, &der(0x06, oid));
    let bits = der(0x03, &[&[0u8][..], bits].concat());
    der(0x30, &[alg, bits].concat())
}

pub fn pkcs8(oid: &[u8], key: &[u8]) -> Vec<u8> {
    let alg = der(0x30, &der(0x06, oid));
    der(0x30, &[der(0x02, &[0]), alg, der(0x04, key)].concat())
}
