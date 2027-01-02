//! Reads one detached OpenPGP signature (RFC 9580, `S1`, `S2`, `S6`).
//! This is format code only. The helper checks the ECDSA value.

use crate::error::{Error, Result};
use crate::format::MAX_PGP_SIG;

#[derive(Clone, Debug)]
pub struct Signature<'a> {
    /// The hashed part of the packet body.
    hashed: &'a [u8],
    prefix: [u8; 2],
    /// r and s, 64 bytes each.
    pub value: [u8; 128],
}

fn take<'a>(b: &mut &'a [u8], n: usize) -> Result<&'a [u8]> {
    if n > b.len() {
        return Err(Error::Sig);
    }
    let (a, rest) = b.split_at(n);
    *b = rest;
    Ok(a)
}

fn byte(b: &mut &[u8]) -> Result<u8> {
    Ok(take(b, 1)?[0])
}

fn be16(b: &mut &[u8]) -> Result<usize> {
    let x = take(b, 2)?;
    Ok(u16::from_be_bytes([x[0], x[1]]) as usize)
}

/// The body of exactly one signature packet.
fn body(mut b: &[u8]) -> Result<&[u8]> {
    let n = match byte(&mut b)? {
        0x88 => byte(&mut b)? as usize,
        0x89 => be16(&mut b)?,
        0xc2 => match byte(&mut b)? as usize {
            n @ 0..=191 => n,
            n @ 192..=223 => ((n - 192) << 8) + byte(&mut b)? as usize + 192,
            _ => return Err(Error::Sig),
        },
        _ => return Err(Error::Sig),
    };
    if n != b.len() {
        return Err(Error::Sig);
    }
    Ok(b)
}

/// Subpackets are short here, so only one-byte lengths are read.
fn subpackets(mut b: &[u8]) -> Result<Vec<(u8, &[u8])>> {
    let mut out = Vec::new();
    while !b.is_empty() {
        let n = byte(&mut b)? as usize;
        if n == 0 || n >= 192 {
            return Err(Error::Sig);
        }
        let s = take(&mut b, n)?;
        out.push((s[0], &s[1..]));
    }
    Ok(out)
}

fn mpi(b: &mut &[u8], out: &mut [u8]) -> Result<()> {
    let bits = be16(b)?;
    if bits == 0 || bits > 512 {
        return Err(Error::Sig);
    }
    let n = bits.div_ceil(8);
    let v = take(b, n)?;
    if (8 - v[0].leading_zeros() as usize) != bits - (n - 1) * 8 {
        return Err(Error::Sig);
    }
    out[64 - n..].copy_from_slice(v);
    Ok(())
}

pub fn parse(packet: &[u8]) -> Result<Signature<'_>> {
    if packet.len() > MAX_PGP_SIG {
        return Err(Error::Sig);
    }
    let all = body(packet)?;
    let mut b = all;
    // Version 4, binary document, ECDSA, SHA-512.
    if take(&mut b, 4)? != [4, 0x00, 19, 10] {
        return Err(Error::Sig);
    }
    let n = be16(&mut b)?;
    let (mut created, mut issuer) = (false, false);
    for (kind, v) in subpackets(take(&mut b, n)?)? {
        match kind & 0x7f {
            2 if !created && v.len() == 4 => created = true,
            33 if !issuer && v.len() == 21 && v[0] == 4 => issuer = true,
            _ => return Err(Error::Sig),
        }
    }
    if !created {
        return Err(Error::Sig);
    }
    let hashed = &all[..6 + n];
    let u = be16(&mut b)?;
    match subpackets(take(&mut b, u)?)?.as_slice() {
        [] => {}
        [(16, v)] if v.len() == 8 => {}
        _ => return Err(Error::Sig),
    }
    let p = take(&mut b, 2)?;
    let mut value = [0u8; 128];
    mpi(&mut b, &mut value[..64])?;
    mpi(&mut b, &mut value[64..])?;
    if !b.is_empty() {
        return Err(Error::Sig);
    }
    Ok(Signature { hashed, prefix: [p[0], p[1]], value })
}

impl Signature<'_> {
    /// SHA-512 over the message and the hashed part (RFC 9580, 5.2.4).
    #[cfg(feature = "test-signing")]
    pub fn digest(&self, msg: &[u8]) -> Result<[u8; 64]> {
        use sha2::{Digest, Sha512};
        let mut h = Sha512::new();
        h.update(msg);
        h.update(self.hashed);
        h.update([4, 0xff]);
        h.update((self.hashed.len() as u32).to_be_bytes());
        let mut d = [0u8; 64];
        d.copy_from_slice(&h.finalize());
        if d[..2] != self.prefix {
            return Err(Error::Sig);
        }
        Ok(d)
    }

    #[cfg(not(feature = "test-signing"))]
    pub fn prefix(&self) -> ([u8; 2], usize) {
        (self.prefix, self.hashed.len())
    }
}
