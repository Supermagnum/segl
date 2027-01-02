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

/// The body of exactly one signature packet in the form GnuPG writes (`S6`).
fn body(mut b: &[u8]) -> Result<&[u8]> {
    if byte(&mut b)? != 0x88 || byte(&mut b)? as usize != b.len() {
        return Err(Error::Sig);
    }
    Ok(b)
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

/// Shown after the code when a packet has another form (`S8`).
pub const OTHER_FORM: &str = "the OpenPGP signature does not have the accepted form; only the form written by GnuPG 2.4.4 was tested and is accepted";

/// The explanation for a refusal of `container` or of the policy signature `policy_sig`.
pub fn explain(e: &Error, container: &[u8], policy_sig: &[u8]) -> Option<&'static str> {
    use crate::container::{parse_header, read_entries};
    let odd = match e {
        Error::Policy => {
            crate::format::Entry::from_file(policy_sig).is_some_and(|e| parse(&e.pgp).is_err())
        }
        Error::Sig => parse_header(container)
            .and_then(|h| read_entries(container, &h))
            .is_ok_and(|v| v.iter().any(|e| parse(&e.pgp).is_err())),
        _ => false,
    };
    odd.then_some(OTHER_FORM)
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
    // Issuer fingerprint, then creation time.
    if be16(&mut b)? != 29 || take(&mut b, 3)? != [22, 33, 4] {
        return Err(Error::Sig);
    }
    let issuer = take(&mut b, 20)?;
    if take(&mut b, 2)? != [5, 2] {
        return Err(Error::Sig);
    }
    take(&mut b, 4)?;
    let hashed = &all[..35];
    // The unhashed key identifier repeats the end of the fingerprint.
    // Neither is used to choose a key (`S4`).
    if be16(&mut b)? != 10 || take(&mut b, 2)? != [9, 16] || take(&mut b, 8)? != &issuer[12..] {
        return Err(Error::Sig);
    }
    let p = take(&mut b, 2)?;
    let mut value = [0u8; 128];
    mpi(&mut b, &mut value[..64])?;
    mpi(&mut b, &mut value[64..])?;
    if !b.is_empty() {
        return Err(Error::Sig);
    }
    Ok(Signature {
        hashed,
        prefix: [p[0], p[1]],
        value,
    })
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
