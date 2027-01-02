use crate::error::{Error, Result};
use crate::format::Entry;
use crate::{MAX_MANIFEST, SIGS_LEN};

#[derive(Clone, Debug)]
pub struct Header {
    pub manifest_off: u64,
    pub manifest_len: u64,
    pub sigs_off: u64,
    pub sigs_len: u64,
    pub payload_off: u64,
    pub payload_len: u64,
}

pub fn parse_header(data: &[u8]) -> Result<Header> {
    if data.len() < 64 || data.len() as u64 > crate::MAX_CONTAINER {
        return Err(Error::Header);
    }
    if &data[0..8] != b"SEGLBOX1" {
        return Err(Error::Header);
    }
    let major = u16::from_le_bytes([data[8], data[9]]);
    let minor = u16::from_le_bytes([data[10], data[11]]);
    let flags = u32::from_le_bytes(data[12..16].try_into().map_err(|_| Error::Header)?);
    if major == 1 {
        return Err(Error::OldFormat);
    }
    if major != 2 || minor != 0 || flags != 0 {
        return Err(Error::Header);
    }
    let manifest_off = read_u64(data, 16)?;
    let manifest_len = read_u64(data, 24)?;
    let sigs_off = read_u64(data, 32)?;
    let sigs_len = read_u64(data, 40)?;
    let payload_off = read_u64(data, 48)?;
    let payload_len = read_u64(data, 56)?;
    if manifest_off != 64 {
        return Err(Error::Header);
    }
    if manifest_len == 0 || manifest_len > MAX_MANIFEST as u64 {
        return Err(Error::Header);
    }
    if sigs_len != SIGS_LEN as u64 {
        return Err(Error::Header);
    }
    let manifest_end = manifest_off
        .checked_add(manifest_len)
        .ok_or(Error::Header)?;
    if sigs_off != manifest_end {
        return Err(Error::Header);
    }
    let sigs_end = sigs_off.checked_add(sigs_len).ok_or(Error::Header)?;
    let expected_payload = align4096(sigs_end).ok_or(Error::Header)?;
    if payload_off != expected_payload {
        return Err(Error::Header);
    }
    let end = payload_off.checked_add(payload_len).ok_or(Error::Header)?;
    if end != data.len() as u64 {
        return Err(Error::Header);
    }
    if manifest_end as usize > data.len() || sigs_end as usize > data.len() {
        return Err(Error::Header);
    }
    for b in &data[sigs_end as usize..payload_off as usize] {
        if *b != 0 {
            return Err(Error::Header);
        }
    }
    Ok(Header {
        manifest_off,
        manifest_len,
        sigs_off,
        sigs_len,
        payload_off,
        payload_len,
    })
}

fn section<'a>(data: &'a [u8], header: &Header) -> Result<(u32, &'a [u8])> {
    let start = header.sigs_off as usize;
    let end = start + header.sigs_len as usize;
    let section = data.get(start..end).ok_or(Error::Header)?;
    let (count, rest) = section.split_at_checked(4).ok_or(Error::Sig)?;
    let count = u32::from_le_bytes(count.try_into().map_err(|_| Error::Sig)?);
    if count > crate::MAX_SIG_COUNT {
        return Err(Error::Sig);
    }
    Ok((count, rest))
}

/// Reads the entries. An unsigned container gives an empty list.
pub fn read_entries(data: &[u8], header: &Header) -> Result<Vec<Entry>> {
    let (count, mut rest) = section(data, header)?;
    let mut out = Vec::new();
    for _ in 0..count {
        let (e, r) = Entry::read(rest).ok_or(Error::Sig)?;
        out.push(e);
        rest = r;
    }
    if rest.iter().any(|b| *b != 0) {
        return Err(Error::Sig);
    }
    Ok(out)
}

pub fn parse_signatures(data: &[u8], header: &Header) -> Result<Vec<Entry>> {
    let out = read_entries(data, header)?;
    if out.is_empty() {
        return Err(Error::Sig);
    }
    Ok(out)
}

pub fn write_header(manifest_len: u64, payload_len: u64) -> Result<Vec<u8>> {
    if manifest_len == 0 || manifest_len > MAX_MANIFEST as u64 {
        return Err(Error::Header);
    }
    let sigs_len = SIGS_LEN as u64;
    let manifest_off = 64u64;
    let sigs_off = manifest_off + manifest_len;
    let payload_off = align4096(sigs_off + sigs_len).ok_or(Error::Header)?;
    if payload_len > crate::MAX_CONTAINER - payload_off {
        return Err(Error::Header);
    }
    let mut out = vec![0u8; 64];
    out[0..8].copy_from_slice(b"SEGLBOX1");
    out[8..10].copy_from_slice(&2u16.to_le_bytes());
    out[10..12].copy_from_slice(&0u16.to_le_bytes());
    out[16..24].copy_from_slice(&manifest_off.to_le_bytes());
    out[24..32].copy_from_slice(&manifest_len.to_le_bytes());
    out[32..40].copy_from_slice(&sigs_off.to_le_bytes());
    out[40..48].copy_from_slice(&sigs_len.to_le_bytes());
    out[48..56].copy_from_slice(&payload_off.to_le_bytes());
    out[56..64].copy_from_slice(&payload_len.to_le_bytes());
    Ok(out)
}

pub fn align4096(value: u64) -> Option<u64> {
    value.checked_add(4095).map(|v| v / 4096 * 4096)
}

fn read_u64(data: &[u8], off: usize) -> Result<u64> {
    let slice = data.get(off..off + 8).ok_or(Error::Header)?;
    Ok(u64::from_le_bytes(
        slice.try_into().map_err(|_| Error::Header)?,
    ))
}

/// Header and manifest, the part both signatures cover after the purpose text (`K17`).
pub fn signed_body(manifest: &[u8], payload_len: u64) -> Result<Vec<u8>> {
    let mut out = write_header(manifest.len() as u64, payload_len)?;
    out.extend_from_slice(manifest);
    Ok(out)
}

pub fn assemble(manifest: &[u8], entries: &[Entry], payload: &[u8]) -> Result<Vec<u8>> {
    if entries.len() > crate::MAX_SIG_COUNT as usize {
        return Err(Error::Sig);
    }
    let mut out = signed_body(manifest, payload.len() as u64)?;
    let start = out.len();
    out.extend_from_slice(&(entries.len() as u32).to_le_bytes());
    for e in entries {
        out.extend_from_slice(&e.encode());
    }
    if out.len() - start > SIGS_LEN {
        return Err(Error::Sig);
    }
    let off = align4096((start + SIGS_LEN) as u64).ok_or(Error::Header)?;
    out.resize(off as usize, 0);
    out.extend_from_slice(payload);
    Ok(out)
}

/// What identifies a container: the SHA3-512 of its manifest (`N16`).
pub fn identity(data: &[u8]) -> Result<[u8; 64]> {
    let h = parse_header(data)?;
    Ok(crate::sha3_512(
        &data[h.manifest_off as usize..h.sigs_off as usize],
    ))
}
