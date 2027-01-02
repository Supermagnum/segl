use crate::cbor::{map_get, require_keys, Decoder};
use crate::error::{Error, Result};
use crate::format::{Id, Pair};
use crate::registry::BuildKind;

#[derive(Clone, Debug)]
pub struct Rule {
    pub containers: String,
    pub keys: Vec<String>,
    pub threshold: u64,
    pub unsafe_threshold: Option<u64>,
}

#[derive(Clone)]
pub struct Policy {
    pub purpose: String,
    pub version: u64,
    pub keys: Vec<(String, Pair)>,
    pub rules: Vec<Rule>,
    pub revoked: Vec<Id>,
}

pub fn parse_policy(bytes: &[u8], _kind: BuildKind) -> Result<Policy> {
    if bytes.len() > crate::MAX_POLICY {
        return Err(Error::Policy);
    }
    let mut dec = Decoder::new(bytes);
    let keys = dec.map_start().map_err(|_| Error::Policy)?;
    if !dec.finished() {
        return Err(Error::Policy);
    }
    require_keys(
        &keys,
        &["format", "purpose", "version", "keys", "rules", "revoked"],
        &[],
    )
    .map_err(|_| Error::Policy)?;
    let format = read_text(bytes, &keys, "format")?;
    if format != "segl-policy-2" {
        return Err(Error::Policy);
    }
    let purpose = read_text(bytes, &keys, "purpose")?;
    if purpose != "test" && purpose != "release" {
        return Err(Error::Policy);
    }
    let version = read_uint(bytes, &keys, "version")?;
    let policy_keys = read_keys(bytes, &keys)?;
    let rules = read_rules(bytes, &keys)?;
    let revoked = read_revoked(bytes, &keys)?;
    Ok(Policy {
        purpose,
        version,
        keys: policy_keys,
        rules,
        revoked,
    })
}

fn read_text(bytes: &[u8], keys: &[(String, usize)], name: &str) -> Result<String> {
    let pos = map_get(keys, name).ok_or(Error::Policy)?;
    let mut dec = Decoder::new(bytes);
    dec.seek(pos).map_err(|_| Error::Policy)?;
    Ok(dec.text().map_err(|_| Error::Policy)?.to_string())
}

fn read_uint(bytes: &[u8], keys: &[(String, usize)], name: &str) -> Result<u64> {
    let pos = map_get(keys, name).ok_or(Error::Policy)?;
    let mut dec = Decoder::new(bytes);
    dec.seek(pos).map_err(|_| Error::Policy)?;
    dec.uint().map_err(|_| Error::Policy)
}

fn read_keys(bytes: &[u8], keys: &[(String, usize)]) -> Result<Vec<(String, Pair)>> {
    let pos = map_get(keys, "keys").ok_or(Error::Policy)?;
    let mut dec = Decoder::new(bytes);
    dec.seek(pos).map_err(|_| Error::Policy)?;
    let inner = dec.map_start().map_err(|_| Error::Policy)?;
    let mut out: Vec<(String, Pair)> = Vec::new();
    for (id, value_pos) in inner {
        let mut d = Decoder::new(bytes);
        d.seek(value_pos).map_err(|_| Error::Policy)?;
        let parts = d.map_start().map_err(|_| Error::Policy)?;
        require_keys(&parts, &["openpgp", "xmss"], &[]).map_err(|_| Error::Policy)?;
        let get = |n: &str| -> Result<&[u8]> {
            let mut d = Decoder::new(bytes);
            d.seek(map_get(&parts, n).ok_or(Error::Policy)?)?;
            d.bytes().map_err(|_| Error::Policy)
        };
        let pair = Pair::new(get("openpgp")?, get("xmss")?).ok_or(Error::Policy)?;
        // L13: no half of a pair appears twice.
        if out
            .iter()
            .any(|(_, p)| p.point() == pair.point() || p.xmss == pair.xmss)
        {
            return Err(Error::Policy);
        }
        out.push((id, pair));
    }
    Ok(out)
}

fn read_rules(bytes: &[u8], keys: &[(String, usize)]) -> Result<Vec<Rule>> {
    let pos = map_get(keys, "rules").ok_or(Error::Policy)?;
    let mut dec = Decoder::new(bytes);
    dec.seek(pos).map_err(|_| Error::Policy)?;
    let len = dec.array_len().map_err(|_| Error::Policy)?;
    let mut out = Vec::new();
    for _ in 0..len {
        let inner = dec.map_start().map_err(|_| Error::Policy)?;
        require_keys(
            &inner,
            &["containers", "keys", "threshold"],
            &["unsafe_threshold"],
        )
        .map_err(|_| Error::Policy)?;
        let containers = read_text_at(bytes, map_get(&inner, "containers").ok_or(Error::Policy)?)?;
        let key_ids = read_text_array_at(bytes, map_get(&inner, "keys").ok_or(Error::Policy)?)?;
        if key_ids.is_empty() {
            return Err(Error::Policy);
        }
        let threshold = read_uint_at(bytes, map_get(&inner, "threshold").ok_or(Error::Policy)?)?;
        let unsafe_threshold = match map_get(&inner, "unsafe_threshold") {
            Some(p) => Some(read_uint_at(bytes, p)?),
            None => None,
        };
        out.push(Rule {
            containers,
            keys: key_ids,
            threshold,
            unsafe_threshold,
        });
    }
    Ok(out)
}

fn read_revoked(bytes: &[u8], keys: &[(String, usize)]) -> Result<Vec<Id>> {
    let pos = map_get(keys, "revoked").ok_or(Error::Policy)?;
    let mut dec = Decoder::new(bytes);
    dec.seek(pos).map_err(|_| Error::Policy)?;
    let len = dec.array_len().map_err(|_| Error::Policy)?;
    let mut out = Vec::new();
    for _ in 0..len {
        out.push(
            dec.bytes()
                .map_err(|_| Error::Policy)?
                .try_into()
                .map_err(|_| Error::Policy)?,
        );
    }
    Ok(out)
}

fn read_text_at(bytes: &[u8], pos: usize) -> Result<String> {
    let mut dec = Decoder::new(bytes);
    dec.seek(pos).map_err(|_| Error::Policy)?;
    Ok(dec.text().map_err(|_| Error::Policy)?.to_string())
}

fn read_uint_at(bytes: &[u8], pos: usize) -> Result<u64> {
    let mut dec = Decoder::new(bytes);
    dec.seek(pos).map_err(|_| Error::Policy)?;
    dec.uint().map_err(|_| Error::Policy)
}

fn read_text_array_at(bytes: &[u8], pos: usize) -> Result<Vec<String>> {
    let mut dec = Decoder::new(bytes);
    dec.seek(pos).map_err(|_| Error::Policy)?;
    let len = dec.array_len().map_err(|_| Error::Policy)?;
    let mut out = Vec::new();
    for _ in 0..len {
        out.push(dec.text().map_err(|_| Error::Policy)?.to_string());
    }
    Ok(out)
}

pub fn matching_rule<'a>(policy: &'a Policy, name: &str) -> Option<&'a Rule> {
    if let Some(rule) = policy.rules.iter().find(|r| r.containers == name) {
        return Some(rule);
    }
    policy
        .rules
        .iter()
        .filter(|r| {
            r.containers.ends_with('*') && name.starts_with(&r.containers[..r.containers.len() - 1])
        })
        .max_by_key(|r| r.containers.len())
}
