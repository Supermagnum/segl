use sha2::{Digest, Sha256};
use std::path::Path;

use crate::container::{parse_header, parse_signatures};
use crate::error::{Error, Result};
use crate::keys::{embedded_test_keys, is_listed_test_key};
use crate::manifest::parse_manifest;
use crate::openpgp::{
    algorithm_allowed, load_public_key, parse_signature_packet, public_fingerprint, signature_info,
    verify_detached, verify_policy_sig,
};
use crate::policy::{matching_rule, parse_policy};
use crate::registry::{AlgStatus, BuildKind, Registry};

pub struct VerifyInput<'a> {
    pub container: &'a [u8],
    pub policy: &'a [u8],
    pub policy_sig: &'a [u8],
    pub root_key: &'a [u8],
    pub target: Option<&'a str>,
    pub kind: BuildKind,
    pub registry: &'a Registry,
}

pub fn verify(input: VerifyInput<'_>) -> Result<String> {
    verify_inner(input, true)
}

pub fn verify_without_target(input: VerifyInput<'_>) -> Result<String> {
    verify_inner(input, false)
}

fn verify_inner(input: VerifyInput<'_>, check_target: bool) -> Result<String> {
    // Step 1
    let header = parse_header(input.container)?;
    let signatures = parse_signatures(input.container, &header)?;
    let manifest_bytes = slice(
        input.container,
        header.manifest_off,
        header.manifest_len,
    )?;

    // Policy keys are needed to verify signatures in step 3.
    // Policy purpose, signature and rules are applied in step 5.
    let policy = parse_policy(input.policy, input.kind)?;

    // Step 3
    let test_keys = embedded_test_keys()?;
    let mut verified = Vec::new();
    for blob in &signatures {
        let sig = parse_signature_packet(&blob.bytes)?;
        let info = signature_info(&sig)?;
        if info.hash_name == "SHA-1" {
            return Err(Error::Sig);
        }
        let hash_status = input.registry.status(&info.hash_name);
        let mut matched = None;
        for (id, key, _) in &policy.keys {
            if verify_detached(&sig, key, manifest_bytes).is_ok() {
                matched = Some((id.clone(), key, public_fingerprint(key)));
                break;
            }
        }
        let (key_id, key, fingerprint) = matched.ok_or(Error::Sig)?;
        if !algorithm_allowed(&info, key) {
            return Err(Error::Sig);
        }
        check_algorithm(input.kind, input.registry, "Ed25519", &fingerprint, &test_keys)?;
        if let Some(status) = hash_status {
            check_hash_status(input.kind, status, &fingerprint, &test_keys)?;
        } else {
            return Err(Error::Sig);
        }
        verified.push((key_id, fingerprint));
    }

    // Step 4
    let manifest = parse_manifest(manifest_bytes, input.kind)?;

    // Step 5
    if policy.purpose != expected_purpose(input.kind) {
        return Err(Error::Policy);
    }
    let root = load_public_key(input.root_key)?;
    let root_fp = public_fingerprint(&root);
    if input.kind == BuildKind::Test && !is_listed_test_key(input.kind, &root_fp, &test_keys) {
        return Err(Error::Policy);
    }
    verify_policy_sig(input.policy_sig, &root, input.policy)?;

    let rule = matching_rule(&policy, &manifest.name).ok_or(Error::Policy)?;
    let threshold = if manifest.unsafe_bridges.is_empty() {
        rule.threshold
    } else {
        rule.unsafe_threshold.unwrap_or(rule.threshold)
    };
    let mut counted = Vec::new();
    for (key_id, fingerprint) in &verified {
        if policy.revoked.iter().any(|fp| hex_eq(fp, fingerprint)) {
            return Err(Error::Policy);
        }
        if !rule.keys.iter().any(|k| k == key_id) {
            return Err(Error::Policy);
        }
        if !counted.iter().any(|fp| fp == fingerprint) {
            counted.push(fingerprint.clone());
        }
    }
    if (counted.len() as u64) < threshold {
        return Err(Error::Policy);
    }
    if policy.crypto == "hybrid" {
        return Err(Error::Policy);
    }

    // Step 7
    check_payload(input.container, &header, &manifest)?;

    // Step 8. Libraries have no build.
    if check_target && manifest.kind != "library" {
        let target = match input.target {
            Some(target) => target,
            None => default_target()?,
        };
        if !manifest.builds.iter().any(|b| b.target == target) {
            return Err(Error::Target);
        }
    }

    Ok(
        "accepted\ncontainer rollback check not done\npolicy rollback check not done\ndependencies not done\n"
            .to_string(),
    )
}

fn expected_purpose(kind: BuildKind) -> &'static str {
    match kind {
        BuildKind::Test => "test",
        BuildKind::Release => "release",
    }
}

fn check_algorithm(
    kind: BuildKind,
    registry: &Registry,
    id: &str,
    fingerprint: &str,
    test_keys: &[crate::keys::TestKey],
) -> Result<()> {
    match registry.status(id) {
        Some(AlgStatus::Active) => Ok(()),
        Some(AlgStatus::Proposed) if kind == BuildKind::Test && is_listed_test_key(kind, fingerprint, test_keys) => {
            Ok(())
        }
        _ => Err(Error::Sig),
    }
}

fn check_hash_status(
    kind: BuildKind,
    status: &AlgStatus,
    fingerprint: &str,
    test_keys: &[crate::keys::TestKey],
) -> Result<()> {
    match status {
        AlgStatus::Active => Ok(()),
        AlgStatus::Proposed if kind == BuildKind::Test && is_listed_test_key(kind, fingerprint, test_keys) => {
            Ok(())
        }
        _ => Err(Error::Sig),
    }
}

fn check_payload(
    data: &[u8],
    header: &crate::container::Header,
    manifest: &crate::manifest::Manifest,
) -> Result<()> {
    let payload = slice(data, header.payload_off, header.payload_len)?;
    let mut expected_off = 0u64;
    for file in &manifest.files {
        if file.offset != expected_off {
            return Err(Error::Hash);
        }
        let start = file.offset as usize;
        let end = start
            .checked_add(file.size as usize)
            .ok_or(Error::Hash)?;
        let bytes = payload.get(start..end).ok_or(Error::Hash)?;
        let digest = Sha256::digest(bytes);
        if digest.as_slice() != file.sha256 {
            return Err(Error::Hash);
        }
        let next = crate::container::align4096(file.offset + file.size).ok_or(Error::Hash)?;
        if file.offset + file.size < payload.len() as u64 {
            let pad_end = std::cmp::min(next, payload.len() as u64) as usize;
            for b in payload.get(end..pad_end).ok_or(Error::Hash)? {
                if *b != 0 {
                    return Err(Error::Hash);
                }
            }
        }
        expected_off = next;
    }
    if let Some(last) = manifest.files.last() {
        if last.offset + last.size != payload.len() as u64 {
            return Err(Error::Hash);
        }
    }
    Ok(())
}

fn slice(data: &[u8], off: u64, len: u64) -> Result<&[u8]> {
    let start = off as usize;
    let end = start.checked_add(len as usize).ok_or(Error::Header)?;
    data.get(start..end).ok_or(Error::Header)
}

fn hex_eq(bytes: &[u8], fingerprint: &str) -> bool {
    crate::armor::hex_upper(bytes) == fingerprint
}

pub fn default_target() -> Result<&'static str> {
    default_target_for_arch(std::env::consts::ARCH)
}

pub fn default_target_for_arch(arch: &str) -> Result<&'static str> {
    match arch {
        "x86_64" => Ok("linux-x86_64"),
        "aarch64" => Ok("linux-arm64"),
        "riscv64" => Ok("linux-rv64"),
        _ => Err(Error::Usage("unknown host, --target required".into())),
    }
}

pub fn read_file(path: &Path) -> Result<Vec<u8>> {
    std::fs::read(path).map_err(|_| Error::Usage(format!("cannot read {}", path.display())))
}
