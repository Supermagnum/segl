use std::path::Path;

use crate::container::{parse_header, parse_signatures};
use crate::error::{Error, Result};
use crate::format::{upper, Entry, Id, Pair};
use crate::keys::{embedded_test_keys, is_listed_test_key, TestKey};
use crate::manifest::{dependencies, describe_deps, parse_manifest, DepEntry, Manifest};
use crate::openpgp;
use crate::policy::{matching_rule, parse_policy};
use crate::registry::{AlgStatus, BuildKind, Registry};

/// Every algorithm a signature of format 2 depends on, with its `cipher_set`.
pub const ALGORITHMS: [(&str, &str); 4] = [
    ("ECDSA-BrainpoolP512r1", "member"),
    ("XMSS-SHAKE256_16_256", "member"),
    ("SHA3-512", "member"),
    ("SHA-512", "openpgp-only"),
];

pub struct VerifyInput<'a> {
    pub container: &'a [u8],
    pub policy: &'a [u8],
    pub policy_sig: &'a [u8],
    pub root_key: &'a [u8],
    pub target: Option<&'a str>,
    pub kind: BuildKind,
    pub registry: &'a Registry,
}

/// `L23`.
pub(crate) const DEPS_CHECKED: &str = "dependencies checked: the form of the list and that no listed signer is revoked\ndependencies not checked: the libraries themselves, their signatures and whether the program was built from them\n";

fn report(v: Verified<'_>) -> String {
    format!("accepted\ncontainer rollback check not done\npolicy rollback check not done\n{DEPS_CHECKED}source_hash not checked\n{}", v.deps_text())
}

pub fn verify(input: VerifyInput<'_>) -> Result<String> {
    verify_inner(input, true).map(report)
}

pub fn verify_without_target(input: VerifyInput<'_>) -> Result<String> {
    verify_inner(input, false).map(report)
}

/// What was verified, taken from the same bytes (`D9`, `J56`).
pub struct Verified<'a> {
    pub manifest: Manifest,
    pub manifest_bytes: &'a [u8],
    pub signers: Vec<Id>,
    pub deps: Vec<DepEntry>,
    pub files: Vec<(String, &'a [u8])>,
    /// Listed signers that are not among the keys of the policy (`L27`).
    pub unknown: Vec<Id>,
}

impl Verified<'_> {
    pub fn deps_text(&self) -> String {
        describe_deps(&self.deps, &self.unknown)
    }
}

/// Steps 1 to 8, for the loader.
pub fn verify_program(input: VerifyInput<'_>) -> Result<Verified<'_>> {
    verify_inner(input, true)
}

/// Steps 1 to 7, for a library that `seglc` compiles.
pub fn verify_library(input: VerifyInput<'_>) -> Result<Verified<'_>> {
    verify_inner(input, false)
}

/// Checks both parts of one entry against one key pair (`K13`, `K17`, `L14`).
fn check_entry(
    e: &Entry,
    pair: &Pair,
    purposes: (&str, &str),
    body: &[u8],
    kind: BuildKind,
    registry: &Registry,
    test_keys: &[TestKey],
) -> Result<()> {
    if e.id != pair.id {
        return Err(Error::Sig);
    }
    let sig = openpgp::parse(&e.pgp)?;
    if e.number() >= crate::format::XMSS_LIMIT {
        return Err(Error::Sig);
    }
    algorithms(pair, kind, registry, test_keys)?;
    both_parts(e, pair, &sig, purposes, body)
}

fn algorithms(
    pair: &Pair,
    kind: BuildKind,
    registry: &Registry,
    test_keys: &[TestKey],
) -> Result<()> {
    let id = upper(&pair.id);
    for (alg, set) in ALGORITHMS {
        if registry.cipher_set(alg) != Some(set) {
            return Err(Error::Sig);
        }
        match registry.status(alg) {
            Some(AlgStatus::Active) => {}
            Some(AlgStatus::Proposed) if is_listed_test_key(kind, &id, test_keys) => {}
            _ => return Err(Error::Sig),
        }
    }
    // `K28`: only the test build has a signature helper.
    if cfg!(feature = "test-signing") {
        Ok(())
    } else {
        Err(Error::Sig)
    }
}

#[cfg(feature = "test-signing")]
fn both_parts(
    e: &Entry,
    pair: &Pair,
    sig: &openpgp::Signature<'_>,
    purposes: (&str, &str),
    body: &[u8],
) -> Result<()> {
    use crate::format::signed_bytes;
    use crate::helper::accepted;
    let digest = sig.digest(&signed_bytes(purposes.0, body))?;
    if accepted(true, pair.point(), &digest, &sig.value)
        && accepted(false, &pair.xmss, &signed_bytes(purposes.1, body), &e.xmss)
    {
        Ok(())
    } else {
        Err(Error::Sig)
    }
}

/// `K28`: only the test build has a signature helper in this draft.
#[cfg(not(feature = "test-signing"))]
fn both_parts(
    _: &Entry,
    _: &Pair,
    _: &openpgp::Signature<'_>,
    _: (&str, &str),
    _: &[u8],
) -> Result<()> {
    Err(Error::Sig)
}

fn verify_inner(input: VerifyInput<'_>, check_target: bool) -> Result<Verified<'_>> {
    use crate::format::{CONTAINER_ECDSA, CONTAINER_XMSS, POLICY_ECDSA, POLICY_XMSS};
    // Step 1
    let header = parse_header(input.container)?;
    let manifest_bytes = slice(input.container, header.manifest_off, header.manifest_len)?;
    let signed = slice(input.container, 0, header.sigs_off)?;

    // Step 2a (`L25`). The policy is parsed only after its signature is valid.
    let test_keys = embedded_test_keys()?;
    if input.policy.len() > crate::MAX_POLICY {
        return Err(Error::Policy);
    }
    let root = Pair::from_file(input.root_key).ok_or(Error::Policy)?;
    if input.kind == BuildKind::Test
        && !is_listed_test_key(input.kind, &upper(&root.id), &test_keys)
    {
        return Err(Error::Policy);
    }
    algorithms(&root, input.kind, input.registry, &test_keys)?;
    let root_sig = Entry::from_file(input.policy_sig).ok_or(Error::Policy)?;
    check_entry(
        &root_sig,
        &root,
        (POLICY_ECDSA, POLICY_XMSS),
        input.policy,
        input.kind,
        input.registry,
        &test_keys,
    )
    .map_err(|_| Error::Policy)?;
    let policy = parse_policy(input.policy, input.kind)?;
    if policy.purpose != expected_purpose(input.kind) {
        return Err(Error::Policy);
    }

    // Step 3
    let signatures = parse_signatures(input.container, &header)?;
    let mut verified: Vec<(&String, Id)> = Vec::new();
    for e in &signatures {
        let (name, pair) = policy
            .keys
            .iter()
            .find(|(_, p)| p.id == e.id)
            .ok_or(Error::Sig)?;
        check_entry(
            e,
            pair,
            (CONTAINER_ECDSA, CONTAINER_XMSS),
            signed,
            input.kind,
            input.registry,
            &test_keys,
        )?;
        verified.push((name, pair.id));
    }

    // Step 4
    let manifest = parse_manifest(manifest_bytes, input.kind)?;

    // Step 5
    let rule = matching_rule(&policy, &manifest.name).ok_or(Error::Policy)?;
    let threshold = if manifest.unsafe_bridges.is_empty() {
        rule.threshold
    } else {
        rule.unsafe_threshold.unwrap_or(rule.threshold)
    };
    let mut counted = Vec::new();
    for (name, id) in &verified {
        if policy.revoked.contains(id) || !rule.keys.iter().any(|k| k == *name) {
            return Err(Error::Policy);
        }
        if !counted.contains(id) {
            counted.push(*id);
        }
    }
    if (counted.len() as u64) < threshold {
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

    // `L26`.
    let deps = dependencies(manifest_bytes)?;
    if deps.iter().any(|d| policy.revoked.contains(&d.signer)) {
        return Err(Error::Policy);
    }

    let unknown = deps
        .iter()
        .map(|d| d.signer)
        .filter(|s| !policy.keys.iter().any(|(_, p)| p.id == *s))
        .collect();
    let payload = slice(input.container, header.payload_off, header.payload_len)?;
    let mut files = Vec::new();
    for f in &manifest.files {
        files.push((f.path.clone(), slice(payload, f.offset, f.size)?));
    }
    Ok(Verified {
        manifest,
        manifest_bytes,
        signers: counted,
        deps,
        files,
        unknown,
    })
}

fn expected_purpose(kind: BuildKind) -> &'static str {
    match kind {
        BuildKind::Test => "test",
        BuildKind::Release => "release",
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
        let end = start.checked_add(file.size as usize).ok_or(Error::Hash)?;
        let bytes = payload.get(start..end).ok_or(Error::Hash)?;
        if crate::sha3_512(bytes) != file.sha3_512 {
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

/// Reads a container file of at most `MAX_CONTAINER` bytes (`B6`).
pub fn read_file(path: &Path) -> Result<Vec<u8>> {
    read_file_during(path, None)
}

/// Like `read_file`. For tests, `during` runs when half of the file was read.
pub fn read_file_during(path: &Path, during: Option<&dyn Fn()>) -> Result<Vec<u8>> {
    use std::io::Read;
    let no = || Error::Usage(format!("cannot read {}", path.display()));
    let fits = |m: std::fs::Metadata| {
        if m.is_file() && m.len() <= crate::MAX_CONTAINER {
            Ok(m.len())
        } else {
            Err(Error::Header)
        }
    };
    fits(std::fs::metadata(path).map_err(|_| no())?)?;
    let f = std::fs::File::open(path).map_err(|_| no())?;
    let len = fits(f.metadata().map_err(|_| no())?)?;
    let mut b = Vec::with_capacity(len as usize);
    if let Some(during) = during {
        (&f).take(len / 2).read_to_end(&mut b).map_err(|_| no())?;
        during();
    }
    let left = crate::MAX_CONTAINER + 1 - b.len() as u64;
    f.take(left).read_to_end(&mut b).map_err(|_| no())?;
    if b.len() as u64 > crate::MAX_CONTAINER {
        return Err(Error::Header);
    }
    Ok(b)
}

/// Reads a small file. A longer one is cut one byte past `max`, so that the parser refuses it.
pub fn read_limited(path: &Path, max: usize) -> Result<Vec<u8>> {
    use std::io::Read;
    let mut b = Vec::new();
    std::fs::File::open(path)
        .and_then(|f| f.take(max as u64 + 1).read_to_end(&mut b))
        .map_err(|_| Error::Usage(format!("cannot read {}", path.display())))?;
    Ok(b)
}
