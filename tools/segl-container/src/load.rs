//! `segl-test run` (section 14.7). Only the test build has this module.

use std::path::Path;

use segl_loader::{Admitted, Outcome, Refusal};

use crate::cbor::{map_get, Decoder};
use crate::container::parse_header;
use crate::error::{Error, Result};
use crate::manifest::parse_manifest;
use crate::pack::manifest_bytes;
use crate::registry::{BuildKind, Registry};
use crate::format::{MAX_ENTRY, PAIR_FILE};
use crate::verify::{read_file, read_limited, verify, VerifyInput};

fn refused(e: Error) -> Refusal {
    Refusal::Verify { text: e.to_string(), exit: e.exit_code() }
}

fn count(m: &[u8], keys: &[(String, usize)], name: &str) -> Result<u64> {
    let mut d = Decoder::new(m);
    d.seek(map_get(keys, name).ok_or(Error::Manifest)?)?;
    d.array_len()
}

fn admit(input: VerifyInput<'_>) -> Result<Admitted> {
    let data = input.container;
    verify(VerifyInput { kind: BuildKind::Test, target: None, ..input })?;
    let raw = manifest_bytes(data)?;
    let m = parse_manifest(raw, BuildKind::Test)?;
    let keys = Decoder::new(raw).map_start()?;
    let builds: Vec<_> = m.builds.iter().filter(|b| b.target == segl_loader::TARGET).collect();
    let mut program = Vec::new();
    if let Some(b) = builds.first() {
        let h = parse_header(data)?;
        let f = m.files.iter().find(|f| f.path == b.path).ok_or(Error::Target)?;
        let start = (h.payload_off + f.offset) as usize;
        program = data.get(start..start + f.size as usize).ok_or(Error::Hash)?.to_vec();
    }
    Ok(Admitted {
        permissions: count(raw, &keys, "permissions")?,
        dependencies: count(raw, &keys, "dependencies")?,
        hardening_off: count(raw, &keys, "hardening_off")?,
        bridges: m.unsafe_bridges.len() as u64,
        purpose: m.purpose,
        kind: m.kind,
        profile: m.profile,
        builds: builds.len(),
        program,
    })
}

/// Verifies and starts. `between` runs after verification and before the start.
pub fn load_bytes(input: VerifyInput<'_>, between: &dyn Fn()) -> std::result::Result<Outcome, Refusal> {
    let data = input.container;
    segl_loader::load_then(data, |_| admit(input).map_err(refused), between)
}

/// Reads the container once. Later changes to the file have no effect.
pub fn load_file(file: &Path, policy: &[u8], policy_sig: &[u8], root_key: &[u8], registry: &Registry, between: &dyn Fn()) -> std::result::Result<Outcome, Refusal> {
    let container = read_file(file).map_err(refused)?;
    load_bytes(VerifyInput { container: &container, policy, policy_sig, root_key, target: None, kind: BuildKind::Test, registry }, between)
}

fn parse(args: &[String]) -> Result<(&str, &str, &str)> {
    let (mut file, mut policy, mut root) = (None, None, None);
    let mut it = args[1..].iter().map(|s| s.as_str());
    let bad = || Error::Usage("usage: segl-test run <file> --policy <p> --root-key <k>".into());
    while let Some(a) = it.next() {
        let slot = match a {
            "--policy" => &mut policy,
            "--root-key" => &mut root,
            _ if file.is_none() && !a.starts_with('-') => {
                file = Some(a);
                continue;
            }
            _ => return Err(bad()),
        };
        if slot.is_some() {
            return Err(bad());
        }
        *slot = Some(it.next().ok_or_else(bad)?);
    }
    match (file, policy, root) {
        (Some(f), Some(p), Some(r)) => Ok((f, p, r)),
        _ => Err(bad()),
    }
}

pub fn command(args: &[String]) -> i32 {
    let r = (|| {
        let (file, policy, root) = parse(args).map_err(refused)?;
        let container = read_file(Path::new(file)).map_err(refused)?;
        let p = read_limited(Path::new(policy), crate::MAX_POLICY).map_err(refused)?;
        let sig = read_limited(Path::new(&format!("{policy}.sig")), MAX_ENTRY).map_err(|_| refused(Error::Policy))?;
        let k = read_limited(Path::new(root), PAIR_FILE).map_err(refused)?;
        let registry = Registry::embedded().map_err(refused)?;
        load_bytes(
            VerifyInput { container: &container, policy: &p, policy_sig: &sig, root_key: &k, target: None, kind: BuildKind::Test, registry: &registry },
            &|| eprintln!("{}", segl_loader::ROLLBACK),
        )
    })();
    match r {
        Ok(o) => {
            let (code, msg) = o.report();
            if let Some(m) = msg {
                eprintln!("{m}");
            }
            code
        }
        Err(e) => {
            eprintln!("{e}");
            e.exit_code()
        }
    }
}
