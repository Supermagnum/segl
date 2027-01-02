use std::env;
use std::path::Path;

use crate::container::{assemble, parse_header, read_entries, signed_body};
use crate::error::{Error, Result};
use crate::format::{signed_bytes, Entry, CONTAINER_ECDSA, MAX_ENTRY, PAIR_FILE};
use crate::manifest::parse_manifest;
use crate::pack::{manifest_bytes, pack_project};
use crate::registry::{BuildKind, Registry};
use crate::source::{verify_source, SourceInput};
use crate::verify::{read_file, read_limited, verify, VerifyInput};

pub fn run(kind: BuildKind, args: &[String]) -> i32 {
    if kind == BuildKind::Test {
        eprintln!("TEST BUILD - NOT FOR RELEASE");
        #[cfg(feature = "test-signing")]
        if args.first().map(|a| a.as_str()) == Some("run") {
            return crate::load::command(args);
        }
    }
    NOTE.set(None);
    match run_inner(kind, args) {
        Ok(text) => {
            if !text.is_empty() {
                print!("{text}");
            }
            0
        }
        Err(err) => {
            eprintln!("{err}");
            if let Some(n) = NOTE.take() {
                eprintln!("{n}");
            }
            err.exit_code()
        }
    }
}

thread_local! {
    static NOTE: std::cell::Cell<Option<&'static str>> = const { std::cell::Cell::new(None) };
}

fn noted<T>(r: Result<T>, container: &[u8], policy_sig: &[u8]) -> Result<T> {
    if let Err(e) = &r {
        NOTE.set(crate::openpgp::explain(e, container, policy_sig));
    }
    r
}

fn run_inner(kind: BuildKind, args: &[String]) -> Result<String> {
    if args.is_empty() {
        return Err(Error::Usage("missing command".into()));
    }
    match args[0].as_str() {
        "version" => Ok(version_text(kind)),
        "pack" => cmd_pack(kind, args),
        "manifest" => cmd_manifest(args),
        #[cfg(feature = "test-signing")]
        "sign" if kind == BuildKind::Test => cmd_sign(args),
        "attach" => cmd_attach(kind, args),
        "verify" => cmd_verify(kind, args),
        "verify-source" => cmd_verify_source(kind, args),
        _ => Err(Error::Usage("unknown command".into())),
    }
}

fn version_text(kind: BuildKind) -> String {
    match kind {
        BuildKind::Test => format!("segl-test {} test\n", crate::VERSION),
        BuildKind::Release => format!("segl {}\n", crate::VERSION),
    }
}

fn cmd_pack(kind: BuildKind, args: &[String]) -> Result<String> {
    let dir = args
        .get(1)
        .ok_or_else(|| Error::Usage("pack needs a folder".into()))?;
    let path = pack_project(Path::new(dir), kind)?;
    Ok(format!("{}\n", path.display()))
}

fn cmd_manifest(args: &[String]) -> Result<String> {
    let file = args
        .get(1)
        .ok_or_else(|| Error::Usage("manifest needs a file".into()))?;
    let data = read_file(Path::new(file))?;
    let header = parse_header(&data)?;
    let bytes = signed_bytes(
        CONTAINER_ECDSA,
        &signed_body(manifest_bytes(&data)?, header.payload_len)?,
    );
    use std::io::Write;
    std::io::stdout().write_all(&bytes)?;
    Ok(String::new())
}

/// Hands the signing to the separate test signer (`J35`).
#[cfg(feature = "test-signing")]
fn cmd_sign(args: &[String]) -> Result<String> {
    let (mut file, mut key, mut state) = (None, None, None);
    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "--key" => {
                key = args.get(i + 1).cloned();
                i += 2;
            }
            "--state" => {
                state = args.get(i + 1).cloned();
                i += 2;
            }
            other if file.is_none() && !other.starts_with('-') => {
                file = Some(other.to_string());
                i += 1;
            }
            _ => return Err(Error::Usage("bad sign arguments".into())),
        }
    }
    let file = file.ok_or_else(|| Error::Usage("sign needs a file".into()))?;
    let key = key.ok_or_else(|| Error::Usage("sign needs --key".into()))?;
    let data = read_file(Path::new(&file))?;
    let header = parse_header(&data)?;
    let manifest = slice_manifest(&data, &header)?;
    let parsed = parse_manifest(manifest, BuildKind::Test)?;
    if parsed.purpose != "test" {
        return Err(Error::Purpose);
    }
    let keys = crate::keys::embedded_test_keys()?;
    if !keys.iter().any(|k| k.key_id == key) {
        return Err(Error::Sig);
    }
    let sig_path = format!("{file}.sig");
    // A signature by this key that is already here shows which numbers were used.
    let mut seen = read_entries(&data, &header)?;
    if let Ok(old) = read_limited(Path::new(&sig_path), MAX_ENTRY) {
        seen.extend(Entry::from_file(&old));
    }
    let floor = seen
        .iter()
        .filter(|e| crate::format::upper(&e.id) == key)
        .map(|e| e.number().saturating_add(1))
        .max()
        .unwrap_or(0)
        .to_string();
    let mut call = vec!["sign", key.as_str(), "container", floor.as_str()];
    if let Some(s) = &state {
        call.extend(["--state", s.as_str()]);
    }
    let body = signed_body(manifest, header.payload_len)?;
    let (code, out, msg) = crate::helper::run_signer(&call, &body)
        .map_err(|e| Error::Internal(format!("test signer: {e:?}")))?;
    if code != 0 {
        eprint!("{}", msg.replace("TEST BUILD - NOT FOR RELEASE\n", ""));
        return Err(if code == 3 {
            Error::Sig
        } else {
            Error::Internal("test signer failed".into())
        });
    }
    let e = Entry::from_file(&out).ok_or(Error::Sig)?;
    crate::openpgp::parse(&e.pgp).inspect_err(|_| NOTE.set(Some(crate::openpgp::OTHER_FORM)))?;
    if crate::format::upper(&e.id) != key {
        return Err(Error::Sig);
    }
    std::fs::write(&sig_path, out)?;
    Ok(format!("{sig_path}\n"))
}

fn cmd_attach(kind: BuildKind, args: &[String]) -> Result<String> {
    let file = args
        .get(1)
        .ok_or_else(|| Error::Usage("attach needs a file".into()))?;
    let sig_path = args
        .get(2)
        .ok_or_else(|| Error::Usage("attach needs a signature".into()))?;
    let data = read_file(Path::new(file))?;
    let sig = read_limited(Path::new(sig_path), MAX_ENTRY)?;
    let header = parse_header(&data)?;
    let manifest = slice_manifest(&data, &header)?;
    let parsed = parse_manifest(manifest, kind)?;
    match kind {
        BuildKind::Test if parsed.purpose != "test" => return Err(Error::Purpose),
        BuildKind::Release if parsed.purpose != "release" => return Err(Error::Purpose),
        _ => {}
    }
    let mut sigs = read_entries(&data, &header)?;
    let entry = Entry::from_file(&sig).ok_or(Error::Sig)?;
    crate::openpgp::parse(&entry.pgp)
        .inspect_err(|_| NOTE.set(Some(crate::openpgp::OTHER_FORM)))?;
    sigs.push(entry);
    let out = assemble(manifest, &sigs, &data[header.payload_off as usize..])?;
    std::fs::write(file, out)?;
    Ok(String::new())
}

fn cmd_verify(kind: BuildKind, args: &[String]) -> Result<String> {
    let mut file = None;
    let mut policy = None;
    let mut root = None;
    let mut target = None;
    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "--policy" => {
                policy = args.get(i + 1).cloned();
                i += 2;
            }
            "--root-key" => {
                root = args.get(i + 1).cloned();
                i += 2;
            }
            "--target" => {
                target = args.get(i + 1).cloned();
                i += 2;
            }
            other if file.is_none() && !other.starts_with('-') => {
                file = Some(other.to_string());
                i += 1;
            }
            _ => return Err(Error::Usage("bad verify arguments".into())),
        }
    }
    let file = file.ok_or_else(|| Error::Usage("verify needs a file".into()))?;
    let policy = policy.ok_or_else(|| Error::Usage("verify needs --policy".into()))?;
    let root = root.ok_or_else(|| Error::Usage("verify needs --root-key".into()))?;
    let container = read_file(Path::new(&file))?;
    let policy_bytes = read_limited(Path::new(&policy), crate::MAX_POLICY)?;
    let sig_path = format!("{policy}.sig");
    let policy_sig = read_limited(Path::new(&sig_path), MAX_ENTRY).map_err(|_| Error::Policy)?;
    let root_key = read_limited(Path::new(&root), PAIR_FILE)?;
    let registry = Registry::embedded()?;
    let r = verify(VerifyInput {
        container: &container,
        policy: &policy_bytes,
        policy_sig: &policy_sig,
        root_key: &root_key,
        target: target.as_deref(),
        kind,
        registry: &registry,
    });
    noted(r, &container, &policy_sig)
}

fn cmd_verify_source(kind: BuildKind, args: &[String]) -> Result<String> {
    let mut folder = None;
    let mut container = None;
    let mut policy = None;
    let mut root = None;
    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "--container" => {
                container = args.get(i + 1).cloned();
                i += 2;
            }
            "--policy" => {
                policy = args.get(i + 1).cloned();
                i += 2;
            }
            "--root-key" => {
                root = args.get(i + 1).cloned();
                i += 2;
            }
            other if folder.is_none() && !other.starts_with('-') => {
                folder = Some(other.to_string());
                i += 1;
            }
            _ => return Err(Error::Usage("bad verify-source arguments".into())),
        }
    }
    let folder = folder.ok_or_else(|| Error::Usage("verify-source needs a folder".into()))?;
    let container =
        container.ok_or_else(|| Error::Usage("verify-source needs --container".into()))?;
    let policy = policy.ok_or_else(|| Error::Usage("verify-source needs --policy".into()))?;
    let root = root.ok_or_else(|| Error::Usage("verify-source needs --root-key".into()))?;
    let container_bytes = read_file(Path::new(&container))?;
    let policy_bytes = read_limited(Path::new(&policy), crate::MAX_POLICY)?;
    let sig_path = format!("{policy}.sig");
    let policy_sig = read_limited(Path::new(&sig_path), MAX_ENTRY).map_err(|_| Error::Policy)?;
    let root_key = read_limited(Path::new(&root), PAIR_FILE)?;
    let registry = Registry::embedded()?;
    let r = verify_source(SourceInput {
        folder: Path::new(&folder),
        container: &container_bytes,
        policy: &policy_bytes,
        policy_sig: &policy_sig,
        root_key: &root_key,
        kind,
        registry: &registry,
    });
    noted(r, &container_bytes, &policy_sig)
}

fn slice_manifest<'a>(data: &'a [u8], header: &crate::container::Header) -> Result<&'a [u8]> {
    let start = header.manifest_off as usize;
    let end = start + header.manifest_len as usize;
    data.get(start..end).ok_or(Error::Header)
}

pub fn main_args() -> Vec<String> {
    env::args().skip(1).collect()
}
