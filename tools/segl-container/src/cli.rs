use std::env;
use std::path::{Path, PathBuf};

use crate::container::{encode_signatures, parse_header, parse_signatures, write_header};
use crate::error::{Error, Result};
use crate::keys::{embedded_test_keys, parse_test_keys};
use crate::manifest::parse_manifest;
use crate::openpgp::{load_secret_key, public_fingerprint, sign_detached, load_public_key};
use crate::pack::{manifest_bytes, pack_project};
use crate::registry::{BuildKind, Registry};
use crate::source::{verify_source, SourceInput};
use crate::verify::{read_file, verify, VerifyInput};

pub fn run(kind: BuildKind, args: &[String]) -> i32 {
    if kind == BuildKind::Test {
        eprintln!("TEST BUILD - NOT FOR RELEASE");
        #[cfg(feature = "test-signing")]
        if args.first().map(|a| a.as_str()) == Some("run") {
            return crate::load::command(args);
        }
    }
    match run_inner(kind, args) {
        Ok(text) => {
            if !text.is_empty() {
                print!("{text}");
            }
            0
        }
        Err(err) => {
            eprintln!("{err}");
            err.exit_code()
        }
    }
}

fn run_inner(kind: BuildKind, args: &[String]) -> Result<String> {
    if args.is_empty() {
        return Err(Error::Usage("missing command".into()));
    }
    match args[0].as_str() {
        "version" => Ok(version_text(kind)),
        "pack" => cmd_pack(kind, args),
        "manifest" => cmd_manifest(args),
        "sign" if kind == BuildKind::Test => cmd_sign(args),
        "attach" => cmd_attach(kind, args),
        "verify" => cmd_verify(kind, args),
        "verify-source" => cmd_verify_source(kind, args),
        "keys" if kind == BuildKind::Test => cmd_keys(args),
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
    let dir = args.get(1).ok_or_else(|| Error::Usage("pack needs a folder".into()))?;
    let path = pack_project(Path::new(dir), kind)?;
    Ok(format!("{}\n", path.display()))
}

fn cmd_manifest(args: &[String]) -> Result<String> {
    let file = args.get(1).ok_or_else(|| Error::Usage("manifest needs a file".into()))?;
    let data = read_file(Path::new(file))?;
    let bytes = manifest_bytes(&data)?;
    use std::io::Write;
    std::io::stdout().write_all(bytes)?;
    Ok(String::new())
}

fn cmd_sign(args: &[String]) -> Result<String> {
    let mut file = None;
    let mut key = None;
    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "--key" => {
                key = args.get(i + 1).cloned();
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
    let keys = embedded_test_keys()?;
    let listed = keys
        .iter()
        .find(|k| k.fingerprint == key)
        .ok_or(Error::Sig)?;
    let secret_path = keys_dir().join(&listed.secret);
    let secret = load_secret_key(&read_file(&secret_path)?)?;
    let public = load_public_key(&read_file(&keys_dir().join(&listed.public))?)?;
    if public_fingerprint(&public) != key {
        return Err(Error::Sig);
    }
    let sig = sign_detached(&secret, manifest)?;
    let sig_path = format!("{file}.sig");
    std::fs::write(&sig_path, sig)?;
    Ok(format!("{sig_path}\n"))
}

fn cmd_attach(kind: BuildKind, args: &[String]) -> Result<String> {
    let file = args.get(1).ok_or_else(|| Error::Usage("attach needs a file".into()))?;
    let sig_path = args.get(2).ok_or_else(|| Error::Usage("attach needs a signature".into()))?;
    let data = read_file(Path::new(file))?;
    let sig = read_file(Path::new(sig_path))?;
    let header = parse_header(&data)?;
    let manifest = slice_manifest(&data, &header)?;
    let parsed = parse_manifest(manifest, kind)?;
    match kind {
        BuildKind::Test if parsed.purpose != "test" => return Err(Error::Purpose),
        BuildKind::Release if parsed.purpose != "release" => return Err(Error::Purpose),
        _ => {}
    }
    let mut sigs = Vec::new();
    if header.sigs_len > 4 {
        for blob in parse_signatures(&data, &header).unwrap_or_default() {
            sigs.push(blob.bytes);
        }
    }
    sigs.push(sig);
    let encoded = encode_signatures(&sigs);
    let payload = data[header.payload_off as usize..].to_vec();
    let new_header = write_header(
        header.manifest_len,
        encoded.len() as u64,
        payload.len() as u64,
    )?;
    let payload_off = crate::container::align4096(header.sigs_off + encoded.len() as u64)
        .ok_or(Error::Header)?;
    let mut out = new_header;
    out.extend_from_slice(manifest);
    out.extend_from_slice(&encoded);
    out.resize(payload_off as usize, 0);
    out.extend_from_slice(&payload);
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
    let policy_bytes = read_file(Path::new(&policy))?;
    let sig_path = format!("{policy}.sig");
    let policy_sig = read_file(Path::new(&sig_path)).map_err(|_| Error::Policy)?;
    let root_key = read_file(Path::new(&root))?;
    let registry = Registry::embedded()?;
    verify(VerifyInput {
        container: &container,
        policy: &policy_bytes,
        policy_sig: &policy_sig,
        root_key: &root_key,
        target: target.as_deref(),
        kind,
        registry: &registry,
    })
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
    let container = container.ok_or_else(|| Error::Usage("verify-source needs --container".into()))?;
    let policy = policy.ok_or_else(|| Error::Usage("verify-source needs --policy".into()))?;
    let root = root.ok_or_else(|| Error::Usage("verify-source needs --root-key".into()))?;
    let container_bytes = read_file(Path::new(&container))?;
    let policy_bytes = read_file(Path::new(&policy))?;
    let sig_path = format!("{policy}.sig");
    let policy_sig = read_file(Path::new(&sig_path)).map_err(|_| Error::Policy)?;
    let root_key = read_file(Path::new(&root))?;
    let registry = Registry::embedded()?;
    verify_source(SourceInput {
        folder: Path::new(&folder),
        container: &container_bytes,
        policy: &policy_bytes,
        policy_sig: &policy_sig,
        root_key: &root_key,
        kind,
        registry: &registry,
    })
}

fn cmd_keys(args: &[String]) -> Result<String> {
    if args.get(1).map(|s| s.as_str()) != Some("create") {
        return Err(Error::Usage("keys create".into()));
    }
    crate::keys_create::create_keys()
}

fn slice_manifest<'a>(data: &'a [u8], header: &crate::container::Header) -> Result<&'a [u8]> {
    let start = header.manifest_off as usize;
    let end = start + header.manifest_len as usize;
    data.get(start..end).ok_or(Error::Header)
}

pub fn keys_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../tests/keys")
}

pub fn main_args() -> Vec<String> {
    env::args().skip(1).collect()
}

#[allow(dead_code)]
fn _keep_parse(text: &str) -> Result<()> {
    let _ = parse_test_keys(text)?;
    Ok(())
}
