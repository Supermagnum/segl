#![cfg(feature = "test-signing")]

use segl_container::container::parse_header;
use segl_container::keys::parse_test_keys;
use segl_container::openpgp::{load_public_key, load_secret_key, sign_detached};
use segl_container::pack::pack_project;
use segl_container::policy_encode::encode_policy;
use segl_container::registry::BuildKind;
use segl_container::source::{verify_source, SourceInput};
use segl_container::verify::{default_target_for_arch, verify, VerifyInput};
use segl_container::Error;
use std::collections::BTreeMap;
use std::fs;
use std::os::unix::fs::symlink;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::OnceLock;

fn root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..")
}

fn keys_dir() -> PathBuf {
    root().join("tests/keys")
}

fn ensure_keys() {
    static ONCE: OnceLock<()> = OnceLock::new();
    ONCE.get_or_init(|| {
        let status = Command::new(env!("CARGO_BIN_EXE_segl-test"))
            .args(["keys", "create"])
            .status()
            .expect("keys create");
        assert!(status.success());
    });
}

fn listed() -> segl_container::keys::TestKey {
    ensure_keys();
    let text = fs::read_to_string(keys_dir().join("test-keys.toml")).unwrap();
    parse_test_keys(&text)
        .unwrap()
        .into_iter()
        .find(|k| k.id == "test-a")
        .unwrap()
}

fn copy_example(dst: &Path) {
    let src = root().join("examples/step_counter");
    fs::create_dir_all(dst).unwrap();
    for name in ["segl.toml", "step_counter.spec.segl", "step_counter.segl"] {
        fs::copy(src.join(name), dst.join(name)).unwrap();
    }
}

fn temp_dir(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("segl-source-{name}-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn public_raw(armored: &[u8]) -> Vec<u8> {
    let key = load_public_key(armored).unwrap();
    let mut out = Vec::new();
    pgp::ser::Serialize::to_writer(&key, &mut out).unwrap();
    out
}

struct Fixture {
    dir: PathBuf,
    container: PathBuf,
    policy: PathBuf,
    root_key: PathBuf,
}

fn make_fixture(name: &str) -> Fixture {
    make_fixture_with(name, true)
}

fn make_fixture_with(name: &str, with_assets: bool) -> Fixture {
    ensure_keys();
    let dir = temp_dir(name);
    copy_example(&dir);
    fs::create_dir_all(dir.join("tests")).unwrap();
    fs::write(dir.join("tests/keep.txt"), b"keep\n").unwrap();
    if with_assets {
        fs::create_dir_all(dir.join("assets")).unwrap();
        fs::write(dir.join("assets/icon.txt"), b"icon\n").unwrap();
    }
    let packed = pack_project(&dir, BuildKind::Test).unwrap();
    let key = listed();
    let secret = load_secret_key(&fs::read(keys_dir().join(&key.secret)).unwrap()).unwrap();
    let data = fs::read(&packed).unwrap();
    let header = parse_header(&data).unwrap();
    let manifest =
        data[header.manifest_off as usize..(header.manifest_off + header.manifest_len) as usize].to_vec();
    let sig = sign_detached(&secret, &manifest).unwrap();
    let signed = attach_raw(&data, &manifest, &[sig]);
    fs::write(&packed, signed).unwrap();
    let pub_bytes = fs::read(keys_dir().join(&key.public)).unwrap();
    let policy_bytes = encode_policy(
        "test",
        1,
        "classical",
        &[("k1".into(), public_raw(&pub_bytes))],
        &[("Step_Counter".into(), vec!["k1".into()], 1)],
        &[],
    );
    let policy = dir.join("policy.cbor");
    fs::write(&policy, &policy_bytes).unwrap();
    let policy_sig = sign_detached(&secret, &policy_bytes).unwrap();
    fs::write(dir.join("policy.cbor.sig"), policy_sig).unwrap();
    Fixture {
        dir: dir.clone(),
        container: packed,
        policy,
        root_key: keys_dir().join(key.public),
    }
}

fn attach_raw(original: &[u8], manifest: &[u8], sigs: &[Vec<u8>]) -> Vec<u8> {
    let header = parse_header(original).unwrap();
    let payload = &original[header.payload_off as usize..];
    let encoded = segl_container::container::encode_signatures(sigs);
    let new_header =
        segl_container::container::write_header(manifest.len() as u64, encoded.len() as u64, payload.len() as u64)
            .unwrap();
    let payload_off =
        segl_container::container::align4096(64 + manifest.len() as u64 + encoded.len() as u64).unwrap();
    let mut out = new_header;
    out.extend_from_slice(manifest);
    out.extend_from_slice(&encoded);
    out.resize(payload_off as usize, 0);
    out.extend_from_slice(payload);
    out
}

fn check_source(fx: &Fixture, kind: BuildKind) -> Result<String, Error> {
    let container = fs::read(&fx.container).unwrap();
    let policy = fs::read(&fx.policy).unwrap();
    let sig = fs::read(fx.dir.join("policy.cbor.sig")).unwrap();
    let root = fs::read(&fx.root_key).unwrap();
    let registry = segl_container::Registry::embedded().unwrap();
    verify_source(SourceInput {
        folder: &fx.dir,
        container: &container,
        policy: &policy,
        policy_sig: &sig,
        root_key: &root,
        kind,
        registry: &registry,
    })
}

fn snapshot(dir: &Path) -> BTreeMap<String, Vec<u8>> {
    let mut out = BTreeMap::new();
    snapshot_inner(dir, dir, &mut out);
    out
}

fn snapshot_inner(root: &Path, path: &Path, out: &mut BTreeMap<String, Vec<u8>>) {
    let meta = fs::symlink_metadata(path).unwrap();
    if meta.is_dir() {
        for entry in fs::read_dir(path).unwrap() {
            snapshot_inner(root, &entry.unwrap().path(), out);
        }
        return;
    }
    if meta.file_type().is_symlink() {
        let rel = path.strip_prefix(root).unwrap().to_string_lossy().replace('\\', "/");
        out.insert(rel, format!("link:{}", fs::read_link(path).unwrap().display()).into_bytes());
        return;
    }
    if meta.is_file() && path != root {
        let rel = path.strip_prefix(root).unwrap().to_string_lossy().replace('\\', "/");
        out.insert(rel, fs::read(path).unwrap());
    }
}

fn source_err(err: Error) -> String {
    match err {
        Error::Source { detail } => format!("L-SOURCE\n{detail}"),
        other => other.to_string(),
    }
}

#[test]
fn vs1_unchanged() {
    let fx = make_fixture("vs1");
    let text = check_source(&fx, BuildKind::Test).unwrap();
    assert!(text.starts_with("accepted\n"));
}

#[test]
fn vs2_body_byte() {
    let fx = make_fixture("vs2");
    let path = fx.dir.join("step_counter.segl");
    let mut data = fs::read(&path).unwrap();
    data[0] ^= 1;
    fs::write(&path, data).unwrap();
    let err = check_source(&fx, BuildKind::Test).unwrap_err();
    let text = source_err(err);
    assert!(text.starts_with("L-SOURCE"));
    assert!(text.contains("step_counter.segl"));
}

#[test]
fn vs3_toml_byte() {
    let fx = make_fixture("vs3");
    let path = fx.dir.join("segl.toml");
    let mut data = fs::read(&path).unwrap();
    data[0] ^= 1;
    fs::write(&path, data).unwrap();
    assert!(matches!(check_source(&fx, BuildKind::Test).unwrap_err(), Error::Source { .. }));
}

#[test]
fn vs4_extra_test_file() {
    let fx = make_fixture("vs4");
    fs::write(fx.dir.join("tests/extra.txt"), b"extra\n").unwrap();
    let err = check_source(&fx, BuildKind::Test).unwrap_err();
    let text = source_err(err);
    assert!(text.starts_with("L-SOURCE"));
    assert!(text.contains("tests/extra.txt"));
}

#[test]
fn vs5_removed_asset() {
    let fx = make_fixture("vs5");
    fs::remove_file(fx.dir.join("assets/icon.txt")).unwrap();
    let err = check_source(&fx, BuildKind::Test).unwrap_err();
    let text = source_err(err);
    assert!(text.starts_with("L-SOURCE"));
    assert!(text.contains("assets/icon.txt"));
}

#[test]
fn vs6_swapped_files() {
    let fx = make_fixture("vs6");
    let spec = fs::read(fx.dir.join("step_counter.spec.segl")).unwrap();
    let body = fs::read(fx.dir.join("step_counter.segl")).unwrap();
    fs::write(fx.dir.join("step_counter.spec.segl"), body).unwrap();
    fs::write(fx.dir.join("step_counter.segl"), spec).unwrap();
    assert!(matches!(check_source(&fx, BuildKind::Test).unwrap_err(), Error::Source { .. }));
}

#[test]
fn vs7_crlf() {
    let fx = make_fixture("vs7");
    let path = fx.dir.join("step_counter.segl");
    let text = fs::read_to_string(&path).unwrap().replace('\n', "\r\n");
    fs::write(&path, text).unwrap();
    assert!(matches!(check_source(&fx, BuildKind::Test).unwrap_err(), Error::Source { .. }));
}

#[test]
fn vs8_symlink() {
    let fx = make_fixture("vs8");
    symlink("step_counter.segl", fx.dir.join("tests/link.segl")).unwrap();
    assert!(matches!(check_source(&fx, BuildKind::Test).unwrap_err(), Error::Source { .. }));
}

#[test]
fn vs9_notes_not_checked() {
    let fx = make_fixture("vs9");
    fs::write(fx.dir.join("notes.txt"), b"notes\n").unwrap();
    let text = check_source(&fx, BuildKind::Test).unwrap();
    assert!(text.starts_with("accepted\n"));
    assert!(text.contains("not checked: notes.txt"));
}

#[test]
fn vs10_changed_container() {
    let mut fx = make_fixture("vs10");
    let mut data = fs::read(&fx.container).unwrap();
    data[0] ^= 1;
    fs::write(&fx.container, &data).unwrap();
    let source_err = check_source(&fx, BuildKind::Test).unwrap_err();
    let registry = segl_container::Registry::embedded().unwrap();
    let policy = fs::read(&fx.policy).unwrap();
    let sig = fs::read(fx.dir.join("policy.cbor.sig")).unwrap();
    let root = fs::read(&fx.root_key).unwrap();
    let verify_err = verify(VerifyInput {
        container: &data,
        policy: &policy,
        policy_sig: &sig,
        root_key: &root,
        target: None,
        kind: BuildKind::Test,
        registry: &registry,
    })
    .unwrap_err();
    assert_eq!(source_err, verify_err);
    let _ = &mut fx;
}

#[test]
fn vs11_test_container_in_release() {
    let fx = make_fixture("vs11");
    assert_eq!(check_source(&fx, BuildKind::Release).unwrap_err(), Error::Sig);
}

#[test]
fn vs12_folder_unchanged() {
    let fx = make_fixture("vs12");
    let before = snapshot(&fx.dir);
    check_source(&fx, BuildKind::Test).unwrap();
    let after = snapshot(&fx.dir);
    assert_eq!(before, after);
}

#[test]
fn vs13_unknown_host_needs_target() {
    assert!(default_target_for_arch("sparc").is_err());
    assert_eq!(
        default_target_for_arch("sparc").unwrap_err().exit_code(),
        2
    );
}

#[test]
fn vs14_extra_top_level_segl() {
    let fx = make_fixture("vs14");
    fs::write(fx.dir.join("extra.segl"), b"-- extra\n").unwrap();
    let err = check_source(&fx, BuildKind::Test).unwrap_err();
    let text = source_err(err);
    assert!(text.starts_with("L-SOURCE"));
    assert!(text.contains("extra.segl"));
}

#[test]
fn vs_cli_test_program() {
    let fx = make_fixture("vs-cli");
    let output = Command::new(env!("CARGO_BIN_EXE_segl-test"))
        .args([
            "verify-source",
            fx.dir.to_str().unwrap(),
            "--container",
            fx.container.to_str().unwrap(),
            "--policy",
            fx.policy.to_str().unwrap(),
            "--root-key",
            fx.root_key.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(0));
    let text = String::from_utf8_lossy(&output.stdout);
    assert!(text.contains("accepted"));
}
