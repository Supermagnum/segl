use segl_container::cbor::{encode_text, Decoder};
use segl_container::container::{encode_signatures, parse_header, write_header};
use segl_container::keys::parse_test_keys;
use segl_container::openpgp::{load_public_key, load_secret_key, sign_detached};
use segl_container::pack::pack_project;
use segl_container::policy_encode::encode_policy;
use segl_container::registry::{BuildKind, Registry};
use segl_container::verify::{verify, VerifyInput};
use segl_container::Error;
use std::fs;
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
    parse_test_keys(&text).unwrap().into_iter().find(|k| k.id == "test-a").unwrap()
}

fn copy_example(dst: &Path) {
    let src = root().join("examples/step_counter");
    fs::create_dir_all(dst).unwrap();
    for name in ["segl.toml", "step_counter.spec.segl", "step_counter.segl"] {
        fs::copy(src.join(name), dst.join(name)).unwrap();
    }
}

fn temp_dir(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("segl-test-{name}-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

struct Fixture {
    dir: PathBuf,
    container: PathBuf,
    policy: PathBuf,
    root_key: PathBuf,
}

fn make_fixture(name: &str, purpose: &str, kind: BuildKind) -> Fixture {
    make_fixture_with_policy(name, purpose, purpose, kind)
}

fn make_fixture_with_policy(name: &str, container_purpose: &str, policy_purpose: &str, kind: BuildKind) -> Fixture {
    ensure_keys();
    let dir = temp_dir(name);
    copy_example(&dir);
    let packed = pack_project(&dir, kind).unwrap();
    let key = listed();
    let secret = load_secret_key(&fs::read(keys_dir().join(&key.secret)).unwrap()).unwrap();
    let header = parse_header(&fs::read(&packed).unwrap()).unwrap();
    let data = fs::read(&packed).unwrap();
    let manifest = &data[header.manifest_off as usize..(header.manifest_off + header.manifest_len) as usize];
    let mut manifest = manifest.to_vec();
    if container_purpose != if kind == BuildKind::Test { "test" } else { "release" } {
        manifest = replace_purpose(&manifest, container_purpose);
    }
    let sig = sign_detached(&secret, &manifest).unwrap();
    let signed = attach_raw(&data, &manifest, &[sig]);
    fs::write(&packed, signed).unwrap();

    let pub_bytes = fs::read(keys_dir().join(&key.public)).unwrap();
    let policy_bytes = encode_policy(
        policy_purpose,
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

fn public_raw(armored: &[u8]) -> Vec<u8> {
    let key = load_public_key(armored).unwrap();
    let mut out = Vec::new();
    pgp::ser::Serialize::to_writer(&key, &mut out).unwrap();
    out
}

fn replace_purpose(manifest: &[u8], purpose: &str) -> Vec<u8> {
    let old = b"test";
    let new = purpose.as_bytes();
    if let Some(pos) = manifest.windows(old.len()).position(|w| w == old) {
        let mut out = manifest.to_vec();
        if new.len() == old.len() {
            out[pos..pos + new.len()].copy_from_slice(new);
            return out;
        }
    }
    // Rebuild by decoding is hard; for release text replace "test" already handled.
    // For other lengths, splice the CBOR text item.
    let needle = {
        let mut v = Vec::new();
        encode_text(&mut v, "test");
        v
    };
    let repl = {
        let mut v = Vec::new();
        encode_text(&mut v, purpose);
        v
    };
    let pos = manifest.windows(needle.len()).position(|w| w == needle).expect("purpose");
    let mut out = Vec::new();
    out.extend_from_slice(&manifest[..pos]);
    out.extend_from_slice(&repl);
    out.extend_from_slice(&manifest[pos + needle.len()..]);
    out
}

fn attach_raw(original: &[u8], manifest: &[u8], sigs: &[Vec<u8>]) -> Vec<u8> {
    let header = parse_header(original).unwrap();
    let payload = &original[header.payload_off as usize..];
    let encoded = encode_signatures(sigs);
    let new_header = write_header(manifest.len() as u64, encoded.len() as u64, payload.len() as u64).unwrap();
    let payload_off = segl_container::container::align4096(64 + manifest.len() as u64 + encoded.len() as u64).unwrap();
    let mut out = new_header;
    out.extend_from_slice(manifest);
    out.extend_from_slice(&encoded);
    out.resize(payload_off as usize, 0);
    out.extend_from_slice(payload);
    out
}

fn run_verify(kind: BuildKind, fx: &Fixture, registry: &Registry) -> Result<String, Error> {
    let container = fs::read(&fx.container).unwrap();
    let policy = fs::read(&fx.policy).unwrap();
    let sig = fs::read(fx.dir.join("policy.cbor.sig")).unwrap();
    let root = fs::read(&fx.root_key).unwrap();
    let r = verify(VerifyInput {
        container: &container,
        policy: &policy,
        policy_sig: &sig,
        root_key: &root,
        target: None,
        kind,
        registry,
    })
;
    // RUN-4: the loader refuses the same containers with the same code.
    if let (BuildKind::Test, Err(e)) = (kind, &r) {
        let input = VerifyInput { container: &container, policy: &policy, policy_sig: &sig, root_key: &root, target: None, kind, registry };
        let got = segl_container::load::load_bytes(input, &|| panic!("started"));
        assert_eq!(got, Err(segl_loader::Refusal::Verify { text: e.to_string(), exit: e.exit_code() }));
    }
    r
}

fn embedded() -> Registry {
    Registry::embedded().unwrap()
}

#[test]
fn b1_valid_test_container() {
    let fx = make_fixture("b1", "test", BuildKind::Test);
    assert!(run_verify(BuildKind::Test, &fx, &embedded()).is_ok());
}

#[test]
fn b2_wrong_magic() {
    let fx = make_fixture("b2", "test", BuildKind::Test);
    let mut data = fs::read(&fx.container).unwrap();
    data[0] ^= 1;
    fs::write(&fx.container, data).unwrap();
    assert_eq!(run_verify(BuildKind::Test, &fx, &embedded()).unwrap_err(), Error::Header);
}

#[test]
fn s1_manifest_bit() {
    let fx = make_fixture("s1", "test", BuildKind::Test);
    let mut data = fs::read(&fx.container).unwrap();
    data[64] ^= 1;
    fs::write(&fx.container, data).unwrap();
    assert_eq!(run_verify(BuildKind::Test, &fx, &embedded()).unwrap_err(), Error::Sig);
}

#[test]
fn t1_test_container_accepted() {
    let fx = make_fixture("t1", "test", BuildKind::Test);
    assert!(run_verify(BuildKind::Test, &fx, &embedded()).is_ok());
}

#[test]
fn t2_release_mark_in_test_build() {
    let fx = make_fixture_with_policy("t2", "release", "test", BuildKind::Test);
    assert_eq!(run_verify(BuildKind::Test, &fx, &embedded()).unwrap_err(), Error::Purpose);
}

#[test]
fn t3_test_container_in_release() {
    let fx = make_fixture_with_policy("t3", "test", "release", BuildKind::Test);
    assert_eq!(run_verify(BuildKind::Release, &fx, &embedded()).unwrap_err(), Error::Sig);
}

#[test]
fn t4_release_rules_with_fake_registry() {
    let fx = make_fixture_with_policy("t4", "test", "release", BuildKind::Test);
    let registry = Registry::parse(
        "[[algorithm]]\nid = \"Ed25519\"\nstatus = \"active\"\n[[algorithm]]\nid = \"SHA-256\"\nstatus = \"active\"\n[[algorithm]]\nid = \"SHA-512\"\nstatus = \"active\"\n",
    )
    .unwrap();
    assert_eq!(run_verify(BuildKind::Release, &fx, &registry).unwrap_err(), Error::Purpose);
}

#[test]
fn t7_purpose_changed_after_signing() {
    let fx = make_fixture("t7", "test", BuildKind::Test);
    let mut data = fs::read(&fx.container).unwrap();
    let header = parse_header(&data).unwrap();
    let start = header.manifest_off as usize;
    let end = start + header.manifest_len as usize;
    let changed = replace_purpose(&data[start..end], "xxxx");
    data.splice(start..end, changed);
    fs::write(&fx.container, &data).unwrap();
    assert_eq!(run_verify(BuildKind::Test, &fx, &embedded()).unwrap_err(), Error::Sig);
}

#[test]
fn k1_suspended_algorithm() {
    let fx = make_fixture("k1", "test", BuildKind::Test);
    let registry = Registry::parse("[[algorithm]]\nid = \"Ed25519\"\nstatus = \"suspended\"\n[[algorithm]]\nid = \"SHA-256\"\nstatus = \"proposed\"\n").unwrap();
    assert_eq!(run_verify(BuildKind::Test, &fx, &registry).unwrap_err(), Error::Sig);
}

#[test]
fn pack_twice_identical() {
    ensure_keys();
    let a = temp_dir("pack-a");
    let b = temp_dir("pack-b");
    copy_example(&a);
    copy_example(&b);
    let pa = pack_project(&a, BuildKind::Test).unwrap();
    let pb = pack_project(&b, BuildKind::Test).unwrap();
    assert_eq!(fs::read(pa).unwrap(), fs::read(pb).unwrap());
}

#[test]
fn decoder_rejects_truncated() {
    let mut dec = Decoder::new(&[0xa1]);
    assert!(dec.map_start().is_err());
}
