#![cfg(feature = "test-signing")]

use segl_container::cbor::{encode_text, Decoder};
use segl_container::container::parse_header;
use segl_container::keys::parse_test_keys;
use segl_container::pack::pack_project;
use segl_container::policy_encode::encode_policy;
use segl_container::registry::{BuildKind, Registry};
use segl_container::verify::{verify, VerifyInput};
use segl_container::Error;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

fn root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..")
}

fn keys_dir() -> PathBuf {
    root().join("tests/keys")
}

mod common;
use common::*;
use segl_container::format::{Entry, Pair, CONTAINER_ECDSA, CONTAINER_XMSS};

fn load_secret_key(b: &[u8]) -> String {
    String::from_utf8(b.to_vec()).unwrap()
}
fn sign_detached(k: &str, policy: &[u8]) -> Vec<u8> {
    policy_sig(k, policy)
}
fn sign_c(k: &str, original: &[u8], manifest: &[u8]) -> Entry {
    entry(k, manifest, &parts(original).1)
}
fn rebuild_c(original: &[u8], manifest: &[u8], sigs: &[Entry]) -> Vec<u8> {
    segl_container::container::assemble(manifest, sigs, &parts(original).1).unwrap()
}
fn ensure_keys() {}
fn public_raw(b: &[u8]) -> Pair {
    Pair::from_file(b).unwrap()
}
fn listed(id: &str) -> segl_container::keys::TestKey {
    ensure_keys();
    let text = fs::read_to_string(keys_dir().join("test-keys.toml")).unwrap();
    parse_test_keys(&text)
        .unwrap()
        .into_iter()
        .find(|k| k.id == id)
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
    let dir = std::env::temp_dir().join(format!("segl-container-{name}-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn hex_bytes(text: &str) -> Vec<u8> {
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap())
        .collect()
}

#[derive(Clone)]
struct Case {
    #[allow(dead_code)]
    dir: PathBuf,
    container: Vec<u8>,
    policy: Vec<u8>,
    policy_sig: Vec<u8>,
    root: Vec<u8>,
}

fn rebuild(o: &[u8], m: &[u8], s: &[Entry]) -> Vec<u8> {
    rebuild_c(o, m, s)
}

fn signed_case(name: &str) -> Case {
    signed_case_with(name, "test-a", "test", "test", BuildKind::Test)
}

fn signed_case_with(
    name: &str,
    key_id: &str,
    container_purpose: &str,
    policy_purpose: &str,
    pack_kind: BuildKind,
) -> Case {
    ensure_keys();
    let dir = temp_dir(name);
    copy_example(&dir);
    let packed = pack_project(&dir, pack_kind).unwrap();
    let key = listed(key_id);
    let secret = load_secret_key(key.id.as_bytes());
    let data = fs::read(&packed).unwrap();
    let header = parse_header(&data).unwrap();
    let mut manifest = data
        [header.manifest_off as usize..(header.manifest_off + header.manifest_len) as usize]
        .to_vec();
    if container_purpose
        != if pack_kind == BuildKind::Test {
            "test"
        } else {
            "release"
        }
    {
        manifest = replace_purpose(&manifest, container_purpose);
    }
    let sig = sign_c(&secret, &data, &manifest);
    let container = rebuild(&data, &manifest, &[sig]);
    let pub_bytes = fs::read(keys_dir().join(&key.public)).unwrap();
    let policy = encode_policy(
        policy_purpose,
        1,
        &[("k1".into(), public_raw(&pub_bytes))],
        &[("Step_Counter".into(), vec!["k1".into()], 1)],
        &[],
    );
    let policy_sig = sign_detached(&secret, &policy);
    Case {
        dir,
        container,
        policy,
        policy_sig,
        root: pub_bytes,
    }
}

fn replace_purpose(manifest: &[u8], purpose: &str) -> Vec<u8> {
    let mut needle = Vec::new();
    encode_text(&mut needle, "test");
    let mut repl = Vec::new();
    encode_text(&mut repl, purpose);
    let pos = manifest
        .windows(needle.len())
        .position(|w| w == needle)
        .expect("purpose");
    let mut out = Vec::new();
    out.extend_from_slice(&manifest[..pos]);
    out.extend_from_slice(&repl);
    out.extend_from_slice(&manifest[pos + needle.len()..]);
    out
}

fn resign(case: &mut Case, manifest: Vec<u8>) {
    let key = listed("test-a");
    let secret = load_secret_key(key.id.as_bytes());
    let sig = sign_c(&secret, &case.container, &manifest);
    case.container = rebuild(&case.container, &manifest, &[sig]);
}

fn check(case: &Case, kind: BuildKind) -> Result<String, Error> {
    let registry = Registry::embedded().unwrap();
    check_with_registry(case, kind, &registry)
}

fn check_with_registry(case: &Case, kind: BuildKind, registry: &Registry) -> Result<String, Error> {
    let r = verify(VerifyInput {
        container: &case.container,
        policy: &case.policy,
        policy_sig: &case.policy_sig,
        root_key: &case.root,
        target: None,
        kind,
        registry,
    });
    // RUN-4: the loader refuses the same containers with the same code.
    if let (BuildKind::Test, Err(e)) = (kind, &r) {
        let input = VerifyInput {
            container: &case.container,
            policy: &case.policy,
            policy_sig: &case.policy_sig,
            root_key: &case.root,
            target: None,
            kind,
            registry,
        };
        let got = segl_container::load::load_bytes(input, &|| panic!("started"));
        assert_eq!(
            got,
            Err(segl_loader::Refusal::Verify {
                text: e.to_string(),
                exit: e.exit_code()
            })
        );
    }
    r
}

fn manifest_of(case: &Case) -> Vec<u8> {
    let header = parse_header(&case.container).unwrap();
    case.container
        [header.manifest_off as usize..(header.manifest_off + header.manifest_len) as usize]
        .to_vec()
}

#[test]
fn b1_none() {
    let case = signed_case("b1");
    assert!(check(&case, BuildKind::Test).is_ok());
}

#[test]
fn b2_wrong_magic() {
    let mut case = signed_case("b2");
    case.container[0] ^= 1;
    assert_eq!(check(&case, BuildKind::Test).unwrap_err(), Error::Header);
}

#[test]
fn b3_manifest_len() {
    let mut case = signed_case("b3");
    case.container[24..32].copy_from_slice(&(u64::MAX).to_le_bytes());
    assert_eq!(check(&case, BuildKind::Test).unwrap_err(), Error::Header);
}

#[test]
fn b4_flags() {
    let mut case = signed_case("b4");
    case.container[12] = 1;
    assert_eq!(check(&case, BuildKind::Test).unwrap_err(), Error::Header);
}

#[test]
fn b5_extra_byte() {
    let mut case = signed_case("b5");
    case.container.push(0);
    assert_eq!(check(&case, BuildKind::Test).unwrap_err(), Error::Header);
}

#[test]
fn s1_manifest_bit() {
    let mut case = signed_case("s1");
    case.container[64] ^= 1;
    assert_eq!(check(&case, BuildKind::Test).unwrap_err(), Error::Sig);
}

#[test]
fn s2_key_not_in_policy() {
    let mut case = signed_case("s2");
    let other = make_unlisted_key();
    let secret = load_secret_key(&other.secret);
    let manifest = manifest_of(&case);
    let sig = sign_c(&secret, &case.container, &manifest);
    case.container = rebuild(&case.container, &manifest, &[sig]);
    assert_eq!(check(&case, BuildKind::Test).unwrap_err(), Error::Sig);
}

#[test]
fn s3_sha1() {
    let mut case = signed_case("s3");
    let manifest = manifest_of(&case);
    // GnuPG refuses to make a SHA-1 signature with this curve, so the hash
    // field of a valid signature is set to SHA-1.
    let mut sig = sign_c("test-a", &case.container, &manifest);
    assert_eq!(sig.pgp[5], 10);
    sig.pgp[5] = 2;
    assert!(segl_container::openpgp::parse(&sig.pgp).is_err());
    case.container = rebuild(&case.container, &manifest, &[sig]);
    assert_eq!(check(&case, BuildKind::Test).unwrap_err(), Error::Sig);
}

#[test]
fn n1_unknown_key() {
    let mut case = signed_case("n1");
    let mut manifest = manifest_of(&case);
    assert_eq!(manifest[0], 0xae);
    manifest[0] = 0xaf;
    encode_text(&mut manifest, "zzz");
    encode_text(&mut manifest, "x");
    resign(&mut case, manifest);
    assert_eq!(check(&case, BuildKind::Test).unwrap_err(), Error::Manifest);
}

#[test]
fn n2_wrong_key_order() {
    let mut case = signed_case("n2");
    let manifest = swap_first_two_keys(&manifest_of(&case));
    resign(&mut case, manifest);
    assert_eq!(check(&case, BuildKind::Test).unwrap_err(), Error::Manifest);
}

#[test]
fn n3_dotdot_path() {
    let mut case = signed_case("n3");
    let manifest = replace_text(&manifest_of(&case), "segl.toml", "../x");
    resign(&mut case, manifest);
    assert_eq!(check(&case, BuildKind::Test).unwrap_err(), Error::Manifest);
}

#[test]
fn n4_case_duplicate_paths() {
    ensure_keys();
    let dir = temp_dir("n4");
    copy_example(&dir);
    fs::create_dir_all(dir.join("assets")).unwrap();
    fs::write(dir.join("assets/A.txt"), b"A").unwrap();
    fs::write(dir.join("assets/a.txt"), b"a").unwrap();
    // `J58`: `segl-test pack` refuses such a tree.
    assert!(pack_project(&dir, BuildKind::Test).is_err());
    let packed = pack_project(&dir, BuildKind::Release).unwrap();
    let key = listed("test-a");
    let secret = load_secret_key(key.id.as_bytes());
    let data = fs::read(&packed).unwrap();
    let header = parse_header(&data).unwrap();
    let manifest = data
        [header.manifest_off as usize..(header.manifest_off + header.manifest_len) as usize]
        .to_vec();
    let at = manifest
        .windows(8)
        .position(|w| w == b"\x67release")
        .unwrap();
    let mut manifest = manifest;
    manifest.splice(at..at + 8, *b"\x64test");
    let sig = sign_c(&secret, &data, &manifest);
    let container = rebuild(&data, &manifest, &[sig]);
    let pub_bytes = fs::read(keys_dir().join(&key.public)).unwrap();
    let policy = encode_policy(
        "test",
        1,
        &[("k1".into(), public_raw(&pub_bytes))],
        &[("Step_Counter".into(), vec!["k1".into()], 1)],
        &[],
    );
    let policy_sig = sign_detached(&secret, &policy);
    let case = Case {
        dir,
        container,
        policy,
        policy_sig,
        root: pub_bytes,
    };
    assert_eq!(check(&case, BuildKind::Test).unwrap_err(), Error::Manifest);
}

#[test]
fn h1_file_bit() {
    let mut case = signed_case("h1");
    let header = parse_header(&case.container).unwrap();
    case.container[header.payload_off as usize] ^= 1;
    assert_eq!(check(&case, BuildKind::Test).unwrap_err(), Error::Hash);
}

#[test]
fn h2_padding() {
    let mut case = signed_case("h2");
    let header = parse_header(&case.container).unwrap();
    let manifest = segl_container::manifest::parse_manifest(
        &case.container
            [header.manifest_off as usize..(header.manifest_off + header.manifest_len) as usize],
        BuildKind::Test,
    )
    .unwrap();
    let first = &manifest.files[0];
    assert!(first.size < 4096);
    let pad = header.payload_off as usize + first.size as usize;
    case.container[pad] = 1;
    assert_eq!(check(&case, BuildKind::Test).unwrap_err(), Error::Hash);
}

#[test]
fn p1_threshold_two() {
    let mut case = signed_case("p1");
    rewrite_policy(&mut case, 2, &[]);
    assert_eq!(check(&case, BuildKind::Test).unwrap_err(), Error::Policy);
}

#[test]
fn p2_same_key_twice() {
    let mut case = signed_case("p2");
    let key = listed("test-a");
    let secret = load_secret_key(key.id.as_bytes());
    let manifest = manifest_of(&case);
    let sig1 = sign_c(&secret, &case.container, &manifest);
    let body =
        segl_container::container::signed_body(&manifest, parts(&case.container).1.len() as u64)
            .unwrap();
    let sig2 = entry_with("test-a#2", CONTAINER_ECDSA, CONTAINER_XMSS, &body);
    assert_ne!(sig1, sig2);
    case.container = rebuild(&case.container, &manifest, &[sig1, sig2]);
    rewrite_policy(&mut case, 2, &[]);
    assert_eq!(check(&case, BuildKind::Test).unwrap_err(), Error::Policy);
}

#[test]
fn p3_revoked() {
    let mut case = signed_case("p3");
    let key = listed("test-a");
    rewrite_policy(&mut case, 1, &[hex_bytes(&key.key_id)]);
    assert_eq!(check(&case, BuildKind::Test).unwrap_err(), Error::Policy);
}

#[test]
fn k1_suspended() {
    let case = signed_case("k1");
    let registry = registry("ECDSA-BrainpoolP512r1", "suspended");
    assert_eq!(
        check_with_registry(&case, BuildKind::Test, &registry).unwrap_err(),
        Error::Sig
    );
}

#[test]
fn k2_proposed_release() {
    let case = signed_case_with("k2", "test-a", "test", "release", BuildKind::Test);
    assert_eq!(check(&case, BuildKind::Release).unwrap_err(), Error::Sig);
}

#[test]
fn t1_accepted() {
    let case = signed_case("t1");
    assert!(check(&case, BuildKind::Test).is_ok());
}

#[test]
fn t2_release_mark() {
    let case = signed_case_with("t2", "test-a", "release", "test", BuildKind::Test);
    assert_eq!(check(&case, BuildKind::Test).unwrap_err(), Error::Purpose);
}

#[test]
fn t3_test_in_release() {
    let case = signed_case_with("t3", "test-a", "test", "release", BuildKind::Test);
    assert_eq!(check(&case, BuildKind::Release).unwrap_err(), Error::Sig);
}

#[test]
fn t5_missing_purpose() {
    let mut case = signed_case("t5");
    let manifest = remove_purpose(&manifest_of(&case));
    resign(&mut case, manifest);
    assert_eq!(check(&case, BuildKind::Test).unwrap_err(), Error::Manifest);
}

#[test]
fn t6_purpose_debug() {
    let mut case = signed_case("t6");
    let manifest = replace_purpose(&manifest_of(&case), "debug");
    resign(&mut case, manifest);
    assert_eq!(check(&case, BuildKind::Test).unwrap_err(), Error::Manifest);
}

#[test]
fn t7_purpose_changed_after_sign() {
    let mut case = signed_case("t7");
    let header = parse_header(&case.container).unwrap();
    let start = header.manifest_off as usize;
    let end = start + header.manifest_len as usize;
    let changed = replace_purpose(&case.container[start..end], "xxxx");
    case.container.splice(start..end, changed);
    assert_eq!(check(&case, BuildKind::Test).unwrap_err(), Error::Sig);
}

#[test]
fn t8_unlisted_key_in_policy() {
    let other = make_unlisted_key();
    let mut case = signed_case("t8");
    let secret = load_secret_key(&other.secret);
    let manifest = manifest_of(&case);
    let sig = sign_c(&secret, &case.container, &manifest);
    case.container = rebuild(&case.container, &manifest, &[sig]);
    let listed_key = listed("test-a");
    let listed_secret = load_secret_key(listed_key.id.as_bytes());
    case.policy = encode_policy(
        "test",
        1,
        &[("k1".into(), public_raw(&other.public))],
        &[("Step_Counter".into(), vec!["k1".into()], 1)],
        &[],
    );
    case.policy_sig = sign_detached(&listed_secret, &case.policy);
    assert_eq!(check(&case, BuildKind::Test).unwrap_err(), Error::Sig);
}

#[test]
fn t9_release_policy() {
    let mut case = signed_case("t9");
    let key = listed("test-a");
    let secret = load_secret_key(key.id.as_bytes());
    case.policy = encode_policy(
        "release",
        1,
        &[("k1".into(), public_raw(&case.root))],
        &[("Step_Counter".into(), vec!["k1".into()], 1)],
        &[],
    );
    case.policy_sig = sign_detached(&secret, &case.policy);
    assert_eq!(check(&case, BuildKind::Test).unwrap_err(), Error::Policy);
}

#[test]
fn t10_policy_byte() {
    let mut case = signed_case("t10");
    case.policy[0] ^= 1;
    assert_eq!(check(&case, BuildKind::Test).unwrap_err(), Error::Policy);
}

#[test]
fn byte_flip_outside_signatures() {
    let case = signed_case("flip");
    let header = parse_header(&case.container).unwrap();
    let sig_start = header.sigs_off as usize;
    let sig_end = sig_start + header.sigs_len as usize;
    std::thread::scope(|scope| {
        for t in 0..8 {
            let case = &case;
            scope.spawn(move || {
                let mut changed = case.clone();
                for i in (t..case.container.len()).step_by(8) {
                    if i >= sig_start && i < sig_end {
                        continue;
                    }
                    changed.container[i] ^= 1;
                    assert!(
                        check(&changed, BuildKind::Test).is_err(),
                        "byte {i} was accepted"
                    );
                    changed.container[i] ^= 1;
                }
            });
        }
    });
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
fn pack_writes_backend_not_rustc() {
    ensure_keys();
    let dir = temp_dir("pack-backend");
    copy_example(&dir);
    let packed = pack_project(&dir, BuildKind::Test).unwrap();
    let data = fs::read(packed).unwrap();
    let header = parse_header(&data).unwrap();
    let manifest =
        &data[header.manifest_off as usize..(header.manifest_off + header.manifest_len) as usize];
    assert!(manifest.windows(7).any(|w| w == b"backend"));
    assert!(!manifest.windows(5).any(|w| w == b"rustc"));
}

#[test]
fn unsigned_refused() {
    ensure_keys();
    let dir = temp_dir("unsigned");
    copy_example(&dir);
    let packed = pack_project(&dir, BuildKind::Test).unwrap();
    let case = signed_case("unsigned-policy");
    let mut unsigned = case.clone();
    unsigned.container = fs::read(packed).unwrap();
    assert_eq!(check(&unsigned, BuildKind::Test).unwrap_err(), Error::Sig);
}

#[test]
fn sign_refuses_unlisted_key() {
    ensure_keys();
    let dir = temp_dir("sign-unlisted");
    copy_example(&dir);
    let packed = pack_project(&dir, BuildKind::Test).unwrap();
    let output = Command::new(env!("CARGO_BIN_EXE_segl-test"))
        .args(["sign", packed.to_str().unwrap(), "--key", &"A".repeat(128)])
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(3));
}

#[test]
fn test_build_banner_and_version() {
    let output = Command::new(env!("CARGO_BIN_EXE_segl-test"))
        .args(["version"])
        .output()
        .unwrap();
    let err = String::from_utf8_lossy(&output.stderr);
    let out = String::from_utf8_lossy(&output.stdout);
    assert!(err.contains("TEST BUILD - NOT FOR RELEASE"));
    assert!(out.contains("test"));
}

fn rewrite_policy(case: &mut Case, threshold: u64, revoked: &[Vec<u8>]) {
    let key = listed("test-a");
    let secret = load_secret_key(key.id.as_bytes());
    case.policy = encode_policy(
        "test",
        1,
        &[("k1".into(), public_raw(&case.root))],
        &[("Step_Counter".into(), vec!["k1".into()], threshold)],
        revoked,
    );
    case.policy_sig = sign_detached(&secret, &case.policy);
}

struct Unlisted {
    public: Vec<u8>,
    secret: Vec<u8>,
}

fn make_unlisted_key() -> Unlisted {
    Unlisted {
        public: stored("unlisted.pair"),
        secret: b"unlisted".to_vec(),
    }
}

fn remove_purpose(manifest: &[u8]) -> Vec<u8> {
    let mut needle = Vec::new();
    encode_text(&mut needle, "purpose");
    encode_text(&mut needle, "test");
    let pos = manifest
        .windows(needle.len())
        .position(|w| w == needle)
        .unwrap();
    let mut out = Vec::new();
    out.extend_from_slice(&manifest[..pos]);
    out.extend_from_slice(&manifest[pos + needle.len()..]);
    assert_eq!(out[0], 0xae);
    out[0] = 0xad;
    out
}

fn replace_text(manifest: &[u8], old: &str, new: &str) -> Vec<u8> {
    let mut needle = Vec::new();
    encode_text(&mut needle, old);
    let mut repl = Vec::new();
    encode_text(&mut repl, new);
    let pos = manifest
        .windows(needle.len())
        .position(|w| w == needle)
        .unwrap();
    let mut out = Vec::new();
    out.extend_from_slice(&manifest[..pos]);
    out.extend_from_slice(&repl);
    out.extend_from_slice(&manifest[pos + needle.len()..]);
    out
}

fn swap_first_two_keys(manifest: &[u8]) -> Vec<u8> {
    let mut dec = Decoder::new(manifest);
    let ib_len = {
        let keys = dec.map_start().unwrap();
        keys.len()
    };
    assert!(ib_len >= 2);
    // Re-walk to find the byte ranges of the first two pairs.
    let mut dec = Decoder::new(manifest);
    let _ = dec.map_start().unwrap();
    let start = 1usize;
    let mut pos = start;
    let mut ranges = Vec::new();
    let mut walk = Decoder::new(manifest);
    walk.seek(1).unwrap();
    for _ in 0..2 {
        let pair_start = walk.remaining();
        let _ = pair_start;
        let begin = manifest.len() - walk.remaining();
        let _ = walk.text().unwrap();
        walk.skip_value().unwrap();
        let end = manifest.len() - walk.remaining();
        ranges.push((begin, end));
        pos = end;
    }
    let _ = pos;
    let (a0, a1) = ranges[0];
    let (b0, b1) = ranges[1];
    let mut out = Vec::new();
    out.extend_from_slice(&manifest[..a0]);
    out.extend_from_slice(&manifest[b0..b1]);
    out.extend_from_slice(&manifest[a0..a1]);
    out.extend_from_slice(&manifest[b1..]);
    out
}
