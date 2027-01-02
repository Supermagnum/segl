use segl_container::container::parse_header;
use segl_container::pack::pack_project;
use segl_container::registry::BuildKind;
use std::fs;
use std::path::PathBuf;
use std::process::Command;

#[test]
fn t11_release_has_no_sign() {
    let output = Command::new(env!("CARGO_BIN_EXE_segl"))
        .args(["sign", "--key", "00"])
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(2));
    let err = String::from_utf8_lossy(&output.stderr);
    assert!(err.contains("unknown command"));
}

#[test]
fn release_pack_writes_release_purpose() {
    let dir = std::env::temp_dir().join(format!("segl-release-pack-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    let src = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../examples/step_counter");
    for name in ["segl.toml", "step_counter.spec.segl", "step_counter.segl"] {
        fs::copy(src.join(name), dir.join(name)).unwrap();
    }
    let packed = pack_project(&dir, BuildKind::Release).unwrap();
    let data = fs::read(packed).unwrap();
    let header = parse_header(&data).unwrap();
    let manifest =
        &data[header.manifest_off as usize..(header.manifest_off + header.manifest_len) as usize];
    let parsed = segl_container::manifest::parse_manifest(manifest, BuildKind::Release).unwrap();
    assert_eq!(parsed.purpose, "release");
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn release_has_verify_source() {
    let output = Command::new(env!("CARGO_BIN_EXE_segl"))
        .args(["verify-source"])
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(2));
    let err = String::from_utf8_lossy(&output.stderr);
    assert!(err.contains("folder"));
}

#[test]
fn release_version_has_no_test_mark() {
    let output = Command::new(env!("CARGO_BIN_EXE_segl"))
        .args(["version"])
        .output()
        .unwrap();
    let out = String::from_utf8_lossy(&output.stdout);
    let err = String::from_utf8_lossy(&output.stderr);
    assert!(out.contains("segl "));
    assert!(!out.contains("test"));
    assert!(!err.contains("TEST BUILD"));
}

#[test]
fn run10_release_has_no_run() {
    let output = Command::new(env!("CARGO_BIN_EXE_segl"))
        .args(["run", "x.sbx", "--policy", "p", "--root-key", "k"])
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&output.stderr).contains("unknown command"));
}

const REGISTRY: &str = include_str!("../../../crypto/registry.toml");

fn registry_entry(id: &str) -> &'static str {
    let key = format!("id = \"{id}\"\n");
    REGISTRY
        .split("[[algorithm]]")
        .find(|entry| entry.contains(&key))
        .unwrap_or_else(|| panic!("{id} is missing from the registry"))
}

#[test]
fn k3_cipher_set_is_proposed_and_reviews_are_not_opened() {
    use segl_container::registry::{AlgStatus, Registry};
    let registry = Registry::embedded().unwrap();
    for id in [
        "BrainpoolP512r1",
        "ECDSA-BrainpoolP512r1",
        "FrodoKEM-1344-SHAKE",
        "XMSS-SHAKE256_16_256",
        "CatKDF-HKDF-SHA3-512",
        "ChaCha20-Poly1305",
        "SHA3-512",
        "SHAKE128",
        "SHAKE256",
        "HMAC-SHA3-512",
        "HKDF-SHA3-512",
        "Argon2id",
        "Camellia-256",
        "Camellia-256-XTS",
    ] {
        assert_eq!(registry.status(id), Some(&AlgStatus::Proposed), "{id}");
        let entry = registry_entry(id);
        assert!(entry.contains("cipher_set = \"member\""), "{id}");
        assert_eq!(
            entry.matches("[[algorithm.review]]").count(),
            entry.matches("opened = false").count(),
            "{id}"
        );
    }
}

#[test]
fn k4_old_algorithms_are_only_for_existing_tests() {
    use segl_container::registry::{AlgStatus, Registry};
    let registry = Registry::embedded().unwrap();
    for id in [
        "Ed25519",
        "X25519",
        "ML-KEM-768",
        "ML-DSA-65",
        "AES-256-GCM",
        "SHA-256",
    ] {
        assert_eq!(registry.status(id), Some(&AlgStatus::Proposed), "{id}");
        assert!(
            registry_entry(id).contains("cipher_set = \"only for existing tests\""),
            "{id}"
        );
    }
    let mark = "cipher_set = \"only for existing tests\"\n";
    for text in [
        format!("[[algorithm]]\nid = \"Ed25519\"\nstatus = \"active\"\n{mark}"),
        format!("[[algorithm]]\nid = \"Ed25519\"\n{mark}status = \"active\"\n"),
        "[[algorithm]]\nid = \"Ed25519\"\nstatus = \"proposed\"\ncipher_set = \"other\"\n"
            .to_string(),
    ] {
        assert!(Registry::parse(&text).is_err(), "{text}");
    }
}

#[test]
fn k5_answers_of_0_13_are_in_the_registry() {
    let xmss = registry_entry("XMSS-SHAKE256_16_256");
    assert!(xmss.contains("14888-4:2024") && xmss.contains("TR-02102-1"));
    assert!(registry_entry("XMSS-SHAKE_16_512").contains("cipher_set = \"outside\""));
    assert!(registry_entry("AES-OpenPGP").contains("cipher_set = \"openpgp-only\""));
    assert!(registry_entry("Camellia-256-XTS").contains("cryptographer"));
}

#[test]
fn release_refuses_format_2_signatures_and_format_1() {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../tests");
    let read = |n: &str| fs::read(root.join(n)).unwrap();
    let registry = segl_container::Registry::embedded().unwrap();
    let run = |c: &[u8]| {
        segl_container::verify::verify(segl_container::verify::VerifyInput {
            container: c,
            policy: &read("keys/test-policy.cbor"),
            policy_sig: &read("keys/test-policy.cbor.sig"),
            root_key: &read("keys/test-a.pair"),
            target: None,
            kind: BuildKind::Release,
            registry: &registry,
        })
    };
    assert_eq!(
        run(&read("containers/base.sbx")),
        Err(segl_container::Error::Sig)
    );
    assert_eq!(
        run(&read("containers/format1.sbx")),
        Err(segl_container::Error::OldFormat)
    );
}

#[test]
fn sha3_512_known_answer_and_nesting_limit() {
    // FIPS 202 example for the message "abc".
    assert_eq!(
        segl_container::armor::hex_upper(&segl_container::sha3_512(b"abc")),
        "B751850B1A57168A5693CD924B6B096E08F621827444F70D884F5D0240D2712E10E116E9192AF3C91A7EC57647E3934057340B4CF408D5A56592F8274EEC53F0",
    );
    let mut deep = vec![0xa1, 0x61, b'a'];
    deep.extend(vec![0x81; 100_000]);
    deep.push(0);
    assert!(segl_container::cbor::Decoder::new(&deep)
        .map_start()
        .is_err());
}
