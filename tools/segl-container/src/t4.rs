#![cfg(all(test, feature = "test-signing"))]

use crate::container::{encode_signatures, parse_header, write_header};
use crate::keys::parse_test_keys;
use crate::openpgp::{load_public_key, load_secret_key, sign_detached};
use crate::pack::pack_project;
use crate::policy_encode::encode_policy;
use crate::registry::{BuildKind, Registry};
use crate::verify::{verify, VerifyInput};
use crate::Error;
use std::fs;
use std::path::PathBuf;

fn root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..")
}

#[test]
fn t4_release_rules_with_made_up_registry() {
    let dir = std::env::temp_dir().join(format!("segl-t4-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    let src = root().join("examples/step_counter");
    for name in ["segl.toml", "step_counter.spec.segl", "step_counter.segl"] {
        fs::copy(src.join(name), dir.join(name)).unwrap();
    }
    let packed = pack_project(&dir, BuildKind::Test).unwrap();
    let list = parse_test_keys(&fs::read_to_string(root().join("tests/keys/test-keys.toml")).unwrap()).unwrap();
    let key = list.iter().find(|k| k.id == "test-a").unwrap();
    let secret = load_secret_key(&fs::read(root().join("tests/keys").join(&key.secret)).unwrap()).unwrap();
    let data = fs::read(&packed).unwrap();
    let header = parse_header(&data).unwrap();
    let manifest = data[header.manifest_off as usize..(header.manifest_off + header.manifest_len) as usize].to_vec();
    let sig = sign_detached(&secret, &manifest).unwrap();
    let encoded = encode_signatures(&[sig]);
    let payload = &data[header.payload_off as usize..];
    let new_header = write_header(manifest.len() as u64, encoded.len() as u64, payload.len() as u64).unwrap();
    let payload_off = crate::container::align4096(64 + manifest.len() as u64 + encoded.len() as u64).unwrap();
    let mut container = new_header;
    container.extend_from_slice(&manifest);
    container.extend_from_slice(&encoded);
    container.resize(payload_off as usize, 0);
    container.extend_from_slice(payload);

    let pub_bytes = fs::read(root().join("tests/keys").join(&key.public)).unwrap();
    let parsed = load_public_key(&pub_bytes).unwrap();
    let mut raw = Vec::new();
    pgp::ser::Serialize::to_writer(&parsed, &mut raw).unwrap();
    let policy = encode_policy(
        "release",
        1,
        "classical",
        &[("k1".into(), raw)],
        &[("Step_Counter".into(), vec!["k1".into()], 1)],
        &[],
    );
    let policy_sig = sign_detached(&secret, &policy).unwrap();
    let registry = Registry::parse(
        "[[algorithm]]\nid = \"Ed25519\"\nstatus = \"active\"\n[[algorithm]]\nid = \"SHA-256\"\nstatus = \"active\"\n[[algorithm]]\nid = \"SHA-512\"\nstatus = \"active\"\n",
    )
    .unwrap();
    let err = verify(VerifyInput {
        container: &container,
        policy: &policy,
        policy_sig: &policy_sig,
        root_key: &pub_bytes,
        target: None,
        kind: BuildKind::Release,
        registry: &registry,
    })
    .unwrap_err();
    assert_eq!(err, Error::Purpose);
    let _ = fs::remove_dir_all(&dir);
}
