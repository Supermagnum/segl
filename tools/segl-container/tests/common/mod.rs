//! Stored test signatures. One XMSS signature takes several seconds, so the
//! tests reuse signatures kept in `tests/containers/signatures/`.
//! A signature that is missing there is made anew in a private state folder.
#![allow(dead_code)]

use segl_container::container::{assemble, parse_header, signed_body};
use segl_container::format::*;
use segl_container::keys::{parse_test_keys, TestKey};
use std::collections::HashMap;
use std::fs;
use std::io::Write;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::sync::{Mutex, OnceLock};

pub fn repo() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..")
}
pub fn stored(n: &str) -> Vec<u8> {
    fs::read(repo().join("tests/containers").join(n)).unwrap()
}
pub fn key_file(n: &str) -> Vec<u8> {
    fs::read(repo().join("tests/keys").join(n)).unwrap()
}
pub fn test_key(id: &str) -> TestKey {
    let t = String::from_utf8(key_file("test-keys.toml")).unwrap();
    parse_test_keys(&t)
        .unwrap()
        .into_iter()
        .find(|k| k.id == id)
        .unwrap()
}
pub fn pair(id: &str) -> Pair {
    let b = if id == "unlisted" {
        stored("unlisted.pair")
    } else {
        key_file(&format!("{id}.pair"))
    };
    Pair::from_file(&b).unwrap()
}

pub fn signer() -> PathBuf {
    segl_container::helper::built_path("segl-test-signer")
}

/// A private XMSS state folder for this test process.
pub fn state_dir() -> PathBuf {
    static D: OnceLock<PathBuf> = OnceLock::new();
    D.get_or_init(|| {
        let d = std::env::temp_dir().join(format!("segl-fixture-state-{}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        for k in ["test-a", "test-b"] {
            let o = Command::new(signer())
                .args(["init", &test_key(k).key_id, "--state"])
                .arg(&d)
                .output()
                .unwrap();
            assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
        }
        d
    })
    .clone()
}

/// Signs with the separate test signer.
pub fn live(id: &str, what: &str, body: &[u8]) -> Entry {
    static ONE: Mutex<()> = Mutex::new(());
    let _g = ONE.lock().unwrap_or_else(|e| e.into_inner());
    let mut c = Command::new(signer())
        .args(["sign", &test_key(id).key_id, what, "0", "--state"])
        .arg(state_dir())
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    c.stdin.take().unwrap().write_all(body).unwrap();
    let o = c.wait_with_output().unwrap();
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    Entry::from_file(&o.stdout).unwrap()
}

/// The stored signature of `id` over these two purpose texts and `body`.
pub fn entry_with(id: &str, ecdsa: &str, xmss: &str, body: &[u8]) -> Entry {
    // "test-a#2" asks for a second, different signature by the same key.
    let (id, nth) = id.split_once('#').unwrap_or((id, ""));
    let p = pair(id);
    let name = upper(
        &sha3_512(&[
            nth.as_bytes(),
            &p.id,
            ecdsa.as_bytes(),
            &[0],
            xmss.as_bytes(),
            &[0],
            body,
        ])[..16],
    );
    if let Ok(b) = fs::read(repo().join("tests/containers/signatures").join(&name)) {
        return Entry::from_file(&b).unwrap();
    }
    let what = match (ecdsa, xmss) {
        (CONTAINER_ECDSA, CONTAINER_XMSS) => "container",
        (POLICY_ECDSA, POLICY_XMSS) => "policy",
        _ => panic!("stored signature {name} is missing"),
    };
    assert!(id != "unlisted", "stored signature {name} is missing");
    static MADE: OnceLock<Mutex<HashMap<String, Entry>>> = OnceLock::new();
    let mut made = MADE
        .get_or_init(Default::default)
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    made.entry(name)
        .or_insert_with(|| live(id, what, body))
        .clone()
}

pub fn entry(id: &str, manifest: &[u8], payload: &[u8]) -> Entry {
    entry_with(
        id,
        CONTAINER_ECDSA,
        CONTAINER_XMSS,
        &signed_body(manifest, payload.len() as u64).unwrap(),
    )
}
pub fn signed(id: &str, manifest: &[u8], payload: &[u8]) -> Vec<u8> {
    assemble(manifest, &[entry(id, manifest, payload)], payload).unwrap()
}
pub fn policy_sig(id: &str, policy: &[u8]) -> Vec<u8> {
    entry_with(id, POLICY_ECDSA, POLICY_XMSS, policy).encode()
}
pub fn parts(c: &[u8]) -> (Vec<u8>, Vec<u8>) {
    let h = parse_header(c).unwrap();
    (
        c[64..h.sigs_off as usize].to_vec(),
        c[h.payload_off as usize..].to_vec(),
    )
}
pub fn registry(changed: &str, status: &str) -> segl_container::Registry {
    let mut t = String::new();
    for (id, set) in segl_container::verify::ALGORITHMS {
        let s = if id == changed { status } else { "proposed" };
        t += &format!("[[algorithm]]\nid = \"{id}\"\nstatus = \"{s}\"\ncipher_set = \"{set}\"\n");
    }
    segl_container::Registry::parse(&t).unwrap()
}
