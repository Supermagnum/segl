#![cfg(all(test, feature = "test-signing"))]

use crate::container::*;
use crate::format::*;
use crate::helper::{built_path, Helper, HelperError};
use crate::policy_encode::encode_policy;
use crate::registry::{BuildKind, Registry};
use crate::verify::{verify, VerifyInput, ALGORITHMS};
use crate::Error;
use std::fs;
use std::path::PathBuf;
use std::time::Duration;

fn repo() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..")
}
fn stored(n: &str) -> Vec<u8> {
    fs::read(repo().join("tests/containers").join(n)).unwrap()
}
fn pair(n: &str) -> Pair {
    Pair::from_file(&fs::read(repo().join("tests/keys").join(n)).unwrap()).unwrap()
}
fn tmp(n: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("segl-t4-{n}-{}", std::process::id()));
    let _ = fs::remove_dir_all(&d);
    fs::create_dir_all(&d).unwrap();
    d
}
fn made_up(status: &str) -> Registry {
    let t: String = ALGORITHMS
        .iter()
        .map(|(i, m)| {
            format!("[[algorithm]]\nid = \"{i}\"\nstatus = \"{status}\"\ncipher_set = \"{m}\"\n")
        })
        .collect();
    Registry::parse(&t).unwrap()
}

#[test]
fn t4_release_rules_with_made_up_registry() {
    let a = pair("test-a.pair");
    let policy = encode_policy(
        "release",
        1,
        &[("k1".into(), a.clone())],
        &[("Step_Counter".into(), vec!["k1".into()], 1)],
        &[],
    );
    let c = stored("base.sbx");
    let root = a.to_file();
    let run = |r: &Registry| {
        verify(VerifyInput {
            container: &c,
            policy: &policy,
            policy_sig: &fs::read(repo().join("tests/containers/release-policy.sig")).unwrap(),
            root_key: &root,
            target: None,
            kind: BuildKind::Release,
            registry: r,
        })
    };
    assert_eq!(run(&made_up("active")), Err(Error::Purpose));
    assert_eq!(run(&made_up("proposed")), Err(Error::Sig));
}

// The helper.

fn script(body: &str) -> Vec<u8> {
    format!("#!/bin/sh\n{body}\n").into_bytes()
}
fn ask(h: &Helper) -> Result<bool, HelperError> {
    let c = stored("base.sbx");
    let hd = parse_header(&c).unwrap();
    let e = parse_signatures(&c, &hd).unwrap().remove(0);
    let msg = signed_bytes(CONTAINER_XMSS, &c[..hd.sigs_off as usize]);
    h.xmss(&pair("test-a.pair").xmss, &msg, &e.xmss)
}
fn stand_in(body: &str, secs: u64, sandbox: bool) -> Helper {
    use std::os::unix::fs::PermissionsExt;
    use std::sync::atomic::{AtomicUsize, Ordering};
    static N: AtomicUsize = AtomicUsize::new(0);
    let d = tmp(&format!("s{}", N.fetch_add(1, Ordering::SeqCst)));
    let f = d.join("fake");
    fs::write(&f, script(body)).unwrap();
    fs::set_permissions(&f, fs::Permissions::from_mode(0o700)).unwrap();
    Helper::stand_in(&f, Duration::from_secs(secs), sandbox)
}
fn fake(body: &str) -> Helper {
    stand_in(body, 2, false)
}

#[test]
fn ch1_helper_crashes() {
    assert!(ask(&fake("kill -SEGV $$")).is_err());
    assert!(ask(&fake(
        "printf SEGLRDY1; cat >/dev/null; printf SEGLGOOD; exit 1"
    ))
    .is_err());
}
#[test]
fn ch2_helper_hangs() {
    assert_eq!(ask(&fake("exec sleep 30")), Err(HelperError::Timeout));
    assert_eq!(
        ask(&fake("printf SEGLRDY1; exec sleep 30")),
        Err(HelperError::Timeout)
    );
}
#[test]
fn ch3_helper_returns_too_much() {
    assert!(ask(&fake("printf SEGLRDY1; cat >/dev/null; printf SEGLGOODX")).is_err());
    assert!(ask(&fake("printf SEGLRDY1; exec cat /dev/zero")).is_err());
}
#[test]
fn ch4_helper_wrong_answer() {
    for a in ["", "SEGLGOO", "yes", "SEGLGOODSEGLGOOD"] {
        assert!(ask(&fake(&format!(
            "printf SEGLRDY1; cat >/dev/null; printf '{a}'"
        )))
        .is_err());
    }
    assert_eq!(
        ask(&fake("printf SEGLRDY1; cat >/dev/null; printf 'SEGLBAD!'")),
        Ok(false)
    );
    // The control case shows that the refusals above come from the fault.
    assert_eq!(
        ask(&fake("printf SEGLRDY1; cat >/dev/null; printf SEGLGOOD")),
        Ok(true)
    );
}
#[test]
fn ch5_helper_missing_or_replaced() {
    let d = tmp("ch5");
    let f = d.join("segl-crypto-helper");
    assert_eq!(Helper::open(&f).err(), Some(HelperError::Missing));
    let mut real = fs::read(built_path("segl-crypto-helper")).unwrap();
    // CH-7: no dynamic loader, so the digest covers the libraries.
    let off = u64::from_le_bytes(real[32..40].try_into().unwrap()) as usize;
    let n = u16::from_le_bytes([real[56], real[57]]) as usize;
    assert!(real[off..off + n * 56]
        .chunks(56)
        .all(|h| h[..4] != [3, 0, 0, 0]));
    fs::write(&f, &real).unwrap();
    assert_eq!(ask(&Helper::open(&f).unwrap()), Ok(true));
    let last = real.len() - 1;
    real[last] ^= 1;
    fs::write(&f, &real).unwrap();
    assert_eq!(Helper::open(&f).err(), Some(HelperError::Replaced));
    fs::write(
        &f,
        script("printf SEGLRDY1; cat >/dev/null; printf SEGLGOOD"),
    )
    .unwrap();
    assert_eq!(Helper::open(&f).err(), Some(HelperError::Replaced));
    let _ = fs::remove_dir_all(d);
}
#[test]
fn ch6_helper_without_sandbox() {
    let h = stand_in("printf SEGLRDY1; cat >/dev/null; printf SEGLGOOD", 5, true);
    assert_eq!(ask(&h), Err(HelperError::NoSandbox));
}
