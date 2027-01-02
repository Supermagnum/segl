#![cfg(feature = "test-signing")]

mod common;
use common::*;
use segl_container::pack::pack_project;
use segl_container::policy_encode::encode_policy;
use segl_container::registry::BuildKind;
use std::fs;
use std::path::PathBuf;
use std::process::Command;

fn root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..")
}

#[test]
fn gpg_signs_test_manifest() {
    let gpg = Command::new("gpg").arg("--version").output();
    if gpg.is_err() || !gpg.unwrap().status.success() {
        panic!("gpg is not installed");
    }
    let dir = std::env::temp_dir().join(format!("segl-gpg-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    let home = dir.join("gnupg");
    fs::create_dir_all(&home).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&home, fs::Permissions::from_mode(0o700)).unwrap();
    }

    let project = dir.join("step_counter");
    fs::create_dir_all(&project).unwrap();
    let src = root().join("examples/step_counter");
    for name in ["segl.toml", "step_counter.spec.segl", "step_counter.segl"] {
        fs::copy(src.join(name), project.join(name)).unwrap();
    }
    let packed = pack_project(&project, BuildKind::Test).unwrap();
    let manifest_path = dir.join("manifest.bin");
    let manifest = Command::new(env!("CARGO_BIN_EXE_segl-test"))
        .args(["manifest", packed.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(manifest.status.success());
    assert!(manifest
        .stdout
        .starts_with(b"segl-container-2 ecdsa\0SEGLBOX1"));
    fs::write(&manifest_path, &manifest.stdout).unwrap();

    let secret = root().join("tests/keys/test-a.sec.asc");
    let import = Command::new("gpg")
        .env("GNUPGHOME", &home)
        .args(["--batch", "--yes", "--import", secret.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(
        import.status.success(),
        "gpg import failed: {}",
        String::from_utf8_lossy(&import.stderr)
    );

    let sig_path = dir.join("manifest.bin.sig");
    let sign = Command::new("gpg")
        .env("GNUPGHOME", &home)
        .args([
            "--batch",
            "--yes",
            "--pinentry-mode",
            "loopback",
            "--passphrase",
            "",
            "--detach-sign",
            "--output",
            sig_path.to_str().unwrap(),
            manifest_path.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        sign.status.success(),
        "gpg sign failed: {}",
        String::from_utf8_lossy(&sign.stderr)
    );

    // The fresh OpenPGP part from GnuPG, with the stored XMSS part.
    let (m, p) = parts(&fs::read(&packed).unwrap());
    let mut e = entry("test-a", &m, &p);
    // GnuPG also accepts the stored part that the test signer's path made.
    let kept = dir.join("kept.sig");
    fs::write(&kept, &e.pgp).unwrap();
    let v = Command::new("gpg")
        .env("GNUPGHOME", &home)
        .args(["--batch", "--verify"])
        .arg(&kept)
        .arg(&manifest_path)
        .output()
        .unwrap();
    assert!(v.status.success(), "{}", String::from_utf8_lossy(&v.stderr));
    e.pgp = fs::read(&sig_path).unwrap();
    fs::write(&sig_path, e.encode()).unwrap();

    let attach = Command::new(env!("CARGO_BIN_EXE_segl-test"))
        .args([
            "attach",
            packed.to_str().unwrap(),
            sig_path.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        attach.status.success(),
        "attach failed: {}",
        String::from_utf8_lossy(&attach.stderr)
    );

    let key = test_key("test-a");
    let policy = encode_policy(
        "test",
        1,
        &[("k1".into(), pair("test-a"))],
        &[("Step_Counter".into(), vec!["k1".into()], 1)],
        &[],
    );
    let policy_path = dir.join("policy.cbor");
    fs::write(&policy_path, &policy).unwrap();
    fs::write(dir.join("policy.cbor.sig"), policy_sig("test-a", &policy)).unwrap();

    let verify = Command::new(env!("CARGO_BIN_EXE_segl-test"))
        .args([
            "verify",
            packed.to_str().unwrap(),
            "--policy",
            policy_path.to_str().unwrap(),
            "--root-key",
            root()
                .join("tests/keys")
                .join(&key.public)
                .to_str()
                .unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        verify.status.success(),
        "verify failed: {} {}",
        String::from_utf8_lossy(&verify.stdout),
        String::from_utf8_lossy(&verify.stderr)
    );

    let mut changed = fs::read(&packed).unwrap();
    changed[64] ^= 1;
    fs::write(&packed, changed).unwrap();
    let refused = Command::new(env!("CARGO_BIN_EXE_segl-test"))
        .args([
            "verify",
            packed.to_str().unwrap(),
            "--policy",
            policy_path.to_str().unwrap(),
            "--root-key",
            root()
                .join("tests/keys")
                .join(&key.public)
                .to_str()
                .unwrap(),
        ])
        .output()
        .unwrap();
    assert_eq!(refused.status.code(), Some(3));
    let err = String::from_utf8_lossy(&refused.stderr);
    assert!(err.contains("L-SIG"));

    let _ = Command::new("gpgconf")
        .env("GNUPGHOME", &home)
        .args(["--kill", "all"])
        .status();
    let _ = fs::remove_dir_all(&dir);
}

/// `segl-test sign` hands the work to the separate signer.
#[test]
fn live_signing_through_segl_test() {
    let dir = std::env::temp_dir().join(format!("segl-live-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    let f = dir.join("c.sbx");
    let (m, p) = parts(&stored("base.sbx"));
    fs::write(
        &f,
        segl_container::container::assemble(&m, &[], &p).unwrap(),
    )
    .unwrap();
    let id = test_key("test-b").key_id;
    let run = |a: &[&str]| {
        Command::new(env!("CARGO_BIN_EXE_segl-test"))
            .args(a)
            .output()
            .unwrap()
    };
    let c = f.to_str().unwrap();
    let none = dir.join("none");
    assert_eq!(
        run(&["sign", c, "--key", &id, "--state", none.to_str().unwrap()])
            .status
            .code(),
        Some(3)
    );
    let st = state_dir();
    let o = run(&["sign", c, "--key", &id, "--state", st.to_str().unwrap()]);
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    assert!(run(&["attach", c, &format!("{c}.sig")]).status.success());
    let policy = encode_policy(
        "test",
        1,
        &[("b".into(), pair("test-b"))],
        &[("Step_Counter".into(), vec!["b".into()], 1)],
        &[],
    );
    let r = segl_container::verify::verify(segl_container::verify::VerifyInput {
        container: &fs::read(&f).unwrap(),
        policy: &policy,
        policy_sig: &policy_sig("test-a", &policy),
        root_key: &key_file("test-a.pair"),
        target: None,
        kind: BuildKind::Test,
        registry: &segl_container::Registry::embedded().unwrap(),
    });
    assert!(r.is_ok(), "{r:?}");
    let _ = fs::remove_dir_all(&dir);
    let _ = fs::remove_dir_all(&st);
}
