#![cfg(feature = "test-signing")]

use segl_container::keys::parse_test_keys;
use segl_container::openpgp::{load_secret_key, sign_detached};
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
    let _ = Command::new(env!("CARGO_BIN_EXE_segl-test"))
        .args(["keys", "create"])
        .status()
        .unwrap();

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

    let attach = Command::new(env!("CARGO_BIN_EXE_segl-test"))
        .args(["attach", packed.to_str().unwrap(), sig_path.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(
        attach.status.success(),
        "attach failed: {}",
        String::from_utf8_lossy(&attach.stderr)
    );

    let list = parse_test_keys(&fs::read_to_string(root().join("tests/keys/test-keys.toml")).unwrap()).unwrap();
    let key = list.iter().find(|k| k.id == "test-a").unwrap();
    let pub_bytes = fs::read(root().join("tests/keys").join(&key.public)).unwrap();
    let secret_key = load_secret_key(&fs::read(root().join("tests/keys").join(&key.secret)).unwrap()).unwrap();
    let mut raw = Vec::new();
    let parsed = segl_container::openpgp::load_public_key(&pub_bytes).unwrap();
    pgp::ser::Serialize::to_writer(&parsed, &mut raw).unwrap();
    let policy = encode_policy(
        "test",
        1,
        "classical",
        &[("k1".into(), raw)],
        &[("Step_Counter".into(), vec!["k1".into()], 1)],
        &[],
    );
    let policy_path = dir.join("policy.cbor");
    fs::write(&policy_path, &policy).unwrap();
    fs::write(dir.join("policy.cbor.sig"), sign_detached(&secret_key, &policy).unwrap()).unwrap();

    let verify = Command::new(env!("CARGO_BIN_EXE_segl-test"))
        .args([
            "verify",
            packed.to_str().unwrap(),
            "--policy",
            policy_path.to_str().unwrap(),
            "--root-key",
            root().join("tests/keys").join(&key.public).to_str().unwrap(),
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
            root().join("tests/keys").join(&key.public).to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert_eq!(refused.status.code(), Some(3));
    let err = String::from_utf8_lossy(&refused.stderr);
    assert!(err.contains("L-SIG"));

    let _ = fs::remove_dir_all(&dir);
}
