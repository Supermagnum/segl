//! Builds the helper and the test signer for a test build and records their
//! SHA3-512 digests (`J34`). A release build does nothing here.

use sha3::{Digest, Sha3_512};
use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

fn build(name: &str, target: &Path, out: &Path) -> [u8; 64] {
    let dir = Path::new(&env::var("CARGO_MANIFEST_DIR").unwrap()).join("..").join(name);
    for f in ["Cargo.toml", "Cargo.lock", "src"] {
        println!("cargo:rerun-if-changed={}", dir.join(f).display());
    }
    let mut c = Command::new(env::var("CARGO").unwrap());
    for (k, _) in env::vars_os() {
        let k = k.to_string_lossy().into_owned();
        if (k.starts_with("CARGO_") && k != "CARGO_HOME") || k == "RUSTFLAGS" || k == "RUSTC_WORKSPACE_WRAPPER" {
            c.env_remove(k);
        }
    }
    // Always build the pinned Botan source.
    let st = c
        .env_remove("BOTAN_SRC_DIR")
        .env_remove("BOTAN_SRC_TARBALL")
        .current_dir(&dir)
        .args(["build", "--release", "--locked", "--bin", name, "--target-dir"])
        .arg(target)
        .status()
        .expect("cannot start cargo");
    assert!(st.success(), "building {name} failed");
    let bytes = fs::read(target.join("release").join(name)).unwrap();
    let tmp = out.join(format!("{name}.{}", std::process::id()));
    fs::write(&tmp, &bytes).unwrap();
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(&tmp, fs::Permissions::from_mode(0o755)).unwrap();
    fs::rename(&tmp, out.join(name)).unwrap();
    let mut d = [0u8; 64];
    d.copy_from_slice(&Sha3_512::digest(&bytes));
    d
}

fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    if env::var_os("CARGO_FEATURE_TEST_SIGNING").is_none() {
        return;
    }
    for f in ["../helper_protocol.rs", "../pair_format.rs", "../segl-loader/src", "../segl-loader/Cargo.toml", "../../tests/keys/test-keys.toml"] {
        println!("cargo:rerun-if-changed={f}");
    }
    let out = PathBuf::from(env::var("OUT_DIR").unwrap());
    // OUT_DIR lies below <target>/<profile>/build/.
    let profile = out.ancestors().find(|p| p.file_name().is_some_and(|n| n == "build")).unwrap().parent().unwrap();
    let target = profile.parent().unwrap().join("segl-helpers");
    let h = build("segl-crypto-helper", &target, profile);
    let s = build("segl-test-signer", &target, profile);
    fs::write(
        out.join("pinned.rs"),
        format!("const HELPER_DIGEST: [u8; 64] = {h:?};\nconst SIGNER_DIGEST: [u8; 64] = {s:?};\nconst BUILT_IN: &str = {:?};\n", profile.to_str().unwrap()),
    )
    .unwrap();
}
