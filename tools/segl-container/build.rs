//! Builds the helper and the test signer for a test build and records their
//! SHA3-512 digests (`J34`). A release build does nothing here.

use sha3::{Digest, Sha3_512};
use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

fn build(krate: &str, name: &str, target: &Path, out: &Path, fixed: bool) -> [u8; 64] {
    let dir = Path::new(&env::var("CARGO_MANIFEST_DIR").unwrap())
        .join("..")
        .join(krate);
    for f in ["Cargo.toml", "Cargo.lock", "src"] {
        println!("cargo:rerun-if-changed={}", dir.join(f).display());
    }
    let mut c = Command::new(env::var("CARGO").unwrap());
    for (k, _) in env::vars_os() {
        let k = k.to_string_lossy().into_owned();
        if (k.starts_with("CARGO_") && k != "CARGO_HOME")
            || k == "RUSTFLAGS"
            || k == "RUSTC_WORKSPACE_WRAPPER"
        {
            c.env_remove(k);
        }
    }
    let mut made = target.join("release");
    if fixed {
        // Link every library in, so that the digest covers all code (`J34`).
        let cc = env::var("CXX").unwrap_or_else(|_| "c++".into());
        let found = Command::new(cc)
            .arg("-print-file-name=libstdc++.a")
            .output()
            .expect("cannot start the C++ compiler");
        let lib = PathBuf::from(String::from_utf8_lossy(&found.stdout).trim());
        assert!(
            lib.is_absolute() && lib.is_file(),
            "static libstdc++ is missing"
        );
        let only = target.join("static-libs");
        fs::create_dir_all(&only).unwrap();
        let copy = only.join("libstdc++.a");
        if fs::read(&copy).ok() != Some(fs::read(&lib).unwrap()) {
            fs::copy(&lib, &copy).unwrap();
        }
        c.env_remove("CARGO_ENCODED_RUSTFLAGS")
            .env(
                "CARGO_ENCODED_RUSTFLAGS",
                [
                    "-Ctarget-feature=+crt-static",
                    &format!("-Lnative={}", only.display()),
                    "-Clink-arg=-static-pie",
                ]
                .join("\x1f"),
            )
            .args(["build", "--target", "x86_64-unknown-linux-gnu"]);
        made = target.join("x86_64-unknown-linux-gnu/release");
    } else {
        c.arg("build");
    }
    // Always build the pinned Botan source.
    let st = c
        .env_remove("BOTAN_SRC_DIR")
        .env_remove("BOTAN_SRC_TARBALL")
        .current_dir(&dir)
        .args(["--release", "--locked", "--bin", name, "--target-dir"])
        .arg(target)
        .status()
        .expect("cannot start cargo");
    assert!(st.success(), "building {name} failed");
    let bytes = fs::read(made.join(name)).unwrap();
    assert!(
        !fixed || is_static(&bytes),
        "{name} is not statically linked"
    );
    let tmp = out.join(format!("{name}.{}", std::process::id()));
    fs::write(&tmp, &bytes).unwrap();
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(&tmp, fs::Permissions::from_mode(0o755)).unwrap();
    fs::rename(&tmp, out.join(name)).unwrap();
    let mut d = [0u8; 64];
    d.copy_from_slice(&Sha3_512::digest(&bytes));
    d
}

/// Whether the ELF file names no dynamic loader.
fn is_static(b: &[u8]) -> bool {
    let off = u64::from_le_bytes(b[32..40].try_into().unwrap()) as usize;
    let n = u16::from_le_bytes([b[56], b[57]]) as usize;
    b[off..off + n * 56]
        .chunks(56)
        .all(|h| h[..4] != [3, 0, 0, 0])
}

fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    if env::var_os("CARGO_FEATURE_TEST_SIGNING").is_none() {
        return;
    }
    for f in [
        "../helper_protocol.rs",
        "../pair_format.rs",
        "../segl-loader/src",
        "../segl-loader/Cargo.toml",
        "../../tests/keys/test-keys.toml",
    ] {
        println!("cargo:rerun-if-changed={f}");
    }
    let out = PathBuf::from(env::var("OUT_DIR").unwrap());
    // OUT_DIR lies below <target>/<profile>/build/.
    let profile = out
        .ancestors()
        .find(|p| p.file_name().is_some_and(|n| n == "build"))
        .unwrap()
        .parent()
        .unwrap();
    let target = profile.parent().unwrap().join("segl-helpers");
    let h = build(
        "segl-crypto-helper",
        "segl-crypto-helper",
        &target,
        profile,
        true,
    );
    let c = build(
        "segl-crypto-helper",
        "segl-crypto-broker",
        &target,
        profile,
        true,
    );
    let s = build(
        "segl-test-signer",
        "segl-test-signer",
        &target,
        profile,
        false,
    );
    fs::write(
        out.join("pinned.rs"),
        format!("const HELPER_DIGEST: [u8; 64] = {h:?};\nconst SIGNER_DIGEST: [u8; 64] = {s:?};\nconst BROKER_DIGEST: [u8; 64] = {c:?};\nconst BUILT_IN: &str = {:?};\n", profile.to_str().unwrap()),
    )
    .unwrap();
}
