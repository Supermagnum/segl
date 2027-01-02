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
    let manifest = &data[header.manifest_off as usize..(header.manifest_off + header.manifest_len) as usize];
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
