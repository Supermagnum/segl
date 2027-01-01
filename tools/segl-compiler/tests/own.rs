use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..")
}

fn collect_segl(dir: &Path, out: &mut Vec<PathBuf>) {
    for entry in fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            collect_segl(&path, out);
        } else if path.extension().and_then(|s| s.to_str()) == Some("segl") {
            out.push(path);
        }
    }
}

fn header_error(path: &Path) -> Option<(String, u32, u32)> {
    let text = fs::read_to_string(path).unwrap();
    for line in text.lines() {
        if let Some(rest) = line.strip_prefix("-- error: ") {
            let mut parts = rest.split(" at ");
            let code = parts.next().unwrap().to_string();
            let pos = parts.next().unwrap();
            let mut lc = pos.split(':');
            let l: u32 = lc.next().unwrap().parse().unwrap();
            let c: u32 = lc.next().unwrap().parse().unwrap();
            return Some((code, l, c));
        }
    }
    None
}

fn header_expect(path: &Path) -> Option<String> {
    let text = fs::read_to_string(path).unwrap();
    for line in text.lines() {
        if let Some(rest) = line.strip_prefix("-- expect: ") {
            return Some(rest.trim().to_string());
        }
    }
    None
}

fn own_code(code: &str) -> bool {
    matches!(code, "E0301" | "E0302" | "E0303")
}

#[test]
fn compile_fail_ownership_reports_spec_error() {
    let mut files = Vec::new();
    collect_segl(&repo_root().join("tests/compile-fail"), &mut files);
    files.sort();
    let mut n = 0;
    for path in files {
        let Some((code, line, col)) = header_error(&path) else {
            continue;
        };
        if !own_code(&code) {
            continue;
        }
        n += 1;
        let bin = env!("CARGO_BIN_EXE_seglc");
        let out = Command::new(bin)
            .args(["check", path.to_str().unwrap()])
            .output()
            .unwrap();
        let err = String::from_utf8_lossy(&out.stderr);
        assert_eq!(out.status.code(), Some(1), "{}: {err}", path.display());
        assert!(err.contains(&code), "{}: {err}", path.display());
        let pos = format!("{line}:{col}");
        assert!(
            err.contains(&pos),
            "{} expected {pos}: {err}",
            path.display()
        );
    }
    assert!(n >= 8, "expected ownership compile-fail tests");
}

#[test]
fn compile_pass_ownership_is_accepted() {
    let files = [
        "tests/compile-pass/M12-1.segl",
        "tests/compile-pass/M24-1.segl",
        "tests/compile-pass/M28-2.segl",
        "tests/compile-pass/M31-1.segl",
    ];
    let bin = env!("CARGO_BIN_EXE_seglc");
    for rel in files {
        let path = repo_root().join(rel);
        assert_eq!(header_expect(&path).as_deref(), Some("compile-pass"));
        let out = Command::new(bin)
            .args(["check", path.to_str().unwrap()])
            .output()
            .unwrap();
        let err = String::from_utf8_lossy(&out.stderr);
        assert!(
            !err.contains("E0301") && !err.contains("E0302") && !err.contains("E0303"),
            "{}: {err}",
            path.display()
        );
        assert_eq!(
            out.status.code(),
            Some(0),
            "{} should pass ownership: {err}",
            path.display()
        );
    }
}

#[test]
fn ownership_check_is_identical_twice() {
    let path = repo_root().join("tests/compile-fail/M1-1.segl");
    let bin = env!("CARGO_BIN_EXE_seglc");
    let out1 = Command::new(bin)
        .args(["check", path.to_str().unwrap()])
        .output()
        .unwrap();
    let out2 = Command::new(bin)
        .args(["check", path.to_str().unwrap()])
        .output()
        .unwrap();
    assert_eq!(out1.stderr, out2.stderr);
}
