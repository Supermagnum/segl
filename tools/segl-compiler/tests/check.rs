use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use segl_compiler::check_path;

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

fn header_expect(path: &Path) -> Option<String> {
    let text = fs::read_to_string(path).unwrap();
    for line in text.lines() {
        if let Some(rest) = line.strip_prefix("-- expect: ") {
            return Some(rest.trim().to_string());
        }
    }
    None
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

fn stage2_code(code: &str) -> bool {
    matches!(
        code,
        "E0101"
            | "E0102"
            | "E0201"
            | "E0202"
            | "E0203"
            | "E0204"
            | "E0205"
            | "E0206"
            | "E0207"
            | "E0208"
            | "E0402"
    )
}

#[test]
fn compile_fail_stage2_reports_spec_error() {
    let mut files = Vec::new();
    collect_segl(&repo_root().join("tests/compile-fail"), &mut files);
    files.sort();
    let mut n = 0;
    for path in files {
        let Some((code, line, col)) = header_error(&path) else {
            continue;
        };
        if !stage2_code(&code) {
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
        let needle = format!("{code}");
        assert!(err.contains(&needle), "{}: {err}", path.display());
        let pos = format!("{line}:{col}");
        assert!(
            err.contains(&pos),
            "{} expected {pos}: {err}",
            path.display()
        );
    }
    assert!(n >= 10, "expected stage 2 compile-fail tests");
}

#[test]
fn compile_pass_stage2_typechecks() {
    let mut files = Vec::new();
    collect_segl(&repo_root().join("tests/compile-pass"), &mut files);
    files.sort();
    for path in files {
        if header_expect(&path).as_deref() != Some("compile-pass") {
            continue;
        }
        // Ownership compile-pass files are accepted by the type checker.
        check_path(&path).unwrap_or_else(|errs| {
            panic!("{} failed type check: {errs:?}", path.display());
        });
    }
}

#[test]
fn step_counter_typechecks() {
    let path = repo_root().join("examples/step_counter/step_counter.segl");
    check_path(&path).unwrap_or_else(|errs| panic!("{errs:?}"));
}

#[test]
fn porting_examples_typecheck() {
    let mut files = Vec::new();
    collect_segl(&repo_root().join("examples/porting"), &mut files);
    files.sort();
    for path in files {
        if path
            .file_name()
            .and_then(|s| s.to_str())
            .is_some_and(|n| n.ends_with(".spec.segl"))
        {
            continue;
        }
        check_path(&path).unwrap_or_else(|errs| {
            panic!("{} failed type check: {errs:?}", path.display());
        });
    }
}

#[test]
fn check_is_identical_twice() {
    let path = repo_root().join("tests/compile-fail/T2-1.segl");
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
    assert_eq!(out1.stdout, out2.stdout);
}

#[test]
fn t21_2_literal_is_i32() {
    let path = repo_root().join("tests/compile-pass/T21-2.segl");
    check_path(&path).unwrap();
}
