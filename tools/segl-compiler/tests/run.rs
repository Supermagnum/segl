use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use segl_compiler::{check_sir, lower_path, run_sir};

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

fn header_fault(path: &Path) -> Option<String> {
    let text = fs::read_to_string(path).unwrap();
    for line in text.lines() {
        if let Some(rest) = line.strip_prefix("-- fault: ") {
            return Some(rest.trim().to_string());
        }
    }
    None
}

#[test]
fn run_pass_tests_finish_in_interpreter() {
    let mut files = Vec::new();
    collect_segl(&repo_root().join("tests/run"), &mut files);
    files.retain(|f| {
        fs::read_to_string(f)
            .unwrap()
            .contains("-- expect: run-pass")
    });
    files.sort();
    assert!(!files.is_empty(), "expected run-pass tests");
    let bin = env!("CARGO_BIN_EXE_seglc");
    for path in files {
        let out = Command::new(bin)
            .args(["test", path.to_str().unwrap()])
            .output()
            .unwrap();
        let err = String::from_utf8_lossy(&out.stderr);
        assert_eq!(out.status.code(), Some(0), "{}: {err}", path.display());
    }
}

#[test]
fn fault_tests_report_spec_fault() {
    let mut files = Vec::new();
    collect_segl(&repo_root().join("tests/run"), &mut files);
    files.retain(|f| fs::read_to_string(f).unwrap().contains("-- expect: fault"));
    files.sort();
    assert!(!files.is_empty(), "expected fault tests");
    let bin = env!("CARGO_BIN_EXE_seglc");
    for path in files {
        let Some(code) = header_fault(&path) else {
            panic!("{} has no -- fault line", path.display());
        };
        let out = Command::new(bin)
            .args(["test", path.to_str().unwrap()])
            .output()
            .unwrap();
        let err = String::from_utf8_lossy(&out.stderr);
        assert_eq!(out.status.code(), Some(1), "{}: {err}", path.display());
        assert!(
            err.contains(&code),
            "{} expected {code}: {err}",
            path.display()
        );
    }
}

#[test]
fn emit_sir_is_identical_twice() {
    let path = repo_root().join("tests/run/T3-1.segl");
    let bin = env!("CARGO_BIN_EXE_seglc");
    let out1 = Command::new(bin)
        .args(["emit-sir", path.to_str().unwrap()])
        .output()
        .unwrap();
    let out2 = Command::new(bin)
        .args(["emit-sir", path.to_str().unwrap()])
        .output()
        .unwrap();
    assert_eq!(
        out1.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&out1.stderr)
    );
    assert_eq!(out1.stdout, out2.stdout);
    assert_eq!(out1.stderr, out2.stderr);
}

#[test]
fn emit_sir_refuses_compile_fail() {
    let path = repo_root().join("tests/compile-fail/T2-1.segl");
    let bin = env!("CARGO_BIN_EXE_seglc");
    let out = Command::new(bin)
        .args(["emit-sir", path.to_str().unwrap()])
        .output()
        .unwrap();
    let err = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(1), "{err}");
    assert!(err.contains("E0202"), "{err}");
    assert!(out.stdout.is_empty());
}

#[test]
fn sir_checker_refuses_add_without_overflow_check() {
    let path = repo_root().join("tests/run/T3-1.segl");
    let mut prog = lower_path(&path).unwrap_or_else(|e| panic!("{e:?}"));
    let mut stripped = false;
    for f in &mut prog.functions {
        for b in &mut f.blocks {
            let before = b.insts.len();
            b.insts
                .retain(|i| !matches!(i.kind, segl_compiler::InstKind::CheckOverflow { .. }));
            if b.insts.len() != before {
                stripped = true;
            }
        }
    }
    assert!(stripped, "expected a check_overflow instruction to strip");
    let errs = check_sir(&prog).expect_err("faulty SIR must be refused");
    assert!(!errs.is_empty());
}

#[test]
fn interpreter_matches_run_pass_without_cli() {
    let path = repo_root().join("tests/run/LEN-1.segl");
    let prog = lower_path(&path).unwrap();
    check_sir(&prog).unwrap();
    let results = run_sir(&prog).unwrap();
    assert!(results.iter().all(|r| r.ok), "{results:?}");
}

#[test]
fn step_counter_tests_run_in_interpreter() {
    let path = repo_root().join("examples/step_counter/step_counter.segl");
    let bin = env!("CARGO_BIN_EXE_seglc");
    let out = Command::new(bin)
        .args(["test", path.to_str().unwrap()])
        .output()
        .unwrap();
    let err = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(0), "{err}");
}

#[test]
fn vec_runs_since_stage_7() {
    let path = repo_root().join("examples/porting/lua/score");
    let bin = env!("CARGO_BIN_EXE_seglc");
    let out = Command::new(bin)
        .args(["emit-sir", path.to_str().unwrap()])
        .output()
        .unwrap();
    let err = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(0), "{err}");
    assert!(String::from_utf8_lossy(&out.stdout).contains("Vec.push"));
    let out = Command::new(bin)
        .args(["test", path.to_str().unwrap()])
        .output()
        .unwrap();
    assert_eq!(
        out.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
}
