use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use segl_compiler::{parse_bytes, ParseOk};

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..")
}

fn parse_file(path: &Path) -> ParseOk {
    let bytes = fs::read(path).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
    parse_bytes(&path.display().to_string(), &bytes).unwrap_or_else(|errs| {
        panic!("{} failed to parse: {errs:?}", path.display());
    })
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

fn spec_segl_blocks(spec: &str) -> Vec<(usize, String, bool)> {
    let mut blocks = Vec::new();
    let lines: Vec<&str> = spec.lines().collect();
    let mut i = 0;
    while i < lines.len() {
        if lines[i].trim() == "```segl" {
            let start = i + 1;
            i += 1;
            let mut body = String::new();
            while i < lines.len() && lines[i].trim() != "```" {
                body.push_str(lines[i]);
                body.push('\n');
                i += 1;
            }
            let first = body
                .lines()
                .find(|l| {
                    let t = l.trim();
                    !t.is_empty() && !t.starts_with("--")
                })
                .unwrap_or("");
            let fragment = !first.starts_with("container");
            blocks.push((start + 1, body, fragment));
        }
        i += 1;
    }
    blocks
}

fn wrap_fragment(body: &str) -> String {
    let mut out = String::from("container body Fragment\n");
    out.push_str(body);
    if !body.ends_with('\n') {
        out.push('\n');
    }
    out.push_str("end\n");
    out
}

#[test]
fn every_example_segl_parses() {
    let mut files = Vec::new();
    collect_segl(&repo_root().join("examples"), &mut files);
    files.sort();
    assert!(!files.is_empty());
    for path in files {
        // Only a test build knows `crypto.use` (A13).
        if !cfg!(feature = "test-signing") && path.ends_with("locked_notes/locked_notes.spec.segl")
        {
            continue;
        }
        parse_file(&path);
    }
}

#[test]
fn every_complete_spec_example_parses() {
    let spec = fs::read_to_string(repo_root().join("SPECIFICATION.md")).unwrap();
    let blocks = spec_segl_blocks(&spec);
    assert!(!blocks.is_empty());
    for (line, body, fragment) in blocks {
        let source = if fragment {
            wrap_fragment(&body)
        } else {
            body.clone()
        };
        parse_bytes(&format!("SPECIFICATION.md:{line}"), source.as_bytes()).unwrap_or_else(
            |errs| {
                panic!("SPECIFICATION.md block at line {line} failed to parse: {errs:?}\n{source}");
            },
        );
    }
}

#[test]
fn ownership_test_files_parse() {
    let mut files = Vec::new();
    collect_segl(&repo_root().join("tests/compile-fail"), &mut files);
    collect_segl(&repo_root().join("tests/compile-pass"), &mut files);
    files.sort();
    for path in files {
        let text = fs::read_to_string(&path).unwrap();
        if text.contains("-- error: E0001") || text.contains("-- error: E0002") {
            continue;
        }
        parse_file(&path);
    }
}

#[test]
fn parse_is_identical_twice() {
    let path = repo_root().join("examples/step_counter/step_counter.segl");
    let bytes = fs::read(&path).unwrap();
    let a = parse_bytes("step_counter.segl", &bytes).unwrap();
    let b = parse_bytes("step_counter.segl", &bytes).unwrap();
    assert_eq!(format!("{a:?}"), format!("{b:?}"));
}

fn header_error(path: &Path) -> (String, u32, u32) {
    let text = fs::read_to_string(path).unwrap();
    for line in text.lines() {
        if let Some(rest) = line.strip_prefix("-- error: ") {
            let mut parts = rest.split(" at ");
            let code = parts.next().unwrap().to_string();
            let pos = parts.next().unwrap();
            let mut lc = pos.split(':');
            let l: u32 = lc.next().unwrap().parse().unwrap();
            let c: u32 = lc.next().unwrap().parse().unwrap();
            return (code, l, c);
        }
    }
    panic!("{} has no -- error line", path.display());
}

#[test]
fn g1_1_chained_comparison_is_e0001() {
    let path = repo_root().join("tests/compile-fail/G1-1.segl");
    let (code, line, col) = header_error(&path);
    let bytes = fs::read(&path).unwrap();
    let err = parse_bytes("G1-1.segl", &bytes).unwrap_err();
    assert_eq!(err[0].code, code);
    assert_eq!(err[0].line, line);
    assert_eq!(err[0].column, col);
}

#[test]
fn x3_1_bidi_in_comment_is_e0002() {
    let mut src = String::from("-- test: X3-1\n-- expect: compile-fail\ncontainer body Test\n");
    src.push_str("   -- comment ");
    src.push('\u{202A}');
    src.push_str(" here\nend\n");
    let err = parse_bytes("X3-1.segl", src.as_bytes()).unwrap_err();
    assert_eq!(err[0].code, "E0002");
    assert_eq!(err[0].line, 4);
    assert_eq!(err[0].column, 15);
}

#[test]
fn x1_1_bom_is_e0002() {
    let mut bytes = vec![0xEF, 0xBB, 0xBF];
    bytes.extend_from_slice(b"container body Test\nend\n");
    let err = parse_bytes("bom.segl", &bytes).unwrap_err();
    assert_eq!(err[0].code, "E0002");
    assert_eq!(err[0].line, 1);
    assert_eq!(err[0].column, 1);
}

#[test]
fn invalid_utf8_is_e0002() {
    let bytes = b"container body Test\nend\n\xff";
    let err = parse_bytes("bad.segl", bytes).unwrap_err();
    assert_eq!(err[0].code, "E0002");
}

#[test]
fn lone_cr_is_e0002() {
    let bytes = b"container body Test\rend\n";
    let err = parse_bytes("cr.segl", bytes).unwrap_err();
    assert_eq!(err[0].code, "E0002");
}

#[test]
fn crlf_is_accepted() {
    let bytes = b"container body Test\r\nend\r\n";
    parse_bytes("crlf.segl", bytes).unwrap();
}

#[test]
fn non_ascii_identifier_is_e0002() {
    let src = "container body Test\n   fn caf\u{00e9}() is\n   end\nend\n";
    let err = parse_bytes("name.segl", src.as_bytes()).unwrap_err();
    assert_eq!(err[0].code, "E0002");
}

#[test]
fn one_two_three_outside_version_is_e0001() {
    let src = "container body Test\n   fn f() is\n      let x := 1.2.3\n   end\nend\n";
    let err = parse_bytes("ver.segl", src.as_bytes()).unwrap_err();
    assert_eq!(err[0].code, "E0001");
}

#[test]
fn file_larger_than_1_mib_is_refused() {
    let mut bytes = b"container body Test\nend\n".to_vec();
    bytes.resize(1_048_577, b' ');
    let err = parse_bytes("big.segl", &bytes).unwrap_err();
    assert_eq!(err[0].line, 1);
    assert_eq!(err[0].column, 1);
    assert!(err[0].message.contains("1 MiB"));
}

#[test]
fn nesting_256_is_accepted_and_257_is_refused() {
    fn nested(n: usize) -> String {
        let mut s = String::from("container body Test\n   fn f() is\n      let x := ");
        s.push_str(&"(".repeat(n));
        s.push('1');
        s.push_str(&")".repeat(n));
        s.push_str("\n   end\nend\n");
        s
    }
    parse_bytes("nest256.segl", nested(256).as_bytes()).unwrap();
    let err = parse_bytes("nest257.segl", nested(257).as_bytes()).unwrap_err();
    assert!(err[0].message.contains("256"));
}

#[test]
fn bad_input_does_not_panic() {
    let samples: [&[u8]; 6] = [
        b"",
        b"\0\0\0",
        b"container",
        b"fn",
        &[0xff, 0xfe, 0xfd],
        b"container body Test\n   fn f( is\n",
    ];
    for sample in samples {
        let _ = parse_bytes("bad.segl", sample);
    }
}

#[test]
fn seglc_does_not_need_rustc_on_path() {
    let bin = env!("CARGO_BIN_EXE_seglc");
    let path = repo_root().join("examples/step_counter/step_counter.segl");
    let out1 = Command::new(bin)
        .env_clear()
        .env("PATH", "")
        .args(["check", path.to_str().unwrap()])
        .output()
        .unwrap();
    let out2 = Command::new(bin)
        .env_clear()
        .env("PATH", "")
        .args(["check", path.to_str().unwrap()])
        .output()
        .unwrap();
    assert_eq!(out1.status.code(), Some(0));
    assert_eq!(out1.stdout, out2.stdout);
    assert_eq!(out1.stderr, out2.stderr);
}

#[test]
fn seglc_syntax_error_uses_spec_code() {
    let bin = env!("CARGO_BIN_EXE_seglc");
    let path = repo_root().join("tests/compile-fail/G1-1.segl");
    let out = Command::new(bin)
        .args(["check", path.to_str().unwrap()])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(1));
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(err.contains("E0001"), "{err}");
    assert!(err.contains("7:22"), "{err}");
}
