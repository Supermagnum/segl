//! Cases taken from the borrow checker tests of the Rust compiler
//! (`docs/published-tests.md`).

use std::fs;
use std::path::Path;
use std::process::Command;

fn field<'a>(text: &'a str, name: &str) -> &'a str {
    text.lines()
        .find_map(|l| l.strip_prefix(&format!("-- {name}: ")))
        .unwrap_or_else(|| panic!("no {name}"))
}

#[test]
fn cases_from_the_rust_compiler() {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../tests/published/borrowck");
    let mut files: Vec<_> = fs::read_dir(&dir)
        .unwrap()
        .map(|e| e.unwrap().path())
        .filter(|p| p.extension().is_some_and(|e| e == "segl"))
        .collect();
    files.sort();
    let (mut accepted, mut refused, mut differ) = (0, 0, 0);
    let mut wrong = vec![];
    for f in &files {
        let text = fs::read_to_string(f).unwrap();
        let from = field(&text, "from")
            .strip_prefix("tests/ui/borrowck/")
            .unwrap();
        let original = dir.join("rust").join(from.replace('/', "_") + ".txt");
        let rust = fs::read_to_string(original).unwrap();
        let rust_ok = ["run-pass", "check-pass", "build-pass"]
            .iter()
            .any(|k| rust.contains(&format!("//@ {k}")));
        assert_eq!(field(&text, "rust") == "pass", rust_ok, "{from}");
        let want = field(&text, "expect");
        if want == "ok" {
            accepted += 1;
        } else {
            refused += 1;
        }
        if (want == "ok") != rust_ok {
            differ += 1;
        }
        let out = Command::new(env!("CARGO_BIN_EXE_seglc"))
            .arg("check")
            .arg(f)
            .output()
            .unwrap();
        let err = String::from_utf8_lossy(&out.stderr);
        let good = match out.status.code() {
            Some(0) => want == "ok",
            Some(1) => want != "ok" && err.contains(&format!(": {want}:")),
            _ => false,
        };
        if !good {
            wrong.push(format!(
                "{from}: expected {want}, got {:?} {err}",
                out.status.code()
            ));
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
    assert!(files.len() >= 60 && accepted > 0 && refused > 0);
    assert_eq!((accepted, refused, differ), (15, 66, 5));
}
