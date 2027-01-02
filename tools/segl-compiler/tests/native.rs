//! Machine code must give the same result as the interpreter.
#![cfg(all(target_os = "linux", target_arch = "x86_64"))]

mod common;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicUsize, Ordering};

use segl_compiler::native::{link_tests, Entry};
use segl_compiler::sir::FnKind;
use segl_compiler::{lower_path, run_main, run_sir, End, Program};

fn root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..")
}

fn list(dir: &Path) -> Vec<PathBuf> {
    let mut v: Vec<PathBuf> = fs::read_dir(dir)
        .unwrap()
        .map(|e| e.unwrap().path())
        .collect();
    v.sort();
    v
}

struct Tmp(PathBuf);
impl Tmp {
    fn new() -> Tmp {
        static N: AtomicUsize = AtomicUsize::new(0);
        let d = std::env::temp_dir().join(format!(
            "seglc-native-{}-{}",
            std::process::id(),
            N.fetch_add(1, Ordering::SeqCst)
        ));
        fs::create_dir_all(&d).unwrap();
        Tmp(d)
    }
}
impl Drop for Tmp {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn outcome(o: std::process::Output) -> Result<End, String> {
    let err = String::from_utf8_lossy(&o.stderr).trim_end().to_string();
    match (o.status.code(), err.is_empty()) {
        (Some(0), true) => Ok(End::Normal),
        (Some(1), true) => Ok(End::Failed),
        (Some(1), false) => Ok(End::Fault(err)),
        _ => Err(format!("{:?}: {err}", o.status)),
    }
}

use common::start;

/// Runs every test and `main` both ways. Returns the number of runs.
fn compare(prog: &Program) -> Result<usize, String> {
    let show = |e: Vec<segl_compiler::Error>| format!("{e:?}");
    let mut entries = Vec::new();
    let mut want = Vec::new();
    let mut rs = run_sir(prog).map_err(show)?.into_iter();
    for (i, f) in prog.functions.iter().enumerate() {
        if f.kind == FnKind::Test {
            entries.push(Entry(i));
            want.push(match rs.next().unwrap().fault {
                Some(f) => End::Fault(f),
                None => End::Normal,
            });
        }
    }
    if let Some(m) = prog.main {
        entries.push(Entry(m));
        want.push(run_main(prog).map_err(show)?);
    }
    let t = Tmp::new();
    let exe = t.0.join("prog");
    link_tests(prog, &entries, &exe).map_err(show)?;
    for (i, w) in want.iter().enumerate() {
        let o = start(Command::new(&exe).arg(i.to_string())).map_err(|e| e.to_string())?;
        let got = outcome(o)?;
        if got != *w {
            return Err(format!("entry {i}: interpreter {w:?}, native {got:?}"));
        }
    }
    Ok(want.len())
}

fn compare_all(paths: Vec<PathBuf>) -> usize {
    let next = AtomicUsize::new(0);
    let total = AtomicUsize::new(0);
    let bad = std::sync::Mutex::new(Vec::new());
    std::thread::scope(|s| {
        for _ in 0..8 {
            s.spawn(|| loop {
                let i = next.fetch_add(1, Ordering::SeqCst);
                let Some(p) = paths.get(i) else { break };
                let Ok(prog) = lower_path(p) else { continue };
                match compare(&prog) {
                    Ok(n) => {
                        total.fetch_add(n, Ordering::SeqCst);
                    }
                    Err(e) => bad.lock().unwrap().push(format!("{}: {e}", p.display())),
                }
            });
        }
    });
    let bad = bad.into_inner().unwrap();
    assert!(bad.is_empty(), "{}", bad.join("\n"));
    total.into_inner()
}

#[test]
fn run_files_agree() {
    let mut files = list(&root().join("tests/run"));
    files.retain(|f| !f.to_string_lossy().ends_with(".spec.segl"));
    let n = files.len();
    assert!(compare_all(files) >= n);
}

#[test]
fn projects_and_examples_agree() {
    let mut dirs = list(&root().join("tests/projects"));
    dirs.push(root().join("examples/step_counter"));
    dirs.push(root().join("examples/first_program"));
    dirs.push(root().join("examples/two_tasks"));
    dirs.push(root().join("examples/text_tools"));
    for lang in list(&root().join("examples/porting")) {
        if lang.is_dir() {
            dirs.extend(
                list(&lang)
                    .into_iter()
                    .filter(|d| d.join("segl.toml").exists()),
            );
        }
    }
    assert!(compare_all(dirs) >= 10);
}

fn source(t: &Tmp, body: &str) -> Program {
    let p = t.0.join("t.segl");
    fs::write(&p, format!("container body Test\n{body}\nend\n")).unwrap();
    lower_path(&p).unwrap_or_else(|e| panic!("{e:?}"))
}

#[test]
fn deep_recursion_agrees() {
    let t = Tmp::new();
    let p = source(
        &t,
        "fn f(n: i32) -> i32 is\nreturn f(n)\nend\ntest \"t\" is\nlet x := f(1)\nend",
    );
    assert_eq!(compare(&p), Ok(1));
}

fn project(t: &Tmp, kind: &str, target: &str, body: &str) -> PathBuf {
    let d = t.0.join("hello");
    fs::create_dir_all(&d).unwrap();
    fs::write(
        d.join("segl.toml"),
        format!("kind = \"{kind}\"\ntargets = [\"{target}\"]\n"),
    )
    .unwrap();
    fs::write(
        d.join("hello.spec.segl"),
        "container Hello version 1.2.3\nprofile server\nend\n",
    )
    .unwrap();
    fs::write(
        d.join("hello.segl"),
        format!("container body Hello\n{body}\nend\n"),
    )
    .unwrap();
    d
}

/// Builds with a PATH that holds only the linker.
fn build(t: &Tmp, d: &Path) -> std::process::Output {
    let bin = t.0.join("bin");
    if !bin.exists() {
        fs::create_dir(&bin).unwrap();
        let ld = std::env::split_paths(&std::env::var_os("PATH").unwrap())
            .map(|p| p.join("ld"))
            .find(|p| p.is_file())
            .unwrap();
        std::os::unix::fs::symlink(ld, bin.join("ld")).unwrap();
    }
    Command::new(env!("CARGO_BIN_EXE_seglc"))
        .arg("build")
        .arg(d)
        .env_clear()
        .env("PATH", &bin)
        .output()
        .unwrap()
}

#[test]
fn build_works_without_rustc_and_is_repeatable() {
    let t = Tmp::new();
    let d = project(
        &t,
        "program",
        "linux-x86_64",
        "fn main() is\nassert(1 < 2)\nend",
    );
    let o = build(&t, &d);
    let text = String::from_utf8_lossy(&o.stdout).to_string() + &String::from_utf8_lossy(&o.stderr);
    assert_eq!(o.status.code(), Some(0), "{text}");
    assert!(
        text.contains("unsigned") && text.contains("not sandboxed"),
        "{text}"
    );
    let exe = d.join("hello");
    let first = fs::read(&exe).unwrap();
    assert_eq!(&first[..4], b"\x7fELF");
    assert_eq!(first[16], 3, "expected a position-independent file");
    assert_eq!(
        outcome(start(&mut Command::new(&exe)).unwrap()),
        Ok(End::Normal)
    );
    fs::remove_file(&exe).unwrap();
    assert_eq!(build(&t, &d).status.code(), Some(0));
    assert_eq!(first, fs::read(&exe).unwrap());
    assert!(d.join("hello.build").is_file());
    assert_eq!(list(&d).len(), 5);
}

#[test]
fn built_programs_report_their_end() {
    for (body, want) in [
        (
            "fn main() -> Result<(), i32> is\nreturn Err(3)\nend",
            End::Failed,
        ),
        (
            "fn main() is\nassert(false)\nend",
            End::Fault("F-ASSERT Hello 1.2.3 hello.segl:3:1".into()),
        ),
    ] {
        let t = Tmp::new();
        let d = project(&t, "program", "linux-x86_64", body);
        assert_eq!(build(&t, &d).status.code(), Some(0));
        assert_eq!(
            outcome(start(&mut Command::new(d.join("hello"))).unwrap()),
            Ok(want)
        );
    }
}

#[test]
fn build_refuses_what_it_cannot_build() {
    for (kind, target, body, what) in [
        (
            "program",
            "xous-rv32",
            "fn main() is\nend",
            "not supported yet: target xous-rv32",
        ),
        (
            "program",
            "linux-arm64",
            "fn main() is\nend",
            "not supported yet: target linux-arm64",
        ),
        ("library", "linux-x86_64", "fn f() is\nend", "library"),
        (
            "program",
            "linux-x86_64",
            "fn main() is\nlet x: i32 := true\nend",
            "E0201",
        ),
    ] {
        let t = Tmp::new();
        let d = project(&t, kind, target, body);
        let o = build(&t, &d);
        let err = String::from_utf8_lossy(&o.stderr);
        assert_eq!(o.status.code(), Some(1), "{err}");
        assert!(err.contains(what), "{err}");
        assert!(!d.join("hello").exists());
    }
    let t = Tmp::new();
    let d = project(&t, "program", "linux-x86_64", "fn main() is\nend");
    fs::write(d.join("hello"), "keep").unwrap();
    assert_eq!(build(&t, &d).status.code(), Some(1));
    assert_eq!(fs::read(d.join("hello")).unwrap(), b"keep");
}

#[test]
fn built_programs_ignore_arguments() {
    let t = Tmp::new();
    let d = project(&t, "program", "linux-x86_64", "fn main() is\nend");
    assert_eq!(build(&t, &d).status.code(), Some(0));
    assert_eq!(
        outcome(start(Command::new(d.join("hello")).arg("x")).unwrap()),
        Ok(End::Normal)
    );
}

#[test]
fn runtime_follows_the_unsafe_rule() {
    let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../segl-rt/src");
    let out = Tmp::new();
    let o = Command::new("cargo")
        .env("CARGO_TARGET_DIR", &out.0)
        .current_dir(dir.join(".."))
        .args([
            "clippy",
            "--offline",
            "--",
            "-D",
            "clippy::undocumented_unsafe_blocks",
            "-D",
            "clippy::missing_safety_doc",
        ])
        .output()
        .unwrap();
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    assert!(!fs::read_to_string(dir.join("lib.rs"))
        .unwrap()
        .contains("unsafe {"));
}

#[test]
fn the_test_runtime_finds_leaks() {
    let t = Tmp::new();
    let mut p = source(
        &t,
        "test \"t\" is\nlet mut s := String.new()\ns.push_str(\"abc\")\nend",
    );
    assert_eq!(compare(&p), Ok(1));
    for f in &mut p.functions {
        for b in &mut f.blocks {
            b.insts
                .retain(|i| !matches!(i.kind, segl_compiler::InstKind::Drop { .. }));
        }
    }
    assert!(run_sir(&p).is_err());
    let exe = t.0.join("leak");
    link_tests(&p, &[Entry(0)], &exe).unwrap();
    let o = start(&mut Command::new(&exe)).unwrap();
    assert_eq!(o.status.code(), Some(5));
    assert!(String::from_utf8_lossy(&o.stderr).contains("not freed"));
}

#[test]
fn main_frees_its_result() {
    let t = Tmp::new();
    for (r, want) in [("Err(s)", End::Failed), ("Ok(())", End::Normal)] {
        let d = project(&t, "program", "linux-x86_64", &format!("fn main() -> Result<(), String> is\nlet mut s := String.new()\ns.push_str(\"x\")\nreturn {r}\nend"));
        assert_eq!(compare(&lower_path(&d).unwrap()), Ok(1));
        assert_eq!(build(&t, &d).status.code(), Some(0));
        assert_eq!(
            outcome(start(&mut Command::new(d.join("hello"))).unwrap()),
            Ok(want)
        );
    }
}

#[test]
fn packing_and_gpu_are_not_supported() {
    let t = Tmp::new();
    let d = project(&t, "program", "linux-x86_64", "fn main() is\nend");
    let d = d.to_str().unwrap();
    for (args, what) in [
        (vec!["pack", d], "not supported yet: packing programs"),
        (
            vec!["build", d, "--accel", "gpu"],
            "not supported yet: GPU support",
        ),
        (
            vec!["build", d, "--target", "xous-rv32"],
            "not supported yet: --target",
        ),
    ] {
        let o = Command::new(env!("CARGO_BIN_EXE_seglc"))
            .args(&args)
            .output()
            .unwrap();
        let err = String::from_utf8_lossy(&o.stderr);
        assert_eq!(o.status.code(), Some(1), "{err}");
        assert!(err.contains(&format!("{d}:1:1: {what}")), "{err}");
    }
}

#[test]
fn oversized_functions_are_refused() {
    use segl_compiler::native::{MAX_CODE, MAX_FRAME, MAX_INSTS};
    let t = Tmp::new();
    let base = source(&t, "test \"t\" is\nlet x := 1\nend");
    let refused = |p: &Program, what: &str| {
        let errs = link_tests(p, &[Entry(0)], &t.0.join("big")).unwrap_err();
        assert_eq!(errs[0].code, "E1006", "{errs:?}");
        assert!(errs[0].message.contains("too large"), "{errs:?}");
        assert!(errs[0].message.contains(what), "{errs:?}");
        assert_eq!(errs[0].line, 2);
    };
    let mut p = base.clone();
    let f = &mut p.functions[0];
    let mut s = f.slots[0].clone();
    s.ty = segl_compiler::sir::Ty::Array(Box::new(s.ty), MAX_FRAME / 8 + 1);
    f.slots.push(s);
    refused(&p, "stack frame");
    let mut p = base.clone();
    let i = p.functions[0].blocks[0].insts[0].clone();
    p.functions[0].blocks[0]
        .insts
        .splice(0..0, std::iter::repeat_n(i, MAX_INSTS));
    refused(&p, "instructions");
    const { assert!(MAX_CODE <= 64 << 20) };
}

#[test]
fn backend_version_matches_the_manifest() {
    let b = segl_compiler::native::backend("linux-x86_64").unwrap();
    let v = b.name().strip_prefix("cranelift ").unwrap();
    assert!(include_str!("../Cargo.toml")
        .contains(&format!("cranelift-codegen = {{ version = \"={v}\"")));
}

/// Every NaN that an operation makes has one fixed bit pattern.
#[test]
fn nan_has_one_bit_pattern() {
    use segl_compiler::sir::{Const, FloatK, FloatOp, Inst, InstKind, Op, Place, Ty};
    for (ty, k, nan) in [
        ("f32", FloatK::F32, 0x7fc0_0000i128),
        ("f64", FloatK::F64, 0x7ff8_0000_0000_0000),
    ] {
        let t = Tmp::new();
        let mut p = source(
            &t,
            &format!(
                "fn probe(x: {ty}) -> i64 is\nreturn 0\nend\n\
                 fn inf() -> {ty} is\nlet mut x: {ty} := 2.0\nfor i in 1 .. 10 loop\nx := x * x\nend\nreturn x\nend\n\
                 test \"t\" is\nlet n := inf() - inf()\n\
                 assert(probe(n) == {nan})\nassert(probe(-n) == {nan})\nassert(probe(n * 2.0) == {nan})\n\
                 assert(probe(inf() * 0.0) == {nan})\nassert(probe(inf() / inf()) == {nan})\n\
                 assert(probe({ty}.from(n)) == {nan})\nend"
            ),
        );
        let f = p.functions.iter_mut().find(|f| f.name == "probe").unwrap();
        let mut done = false;
        for b in &mut f.blocks {
            for i in &mut b.insts {
                if let InstKind::Assign {
                    dst,
                    src: Op::Const(Const::Int(0, Ty::Int(_))),
                } = &i.kind
                {
                    *i = Inst {
                        kind: InstKind::Float {
                            dst: dst.clone(),
                            op: FloatOp::Bits,
                            kind: k,
                            a: Op::Load(Place::new(0)),
                            b: Op::Load(Place::new(0)),
                        },
                        pos: i.pos,
                    };
                    done = true;
                }
            }
        }
        assert!(done);
        segl_compiler::check_sir(&p).unwrap();
        assert!(run_sir(&p).unwrap().iter().all(|r| r.ok));
        assert_eq!(compare(&p), Ok(1));
    }
}

#[test]
fn start_waits_while_the_file_is_busy() {
    use std::time::Duration;
    let t = Tmp::new();
    let exe = t.0.join("prog");
    let p = source(&t, "test \"t\" is\nassert(true)\nend");
    link_tests(&p, &[Entry(0)], &exe).unwrap();
    let hold = || fs::OpenOptions::new().append(true).open(&exe).unwrap();

    let f = hold();
    let limit = Duration::from_secs(10);
    let e = common::start_within(&mut Command::new(&exe), 3, limit).unwrap_err();
    assert_eq!(e.kind(), std::io::ErrorKind::ExecutableFileBusy);

    let h = std::thread::spawn(move || {
        std::thread::sleep(Duration::from_millis(50));
        drop(f);
    });
    assert_eq!(
        outcome(start(&mut Command::new(&exe)).unwrap()),
        Ok(End::Normal)
    );
    h.join().unwrap();
}

#[test]
fn start_stops_a_program_at_the_time_limit() {
    let limit = std::time::Duration::from_millis(50);
    let e = common::start_within(Command::new("sleep").arg("30"), 1, limit).unwrap_err();
    assert_eq!(e.kind(), std::io::ErrorKind::TimedOut);
}
