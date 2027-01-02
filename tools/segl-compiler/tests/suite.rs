//! Runs every language test file and checks limits and unsupported features.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicUsize, Ordering};

use segl_compiler::{lower_path, run_main, run_sir, End};

fn root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..")
}

fn list(dir: &str) -> Vec<PathBuf> {
    let mut v: Vec<PathBuf> = fs::read_dir(root().join(dir))
        .unwrap()
        .map(|e| e.unwrap().path())
        .collect();
    v.sort();
    v
}

fn header(text: &str, key: &str) -> Option<String> {
    let pre = format!("-- {key}: ");
    text.lines()
        .take_while(|l| l.starts_with("--"))
        .find_map(|l| l.strip_prefix(&pre))
        .map(|s| s.trim().to_string())
}

fn show(errs: &[segl_compiler::Error]) -> String {
    errs.iter()
        .map(|e| e.display_line())
        .collect::<Vec<_>>()
        .join("\n")
}

/// Checks one test against the header in its own file.
fn one(path: &Path, text: &str) -> Result<(), String> {
    let expect = header(text, "expect").ok_or("no expect line")?;
    let mut got = lower_path(path);
    if let (Ok(_), Some(old)) = (&got, header(text, "previous")) {
        if let Err(e) = segl_compiler::check_previous(path, &path.join(old)) {
            got = Err(e);
        }
    }
    match (expect.as_str(), got) {
        ("compile-fail", Ok(_)) => Err("accepted".into()),
        ("compile-fail", Err(errs)) => {
            let want = header(text, "error").ok_or("no error line")?;
            let (code, pos) = want.split_once(" at ").ok_or("bad error line")?;
            if errs
                .iter()
                .any(|e| e.code == code && format!("{}:{}", e.line, e.column) == pos)
            {
                Ok(())
            } else {
                Err(format!("want {want}, got {}", show(&errs)))
            }
        }
        (_, Err(errs)) => Err(show(&errs)),
        ("compile-pass", Ok(_)) => Ok(()),
        ("run-pass" | "fault", Ok(prog)) => {
            let rs = run_sir(&prog).map_err(|e| show(&e))?;
            if rs.is_empty() {
                return Err("no tests".into());
            }
            let faults: Vec<String> = rs.into_iter().filter_map(|r| r.fault).collect();
            if expect == "fault" {
                let want = header(text, "fault").ok_or("no fault line")?;
                if faults.is_empty() || !faults.iter().all(|f| f.starts_with(&format!("{want} "))) {
                    return Err(format!("want {want}, got {faults:?}"));
                }
            } else if !faults.is_empty() {
                return Err(faults.join(", "));
            }
            if let Some(m) = header(text, "main") {
                let got = match run_main(&prog).map_err(|e| show(&e))? {
                    End::Normal => "0".to_string(),
                    End::Failed => "1".to_string(),
                    End::Fault(f) => f.split(' ').next().unwrap().to_string(),
                };
                if got != m {
                    return Err(format!("main: want {m}, got {got}"));
                }
            }
            Ok(())
        }
        (e, _) => Err(format!("unknown expect {e}")),
    }
}

fn all(dir: &str, min: usize) {
    let files = list(dir);
    assert!(files.len() >= min);
    let bad: Vec<String> = files
        .iter()
        .filter_map(|f| {
            let text = fs::read_to_string(f).unwrap();
            one(f, &text).err().map(|e| format!("{}: {e}", f.display()))
        })
        .collect();
    assert!(bad.is_empty(), "{}", bad.join("\n"));
}

#[test]
fn every_compile_pass_file() {
    all("tests/compile-pass", 100);
}

#[test]
fn every_compile_fail_file() {
    all("tests/compile-fail", 300);
}

#[test]
fn every_run_file() {
    all("tests/run", 100);
}

#[test]
fn every_project() {
    let dirs = list("tests/projects");
    assert!(dirs.len() >= 10);
    for d in dirs {
        let mut fs_: Vec<PathBuf> = fs::read_dir(&d)
            .unwrap()
            .map(|e| e.unwrap().path())
            .collect();
        fs_.sort();
        let spec = fs_
            .iter()
            .find(|f| f.to_string_lossy().ends_with(".spec.segl"))
            .unwrap();
        let text = fs::read_to_string(spec).unwrap();
        if let Err(e) = one(&d, &text) {
            panic!("{}: {e}", d.display());
        }
    }
}

struct Tmp(PathBuf);
impl Tmp {
    fn new() -> Tmp {
        static N: AtomicUsize = AtomicUsize::new(0);
        let d = std::env::temp_dir().join(format!(
            "seglc-suite-{}-{}",
            std::process::id(),
            N.fetch_add(1, Ordering::SeqCst)
        ));
        fs::create_dir_all(&d).unwrap();
        Tmp(d)
    }
    fn file(&self, name: &str, text: &str) -> PathBuf {
        let p = self.0.join(name);
        fs::write(&p, text).unwrap();
        p
    }
}
impl Drop for Tmp {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn body(s: &str) -> String {
    format!("container body Test\n{s}\nend\n")
}
fn func(s: &str) -> String {
    body(&format!("fn f() is\n{s}\nend"))
}
fn spec(s: &str) -> String {
    format!("container Test version 1.0.0\n{s}\nend\n")
}

fn check(src: &str) -> Result<(), Vec<segl_compiler::Error>> {
    let t = Tmp::new();
    lower_path(&t.file("t.segl", src)).map(|_| ())
}

#[test]
fn withdrawn_channel_forms_are_unknown() {
    for src in [
        func("let c := channel(4)"),
        body("fn f(s: Sender<i32>) is\nend"),
        body("fn f(s: Receiver<i32>) is\nend"),
        func("let c := Channel_Error.Closed"),
        func("let c := Channel_Error.Too_Large"),
        func("let c := Channel_Error.Invalid_Message"),
    ] {
        assert_eq!(check(&src).expect_err(&src)[0].code, "E0101", "{src}");
    }
}

#[test]
fn unsupported_features_say_so_with_a_position() {
    let cases: Vec<(String, &str, u32)> =
        vec![
        (spec("profile server\ntask T is\nend"), "tasks", 3),
        (spec("profile server\nprotected P is\nend"), "protected objects", 3),
        (body("bridge B\nend"), "bridges", 2),
        (spec("profile server\nchannel C: i32 capacity 1"), "channels", 3),
        (
            spec("profile server\nrequires gpio.write(bank => 2)"),
            "permissions",
            3,
        ),
        (
            spec("profile server\nuse Other 1.0 signed_by \"AB\""),
            "dependencies",
            3,
        ),
        (spec("profile embedded"), "embedded profile", 2),
        (body("type T is delta 0.5 range 0 .. 10"), "fixed-point", 2),
        (
            body("type T is record layout u8\na: u8 at 0 .. 7\nend"),
            "record layout",
            2,
        ),
        (body("trait F<T>\nend"), "generics", 2),
        (body("fn f(x: i128) is\nlet _ := f64.try_from(x)\nend"), "128-bit", 3),
        (body("const K: f64 := 1.0 + 2.0"), "floating-point arithmetic", 2),
        (
            body("fn g(a: i32) is\nend\nfn f() is\ng(a: 1)\nend"),
            "named arguments",
            5,
        ),
        (func("let s := \"\\xff\""), "escape", 3),
        (
            func("for (a, b) in [(1, 2)] loop\nend"),
            "tuple patterns",
            3,
        ),
        (
            spec("profile server\nfn f() is\nend"),
            "specification file",
            3,
        ),
        (
            spec("profile server\ntest \"t\" is\nend"),
            "specification file",
            3,
        ),
        (
            body("trait T\nfn m(&self) is\nend\nend"),
            "default trait methods",
            3,
        ),
        (
            body("trait T\nfn m(&self) -> i32\npost result > 0\nend"),
            "contracts on trait",
            3,
        ),
        (body("type T is new bool"), "new type", 2),
        (
            body("type T is record\na: Vec<U>\nend\ntype U is record\nb: T\nend"),
            "recursive types",
            2,
        ),
        (
            body("const K: [i32; 1] := [1]"),
            "constants of this type",
            2,
        ),
        (body("const K: i32 := 1 | 2"), "operator in a constant", 2),
        (
            body("const K: i32 := 1\nfn f() is\nmatch 1 is\nwhen K => ()\nwhen _ => ()\nend\nend"),
            "constants in patterns",
            4,
        ),
    ];
    for (src, what, line) in cases {
        let errs = check(&src).expect_err(&src);
        let e = &errs[0];
        assert!(
            e.code.is_empty() && e.message.starts_with("not supported yet"),
            "{src}: {e:?}"
        );
        assert!(e.message.contains(what), "{src}: {e:?}");
        assert_eq!(e.line, line, "{src}: {e:?}");
        assert!(e.column >= 1);
    }
    let t = Tmp::new();
    let p = t.file("t.segl", &body("bridge B\nend"));
    let out = Command::new(env!("CARGO_BIN_EXE_seglc"))
        .arg("check")
        .arg(&p)
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(1));
}

fn deep(n: usize) -> Vec<(&'static str, String)> {
    let r = |s: &str| s.repeat(n);
    vec![
        (
            "if",
            func(&format!("{}{}", r("if true then\n"), r("end\n"))),
        ),
        (
            "while",
            func(&format!("{}{}", r("while false loop\n"), r("end\n"))),
        ),
        (
            "loop",
            func(&format!("{}break\n{}", r("loop\n"), r("end\n"))),
        ),
        (
            "for",
            func(&format!("{}{}", r("for i in 1 .. 2 loop\n"), r("end\n"))),
        ),
        (
            "match",
            func(&format!("{}{}", r("match 1 is\nwhen _ =>\n"), r("end\n"))),
        ),
        ("paren", func(&format!("let x := {}1{}", r("("), r(")")))),
        ("sum", func(&format!("let a := 1\nlet x := a{}", r(" + a")))),
        (
            "product",
            func(&format!("let a := 1\nlet x := a{}", r(" * a"))),
        ),
        (
            "and",
            func(&format!("let a := true\nlet x := a{}", r(" and a"))),
        ),
        (
            "or",
            func(&format!("let a := true\nlet x := a{}", r(" or a"))),
        ),
        (
            "bits",
            func(&format!("let a := 1\nlet x := a{}", r(" | a"))),
        ),
        ("neg", func(&format!("let a := 1\nlet x := {}a", r("- ")))),
        ("ref", func(&format!("let a := 1\nlet x := {}a", r("&")))),
        ("field", func(&format!("let a := 1\nlet x := a{}", r(".b")))),
        ("call", func(&format!("let a := 1\nlet x := a{}", r("()")))),
        (
            "index",
            func(&format!("let a := 1\nlet x := a{}", r("[0]"))),
        ),
        ("try", func(&format!("let a := 1\nlet x := a{}", r("?")))),
        ("some", func(&format!("let x := {}1{}", r("Some("), r(")")))),
        ("tuple", func(&format!("let x := {}1{}", r("(1, "), r(")")))),
        ("array", func(&format!("let x := {}1{}", r("["), r("]")))),
        ("pattern", func(&format!("let {}a{} := 1", r("("), r(")")))),
        (
            "type",
            body(&format!("fn f(x: {}i32{}) is\nend", r("Option<"), r(" >"))),
        ),
        (
            "mixed",
            func(&format!(
                "let a := 1\nlet x := {}a{}",
                r("(a + a + a + a * "),
                r(")")
            )),
        ),
    ]
}

#[test]
fn deep_input_is_refused_without_overflow() {
    for (name, src) in deep(5000) {
        let errs = check(&src).expect_err(name);
        assert!(errs[0].message.contains("256"), "{name}: {:?}", errs[0]);
    }
}

#[test]
fn nesting_below_the_limit_is_handled() {
    for (name, src) in deep(250) {
        if name == "mixed" {
            continue;
        }
        if let Err(errs) = check(&src) {
            assert!(!errs[0].message.contains("256"), "{name}: {:?}", errs[0]);
            assert_ne!(
                errs[0].code,
                segl_compiler::INTERNAL,
                "{name}: {:?}",
                errs[0]
            );
        }
    }
}

#[test]
fn long_chains_of_declarations_are_handled() {
    let mut s = String::from("const K0: i32 := 1\n");
    for i in 1..3000 {
        s += &format!("const K{i}: i32 := K{}\n", i - 1);
    }
    let mut r = String::new();
    for i in (1..3000).rev() {
        r += &format!("const K{i}: i32 := K{}\n", i - 1);
    }
    r += "const K0: i32 := 1\n";
    let mut t = String::new();
    for i in 0..3000 {
        t += &format!("type T{i} is record\na: T{}\nend\n", i + 1);
    }
    t += "type T3000 is record\na: i32\nend\n";
    for src in [s, r, t] {
        if let Err(errs) = check(&body(&src)) {
            assert_ne!(errs[0].code, segl_compiler::INTERNAL, "{:?}", errs[0]);
        }
    }
}

#[test]
fn bad_build_files_are_refused() {
    for toml in [
        "",
        "kind = \"program\"\n",
        "kind = \"other\"\ntargets = [\"linux-x86_64\"]\n",
        "kind = \"library\"\ntargets = []\n",
        "kind = \"library\"\ntargets = [\"dos\"]\n",
        "kind = \"library\"\ntargets = [\"linux-x86_64\"]\nextra = 1\n",
        "kind = \"library\"\r\ntargets = [\"linux-x86_64\"]\r\n",
        "kind = \"library\"\nkind = \"library\"\ntargets = [\"linux-x86_64\"]\n",
    ] {
        let t = Tmp::new();
        t.file("test.spec.segl", &spec("profile server"));
        t.file("test.segl", &body(""));
        t.file("segl.toml", toml);
        assert!(lower_path(&t.0).is_err(), "{toml}");
    }
}

#[test]
fn errors_come_in_source_order() {
    let errs = check(&body(
        "fn a() is\nlet x: i32 := true\nend\nfn b() is\nlet y := zz\nend",
    ))
    .unwrap_err();
    assert_eq!(errs.len(), 2);
    assert!(errs[0].line < errs[1].line);
}

#[test]
fn deep_recursion_is_a_fault() {
    let t = Tmp::new();
    let p = t.file(
        "t.segl",
        &body("fn f(n: i32) -> i32 is\nreturn f(n)\nend\ntest \"t\" is\nlet x := f(1)\nend"),
    );
    let rs = run_sir(&lower_path(&p).unwrap()).unwrap();
    assert!(rs[0].fault.as_ref().unwrap().starts_with("F-POOL"));
}

#[test]
fn examples_run_or_need_an_unsupported_feature() {
    let mut dirs = vec![
        root().join("examples/step_counter"),
        root().join("examples/first_program"),
        root().join("examples/two_tasks"),
        root().join("examples/text_tools"),
    ];
    for lang in list("examples/porting") {
        if lang.is_dir() {
            for d in fs::read_dir(lang).unwrap() {
                let d = d.unwrap().path();
                if d.join("segl.toml").exists() {
                    dirs.push(d);
                }
            }
        }
    }
    assert!(dirs.len() > 5);
    for d in dirs {
        let prog = lower_path(&d).unwrap_or_else(|e| panic!("{}", show(&e)));
        for r in run_sir(&prog).unwrap() {
            assert!(r.ok, "{}: {r:?}", d.display());
        }
    }
}

#[test]
fn check_says_when_c6_was_not_checked() {
    let d = root().join("tests/projects/C6-1");
    let run = |args: &[&Path]| {
        Command::new(env!("CARGO_BIN_EXE_seglc"))
            .arg("check")
            .args(args)
            .output()
            .unwrap()
    };
    let out = run(&[&d]);
    assert!(out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("C6 was not checked"));
    let (flag, old) = (Path::new("--previous"), d.join("previous/test.spec.segl"));
    for args in [[flag, &old, &d], [&d, flag, &old]] {
        let out = run(&args);
        assert_eq!(out.status.code(), Some(1));
        let err = String::from_utf8_lossy(&out.stderr);
        assert!(
            err.contains("E0404") && !err.contains("not checked"),
            "{err}"
        );
    }
    let out = run(&[flag, &d.join("test.segl"), &d]);
    assert_eq!(out.status.code(), Some(1));
    let t = Tmp::new();
    let other = t.file(
        "o.spec.segl",
        "container Other version 1.0.0\nprofile server\nend\n",
    );
    assert_eq!(run(&[flag, &other, &d]).status.code(), Some(1));
    assert_eq!(run(&[flag, &d.join("none")]).status.code(), Some(2));
    assert_eq!(run(&[flag, &d.join("none"), &d]).status.code(), Some(2));
}

#[test]
fn generics_make_one_copy_per_use_and_have_limits() {
    let t = Tmp::new();
    let p = t.file(
        "g.segl",
        &body("fn id<T>(x: T) -> T is\nreturn x\nend\nfn f() is\nlet a := id(1)\nlet b := id(2)\nlet c := id(true)\nend"),
    );
    let prog = segl_compiler::lower_path(&p).unwrap();
    let names: Vec<&str> = prog.functions.iter().map(|f| f.name.as_str()).collect();
    assert_eq!(names, ["f", "id<i32>", "id<bool>"]);

    let deep = body("type W<T> is record\nv: T\nend\nfn g<T>(x: T) is\ng(W { v: x })\nend\nfn f() is\ng(1)\nend");
    let e = check(&deep).unwrap_err();
    assert!(e[0].message.contains("nested more than 32"), "{e:?}");

    let mut many = String::from("fn id<T>(x: Option<T>) is\nend\nfn f() is\n");
    for i in 0..1100 {
        many += &format!("let a{i}: Option<[u8; {i}]> := None\nid(a{i})\n");
    }
    many += "end";
    let e = check(&body(&many)).unwrap_err();
    assert!(e[0].message.contains("more than 1000 copies"), "{e:?}");
}

#[test]
fn compiler_limits_have_codes() {
    let code = |s: &str| check(s).unwrap_err()[0].code;
    assert_eq!(code(&" ".repeat(1_048_577)), "E1001");
    assert_eq!(code(&deep(300)[0].1), "E1002");
    assert_eq!(code(&body("fn f(a: [u8; 2000000]) is\nend")), "E1003");
    let mut t = String::from("type T0 is record\na: i32\nend\n");
    for i in 1..80 {
        t += &format!("type T{i} is record\na: T{}\nend\n", i - 1);
    }
    assert_eq!(code(&body(&t)), "E1004");
    let w = "type W<T> is record\nv: T\nend\n";
    let deep = format!("{w}fn g<T>(x: T) is\ng(W {{ v: x }})\nend\nfn f() is\ng(1)\nend");
    assert_eq!(code(&body(&deep)), "E1005");
    let deep = format!(
        "{w}impl<T> W<T>\nfn g(self) is\nlet w := W {{ v: self }}\nw.g()\nend\nend\nfn f() is\nlet w := W {{ v: 1 }}\nw.g()\nend"
    );
    assert_eq!(code(&body(&deep)), "E1005");
    let wide = "type W<T> is record\na: Vec<T>\nb: Vec<T>\nend\nfn g<T>(x: Vec<T>) is\nlet y: Vec<W<T>> := Vec.new()\ng(y)\nend\nfn f() is\nlet x: Vec<i32> := Vec.new()\ng(x)\nend";
    assert_eq!(code(&body(wide)), "E1005");
}

#[test]
fn new_creates_a_project() {
    let t = Tmp::new();
    let run = |args: &[&str]| {
        Command::new(env!("CARGO_BIN_EXE_seglc"))
            .current_dir(&t.0)
            .args(args)
            .output()
            .unwrap()
            .status
            .code()
    };
    assert_eq!(run(&["new", "Tank_Control"]), Some(0));
    let d = t.0.join("tank_control");
    assert!(fs::read_to_string(d.join("segl.toml"))
        .unwrap()
        .contains("kind = \"program\""));
    assert!(d.join("tank_control.spec.segl").is_file());
    assert!(fs::read_to_string(d.join("tank_control.segl"))
        .unwrap()
        .contains("fn main()"));
    assert!(d.join("tests").is_dir() && d.join("assets").is_dir());
    assert_eq!(run(&["check", "tank_control"]), Some(0));
    assert_eq!(run(&["build", "tank_control"]), Some(0));
    fs::write(d.join("segl.toml"), "keep").unwrap();
    assert_eq!(run(&["new", "Tank_Control"]), Some(1));
    assert_eq!(fs::read_to_string(d.join("segl.toml")).unwrap(), "keep");
    for bad in ["../x", "a/b", "1a", "", "a-b", "end"] {
        assert_ne!(run(&["new", bad]), Some(0), "{bad}");
    }
    assert_eq!(fs::read_dir(&t.0).unwrap().count(), 1);
}

#[test]
fn planned_disk_interface_is_refused() {
    for clause in [
        "requires disk.control(name => \"data\")",
        "requires disk.control",
    ] {
        let src = spec(&format!("profile server\n{clause}"));
        let e = &check(&src).expect_err(&src)[0];
        assert!(e.code.is_empty(), "{e:?}");
        assert!(
            e.message.starts_with("not supported yet: encrypted disks"),
            "{e:?}"
        );
        assert_eq!(e.line, 3);
    }
    for call in ["unlock", "suspend", "resume", "close", "state"] {
        let src = func(&format!("let r := Encrypted_Disk.{call}(\"data\")"));
        assert_eq!(check(&src).expect_err(&src)[0].code, "E0101", "{src}");
    }
}

#[cfg(not(feature = "test-signing"))]
#[test]
fn lib17_normal_build_refuses_dependencies() {
    let d = std::env::temp_dir().join(format!("seglc-lib17-{}", std::process::id()));
    std::fs::create_dir_all(&d).unwrap();
    let f = d.join("app.spec.segl");
    std::fs::write(
        &f,
        "container App version 1.0.0\nprofile server\nuse Other 1.0 signed_by \"AB\"\nend\n",
    )
    .unwrap();
    let e = segl_compiler::compile(&f).err().unwrap();
    assert!(
        e[0].message.contains("release signatures do not exist"),
        "{e:?}"
    );
    let o = std::process::Command::new(env!("CARGO_BIN_EXE_seglc"))
        .arg("lock")
        .arg(&d)
        .output()
        .unwrap();
    assert!(!o.status.success());
    assert!(String::from_utf8_lossy(&o.stderr).contains("release signatures do not exist"));
    std::fs::remove_dir_all(&d).unwrap();
}
