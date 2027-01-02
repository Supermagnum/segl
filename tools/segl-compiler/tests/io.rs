//! `Console` and `Storage` in the compiler, the interpreter and with the broker.
#![cfg(all(target_os = "linux", target_arch = "x86_64"))]

mod common;
#[path = "../../segl-container/tests/common/mod.rs"]
mod fixtures;

use std::fs;
use std::io::Write;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};

use segl_compiler::native::{link_tests, Entry};
use segl_compiler::sir::*;
use segl_compiler::{check_sir, lower_path, recheck, run_main, run_sir, End, Error};
use segl_container::load::load_bytes_with;
use segl_container::manifest::{encode_manifest_with, parse_manifest, PermissionEntry};
use segl_container::pack::pack_project;
use segl_container::verify::VerifyInput;
use segl_container::{BuildKind, Registry};
use segl_loader::{Admitted, Grant, Outcome, Refusal};

fn root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..")
}

struct Tmp(PathBuf);
impl Drop for Tmp {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

const ALL: &str = "requires console.write
requires console.read
requires storage.read(area => \"data\")
requires storage.write(area => \"data\")";

const HELPERS: &str = "
fn text(r: Result<String, Io_Error>) -> String is
   match r is
      when Ok(s) => return s
      when Err(_) =>
         assert(false)
         return String.new()
   end
end
fn code(r: Result<String, Io_Error>) -> Io_Error is
   match r is
      when Ok(_) =>
         assert(false)
         return Failed
      when Err(e) => return e
   end
end
fn done(r: Result<(), Io_Error>) -> Io_Error is
   match r is
      when Ok(_) =>
         assert(false)
         return Failed
      when Err(e) => return e
   end
end
";

impl Tmp {
    fn of(kind: &str, req: &str, body: &str) -> Tmp {
        static N: AtomicUsize = AtomicUsize::new(0);
        let top = std::env::temp_dir().join(format!(
            "seglc-io-{}-{}",
            std::process::id(),
            N.fetch_add(1, Ordering::SeqCst)
        ));
        let d = top.join("first_program");
        fs::create_dir_all(&d).unwrap();
        fs::create_dir_all(top.join("data")).unwrap();
        fs::write(
            d.join("segl.toml"),
            format!("kind = \"{kind}\"\ntargets = [\"linux-x86_64\"]\n"),
        )
        .unwrap();
        let t = Tmp(top);
        t.spec(req);
        fs::write(
            d.join("first_program.segl"),
            format!("container body First_Program\n{body}\nend\n"),
        )
        .unwrap();
        t
    }
    fn new(req: &str, body: &str) -> Tmp {
        Tmp::of("program", req, body)
    }
    fn main(req: &str, body: &str) -> Tmp {
        Tmp::new(req, &format!("fn main() is\n{body}\nend\n{HELPERS}"))
    }
    fn dir(&self) -> PathBuf {
        self.0.join("first_program")
    }
    fn data(&self) -> PathBuf {
        self.0.join("data")
    }
    fn spec(&self, req: &str) {
        fs::write(
            self.dir().join("first_program.spec.segl"),
            format!("container First_Program version 1.0.0\nprofile server\n{req}\nend\n"),
        )
        .unwrap();
    }
    fn lower(&self) -> Result<Program, Vec<Error>> {
        lower_path(&self.dir())
    }
    fn prog(&self) -> Program {
        self.lower().unwrap_or_else(|e| panic!("{e:?}"))
    }
    fn refused(&self, code: &str) {
        let e = self.lower().expect_err("accepted");
        assert!(e.iter().any(|e| e.code == code), "want {code}: {e:?}");
    }
    fn build(&self) -> Vec<u8> {
        let c = segl_compiler::compile(&self.dir()).unwrap_or_else(|e| panic!("{e:?}"));
        fs::read(segl_compiler::native::build(&c).unwrap()).unwrap()
    }
    fn pack(&self) -> Result<Vec<u8>, String> {
        pack_project(&self.dir(), BuildKind::Test)
            .map(|f| fs::read(f).unwrap())
            .map_err(|e| e.to_string())
    }
    /// Runs the built program behind the broker in a child process, so that
    /// its console can be seen. `None` when this machine has no sandbox.
    fn run(&self, grants: &str, input: &[u8]) -> Option<(i32, String)> {
        let o = child(&self.0, grants, input);
        let err = String::from_utf8_lossy(&o.stderr).to_string();
        if err.contains("NOT RUN") {
            let _ = writeln!(std::io::stderr(), "{err}");
            return None;
        }
        let out = String::from_utf8(o.stdout).unwrap();
        let code = fs::read_to_string(self.0.join("code"))
            .unwrap_or_else(|_| panic!("{out}{err}"))
            .parse()
            .unwrap();
        assert_eq!(code, 0, "{err}");
        // The test harness prints its own words before the first line.
        let text = out
            .find("| ")
            .map(|i| out[i..].to_string())
            .unwrap_or_default();
        let text: String = text
            .lines()
            .take_while(|l| l.starts_with("| "))
            .map(|l| format!("{l}\n"))
            .collect();
        Some((code, text))
    }
}

fn child(top: &Path, grants: &str, input: &[u8]) -> Output {
    let _ = fs::remove_file(top.join("code"));
    fs::write(top.join("input"), input).unwrap();
    Command::new(std::env::current_exe().unwrap())
        .args(["--exact", "child_run", "--nocapture", "--test-threads=1"])
        .env("SEGL_IO_CHILD", top)
        .env("SEGL_IO_GRANTS", grants)
        .stdin(fs::File::open(top.join("input")).unwrap())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .unwrap()
}

fn grant(g: &str) -> Grant {
    match g.split_once('=') {
        Some((id, a)) => Grant {
            id: id.into(),
            args: vec![("area".into(), Some(a.into()))],
        },
        None => Grant {
            id: g.into(),
            args: vec![],
        },
    }
}

/// Only does something when `child` started it.
#[test]
fn child_run() {
    let Some(top) = std::env::var_os("SEGL_IO_CHILD").map(PathBuf::from) else {
        return;
    };
    let gs: Vec<Grant> = std::env::var("SEGL_IO_GRANTS")
        .unwrap()
        .split(',')
        .filter(|g| !g.is_empty())
        .map(grant)
        .collect();
    let mut areas = vec![];
    if gs.iter().any(|g| !g.args.is_empty()) {
        areas.push(("data".to_string(), top.join("data")));
    }
    let a = Admitted {
        purpose: "test".into(),
        kind: "program".into(),
        profile: "server".into(),
        permissions: gs.len() as u64,
        grants: gs,
        dependencies: 0,
        bridges: 0,
        hardening_off: 0,
        builds: 1,
        program: fs::read(top.join("first_program/first_program")).unwrap(),
    };
    match segl_loader::load_areas(b"", |_| Ok(a), &areas, &|| ()) {
        Ok(o) => fs::write(top.join("code"), o.report().0.to_string()).unwrap(),
        Err(Refusal::Sandbox(w)) => eprintln!("NOT RUN: {w}"),
        Err(e) => panic!("{e}"),
    }
}

const CALLS: [(&str, &str); 5] = [
    ("requires console.write", "Console.write(\"x\", 1s)"),
    ("requires console.read", "Console.read_line(10, 1s)"),
    (
        "requires storage.read(area => \"data\")",
        "Storage.read(\"data\", \"a\", 10, 1s)",
    ),
    (
        "requires storage.write(area => \"data\")",
        "Storage.create(\"data\", \"a\", \"x\", 1s)",
    ),
    (
        "requires storage.write(area => \"data\")",
        "Storage.replace(\"data\", \"a\", \"x\", 1s)",
    ),
];

#[test]
fn t43_1_each_call_needs_its_permission() {
    for (req, call) in CALLS {
        let body = format!("let _ := {call}");
        Tmp::main(req, &body).prog();
        Tmp::main("", &body).refused("E0601");
        let others: Vec<&str> = ALL.lines().filter(|l| *l != req).collect();
        Tmp::main(&others.join("\n"), &body).refused("E0601");
        if req.contains("area") {
            Tmp::main(&req.replace("data", "other"), &body).refused("E0601");
        }
        Tmp::new(
            "",
            &format!("fn main() is\nend\ntest \"t\" is\n{body}\nend"),
        )
        .refused("E0601");
    }
}

#[test]
fn a12_permission_clauses() {
    for (req, code) in [
        ("requires storage.read", "E0604"),
        ("requires storage.write(path => \"data\")", "E0604"),
        (
            "requires storage.read(area => \"a\", area => \"b\")",
            "E0604",
        ),
        ("requires storage.read(area => \"../x\")", "E0604"),
        ("requires storage.read(area => \"Data\")", "E0604"),
        ("requires storage.read(area => \"\")", "E0604"),
        ("requires storage.read(area => 3)", "E0604"),
        ("requires console.write(area => \"a\")", "E0604"),
        ("requires console.read\nrequires console.read", "E0102"),
        (
            "requires storage.read(area => \"a\")\nrequires storage.read(area => \"a\")",
            "E0102",
        ),
    ] {
        Tmp::main(req, "").refused(code);
    }
    let many: String = (0..17)
        .map(|i| format!("requires storage.read(area => \"a{i}\")\n"))
        .collect();
    Tmp::main(&many, "").refused("E1003");
    Tmp::main(
        &many
            .replacen("a0\"", "a15\"", 1)
            .replacen("read", "write", 1),
        "",
    )
    .prog();
    Tmp::of("library", "requires console.write", "").lower().unwrap();
    for (kind, body) in [("service", "fn main() is\nend")] {
        let e = Tmp::of(kind, "requires console.write", body)
            .lower()
            .unwrap_err();
        assert!(e[0].message.starts_with("not supported yet"), "{e:?}");
    }
    let e = Tmp::main("requires net.connect", "").lower().unwrap_err();
    assert!(e[0].message.starts_with("not supported yet"), "{e:?}");
}

#[test]
fn t40_to_t49_misuse_is_refused() {
    for (body, code) in [
        ("let _ := String.from(1.5)", "E0201"),
        ("let _ := String.from(1s)", "E0201"),
        ("let _ := String.from((1, 2))", "E0201"),
        ("let mut s := String.new()\ns.push(())", "E0201"),
        ("let s := String.new()\ns.push(1)", "E0302"),
        (
            "let a := \"data\"\nlet _ := Storage.read(a, \"f\", 1, 1s)",
            "E0201",
        ),
        ("let _ := Console", "E0201"),
        ("let _ := Console.write(\"x\")", "E0201"),
        ("let _ := Console.write(1, 1s)", "E0201"),
        ("let _ := Console.open()", "E0101"),
        ("let _ := Console.test_output()", "E0201"),
        ("let _ := Console.test_input(\"x\")", "E0201"),
        (
            "let _ := Storage.test_file(\"data\", \"f\", \"x\")",
            "E0201",
        ),
    ] {
        let e = Tmp::main(ALL, body).lower().expect_err(body);
        assert!(e.iter().any(|e| e.code == code), "{body}: {e:?}");
    }
    for (body, code) in [
        ("fn f(c: Console) is\nend", "E0201"),
        ("type Storage is range 0 .. 1", "E0102"),
        ("type Io_Error is range 0 .. 1", "E0102"),
        (
            "protected P is\nfn g(&self) is\nlet _ := Console.write(\"x\", 1s)\nend\nend",
            "E0503",
        ),
        (
            "fn h() -> bool is\nreturn Console.write(\"x\", 1s).is_ok()\nend\nfn f()\npre h()\nis\nend",
            "E0401",
        ),
    ] {
        Tmp::new(ALL, &format!("fn main() is\nend\n{body}")).refused(code);
    }
}

#[test]
fn t44_names_shared_with_other_enums() {
    let t = Tmp::new(
        ALL,
        "type Mine is enum
Failed
end
fn main() is
end
test \"t\" is
let a := Timeout
let b: Channel_Error := a
assert(a == b)
let c: Io_Error := Timeout
assert(c == Io_Error.Timeout)
let d := Failed
let e: Mine := d
let f: Io_Error := Failed
assert(f == Io_Error.Failed)
end",
    );
    agree(&t, &t.prog());
}

fn agree(t: &Tmp, p: &Program) {
    for r in run_sir(p).unwrap() {
        assert!(r.fault.is_none(), "{:?}", r.fault);
    }
    assert_eq!(run_main(p).unwrap(), End::Normal);
    let mut es: Vec<Entry> = (0..p.functions.len())
        .filter(|&i| p.functions[i].kind == FnKind::Test)
        .map(Entry)
        .collect();
    es.push(Entry(p.main.unwrap()));
    let exe = t.0.join("tests");
    link_tests(p, &es, &exe).unwrap();
    for i in 0..es.len() {
        let o = common::start(Command::new(&exe).arg(i.to_string())).unwrap();
        assert!(
            o.status.success() && o.stderr.is_empty(),
            "{i}: {}",
            String::from_utf8_lossy(&o.stderr)
        );
    }
}

#[test]
fn t48_1_interpreter_and_native_code_agree() {
    let t = Tmp::main("", "");
    for n in ["T46-1", "T48-1"] {
        let p = lower_path(&root().join("tests/projects").join(n)).unwrap();
        agree(&t, &p);
        fs::remove_file(t.0.join("tests")).unwrap();
    }
}

#[test]
fn t48_imitation_limits_input_and_output() {
    let t = Tmp::new(
        ALL,
        &format!(
            "fn main() is
end
{HELPERS}
test \"limits\" is
let mut s := String.from(\"0123456789abcdef\")
for i in 1 .. 12 loop
   let c := String.from(s.as_str())
   s.push(c.as_str())
end
for i in 1 .. 200 loop
   assert(Console.write(s.as_str(), 1s).is_ok())
end
let mut hit := false
for i in 1 .. 100 loop
   match Console.write(s.as_str(), 1s) is
      when Ok(_) => ()
      when Err(e) =>
         assert(e == Limit)
         hit := true
   end
end
assert(hit)
for i in 1 .. 256 loop
   assert(Console.test_input(s.as_str()).is_ok())
end
assert(done(Console.test_input(\"x\")) == Limit)
assert(done(Storage.test_file(\"data\", \"..\", \"x\")) == Invalid_Name)
end"
        ),
    );
    agree(&t, &t.prog());
}

#[test]
fn checkers_refuse_io_without_permission() {
    let mut p = Tmp::main(ALL, "let _ := Storage.read(\"data\", \"a\", 1, 1s)").prog();
    assert!(p.display().contains("storage.read"));
    p.shared.permissions.retain(|g| g.id != "storage.read");
    assert!(check_sir(&p).is_err());
    assert!(recheck(&p).is_err());
    let mut p = Tmp::new(
        ALL,
        "fn main() is\nend\ntest \"t\" is\nlet _ := Console.test_output()\nend",
    )
    .prog();
    let f = p
        .functions
        .iter_mut()
        .find(|f| f.kind == FnKind::Test)
        .unwrap();
    f.kind = FnKind::User;
    assert!(check_sir(&p).is_err());
    assert!(recheck(&p).is_err());
}

#[test]
fn j19_pack_writes_permissions() {
    let t = Tmp::main(
        "requires storage.write(area => \"data\")\nrequires storage.read(area => \"b\")\nrequires console.write -- shown\nrequires storage.read(area => \"a\")",
        "",
    );
    t.build();
    let (m, _) = fixtures::parts(&t.pack().unwrap());
    let man = parse_manifest(&m, BuildKind::Test).unwrap();
    let e = |id: &str, a: Option<&str>| PermissionEntry {
        id: id.into(),
        area: a.map(String::from),
    };
    let want = encode_manifest_with(
        &man,
        &[
            e("console.write", None),
            e("storage.read", Some("a")),
            e("storage.read", Some("b")),
            e("storage.write", Some("data")),
        ],
        man.source_hash,
        segl_compiler::VERSION,
        &format!(
            "cranelift {}",
            segl_compiler::native::backend("linux-x86_64")
                .unwrap()
                .name()
                .trim_start_matches("cranelift ")
        ),
    );
    assert_eq!(m, want);
    for bad in [
        "requires gpio.write",
        "requires storage.read",
        "requires storage.read(area => \"../x\")",
        "requires console.write\nrequires console.write",
        "requires  console.write",
        "requires\nconsole.write",
        "requires console.write(area => \"a\")",
        "requires storage.read(area => \"a\", area => \"b\")",
    ] {
        t.spec(bad);
        let e = t.pack().unwrap_err();
        assert!(e.starts_with("E1104"), "{bad}: {e}");
    }
    let l = Tmp::of("library", "requires console.write", "");
    l.pack().unwrap();
    let e = pack_project(&l.dir(), BuildKind::Release).unwrap_err().to_string();
    assert!(e.starts_with("E1104"), "{e}");
    let l = Tmp::of("library", "-- requires console.write", "");
    l.pack().unwrap();
}

#[test]
fn t43_2_missing_in_the_manifest_is_denied() {
    let t = Tmp::main(
        ALL,
        "assert(done(Storage.create(\"data\", \"a\", \"x\", 5s)) == Denied)
assert(done(Storage.replace(\"data\", \"a\", \"x\", 5s)) == Denied)
assert(code(Storage.read(\"data\", \"a\", 5, 5s)) == Denied)
assert(code(Console.read_line(5, 5s)) == Denied)
assert(Console.write(\"\", 5s).is_ok())",
    );
    t.build();
    let (m, p) = fixtures::parts(&t.pack().unwrap());
    let man = parse_manifest(&m, BuildKind::Test).unwrap();
    let only = [PermissionEntry {
        id: "console.write".into(),
        area: None,
    }];
    let m = encode_manifest_with(&man, &only, man.source_hash, "0.0.0", "none");
    let c = fixtures::signed("test-a", &m, &p);
    let k = |n: &str| fs::read(root().join("tests/keys").join(n)).unwrap();
    let reg = Registry::embedded().unwrap();
    let r = load_bytes_with(
        VerifyInput {
            container: &c,
            policy: &k("test-policy.cbor"),
            policy_sig: &k("test-policy.cbor.sig"),
            root_key: &k("test-a.pair"),
            target: None,
            kind: BuildKind::Test,
            registry: &reg,
        },
        &[],
        &|| (),
    );
    match r {
        Err(Refusal::Sandbox(w)) => {
            let _ = writeln!(std::io::stderr(), "NOT RUN: {w}");
        }
        r => assert_eq!(r, Ok(Outcome::Exit(0))),
    }
}

const GRANTS: &str = "console.write,console.read,storage.read=data,storage.write=data";

#[test]
fn built_program_uses_the_broker() {
    let t = Tmp::main(
        ALL,
        "let line := text(Console.read_line(100, 5s))
assert(line.as_str() == \"hello\")
assert(code(Console.read_line(2, 5s)) == Too_Large)
assert(code(Console.read_line(10, 5s)) == Invalid_Text)
assert(code(Console.read_line(10, 5s)) == End_Of_Input)
assert(Console.write(\"\\x1b[2J\", 5s).is_ok())
assert(Console.write(line.as_str(), 5s).is_ok())
assert(code(Console.read_line(70000, 5s)) == Too_Large)
assert(code(Storage.read(\"data\", \"in\", 2, 5s)) == Too_Large)
assert(code(Storage.read(\"data\", \"in\", 2000000, 5s)) == Too_Large)
assert(code(Storage.read(\"data\", \"bin\", 10, 5s)) == Invalid_Text)
assert(code(Storage.read(\"data\", \"link\", 10, 5s)) == Not_A_File)
assert(code(Storage.read(\"data\", \"../input\", 10, 5s)) == Invalid_Name)
assert(code(Storage.read(\"data\", \"/etc/passwd\", 10, 5s)) == Invalid_Name)
assert(code(Storage.read(\"data\", \"none\", 10, 5s)) == Not_Found)
let mut long := String.new()
for i in 1 .. 1100 loop
   long.push(\"x\")
end
assert(code(Storage.read(\"data\", long.as_str(), 10, 5s)) == Invalid_Name)
let s := text(Storage.read(\"data\", \"sub/in\", 10, 5s))
assert(Storage.create(\"data\", \"out\", s.as_str(), 5s).is_ok())
assert(done(Storage.create(\"data\", \"out\", \"y\", 5s)) == Exists)
assert(Storage.replace(\"data\", \"in\", \"new\", 5s).is_ok())
assert(Storage.create(\"data\", \"empty\", \"\", 5s).is_ok())
assert(text(Storage.read(\"data\", \"empty\", 0, 5s)).len() == 0)",
    );
    t.build();
    let d = t.data();
    fs::create_dir(d.join("sub")).unwrap();
    fs::write(d.join("in"), "abc").unwrap();
    fs::write(d.join("sub/in"), "inner").unwrap();
    fs::write(d.join("bin"), [0xff, 0xfe]).unwrap();
    std::os::unix::fs::symlink("in", d.join("link")).unwrap();
    if let Some((_, out)) = t.run(GRANTS, b"hello\r\nlong\n\xff\n") {
        assert_eq!(out, "| \u{fffd}[2J\n| hello\n");
        assert_eq!(fs::read(d.join("out")).unwrap(), b"inner");
        assert_eq!(fs::read(d.join("in")).unwrap(), b"new");
    }
}

#[test]
fn t46_1_tasks_share_the_broker() {
    let src = root().join("tests/projects/T46-1/test.segl");
    let body = fs::read_to_string(src).unwrap();
    let body = body
        .trim()
        .strip_prefix("container body Test")
        .unwrap()
        .strip_suffix("end")
        .unwrap();
    let t = Tmp::new(ALL, body);
    t.build();
    if t.run(GRANTS, b"").is_some() {
        assert_eq!(fs::read_dir(t.data()).unwrap().count(), 80);
    }
}

#[test]
fn t46_without_a_broker_calls_are_unavailable() {
    let t = Tmp::main(
        ALL,
        "assert(done(Console.write(\"x\", 1s)) == Unavailable)
assert(code(Storage.read(\"data\", \"a\", 5, 1s)) == Unavailable)",
    );
    t.build();
    let exe = t.dir().join("first_program");
    let o = common::start(&mut Command::new(&exe)).unwrap();
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));

    // A stand-in broker that reads the header and stops.
    for answer in [
        &b""[..],
        b"SGR1\0\0",
        b"XXXX\0\0\0\0\0\0\0\0",
        b"SGR1\x63\0\0\0\0\0\0\0",
        b"SGR1\0\0\0\0\x05\0\0\0abcde",
    ] {
        let (ours, theirs) = UnixStream::pair().unwrap();
        let answer = answer.to_vec();
        let h = std::thread::spawn(move || {
            use std::io::Read;
            let mut ours = ours;
            let mut head = [0u8; 32];
            ours.read_exact(&mut head).unwrap();
            assert_eq!(&head[..5], b"SGB1\x01");
            ours.write_all(&answer).unwrap();
            if !answer.is_empty() && answer.len() > 6 {
                // Keeps the connection open: the runtime must give it up.
                let mut rest = vec![];
                let _ = ours.read_to_end(&mut rest);
                assert!(rest.len() <= 1, "a second request was sent");
            }
        });
        let o = Command::new("bash")
            .args(["-c", "exec -a segl-broker \"$0\" 4<&0 0</dev/null"])
            .arg(&exe)
            .stdin(Stdio::from(std::os::fd::OwnedFd::from(theirs)))
            .output()
            .unwrap();
        assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
        h.join().unwrap();
    }
}

#[test]
fn io_runtime_follows_the_unsafe_rule() {
    let dir = root().join("tools/segl-rt");
    let t = Tmp::main("", "");
    for cfg in ["--cfg tasks --cfg io", "--cfg tasks --cfg io --cfg count", "--cfg io", "--cfg io --cfg count", "--cfg text", "--cfg tasks --cfg text"] {
        let o = Command::new("cargo")
            .env("CARGO_TARGET_DIR", t.0.join("clippy"))
            .env("RUSTFLAGS", cfg)
            .current_dir(&dir)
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
    }
    assert!(!fs::read_to_string(dir.join("src/io.rs"))
        .unwrap()
        .contains("unsafe"));
}

#[test]
fn notes_example_runs_with_the_test_policy() {
    let t = Tmp::main("", "");
    let d = t.0.join("notes");
    fs::create_dir(&d).unwrap();
    for e in fs::read_dir(root().join("examples/notes")).unwrap() {
        let e = e.unwrap();
        fs::copy(e.path(), d.join(e.file_name())).unwrap();
    }
    segl_compiler::native::build(&segl_compiler::compile(&d).unwrap()).unwrap();
    let c = fs::read(pack_project(&d, BuildKind::Test).unwrap()).unwrap();
    let (m, p) = fixtures::parts(&c);
    let c = fixtures::signed("test-a", &m, &p);
    let k = |n: &str| fs::read(root().join("tests/keys").join(n)).unwrap();
    let reg = Registry::embedded().unwrap();
    fs::write(t.data().join("notes.txt"), "one two\nthree\n").unwrap();
    let out = t.0.join("out");
    fs::create_dir(&out).unwrap();
    let r = load_bytes_with(
        VerifyInput {
            container: &c,
            policy: &k("test-policy.cbor"),
            policy_sig: &k("test-policy.cbor.sig"),
            root_key: &k("test-a.pair"),
            target: None,
            kind: BuildKind::Test,
            registry: &reg,
        },
        &[("input".into(), t.data()), ("output".into(), out.clone())],
        &|| (),
    );
    match r {
        Err(Refusal::Sandbox(w)) => {
            let _ = writeln!(std::io::stderr(), "NOT RUN: {w}");
        }
        r => {
            assert_eq!(r, Ok(Outcome::Exit(0)));
            assert_eq!(
                fs::read_to_string(out.join("report.txt")).unwrap(),
                "lines: 2\nwords: 3\n"
            );
        }
    }
}

#[test]
fn j53_runtime_follows_what_the_program_uses() {
    let has = |b: &[u8]| b.windows(5).any(|w| w == b"Segl\0");
    let text = "let s := String.from(42)\nassert(s.len() == 2)";
    let io = "assert(Console.write(\"x\", 1s).is_ok())";
    let w = "requires console.write";
    let t = Tmp::main("", text);
    assert!(!t.prog().needs_tasks() && !has(&t.build()));
    assert!(t.run("", b"").is_none_or(|r| r.0 == 0));
    let t = Tmp::main(w, &format!("{text}\n{io}"));
    assert!(!t.prog().needs_tasks() && !has(&t.build()));
    assert!(t.run("console.write", b"").is_none_or(|r| r.1 == "| x\n"));
    let t = Tmp::main(w, &format!("let _ := Instant.now()\n{io}"));
    assert!(t.prog().needs_tasks() && has(&t.build()));
    assert!(t.run("console.write", b"").is_none_or(|r| r.1 == "| x\n"));
    let t = Tmp::main("", &format!("let _ := Instant.now()\n{text}"));
    assert!(has(&t.build()));
    assert!(t.run("", b"").is_none_or(|r| r.0 == 0));
}

/// Links each runtime with a stand-in for generated code that tries `clone`.
#[test]
fn run16_basic_and_broker_runtimes_cannot_create_threads() {
    let t = Tmp::main("", "");
    let run = |c: &mut Command| {
        let o = c.current_dir(&t.0).output().unwrap();
        assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    };
    fs::write(t.0.join("p.s"), ".intel_syntax noprefix\n.text\n.globl segl_start\nsegl_start:\nmov eax, 56\nmov edi, 0x50f00\nlea rsi, [rip+top]\nxor edx, edx\nxor r10d, r10d\nxor r8d, r8d\nsyscall\ntest rax, rax\njnz 1f\nmov eax, 60\nxor edi, edi\nsyscall\n1:\nxor eax, eax\nret\n.bss\n.balign 16\n.skip 4096\ntop:\n.skip 16\n.section .note.GNU-stack,\"\",@progbits\n").unwrap();
    run(Command::new("as").args(["p.s", "-o", "p.o"]));
    for (cfg, grants) in [(&[][..], ""), (&["--cfg", "text"], ""), (&["--cfg", "io"], "console.write")] {
        run(Command::new("rustc")
            .args(["--crate-type", "lib", "--edition", "2021", "--emit", "obj", "-C", "panic=abort"])
            .args(["-C", "opt-level=2", "-C", "relocation-model=pic", "-o", "rt.o"])
            .args(cfg)
            .arg(root().join("tools/segl-rt/src/lib.rs")));
        let exe = t.dir().join("first_program");
        run(Command::new("ld")
            .args(["-pie", "--no-dynamic-linker", "-static", "-e", "_start", "rt.o", "p.o", "-o"])
            .arg(&exe));
        let o = child(&t.0, grants, b"");
        let err = String::from_utf8_lossy(&o.stderr);
        if err.contains("NOT RUN") {
            let _ = writeln!(std::io::stderr(), "{err}");
            return;
        }
        assert_eq!(fs::read_to_string(t.0.join("code")).unwrap(), "5", "{err}");
    }
}

#[test]
fn run17_fault_report_is_shown_without_permissions() {
    let t = Tmp::main("", "assert(false)");
    t.build();
    let o = child(&t.0, "", b"");
    let err = String::from_utf8_lossy(&o.stderr);
    if err.contains("NOT RUN") {
        let _ = writeln!(std::io::stderr(), "{err}");
        return;
    }
    assert_eq!(fs::read_to_string(t.0.join("code")).unwrap(), "1");
    assert!(err.starts_with("| F-") && err.contains("First_Program"), "{err}");
}
