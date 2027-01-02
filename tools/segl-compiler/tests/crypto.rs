//! The `Crypto` module and bytes in `Storage` (section 16.13).
#![cfg(all(target_os = "linux", target_arch = "x86_64"))]

mod common;
#[path = "../../segl-container/tests/common/mod.rs"]
mod fixtures;

use std::fs;
use std::io::{Read, Write};
use std::os::fd::OwnedFd;
use std::os::unix::fs::FileExt;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use segl_compiler::native::{link_tests, Entry};
use segl_compiler::sir::*;
use segl_compiler::{check_own, check_sir, lower_path, recheck, run_main, run_sir, End};

struct Tmp(PathBuf);
impl Drop for Tmp {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

const ALL: &str = "requires crypto.use
requires console.write
requires console.read
requires storage.read(area => \"data\")
requires storage.write(area => \"data\")";

const LIB: &str = r#"
fn bytes(r: Result<Vec<u8>, Crypto_Error>) -> Vec<u8> is
   match r is
      when Ok(x) => return x
      when Err(_) =>
         assert(false)
         return Vec.new()
   end
end
fn text(r: Result<String, Crypto_Error>) -> String is
   match r is
      when Ok(x) => return x
      when Err(_) =>
         assert(false)
         return String.new()
   end
end
fn why<T>(r: Result<T, Crypto_Error>) -> Crypto_Error is
   match r is
      when Ok(_) =>
         assert(false)
         return Failed
      when Err(e) => return e
   end
end
fn key() -> Seal_Key is
   match Crypto.new_key() is
      when Ok(k) => return k
      when Err(_) =>
         assert(false)
         return key()
   end
end
fn word(s: str) -> Secret<String> is
   return Secret.new(String.from(s))
end
fn pass(s: str, salt: &Vec<u8>) -> Password_Key is
   let p := word(s)
   match Crypto.key_from_password(&p, salt) is
      when Ok(k) => return k
      when Err(_) =>
         assert(false)
         return pass(s, salt)
   end
end
fn nth(v: &Vec<u8>, i: usize) -> u8 is
   match v.get(i) is
      when Some(b) => return *b
      when None =>
         assert(false)
         return 0
   end
end
fn same(a: &Vec<u8>, b: &Vec<u8>) -> bool is
   if a.len() != b.len() then
      return false
   end
   let mut i: usize := 0
   while i < a.len() loop
      if nth(a, i) != nth(b, i) then
         return false
      end
      i := i + 1
   end
   return true
end
fn flip(a: &Vec<u8>, n: usize) -> Vec<u8> is
   let mut v: Vec<u8> := Vec.new()
   let mut i: usize := 0
   while i < a.len() loop
      if i == n then
         v.push(nth(a, i) ^ 1)
      else
         v.push(nth(a, i))
      end
      i := i + 1
   end
   return v
end
fn long(n: usize) -> String is
   let mut s := String.new()
   let mut i: usize := 0
   while i < n loop
      s.push("x")
      i := i + 1
   end
   return s
end
fn file(n: str) -> Vec<u8> is
   match Storage.read_bytes("data", n, 1048576, 10s) is
      when Ok(x) => return x
      when Err(_) =>
         assert(false)
         return Vec.new()
   end
end
"#;

/// Holds for the stand-in and for the real broker.
const ROUND: &str = r#"
fn round() is
   let k := key()
   let k2 := key()
   let a := bytes(Crypto.seal(&k, "hello", "one"))
   let b := bytes(Crypto.seal(&k, "hello", "one"))
   assert(not same(&a, &b))
   assert(text(Crypto.open(&k, &a, "one")).as_str() == "hello")
   assert(why(Crypto.open(&k, &a, "two")) == Refused)
   assert(why(Crypto.open(&k2, &a, "one")) == Crypto_Error.Refused)
   assert(why(Crypto.open(&k, &b, "two")) == Refused)
   assert(why(Crypto.open_bytes(&k, &a, "one")) == Refused)
   assert(why(Crypto.open_secret(&k, &a, "one")) == Refused)
   assert(why(Crypto.salt_of(&a)) == Refused)
   let mut i: usize := 0
   while i < a.len() loop
      let c := flip(&a, i)
      assert(why(Crypto.open(&k, &c, "one")) == Refused)
      i := i + 7
   end
   let mut cut := flip(&a, 1000)
   let _ := cut.pop()
   assert(why(Crypto.open(&k, &cut, "one")) == Refused)
   let empty: Vec<u8> := Vec.new()
   assert(why(Crypto.open(&k, &empty, "one")) == Refused)
   let e := bytes(Crypto.seal(&k, &empty, "one"))
   assert(bytes(Crypto.open_bytes(&k, &e, "one")).len() == 0)
   let r := bytes(Crypto.random_bytes(200))
   assert(r.len() == 200)
   let d := bytes(Crypto.seal(&k, &r, "one"))
   let back := bytes(Crypto.open_bytes(&k, &d, "one"))
   assert(same(&r, &back))
   let s := word("inside")
   let h := bytes(Crypto.seal_secret(&k, &s, "one"))
   assert(why(Crypto.open(&k, &h, "one")) == Refused)
   match Crypto.open_secret(&k, &h, "one") is
      when Ok(x) => assert(x == s)
      when Err(_) => assert(false)
   end
   let w := bytes(Crypto.seal_key(&k, &k2, "one"))
   match Crypto.open_key(&k, &w, "one") is
      when Ok(x) =>
         let z := bytes(Crypto.seal(&x, "again", "one"))
         assert(text(Crypto.open(&k2, &z, "one")).as_str() == "again")
      when Err(_) => assert(false)
   end
   let salt := bytes(Crypto.random_bytes(16))
   let p := pass("correct horse", &salt)
   let f := bytes(Crypto.seal(&p, "note", "one"))
   assert(Storage.create_bytes("data", "note", &f, 10s).is_ok())
   assert(Storage.create_bytes("data", "note", &f, 10s).is_err())
   let g := file("note")
   assert(same(&f, &g))
   let salt2 := bytes(Crypto.salt_of(&g))
   assert(same(&salt, &salt2))
   let q := pass("correct horse", &salt2)
   assert(text(Crypto.open(&q, &g, "one")).as_str() == "note")
   let o := pass("wrong horse", &salt2)
   assert(why(Crypto.open(&o, &g, "one")) == Refused)
   assert(why(Crypto.open(&k, &g, "one")) == Refused)
   assert(why(Crypto.open(&q, &a, "one")) == Refused)
   assert(why(Crypto.seal(&k, "x", "")) == Invalid_Input)
   assert(why(Crypto.seal(&k, "x", long(257).as_str())) == Too_Large)
   assert(why(Crypto.random_bytes(0)) == Crypto_Error.Invalid_Input)
   assert(why(Crypto.random_bytes(1025)) == Crypto_Error.Too_Large)
   assert(why(Crypto.key_from_password(&s, &r)) == Invalid_Input)
   let none := Secret.new(String.new())
   assert(why(Crypto.key_from_password(&none, &salt)) == Invalid_Input)
end
"#;

impl Tmp {
    fn new(req: &str, body: &str) -> Tmp {
        static N: AtomicUsize = AtomicUsize::new(0);
        let top = std::env::temp_dir().join(format!(
            "seglc-crypto-{}-{}",
            std::process::id(),
            N.fetch_add(1, Ordering::SeqCst)
        ));
        let d = top.join("first_program");
        fs::create_dir_all(&d).unwrap();
        fs::create_dir_all(top.join("data")).unwrap();
        fs::create_dir_all(top.join("tmp")).unwrap();
        fs::write(
            d.join("segl.toml"),
            "kind = \"program\"\ntargets = [\"linux-x86_64\"]\n",
        )
        .unwrap();
        fs::write(
            d.join("first_program.spec.segl"),
            format!("container First_Program version 1.0.0\nprofile server\n{req}\nend\n"),
        )
        .unwrap();
        fs::write(
            d.join("first_program.segl"),
            format!("container body First_Program\n{body}\nend\n"),
        )
        .unwrap();
        Tmp(top)
    }
    fn main(body: &str) -> Tmp {
        Tmp::new(ALL, &format!("{LIB}\nfn main() is\n{body}\nend"))
    }
    fn dir(&self) -> PathBuf {
        self.0.join("first_program")
    }
    fn prog(&self) -> Program {
        lower_path(&self.dir()).unwrap_or_else(|e| panic!("{e:?}"))
    }
    fn refused(&self, code: &str) {
        let e = lower_path(&self.dir()).expect_err("accepted");
        assert!(e.iter().any(|e| e.code == code), "want {code}: {e:?}");
    }
    fn exe(&self) -> PathBuf {
        self.dir().join("first_program")
    }
    fn build(&self) -> PathBuf {
        let c = segl_compiler::compile(&self.dir()).unwrap_or_else(|e| panic!("{e:?}"));
        segl_compiler::native::build(&c).unwrap()
    }
    fn start(&self, grants: &str, input: &[u8]) -> Child {
        fs::write(self.0.join("input"), input).unwrap();
        Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "child_run", "--nocapture", "--test-threads=1"])
            .env("SEGL_CRYPTO_CHILD", &self.0)
            .env("SEGL_CRYPTO_GRANTS", grants)
            .env("TMPDIR", self.0.join("tmp"))
            .stdin(fs::File::open(self.0.join("input")).unwrap())
            .stdout(fs::File::create(self.0.join("out")).unwrap())
            .stderr(fs::File::create(self.0.join("err")).unwrap())
            .spawn()
            .unwrap()
    }
    /// Exit code and everything printed, or `None` without a sandbox.
    fn finish(&self, mut c: Child) -> Option<(i32, String)> {
        c.wait().unwrap();
        let all = fs::read_to_string(self.0.join("out")).unwrap()
            + &fs::read_to_string(self.0.join("err")).unwrap();
        let code = fs::read_to_string(self.0.join("code")).unwrap_or_else(|_| panic!("{all}"));
        if code.starts_with("NOT RUN") {
            let _ = writeln!(std::io::stderr(), "{code}");
            return None;
        }
        Some((code.parse().unwrap(), all))
    }
    fn run(&self, grants: &str, input: &[u8]) -> Option<(i32, String)> {
        self.finish(self.start(grants, input))
    }
}

const GRANTS: &str = "crypto.use,console.write,console.read,storage.read=data,storage.write=data";

/// Only does something when `start` started it.
#[test]
fn child_run() {
    let Some(top) = std::env::var_os("SEGL_CRYPTO_CHILD").map(PathBuf::from) else {
        return;
    };
    let gs: Vec<segl_loader::Grant> = std::env::var("SEGL_CRYPTO_GRANTS")
        .unwrap()
        .split(',')
        .map(|g| match g.split_once('=') {
            Some((id, a)) => segl_loader::Grant {
                id: id.into(),
                args: vec![("area".into(), Some(a.into()))],
            },
            None => segl_loader::Grant {
                id: g.into(),
                args: vec![],
            },
        })
        .collect();
    let mut areas = vec![];
    if let Some((_, Some(a))) = gs.iter().find_map(|g| g.args.first()) {
        areas.push((a.clone(), top.join("data")));
    }
    let a = segl_loader::Admitted {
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
    let r = segl_loader::load_crypto(
        b"",
        |_| Ok(a),
        &areas,
        &|| (),
        &segl_container::helper::crypto_broker,
    );
    let code = match r {
        Ok(o) => {
            let (c, m) = o.report();
            eprintln!("{}", m.unwrap_or_default());
            c.to_string()
        }
        Err(segl_loader::Refusal::Sandbox(w)) if !w.contains("crypto") => format!("NOT RUN: {w}"),
        Err(e) => panic!("{e}"),
    };
    fs::write(top.join("code"), code).unwrap();
}

fn agree(t: &Tmp) {
    let p = t.prog();
    for r in run_sir(&p).unwrap() {
        assert!(r.fault.is_none(), "{:?}", r.fault);
    }
    assert_eq!(run_main(&p).unwrap(), End::Normal);
    let mut es: Vec<Entry> = (0..p.functions.len())
        .filter(|&i| p.functions[i].kind == FnKind::Test)
        .map(Entry)
        .collect();
    es.push(Entry(p.main.unwrap()));
    let exe = t.0.join("tests");
    link_tests(&p, &es, &exe).unwrap();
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
fn cr10_stand_in_agrees() {
    let body = format!(
        r#"{LIB}{ROUND}
fn main() is
   round()
end
test "round" is
   round()
end
test "fixed values" is
   let r := bytes(Crypto.random_bytes(8))
   assert(nth(&r, 0) == 1 and nth(&r, 1) == 0)
   let k := key()
   let a := bytes(Crypto.seal(&k, "visible", "c"))
   let mark := "FAKE-NOT-ENCRYPTED"
   let mut i: usize := 0
   while i < mark.len() loop
      match mark.byte(i) is
         when Some(m) => assert(nth(&a, i) == m)
         when None => assert(false)
      end
      i := i + 1
   end
   assert(nth(&a, a.len() - 1) == 101)
end
test "limits" is
   let salt := bytes(Crypto.random_bytes(16))
   let s := word("pw")
   for i in 1 .. 100 loop
      assert(Crypto.key_from_password(&s, &salt).is_ok())
   end
   assert(why(Crypto.key_from_password(&s, &salt)) == Limit)
   let mut big: Vec<u8> := Vec.new()
   let mut i: usize := 0
   while i < 1048577 loop
      big.push(200)
      i := i + 1
   end
   let k := key()
   assert(why(Crypto.seal(&k, &big, "c")) == Too_Large)
   assert(Storage.replace_bytes("data", "big", &big, 1s).is_err())
   let _ := big.pop()
   assert(Storage.replace_bytes("data", "big", &big, 1s).is_ok())
   assert(file("big").len() == 1048576)
end"#
    );
    agree(&Tmp::new(ALL, &body));
    agree(&Tmp::new(ALL, &format!("{LIB}{ROUND}\nchannel C: i32 capacity 1\ntask T is\nround()\nlet _ := C.send(1, 10s)\nend\nfn main() is\nassert(C.receive(10s).is_ok())\nend")));
}

#[test]
fn cr6_misuse_is_refused() {
    Tmp::new("", "fn main() is\nlet _ := Crypto.new_key()\nend").refused("E0601");
    Tmp::new(
        "requires console.write",
        "fn main() is\nlet _ := Crypto.random_bytes(4)\nend",
    )
    .refused("E0601");
    Tmp::new("requires crypto.use(a => 1)", "fn main() is\nend").refused("E0604");
    Tmp::new(
        "requires crypto.use\nrequires crypto.use",
        "fn main() is\nend",
    )
    .refused("E0102");
    Tmp::new("requires crypto.use.use", "fn main() is\nend").refused("E0001");
    for (body, code) in [
        (
            "fn f(p: Password_Key) -> Seal_Key is\nreturn p\nend",
            "E0201",
        ),
        (
            "fn f(s: Secret<Vec<u8>>) is\nlet _ := Crypto.seal(&s, \"x\", \"c\")\nend",
            "E0201",
        ),
        (
            "fn f(k: Seal_Key) is\nlet _ := Crypto.seal(k, \"x\", \"c\")\nend",
            "E0201",
        ),
        (
            "fn f(k: Seal_Key) is\nlet _ := Crypto.seal(&k, 5, \"c\")\nend",
            "E0201",
        ),
        (
            "fn f(k: Seal_Key, p: Password_Key) is\nlet _ := Crypto.seal_key(&k, &p, \"c\")\nend",
            "E0201",
        ),
        (
            "fn f(k: Seal_Key, s: Secret<String>) is\nlet _ := Crypto.seal(&k, &s, \"c\")\nend",
            "E0305",
        ),
        (
            "fn f(k: Seal_Key, s: Secret<String>) is\nlet _ := Crypto.seal(&k, \"x\", s)\nend",
            "E0305",
        ),
        (
            "fn f(v: Vec<u8>) is\nlet _ := Crypto.key_from_password(\"x\", &v)\nend",
            "E0201",
        ),
        (
            "fn f(a: Seal_Key, b: Seal_Key) -> bool is\nreturn a == b\nend",
            "E0201",
        ),
        ("fn f(a: Secret<Seal_Key>) is\nend", "E0201"),
        ("fn f(a: Seal_Key) is\nlet s := Secret.new(a)\nend", "E0201"),
        (
            "fn f(a: Seal_Key) is\nlet s := String.from(a)\nend",
            "E0305",
        ),
        (
            "fn f(a: Seal_Key) is\nlet _ := Storage.create_bytes(\"data\", \"a\", &a, 1s)\nend",
            "E0305",
        ),
        ("fn f(a: Seal_Key) is\nlet s := a.0\nend", "E0201"),
        ("fn f(a: Seal_Key) is\nlet b := a\nlet c := a\nend", "E0301"),
        ("fn f(a: Crypto) is\nend", "E0201"),
        ("fn f() is\nlet _ := Crypto.choose()\nend", "E0101"),
        ("fn f() is\nlet _ := Crypto.new_key(1)\nend", "E0201"),
        ("fn f() is\nlet e := Refused\nend", "E0101"),
        ("type Seal_Key is range 0 .. 3", "E0102"),
        ("impl Copy for Seal_Key\nend", "E0201"),
        (
            "fn h() -> bool is\nreturn Crypto.new_key().is_ok()\nend\nfn f()\npre h()\nis\nend",
            "E0401",
        ),
    ] {
        let t = Tmp::new(ALL, &format!("fn main() is\nend\n{body}"));
        let e = lower_path(&t.dir()).expect_err(body);
        assert!(
            e.iter().any(|e| e.code == code),
            "{body}: want {code}: {e:?}"
        );
    }
}

fn insts(p: &mut Program) -> impl Iterator<Item = &mut InstKind> {
    p.functions
        .iter_mut()
        .flat_map(|f| &mut f.blocks)
        .flat_map(|b| &mut b.insts)
        .map(|i| &mut i.kind)
}

#[test]
fn cr6_checkers_guard_keys() {
    let good = Tmp::new(ALL, "fn f(k: &Seal_Key, s: &Secret<String>, d: &Vec<u8>) is\nlet _ := Crypto.open_secret(k, d, \"c\")\nlet _ := Crypto.seal_secret(k, s, \"c\")\nend\nfn main() is\nend").prog();
    let swap = |from: IoOp, to: IoOp| {
        let mut p = good.clone();
        for i in insts(&mut p) {
            if let InstKind::Call {
                callee: Callee::Sys(Sys::Io(op, _)),
                ..
            } = i
            {
                if *op == from {
                    *op = to;
                }
            }
        }
        assert_ne!(p, good);
        assert!(check_sir(&p).is_err());
        assert!(check_own(&p).is_err());
        assert!(recheck(&p).is_err());
    };
    swap(
        IoOp::Crypto(Crypt::Open(false, Content::Secret)),
        IoOp::Crypto(Crypt::Open(false, Content::Text)),
    );
    swap(
        IoOp::Crypto(Crypt::Open(false, Content::Secret)),
        IoOp::Crypto(Crypt::Open(true, Content::Secret)),
    );
    swap(
        IoOp::Crypto(Crypt::Seal(false, Content::Secret)),
        IoOp::Crypto(Crypt::Seal(false, Content::Text)),
    );
    let mut p = good.clone();
    p.shared.permissions.retain(|g| g.id != "crypto.use");
    assert!(check_sir(&p).is_err() && recheck(&p).is_err());
}

fn has(b: &[u8], x: &[u8]) -> bool {
    b.windows(x.len()).any(|w| w == x)
}

#[test]
fn built_program_uses_the_real_broker() {
    let t = Tmp::new(
        ALL,
        &format!(
            "{LIB}{ROUND}\nfn main() is\nround()\nlet _ := Console.write(\"finished\", 5s)\nend"
        ),
    );
    let exe = fs::read(t.build()).unwrap();
    // CR-11.
    assert!(!has(&exe, b"FAKE-NOT-ENCRYPTED"));
    let packed = fs::read(
        segl_container::pack::pack_project(&t.dir(), segl_container::BuildKind::Test).unwrap(),
    )
    .unwrap();
    let (m, _) = fixtures::parts(&packed);
    assert!(segl_container::manifest::permissions(&m)
        .unwrap()
        .iter()
        .any(|p| p.id == "crypto.use"));
    if let Some((c, out)) = t.run(GRANTS, b"") {
        assert_eq!(c, 0, "{out}");
        assert!(out.contains("| finished"));
        assert!(fs::read(t.0.join("data/note"))
            .unwrap()
            .starts_with(b"SEGLCRY2"));
    }
    let t = Tmp::new("requires crypto.use", "channel C: i32 capacity 2\ntask A is\nfor i in 1 .. 20 loop\nassert(Crypto.new_key().is_ok())\nend\nlet _ := C.send(1, 20s)\nend\ntask B is\nfor i in 1 .. 20 loop\nassert(Crypto.random_bytes(9).is_ok())\nend\nlet _ := C.send(1, 20s)\nend\nfn main() is\nassert(C.receive(20s).is_ok())\nassert(C.receive(20s).is_ok())\nend");
    t.build();
    if let Some((c, out)) = t.run("crypto.use", b"") {
        assert_eq!(c, 0, "{out}");
    }
}

#[test]
fn cr13_bytes_in_storage() {
    let t = Tmp::main(
        r#"let mut v: Vec<u8> := Vec.new()
v.push(0)
v.push(255)
v.push(10)
assert(Storage.create_bytes("data", "b", &v, 5s).is_ok())
assert(Storage.create_bytes("data", "b", &v, 5s).is_err())
assert(Storage.read("data", "b", 10, 5s).is_err())
assert(Storage.read_bytes("data", "b", 2, 5s).is_err())
assert(Storage.read_bytes("data", "../input", 9, 5s).is_err())
let w := file("b")
assert(same(&v, &w))
v.push(7)
assert(Storage.replace_bytes("data", "b", &v, 5s).is_ok())"#,
    );
    t.build();
    if let Some((c, out)) = t.run(GRANTS, b"") {
        assert_eq!(c, 0, "{out}");
        assert_eq!(fs::read(t.0.join("data/b")).unwrap(), [0, 255, 10, 7]);
    }
}

/// A hand-made program that sends `r` on descriptor 5 and then waits.
fn handmade(r: &[u8]) -> Vec<u8> {
    let mut c = vec![0xbf, 5, 0, 0, 0, 0x48, 0x8d, 0x35, 0, 0, 0, 0, 0xba];
    c.extend((r.len() as u32).to_le_bytes());
    c.extend([0xb8, 1, 0, 0, 0, 0x0f, 0x05]);
    // read(5, rsp, 12), then loop for ever.
    c.extend([
        0x48, 0x89, 0xe6, 0xba, 12, 0, 0, 0, 0x31, 0xc0, 0x0f, 0x05, 0xeb, 0xfe,
    ]);
    let off = (c.len() - 12) as u32;
    c[8..12].copy_from_slice(&off.to_le_bytes());
    c.extend(r);
    let len = 120 + c.len() as u64;
    let mut b = vec![0u8; 120];
    b[..7].copy_from_slice(b"\x7fELF\x02\x01\x01");
    (
        b[16], b[18], b[20], b[24], b[32], b[52], b[54], b[56], b[64], b[68], b[113],
    ) = (3, 62, 1, 120, 64, 64, 56, 1, 1, 5, 0x10);
    b[96..104].copy_from_slice(&len.to_le_bytes());
    b[104..112].copy_from_slice(&len.to_le_bytes());
    b.extend(c);
    b
}

#[test]
fn cr7_handmade_programs() {
    let t = Tmp::main("");
    let mut good = b"SGC1\x01".to_vec();
    good.resize(24, 0);
    let mut bad = good.clone();
    bad[4] = 100;
    let mut huge = good.clone();
    huge[15] = 0xff;
    for r in [bad, huge] {
        fs::write(t.exe(), handmade(&r)).unwrap();
        if let Some((c, out)) = t.run("crypto.use", b"") {
            assert_eq!(c, 5);
            assert!(out.contains("broker violation"), "{out}");
        }
    }
    // Without the permission descriptor 5 is forbidden.
    fs::write(t.exe(), handmade(&good)).unwrap();
    if let Some((c, out)) = t.run("console.write", b"") {
        assert_eq!(c, 5);
        assert!(out.contains("sandbox violation"), "{out}");
    }
    // A built program whose manifest lacks the permission.
    let t = Tmp::main("assert(why(Crypto.new_key()) == Unavailable)");
    t.build();
    if let Some((c, out)) = t.run("console.write", b"") {
        assert_eq!(c, 0, "{out}");
    }
}

fn pair() -> (UnixStream, OwnedFd) {
    let (a, b) = UnixStream::pair().unwrap();
    a.set_read_timeout(Some(Duration::from_secs(20))).unwrap();
    (a, b.into())
}
fn live(exe: &Path) -> (Child, UnixStream, UnixStream) {
    let (io, a) = pair();
    let (cr, b) = pair();
    let c = Command::new("bash")
        .args([
            "-c",
            "exec -a segl-crypto \"$0\" 4<&0 5<&1 0</dev/null 1>/dev/null",
        ])
        .arg(exe)
        .stdin(Stdio::from(a))
        .stdout(Stdio::from(b))
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    (c, io, cr)
}
fn take(s: &mut UnixStream, n: usize) -> Vec<u8> {
    let mut v = vec![0; n];
    s.read_exact(&mut v).unwrap();
    v
}
fn answer(s: &mut UnixStream, mark: &[u8], d: &[u8]) {
    s.write_all(&[mark, &[0; 4], &(d.len() as u32).to_le_bytes(), d].concat())
        .unwrap();
}
fn io_request(s: &mut UnixStream) {
    let h = take(s, 32);
    take(
        s,
        u32::from_le_bytes(h[12..16].try_into().unwrap()) as usize,
    );
}
fn cr_request(s: &mut UnixStream) -> Vec<u8> {
    let h = take(s, 24);
    assert_eq!(&h[..4], b"SGC1");
    let n = u16::from_le_bytes([h[8], h[9]]) as usize
        + u16::from_le_bytes([h[10], h[11]]) as usize
        + u32::from_le_bytes(h[12..16].try_into().unwrap()) as usize;
    take(s, n)
}

#[test]
fn cr8_broker_stops_during_a_request() {
    let t = Tmp::main("assert(why(Crypto.new_key()) == Unavailable)\nassert(why(Crypto.new_key()) == Crypto_Error.Unavailable)");
    let exe = t.build();
    assert!(common::start(&mut Command::new(&exe))
        .unwrap()
        .status
        .success());
    let full = [&b"SGA1\0\0\0\0\x20\0\0\0"[..], &[1; 32]].concat();
    for a in [
        &b""[..],
        &full[..6],
        &full[..20],
        b"SGA1\0\0\0\0\x05\0\0\0abcde",
        b"SGA1\x05\0\0\0\0\0\0\0",
        b"XXXX\0\0\0\0\0\0\0\0",
    ] {
        let (mut c, _io, mut cr) = live(&exe);
        cr_request(&mut cr);
        cr.write_all(a).unwrap();
        drop(cr);
        assert!(c.wait().unwrap().success(), "{a:?}");
    }
}

fn children(pid: u32) -> Vec<u32> {
    let mut v = vec![];
    for t in fs::read_dir(format!("/proc/{pid}/task"))
        .into_iter()
        .flatten()
        .flatten()
    {
        let s = fs::read_to_string(t.path().join("children")).unwrap_or_default();
        v.extend(s.split_whitespace().map(|x| x.parse::<u32>().unwrap()));
    }
    v.sort();
    v
}
fn until(mut f: impl FnMut() -> bool) {
    for _ in 0..4000 {
        if f() {
            return;
        }
        std::thread::sleep(Duration::from_millis(5));
    }
    panic!("waited too long");
}
fn signal(s: &str, pid: u32) {
    assert!(pid > 1);
    assert!(Command::new("kill")
        .args([s, &pid.to_string()])
        .status()
        .unwrap()
        .success());
}

/// The confined process of the real broker, once the program has written `ready`.
fn real_broker(t: &Tmp, c: &mut Child) -> Option<u32> {
    until(|| t.0.join("data/ready").exists() || c.try_wait().unwrap().is_some());
    if !t.0.join("data/ready").exists() {
        return None;
    }
    let kids: Vec<u32> = children(c.id()).into_iter().flat_map(children).collect();
    assert_eq!(kids.len(), 1);
    Some(kids[0])
}

const SECRET: &[u8] = b"Zx81-Qm4vT7pL2wR9sKd";

fn waiting(end: &str) -> Tmp {
    let t = Tmp::main(&format!(
        r#"let salt := bytes(Crypto.random_bytes(16))
match Console.read_secret(100, 20s) is
   when Err(_) => assert(false)
   when Ok(p) =>
      let e: Vec<u8> := Vec.new()
      assert(Storage.create_bytes("data", "ready", &e, 5s).is_ok())
      let _ := Console.read_line(10, 1s)
      {end}
end"#
    ));
    t.build();
    t
}

#[test]
fn cr8_real_broker_killed_during_argon2() {
    let t = waiting("assert(why(Crypto.key_from_password(&p, &salt)) == Unavailable)\nassert(why(Crypto.new_key()) == Unavailable)");
    let mut c = t.start(GRANTS, &[SECRET, b"\n"].concat());
    let Some(b) = real_broker(&t, &mut c) else {
        assert!(t.finish(c).is_none());
        return;
    };
    // CR-9: no core dumps.
    let l = fs::read_to_string(format!("/proc/{b}/limits")).unwrap();
    let core: Vec<&str> = l
        .lines()
        .find(|l| l.starts_with("Max core"))
        .unwrap()
        .split_whitespace()
        .collect();
    assert_eq!(&core[4..6], ["1", "1"]);
    signal("-STOP", b);
    std::thread::sleep(Duration::from_millis(1500));
    signal("-KILL", b);
    let (code, out) = t.finish(c).unwrap();
    assert_eq!(code, 0, "{out}");
    assert!(!has(out.as_bytes(), SECRET));
}

fn scan(pid: u32, pat: &[u8]) -> usize {
    let mem = fs::File::open(format!("/proc/{pid}/mem")).unwrap();
    let mut n = 0;
    for l in fs::read_to_string(format!("/proc/{pid}/maps"))
        .unwrap()
        .lines()
    {
        let mut w = l.split(' ');
        let (a, b) = w.next().unwrap().split_once('-').unwrap();
        if !w.next().unwrap().starts_with("rw") {
            continue;
        }
        let (a, b) = (
            u64::from_str_radix(a, 16).unwrap(),
            u64::from_str_radix(b, 16).unwrap(),
        );
        let from = a.max(b.saturating_sub(4 << 20));
        let mut buf = vec![0u8; (b - from) as usize];
        mem.read_exact_at(&mut buf, from).unwrap();
        n += buf.windows(pat.len()).filter(|w| *w == pat).count();
    }
    n
}

fn files(d: &Path, out: &mut Vec<PathBuf>) {
    for e in fs::read_dir(d).unwrap().flatten() {
        if e.path().is_dir() {
            files(&e.path(), out);
        } else {
            out.push(e.path());
        }
    }
}

#[test]
fn cr9_secrets_stay_out_of_messages_and_files() {
    let t = waiting("let k := Crypto.key_from_password(&p, &salt)\nmatch k is\nwhen Err(_) => assert(false)\nwhen Ok(k) =>\nlet d := bytes(Crypto.seal_secret(&k, &p, \"c\"))\nassert(Storage.create_bytes(\"data\", \"d\", &d, 5s).is_ok())\nassert(Crypto.open_secret(&k, &d, \"c\").is_ok())\nassert(Crypto.open(&k, &d, \"c\").is_ok())\nend");
    let Some((code, out)) = t.run(GRANTS, &[SECRET, b"\n"].concat()) else {
        return;
    };
    assert_eq!(code, 1, "{out}");
    assert!(out.contains("F-ASSERT"), "{out}");
    assert!(t.0.join("data/d").exists());
    fs::remove_file(t.0.join("input")).unwrap();
    let mut all = vec![];
    files(&t.0, &mut all);
    for f in all {
        assert!(!has(&fs::read(&f).unwrap(), SECRET), "{}", f.display());
    }
}

#[test]
fn cr9_runtime_wipes_its_copies() {
    let t = Tmp::main(
        r#"let mut k: Vec<u8> := Vec.new()
k.push(1)
if true then
   match Console.read_secret(100, 20s) is
      when Err(_) => assert(false)
      when Ok(p) =>
         let salt := bytes(Crypto.random_bytes(16))
         match Crypto.key_from_password(&p, &salt) is
            when Err(_) => assert(false)
            when Ok(q) =>
               let d := bytes(Crypto.seal_secret(&q, &p, "c"))
               assert(Crypto.open_secret(&q, &d, "c").is_ok())
               let _ := Console.write("held", 20s)
         end
   end
end
let _ := Console.write("gone", 20s)"#,
    );
    let (mut c, mut io, mut cr) = live(&t.build());
    let key = [0x9cu8; 32];
    io_request(&mut io);
    answer(&mut io, b"SGR1", SECRET);
    cr_request(&mut cr);
    answer(&mut cr, b"SGA1", &[3; 16]);
    assert!(has(&cr_request(&mut cr), SECRET));
    answer(&mut cr, b"SGA1", &[&key[..], &[3; 16]].concat());
    assert!(has(&cr_request(&mut cr), &key));
    answer(&mut cr, b"SGA1", &vec![5; 120 + SECRET.len()]);
    cr_request(&mut cr);
    answer(&mut cr, b"SGA1", SECRET);
    io_request(&mut io);
    assert!(scan(c.id(), SECRET) > 0 && scan(c.id(), &key) > 0);
    answer(&mut io, b"SGR1", b"");
    io_request(&mut io);
    assert_eq!((scan(c.id(), SECRET), scan(c.id(), &key)), (0, 0));
    answer(&mut io, b"SGR1", b"");
    assert!(c.wait().unwrap().success());
}

#[test]
fn locked_notes_example() {
    let t = Tmp::new("", "");
    let d = t.0.join("locked_notes");
    fs::create_dir(&d).unwrap();
    for e in fs::read_dir(fixtures::repo().join("examples/locked_notes")).unwrap() {
        let e = e.unwrap();
        fs::copy(e.path(), d.join(e.file_name())).unwrap();
    }
    let p = lower_path(&d).unwrap_or_else(|e| panic!("{e:?}"));
    let r = run_sir(&p).unwrap();
    assert_eq!(r.len(), 2);
    assert!(r.iter().all(|r| r.ok), "{r:?}");
    let es: Vec<Entry> = (0..p.functions.len())
        .filter(|&i| p.functions[i].kind == FnKind::Test)
        .map(Entry)
        .collect();
    let exe = t.0.join("tests");
    link_tests(&p, &es, &exe).unwrap();
    for i in 0..es.len() {
        assert!(common::start(Command::new(&exe).arg(i.to_string()))
            .unwrap()
            .status
            .success());
    }
    let built = segl_compiler::native::build(&segl_compiler::compile(&d).unwrap()).unwrap();
    segl_container::pack::pack_project(&d, segl_container::BuildKind::Test).unwrap();
    fs::copy(built, t.exe()).unwrap();
    let g = "crypto.use,console.write,console.read,storage.read=notes,storage.write=notes";
    if let Some((c, out)) = t.run(g, b"meet at noon\nexample\nexample\n") {
        assert_eq!(c, 0, "{out}");
        assert!(out.contains("meet at noon"), "{out}");
        assert!(fs::read(t.0.join("data/note.locked"))
            .unwrap()
            .starts_with(b"SEGLCRY2"));
    }
    if let Some((c, out)) = t.run(g, b"meet at noon\nexample\nother\n") {
        assert_eq!(c, 1, "{out}");
        assert!(
            out.contains("could not be opened") && !out.contains("meet at noon"),
            "{out}"
        );
    }
}

#[test]
fn crypto_code_follows_the_unsafe_rule() {
    let t = Tmp::new("", "");
    let run = |dir: &str, cfg: &str, out: PathBuf| {
        let mut c = Command::new("cargo");
        c.env("CARGO_TARGET_DIR", out)
            .current_dir(fixtures::repo().join("tools").join(dir))
            .args([
                "clippy",
                "--offline",
                "--",
                "-D",
                "clippy::undocumented_unsafe_blocks",
                "-D",
                "clippy::missing_safety_doc",
            ]);
        if !cfg.is_empty() {
            c.env("RUSTFLAGS", cfg);
        }
        let o = c.output().unwrap();
        assert!(
            o.status.success(),
            "{dir} {cfg}: {}",
            String::from_utf8_lossy(&o.stderr)
        );
    };
    for cfg in [
        "",
        " --cfg count",
        " --cfg tasks",
        " --cfg tasks --cfg count",
    ] {
        run(
            "segl-rt",
            &format!("--cfg secret --cfg io --cfg crypt{cfg}"),
            t.0.join("clippy"),
        );
    }
    let exe = std::env::current_exe().unwrap();
    run(
        "segl-crypto-helper",
        "",
        exe.parent().unwrap().join("helper-clippy"),
    );
}
