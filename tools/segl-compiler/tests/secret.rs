//! `Secret<T>` in the checker, both ownership checks, the interpreter and machine code.
#![cfg(all(target_os = "linux", target_arch = "x86_64"))]

mod common;

use std::fs;
use std::io::{Read, Write};
use std::os::unix::fs::FileExt;
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};

use segl_compiler::native::{link_tests, Entry};
use segl_compiler::sir::*;
use segl_compiler::{check_own, check_sir, lower_path, recheck, run_main, run_sir, trace, End};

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
fn got(r: Result<Secret<String>, Io_Error>) -> Secret<String> is
   match r is
      when Ok(s) => return s
      when Err(_) =>
         assert(false)
         return Secret.new(String.new())
   end
end
fn ask() -> Secret<String> is
   return got(Console.read_secret(100, 60s))
end
fn stop() is
   let _ := Console.write(\"stop\", 60s)
end
";

impl Tmp {
    fn new(req: &str, body: &str) -> Tmp {
        static N: AtomicUsize = AtomicUsize::new(0);
        let top = std::env::temp_dir().join(format!(
            "seglc-secret-{}-{}",
            std::process::id(),
            N.fetch_add(1, Ordering::SeqCst)
        ));
        let d = top.join("vault");
        fs::create_dir_all(&d).unwrap();
        fs::write(
            d.join("segl.toml"),
            "kind = \"program\"\ntargets = [\"linux-x86_64\"]\n",
        )
        .unwrap();
        fs::write(
            d.join("vault.spec.segl"),
            format!("container Vault version 1.0.0\nprofile server\n{req}\nend\n"),
        )
        .unwrap();
        fs::write(
            d.join("vault.segl"),
            format!("container body Vault\n{body}\nend\n"),
        )
        .unwrap();
        Tmp(top)
    }
    fn main(body: &str) -> Tmp {
        Tmp::new(ALL, &format!("fn main() is\n{body}\nend\n{HELPERS}"))
    }
    fn dir(&self) -> PathBuf {
        self.0.join("vault")
    }
    fn prog(&self) -> Program {
        lower_path(&self.dir()).unwrap_or_else(|e| panic!("{e:?}"))
    }
    fn refused(&self, code: &str) -> String {
        let e = lower_path(&self.dir()).expect_err("accepted");
        assert!(e.iter().any(|e| e.code == code), "want {code}: {e:?}");
        format!("{e:?}")
    }
    fn build(&self) -> PathBuf {
        let c = segl_compiler::compile(&self.dir()).unwrap_or_else(|e| panic!("{e:?}"));
        segl_compiler::native::build(&c).unwrap()
    }
}

fn root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..")
}

#[test]
fn secrets_agree_in_the_interpreter_and_native_code() {
    for f in ["run/M37-1.segl", "run/M38-1.segl", "projects/T50-1"] {
        let p = lower_path(&root().join("tests").join(f)).unwrap();
        let rs = run_sir(&p).unwrap();
        assert!(!rs.is_empty() && rs.iter().all(|r| r.ok), "{f}: {rs:?}");
        let mut es: Vec<Entry> = (0..p.functions.len())
            .filter(|&i| p.functions[i].kind == FnKind::Test)
            .map(Entry)
            .collect();
        if let Some(m) = p.main {
            assert_eq!(run_main(&p).unwrap(), End::Normal);
            es.push(Entry(m));
        }
        let t = Tmp::main("");
        let exe = t.0.join("tests");
        link_tests(&p, &es, &exe).unwrap();
        for i in 0..es.len() {
            let o = common::start(Command::new(&exe).arg(i.to_string())).unwrap();
            assert!(
                o.status.success(),
                "{f} {i}: {}",
                String::from_utf8_lossy(&o.stderr)
            );
        }
    }
}

#[test]
fn m35_to_m39_misuse_is_refused() {
    for (t, code) in [
        ("str", "E0201"),
        ("()", "E0201"),
        ("Duration", "E0201"),
        ("Instant", "E0201"),
        ("Option<i32>", "E0201"),
        ("(i32, i32)", "E0201"),
        ("Secret<i32>", "E0201"),
        ("Vec<String>", "E0201"),
        ("[[u8; 2]; 2]", "E0201"),
        ("R", "E0201"),
    ] {
        Tmp::new(
            "",
            &format!(
                "type R is record\nn: i32\nend\nfn f(s: Secret<{t}>) is\nend\nfn main() is\nend"
            ),
        )
        .refused(code);
    }
    for (body, code) in [
        ("fn g<T>(x: T) -> Secret<T> is\nreturn Secret.new(x)\nend", "E0201"),
        ("fn g<T: Copy>(x: T) is\nend\nfn f() is\ng(Secret.new(1))\nend", "E0201"),
        ("impl Copy for Secret<i32>\nend", "E0201"),
        ("type R is record\ns: Secret<i32>\nend\nimpl Copy for R\nend", "E0201"),
        ("type R is record\ns: Secret<i32>\nend\nfn f(a: R, b: R) -> bool is\nreturn a == b\nend", "E0201"),
        ("type R is record\nn: i32\nend\nfn f(r: R) is\nlet s := Secret.new(r.n)\nend", "E0304"),
        ("fn f(r: &i32) is\nlet s := Secret.new(*r)\nend", "E0304"),
        ("fn f(r: [u8; 2]) is\nlet s := Secret.new(r[0])\nend", "E0304"),
        ("fn f(b: bool) is\nlet s := Secret.new(not b)\nend", "E0304"),
        ("fn f(s: Secret<i32>)\npost old(s) == s\nis\nend", "E0403"),
        ("fn f(s: Secret<i32>) is\nlet x := s.0\nend", "E0201"),
        ("fn f(s: Secret<i32>) is\nlet x := s.value\nend", "E0101"),
        ("fn f(s: Secret<[u8; 2]>) is\nlet x := s[0]\nend", "E0201"),
        ("fn f(s: Secret<i32>) is\nlet x := i64.from(s)\nend", "E0201"),
        ("fn f(s: Secret<i32>) is\nlet x := s + 1\nend", "E0201"),
        ("fn f(s: Secret<i32>) is\nlet x: i32 := s\nend", "E0201"),
        ("fn f(s: Secret<i32>, t: Secret<i64>) is\nlet x := s == t\nend", "E0201"),
        ("fn f(s: Secret<i32>) is\nlet x := s == 1\nend", "E0201"),
        ("fn f() is\nlet s := Secret.new(\"text\")\nend", "E0201"),
        ("fn f() is\nlet s := Secret.new()\nend", "E0201"),
        ("fn f() is\nlet s := Secret.open(1)\nend", "E0101"),
        ("fn f(s: &Secret<i32>) is\nlet t := String.from(s)\nend", "E0305"),
        ("fn f(s: Secret<i32>) is\nlet mut t := String.new()\nt.push(s)\nend", "E0305"),
        ("fn f(s: Secret<String>) is\nlet mut t := String.new()\nt.push_str(s)\nend", "E0305"),
        ("fn f(s: Option<Secret<i32>>) is\nlet t := String.from(s)\nend", "E0305"),
        ("type R is record\ns: Vec<Secret<i32>>\nend\nfn f(r: R) is\nlet t := String.from(r)\nend", "E0305"),
    ] {
        let e = lower_path(&Tmp::new("", &format!("fn main() is\nend\n{body}")).dir()).expect_err(body);
        assert!(e.iter().any(|e| e.code == code), "{body}: {e:?}");
    }
    for call in [
        "Console.write(s, 1s)",
        "Console.write(&s, 1s)",
        "Console.write(\"x\", s)",
        "Console.read_line(s, 1s)",
        "Console.read_secret(1, s)",
        "Storage.read(s, \"a\", 1, 1s)",
        "Storage.read(\"data\", s, 1, 1s)",
        "Storage.create(\"data\", \"a\", s, 1s)",
        "Storage.replace(\"data\", \"a\", Some(s), 1s)",
    ] {
        Tmp::main(&format!("let s := Secret.new(1)\nlet _ := {call}")).refused("E0305");
    }
    Tmp::new("", "fn main() is\nlet _ := Console.read_secret(1, 1s)\nend").refused("E0601");
    Tmp::new(
        "",
        "fn main() is\nend\ntest \"t\" is\nlet _ := Console.test_input(Secret.new(1))\nend",
    )
    .refused("E0305");
}

fn insts(p: &mut Program) -> impl Iterator<Item = &mut InstKind> {
    p.functions
        .iter_mut()
        .flat_map(|f| &mut f.blocks)
        .flat_map(|b| &mut b.insts)
        .map(|i| &mut i.kind)
}

#[test]
fn all_checks_guard_secrets() {
    let good = Tmp::new(
        ALL,
        "fn take(s: Secret<i32>) is\nend\nfn main() is\nlet s := Secret.new(7)\nlet t := Secret.new(8)\nassert(s == t)\ntake(s)\nlet _ := Console.write(\"x\", 1s)\nlet _ := String.from(3)\nlet _ := Console.read_secret(9, 1s)\nend",
    )
    .prog();
    let both = |p: &Program, what: &str| {
        assert!(check_own(p).is_err(), "own: {what}");
        assert!(recheck(p).is_err(), "recheck: {what}");
    };
    let m = good.main.unwrap();
    let slot = |n: &str| {
        good.functions[m]
            .slots
            .iter()
            .position(|s| s.name == n)
            .unwrap()
    };
    let (s, t) = (Place::new(slot("s")), Place::new(slot("t")));

    // A copy.
    let mut p = good.clone();
    for i in insts(&mut p) {
        if let InstKind::Assign {
            src: o @ Op::Move(_),
            ..
        } = i
        {
            if o.place() == Some(&s) {
                *o = Op::Load(s.clone());
            }
        }
    }
    assert_ne!(p, good);
    both(&p, "copy");

    // Reading the content.
    let mut p = good.clone();
    for i in insts(&mut p) {
        if let InstKind::Call {
            callee: Callee::Builtin(Builtin::StrPushInt),
            args,
            ..
        } = i
        {
            args[1] = Op::Load(t.with(Proj::Field(0)));
        }
    }
    assert!(check_sir(&p).is_err());
    both(&p, "content");

    // Passing a secret to output.
    let mut p = good.clone();
    for i in insts(&mut p) {
        if let InstKind::Call {
            callee: Callee::Sys(Sys::Io(IoOp::Write, _)),
            args,
            ..
        } = i
        {
            args[0] = Op::Load(t.clone());
        }
    }
    assert!(check_sir(&p).is_err());
    both(&p, "output");

    // Ordering.
    let mut p = good.clone();
    for i in insts(&mut p) {
        if let InstKind::Cmp { op, .. } = i {
            *op = Cmp::Lt;
        }
    }
    assert!(check_sir(&p).is_err());
    both(&p, "order");

    // A secret type marked Copy.
    let mut p = good.clone();
    for d in &mut p.defs {
        if d.name.starts_with("Secret") {
            d.copy = true;
        }
    }
    assert!(check_sir(&p).is_err());
    both(&p, "Copy");

    // A secret line delivered as plain text.
    let mut p = good.clone();
    for i in insts(&mut p) {
        if let InstKind::Call {
            callee: Callee::Sys(Sys::Io(op, _)),
            ..
        } = i
        {
            if *op == IoOp::ReadSecret {
                *op = IoOp::ReadLine;
            }
        }
    }
    assert!(check_sir(&p).is_err());
    both(&p, "plain result");

    // A missing drop.
    let mut p = good.clone();
    for b in &mut p.functions[m].blocks {
        b.insts
            .retain(|i| i.kind != InstKind::Drop { slot: t.slot });
    }
    assert_ne!(p, good);
    assert!(recheck(&p).is_err());
}

#[test]
fn interpreter_wipes_secrets() {
    let t = Tmp::new(
        "",
        "fn take(s: Secret<String>) is\nend\nfn main() is\nlet a := Secret.new(String.from(\"abc\"))\nlet b := Secret.new(4)\ntake(a)\nend",
    );
    let p = t.prog();
    let tr = trace(&p, p.main.unwrap()).unwrap();
    assert_eq!((tr.wiped, tr.live), (2, 0));
    // After a fault too (`F2`).
    let t = Tmp::new(
        "",
        "channel C: Secret<i32> capacity 2\nfn deep() is\nlet c := Secret.new(3)\nassert(false)\nend\nfn main() is\nlet a := Secret.new(String.from(\"abc\"))\nlet _ := C.send(Secret.new(1), 1s)\ndeep()\nend",
    );
    let p = t.prog();
    assert_eq!(trace(&p, p.main.unwrap()).unwrap().wiped, 3);
}

const WORD: &str = "Zq7-plum-Xk29-otter";
const NUM: &str = "8675309123456";

#[test]
fn m40_1_output_holds_no_secret() {
    let t = Tmp::new(
        ALL,
        &format!("fn main() is\nlet s := Secret.new(String.from(\"{WORD}\"))\nassert(s == Secret.new(String.new()))\nend\ntest \"t\" is\nlet n: Secret<i64> := Secret.new({NUM})\nassert(n == Secret.new(1))\nend"),
    );
    let clean = |o: &[u8]| {
        let o = String::from_utf8_lossy(o);
        assert!(!o.contains(WORD) && !o.contains(NUM), "a secret was shown");
    };
    let exe = t.build();
    let o = common::start(&mut Command::new(&exe)).unwrap();
    assert!(!o.status.success() && o.stderr.starts_with(b"F-ASSERT"));
    clean(&o.stderr);
    clean(&o.stdout);
    clean(&fs::read(t.dir().join("vault.build")).unwrap());
    let o = Command::new(env!("CARGO_BIN_EXE_seglc"))
        .arg("test")
        .arg(t.dir())
        .output()
        .unwrap();
    assert!(!o.status.success());
    clean(&o.stderr);
    clean(&o.stdout);
    for body in [
        format!("let s: Secret<u8> := Secret.new({NUM})"),
        format!("let s := Secret.new(String.from(\"{WORD}\"))\nlet _ := Console.write(s, 1s)"),
        format!("let _ := Secret.new(\"{WORD}\")"),
        format!("let s := Secret.new(String.from(\"{WORD}\"))\nlet x := s == Secret.new(String.from(\"{WORD}\")) < true"),
        format!("let s := Secret.new(String.from(\"{WORD}\"))\nlet a := s\nlet b := s"),
        format!("let s := Secret.new({NUM}.5)"),
        format!("let n: i64 := {NUM}\nlet s := Secret.new(n)"),
    ] {
        let e = lower_path(&Tmp::main(&body).dir()).expect_err("accepted");
        clean(format!("{e:?}").as_bytes());
    }
}

/// A built program whose broker is played by the test.
struct Live {
    child: Child,
    link: UnixStream,
}
impl Drop for Live {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}
impl Live {
    fn start(t: &Tmp) -> Live {
        Live::from(&t.build())
    }
    fn from(exe: &std::path::Path) -> Live {
        let (ours, theirs) = UnixStream::pair().unwrap();
        ours.set_read_timeout(Some(std::time::Duration::from_secs(20)))
            .unwrap();
        let child = Command::new("bash")
            .args(["-c", "exec -a segl-broker \"$0\" 4<&0 0</dev/null"])
            .arg(exe)
            .stdin(Stdio::from(std::os::fd::OwnedFd::from(theirs)))
            .spawn()
            .unwrap();
        Live { child, link: ours }
    }
    fn request(&mut self, op: u8) {
        let mut h = [0u8; 32];
        self.link.read_exact(&mut h).unwrap();
        assert_eq!(h[4], op);
        let n = u32::from_le_bytes(h[12..16].try_into().unwrap()) as usize;
        self.link.read_exact(&mut vec![0; n]).unwrap();
    }
    fn answer(&mut self, d: &[u8]) {
        let mut a = b"SGR1\0\0\0\0".to_vec();
        a.extend((d.len() as u32).to_le_bytes());
        a.extend(d);
        self.link.write_all(&a).unwrap();
    }
    fn give(&mut self, op: u8, d: &[u8]) {
        self.request(op);
        self.answer(d);
    }
    /// Counts `pat` in the writable memory of the stopped program.
    fn count(&mut self, pat: &[u8]) -> usize {
        self.request(1);
        let n = self.scan(pat);
        self.answer(b"");
        n
    }
    fn scan(&mut self, pat: &[u8]) -> usize {
        let pid = self.child.id();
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
            let a = u64::from_str_radix(a, 16).unwrap();
            let b = u64::from_str_radix(b, 16).unwrap();
            // Stacks are 1 GiB and used from the top.
            let from = a.max(b.saturating_sub(4 << 20));
            let mut buf = vec![0u8; (b - from) as usize];
            mem.read_exact_at(&mut buf, from).unwrap();
            n += buf.windows(pat.len()).filter(|w| *w == pat).count();
        }
        n
    }
    fn done(mut self) {
        assert!(self.child.wait().unwrap().success());
    }
}

const PATTERN: &[u8] = b"Wq3vN8rTz1Kp6Ys4Hd9Lm2";

#[test]
fn m38_2_dropped_secrets_leave_no_trace() {
    // The control: a plain line stays in freed memory.
    let t = Tmp::new(ALL, "fn stop() is\nlet _ := Console.write(\"stop\", 60s)\nend\nfn main() is\nif true then\nlet s := Console.read_line(100, 60s)\nstop()\nend\nstop()\nend");
    let mut l = Live::start(&t);
    // The allocator reuses the first 8 bytes of a freed block.
    l.give(2, PATTERN);
    assert!(l.count(&PATTERN[8..]) > 0);
    assert!(l.count(&PATTERN[8..]) > 0, "the search finds nothing");
    l.done();

    for more in ["", "let _ := Instant.now()"] {
        let t = Tmp::new(
            ALL,
            &format!("{HELPERS}\nfn pass(s: Secret<String>) -> Secret<String> is\nreturn s\nend\nfn main() is\n{more}\nif true then\nlet a := ask()\nlet b := pass(a)\nstop()\nend\nstop()\nend"),
        );
        let mut l = Live::start(&t);
        l.give(6, PATTERN);
        assert_eq!(l.count(PATTERN), 1, "one copy while held");
        assert_eq!(l.count(PATTERN), 0, "a copy after the drop");
        l.done();
    }

    // A line that is not text ends the use of the connection. The program waits on a channel.
    let t = Tmp::new(ALL, "channel C: i32 capacity 1\nfn main() is\nassert(Console.read_secret(100, 60s).is_err())\nlet _ := C.receive(60s)\nend");
    let mut l = Live::start(&t);
    l.give(6, &[PATTERN, &[0xff]].concat());
    let mut n = 1;
    for _ in 0..50 {
        std::thread::sleep(std::time::Duration::from_millis(100));
        n = l.scan(PATTERN);
        if n == 0 {
            break;
        }
    }
    assert_eq!(n, 0);
    assert!(l.child.try_wait().unwrap().is_none());
}

/// Builds a number from a line, so that it is nowhere in the program file.
const NUMBER: &str = "
fn number(t: str) -> u64 is
   let mut n: u64 := 0
   for i in 0 .. 7 loop
      match t.byte(i) is
         when Some(b) => n := n * 256 + u64.from(b)
         when None => assert(false)
      end
   end
   return n
end
fn fresh() -> Secret<u64> is
   match Console.read_line(100, 60s) is
      when Ok(t) => return Secret.new(number(t.as_str()))
      when Err(_) => return Secret.new(0)
   end
end
fn pass(s: Secret<u64>) -> Secret<u64> is
   return s
end
fn take(s: Secret<u64>) is
end
fn many() -> Secret<[u64; 12]> is
   match Console.read_line(100, 60s) is
      when Ok(t) =>
         let x := t.as_str()
         return Secret.new([number(x), 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, number(x)])
      when Err(_) => return Secret.new([0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 0])
   end
end
";

#[test]
fn m38_moved_numbers_leave_no_trace() {
    let digits = b"\x51\x62\x73\x44\x55\x66\x77\x38";
    let mut pat = digits.to_vec();
    pat.reverse();
    let t = Tmp::new(
        ALL,
        &format!("{HELPERS}{NUMBER}\nfn main() is\nlet a := fresh()\nlet b := pass(a)\nstop()\ntake(b)\nstop()\nif true then\nlet c := many()\nlet d := c\nstop()\nend\nstop()\nlet mut v: Vec<Secret<u64>> := Vec.new()\nv.push(fresh())\nstop()\nfor i in 1 .. 100 loop\nv.push(Secret.new(5))\nend\nstop()\nv.clear()\nstop()\nend"),
    );
    let mut l = Live::start(&t);
    l.give(2, digits);
    let held = l.count(&pat);
    assert!(held >= 1);
    let after = l.count(&pat);
    assert!(after < held, "the dropped number is still there");
    l.give(2, digits);
    let held2 = l.count(&pat);
    assert!(held2 >= after + 2);
    assert!(l.count(&pat) <= held2 - 2);
    l.give(2, digits);
    let before = l.count(&pat);
    let grown = l.count(&pat);
    // The vector moved several times and left no copy behind.
    assert_eq!(grown, before);
    assert!(l.count(&pat) < grown);
    l.done();
}

#[test]
fn m38_secrets_cross_channels() {
    let t = Tmp::new(
        ALL,
        &format!("{HELPERS}\nchannel C: Secret<String> capacity 2\ntask T is\nlet _ := C.send(ask(), 60s)\nend\nfn main() is\nif true then\nmatch C.receive(60s) is\nwhen Ok(s) => stop()\nwhen Err(_) => assert(false)\nend\nend\nstop()\nend"),
    );
    let mut l = Live::start(&t);
    l.give(6, PATTERN);
    assert_eq!(l.count(PATTERN), 1);
    assert_eq!(l.count(PATTERN), 0);
    l.done();
}

#[test]
fn f5_shared_and_large_secrets_end_cleanly() {
    let body = "protected P is
k: Vec<Secret<i32>> := Vec.new()
fn put(&mut self, s: Secret<i32>) is
self.k.clear()
self.k.push(s)
end
fn is4(&self) -> bool is
match self.k.get(0) is
when Some(k) => return *k == Secret.new(4)
when None => return false
end
end
end
channel C: Secret<String> capacity 2
fn big() -> Secret<Vec<u64>> is
let mut v: Vec<u64> := Vec.new()
for i in 1 .. 40000 loop
v.push(7)
end
return Secret.new(v)
end
fn fill() is
P.put(Secret.new(4))
assert(P.is4())
P.put(Secret.new(5))
assert(not P.is4())
assert(C.send(Secret.new(String.from(\"abc\")), 1s).is_ok())
end
";
    for (tasks, end, code) in [
        ("", "assert(big() == big())", 0),
        ("", "assert(false)", 1),
        ("task T is\nlet s := Secret.new(String.from(\"t\"))\nlet _ := W.receive(60s)\nend\nchannel W: i32 capacity 1", "()", 0),
        ("task T is\nlet s := Secret.new(String.from(\"t\"))\nlet _ := W.receive(60s)\nend\nchannel W: i32 capacity 1", "assert(false)", 1),
    ] {
        let t = Tmp::new("", &format!("{body}{tasks}\nfn main() is\nfill()\nlet b := big()\n{end}\nend"));
        let p = t.prog();
        let tr = trace(&p, p.main.unwrap()).unwrap();
        assert!(tr.wiped >= 5, "{}", tr.wiped);
        let exe = t.0.join("x");
        link_tests(&p, &[Entry(p.main.unwrap())], &exe).unwrap();
        let o = common::start(&mut Command::new(&exe)).unwrap();
        assert_eq!(o.status.code(), Some(code), "{}", String::from_utf8_lossy(&o.stderr));
    }
}

/// Only does something when `on_terminal` started it.
#[test]
fn terminal_child() {
    let Some(top) = std::env::var_os("SEGL_TTY_CHILD").map(PathBuf::from) else {
        return;
    };
    let grant = |id: &str| segl_loader::Grant {
        id: id.into(),
        args: vec![],
    };
    let a = segl_loader::Admitted {
        purpose: "test".into(),
        kind: "program".into(),
        profile: "server".into(),
        permissions: 2,
        grants: vec![grant("console.read"), grant("console.write")],
        dependencies: 0,
        bridges: 0,
        hardening_off: 0,
        builds: 1,
        program: fs::read(top.join("vault/vault")).unwrap(),
    };
    let code = match segl_loader::load(b"", |_| Ok(a)) {
        Ok(o) => o.report().0.to_string(),
        Err(segl_loader::Refusal::Sandbox(w)) => format!("NOT RUN: {w}"),
        Err(e) => panic!("{e}"),
    };
    fs::write(top.join("code"), code).unwrap();
}

fn nap(ms: u64) {
    std::thread::sleep(std::time::Duration::from_millis(ms));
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

/// Runs the program behind the real broker on a pseudo terminal. `act` gets
/// the terminal and the processes of broker and program once echo is off.
fn on_terminal(
    t: &Tmp,
    act: &dyn Fn(&mut segl_loader::TestTerminal, &[u32]),
) -> Option<(String, String)> {
    t.build();
    let mut tty = segl_loader::TestTerminal::new().unwrap();
    let before = tty.modes();
    assert!(tty.echo());
    let mut child = Command::new(std::env::current_exe().unwrap())
        .args(["--exact", "terminal_child", "--nocapture"])
        .env("SEGL_TTY_CHILD", &t.0)
        .stdin(tty.end())
        .stdout(tty.end())
        .stderr(tty.end())
        .spawn()
        .unwrap();
    let mut shown = vec![];
    let mut waited = 0;
    while tty.echo() && child.try_wait().unwrap().is_none() {
        shown.extend(tty.shown());
        nap(5);
        waited += 1;
        assert!(waited < 4000, "echo stayed on");
    }
    if !tty.echo() {
        let kids = children(child.id());
        assert_eq!(kids.len(), 2);
        act(&mut tty, &kids);
    }
    for _ in 0..4000 {
        shown.extend(tty.shown());
        if child.try_wait().unwrap().is_some() {
            break;
        }
        nap(5);
    }
    let _ = child.kill();
    child.wait().unwrap();
    shown.extend(tty.shown());
    let shown = String::from_utf8_lossy(&shown).to_string();
    let code = fs::read_to_string(t.0.join("code")).unwrap_or_else(|_| panic!("{shown}"));
    if code.starts_with("NOT RUN") {
        let _ = writeln!(std::io::stderr(), "{code}");
        return None;
    }
    assert_eq!(tty.modes(), before, "the terminal was not restored");
    assert!(
        !shown.contains("Wq3v") && !shown.contains("Hd9Lm2"),
        "the secret was shown"
    );
    Some((code, shown))
}

#[test]
fn br20_read_secret_on_a_terminal() {
    let word = std::str::from_utf8(PATTERN).unwrap();
    let prog = |wait: &str, want: &str| {
        Tmp::new(ALL, &format!("fn main() is\nmatch Console.read_secret(100, {wait}) is\nwhen Ok(s) => assert(s == Secret.new(String.from(\"{word}\")))\nwhen Err(e) => assert(e == Io_Error.{want})\nend\nlet _ := Console.write(\"finished\", 5s)\nend"))
    };
    let signal = |s: &str, pid: u32| {
        assert!(pid > 1);
        assert!(Command::new("kill")
            .args([s, &pid.to_string()])
            .status()
            .unwrap()
            .success());
    };
    let part = |tty: &mut segl_loader::TestTerminal| {
        tty.enter(&PATTERN[..12]);
        nap(100);
    };
    let ok = |r: Option<(String, String)>, code: &str, done: bool| {
        if let Some((c, shown)) = r {
            assert_eq!(c, code, "{shown}");
            assert_eq!(shown.contains("| finished"), done, "{shown}");
        }
    };
    ok(
        on_terminal(&prog("20s", "Failed"), &|tty, _| {
            tty.enter(&[PATTERN, b"\n"].concat())
        }),
        "0",
        true,
    );
    ok(
        on_terminal(&prog("2s", "Timeout"), &|tty, _| part(tty)),
        "0",
        true,
    );
    // The loader starts the broker first.
    ok(
        on_terminal(&prog("20s", "Failed"), &|tty, k| {
            part(tty);
            // The kernel drops most signals sent to the first process of a namespace.
            signal("-KILL", k[1]);
        }),
        "5",
        false,
    );
    ok(
        on_terminal(&prog("20s", "Unavailable"), &|tty, k| {
            part(tty);
            signal("-KILL", k[0]);
        }),
        "0",
        false,
    );
}

#[test]
fn f5_1_no_secret_left_after_a_fault() {
    let digits = b"\x51\x62\x73\x44\x55\x66\x77\x38";
    let mut num = digits.to_vec();
    num.reverse();
    let other = b"Bb4Cc5Dd6Ee7Ff8Gg9Hh0J";
    let third = b"Kk1Ll2Mm3Nn4Oo5Pp6Qq7R";
    let deep = "fn deep(n: i32) is\nlet s := many()\nif n > 0 then\ndeep(n - 1)\nend\nstop()\nassert(false)\nend\n";
    let plain = format!("{HELPERS}{NUMBER}{deep}fn main() is\nlet a := ask()\ndeep(0)\nend");
    let tasks = format!("{HELPERS}{NUMBER}{deep}channel C: Secret<String> capacity 2\nchannel W: i32 capacity 1\nchannel R: i32 capacity 1\nprotected P is\nk: Vec<Secret<String>> := Vec.new()\nfn put(&mut self, s: Secret<String>) is\nself.k.push(s)\nend\nend\ntask T is\nlet s := ask()\nlet _ := R.send(1, 60s)\nlet _ := W.receive(60s)\nend\nfn main() is\nlet _ := R.receive(60s)\nP.put(ask())\nassert(C.send(ask(), 60s).is_ok())\ndeep(0)\nend");
    for (body, lines) in [
        (plain, vec![PATTERN]),
        (tasks, vec![PATTERN, &other[..], &third[..]]),
    ] {
        let t = Tmp::new(ALL, &body);
        let exe = t.build();
        let mut b = fs::read(&exe).unwrap();
        // The last call of the runtime, exit_group, becomes pause, so that
        // the memory can be searched after the overwriting.
        let at: Vec<usize> = (0..b.len() - 5)
            .filter(|&i| b[i..i + 5] == [0xb8, 231, 0, 0, 0])
            .collect();
        assert_eq!(at.len(), 1);
        b[at[0] + 1] = 34;
        fs::write(&exe, b).unwrap();
        let mut l = Live::from(&exe);
        for x in &lines {
            l.give(6, x);
        }
        l.give(2, digits);
        l.request(1);
        for x in &lines {
            assert_eq!(l.scan(x), 1);
        }
        assert!(l.scan(&num) >= 2);
        l.answer(b"");
        let pid = l.child.id();
        let paused = || {
            fs::read_to_string(format!("/proc/{pid}/syscall"))
                .unwrap()
                .starts_with("34 ")
        };
        for _ in 0..2000 {
            if paused() {
                break;
            }
            nap(5);
        }
        assert!(paused(), "the program did not reach its end");
        for x in &lines {
            assert_eq!(l.scan(x), 0);
        }
        assert_eq!(l.scan(&num), 0);
    }
}

#[test]
fn m37_3_measure_comparison() {
    let t = Tmp::new(ALL, &format!("{HELPERS}fn main() is\nlet a := got(Console.read_secret(60000, 60s))\nlet b := got(Console.read_secret(60000, 60s))\nstop()\nlet mut same := 0\nfor i in 1 .. 400 loop\nif a == b then\nsame := same + 1\nend\nend\nstop()\nassert(same == 0)\nend"));
    let exe = t.build();
    let base = vec![b'a'; 60000];
    let mut times = [vec![], vec![]];
    for round in 0..20 {
        let k = round % 2;
        let mut other = base.clone();
        other[if k == 0 { 0 } else { 59999 }] = b'b';
        let mut l = Live::from(&exe);
        l.give(6, &base);
        l.give(6, &other);
        l.request(1);
        let begin = std::time::Instant::now();
        l.answer(b"");
        l.request(1);
        times[k].push(begin.elapsed().as_micros());
        l.answer(b"");
        l.done();
    }
    for v in &mut times {
        v.sort();
    }
    let _ = writeln!(
        std::io::stderr(),
        "MEASURED 400 comparisons of 60000 bytes, 10 runs each, microseconds (least, median, most): early difference {} {} {}, late difference {} {} {}. This is no proof of constant time.",
        times[0][0], times[0][5], times[0][9], times[1][0], times[1][5], times[1][9]
    );
}

#[cfg(not(feature = "test-signing"))]
#[test]
fn t52_release_build_has_no_crypto() {
    Tmp::new("requires crypto.use", "fn main() is\nend").refused("E0001");
    Tmp::new("", "fn f(k: Seal_Key) is\nend\nfn main() is\nend").refused("E0101");
    Tmp::new("", "type Seal_Key is range 0 .. 3\nfn main() is\nend").prog();
}
