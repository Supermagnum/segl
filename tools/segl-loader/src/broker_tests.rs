//! Tests of the broker (section 16.10). Only test builds hold this file.

use std::fs;
use std::os::unix::fs::symlink;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;

use crate::broker::*;
use crate::sys::{self, Layer};
use crate::tests::{elf, exits, sandbox, Asm};
use crate::{connect, load_areas, Admitted, Grant, Outcome, Refusal};

/// The broker is forked, so these tests take turns.
fn one() -> std::sync::MutexGuard<'static, ()> {
    static L: std::sync::Mutex<()> = std::sync::Mutex::new(());
    L.lock().unwrap_or_else(|e| e.into_inner())
}

struct Tmp(PathBuf);
impl Tmp {
    fn new() -> Tmp {
        static N: AtomicUsize = AtomicUsize::new(0);
        let d = std::env::temp_dir().join(format!(
            "segl-broker-{}-{}",
            std::process::id(),
            N.fetch_add(1, Ordering::SeqCst)
        ));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(d.join("in")).unwrap();
        fs::write(d.join("outside"), "secret").unwrap();
        Tmp(d)
    }
    fn at(&self, n: &str) -> PathBuf {
        self.0.join("in").join(n)
    }
}
impl Drop for Tmp {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

const SEC: u64 = 1_000_000_000;

fn req(op: u8, area: &str, name: &[u8], data: &[u8], limit: u32) -> Vec<u8> {
    let mut b = b"SGB1".to_vec();
    b.extend([op, 0, 0, 0]);
    b.extend((area.len() as u16).to_le_bytes());
    b.extend((name.len() as u16).to_le_bytes());
    b.extend((data.len() as u32).to_le_bytes());
    b.extend(limit.to_le_bytes());
    b.extend([0; 4]);
    b.extend(SEC.to_le_bytes());
    b.extend(area.as_bytes());
    b.extend(name);
    b.extend(data);
    b
}
fn show(t: &[u8]) -> Vec<u8> {
    req(1, "", b"", t, 0)
}
fn line(limit: u32) -> Vec<u8> {
    req(2, "", b"", b"", limit)
}
fn read(name: &str, limit: u32) -> Vec<u8> {
    req(3, "a", name.as_bytes(), b"", limit)
}
fn create(name: &str, d: &[u8]) -> Vec<u8> {
    req(4, "a", name.as_bytes(), d, 0)
}
fn replace(name: &str, d: &[u8]) -> Vec<u8> {
    req(5, "a", name.as_bytes(), d, 0)
}

fn grant(id: &str, area: Option<&str>) -> Grant {
    Grant {
        id: id.into(),
        args: area
            .iter()
            .map(|a| ("area".into(), Some(a.to_string())))
            .collect(),
    }
}
fn all() -> Vec<Grant> {
    vec![
        grant("console.write", None),
        grant("console.read", None),
        grant("storage.read", Some("a")),
        grant("storage.write", Some("a")),
    ]
}

/// A broker served inside the test, with files in place of the console.
struct Direct {
    b: Broker,
    t: Tmp,
}
impl Direct {
    fn new(g: &[Grant], input: &[u8]) -> Direct {
        let t = Tmp::new();
        let areas = if g.iter().any(|g| g.id.starts_with("storage")) {
            vec![("a".to_string(), t.at(""))]
        } else {
            vec![]
        };
        let plan = connect(g, &areas).unwrap().unwrap();
        fs::write(t.0.join("stdin"), input).unwrap();
        let i = fs::File::open(t.0.join("stdin")).unwrap();
        let o = fs::File::create(t.0.join("stdout")).unwrap();
        Direct {
            b: Broker::new(plan, i.into(), o.into()),
            t,
        }
    }
    fn ask(&mut self, r: &[u8]) -> (u32, Vec<u8>) {
        let h = Head::parse(r[..32].try_into().unwrap()).expect("valid header");
        self.b.answer(&h, &r[32..])
    }
    fn st(&mut self, r: &[u8]) -> u32 {
        self.ask(r).0
    }
    fn out(&self) -> String {
        fs::read_to_string(self.t.0.join("stdout")).unwrap()
    }
}

/// A hand-made program that sends `r`, reads the answer header and exits with its status.
fn asker(r: &[u8]) -> Vec<u8> {
    let n = r.len() as u32;
    // The data follows the code.
    let code = |off: u32| {
        let mut a = Asm::default().call(1, &[4, 0, n]);
        let mut lea = vec![0x48, 0x8d, 0x35];
        lea.extend(off.to_le_bytes());
        a = a.raw(&lea).raw(&[0xb8, 1, 0, 0, 0, 0x0f, 0x05]);
        a = a.raw(&[0x48, 0x81, 0xec, 0, 0x10, 0, 0]); // sub rsp, 4096
        a = a.call(0, &[4, 0, 12]);
        a = a.raw(&[0x48, 0x89, 0xe6, 0x31, 0xc0, 0x0f, 0x05]); // read(4, rsp, 12)
                                                                // exit(status) or 99 when nothing came
        a.raw(&[
            0x8b, 0x7c, 0x24, 0x04, 0x85, 0xc0, 0x7f, 0x05, 0xbf, 99, 0, 0, 0, 0xb8, 231, 0, 0, 0,
            0x0f, 0x05,
        ])
        .0
    };
    let head = Asm::default().call(1, &[4, 0, n]).0.len() + 7;
    let len = code(0).len();
    let mut c = code((len - head) as u32);
    c.extend(r);
    elf(&c)
}

fn go(p: &[u8], g: &[Grant], dir: Option<&Path>, o: sys::Opts) -> Result<Outcome, Refusal> {
    let areas: Vec<_> = dir
        .iter()
        .map(|d| ("a".to_string(), d.to_path_buf()))
        .collect();
    let plan = connect(g, &areas).unwrap().unwrap();
    sys::run_brokered(p, plan, o)
}

#[test]
fn br1_each_operation_without_permission() {
    let _one = one();
    let cases = [
        (show(b"x"), "console.read"),
        (line(10), "console.write"),
        (read("f", 10), "storage.write"),
        (create("g", b"x"), "storage.read"),
        (replace("f", b"x"), "storage.read"),
    ];
    for (r, other) in &cases {
        let g = [grant(other, other.starts_with("storage").then_some("a"))];
        let mut d = Direct::new(&g, b"in\n");
        fs::write(d.t.at("f"), "old").unwrap();
        assert_eq!(d.ask(r), (DENIED, vec![]));
        assert_eq!(fs::read(d.t.at("f")).unwrap(), b"old");
        assert!(!d.t.at("g").exists());
        assert_eq!(d.out(), "");
    }
    let mut d = Direct::new(&all(), b"");
    assert_eq!(d.st(&req(3, "b", b"f", b"", 10)), DENIED);
    sandbox("br1", || {
        let t = Tmp::new();
        for (r, other) in &cases {
            let s = other.starts_with("storage");
            let g = [grant(other, s.then_some("a"))];
            let dir = t.at("");
            let got = go(
                &asker(r),
                &g,
                s.then_some(dir.as_path()),
                Default::default(),
            );
            assert_eq!(got, Ok(Outcome::Exit(DENIED as u8)));
        }
    });
}

#[test]
fn br13_write_gives_no_read() {
    let _one = one();
    let mut d = Direct::new(&[grant("storage.write", Some("a"))], b"");
    assert_eq!(d.st(&create("f", b"one")), OK);
    assert_eq!(d.st(&create("f", b"two")), EXISTS);
    assert_eq!(d.st(&replace("f", b"three")), OK);
    assert_eq!(d.st(&replace("g", b"")), OK);
    assert_eq!(d.st(&read("f", 100)), DENIED);
    assert_eq!(fs::read(d.t.at("f")).unwrap(), b"three");
    assert_eq!(fs::read_dir(d.t.at("")).unwrap().count(), 2);
}

#[test]
fn br2_bad_names() {
    let _one = one();
    let mut d = Direct::new(&all(), b"");
    let long = "x".repeat(256);
    let bad: Vec<&[u8]> = vec![
        b"",
        b"..",
        b"../outside",
        b"d/../../outside",
        b".",
        b"./f",
        b"/etc/passwd",
        b"d//f",
        b"d/",
        b"f\0g",
        b"f\ng",
        b"\xff",
        b".segl-new",
        long.as_bytes(),
    ];
    for n in bad {
        for op in [3, 4, 5] {
            assert_eq!(d.st(&req(op, "a", n, b"", 0)), INVALID_NAME, "{n:?}");
        }
    }
    let ok = "y".repeat(255);
    assert_eq!(d.st(&create(&ok, b"1")), OK);
    assert_eq!(d.ask(&read(&ok, 5)), (OK, b"1".to_vec()));
    assert_eq!(d.st(&read("none", 5)), NOT_FOUND);
    assert_eq!(d.st(&create("none/f", b"1")), NOT_FOUND);
    fs::create_dir(d.t.at("d")).unwrap();
    assert_eq!(d.st(&create("d/f", b"deep")), OK);
    assert_eq!(d.ask(&read("d/f", 5)), (OK, b"deep".to_vec()));
}

#[test]
fn br3_only_ordinary_files() {
    let _one = one();
    let mut d = Direct::new(&all(), b"");
    let t = &d.t;
    symlink(t.0.join("outside"), t.at("link")).unwrap();
    symlink(&t.0, t.at("up")).unwrap();
    symlink("nowhere", t.at("dangling")).unwrap();
    assert!(std::process::Command::new("mkfifo")
        .arg(t.at("pipe"))
        .status()
        .unwrap()
        .success());
    let _s = std::os::unix::net::UnixListener::bind(t.at("sock")).unwrap();
    fs::create_dir(t.at("dir")).unwrap();
    fs::hard_link(t.0.join("outside"), t.at("hard")).unwrap();
    fs::write(t.at("plain"), "p").unwrap();
    for n in [
        "link",
        "up",
        "up/outside",
        "dangling",
        "pipe",
        "sock",
        "dir",
        "hard",
        "plain/x",
    ] {
        assert_eq!(d.st(&read(n, 100)), NOT_A_FILE, "read {n}");
        assert_eq!(d.st(&replace(n, b"new")), NOT_A_FILE, "replace {n}");
        assert_ne!(d.st(&create(n, b"new")), OK, "create {n}");
    }
    assert_eq!(fs::read(d.t.0.join("outside")).unwrap(), b"secret");
    assert!(!d.t.0.join("in/nowhere").exists());
    // A real device node.
    let plan = connect(&all(), &[("a".into(), "/dev".into())])
        .unwrap()
        .unwrap();
    let f = || fs::File::open("/dev/null").unwrap().into();
    let mut b = Broker::new(plan, f(), f());
    let r = read("null", 10);
    assert_eq!(
        b.answer(&Head::parse(r[..32].try_into().unwrap()).unwrap(), &r[32..])
            .0,
        NOT_A_FILE
    );
}

#[test]
fn br4_exchange_with_a_link() {
    let _one = one();
    let mut d = Direct::new(&all(), b"");
    fs::write(d.t.at("f"), "inside").unwrap();
    fs::create_dir(d.t.at("d")).unwrap();
    fs::write(d.t.at("d/outside"), "inside").unwrap();
    // The exchange happens between the look at the entry and the open.
    let (f, out) = (d.t.at("f"), d.t.0.join("outside"));
    d.b.between = Some(Box::new(move || {
        fs::remove_file(&f).unwrap();
        symlink(&out, &f).unwrap();
    }));
    let (s, v) = d.ask(&read("f", 100));
    assert!(s != OK || v == b"inside");
    assert_ne!(v, b"secret");
    d.b.between = None;
    fs::remove_file(d.t.at("f")).unwrap();

    // And again and again from another thread.
    fs::write(d.t.at("f"), "inside").unwrap();
    symlink(d.t.0.join("outside"), d.t.at("l")).unwrap();
    symlink(&d.t.0, d.t.at("e")).unwrap();
    let stop = Arc::new(AtomicBool::new(false));
    let (s2, dir) = (stop.clone(), d.t.at(""));
    let th = std::thread::spawn(move || {
        while !s2.load(Ordering::Relaxed) {
            sys::exchange(&dir.join("f"), &dir.join("l"));
            sys::exchange(&dir.join("d"), &dir.join("e"));
        }
    });
    for _ in 0..3000 {
        for n in ["f", "d/outside"] {
            let (s, v) = d.ask(&read(n, 100));
            assert!(
                if s == OK {
                    v == b"inside"
                } else {
                    v.is_empty()
                },
                "{n}"
            );
        }
    }
    for _ in 0..200 {
        d.ask(&replace("d/w", b"w"));
    }
    stop.store(true, Ordering::Relaxed);
    th.join().unwrap();
    assert!(!d.t.0.join("w").exists());
    assert_eq!(fs::read(d.t.0.join("outside")).unwrap(), b"secret");
}

#[test]
fn br5_full_disk() {
    let _one = one();
    sandbox("br5", || {
        let t = Tmp::new();
        // A tmpfs of 64 KiB inside a private mount namespace stands in for a full disk.
        let r = sys::on_small_disk(&t.at(""), || {
            let plan = connect(&all(), &[("a".into(), t.at(""))]).unwrap().unwrap();
            let f = || fs::File::open("/dev/null").unwrap().into();
            let mut b = Broker::new(plan, f(), f());
            let mut ask =
                |r: Vec<u8>| b.answer(&Head::parse(r[..32].try_into().unwrap()).unwrap(), &r[32..]);
            let big = vec![b'x'; 200_000];
            ask(create("f", b"old")).0 == OK
                && ask(replace("f", &big)).0 == NO_SPACE
                && ask(create("g", &big)).0 == NO_SPACE
                && ask(read("f", 10)).1 == b"old"
                && fs::read_dir(t.at("")).unwrap().count() == 1
        });
        assert!(r);
    });
}

#[test]
fn br6_size_and_text() {
    let _one = one();
    let mut d = Direct::new(&all(), b"\xff\xfe\nlong line\nok\r\nlast");
    fs::write(d.t.at("f"), "12345").unwrap();
    fs::write(d.t.at("bin"), [0xc3, 0x28]).unwrap();
    assert_eq!(d.st(&read("f", 4)), TOO_LARGE);
    assert_eq!(d.ask(&read("f", 5)), (OK, b"12345".to_vec()));
    assert_eq!(d.st(&read("bin", 10)), INVALID_TEXT);
    assert_eq!(d.st(&create("g", b"\xff")), INVALID_TEXT);
    assert_eq!(d.st(&show(b"\xff")), INVALID_TEXT);
    assert_eq!(d.st(&line(100)), INVALID_TEXT);
    assert_eq!(d.st(&line(4)), TOO_LARGE);
    assert_eq!(d.ask(&line(100)), (OK, b"ok".to_vec()));
    assert_eq!(d.ask(&line(100)), (OK, b"last".to_vec()));
    assert_eq!(d.st(&line(100)), END_OF_INPUT);
    let big = vec![b'a'; MAX_LINE + 5000];
    let mut d = Direct::new(&all(), &[&big[..], b"\nnext\n"].concat());
    assert_eq!(d.st(&line(MAX_LINE as u32)), TOO_LARGE);
    assert_eq!(d.ask(&line(10)), (OK, b"next".to_vec()));
}

#[test]
fn console_timeout_keeps_input() {
    let _one = one();
    use std::io::Write;
    let plan = connect(&[grant("console.read", None)], &[])
        .unwrap()
        .unwrap();
    let (r, mut w) = std::os::unix::net::UnixStream::pair().unwrap();
    let o = fs::OpenOptions::new()
        .write(true)
        .open("/dev/null")
        .unwrap();
    let mut b = Broker::new(plan, r.into(), o.into());
    let mut q = line(10);
    q[24..32].copy_from_slice(&20_000_000u64.to_le_bytes());
    let h = Head::parse(q[..32].try_into().unwrap()).unwrap();
    w.write_all(b"ab").unwrap();
    assert_eq!(b.answer(&h, b"").0, TIMEOUT);
    w.write_all(b"c\n").unwrap();
    assert_eq!(b.answer(&h, b""), (OK, b"abc".to_vec()));
}

#[test]
fn br7_control_characters() {
    let _one = one();
    let mut d = Direct::new(&all(), b"");
    let t = "\x1b[2J\x1b]0;x\x07\r\u{9b}31m\u{202e}\u{2028}\0\x7f\ttab\nL-SIG";
    assert_eq!(d.st(&show(t.as_bytes())), OK);
    assert_eq!(d.st(&show(b"")), OK);
    assert_eq!(d.st(&show("bl\u{e5}\n".as_bytes())), OK);
    let r = '\u{fffd}';
    assert_eq!(
        d.out(),
        format!("| {r}[2J{r}]0;x{r}{r}{r}31m{r}{r}{r}{r}\ttab\n| L-SIG\n| bl\u{e5}\n")
    );
    assert_eq!(clean(b"a\xffb\x1b"), format!("| a{r}b{r}\n").into_bytes());
}

#[test]
fn br8_damaged_requests() {
    let _one = one();
    let good = read("f", 10);
    let mut bad: Vec<Vec<u8>> = vec![];
    for (at, v) in [
        (0, b'X'),
        (4, 0),
        (4, 7),
        (5, 1),
        (8, 65),
        (11, 5),
        (12, 1),
        (18, 0x11),
        (20, 1),
    ] {
        let mut r = good.clone();
        r[at] = v;
        bad.push(r);
    }
    bad.push(req(1, "a", b"", b"", 0));
    bad.push(req(1, "", b"n", b"", 0));
    bad.push(req(1, "", b"", b"", 1));
    bad.push(req(2, "", b"", b"x", 1));
    bad.push(line(MAX_LINE as u32 + 1));
    bad.push(read("f", MAX_FILE as u32 + 1));
    let mut r = show(b"");
    r[12..16].copy_from_slice(&(MAX_LINE as u32 + 1).to_le_bytes());
    bad.push(r);
    let mut r = create("f", b"");
    r[12..16].copy_from_slice(&u32::MAX.to_le_bytes());
    bad.push(r);
    for r in &bad {
        assert!(Head::parse(r[..32].try_into().unwrap()).is_none(), "{r:?}");
    }
    sandbox("br8", || {
        let g = [grant("console.write", None)];
        for r in [&bad[0], &bad[1], &bad[15]] {
            assert_eq!(
                go(&asker(r), &g, None, Default::default()),
                Ok(Outcome::BadRequest)
            );
        }
        assert_eq!(Outcome::BadRequest.report().0, 5);
    });
}

#[test]
fn br9_broker_stops() {
    let _one = one();
    sandbox("br9", || {
        let g = [grant("console.write", None)];
        let o = sys::Opts {
            die: true,
            ..Default::default()
        };
        // The read returns end of input.
        assert_eq!(go(&asker(&show(b"x")), &g, None, o), Ok(Outcome::Exit(99)));
    });
}

fn admitted(g: Vec<Grant>) -> Admitted {
    Admitted {
        purpose: "test".into(),
        kind: "program".into(),
        profile: "server".into(),
        permissions: g.len() as u64,
        grants: g,
        dependencies: 0,
        bridges: 0,
        hardening_off: 0,
        builds: 1,
        program: exits(0),
    }
}

#[test]
fn br10_areas() {
    let _one = one();
    let t = Tmp::new();
    let g = vec![grant("storage.read", Some("a"))];
    let a = |n: &str, p: PathBuf| (n.to_string(), p);
    for (g, areas) in [
        (g.clone(), vec![]),
        (g.clone(), vec![a("a", t.at("")), a("b", t.at(""))]),
        (g.clone(), vec![a("b", t.at(""))]),
        (g.clone(), vec![a("a", t.at("missing"))]),
        (g.clone(), vec![a("a", t.0.join("outside"))]),
        (vec![], vec![a("a", t.at(""))]),
    ] {
        let r = load_areas(b"x", |_| Ok(admitted(g.clone())), &areas, &|| {
            panic!("started")
        });
        assert!(matches!(r, Err(Refusal::Sandbox(_))), "{r:?}");
    }
    let num = Grant {
        id: "storage.read".into(),
        args: vec![("area".into(), None)],
    };
    let two = Grant {
        id: "storage.read".into(),
        args: vec![
            ("area".into(), Some("a".into())),
            ("x".into(), Some("a".into())),
        ],
    };
    let many: Vec<Grant> = (0..17)
        .map(|i| grant("storage.read", Some(&format!("a{i}"))))
        .collect();
    for g in [
        vec![grant("storage.read", None)],
        vec![grant("storage.read", Some("/etc"))],
        vec![grant("storage.read", Some(""))],
        vec![grant("storage.read", Some("A"))],
        vec![grant("storage.read", Some(&"a".repeat(65)))],
        vec![grant("console.write", Some("a"))],
        vec![grant("console.write", None), grant("console.write", None)],
        vec![grant("net.connect", None)],
        vec![num],
        vec![two],
        many,
    ] {
        let r = load_areas(b"x", |_| Ok(admitted(g.clone())), &[], &|| {
            panic!("started")
        });
        assert!(matches!(r, Err(Refusal::Unsupported(_))), "{g:?} {r:?}");
    }
}

#[test]
fn br11_no_extra_calls() {
    let _one = one();
    sandbox("br11", || {
        for n in [0, 1] {
            assert_eq!(
                sys::run(&Asm::default().call(n, &[4, 0, 0]).exit(0), None),
                Ok(Outcome::Forbidden)
            );
        }
        let g = [grant("console.write", None)];
        for (n, a) in [
            (0, vec![0, 0, 0]),
            (0, vec![1]),
            (1, vec![5]),
            (2, vec![]),
            (257, vec![]),
            (41, vec![1, 1]),
            (47, vec![4]),
            (16, vec![4]),
        ] {
            let p = Asm::default().call(n, &a).exit(0);
            assert_eq!(
                go(&p, &g, None, Default::default()),
                Ok(Outcome::Forbidden),
                "{n}"
            );
        }
    });
}

#[test]
fn br12_broker_layers() {
    let _one = one();
    sandbox("br12", || {
        let t = Tmp::new();
        for l in Layer::ALL.into_iter().chain([Layer::Openat2]) {
            let o = sys::Opts {
                skip: Some(l),
                ..Default::default()
            };
            let r = go(&exits(0), &all(), Some(&t.at("")), o);
            assert_eq!(r, Err(Refusal::Sandbox(l.name().into())), "{l:?}");
        }
        for (n, a) in [
            (41, [2, 1, 0, 0]),
            (42, [0; 4]),
            (57, [0; 4]),
            (59, [0; 4]),
            (257, [0; 4]),
            (2, [0; 4]),
            (101, [0; 4]),
        ] {
            assert_eq!(sys::broker_try(n, a) & 0x7f, 31, "{n}");
        }
        // Landlock holds even without the broker's own checks.
        let o = sys::Opts {
            probe: true,
            ..Default::default()
        };
        fs::write(t.at("f"), "x").unwrap();
        let g = [grant("storage.read", Some("a"))];
        assert_eq!(go(&exits(0), &g, Some(&t.at("")), o), Ok(Outcome::Exit(0)));
    });
}

#[test]
fn broker_works_inside_its_sandbox() {
    let _one = one();
    sandbox("broker_works", || {
        let t = Tmp::new();
        fs::write(t.0.join("stdin"), "hello\n").unwrap();
        fs::write(t.0.join("stdout"), "").unwrap();
        let i = fs::File::open(t.0.join("stdin")).unwrap();
        let o = fs::OpenOptions::new()
            .append(true)
            .open(t.0.join("stdout"))
            .unwrap();
        use std::os::fd::AsRawFd;
        let o2 = sys::Opts {
            console: Some((i.as_raw_fd(), o.as_raw_fd())),
            ..Default::default()
        };
        let big = vec![b'z'; 3000];
        for (r, want) in [
            (show(b"hi\x1b"), OK),
            (line(10), OK),
            (create("f", &big), OK),
            (create("f", b"x"), EXISTS),
            (replace("f", b"new"), OK),
            (read("f", 10), OK),
            (read("nope", 10), NOT_FOUND),
        ] {
            assert_eq!(
                go(&asker(&r), &all(), Some(&t.at("")), o2),
                Ok(Outcome::Exit(want as u8))
            );
        }
        assert_eq!(
            fs::read(t.0.join("stdout")).unwrap(),
            "| hi\u{fffd}\n".as_bytes()
        );
        assert_eq!(fs::read(t.at("f")).unwrap(), b"new");
    });
}

#[test]
fn br14_limits() {
    let _one = one();
    let mut d = Direct::new(&all(), b"");
    fs::write(d.t.at("f"), "12345").unwrap();
    d.b.used.data = MAX_TOTAL - 3;
    assert_eq!(d.st(&read("f", 10)), LIMIT);
    assert_eq!(d.st(&show(b"1234")), LIMIT);
    assert_eq!(d.st(&show(b"123")), OK);
    d.b.used.data = 0;
    d.b.used.writes = MAX_WRITES;
    assert_eq!(d.st(&create("g", b"")), LIMIT);
    assert_eq!(d.st(&read("f", 10)), OK);
    d.b.used.requests = MAX_REQUESTS;
    assert_eq!(d.st(&read("f", 10)), LIMIT);
}

/// Runs the filter on one call. `true` when the call is allowed.
fn allows(f: &[crate::filter::Insn], arch: u32, nr: u32, a: [u64; 6]) -> bool {
    let mut d = vec![nr, arch, 0, 0];
    for v in a {
        d.extend([v as u32, (v >> 32) as u32]);
    }
    let (mut i, mut acc) = (0, 0);
    loop {
        let x = f[i];
        i += 1;
        match x.code {
            0x20 => acc = d[x.k as usize / 4],
            0x15 => i += if acc == x.k { x.jt } else { x.jf } as usize,
            0x06 => {
                assert!(x.k == 0x7fff_0000 || x.k == 0x8000_0000);
                return x.k == 0x7fff_0000;
            }
            c => panic!("{c}"),
        }
    }
}

type Want = (u32, Vec<(usize, Vec<u32>)>);

fn exact(f: &[crate::filter::Insn], want: &[Want]) {
    const ARCH: u32 = 0xc000_003e;
    let mut seen = vec![];
    for nr in (0..1024).chain([0x4000_0000, 0x4000_0001, u32::MAX]) {
        let Some((_, args)) = want.iter().find(|w| w.0 == nr) else {
            // No choice of small arguments opens another call.
            for v in [0, 1, 2, 3, 4, 0x1000, 0x50f00] {
                assert!(!allows(f, ARCH, nr, [v; 6]), "{nr}");
            }
            continue;
        };
        seen.push(nr);
        let mut a = [0u64; 6];
        for (i, vs) in args {
            a[*i] = vs[0] as u64;
        }
        assert!(allows(f, ARCH, nr, a), "{nr}");
        assert!(!allows(f, 0x4000_0003, nr, a));
        for (i, vs) in args {
            let probes = (0..0x60000u32).chain(vs.iter().copied()).chain([u32::MAX]);
            for v in probes {
                let mut b = a;
                b[*i] = v as u64;
                assert_eq!(allows(f, ARCH, nr, b), vs.contains(&v), "{nr} {i} {v}");
            }
            let mut b = a;
            b[*i] |= 1 << 32;
            assert!(!allows(f, ARCH, nr, b));
        }
    }
    assert_eq!(seen.len(), want.len());
}

#[test]
fn run15_exact_allowlists() {
    use crate::filter::{brokered, build};
    let basic = |w: Vec<u32>| -> Vec<Want> {
        vec![
            (1, vec![(0, w)]),
            (9, vec![(0, vec![0]), (2, vec![3]), (3, vec![0x4022])]),
            (10, vec![(2, vec![0])]),
            (11, vec![]),
            (231, vec![]),
            (322, vec![(0, vec![3]), (4, vec![0x1000])]),
        ]
    };
    let tasks: Vec<Want> = vec![
        (56, vec![(0, vec![0x50f00])]),
        (60, vec![]),
        (202, vec![(1, vec![137, 129])]),
        (228, vec![(0, vec![1])]),
        (230, vec![(0, vec![1]), (1, vec![1])]),
        (317, vec![(0, vec![1]), (1, vec![1])]),
    ];
    exact(&build(false), &basic(vec![1, 2]));
    let mut b = basic(vec![1, 2, 4]);
    b.push((0, vec![(0, vec![4])]));
    exact(&brokered(false), &b);
    exact(&build(true), &[basic(vec![1, 2]), tasks.clone()].concat());
    exact(&brokered(true), &[b, tasks].concat());
}

#[test]
fn run16_no_threads_without_tasks() {
    let _one = one();
    sandbox("run16", || {
        let p = Asm::default().call(56, &[crate::filter::THREAD]).exit(0);
        assert_eq!(sys::run(&p, None), Ok(Outcome::Forbidden));
        let g = [grant("console.write", None)];
        assert_eq!(go(&p, &g, None, Default::default()), Ok(Outcome::Forbidden));
        let clock = Asm::default().call(228, &[1, 0]).exit(0);
        assert_eq!(
            go(&clock, &g, None, Default::default()),
            Ok(Outcome::Forbidden)
        );
    });
}

/// A program that writes `text` `times` times to descriptor `fd`.
fn writer(fd: u32, text: &[u8], times: u32, code: u32) -> Vec<u8> {
    let make = |off: u32| {
        let mut a = Asm::default()
            .call(1, &[fd, 0, text.len() as u32])
            .raw(&[0xbb]);
        a = a.raw(&times.to_le_bytes());
        let top = a.0.len();
        a = a.raw(&[0x48, 0x8d, 0x35]).raw(&off.to_le_bytes());
        a = a.raw(&[0xb8, 1, 0, 0, 0, 0x0f, 0x05, 0xff, 0xcb, 0x0f, 0x85]);
        let back = (top as i32 - (a.0.len() as i32 + 4)) as u32;
        a.raw(&back.to_le_bytes()).call(231, &[code]).0
    };
    let head = Asm::default().call(1, &[fd]).0.len() + 12;
    let len = make(0).len();
    let mut c = make((len - head) as u32);
    c.extend(text);
    elf(&c)
}

/// Only does something when `run17` started it.
#[test]
fn run17_child() {
    let Ok(n) = std::env::var("SEGL_RUN17") else {
        return;
    };
    let big = [&[b'x'; 4095][..], b"\n"].concat();
    let p = match n.as_str() {
        "1" => writer(1, b"a\x1b[2J\nF-ASSERT\n", 1, 1),
        "2" => writer(2, b"no end", 1, 0),
        "3" => writer(2, &big, 300, 1),
        _ => writer(2, &big, 300, 0),
    };
    sys::run(&p, None).unwrap();
}

#[test]
fn run17_direct_output_is_cleaned() {
    sandbox("run17", || {
        let get = |n: &str| {
            let o = std::process::Command::new(std::env::current_exe().unwrap())
                .args(["--exact", "broker_tests::run17_child", "--nocapture"])
                .env("SEGL_RUN17", n)
                .output()
                .unwrap();
            assert!(o.status.success());
            assert!(!String::from_utf8_lossy(&o.stdout).contains("F-ASSERT"));
            String::from_utf8(o.stderr).unwrap()
        };
        assert_eq!(get("1"), "| a\u{fffd}[2J\n| F-ASSERT\n");
        assert_eq!(get("2"), "| no end\n");
        assert_eq!(get("3").lines().count(), 257);
        assert_eq!(get("4").lines().count(), 256);
    });
}

#[test]
fn br15_replaced_files_keep_their_mode() {
    use std::os::unix::fs::PermissionsExt;
    let _one = one();
    let set = |p: &Path, m: u32| fs::set_permissions(p, fs::Permissions::from_mode(m)).unwrap();
    let mode = |p: &Path| fs::metadata(p).unwrap().permissions().mode() & 0o7777;
    let mut d = Direct::new(&all(), b"");
    let f = d.t.at("f");
    assert_eq!(d.st(&replace("f", b"1")), OK);
    assert_eq!(mode(&f), 0o600);
    assert_eq!(d.st(&create("g", b"1")), OK);
    assert_eq!(mode(&d.t.at("g")), 0o600);
    for (old, new) in [
        (0o7755, 0o755),
        (0o644, 0o644),
        (0o400, 0o400),
        (0o2640, 0o640),
    ] {
        set(&f, old);
        assert_eq!(d.st(&replace("f", b"2")), OK);
        assert_eq!(mode(&f), new);
    }
    sandbox("br15", || {
        let t = Tmp::new();
        fs::write(t.at("f"), "old").unwrap();
        set(&t.at("f"), 0o4751);
        let r = go(
            &asker(&replace("f", b"new")),
            &all(),
            Some(&t.at("")),
            Default::default(),
        );
        assert_eq!(r, Ok(Outcome::Exit(0)));
        assert_eq!(mode(&t.at("f")), 0o751);
        assert_eq!(sys::broker_try(91, [200, 0o4755, 0, 0]) & 0x7f, 31);
        assert_eq!(sys::broker_try(91, [200, 0o755, 0, 0]) & 0x7f, 0);
    });
}

#[test]
fn br16_refused_requests_count() {
    let _one = one();
    let mut d = Direct::new(&[grant("console.write", None)], b"");
    d.b.used.requests = MAX_REQUESTS - 2;
    assert_eq!(d.st(&line(5)), DENIED);
    assert_eq!(d.st(&read("f", 5)), DENIED);
    assert_eq!(d.b.used.requests, MAX_REQUESTS);
    assert_eq!(d.st(&show(b"x")), LIMIT);
    assert_eq!(d.st(&line(5)), LIMIT);
}

fn secret(limit: u32, wait: u64) -> Vec<u8> {
    let mut r = req(6, "", b"", b"", limit);
    r[24..32].copy_from_slice(&wait.to_le_bytes());
    r
}

fn echo(fd: i32) -> bool {
    sys::terminal(fd).unwrap().echo()
}

fn until_hidden(fd: i32) {
    for _ in 0..5000 {
        if !echo(fd) {
            return;
        }
        std::thread::sleep(std::time::Duration::from_millis(2));
    }
    panic!("echo stayed on");
}

fn on(fd: i32) -> sys::Opts {
    sys::Opts {
        console: Some((fd, fd)),
        ..Default::default()
    }
}

#[test]
fn br17_secret_line_is_not_shown() {
    use std::os::fd::AsRawFd;
    let _one = one();
    let g = [grant("console.read", None)];
    let mut d = Direct::new(&[grant("console.write", None)], b"x\n");
    assert_eq!(d.st(&secret(10, SEC)), DENIED);
    let mut d = Direct::new(&g, b"one\r\ntoo long\n\xff\nlast");
    assert_eq!(d.ask(&secret(10, SEC)), (OK, b"one".to_vec()));
    assert_eq!(d.st(&secret(3, SEC)), TOO_LARGE);
    assert_eq!(d.st(&secret(10, SEC)), INVALID_TEXT);
    assert_eq!(d.ask(&secret(10, SEC)), (OK, b"last".to_vec()));
    assert_eq!(d.st(&secret(10, SEC)), END_OF_INPUT);
    assert!(d.b.kept().is_empty());
    for bad in [
        secret(MAX_LINE as u32 + 1, SEC),
        req(6, "a", b"", b"", 1),
        req(6, "", b"", b"x", 1),
    ] {
        assert!(Head::parse(bad[..32].try_into().unwrap()).is_none());
    }
    sandbox("br17", || {
        let (m, s) = sys::pty().unwrap();
        let (m, s) = (m.as_raw_fd(), s.as_raw_fd());
        let before = sys::terminal(s).unwrap();
        assert!(before.echo());
        let typist = std::thread::spawn(move || {
            until_hidden(s);
            sys::write_some(m, b"hidden\n").unwrap();
        });
        let r = go(&asker(&secret(20, 10 * SEC)), &g, None, on(s));
        typist.join().unwrap();
        assert_eq!(r, Ok(Outcome::Exit(0)));
        assert_eq!(sys::terminal(s).unwrap(), before);
        let soon = std::time::Instant::now() + std::time::Duration::from_millis(50);
        assert!(!sys::ready(m, false, soon), "the terminal echoed");
    });
}

#[test]
fn br18_terminal_is_restored() {
    use std::os::fd::AsRawFd;
    let _one = one();
    let g = [grant("console.read", None)];
    // A timeout drops what was typed.
    let (m, s) = sys::pty().unwrap();
    let plan = connect(&g, &[]).unwrap().unwrap();
    let mut b = Broker::new(
        plan,
        s.try_clone().unwrap().into(),
        m.try_clone().unwrap().into(),
    );
    let r = secret(20, SEC / 5);
    let h = Head::parse(r[..32].try_into().unwrap()).unwrap();
    let fd = s.as_raw_fd();
    let typist = std::thread::spawn(move || {
        until_hidden(fd);
        sys::write_some(m.as_raw_fd(), b"half").unwrap();
        m
    });
    assert_eq!(b.answer(&h, &[]).0, TIMEOUT);
    let _m = typist.join().unwrap();
    assert!(echo(fd) && b.kept().is_empty());

    sandbox("br18", || {
        let (_m, s) = sys::pty().unwrap();
        let s = s.as_raw_fd();
        let before = sys::terminal(s).unwrap();
        let r = go(&asker(&secret(20, SEC / 10)), &g, None, on(s));
        assert_eq!(r, Ok(Outcome::Exit(TIMEOUT as u8)));
        assert_eq!(sys::terminal(s).unwrap(), before);

        // The program ends while the broker waits.
        let mut p = asker(&secret(20, 60 * SEC));
        let at = p.windows(3).position(|w| w == [0x48, 0x81, 0xec]).unwrap();
        // A pause, then exit.
        let quit = [
            &[0xb9, 0, 0, 0, 0x20, 0xff, 0xc9, 0x75, 0xfc][..],
            &[0x31, 0xff, 0xb8, 231, 0, 0, 0, 0x0f, 0x05],
        ]
        .concat();
        p[at..at + quit.len()].copy_from_slice(&quit);
        let t = std::time::Instant::now();
        assert_eq!(go(&p, &g, None, on(s)), Ok(Outcome::Exit(0)));
        assert!(t.elapsed().as_secs() < 20);
        assert_eq!(sys::terminal(s).unwrap(), before);

        // The broker dies while echo is off.
        let o = sys::Opts {
            crash: true,
            ..on(s)
        };
        assert_eq!(
            go(&asker(&secret(20, 10 * SEC)), &g, None, o),
            Ok(Outcome::Exit(99))
        );
        assert_eq!(sys::terminal(s).unwrap(), before);
    });
}

#[test]
fn br19_only_terminal_settings() {
    let _one = one();
    sandbox("br19", || {
        assert_eq!(sys::broker_try(16, [200, 0x5401, 0, 0]) & 0x7f, 31);
        assert_eq!(sys::broker_try_tty(200, [200, 0x5401, 0, 0]) & 0x7f, 0);
        assert_eq!(sys::broker_try_tty(200, [200, 0x5402, 0, 0]) & 0x7f, 0);
        assert_eq!(sys::broker_try_tty(200, [200, 0x5412, 0, 0]) & 0x7f, 31);
        assert_eq!(sys::broker_try_tty(200, [201, 0x5401, 0, 0]) & 0x7f, 31);
    });
}

#[test]
fn cr13_bytes_follow_the_rules_of_text() {
    let _one = one();
    let mut d = Direct::new(&all(), b"");
    let x = [0u8, 0xff, 0xfe, 10];
    let q = |op, n: &str, v: &[u8], l| req(op, "a", n.as_bytes(), v, l);
    assert_eq!(d.st(&q(17, "f", &x, 0)), OK);
    assert_eq!(d.st(&q(17, "f", &x, 0)), EXISTS);
    assert_eq!(d.ask(&q(16, "f", b"", 4)), (OK, x.to_vec()));
    assert_eq!(d.st(&q(16, "f", b"", 3)), TOO_LARGE);
    assert_eq!(d.st(&read("f", 4)), INVALID_TEXT);
    assert_eq!(d.st(&replace("f", &x)), INVALID_TEXT);
    assert_eq!(d.st(&q(18, "f", &[0x80], 0)), OK);
    assert_eq!(d.ask(&q(16, "f", b"", 4)), (OK, vec![0x80]));
    for op in 16..19 {
        assert_eq!(d.st(&q(op, "../outside", b"", 0)), INVALID_NAME);
        assert_eq!(d.st(&req(op, "b", b"f", b"", 0)), DENIED);
    }
    symlink("../outside", d.t.at("l")).unwrap();
    assert_eq!(d.st(&q(16, "l", b"", 100)), NOT_A_FILE);
    let mut big = q(18, "f", b"", 0);
    big[12..16].copy_from_slice(&(MAX_FILE as u32 + 1).to_le_bytes());
    for bad in [
        big,
        q(16, "f", b"", MAX_FILE as u32 + 1),
        q(16, "f", b"x", 1),
        q(17, "f", b"", 1),
        q(15, "f", b"", 0),
        q(19, "f", b"", 0),
    ] {
        assert!(Head::parse(bad[..32].try_into().unwrap()).is_none());
    }
    let mut r = Direct::new(&[grant("storage.read", Some("a"))], b"");
    assert_eq!(r.st(&q(17, "f", &x, 0)), DENIED);
    let mut w = Direct::new(&[grant("storage.write", Some("a"))], b"");
    assert_eq!(w.st(&q(16, "f", b"", 1)), DENIED);
}

#[test]
fn j74_crypto_needs_its_broker() {
    let g = grant("crypto.use", None);
    assert!(rights(std::slice::from_ref(&g)).is_some());
    assert!(rights(&[g.clone(), g.clone()]).is_none());
    assert!(rights(&[grant("crypto.use", Some("a"))]).is_none());
    let a = Admitted {
        purpose: "test".into(),
        kind: "program".into(),
        profile: "server".into(),
        permissions: 1,
        grants: vec![g],
        dependencies: 0,
        bridges: 0,
        hardening_off: 0,
        builds: 1,
        program: exits(0),
    };
    assert!(matches!(
        load_areas(b"", |_| Ok(a.clone()), &[], &|| ()),
        Err(Refusal::Sandbox(_))
    ));
    assert!(matches!(
        crate::load_crypto(b"", |_| Ok(a.clone()), &[], &|| (), &|| None),
        Err(Refusal::Sandbox(_))
    ));
    // A broker that cannot confine itself.
    let not = exits(0);
    assert!(matches!(
        crate::load_crypto(b"", |_| Ok(a.clone()), &[], &|| (), &|| Some(not.clone())),
        Err(Refusal::Sandbox(_))
    ));
}
