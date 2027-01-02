//! Signed libraries (section 16.11).
#![cfg(all(target_os = "linux", target_arch = "x86_64"))]

mod common;
#[path = "../../segl-container/tests/common/mod.rs"]
mod fixtures;

use std::collections::BTreeMap;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::OnceLock;

use segl_compiler::deps::{self, Given, Relock};
use segl_compiler::native::{link_tests, link_traced, Entry};
use segl_compiler::sir::*;
use segl_compiler::{check_own, recheck, run_main, run_sir, trace, Checked, End, Error};
use segl_container::cbor::{encode_array_header, encode_text};
use segl_container::container::parse_header;
use segl_container::format::upper;
use segl_container::manifest::*;
use segl_container::pack::{manifest_bytes, pack_project};
use segl_container::policy_encode::encode_policy;
use segl_container::verify::{verify, VerifyInput};
use segl_container::{BuildKind, Registry};

fn id(k: &str) -> String {
    upper(&fixtures::pair(k).id)
}
fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

struct Tmp(PathBuf);
impl Drop for Tmp {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}
impl Tmp {
    fn new() -> Tmp {
        static N: AtomicUsize = AtomicUsize::new(0);
        let d = std::env::temp_dir().join(format!(
            "seglc-lib-{}-{}",
            std::process::id(),
            N.fetch_add(1, Ordering::SeqCst)
        ));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(&d).unwrap();
        Tmp(d)
    }
    fn file(&self, n: &str, b: &[u8]) -> PathBuf {
        let p = self.0.join(n);
        fs::write(&p, b).unwrap();
        p
    }
    fn project(&self, kind: &str, name: &str, spec: &str, body: &str) -> PathBuf {
        let stem = name.to_lowercase();
        let d = self.0.join(&stem);
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(&d).unwrap();
        for (n, b) in tree(kind, name, "1.0.0", spec, body) {
            fs::write(d.join(n), b).unwrap();
        }
        d
    }
}

fn tree(kind: &str, name: &str, v: &str, spec: &str, body: &str) -> BTreeMap<String, Vec<u8>> {
    let stem = name.to_lowercase();
    BTreeMap::from([
        (
            "segl.toml".into(),
            format!("kind = \"{kind}\"\ntargets = [\"linux-x86_64\"]\n").into_bytes(),
        ),
        (
            format!("{stem}.spec.segl"),
            format!("container {name} version {v}\nprofile server\n{spec}\nend\n").into_bytes(),
        ),
        (
            format!("{stem}.segl"),
            format!("container body {name}\n{body}\nend\n").into_bytes(),
        ),
    ])
}

fn uses(name: &str, v: &str, k: &str) -> String {
    format!("use {name} {v} signed_by \"{}\"\n", id(k))
}

fn policy(revoked: &[&str]) -> (Vec<u8>, Vec<u8>) {
    let keys = [
        ("a".to_string(), fixtures::pair("test-a")),
        ("b".to_string(), fixtures::pair("test-b")),
    ];
    let rules = [("*".to_string(), vec!["a".to_string(), "b".to_string()], 1)];
    let rev: Vec<Vec<u8>> = revoked
        .iter()
        .map(|k| fixtures::pair(k).id.to_vec())
        .collect();
    let p = encode_policy("test", 1, &keys, &rules, &rev);
    let s = fixtures::policy_sig("test-a", &p);
    (p, s)
}
fn good() -> &'static (Vec<u8>, Vec<u8>) {
    static P: OnceLock<(Vec<u8>, Vec<u8>)> = OnceLock::new();
    P.get_or_init(|| policy(&[]))
}
fn given_with(p: &(Vec<u8>, Vec<u8>), libs: &[PathBuf]) -> Given {
    Given {
        policy: p.0.clone(),
        policy_sig: p.1.clone(),
        root_key: fixtures::key_file("test-a.pair"),
        libraries: libs.to_vec(),
    }
}
fn given(libs: &[PathBuf]) -> Given {
    given_with(good(), libs)
}

/// A library before it is signed.
#[derive(Clone)]
struct Lib {
    m: Manifest,
    perms: Vec<PermissionEntry>,
    deps: Vec<DepEntry>,
    files: BTreeMap<String, Vec<u8>>,
    hard: bool,
}

fn lib_v(name: &str, v: &str, spec: &str, body: &str) -> Lib {
    let n: Vec<u64> = v.split('.').map(|x| x.parse().unwrap()).collect();
    let mut perms: Vec<PermissionEntry> = spec
        .lines()
        .filter_map(|l| l.strip_prefix("requires "))
        .map(|r| match r.split_once("(area => \"") {
            Some((i, a)) => PermissionEntry {
                id: i.into(),
                area: Some(a.trim_end_matches("\")").into()),
            },
            None => PermissionEntry {
                id: r.into(),
                area: None,
            },
        })
        .collect();
    perms.sort();
    Lib {
        m: Manifest {
            purpose: "test".into(),
            name: name.into(),
            version: [n[0], n[1], n[2]],
            kind: "library".into(),
            profile: "server".into(),
            builds: vec![],
            files: vec![],
            unsafe_bridges: vec![],
            source_hash: [0; 64],
        },
        perms,
        deps: vec![],
        files: tree("library", name, v, spec, body),
        hard: false,
    }
}
fn lib(name: &str, spec: &str, body: &str) -> Lib {
    lib_v(name, "1.0.0", spec, body)
}

fn lock_text(ds: &[DepEntry]) -> String {
    let mut ds = ds.to_vec();
    ds.sort_by(|a, b| a.name.cmp(&b.name));
    ds.iter()
        .map(|d| {
            format!(
                "[[dependency]]\nname = \"{}\"\nversion = \"{}.{}.{}\"\nmanifest_sha3_512 = \"{}\"\nsigner = \"{}\"\n",
                d.name,
                d.version[0],
                d.version[1],
                d.version[2],
                hex(&d.hash),
                upper(&d.signer)
            )
        })
        .collect::<Vec<_>>()
        .join("\n")
}

fn tree_hash(t: &BTreeMap<String, Vec<u8>>) -> [u8; 64] {
    let mut o = vec![];
    encode_array_header(&mut o, t.len() as u64);
    for (p, b) in t {
        encode_array_header(&mut o, 2);
        encode_text(&mut o, p);
        segl_container::cbor::encode_bytes(&mut o, &segl_container::sha3_512(b));
    }
    segl_container::sha3_512(&o)
}

#[derive(Clone)]
struct Signed {
    bytes: Vec<u8>,
    dep: DepEntry,
}

impl Lib {
    fn needs(mut self, ds: &[&Signed]) -> Lib {
        self.deps = ds.iter().map(|d| d.dep.clone()).collect();
        self.deps.sort_by(|a, b| a.name.cmp(&b.name));
        self.files
            .insert("segl.lock".into(), lock_text(&self.deps).into_bytes());
        self
    }
    fn sign(&self, k: &str) -> Signed {
        let mut m = self.m.clone();
        let mut pay = vec![];
        for (p, b) in &self.files {
            while pay.len() % 4096 != 0 {
                pay.push(0);
            }
            m.files.push(FileEntry {
                path: p.clone(),
                offset: pay.len() as u64,
                size: b.len() as u64,
                sha3_512: segl_container::sha3_512(b),
            });
            pay.extend(b);
        }
        m.source_hash = tree_hash(&self.files);
        let mut mb =
            encode_manifest_deps(&m, &self.perms, &self.deps, m.source_hash, "0.0.0", "none");
        if self.hard {
            let mut key = vec![];
            encode_text(&mut key, "hardening_off");
            let i = mb.windows(key.len()).position(|w| w == key).unwrap() + key.len();
            let mut item = vec![0x81];
            encode_text(&mut item, "H3");
            mb.splice(i..i + 1, item);
        }
        Signed {
            bytes: fixtures::signed(k, &mb, &pay),
            dep: DepEntry {
                name: m.name.clone(),
                version: m.version,
                hash: segl_container::sha3_512(&mb),
                signer: fixtures::pair(k).id,
            },
        }
    }
}

/// A program folder with its libraries and a matching `segl.lock`.
struct Case {
    t: Tmp,
    dir: PathBuf,
    libs: Vec<PathBuf>,
}
fn case(clauses: &str, body: &str, libs: &[&Signed]) -> Case {
    let t = Tmp::new();
    let dir = t.project("program", "App", clauses, body);
    let paths = libs
        .iter()
        .enumerate()
        .map(|(i, l)| t.file(&format!("{i}.sbx"), &l.bytes))
        .collect();
    let ds: Vec<DepEntry> = libs.iter().map(|l| l.dep.clone()).collect();
    fs::write(dir.join("segl.lock"), lock_text(&ds)).unwrap();
    Case {
        t,
        dir,
        libs: paths,
    }
}
impl Case {
    fn get(&self) -> Result<Checked, Vec<Error>> {
        deps::compile(&self.dir, &given(&self.libs))
    }
    fn ok(&self) -> Checked {
        self.get().unwrap_or_else(|e| panic!("{e:?}"))
    }
    fn no(&self, code: &str) -> String {
        refused(self.get(), code)
    }
    fn lock(&self) -> String {
        fs::read_to_string(self.dir.join("segl.lock")).unwrap()
    }
    fn set_lock(&self, s: &str) {
        fs::write(self.dir.join("segl.lock"), s).unwrap();
    }
}
fn refused<T>(r: Result<T, Vec<Error>>, code: &str) -> String {
    let e = r.err().expect("accepted");
    assert!(e.iter().any(|e| e.code == code), "want {code}: {e:?}");
    e.iter()
        .map(|e| e.display_line())
        .collect::<Vec<_>>()
        .join("\n")
}

const MAIN: &str = "fn main() is\nend";
fn small(n: i32) -> Lib {
    lib(
        "Small",
        "fn f() -> i32",
        &format!("fn f() -> i32 is\nreturn {n}\nend"),
    )
}
fn small_v(v: &str) -> Lib {
    lib_v(
        "Small",
        v,
        "fn f() -> i32",
        "fn f() -> i32 is\nreturn 1\nend",
    )
}
fn one(body: &str, l: &Signed) -> Case {
    case(&uses("Small", "1.0", "test-b"), body, &[l])
}

#[test]
fn lib1_lib2_changed_or_wrongly_signed() {
    let l = small(1).sign("test-b");
    let c = one(MAIN, &l);
    c.ok();
    let h = parse_header(&l.bytes).unwrap();
    for at in [0, 70, h.sigs_off as usize + 100, h.payload_off as usize + 3] {
        let mut b = l.bytes.clone();
        b[at] ^= 1;
        fs::write(&c.libs[0], b).unwrap();
        c.no("E0701");
    }
    // Another allowed key.
    let other = small(1).sign("test-a");
    assert!(one(MAIN, &other).no("E0701").contains("signed"));
    // An unknown key.
    let unknown = small(1).sign("unlisted");
    assert!(one(MAIN, &unknown).no("E0701").contains("L-SIG"));
    let mut r = small(1);
    r.m.purpose = "release".into();
    assert!(one(MAIN, &r.sign("test-b"))
        .no("E0701")
        .contains("L-PURPOSE"));
    // Not a library, and a manifest that disagrees with the source.
    let mut r = small(1);
    r.m.version = [1, 0, 1];
    one(MAIN, &r.sign("test-b")).no("E0701");
    let mut r = small(1);
    r.files.insert("extra.bin".into(), vec![1]);
    one(MAIN, &r.sign("test-b")).no("E0701");
}

#[test]
fn lib3_replaced_after_reading() {
    let (a, b) = (small(1).sign("test-b"), small(2).sign("test-b"));
    let c = one("fn main() is\nassert(Small.f() == 1)\nend", &a);
    let swap = || fs::write(&c.libs[0], &b.bytes).unwrap();
    let got = deps::compile_between(&c.dir, &given(&c.libs), &swap).unwrap();
    assert_eq!(run_main(&got.program).unwrap(), End::Normal);
    c.no("E0701");
    let names: Vec<_> = fs::read_dir(&c.dir)
        .unwrap()
        .map(|e| e.unwrap().file_name())
        .collect();
    assert_eq!(names.len(), 4, "{names:?}");
}

#[test]
fn lib4_d1_lock_file() {
    let l = small_v("1.2.0").sign("test-b");
    let c = case(&uses("Small", "1.1", "test-b"), MAIN, &[&l]);
    c.ok();
    let good = c.lock();
    let h = hex(&l.dep.hash);
    let extra = lock_text(&[DepEntry {
        name: "Zed".into(),
        ..l.dep.clone()
    }]);
    for bad in [
        good.replace("1.2.0", "1.1.0"),
        good.replace("1.2.0", "1.3.0"),
        good.replace(&h, &"0".repeat(128)),
        good.replace(&h, &h.to_uppercase()),
        good.replace(&id("test-b"), &id("test-a")),
        good.replace("version = \"1.2.0\"\n", ""),
        good.replace("[[dependency]]\n", ""),
        good.clone() + "more = \"x\"\n",
        good.clone() + "\n" + &extra,
        good.clone() + "\n" + &good,
        good.replace("version", "versoin"),
        good.replace('\n', "\r\n"),
        good.trim_end().to_string(),
        String::new(),
    ] {
        c.set_lock(&bad);
        c.no("E0701");
        assert_eq!(c.lock(), bad);
    }
    fs::remove_file(c.dir.join("segl.lock")).unwrap();
    c.no("E0701");
    assert!(!c.dir.join("segl.lock").exists());
    c.set_lock(&good);
    // Too old, another major version, missing and unused files.
    case(&uses("Small", "1.3", "test-b"), MAIN, &[&l]).no("E0701");
    case(&uses("Small", "0.9", "test-b"), MAIN, &[&l]).no("E0701");
    case("use Small 1.0 signed_by \"AB\"", MAIN, &[&l]).no("E0701");
    refused(deps::compile(&c.dir, &given(&[])), "E0701");
    refused(
        deps::compile(&c.dir, &given(&[c.libs[0].clone(), c.libs[0].clone()])),
        "E0701",
    );
    let d = c.t.project("program", "Plain", "", MAIN);
    refused(deps::compile(&d, &given(&c.libs)), "E0701");
}

#[test]
fn lib5_relock_needs_an_extra_step() {
    let l = small_v("1.2.0").sign("test-b");
    let c = one(MAIN, &l);
    fs::remove_file(c.dir.join("segl.lock")).unwrap();
    let g = given(&c.libs);
    deps::lock(&c.dir, &g, &Relock::default()).unwrap();
    assert_eq!(c.lock(), lock_text(std::slice::from_ref(&l.dep)));
    c.ok();
    let with = |d: DepEntry| c.set_lock(&lock_text(&[d]));
    let signer = Relock {
        new_signer: vec!["Small".into()],
        downgrade: vec![],
    };
    let down = Relock {
        new_signer: vec![],
        downgrade: vec!["Small".into()],
    };
    with(DepEntry {
        version: [1, 1, 0],
        hash: [1; 64],
        ..l.dep.clone()
    });
    deps::lock(&c.dir, &g, &Relock::default()).unwrap();
    for (old, right, wrong) in [
        (
            DepEntry {
                signer: fixtures::pair("test-a").id,
                ..l.dep.clone()
            },
            &signer,
            &down,
        ),
        (
            DepEntry {
                version: [1, 3, 0],
                ..l.dep.clone()
            },
            &down,
            &signer,
        ),
    ] {
        with(old.clone());
        let e = refused(deps::lock(&c.dir, &g, &Relock::default()), "E0701");
        assert!(e.contains("--allow-"), "{e}");
        refused(deps::lock(&c.dir, &g, wrong), "E0701");
        assert_eq!(c.lock(), lock_text(&[old]));
        deps::lock(&c.dir, &g, right).unwrap();
        assert_eq!(c.lock(), lock_text(std::slice::from_ref(&l.dep)));
    }
    with(DepEntry {
        hash: [1; 64],
        ..l.dep.clone()
    });
    refused(
        deps::lock(
            &c.dir,
            &g,
            &Relock {
                new_signer: vec!["Small".into()],
                downgrade: vec!["Small".into()],
            },
        ),
        "E0701",
    );
    c.set_lock("damaged\n");
    refused(deps::lock(&c.dir, &g, &Relock::default()), "E0701");
}

const W: &str = "requires console.write\n";
fn talker(req: &str) -> Lib {
    lib(
        "Talk",
        &format!("{req}fn say()"),
        "fn say() is\nlet _ := Console.write(\"hi\", 1s)\nend",
    )
}
fn relay(req: &str, inner: &Signed) -> Lib {
    lib(
        "Relay",
        &format!("{req}{}fn pass()", uses("Talk", "1.0", "test-b")),
        "fn pass() is\nTalk.say()\nend",
    )
    .needs(&[inner])
}

#[test]
fn a4_1_lib6_lib7_permissions() {
    let t = talker(W).sign("test-b");
    let u = uses("Talk", "1.0", "test-b");
    let body = "fn main() is\nend\ntest \"t\" is\nTalk.say()\nmatch Console.test_output() is\nwhen Ok(o) => assert(o.as_str() == \"| hi\\n\")\nwhen Err(_) => assert(false)\nend\nend";
    assert!(case(&u, body, &[&t]).no("E0603").contains("Talk"));
    case(&format!("requires console.read\n{u}"), body, &[&t]).no("E0603");
    agree(&case(&format!("{W}{u}"), body, &[&t]));

    // The program lists it, the library does not.
    let hidden = talker("").sign("test-b");
    case(&format!("{W}{u}"), MAIN, &[&hidden]).no("E0601");
    // The source lists it and the manifest hides it.
    let mut h = talker(W);
    h.perms.clear();
    case(&format!("{W}{u}"), MAIN, &[&h.sign("test-b")]).no("E0701");

    let v = uses("Relay", "1.0", "test-a");
    let r = relay(W, &hidden).sign("test-a");
    case(&format!("{W}{v}"), MAIN, &[&r, &hidden]).no("E0601");
    let r = relay("", &t).sign("test-a");
    assert!(case(&format!("{W}{v}"), MAIN, &[&r, &t])
        .no("E0603")
        .contains("Talk"));
    let r = relay(W, &t).sign("test-a");
    case(&v, MAIN, &[&r, &t]).no("E0603");
    case(
        &format!("{W}{v}"),
        "fn main() is\nRelay.pass()\nend",
        &[&r, &t],
    )
    .ok();
}

const SPEC: &str = "
const Top: i32 := 9
type Level is range 0 .. 9
type Mode is enum
On(n: i32)
Off
end
type Span is record
lo: i32
hi: i32
invariant lo <= hi
end
type Bag is private
type W<T> is record
v: T
end
type E<T> is enum
Has(v: T)
Empty
end
fn need(n: i32) -> i32
pre n > 0
post result > 0
fn span(a: i32, b: i32) -> Span
fn level(n: i32) -> Level
fn bag(s: String) -> Bag
fn size(b: &Bag) -> usize
fn lend(b: &Bag) -> &String
fn grow(b: &mut Bag)
fn open(b: Bag) -> String
fn keep<T>(v: T) -> T
fn wrap<T>(v: T) -> W<T>
impl Bag
fn twice(&self) -> usize
end
impl<T> W<T>
fn make(v: T) -> W<T>
fn take(self) -> W<T>
end
";
const BODY: &str = "
const Top: i32 := 9
type Inner is range 0 .. 9
type Bag is record
i: String
end
fn hidden() -> i32 is
return 1
end
fn need(n: i32) -> i32
pre n > 0
post result > 0
is
return n
end
fn span(a: i32, b: i32) -> Span is
return Span { lo: a, hi: b }
end
fn level(n: i32) -> Level is
let _ := Off
return n
end
fn bag(s: String) -> Bag is
let x: Inner := 1
return Bag { i: s }
end
fn size(b: &Bag) -> usize is
return b.i.len()
end
fn lend(b: &Bag) -> &String is
return &b.i
end
fn grow(b: &mut Bag) is
b.i.push(\"!\")
end
fn open(b: Bag) -> String is
return String.from(b.i.as_str())
end
fn keep<T>(v: T) -> T is
let _ := hidden()
return v
end
fn wrap<T>(v: T) -> W<T> is
return W.make(v)
end
impl Bag
fn twice(&self) -> usize is
return self.once() * 2
end
fn once(&self) -> usize is
return size(self)
end
end
impl<T> W<T>
fn make(v: T) -> W<T> is
return W { v: v }
end
fn take(self) -> W<T> is
return self.inner()
end
fn inner(self) -> W<T> is
return self
end
end
test \"own\" is
assert(hidden() == 1)
end
";
fn kit() -> &'static Signed {
    static K: OnceLock<Signed> = OnceLock::new();
    K.get_or_init(|| lib("Kit", SPEC, BODY).sign("test-b"))
}
fn with_kit(body: &str) -> Case {
    case(&uses("Kit", "1.0", "test-b"), body, &[kit()])
}
fn in_main(s: &str) -> Case {
    with_kit(&format!("fn main() is\n{s}\nend"))
}

/// Runs every test and `main` both ways and returns the faults.
fn agree(c: &Case) -> Vec<String> {
    let p = c.ok().program;
    let mut es: Vec<Entry> = (0..p.functions.len())
        .filter(|&i| p.functions[i].kind == FnKind::Test)
        .map(Entry)
        .collect();
    let mut want: Vec<String> = run_sir(&p)
        .unwrap()
        .into_iter()
        .map(|r| r.fault.unwrap_or_default())
        .collect();
    if let Some(m) = p.main {
        es.push(Entry(m));
        want.push(match run_main(&p).unwrap() {
            End::Fault(f) => f,
            _ => String::new(),
        });
    }
    let exe = c.t.0.join("exe");
    link_tests(&p, &es, &exe).unwrap();
    for (i, w) in want.iter().enumerate() {
        let o = common::start(Command::new(&exe).arg(i.to_string())).unwrap();
        let got = String::from_utf8_lossy(&o.stderr).trim().to_string();
        assert_eq!(o.status.success(), w.is_empty(), "{i}: {w} / {got}");
        assert!(got.contains(w.as_str()), "{w} / {got}");
    }
    want
}

#[test]
fn lib8_private_items() {
    for (s, code) in [
        ("let _ := Kit.hidden()", "E0101"),
        ("let _ := hidden()", "E0101"),
        ("let x: Kit.Inner := 1", "E0101"),
        ("let _ := Kit.Bag { i: 1 }", "E0101"),
        ("let b := Kit.bag(String.new())\nlet _ := b.i.len()", "E0101"),
        ("let b := Kit.bag(String.new())\nlet _ := b.once()", "E0101"),
        ("let w := Kit.wrap(1)\nlet _ := w.inner()", "E0101"),
        ("let m := Kit.Mode.Off\nmatch m is\nwhen Kit.Mode.On(n) =>\nwhen Off(x) =>\nwhen _ =>\nend", "E0201"),
        ("let m := Off", "E0101"),
        ("let a := Kit.bag(String.new())\nlet b := Kit.bag(String.new())\nlet _ := a == b", "E0201"),
        ("let _ := Kit.Missing", "E0101"),
    ] {
        let e = in_main(s).get().err().unwrap_or_else(|| panic!("accepted: {s}"));
        assert!(e.iter().any(|e| e.code == code), "{s}: {e:?}");
    }
    assert!(in_main("let _ := Kit.hidden()")
        .no("E0101")
        .contains("private"));
    with_kit("impl Kit.Span\nfn x(&self) is\nend\nend\nfn main() is\nend").no("E0201");
    with_kit("impl<T> Kit.W<T>\nfn x(&self) is\nend\nend\nfn main() is\nend").no("E0201");
    // A public function that shows a private type.
    let l = lib(
        "Small",
        "fn f() -> Inner",
        "type Inner is range 0 .. 1\nfn f() -> Inner is\nreturn 1\nend",
    )
    .sign("test-b");
    one(MAIN, &l).no("E0101");
    let l = lib("Small", "type P is private", "type P is range 0 .. 1").sign("test-b");
    assert!(one(MAIN, &l).no("").contains("not supported yet"));
    // An indirect library stays closed.
    let mid = lib(
        "Mid",
        &format!("{}fn get() -> Kit.Span", uses("Kit", "1.0", "test-b")),
        "fn get() -> Kit.Span is\nreturn Kit.span(1, 2)\nend",
    )
    .needs(&[kit()])
    .sign("test-a");
    let u = uses("Mid", "1.0", "test-a");
    case(
        &u,
        "fn main() is\nlet s := Mid.get()\nlet t := s\nend",
        &[&mid, kit()],
    )
    .ok();
    case(
        &u,
        "fn main() is\nlet s := Mid.get()\nlet t := s.lo\nend",
        &[&mid, kit()],
    )
    .no("E0101");
    case(
        &u,
        "fn main() is\nlet s := Kit.need(1)\nend",
        &[&mid, kit()],
    )
    .no("E0101");
}

#[test]
fn lib9_name_conflicts() {
    with_kit("type Kit is range 0 .. 1\nfn main() is\nend").no("E0102");
    with_kit("fn g<Kit>(x: Kit) is\nend\nfn main() is\nend").no("E0102");
    with_kit("fn g(Kit: i32) is\nend\nfn main() is\nend").no("E0102");
    in_main("let Kit := 1").no("E0102");
    let u = uses("Kit", "1.0", "test-b");
    case(&format!("{u}{u}"), MAIN, &[kit()]).no("E0102");
    // The same names in two containers do not meet.
    agree(&with_kit(
        "const Top: i32 := 3\nconst Off: i32 := 7\ntype Level is range 0 .. 100\nfn hidden() -> i32 is\nreturn 50\nend\nfn need(n: i32) -> i32 is\nreturn 0\nend\nfn main() is\nassert(Top == 3 and Kit.Top == 9 and Off == 7)\nassert(need(1) == 0 and Kit.need(1) == 1)\nassert(Kit.keep(hidden()) == 50)\nend",
    ));
}

#[test]
fn d4_1_cycles() {
    let fake = |n: &str| Signed {
        bytes: vec![],
        dep: DepEntry {
            name: n.into(),
            version: [1, 0, 0],
            hash: [0; 64],
            signer: fixtures::pair("test-b").id,
        },
    };
    let a = lib("Aa", &uses("Bb", "1.0", "test-b"), "")
        .needs(&[&fake("Bb")])
        .sign("test-b");
    let b = lib("Bb", &uses("Aa", "1.0", "test-b"), "")
        .needs(&[&fake("Aa")])
        .sign("test-b");
    case(&uses("Aa", "1.0", "test-b"), MAIN, &[&a, &b]).no("E0702");
    let s = lib("Aa", &uses("Aa", "1.0", "test-b"), "")
        .needs(&[&fake("Aa")])
        .sign("test-b");
    case(&uses("Aa", "1.0", "test-b"), MAIN, &[&s]).no("E0702");
}

#[test]
fn lib10_limits_and_two_versions() {
    // A chain, built from the bottom.
    let mut chain: Vec<Signed> = vec![];
    for i in (0..9).rev() {
        let n = format!("C{i}");
        let l = match chain.last() {
            None => lib(&n, "", ""),
            Some(prev) => {
                let below: Vec<&Signed> = chain.iter().collect();
                lib(&n, &uses(&prev.dep.name, "1.0", "test-b"), "").needs(&below)
            }
        };
        chain.push(l.sign("test-b"));
    }
    let all: Vec<&Signed> = chain.iter().collect();
    case(&uses("C1", "1.0", "test-b"), MAIN, &all[..8]).ok();
    case(&uses("C0", "1.0", "test-b"), MAIN, &all).no("E1003");

    let mut many: Vec<Signed> = chain[..8].to_vec();
    for i in 0..9 {
        many.push(lib(&format!("N{i}"), "", "").sign("test-b"));
    }
    let list = |k: usize| -> (String, Vec<&Signed>) {
        let u = many[7..k]
            .iter()
            .map(|l| uses(&l.dep.name, "1.0", "test-b"))
            .collect();
        (u, many[..k].iter().collect())
    };
    let (u, ls) = list(16);
    case(&u, MAIN, &ls).ok();
    let (u, ls) = list(17);
    case(&u, MAIN, &ls).no("E1003");

    let (a, b) = (small(1).sign("test-b"), small_v("1.2.0").sign("test-b"));
    let mid = lib("Mid", &uses("Small", "1.0", "test-b"), "")
        .needs(&[&a])
        .sign("test-a");
    let u = uses("Mid", "1.0", "test-a") + &uses("Small", "1.0", "test-b");
    case(&u, MAIN, &[&mid, &a]).ok();
    case(&u, MAIN, &[&mid, &b]).no("E0701");
    case(&u, MAIN, &[&mid, &a, &b]).no("E0701");
}

fn check(c: &[u8], p: &(Vec<u8>, Vec<u8>)) -> Result<String, segl_container::Error> {
    verify(VerifyInput {
        container: c,
        policy: &p.0,
        policy_sig: &p.1,
        root_key: &fixtures::key_file("test-a.pair"),
        target: None,
        kind: BuildKind::Test,
        registry: &Registry::embedded().unwrap(),
    })
}
fn start(c: &[u8], p: &(Vec<u8>, Vec<u8>)) -> Result<segl_loader::Outcome, segl_loader::Refusal> {
    segl_container::load::load_bytes(
        VerifyInput {
            container: c,
            policy: &p.0,
            policy_sig: &p.1,
            root_key: &fixtures::key_file("test-a.pair"),
            target: None,
            kind: BuildKind::Test,
            registry: &Registry::embedded().unwrap(),
        },
        &|| (),
    )
}
fn signed_file(f: &Path, k: &str) -> Vec<u8> {
    let (m, p) = fixtures::parts(&fs::read(f).unwrap());
    fixtures::signed(k, &m, &p)
}

#[test]
fn lib11_lib14_pack_verify_run_and_revoke() {
    let t = small(1).sign("test-b");
    let mid = lib(
        "Mid",
        &format!("{}fn g() -> i32", uses("Small", "1.0", "test-b")),
        "fn g() -> i32 is\nreturn Small.f()\nend",
    )
    .needs(&[&t])
    .sign("test-a");
    let c = case(
        &uses("Mid", "1.0", "test-a"),
        "fn main() is\nassert(Mid.g() == 1)\nend",
        &[&mid, &t],
    );
    let before = c.lock();
    segl_compiler::native::build(&c.ok()).unwrap();
    assert_eq!(c.lock(), before);
    let rec_path = c.dir.join("app.build");
    let rec = fs::read_to_string(&rec_path).unwrap();
    for d in [&mid.dep, &t.dep] {
        assert!(
            rec.contains(&format!(
                "dependency = \"{} 1.0.0 {} {}\"\n",
                d.name,
                hex(&d.hash),
                upper(&d.signer)
            )),
            "{rec}"
        );
    }
    let cut = rec
        .lines()
        .filter(|l| !l.contains("Small"))
        .map(|l| format!("{l}\n"))
        .collect::<String>();
    for bad in [cut, rec.replace(&hex(&t.dep.hash), &"1".repeat(128))] {
        fs::write(&rec_path, bad).unwrap();
        let e = pack_project(&c.dir, BuildKind::Test)
            .unwrap_err()
            .to_string();
        assert!(e.starts_with("E1102"), "{e}");
    }
    fs::write(&rec_path, &rec).unwrap();
    let app = signed_file(&pack_project(&c.dir, BuildKind::Test).unwrap(), "test-a");
    assert_eq!(
        dependencies(manifest_bytes(&app).unwrap()).unwrap(),
        vec![mid.dep.clone(), t.dep.clone()]
    );
    let out = check(&app, good()).unwrap();
    assert!(
        out.contains("Mid 1.0.0") && out.contains(&hex(&t.dep.hash)) && out.contains(&id("test-b")),
        "{out}"
    );
    assert!(out.contains("cannot prove"), "{out}");
    match start(&app, good()) {
        Err(segl_loader::Refusal::Sandbox(w)) => {
            let _ = writeln!(std::io::stderr(), "NOT RUN: lib14 ({w})");
        }
        r => assert_eq!(r, Ok(segl_loader::Outcome::Exit(0))),
    }
    let rev = policy(&["test-b"]);
    assert!(
        refused(deps::compile(&c.dir, &given_with(&rev, &c.libs)), "E0701").contains("L-POLICY")
    );
    assert_eq!(
        check(&app, &rev).unwrap_err(),
        segl_container::Error::Policy
    );
    assert!(
        matches!(start(&app, &rev), Err(segl_loader::Refusal::Verify { text, exit: 3 }) if text.starts_with("L-POLICY"))
    );
}

#[test]
fn j58_libraries_are_packed_strictly() {
    let t = Tmp::new();
    let d = t.project(
        "library",
        "Talk",
        &format!("{W}fn say()"),
        "fn say() is\nend",
    );
    let b = fs::read(pack_project(&d, BuildKind::Test).unwrap()).unwrap();
    let m = manifest_bytes(&b).unwrap();
    assert!(m.windows(13).any(|w| w == b"console.write"));
    assert!(pack_project(&d, BuildKind::Release).is_err());
    let s = small(1).sign("test-b");
    let d = t.project("library", "Mid", &uses("Small", "1.0", "test-b"), "");
    assert!(pack_project(&d, BuildKind::Test)
        .unwrap_err()
        .to_string()
        .starts_with("E1105"));
    fs::write(d.join("segl.lock"), lock_text(std::slice::from_ref(&s.dep))).unwrap();
    let b = fs::read(pack_project(&d, BuildKind::Test).unwrap()).unwrap();
    assert_eq!(
        dependencies(manifest_bytes(&b).unwrap()).unwrap(),
        vec![s.dep.clone()]
    );
    for (spec, body) in [("requires net.connect", ""), ("", "bridge B\nend")] {
        let d = t.project("library", "Bad", spec, body);
        assert!(pack_project(&d, BuildKind::Test)
            .unwrap_err()
            .to_string()
            .starts_with("E1104"));
    }
    let d = t.project("library", "Bad", "", "");
    fs::create_dir(d.join("bridges")).unwrap();
    fs::write(d.join("bridges/x"), "x").unwrap();
    assert!(pack_project(&d, BuildKind::Test).is_err());
    let d = t.project("library", "Bad", "", "");
    fs::create_dir(d.join("assets")).unwrap();
    std::os::unix::fs::symlink("../segl.toml", d.join("assets/x")).unwrap();
    assert!(pack_project(&d, BuildKind::Test).is_err());
    let d = t.project("library", "Bad", "", "");
    fs::remove_file(d.join("bad.segl")).unwrap();
    assert!(pack_project(&d, BuildKind::Test).is_err());
}

#[test]
fn lib12_ownership_across_the_border() {
    let c = with_kit(
        "fn main() is\nend\ntest \"t\" is\nlet mut b := Kit.bag(String.from(\"abc\"))\nKit.grow(&mut b)\nassert(Kit.size(&b) == 4)\nassert(b.twice() == 8)\nassert(Kit.lend(&b).len() == 4)\nlet s := Kit.open(b)\nlet w := Kit.wrap(s)\nlet back := Kit.keep(w.take())\nassert(back.v.len() == 4)\nlet left := Kit.wrap(Kit.bag(String.from(12)))\nend",
    );
    assert!(agree(&c).iter().all(|f| f.is_empty()));
    let p = c.ok().program;
    let i = p
        .functions
        .iter()
        .position(|f| f.kind == FnKind::Test)
        .unwrap();
    let tr = trace(&p, i).unwrap();
    assert!(
        tr.allocations > 0 && tr.live == 0 && !tr.drops.is_empty(),
        "{tr:?}"
    );
    let exe = c.t.0.join("traced");
    link_traced(&p, &[Entry(i)], &exe).unwrap();
    let o = common::start(&mut Command::new(&exe)).unwrap();
    assert!(o.status.success());
    let got: Vec<String> = String::from_utf8(o.stderr)
        .unwrap()
        .lines()
        .map(String::from)
        .collect();
    // Native code also names values that were moved away.
    assert_eq!(tr.drops, ["b", "left", "back"]);
    let mut rest = got.iter();
    assert!(tr.drops.iter().all(|d| rest.any(|g| g == d)), "{got:?}");
    in_main("let b := Kit.bag(String.new())\nlet _ := Kit.open(b)\nlet _ := Kit.size(&b)")
        .no("E0301");
    in_main("let mut b := Kit.bag(String.new())\nlet r := Kit.lend(&b)\nKit.grow(&mut b)\nlet _ := r.len()").no("E0302");
    in_main("let b := Kit.bag(String.new())\nKit.grow(&mut b)").no("E0302");
    with_kit("fn f() -> &String is\nlet b := Kit.bag(String.new())\nreturn Kit.lend(&b)\nend\nfn main() is\nend").no("E0303");
}

#[test]
fn lib13_contracts_ranges_invariants_generics() {
    let c = with_kit(
        "type Mine is record\nn: i32\ninvariant n > 0\nend
fn main() is
end
test \"ok\" is
let l: Kit.Level := Kit.level(4)
assert(l == 4)
assert(Kit.Level.try_from(10).is_err())
let s := Kit.Span { lo: 1, hi: 2 }
assert(s.hi == 2 and Kit.span(1, 2) == s)
match Kit.Mode.On(3) is
when Kit.Mode.On(n) => assert(n == 3)
when Kit.Mode.Off => assert(false)
end
let w: Kit.W<i32> := Kit.W.make(5)
assert(w.v == 5)
let e: Kit.E<i32> := Kit.E.Has(6)
match e is
when Kit.E.Has(n) => assert(n == 6)
when Kit.E.Empty => assert(false)
end
let m := Kit.keep(Mine { n: 2 })
assert(m.n == 2)
end
test \"pre\" is
let _ := Kit.need(0)
end
test \"range\" is
let _ := Kit.level(10)
end
test \"inv\" is
let _ := Kit.span(2, 1)
end
test \"mine\" is
let _ := Kit.keep(Mine { n: 0 })
end",
    );
    let f = agree(&c);
    assert_eq!(f[0], "");
    assert!(f[1].starts_with("F-PRE Kit 1.0.0 kit.segl:"), "{}", f[1]);
    assert!(f[2].starts_with("F-RANGE Kit"), "{}", f[2]);
    assert!(f[3].starts_with("F-INVARIANT Kit"), "{}", f[3]);
    assert!(f[4].starts_with("F-INVARIANT App"), "{}", f[4]);
    in_main("let l: Kit.Level := 10").no("E0202");
    // An error inside a library names the library's file.
    let l = lib(
        "Small",
        "fn f() -> i32",
        "fn f() -> i32 is\nreturn true\nend",
    )
    .sign("test-b");
    let e = one(MAIN, &l).get().err().unwrap();
    assert!(e[0].path.ends_with("small.segl") && e[0].line == 3, "{e:?}");
}

#[test]
fn lib15_bridges_and_hardening() {
    let mut l = small(1);
    l.m.unsafe_bridges.push("B".into());
    one(MAIN, &l.sign("test-b")).no("E0701");
    let mut l = small(1);
    l.hard = true;
    one(MAIN, &l.sign("test-b")).no("E0701");
    let mut l = small(1);
    l.files.insert("bridges/x.rs".into(), vec![1]);
    one(MAIN, &l.sign("test-b")).no("E0701");
    let l = lib("Small", "", "bridge B\nend");
    one(MAIN, &l.sign("test-b")).no("E0701");
}

#[test]
fn lib16_both_checks_guard_the_border() {
    let t = talker(W).sign("test-b");
    let c = case(
        &format!(
            "{W}{}{}",
            uses("Kit", "1.0", "test-b"),
            uses("Talk", "1.0", "test-b")
        ),
        "fn main() is\nlet _ := Kit.need(1)\nTalk.say()\nend",
        &[kit(), &t],
    );
    let good = c.ok().program;
    let both = |p: &Program, what: &str| {
        assert!(check_own(p).is_err(), "own: {what}");
        assert!(recheck(p).is_err(), "recheck: {what}");
    };
    let f = |n: &str| good.functions.iter().position(|f| f.name == n).unwrap();
    let mut p = good.clone();
    p.shared.border.fns[f("Kit.need")].public = false;
    both(&p, "private call");
    let mut p = good.clone();
    let d = p.defs.iter().position(|d| d.name == "Kit.Bag").unwrap();
    let other = p.shared.border.fns[f("Talk.say")].unit;
    p.shared.border.defs[d].unit = other;
    both(&p, "private type");
    let mut p = good.clone();
    p.shared.border.units[other].permissions.clear();
    both(&p, "permission");
    let mut p = good.clone();
    p.shared.border.units[0].uses.clear();
    both(&p, "not used");
}

#[test]
fn command_line() {
    let l = small(1).sign("test-b");
    let c = one(
        "fn main() is\nend\ntest \"t\" is\nassert(Small.f() == 1)\nend",
        &l,
    );
    fs::remove_file(c.dir.join("segl.lock")).unwrap();
    let p = c.t.file("p.cbor", &good().0);
    c.t.file("p.cbor.sig", &good().1);
    let k = c.t.file("k.pair", &fixtures::key_file("test-a.pair"));
    let run = |cmd: &str| {
        Command::new(env!("CARGO_BIN_EXE_seglc"))
            .arg(cmd)
            .arg(&c.dir)
            .arg("--policy")
            .arg(&p)
            .arg("--root-key")
            .arg(&k)
            .arg("--library")
            .arg(&c.libs[0])
            .output()
            .unwrap()
    };
    for cmd in ["lock", "check", "emit-sir", "test", "build"] {
        let o = run(cmd);
        assert!(
            o.status.success(),
            "{cmd}: {}",
            String::from_utf8_lossy(&o.stderr)
        );
    }
    let o = Command::new(env!("CARGO_BIN_EXE_seglc"))
        .arg("lock")
        .arg(&c.dir)
        .output()
        .unwrap();
    assert_eq!(o.status.code(), Some(2));
}

#[test]
fn notes_example_uses_text_tools() {
    let t = Tmp::new();
    let copy = |n: &str| {
        let d = t.0.join(n);
        fs::create_dir(&d).unwrap();
        for e in fs::read_dir(fixtures::repo().join("examples").join(n)).unwrap() {
            let e = e.unwrap();
            fs::copy(e.path(), d.join(e.file_name())).unwrap();
        }
        d
    };
    let lib = signed_file(
        &pack_project(&copy("text_tools"), BuildKind::Test).unwrap(),
        "test-b",
    );
    let p = (
        fixtures::key_file("test-policy.cbor"),
        fixtures::key_file("test-policy.cbor.sig"),
    );
    let c = Case {
        dir: copy("notes"),
        libs: vec![t.file("lib.sbx", &lib)],
        t,
    };
    let g = given_with(&p, &c.libs);
    let before = c.lock();
    deps::lock(&c.dir, &g, &Relock::default()).unwrap();
    assert_eq!(c.lock(), before);
    let got = deps::compile(&c.dir, &g).unwrap();
    let r = run_sir(&got.program).unwrap();
    assert_eq!(r.len(), 2);
    assert!(r.iter().all(|r| r.ok), "{r:?}");
    let es: Vec<Entry> = (0..got.program.functions.len())
        .filter(|&i| got.program.functions[i].kind == FnKind::Test)
        .map(Entry)
        .collect();
    let exe = c.t.0.join("exe");
    link_tests(&got.program, &es, &exe).unwrap();
    for i in 0..es.len() {
        assert!(common::start(Command::new(&exe).arg(i.to_string()))
            .unwrap()
            .status
            .success());
    }
    segl_compiler::native::build(&got).unwrap();
    let app = signed_file(&pack_project(&c.dir, BuildKind::Test).unwrap(), "test-a");
    assert!(check(&app, &p)
        .unwrap()
        .contains("dependency: Text_Tools 1.0.0"));
    let (i, o) = (c.t.0.join("in"), c.t.0.join("out"));
    fs::create_dir(&i).unwrap();
    fs::create_dir(&o).unwrap();
    fs::write(i.join("notes.txt"), "one two\nthree\n").unwrap();
    let r = segl_container::load::load_bytes_with(
        VerifyInput {
            container: &app,
            policy: &p.0,
            policy_sig: &p.1,
            root_key: &fixtures::key_file("test-a.pair"),
            target: None,
            kind: BuildKind::Test,
            registry: &Registry::embedded().unwrap(),
        },
        &[("input".into(), i), ("output".into(), o.clone())],
        &|| (),
    );
    match r {
        Err(segl_loader::Refusal::Sandbox(w)) => {
            let _ = writeln!(std::io::stderr(), "NOT RUN: notes ({w})");
        }
        r => {
            assert_eq!(r, Ok(segl_loader::Outcome::Exit(0)));
            assert_eq!(
                fs::read_to_string(o.join("report.txt")).unwrap(),
                "lines: 2\nwords: 3\n"
            );
        }
    }
}

#[test]
fn lib18_changed_while_reading() {
    use std::os::unix::fs::FileExt;
    let (a, b) = (small(1).sign("test-b"), small(2).sign("test-b"));
    assert_eq!(a.bytes.len(), b.bytes.len());
    let c = one("fn main() is\nassert(Small.f() == 1)\nend", &a);
    let g = given(&c.libs);
    let during = |f: &dyn Fn(&fs::File)| {
        fs::write(&c.libs[0], &a.bytes).unwrap();
        let change = || f(&fs::OpenOptions::new().write(true).open(&c.libs[0]).unwrap());
        deps::compile_during(&c.dir, &g, &change)
    };
    assert_eq!(
        run_main(&during(&|_| ()).unwrap().program).unwrap(),
        End::Normal
    );
    // The first half of one library and the second half of another.
    let e = refused(during(&|f| f.write_all_at(&b.bytes, 0).unwrap()), "E0701");
    assert!(e.contains("refused"), "{e}");
    refused(during(&|f| f.set_len(100).unwrap()), "E0701");
    refused(
        during(&|f| f.write_all_at(b"more", a.bytes.len() as u64).unwrap()),
        "E0701",
    );
}

fn only_a(revoked: &[&str]) -> (Vec<u8>, Vec<u8>) {
    let keys = [("a".to_string(), fixtures::pair("test-a"))];
    let rules = [("*".to_string(), vec!["a".to_string()], 1)];
    let rev: Vec<Vec<u8>> = revoked
        .iter()
        .map(|k| fixtures::pair(k).id.to_vec())
        .collect();
    let p = encode_policy("test", 1, &keys, &rules, &rev);
    let s = fixtures::policy_sig("test-a", &p);
    (p, s)
}

/// Only does something when `loader_says` started it.
#[test]
fn loader_child() {
    let Ok(a) = std::env::var("SEGL_LIB_CHILD") else {
        return;
    };
    let a: Vec<String> = a.split('\n').map(String::from).collect();
    std::process::exit(segl_container::load::command(&a));
}
fn loader_says(t: &Tmp, app: &[u8], p: &(Vec<u8>, Vec<u8>)) -> (i32, String) {
    let f = t.file("app.sbx", app);
    let pol = t.file("pol.cbor", &p.0);
    t.file("pol.cbor.sig", &p.1);
    let k = t.file("root.pair", &fixtures::key_file("test-a.pair"));
    let a = format!(
        "run\n{}\n--policy\n{}\n--root-key\n{}",
        f.display(),
        pol.display(),
        k.display()
    );
    let o = Command::new(std::env::current_exe().unwrap())
        .args(["--exact", "loader_child", "--nocapture"])
        .env("SEGL_LIB_CHILD", a)
        .output()
        .unwrap();
    (
        o.status.code().unwrap(),
        String::from_utf8_lossy(&o.stderr).into(),
    )
}

#[test]
fn lib19_lib21_unknown_signer_and_report() {
    let t = small(1).sign("test-b");
    let mid = lib(
        "Mid",
        &format!("{}fn g() -> i32", uses("Small", "1.0", "test-b")),
        "fn g() -> i32 is\nreturn Small.f()\nend",
    )
    .needs(&[&t])
    .sign("test-a");
    let c = case(
        &uses("Mid", "1.0", "test-a"),
        "fn main() is\nassert(Mid.g() == 1)\nend",
        &[&mid, &t],
    );
    segl_compiler::native::build(&c.ok()).unwrap();
    let app = signed_file(&pack_project(&c.dir, BuildKind::Test).unwrap(), "test-a");
    let source = |p: &(Vec<u8>, Vec<u8>)| {
        segl_container::source::verify_source(segl_container::source::SourceInput {
            folder: &c.dir,
            container: &app,
            policy: &p.0,
            policy_sig: &p.1,
            root_key: &fixtures::key_file("test-a.pair"),
            kind: BuildKind::Test,
            registry: &Registry::embedded().unwrap(),
        })
    };
    for out in [check(&app, good()).unwrap(), source(good()).unwrap()] {
        assert!(
            !out.contains("dependencies not done") && !out.contains("warning"),
            "{out}"
        );
        let said = &out[..out.find("dependency:").unwrap()];
        assert!(
            said.contains(
                "dependencies checked: the form of the list and that no listed signer is revoked"
            ),
            "{out}"
        );
        assert!(said.contains("dependencies not checked: the libraries themselves, their signatures and whether the program was built from them"), "{out}");
    }
    let p = only_a(&[]);
    let warned = |out: &str| {
        let w: Vec<&str> = out.lines().filter(|l| l.starts_with("warning:")).collect();
        assert_eq!(w.len(), 1, "{out}");
        assert!(
            w[0].contains("Small")
                && w[0].contains(&id("test-b"))
                && w[0].contains("not in the trust policy"),
            "{out}"
        );
    };
    warned(&check(&app, &p).unwrap());
    warned(&source(&p).unwrap());
    let (code, out) = loader_says(&c.t, &app, &p);
    warned(&out);
    if out.contains("L-SANDBOX") {
        let _ = writeln!(std::io::stderr(), "NOT RUN: lib19 ({out})");
    } else {
        assert_eq!(code, 0, "{out}");
    }
    let rev = only_a(&["test-b"]);
    assert_eq!(
        check(&app, &rev).unwrap_err(),
        segl_container::Error::Policy
    );
    assert_eq!(source(&rev).unwrap_err(), segl_container::Error::Policy);
    let (code, out) = loader_says(&c.t, &app, &rev);
    assert!(code == 3 && out.contains("L-POLICY"), "{out}");
}

#[test]
fn lib20_lock_shows_new_libraries() {
    let l = small(1).sign("test-b");
    let c = one(MAIN, &l);
    fs::remove_file(c.dir.join("segl.lock")).unwrap();
    let p = c.t.file("p.cbor", &good().0);
    c.t.file("p.cbor.sig", &good().1);
    let k = c.t.file("k.pair", &fixtures::key_file("test-a.pair"));
    let lock = || {
        let o = Command::new(env!("CARGO_BIN_EXE_seglc"))
            .arg("lock")
            .arg(&c.dir)
            .arg("--policy")
            .arg(&p)
            .arg("--root-key")
            .arg(&k)
            .arg("--library")
            .arg(&c.libs[0])
            .output()
            .unwrap();
        assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
        String::from_utf8(o.stdout).unwrap()
    };
    let first = lock();
    assert!(
        first.contains(&format!("new library: Small 1.0.0 signer {}", id("test-b"))),
        "{first}"
    );
    let again = lock();
    assert!(
        again.starts_with("wrote") && !again.contains("new library"),
        "{again}"
    );
}

use segl_compiler::rebuild::{rebuild, rebuild_between, Verdict};

const RB_BODY: &str = "fn main() is\nassert(Small.f() == 1)\nlet _ := Storage.create(\"data\", \"ran\", \"x\", 1s)\nend";

fn rb_case() -> Case {
    let l = small(1).sign("test-b");
    let c = case(
        &format!(
            "requires storage.write(area => \"data\")\n{}",
            uses("Small", "1.0", "test-b")
        ),
        RB_BODY,
        &[&l],
    );
    fs::create_dir(c.dir.join("assets")).unwrap();
    fs::write(c.dir.join("assets/a.txt"), "asset\n").unwrap();
    c
}
fn rb_pack(c: &Case) -> (Vec<u8>, Vec<u8>) {
    segl_compiler::native::build(&c.ok()).unwrap();
    fixtures::parts(&fs::read(pack_project(&c.dir, BuildKind::Test).unwrap()).unwrap())
}
fn rb_app() -> &'static (Vec<u8>, Vec<u8>) {
    static A: OnceLock<(Vec<u8>, Vec<u8>)> = OnceLock::new();
    A.get_or_init(|| {
        let (m, p) = rb_pack(&rb_case());
        (fixtures::signed("test-a", &m, &p), m)
    })
}
type Change = dyn Fn(&mut Manifest, &mut Vec<PermissionEntry>, &mut Toolchain, &mut [u8]);

/// The same container with another manifest or payload.
fn rb_other(change: &Change) -> Vec<u8> {
    let (app, m) = rb_app();
    let (_, mut pay) = fixtures::parts(app);
    let mut man = parse_manifest(m, BuildKind::Test).unwrap();
    let mut perms = permissions(m).unwrap();
    let mut tc = toolchain(m).unwrap();
    change(&mut man, &mut perms, &mut tc, &mut pay);
    for f in &mut man.files {
        f.sha3_512 =
            segl_container::sha3_512(&pay[f.offset as usize..(f.offset + f.size) as usize]);
    }
    let mb = encode_manifest_tools(
        &man,
        &perms,
        &dependencies(m).unwrap(),
        man.source_hash,
        &tc,
    );
    fixtures::signed("test-a", &mb, &pay)
}
fn rb_run(c: &Case, app: &[u8]) -> (Verdict, String) {
    let f = c.t.file("checked.sbx", app);
    let r = rebuild(&c.dir, &f, &given(&c.libs));
    (r.verdict, r.text)
}
fn rb_cli(c: &Case, app: &[u8]) -> Command {
    let f = c.t.file("checked.sbx", app);
    let p = c.t.file("p.cbor", &good().0);
    c.t.file("p.cbor.sig", &good().1);
    let k = c.t.file("k.pair", &fixtures::key_file("test-a.pair"));
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_seglc"));
    cmd.arg("rebuild")
        .arg(&c.dir)
        .arg("--container")
        .arg(f)
        .arg("--policy")
        .arg(p)
        .arg("--root-key")
        .arg(k)
        .arg("--library")
        .arg(&c.libs[0]);
    cmd
}
fn expect(r: (Verdict, String), v: Verdict, parts: &[&str]) {
    assert_eq!(r.0, v, "{}", r.1);
    let first = match v {
        Verdict::Identical => "identical",
        Verdict::Different => "different",
        Verdict::CannotCompare => "can't be compared",
    };
    assert_eq!(r.1.lines().next(), Some(first), "{}", r.1);
    for p in parts {
        assert!(r.1.contains(p), "{p}: {}", r.1);
    }
}
fn flip(man: &mut Manifest, _: &mut Vec<PermissionEntry>, _: &mut Toolchain, pay: &mut [u8]) {
    let f = man
        .files
        .iter()
        .find(|f| f.path.starts_with("builds/"))
        .unwrap();
    pay[(f.offset + f.size - 1) as usize] ^= 1;
}

#[test]
fn rb1_identical() {
    let c = rb_case();
    let (app, m) = rb_app();
    let tc = toolchain(m).unwrap();
    let tools = tc.tools.unwrap();
    assert!(!tools.ld.is_empty() && tools.ld_hash != [0; 64] && tools.runtime != [0; 64]);
    let o = rb_cli(&c, app).output().unwrap();
    let out = String::from_utf8(o.stdout).unwrap();
    assert_eq!(
        o.status.code(),
        Some(0),
        "{out}{}",
        String::from_utf8_lossy(&o.stderr)
    );
    assert!(
        out.starts_with("identical\n") && out.contains("program sha3_512: "),
        "{out}"
    );
    // Nothing was written or started in the folder.
    assert_eq!(fs::read_dir(&c.dir).unwrap().count(), 5);
    let o = Command::new(env!("CARGO_BIN_EXE_seglc"))
        .arg("rebuild")
        .arg(&c.dir)
        .output()
        .unwrap();
    assert_eq!(o.status.code(), Some(2));
}

#[test]
fn rb2_to_rb5_differences() {
    let app = &rb_app().0;
    let c = rb_case();
    let f = c.dir.join("app.segl");
    let src = fs::read_to_string(&f).unwrap();
    fs::write(&f, src.replace("\"x\"", "\"y\"")).unwrap();
    let o = rb_cli(&c, app).output().unwrap();
    assert_eq!(o.status.code(), Some(6));
    expect(
        rb_run(&c, app),
        Verdict::Different,
        &["differs: source", "differs: program"],
    );
    fs::write(&f, src.replace("assert", "assest")).unwrap();
    expect(rb_run(&c, app), Verdict::Different, &["differs: source"]);
    fs::write(&f, &src).unwrap();

    fs::write(c.dir.join("assets/a.txt"), "other\n").unwrap();
    let r = rb_run(&c, app);
    assert!(!r.1.contains("differs: program"), "{}", r.1);
    expect(r, Verdict::Different, &["differs: asset assets/a.txt"]);
    fs::write(c.dir.join("assets/a.txt"), "asset\n").unwrap();

    let other = small(2).sign("test-b");
    fs::write(&c.libs[0], &other.bytes).unwrap();
    expect(
        rb_run(&c, app),
        Verdict::Different,
        &["differs: library Small"],
    );
    c.set_lock(&lock_text(std::slice::from_ref(&other.dep)));
    expect(
        rb_run(&c, app),
        Verdict::Different,
        &["differs: library Small", "differs: program"],
    );

    let c = rb_case();
    let r = rb_run(&c, &rb_other(&flip));
    assert!(!r.1.contains("differs: source"), "{}", r.1);
    expect(r, Verdict::Different, &["differs: program"]);
}

#[test]
fn rb6_rb7_other_tools() {
    let c = rb_case();
    expect(
        rb_run(&c, &rb_other(&|_, _, t, _| t.segl = "0.0.1".into())),
        Verdict::Identical,
        &["seglc"],
    );
    let app = rb_other(&|m, p, t, b| {
        t.segl = "0.0.1".into();
        flip(m, p, t, b);
    });
    expect(rb_run(&c, &app), Verdict::CannotCompare, &["seglc"]);
    let o = rb_cli(&c, &app).output().unwrap();
    assert_eq!(o.status.code(), Some(7));
    let app = rb_other(&|m, p, t, b| {
        t.tools.as_mut().unwrap().ld_hash = [7; 64];
        flip(m, p, t, b);
    });
    expect(rb_run(&c, &app), Verdict::CannotCompare, &["ld"]);
    expect(
        rb_run(
            &c,
            &rb_other(&|m, p, t, b| {
                t.tools = None;
                flip(m, p, t, b);
            }),
        ),
        Verdict::CannotCompare,
        &["not recorded"],
    );

    // Another linker on this computer.
    let real = std::env::split_paths(&std::env::var_os("PATH").unwrap())
        .map(|p| p.join("ld"))
        .find(|p| p.is_file())
        .unwrap();
    let bin = c.t.0.join("bin");
    fs::create_dir(&bin).unwrap();
    let ld = |more: &str| {
        use std::os::unix::fs::PermissionsExt;
        fs::write(bin.join("ld"), format!("#!/bin/sh\n[ \"$1\" = --version ] && {{ echo other ld 9; exit 0; }}\nexec {} \"$@\" {more}\n", real.display())).unwrap();
        fs::set_permissions(bin.join("ld"), fs::Permissions::from_mode(0o755)).unwrap();
        let o = rb_cli(&c, &rb_app().0).env("PATH", &bin).output().unwrap();
        (
            o.status.code().unwrap(),
            String::from_utf8(o.stdout).unwrap(),
        )
    };
    let (code, out) = ld("");
    assert!(code == 0 && out.contains("other ld 9"), "{out}");
    let (code, out) = ld("--build-id=sha1");
    assert!(code == 7 && out.contains("other ld 9"), "{out}");
}

#[test]
fn rb8_changed_during_the_build() {
    let c = rb_case();
    let f = c.t.file("checked.sbx", &rb_app().0);
    let r = rebuild_between(&c.dir, &f, &given(&c.libs), &|| {
        fs::write(c.dir.join("assets/a.txt"), "late\n").unwrap()
    });
    expect(
        (r.verdict, r.text),
        Verdict::CannotCompare,
        &["changed during"],
    );
}

#[test]
fn rb9_independent_of_surroundings() {
    let mut seen = vec![];
    for (n, user, lang, tz, date) in [
        ("one", "alice", "C", "UTC0", "2001-01-01"),
        ("second/deeper", "bob", "tr_TR.UTF-8", "JST-9", "2031-06-07"),
    ] {
        let mut c = rb_case();
        let top = c.t.0.join(n);
        fs::create_dir_all(&top).unwrap();
        let dir = top.join("app");
        fs::rename(&c.dir, &dir).unwrap();
        c.dir = dir;
        for e in [
            "app.segl",
            "app.spec.segl",
            "segl.toml",
            "segl.lock",
            "assets/a.txt",
        ] {
            assert!(Command::new("touch")
                .args(["-d", date])
                .arg(c.dir.join(e))
                .status()
                .unwrap()
                .success());
        }
        let tmp = top.join("tmp");
        fs::create_dir(&tmp).unwrap();
        let set = |cmd: &mut Command| {
            cmd.env_clear()
                .env("PATH", std::env::var_os("PATH").unwrap())
                .env("USER", user)
                .env("LOGNAME", user)
                .env("HOME", &top)
                .env("LANG", lang)
                .env("LC_ALL", lang)
                .env("TZ", tz)
                .env("TMPDIR", &tmp)
                .env("SOURCE_DATE_EPOCH", "12345")
                .env("GNUTARGET", "x")
                .current_dir(&top);
            let o = cmd.output().unwrap();
            assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
            o.stdout
        };
        let result = set(&mut rb_cli(&c, &rb_app().0));
        let mut b = Command::new(env!("CARGO_BIN_EXE_seglc"));
        b.arg("build")
            .arg(&c.dir)
            .arg("--policy")
            .arg(c.t.0.join("p.cbor"))
            .arg("--root-key")
            .arg(c.t.0.join("k.pair"))
            .arg("--library")
            .arg(&c.libs[0]);
        set(&mut b);
        assert_eq!(fs::read_dir(&tmp).unwrap().count(), 0);
        seen.push((
            fs::read(c.dir.join("app")).unwrap(),
            fs::read(c.dir.join("app.build")).unwrap(),
            result,
        ));
    }
    assert!(seen[0] == seen[1]);
}

#[test]
fn rb10_rb11_manifest_and_refusal() {
    let c = rb_case();
    let app = rb_other(&|_, p, _, _| {
        p.insert(
            0,
            PermissionEntry {
                id: "console.read".into(),
                area: None,
            },
        )
    });
    expect(
        rb_run(&c, &app),
        Verdict::Different,
        &["differs: permissions"],
    );
    let mut bad = rb_app().0.clone();
    let n = bad.len() - 1;
    bad[n] ^= 1;
    expect(rb_run(&c, &bad), Verdict::CannotCompare, &["L-HASH"]);
    expect(
        rb_run(&c, &fs::read(&c.libs[0]).unwrap()),
        Verdict::CannotCompare,
        &[],
    );

    let (_, m) = rb_app();
    let i = m.windows(3).position(|w| w == b"bld").unwrap();
    let mut odd = m.clone();
    odd[i + 2] = b'x';
    assert_eq!(
        parse_manifest(&odd, BuildKind::Test).unwrap_err(),
        segl_container::Error::Manifest
    );
    let l = small(1).sign("test-b");
    let (lm, _) = fixtures::parts(&l.bytes);
    let man = parse_manifest(&lm, BuildKind::Test).unwrap();
    let with = encode_manifest_tools(&man, &[], &[], man.source_hash, &toolchain(m).unwrap());
    assert_eq!(
        parse_manifest(&with, BuildKind::Test).unwrap_err(),
        segl_container::Error::Manifest
    );
}

#[test]
fn crypto_in_a_library() {
    let r = "requires crypto.use\n";
    let l = lib(
        "Vault",
        &format!("{r}fn make() -> Result<Seal_Key, Crypto_Error>\nfn why(e: Crypto_Error) -> bool"),
        "fn make() -> Result<Seal_Key, Crypto_Error> is\nreturn Crypto.new_key()\nend\nfn why(e: Crypto_Error) -> bool is\nmatch e is\nwhen Refused => return true\nwhen _ => return e == Crypto_Error.Invalid_Input\nend\nend",
    )
    .sign("test-b");
    let u = uses("Vault", "1.0", "test-b");
    let body = "fn main() is\nassert(Vault.make().is_ok())\nassert(Vault.why(Refused))\nassert(Vault.why(Invalid_Input))\nend";
    case(&u, body, &[&l]).no("E0603");
    agree(&case(&format!("{r}{u}"), body, &[&l]));
}
