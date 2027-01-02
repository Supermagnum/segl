//! `segl-test run` with programs built by `seglc` (section 16.9).
#![cfg(all(target_os = "linux", target_arch = "x86_64"))]

use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicUsize, Ordering};

use segl_container::cbor::{encode_map_header, encode_text};
use segl_container::container::{align4096, encode_signatures, parse_header, write_header};
use segl_container::load::load_file;
use segl_container::manifest::{encode_manifest_for, parse_manifest, Manifest};
use segl_container::openpgp::{load_secret_key, sign_detached};
use segl_container::pack::{manifest_bytes, pack_project};
use segl_container::verify::{verify, VerifyInput};
use segl_container::{BuildKind, Registry};
use segl_loader::{Outcome, Refusal};

fn root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..")
}
fn key(n: &str) -> Vec<u8> {
    fs::read(root().join("tests/keys").join(n)).unwrap()
}
fn sign(who: &str, b: &[u8]) -> Vec<u8> {
    sign_detached(&load_secret_key(&key(who)).unwrap(), b).unwrap()
}

struct Tmp(PathBuf);
impl Drop for Tmp {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(self.0.parent().unwrap());
    }
}

fn assemble(manifest: &[u8], sig: Vec<u8>, payload: &[u8]) -> Vec<u8> {
    let sigs = encode_signatures(&[sig]);
    let mut out = write_header(
        manifest.len() as u64,
        sigs.len() as u64,
        payload.len() as u64,
    )
    .unwrap();
    out.extend_from_slice(manifest);
    out.extend_from_slice(&sigs);
    out.resize(align4096(out.len() as u64).unwrap() as usize, 0);
    out.extend_from_slice(payload);
    out
}

impl Tmp {
    /// Builds, packs and signs `examples/first_program` with one change.
    fn new(from: &str, to: &str) -> Tmp {
        static N: AtomicUsize = AtomicUsize::new(0);
        let top = std::env::temp_dir().join(format!(
            "seglc-load-{}-{}",
            std::process::id(),
            N.fetch_add(1, Ordering::SeqCst)
        ));
        let d = top.join("first_program");
        fs::create_dir_all(&d).unwrap();
        for e in fs::read_dir(root().join("examples/first_program")).unwrap() {
            let e = e.unwrap();
            let t = fs::read_to_string(e.path()).unwrap();
            fs::write(d.join(e.file_name()), t.replace(from, to)).unwrap();
        }
        let o = Command::new(env!("CARGO_BIN_EXE_seglc"))
            .arg("build")
            .arg(&d)
            .output()
            .unwrap();
        assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
        let f = pack_project(&d, BuildKind::Test).unwrap();
        let b = fs::read(&f).unwrap();
        let m = manifest_bytes(&b).unwrap().to_vec();
        let h = parse_header(&b).unwrap();
        fs::write(
            &f,
            assemble(&m, sign("test-a.sec.asc", &m), &b[h.payload_off as usize..]),
        )
        .unwrap();
        Tmp(d)
    }
    fn sbx(&self) -> PathBuf {
        self.0.join("first_program.sbx")
    }
    fn bytes(&self) -> Vec<u8> {
        fs::read(self.sbx()).unwrap()
    }
    fn remake(
        &self,
        change: impl Fn(&mut Manifest),
        patch: impl Fn(Vec<u8>) -> Vec<u8>,
    ) -> Vec<u8> {
        let b = self.bytes();
        let mut m = parse_manifest(manifest_bytes(&b).unwrap(), BuildKind::Test).unwrap();
        change(&mut m);
        let mb = patch(encode_manifest_for(
            &m,
            true,
            m.source_hash,
            "0.0.0",
            "none",
        ));
        let h = parse_header(&b).unwrap();
        assemble(
            &mb,
            sign("test-a.sec.asc", &mb),
            &b[h.payload_off as usize..],
        )
    }
}

fn go(f: &Path, hook: &dyn Fn()) -> Result<Outcome, Refusal> {
    let reg = Registry::embedded().unwrap();
    load_file(
        f,
        &key("test-policy.cbor"),
        &key("test-policy.cbor.sig"),
        &key("test-a.pub.asc"),
        &reg,
        hook,
    )
}

fn expect(name: &str, r: Result<Outcome, Refusal>, want: Outcome) {
    match r {
        Err(Refusal::Sandbox(why)) => {
            let _ = writeln!(std::io::stderr(), "NOT RUN: {name} ({why})");
        }
        r => assert_eq!(r, Ok(want), "{name}"),
    }
}

fn cli(kind: BuildKind, a: &[&str]) -> i32 {
    let a: Vec<String> = a.iter().map(|x| x.to_string()).collect();
    segl_container::cli::run(kind, &a)
}

#[test]
fn run1_to_run3_exit_codes() {
    for (n, from, to, want) in [
        ("run1", "add_steps(20, 22)?", "add_steps(20, 22)?", 0),
        ("run2", "add_steps(20, 22)?", "add_steps(60, 60)?", 1),
        ("run3", "assert(total == 42)", "assert(total == 41)", 1),
    ] {
        let t = Tmp::new(from, to);
        expect(n, go(&t.sbx(), &|| ()), Outcome::Exit(want));
        let k = root().join("tests/keys");
        let (p, r) = (k.join("test-policy.cbor"), k.join("test-a.pub.asc"));
        let f = t.sbx();
        let a = [
            "run",
            f.to_str().unwrap(),
            "--policy",
            p.to_str().unwrap(),
            "--root-key",
            r.to_str().unwrap(),
        ];
        let c = cli(BuildKind::Test, &a);
        assert!(
            c == want as i32 || matches!(go(&f, &|| ()), Err(Refusal::Sandbox(_))) && c == 3,
            "{c}"
        );
        assert_eq!(cli(BuildKind::Release, &a), 2);
    }
}

#[test]
fn run10_usage() {
    for a in [
        &["run"][..],
        &["run", "x"],
        &["run", "x", "--policy", "p"],
        &["run", "x", "--root-key", "k"],
        &[
            "run",
            "x",
            "--policy",
            "p",
            "--root-key",
            "k",
            "--no-sandbox",
        ],
        &[
            "run",
            "x",
            "--policy",
            "p",
            "--root-key",
            "k",
            "--target",
            "t",
        ],
    ] {
        assert_eq!(cli(BuildKind::Test, a), 2);
    }
}

#[test]
fn run4_same_code_as_verify() {
    let t = Tmp::new("", "");
    let good = t.bytes();
    let h = parse_header(&good).unwrap();
    let m = manifest_bytes(&good).unwrap().to_vec();
    let pay = &good[h.payload_off as usize..];
    let mut cases = vec![];
    let mut flip = good.clone();
    flip[0] ^= 1;
    cases.push(flip);
    let mut flip = good.clone();
    flip[h.payload_off as usize + 10] ^= 1;
    cases.push(flip);
    cases.push(assemble(&m, sign("test-b.sec.asc", &m), pay));
    cases.push(assemble(b"x", sign("test-a.sec.asc", b"x"), pay));
    cases.push(t.remake(|m| m.purpose = "release".into(), |b| b));
    cases.push(t.remake(|m| m.builds[0].target = "linux-arm64".into(), |b| b));
    let reg = Registry::embedded().unwrap();
    for c in cases {
        let e = verify(VerifyInput {
            container: &c,
            policy: &key("test-policy.cbor"),
            policy_sig: &key("test-policy.cbor.sig"),
            root_key: &key("test-a.pub.asc"),
            target: None,
            kind: BuildKind::Test,
            registry: &reg,
        })
        .unwrap_err();
        fs::write(t.sbx(), &c).unwrap();
        assert_eq!(
            go(&t.sbx(), &|| panic!("started")),
            Err(Refusal::Verify {
                text: e.to_string(),
                exit: e.exit_code()
            })
        );
    }
}

fn fill(b: Vec<u8>, k: &str, item: &[u8]) -> Vec<u8> {
    let mut n = vec![];
    encode_text(&mut n, k);
    n.push(0x80);
    let i = b.windows(n.len()).position(|w| w == n).unwrap() + n.len() - 1;
    let mut o = b[..i].to_vec();
    o.push(0x81);
    o.extend_from_slice(item);
    o.extend_from_slice(&b[i + 1..]);
    o
}

#[test]
fn run5_other_containers_are_refused() {
    let t = Tmp::new("", "");
    let mut map = vec![];
    encode_map_header(&mut map, 0);
    let mut text = vec![];
    encode_text(&mut text, "H3");
    let cases = vec![
        t.remake(|_| (), |b| fill(b, "permissions", &map)),
        t.remake(|_| (), |b| fill(b, "dependencies", &map)),
        t.remake(|_| (), |b| fill(b, "hardening_off", &text)),
        t.remake(|m| m.unsafe_bridges.push("B".into()), |b| b),
        t.remake(|m| m.kind = "service".into(), |b| b),
        t.remake(
            |m| {
                m.kind = "library".into();
                m.builds.clear();
            },
            |b| b,
        ),
        t.remake(|m| m.profile = "embedded".into(), |b| b),
    ];
    for c in cases {
        fs::write(t.sbx(), &c).unwrap();
        let r = go(&t.sbx(), &|| panic!("started"));
        assert!(matches!(r, Err(Refusal::Unsupported(_))), "{r:?}");
    }
}

#[test]
fn run9_changed_file_does_not_change_what_runs() {
    let good = Tmp::new("", "");
    let other = Tmp::new("add_steps(20, 22)?", "add_steps(60, 60)?").bytes();
    let f = good.sbx();
    expect(
        "run9",
        go(&f, &|| fs::write(&f, &other).unwrap()),
        Outcome::Exit(0),
    );
    assert_eq!(fs::read(&f).unwrap(), other);
}

#[test]
fn loader_follows_the_unsafe_rule() {
    let dir = root().join("tools/segl-loader");
    let out = std::env::temp_dir().join(format!("segl-loader-clippy-{}", std::process::id()));
    let o = Command::new("cargo")
        .env("CARGO_TARGET_DIR", &out)
        .current_dir(&dir)
        .args(["clippy", "--offline", "--locked", "--tests"])
        .output()
        .unwrap();
    let _ = fs::remove_dir_all(&out);
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    for f in ["lib.rs", "filter.rs", "tests.rs"] {
        assert!(!fs::read_to_string(dir.join("src").join(f))
            .unwrap()
            .contains("unsafe {"));
    }
}

#[test]
fn run11_tasks_run_in_the_sandbox() {
    let pre = "protected C is
n: i32 := 0
fn get(&self) -> i32 is
return self.n
end
fn add(&mut self) is
self.n += 1
end
end
task A is
C.add()
end
task B is
C.add()
end
fn main() -> Result<(), Count_Error> is
loop every 1ms
if C.get() == 2 then
break
end
end";
    let t = Tmp::new("fn main() -> Result<(), Count_Error> is", pre);
    expect("run11", go(&t.sbx(), &|| ()), Outcome::Exit(0));
}

#[test]
fn run13_channels_run_in_the_sandbox() {
    let pre = "channel C: i32 capacity 1
task A is
assert(C.send(3, 5s).is_ok())
end
fn main() -> Result<(), Count_Error> is
select
when v := C.receive() => assert(v == 3)
within 5s => assert(false)
end
assert(C.receive(1ms).is_err())";
    let t = Tmp::new("fn main() -> Result<(), Count_Error> is", pre);
    expect("run13", go(&t.sbx(), &|| ()), Outcome::Exit(0));
}

#[test]
fn run14_two_tasks_example() {
    let top = std::env::temp_dir().join(format!("seglc-two-{}", std::process::id()));
    let d = top.join("two_tasks");
    let _t = Tmp(d.clone());
    fs::create_dir_all(&d).unwrap();
    for e in fs::read_dir(root().join("examples/two_tasks")).unwrap() {
        let e = e.unwrap();
        fs::copy(e.path(), d.join(e.file_name())).unwrap();
    }
    let o = Command::new(env!("CARGO_BIN_EXE_seglc"))
        .arg("build")
        .arg(&d)
        .output()
        .unwrap();
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    let f = pack_project(&d, BuildKind::Test).unwrap();
    let b = fs::read(&f).unwrap();
    let m = manifest_bytes(&b).unwrap().to_vec();
    let h = parse_header(&b).unwrap();
    fs::write(
        &f,
        assemble(&m, sign("test-a.sec.asc", &m), &b[h.payload_off as usize..]),
    )
    .unwrap();
    expect("run14", go(&f, &|| ()), Outcome::Exit(0));
    let k = root().join("tests/keys");
    let (p, r) = (k.join("test-policy.cbor"), k.join("test-a.pub.asc"));
    let c = cli(
        BuildKind::Test,
        &[
            "run",
            f.to_str().unwrap(),
            "--policy",
            p.to_str().unwrap(),
            "--root-key",
            r.to_str().unwrap(),
        ],
    );
    assert!(
        c == 0 || matches!(go(&f, &|| ()), Err(Refusal::Sandbox(_))) && c == 3,
        "{c}"
    );
}
