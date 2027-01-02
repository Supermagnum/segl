//! Programs built by `seglc` and packed into test containers (section 14.6).
#![cfg(all(target_os = "linux", target_arch = "x86_64"))]

#[path = "../../segl-container/tests/common/mod.rs"]
mod fixtures;

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicUsize, Ordering};

use segl_container::container::parse_header;
use segl_container::keys::{parse_test_keys, TestKey};
use segl_container::manifest::{parse_manifest, Manifest};
use segl_container::pack::manifest_bytes;
use segl_container::BuildKind;
use sha3::{Digest, Sha3_512};

/// Attaches the stored signature, or a new one from the test signer.
fn sign(f: &Path) {
    let (m, p) = fixtures::parts(&fs::read(f).unwrap());
    let sig = format!("{}.sig", s(f));
    fs::write(&sig, fixtures::entry("test-a", &m, &p).encode()).unwrap();
    assert_eq!(cli(BuildKind::Test, &["attach", s(f), &sig]), 0);
}

fn root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..")
}
fn keys() -> PathBuf {
    root().join("tests/keys")
}
fn s(p: &Path) -> &str {
    p.to_str().unwrap()
}
fn hex(b: &[u8]) -> String {
    Sha3_512::digest(b)
        .iter()
        .map(|x| format!("{x:02x}"))
        .collect()
}

struct Tmp(PathBuf);
impl Tmp {
    fn new() -> Tmp {
        static N: AtomicUsize = AtomicUsize::new(0);
        let top = std::env::temp_dir().join(format!(
            "seglc-pack-{}-{}",
            std::process::id(),
            N.fetch_add(1, Ordering::SeqCst)
        ));
        let d = top.join("first_program");
        fs::create_dir_all(&d).unwrap();
        for e in fs::read_dir(root().join("examples/first_program")).unwrap() {
            let e = e.unwrap();
            fs::copy(e.path(), d.join(e.file_name())).unwrap();
        }
        Tmp(d)
    }
    fn file(&self, n: &str) -> PathBuf {
        self.0.join(n)
    }
    fn build(&self) {
        let o = Command::new(env!("CARGO_BIN_EXE_seglc"))
            .arg("build")
            .arg(&self.0)
            .output()
            .unwrap();
        assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    }
    fn built() -> Tmp {
        let t = Tmp::new();
        t.build();
        t
    }
    fn pack(&self) -> i32 {
        cli(BuildKind::Test, &["pack", s(&self.0)])
    }
    fn sbx(&self) -> PathBuf {
        self.file("first_program.sbx")
    }
    fn signed() -> Tmp {
        let t = Tmp::built();
        assert_eq!(t.pack(), 0);
        let f = t.sbx();
        sign(&f);
        t
    }
    fn verify(&self, kind: BuildKind, extra: &[&str]) -> i32 {
        let (f, p, k) = (
            self.sbx(),
            keys().join("test-policy.cbor"),
            keys().join("test-a.pair"),
        );
        let mut a = vec!["verify", s(&f), "--policy", s(&p), "--root-key", s(&k)];
        a.extend(extra);
        cli(kind, &a)
    }
    fn source(&self) -> i32 {
        let (f, p, k) = (
            self.sbx(),
            keys().join("test-policy.cbor"),
            keys().join("test-a.pair"),
        );
        cli(
            BuildKind::Test,
            &[
                "verify-source",
                s(&self.0),
                "--container",
                s(&f),
                "--policy",
                s(&p),
                "--root-key",
                s(&k),
            ],
        )
    }
    fn refused(&self, why: &str) {
        let e = segl_container::pack::pack_project(&self.0, BuildKind::Test).unwrap_err();
        assert!(e.to_string().contains(why), "{e}");
        let code = match why {
            "program_sha3_512" | "source_hash" | "target" | "name" | "version" => "E1102",
            "ELF" => "E1103",
            "service" => "E1104",
            "segl.toml" => "E1105",
            _ => "E1101",
        };
        assert!(e.to_string().starts_with(&format!("{code}: ")), "{e}");
        assert_eq!(self.pack(), 2);
        assert!(!self.sbx().exists());
    }
    fn record(&self, key: &str, value: &str) {
        let f = self.file("first_program.build");
        let text = fs::read_to_string(&f).unwrap();
        let pre = format!("{key} = ");
        assert!(text.lines().any(|l| l.starts_with(&pre)));
        let out: String = text
            .lines()
            .map(|l| {
                if l.starts_with(&pre) {
                    format!("{pre}\"{value}\"\n")
                } else {
                    format!("{l}\n")
                }
            })
            .collect();
        fs::write(f, out).unwrap();
    }
    fn append_source(&self) {
        let f = self.file("first_program.segl");
        let t = fs::read_to_string(&f).unwrap();
        fs::write(f, t + "-- changed\n").unwrap();
    }
    fn manifest(&self) -> Manifest {
        let b = fs::read(self.sbx()).unwrap();
        parse_manifest(manifest_bytes(&b).unwrap(), BuildKind::Test).unwrap()
    }
    fn code(&self, kind: BuildKind, target: Option<&str>) -> Option<&'static str> {
        let c = fs::read(self.sbx()).unwrap();
        let reg = segl_container::Registry::embedded().unwrap();
        segl_container::verify::verify(segl_container::verify::VerifyInput {
            container: &c,
            policy: &fs::read(keys().join("test-policy.cbor")).unwrap(),
            policy_sig: &fs::read(keys().join("test-policy.cbor.sig")).unwrap(),
            root_key: &fs::read(keys().join("test-a.pair")).unwrap(),
            target,
            kind,
            registry: &reg,
        })
        .err()
        .and_then(|e| e.code())
    }
}
impl Drop for Tmp {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(self.0.parent().unwrap());
    }
}

fn cli(kind: BuildKind, args: &[&str]) -> i32 {
    let a: Vec<String> = args.iter().map(|x| x.to_string()).collect();
    segl_container::cli::run(kind, &a)
}

#[test]
fn build_record_has_every_field() {
    let t = Tmp::built();
    let text = fs::read_to_string(t.file("first_program.build")).unwrap();
    let ks: Vec<&str> = text
        .lines()
        .map(|l| l.split(" = ").next().unwrap())
        .collect();
    assert_eq!(
        ks,
        [
            "format",
            "name",
            "version",
            "target",
            "source_hash",
            "program_sha3_512",
            "seglc",
            "cranelift",
            "runtime_sha3_512",
            "ld",
            "ld_sha3_512"
        ]
    );
    assert!(text.contains("format = \"segl-build-3\"\nname = \"First_Program\"\n"));
    assert!(text.contains(&format!("seglc = \"{}\"", segl_compiler::VERSION)));
    let prog = fs::read(t.file("first_program")).unwrap();
    assert!(text.contains(&format!("program_sha3_512 = \"{}\"", hex(&prog))));
}

#[test]
fn pb1_build_pack_sign_verify() {
    let t = Tmp::signed();
    assert_eq!(t.verify(BuildKind::Test, &[]), 0);
    let m = t.manifest();
    assert_eq!((m.kind.as_str(), m.purpose.as_str()), ("program", "test"));
    assert_eq!(m.builds[0].target, "linux-x86_64");
    assert_eq!(m.builds[0].path, "builds/linux-x86_64/first_program");
    assert_eq!(m.files.len(), 1);
    let b = fs::read(t.sbx()).unwrap();
    let name = segl_compiler::native::backend("linux-x86_64")
        .unwrap()
        .name();
    assert!(manifest_bytes(&b)
        .unwrap()
        .windows(name.len())
        .any(|w| w == name.as_bytes()));
}

#[test]
fn pb2_changed_after_signing() {
    let t = Tmp::signed();
    let mut b = fs::read(t.sbx()).unwrap();
    let off = parse_header(&b).unwrap().payload_off as usize;
    b[off + 100] ^= 1;
    fs::write(t.sbx(), b).unwrap();
    assert_eq!(t.code(BuildKind::Test, None), Some("L-HASH"));
    assert_eq!(t.verify(BuildKind::Test, &[]), 3);
}

#[test]
fn pb3_program_changed_before_packing() {
    let t = Tmp::built();
    let f = t.file("first_program");
    let mut b = fs::read(&f).unwrap();
    b[100] ^= 1;
    fs::write(f, b).unwrap();
    t.refused("program_sha3_512");
}

#[test]
fn pb4_source_changed_before_packing() {
    let t = Tmp::built();
    t.append_source();
    t.refused("source_hash");
}

#[test]
fn pb5_record_for_another_target() {
    let t = Tmp::built();
    t.record("target", "linux-arm64");
    t.refused("target");
}

#[test]
fn pb6_no_build_for_this_computer() {
    let t = Tmp::signed();
    assert_eq!(
        t.code(BuildKind::Test, Some("linux-arm64")),
        Some("L-TARGET")
    );
    assert_eq!(t.verify(BuildKind::Test, &["--target", "linux-arm64"]), 3);
}

#[test]
fn pb7_verify_source() {
    let t = Tmp::built();
    fs::create_dir(t.file("assets")).unwrap();
    fs::write(t.file("assets/a.txt"), "asset\n").unwrap();
    t.build();
    assert_eq!(t.pack(), 0);
    assert_eq!(t.manifest().files[0].path, "assets/a.txt");
    let f = t.sbx();
    sign(&f);
    assert_eq!(t.source(), 0);
}

#[test]
fn pb8_verify_changed_source() {
    let t = Tmp::signed();
    t.append_source();
    let c = fs::read(t.sbx()).unwrap();
    let reg = segl_container::Registry::embedded().unwrap();
    let e = segl_container::source::verify_source(segl_container::source::SourceInput {
        folder: &t.0,
        container: &c,
        policy: &fs::read(keys().join("test-policy.cbor")).unwrap(),
        policy_sig: &fs::read(keys().join("test-policy.cbor.sig")).unwrap(),
        root_key: &fs::read(keys().join("test-a.pair")).unwrap(),
        kind: BuildKind::Test,
        registry: &reg,
    })
    .unwrap_err();
    assert_eq!(e.code(), Some("L-SOURCE"));
    assert_eq!(t.source(), 3);
}

#[test]
fn pb9_built_and_packed_twice() {
    let (a, b) = (Tmp::built(), Tmp::built());
    assert_eq!((a.pack(), b.pack()), (0, 0));
    for f in ["first_program", "first_program.build", "first_program.sbx"] {
        assert!(
            fs::read(a.file(f)).unwrap() == fs::read(b.file(f)).unwrap(),
            "{f}"
        );
    }
}

#[test]
fn pb10_release_program_refuses() {
    let t = Tmp::signed();
    assert_eq!(t.code(BuildKind::Release, None), Some("L-SIG"));
    assert_eq!(t.verify(BuildKind::Release, &[]), 3);
}

#[test]
fn other_mismatches_are_refused() {
    for (k, v) in [
        ("name", "Other"),
        ("version", "9.9.9"),
        ("format", "x"),
        ("seglc", "a b"),
        ("cranelift", ""),
        ("runtime_sha3_512", "00"),
        ("ld", ""),
        ("ld_sha3_512", "00"),
    ] {
        let t = Tmp::built();
        t.record(k, v);
        t.refused(k);
    }
    // A record that matches a file for another processor, or one that is not ELF.
    for (at, v) in [(18, 183u8), (1, b'X'), (16, 2)] {
        let t = Tmp::built();
        let f = t.file("first_program");
        let mut b = fs::read(&f).unwrap();
        b[at] = v;
        t.record("program_sha3_512", &hex(&b));
        fs::write(f, b).unwrap();
        t.refused("ELF");
    }
    let t = Tmp::built();
    let f = t.file("first_program.build");
    let text = fs::read_to_string(&f).unwrap();
    for bad in [
        text.clone() + "extra = \"1\"\n",
        text.replace('\n', "\r\n"),
        text.replacen("name", "nome", 1),
    ] {
        fs::write(&f, bad).unwrap();
        t.refused("build record");
    }
    fs::remove_file(&f).unwrap();
    t.refused("build record");
    fs::write(t.file("segl.toml"), "kind = \"program\"\nextra = 1\n").unwrap();
    t.refused("segl.toml");
}

#[test]
fn only_test_programs_are_packed_and_nothing_runs() {
    let t = Tmp::built();
    assert_eq!(cli(BuildKind::Release, &["pack", s(&t.0)]), 2);
    assert!(!t.sbx().exists());
    fs::write(
        t.file("segl.toml"),
        "kind = \"service\"\ntargets = [\"linux-x86_64\"]\n",
    )
    .unwrap();
    t.refused("service");
    let k: Vec<TestKey> =
        parse_test_keys(&fs::read_to_string(keys().join("test-keys.toml")).unwrap()).unwrap();
    assert!(k
        .iter()
        .any(|k| k.key_id == fixtures::test_key("test-a").key_id));
    for kind in [BuildKind::Test, BuildKind::Release] {
        assert_eq!(cli(kind, &["run", "x.sbx", "--policy", "p"]), 2);
    }
}

#[test]
fn build_keeps_a_foreign_record_file() {
    let t = Tmp::new();
    fs::write(t.file("first_program.build"), "keep").unwrap();
    let o = Command::new(env!("CARGO_BIN_EXE_seglc"))
        .arg("build")
        .arg(&t.0)
        .output()
        .unwrap();
    assert_eq!(o.status.code(), Some(1));
    assert_eq!(fs::read(t.file("first_program.build")).unwrap(), b"keep");
}
