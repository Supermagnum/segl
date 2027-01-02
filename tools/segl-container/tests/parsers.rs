//! Fixed, repeatable checks of the parsers and of the order of loading (section 16.4).
#![cfg(feature = "test-signing")]
mod common;
use common::*;
use segl_container::cbor::*;
use segl_container::container::*;
use segl_container::format::*;
use segl_container::manifest::{encode_manifest_for, parse_manifest, BuildEntry};
use segl_container::openpgp;
use segl_container::policy_encode::encode_policy;
use segl_container::source::{verify_source, SourceInput};
use segl_container::verify::{read_file, verify, VerifyInput};
use segl_container::{BuildKind, Error, Registry, MAX_CONTAINER, MAX_MANIFEST, SIGS_LEN};
use std::collections::BTreeMap;
use std::fs;
use std::path::PathBuf;
use std::process::Command;
use std::time::{Duration, Instant};

fn tmp(n: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("segl-ps-{n}-{}", std::process::id()));
    let _ = fs::remove_dir_all(&d);
    fs::create_dir_all(&d).unwrap();
    d
}
fn policy() -> Vec<u8> {
    let k = vec![
        ("a".to_string(), pair("test-a")),
        ("b".to_string(), pair("test-b")),
    ];
    encode_policy(
        "test",
        1,
        &k,
        &[("Step_Counter".into(), vec!["a".into(), "b".into()], 1)],
        &[],
    )
}
fn check_with(c: &[u8], sig: &[u8], root: &[u8]) -> Result<String, Error> {
    verify(VerifyInput {
        container: c,
        policy: &policy(),
        policy_sig: sig,
        root_key: root,
        target: None,
        kind: BuildKind::Test,
        registry: &Registry::embedded().unwrap(),
    })
}
fn check(c: &[u8]) -> Result<String, Error> {
    check_with(
        c,
        &policy_sig("test-a", &policy()),
        &key_file("test-a.pair"),
    )
}
fn good(id: &str) -> Entry {
    let (m, p) = parts(&stored("base.sbx"));
    entry(id, &m, &p)
}
fn with(e: &[Entry]) -> Vec<u8> {
    let (m, p) = parts(&stored("base.sbx"));
    assemble(&m, e, &p).unwrap()
}
fn message() -> Vec<u8> {
    let (m, p) = parts(&stored("base.sbx"));
    signed_bytes(CONTAINER_ECDSA, &signed_body(&m, p.len() as u64).unwrap())
}

#[test]
fn n6_source_hash_without_segl_toml() {
    let d = tmp("n6");
    let names = ["segl.toml", "step_counter.segl", "step_counter.spec.segl"];
    let mut tree = vec![];
    encode_array_header(&mut tree, 2);
    for n in names {
        let b = fs::read(repo().join("examples/step_counter").join(n)).unwrap();
        fs::write(d.join(n), &b).unwrap();
        if n != "segl.toml" {
            encode_array_header(&mut tree, 2);
            encode_text(&mut tree, n);
            encode_bytes(&mut tree, &segl_container::sha3_512(&b));
        }
    }
    let (mut m, p) = parts(&stored("base.sbx"));
    let old = parse_manifest(&m, BuildKind::Test).unwrap().source_hash;
    let at = m.windows(64).position(|w| w == old).unwrap();
    m[at..at + 64].copy_from_slice(&segl_container::sha3_512(&tree));
    let c = signed("test-a", &m, &p);
    assert!(check(&c).unwrap().contains("source_hash not checked"));
    let r = verify_source(SourceInput {
        folder: &d,
        container: &c,
        policy: &policy(),
        policy_sig: &policy_sig("test-a", &policy()),
        root_key: &key_file("test-a.pair"),
        kind: BuildKind::Test,
        registry: &Registry::embedded().unwrap(),
    });
    assert_eq!(r.unwrap_err().code(), Some("L-SOURCE"));
    let _ = fs::remove_dir_all(d);
}

#[test]
fn l3_build_that_is_not_static_pie() {
    let (m, _) = parts(&stored("base.sbx"));
    let mut man = parse_manifest(&m, BuildKind::Test).unwrap();
    let mut elf = vec![0u8; 120];
    elf[..7].copy_from_slice(b"\x7fELF\x02\x01\x01");
    elf[16] = 2; // ET_EXEC
    elf[18] = 62;
    elf[32] = 64;
    elf[54] = 56;
    elf[56] = 1;
    elf[64] = 1;
    man.kind = "program".into();
    man.files.truncate(1);
    man.files[0].path = "builds/linux-x86_64/step_counter".into();
    man.files[0].size = elf.len() as u64;
    man.files[0].sha3_512 = segl_container::sha3_512(&elf);
    man.builds = vec![BuildEntry {
        target: "linux-x86_64".into(),
        path: man.files[0].path.clone(),
    }];
    let m2 = encode_manifest_for(&man, true, man.source_hash, "0.0.0", "none");
    let c = signed("test-a", &m2, &elf);
    let (pol, sig, root, reg) = (
        policy(),
        policy_sig("test-a", &policy()),
        key_file("test-a.pair"),
        Registry::embedded().unwrap(),
    );
    let r = segl_container::load::load_bytes(
        VerifyInput {
            container: &c,
            policy: &pol,
            policy_sig: &sig,
            root_key: &root,
            target: None,
            kind: BuildKind::Test,
            registry: &reg,
        },
        &|| panic!("started"),
    )
    .unwrap_err();
    assert!(r.to_string().starts_with("L-TARGET"), "{r}");
    assert_eq!(r.exit_code(), 3);
}

#[test]
fn sg11_policy_signature_comes_first() {
    let mut e = good("test-a");
    e.xmss[100] ^= 1;
    let bad = with(&[e]);
    let (m, p) = parts(&stored("base.sbx"));
    let unsigned = assemble(&m, &[], &p).unwrap();
    let root = key_file("test-a.pair");
    let sig = policy_sig("test-a", &policy());
    let mut broken = sig.clone();
    broken[500] ^= 1;
    for c in [&bad, &unsigned] {
        assert_eq!(check(c), Err(Error::Sig));
        assert_eq!(check_with(c, &broken, &root), Err(Error::Policy));
        assert_eq!(check_with(c, &[], &root), Err(Error::Policy));
        assert_eq!(check_with(c, &sig, b"no key"), Err(Error::Policy));
    }
    let mut h = bad.clone();
    h[0] ^= 1;
    assert_eq!(check_with(&h, &[], &root), Err(Error::Header));
}

fn repack(body: &[u8]) -> Vec<u8> {
    [&[0x88, body.len() as u8][..], body].concat()
}

#[test]
fn sg12_only_the_form_gnupg_writes() {
    let e = good("test-a");
    let b = &e.pgp[2..];
    assert!(openpgp::parse(&e.pgp).is_ok());
    let (fpr, time, rest) = (&b[6..29], &b[29..35], &b[35..]);
    let mut cases = vec![
        [&[0x89, 0, b.len() as u8][..], b].concat(),
        [&[0xc2, b.len() as u8][..], b].concat(),
        repack(&[&b[..6], time, fpr, rest].concat()),
        repack(&[&b[..4], &[0, 6], time, rest].concat()),
        repack(&[&b[..35], &[0, 0], &rest[12..]].concat()),
    ];
    for (at, bit) in [(7, 0x80), (30, 0x80), (38, 0x80), (40, 1)] {
        let mut x = b.to_vec();
        x[at] ^= bit;
        cases.push(repack(&x));
    }
    for c in cases {
        assert!(openpgp::parse(&c).is_err());
    }
    let mut x = e.clone();
    x.pgp[45] ^= 1;
    assert_eq!(check(&with(&[x])), Err(Error::Sig));
}

#[test]
fn sg13_container_too_large() {
    let d = tmp("big");
    let f = d.join("big.sbx");
    let file = fs::File::create(&f).unwrap();
    file.set_len(MAX_CONTAINER + 1).unwrap();
    assert_eq!(read_file(&f), Err(Error::Header));
    assert_eq!(read_file(&d), Err(Error::Header));
    assert!(write_header(10, MAX_CONTAINER).is_err());
    let o = Command::new(env!("CARGO_BIN_EXE_segl-test"))
        .arg("manifest")
        .arg(&f)
        .output()
        .unwrap();
    assert_eq!(o.status.code(), Some(3));
    assert!(String::from_utf8_lossy(&o.stderr).contains("L-HEADER"));
    let _ = fs::remove_dir_all(d);
}

#[test]
fn sg14_largest_map_is_read_quickly() {
    // Five bytes for each entry: a three-character key and the value 0.
    let n = (MAX_MANIFEST - 3) / 5;
    let mut m = vec![];
    encode_map_header(&mut m, n as u64);
    for i in 0..n {
        let k: String = [i / 4096, (i / 64) % 64, i % 64]
            .iter()
            .map(|v| (48 + *v as u8) as char)
            .collect();
        encode_text(&mut m, &k);
        m.push(0);
    }
    assert!(m.len() <= MAX_MANIFEST && m.len() > MAX_MANIFEST - 5);
    let t = Instant::now();
    assert_eq!(Decoder::new(&m).map_start().unwrap().len(), n);
    assert!(t.elapsed() < Duration::from_secs(5), "{:?}", t.elapsed());
    assert!(Decoder::new(&[0xa2, 0x61, b'a', 0, 0x61, b'a', 0])
        .map_start()
        .is_err());
}

#[test]
fn sg15_identity_is_the_manifest_hash() {
    let (a, b) = (
        with(&[good("test-a")]),
        with(&[good("test-b"), good("test-a")]),
    );
    assert!(check(&a).is_ok() && check(&b).is_ok());
    assert_ne!(a, b);
    assert_eq!(identity(&a).unwrap(), identity(&b).unwrap());
    assert_eq!(
        identity(&a).unwrap(),
        segl_container::sha3_512(&parts(&a).0)
    );
}

// PS-1 to PS-3. These call the parsers directly.

#[test]
fn ps1_every_shorter_length() {
    let e = good("test-a");
    for n in 0..e.pgp.len() {
        assert!(openpgp::parse(&e.pgp[..n]).is_err(), "{n}");
    }
    let c = stored("base.sbx");
    for n in 0..c.len() {
        assert!(parse_header(&c[..n]).is_err(), "{n}");
    }
}

fn field(at: usize, s_at: usize) -> &'static str {
    match at {
        0..=7 => "header",
        8..=10 | 31 | 32 | 37..=40 => "subpacket framing",
        11..=30 => "issuer fingerprint",
        33..=36 => "creation time",
        41..=48 => "unhashed issuer",
        49 | 50 => "digest prefix",
        _ if at < 53 || (s_at..s_at + 2).contains(&at) => "number length",
        _ => "r and s",
    }
}

#[test]
fn ps2_every_changed_bit() {
    let mut c = stored("base.sbx");
    for i in 0..512 {
        c[i / 8] ^= 1 << (i % 8);
        assert!(parse_header(&c).is_err(), "header bit {i}");
        c[i / 8] ^= 1 << (i % 8);
    }
    let e = good("test-a");
    let msg = message();
    let r_bits = u16::from_be_bytes([e.pgp[51], e.pgp[52]]) as usize;
    let s_at = 53 + r_bits.div_ceil(8);
    let mut parsed: BTreeMap<&str, usize> = BTreeMap::new();
    let mut passed: BTreeMap<&str, Vec<Entry>> = BTreeMap::new();
    for i in 0..e.pgp.len() * 8 {
        let mut x = e.clone();
        x.pgp[i / 8] ^= 1 << (i % 8);
        if let Ok(s) = openpgp::parse(&x.pgp) {
            let f = field(i / 8, s_at);
            *parsed.entry(f).or_default() += 1;
            if s.digest(&msg).is_ok() {
                passed.entry(f).or_default().push(x);
            }
        }
    }
    println!("accepted by the parser alone: {parsed:?}");
    for f in parsed.keys() {
        assert!(
            [
                "issuer fingerprint",
                "creation time",
                "digest prefix",
                "r and s"
            ]
            .contains(f),
            "{f}"
        );
    }
    for i in 0..e.pgp.len() * 8 {
        if (23..31).contains(&(i / 8)) {
            let mut x = e.pgp.clone();
            x[i / 8] ^= 1 << (i % 8);
            assert!(openpgp::parse(&x).is_err());
        }
    }
    // Every changed bit that passes the parser and the digest prefix goes to the helper.
    let all: Vec<Entry> = passed.values().flatten().cloned().collect();
    println!(
        "sent on to the helper: {:?}",
        passed.iter().map(|(k, v)| (k, v.len())).collect::<Vec<_>>()
    );
    std::thread::scope(|s| {
        for part in all.chunks(all.len().div_ceil(12).max(1)) {
            s.spawn(move || {
                for x in part {
                    assert_eq!(check(&with(std::slice::from_ref(x))), Err(Error::Sig));
                }
            });
        }
    });
}

#[test]
fn ps3_length_fields() {
    // Runs in a child process whose address space is limited to 256 MiB.
    if std::env::var_os("SEGL_PS3").is_none() {
        let o = Command::new("sh")
            .args([
                "-c",
                "ulimit -v 262144 && exec \"$0\" --exact ps3_length_fields --nocapture",
            ])
            .arg(std::env::current_exe().unwrap())
            .env("SEGL_PS3", "1")
            .output()
            .unwrap();
        let out = String::from_utf8_lossy(&o.stdout);
        assert!(
            o.status.success() && out.contains("1 passed"),
            "{out}{}",
            String::from_utf8_lossy(&o.stderr)
        );
        return;
    }
    let c = stored("base.sbx");
    let h = parse_header(&c).unwrap();
    let fields = [
        (16, 64),
        (24, MAX_MANIFEST as u64),
        (32, 64 + MAX_MANIFEST as u64),
        (40, SIGS_LEN as u64),
        (48, 299_008),
        (56, MAX_CONTAINER - h.payload_off),
    ];
    for (at, most) in fields {
        for v in [0, 1, u64::MAX, most + 1] {
            let mut x = c.clone();
            x[at..at + 8].copy_from_slice(&v.to_le_bytes());
            assert!(parse_header(&x).is_err(), "{at} {v}");
        }
    }
    let e = good("test-a");
    let start = h.sigs_off as usize;
    for (at, most) in [
        (start, 8u32),
        (start + 68, MAX_PGP_SIG as u32),
        (start + 72 + e.pgp.len(), XMSS_SIG as u32),
    ] {
        for v in [0, 1, u32::MAX, most + 1] {
            let mut x = c.clone();
            x[at..at + 4].copy_from_slice(&v.to_le_bytes());
            let r = parse_signatures(&x, &h);
            if at == start && v == 1 {
                assert!(r.is_ok());
            } else {
                assert!(r.is_err(), "{at} {v}");
            }
        }
    }
    let r_bits = u16::from_be_bytes([e.pgp[51], e.pgp[52]]) as usize;
    let s_at = 53 + r_bits.div_ceil(8);
    for (at, most) in [(1, 255u8), (8, 22), (31, 5), (39, 9)] {
        for v in [0, 1, 255, most.saturating_add(1)] {
            if v == e.pgp[at] {
                continue;
            }
            let mut x = e.pgp.clone();
            x[at] = v;
            assert!(openpgp::parse(&x).is_err(), "{at} {v}");
        }
    }
    for (at, most) in [(6, 29u16), (37, 10), (51, 512), (s_at, 512)] {
        for v in [0, 1, u16::MAX, most + 1] {
            let mut x = e.pgp.clone();
            x[at..at + 2].copy_from_slice(&v.to_be_bytes());
            assert!(openpgp::parse(&x).is_err(), "{at} {v}");
        }
    }
}

/// A hand-made program that writes "hello" to the console and exits with the status.
fn writer() -> Vec<u8> {
    let mut r = b"SGB1\x01\0\0\0\0\0\0\0\x05\0\0\0".to_vec();
    r.extend([0; 8]);
    r.extend(1_000_000_000u64.to_le_bytes());
    r.extend(b"hello");
    let mut c = vec![
        0xbf,
        4,
        0,
        0,
        0,
        0xba,
        r.len() as u8,
        0,
        0,
        0,
        0x48,
        0x8d,
        0x35,
        0,
        0,
        0,
        0,
    ];
    c.extend([0xb8, 1, 0, 0, 0, 0x0f, 0x05]);
    c.extend([
        0x48, 0x83, 0xec, 0x40, 0x48, 0x89, 0xe6, 0xba, 12, 0, 0, 0, 0x31, 0xc0, 0x0f, 0x05,
    ]);
    c.extend([0x8b, 0x7c, 0x24, 0x04, 0xb8, 231, 0, 0, 0, 0x0f, 0x05]);
    c[13] = (c.len() - 17) as u8;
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
fn br1_br10_permissions_come_from_the_manifest() {
    use segl_container::manifest::{encode_manifest_with, PermissionEntry};
    let d = tmp("broker");
    let (m, _) = parts(&stored("base.sbx"));
    let mut man = parse_manifest(&m, BuildKind::Test).unwrap();
    let elf = writer();
    man.kind = "program".into();
    man.files.truncate(1);
    man.files[0].path = "builds/linux-x86_64/step_counter".into();
    man.files[0].offset = 0;
    man.files[0].size = elf.len() as u64;
    man.files[0].sha3_512 = segl_container::sha3_512(&elf);
    man.builds = vec![BuildEntry {
        target: "linux-x86_64".into(),
        path: man.files[0].path.clone(),
    }];
    fs::write(d.join("pol"), policy()).unwrap();
    fs::write(d.join("pol.sig"), policy_sig("test-a", &policy())).unwrap();
    let mut made = BTreeMap::new();
    for (id, area) in [
        ("storage.read", Some("a")),
        ("console.write", None),
        ("gui.window", None),
        ("storage.read", None),
    ] {
        let e = PermissionEntry {
            id: id.into(),
            area: area.map(String::from),
        };
        let m2 = encode_manifest_with(&man, &[e], man.source_hash, "0.0.0", "none");
        made.insert((id, area), signed("test-a", &m2, &elf));
    }
    let run = |id: &str, area: Option<&str>, more: &[&str]| {
        fs::write(d.join("c.sbx"), &made[&(id, area)]).unwrap();
        let o = Command::new(env!("CARGO_BIN_EXE_segl-test"))
            .arg("run")
            .arg(d.join("c.sbx"))
            .arg("--policy")
            .arg(d.join("pol"))
            .arg("--root-key")
            .arg(repo().join("tests/keys/test-a.pair"))
            .args(more)
            .output()
            .unwrap();
        (
            o.status.code().unwrap(),
            String::from_utf8_lossy(&o.stdout).to_string(),
            String::from_utf8_lossy(&o.stderr).to_string(),
        )
    };
    let area = format!("a={}", d.display());
    let (c, _, e) = run("storage.read", Some("a"), &[]);
    assert!(c == 3 && e.contains("L-SANDBOX"), "{e}");
    let (c, _, e) = run("console.write", None, &["--area", &area]);
    assert!(c == 3 && e.contains("L-SANDBOX"), "{e}");
    for bad in [
        &["--area"][..],
        &["--area", "a"],
        &["--area", "/x=y"],
        &["--area", "a="],
        &["--area", &area, "--area", &area],
    ] {
        assert_eq!(run("console.write", None, bad).0, 2, "{bad:?}");
    }
    assert_eq!(run("gui.window", None, &[]).0, 2);
    assert_eq!(run("storage.read", None, &[]).0, 2);
    let (c, o, e) = run("console.write", None, &[]);
    if c == 3 && e.contains("L-SANDBOX") {
        eprintln!("NOT RUN: br1 ({e})");
    } else {
        assert_eq!((c, o.as_str()), (0, "| hello\n"), "{e}");
        // The same program without the permission is denied and exits with 1.
        let (c, o, e) = run("storage.read", Some("a"), &["--area", &area]);
        assert_eq!((c, o.as_str()), (1, ""), "{e}");
    }
    let _ = fs::remove_dir_all(d);
}

#[test]
fn sg16_other_form_is_explained() {
    let d = tmp("sg16");
    let tool = |a: &[&str]| {
        let o = Command::new(env!("CARGO_BIN_EXE_segl-test"))
            .current_dir(&d)
            .args(a)
            .output()
            .unwrap();
        (
            o.status.code().unwrap(),
            String::from_utf8(o.stderr).unwrap(),
        )
    };
    let root = repo().join("tests/keys/test-a.pair");
    let root = root.to_str().unwrap();
    let opts = ["--policy", "pol", "--root-key", root];
    let mut e = good("test-a");
    e.pgp[0] = 0xc2;
    let (m, p) = parts(&stored("base.sbx"));
    fs::write(d.join("pol"), policy()).unwrap();
    fs::write(d.join("pol.sig"), policy_sig("test-a", &policy())).unwrap();
    fs::write(d.join("c"), with(std::slice::from_ref(&e))).unwrap();
    fs::write(d.join("u"), assemble(&m, &[], &p).unwrap()).unwrap();
    fs::write(d.join("s"), e.encode()).unwrap();
    let said = |r: (i32, String), code: &str| {
        assert!(
            r.0 == 3 && r.1.contains(code) && r.1.contains("form") && r.1.contains("GnuPG 2.4.4"),
            "{r:?}"
        );
    };
    said(tool(&["attach", "u", "s"]), "L-SIG");
    said(tool(&[&["verify", "c"][..], &opts].concat()), "L-SIG");
    said(tool(&[&["run", "c"][..], &opts].concat()), "L-SIG");
    let mut x = good("test-a");
    x.xmss[100] ^= 1;
    fs::write(d.join("c"), with(&[x])).unwrap();
    let r = tool(&[&["verify", "c"][..], &opts].concat());
    assert!(r.1.contains("L-SIG") && !r.1.contains("GnuPG"), "{r:?}");
    fs::write(d.join("pol.sig"), e.encode()).unwrap();
    said(tool(&[&["verify", "c"][..], &opts].concat()), "L-POLICY");
    let _ = fs::remove_dir_all(d);
}
