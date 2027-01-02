//! Tests of container format 2 (section 16.4, `SG` and `CH`).
#![cfg(feature = "test-signing")]
mod common;
use common::*;
use segl_container::cbor::encode_text;
use segl_container::container::*;
use segl_container::format::*;
use segl_container::openpgp;
use segl_container::pack::pack_project;
use segl_container::policy_encode::encode_policy;
use segl_container::verify::{verify, VerifyInput};
use segl_container::{BuildKind, Error, Registry};
use std::fs;
use std::path::PathBuf;
use std::process::Command;

fn tmp(n: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("segl-f2-{n}-{}", std::process::id()));
    let _ = fs::remove_dir_all(&d);
    fs::create_dir_all(&d).unwrap();
    d
}
fn policy(keys: &[(&str, Pair)], threshold: u64) -> Vec<u8> {
    let k: Vec<(String, Pair)> = keys
        .iter()
        .map(|(n, p)| (n.to_string(), p.clone()))
        .collect();
    let names = keys.iter().map(|(n, _)| n.to_string()).collect();
    encode_policy(
        "test",
        1,
        &k,
        &[("Step_Counter".into(), names, threshold)],
        &[],
    )
}
fn both() -> Vec<u8> {
    policy(&[("a", pair("test-a")), ("b", pair("test-b"))], 1)
}
fn check_with(
    c: &[u8],
    p: &[u8],
    sig: &[u8],
    root: &[u8],
    kind: BuildKind,
    r: &Registry,
) -> Result<String, Error> {
    verify(VerifyInput {
        container: c,
        policy: p,
        policy_sig: sig,
        root_key: root,
        target: None,
        kind,
        registry: r,
    })
}
fn check(c: &[u8]) -> Result<String, Error> {
    let p = both();
    check_with(
        c,
        &p,
        &policy_sig("test-a", &p),
        &pair("test-a").to_file(),
        BuildKind::Test,
        &Registry::embedded().unwrap(),
    )
}
fn base() -> (Vec<u8>, Vec<u8>) {
    parts(&stored("base.sbx"))
}
fn with(e: &[Entry]) -> Vec<u8> {
    let (m, p) = base();
    assemble(&m, e, &p).unwrap()
}
fn good(id: &str) -> Entry {
    let (m, p) = base();
    entry(id, &m, &p)
}
fn raw_section(section: &[u8]) -> Vec<u8> {
    let mut c = stored("base.sbx");
    let h = parse_header(&c).unwrap();
    let s = &mut c[h.sigs_off as usize..(h.sigs_off + h.sigs_len) as usize];
    s.fill(0);
    s[..section.len()].copy_from_slice(section);
    c
}
fn one(e: &[u8]) -> Vec<u8> {
    raw_section(&[&1u32.to_le_bytes()[..], e].concat())
}
fn refused(c: &[u8]) {
    assert_eq!(check(c), Err(Error::Sig));
}

#[test]
fn stored_base_matches_a_fresh_pack() {
    let d = tmp("base");
    for n in ["segl.toml", "step_counter.spec.segl", "step_counter.segl"] {
        fs::copy(repo().join("examples/step_counter").join(n), d.join(n)).unwrap();
    }
    let fresh = fs::read(pack_project(&d, BuildKind::Test).unwrap()).unwrap();
    assert_eq!(parts(&fresh), base());
    let _ = fs::remove_dir_all(d);
    assert!(check(&stored("base.sbx")).is_ok());
    assert!(check(&with(&[good("test-a"), good("test-b")])).is_ok());
}

#[test]
fn sg1_only_one_part() {
    let e = good("test-a");
    let head = [&e.id[..], &(e.pgp.len() as u32).to_le_bytes(), &e.pgp].concat();
    refused(&one(&head));
    refused(&one(&[&head[..], &[0; 4]].concat()));
    refused(&one(&[
        &e.id[..],
        &[0; 4],
        &(XMSS_SIG as u32).to_le_bytes(),
        &e.xmss,
    ]
    .concat()));
    let mut z = e.clone();
    z.xmss = vec![0; XMSS_SIG];
    refused(&with(&[z]));
}

#[test]
fn sg2_parts_from_different_pairs() {
    let (a, b) = (good("test-a"), good("test-b"));
    for id in [a.id, b.id] {
        refused(&with(&[Entry {
            id,
            pgp: a.pgp.clone(),
            xmss: b.xmss.clone(),
        }]));
        refused(&with(&[Entry {
            id,
            pgp: b.pgp.clone(),
            xmss: a.xmss.clone(),
        }]));
    }
    refused(&with(&[Entry { id: b.id, ..a }]));
}

#[test]
fn sg3_swapped_purposes() {
    let (m, p) = base();
    let body = signed_body(&m, p.len() as u64).unwrap();
    refused(&with(&[entry_with(
        "test-a",
        CONTAINER_XMSS,
        CONTAINER_ECDSA,
        &body,
    )]));
    refused(&with(&[entry_with(
        "test-a",
        CONTAINER_ECDSA,
        CONTAINER_ECDSA,
        &body,
    )]));
    refused(&with(&[entry_with(
        "test-a",
        POLICY_ECDSA,
        POLICY_XMSS,
        &body,
    )]));
    let pol = both();
    let sig = entry_with("test-a", POLICY_XMSS, POLICY_ECDSA, &pol).encode();
    let r = check_with(
        &stored("base.sbx"),
        &pol,
        &sig,
        &pair("test-a").to_file(),
        BuildKind::Test,
        &Registry::embedded().unwrap(),
    );
    assert_eq!(r, Err(Error::Policy));
}

#[test]
fn sg4_one_bit_in_each_part() {
    let e = good("test-a");
    // Q-2: the last byte belongs to the ECDSA value s.
    let mut x = e.clone();
    *x.pgp.last_mut().unwrap() ^= 1;
    refused(&with(&[x]));
    // Q-3
    for at in [3, 10, 100, XMSS_SIG - 1] {
        let mut x = e.clone();
        x.xmss[at] ^= 1;
        refused(&with(&[x]));
    }
}

#[test]
fn sg5_wrong_parameter_set() {
    let a = pair("test-a");
    for set in [0x01u8, 0x07, 0x0b, 0x10, 0x12] {
        let mut x = a.xmss.clone();
        x[3] = set;
        assert!(Pair::new(&a.pgp, &x).is_none());
        let mut f = a.to_file();
        f[8 + PGP_KEY + 3] = set;
        assert!(Pair::from_file(&f).is_none());
    }
    // brainpoolP384r1 and secp521r1 identifiers, another algorithm, another version.
    for (at, v) in [(15usize, 0x0bu8), (5, 22), (0, 5), (18, 2)] {
        let mut k = a.pgp.clone();
        k[at] = v;
        assert!(Pair::new(&k, &a.xmss).is_none());
    }
    let mut bad = a.clone();
    bad.xmss[3] = 0x10;
    let p = policy(&[("a", bad)], 1);
    let r = check_with(
        &stored("base.sbx"),
        &p,
        &[],
        &a.to_file(),
        BuildKind::Test,
        &Registry::embedded().unwrap(),
    );
    assert_eq!(r, Err(Error::Policy));
    let mut e = good("test-a");
    e.pgp[4] = 22;
    refused(&with(&[e]));
}

#[test]
fn sg6_old_format() {
    let old = stored("format1.sbx");
    assert_eq!(check(&old), Err(Error::OldFormat));
    assert_eq!(Error::OldFormat.code(), Some("L-HEADER"));
    assert!(Error::OldFormat.to_string().contains("format 1"));
    let f = repo().join("tests/containers/format1.sbx");
    let o = Command::new(env!("CARGO_BIN_EXE_segl-test"))
        .arg("manifest")
        .arg(f)
        .output()
        .unwrap();
    assert_eq!(o.status.code(), Some(3));
    assert!(String::from_utf8_lossy(&o.stderr).contains("format 1"));
    let r = check_with(
        &stored("base.sbx"),
        &stored("format1-policy.cbor"),
        &[],
        &pair("test-a").to_file(),
        BuildKind::Test,
        &Registry::embedded().unwrap(),
    );
    assert_eq!(r, Err(Error::Policy));
}

#[test]
fn sg7_signature_too_long() {
    let e = good("test-a");
    let mut x = e.clone();
    x.pgp.resize(MAX_PGP_SIG + 1, 0);
    refused(&one(&x.encode()));
    let mut x = e.clone();
    x.pgp.push(0);
    refused(&with(&[x]));
    let mut x = e.clone();
    x.xmss.push(0);
    refused(&one(&x.encode()));
    let mut b = e.encode();
    b[64..68].copy_from_slice(&u32::MAX.to_le_bytes());
    refused(&one(&b));
    refused(&raw_section(&9u32.to_le_bytes()));
    refused(&one(&[&e.encode()[..], &[1]].concat()));
    let mut c = stored("base.sbx");
    c[40] ^= 1;
    assert_eq!(check(&c), Err(Error::Header));
}

#[test]
fn sg8_header_is_signed() {
    let (m, mut p) = base();
    p.push(0);
    refused(&assemble(&m, &[good("test-a")], &p).unwrap());
}

#[test]
fn sg9_shared_halves_in_a_policy() {
    let (a, b) = (pair("test-a"), pair("test-b"));
    for other in [
        a.clone(),
        Pair::new(&a.pgp, &b.xmss).unwrap(),
        Pair::new(&b.pgp, &a.xmss).unwrap(),
    ] {
        let p = policy(&[("a", a.clone()), ("b", other)], 1);
        assert!(segl_container::policy::parse_policy(&p, BuildKind::Test).is_err());
    }
}

#[test]
fn sg10_policy_signature_needs_both_parts() {
    let p = both();
    let e = Entry::from_file(&policy_sig("test-a", &p)).unwrap();
    let reg = Registry::embedded().unwrap();
    let root = pair("test-a").to_file();
    let c = stored("base.sbx");
    let mut x = e.clone();
    x.xmss[50] ^= 1;
    let mut y = e.clone();
    *y.pgp.last_mut().unwrap() ^= 1;
    for s in [
        x.encode(),
        y.encode(),
        e.pgp.clone(),
        vec![],
        [&e.encode()[..], &[0]].concat(),
    ] {
        assert_eq!(
            check_with(&c, &p, &s, &root, BuildKind::Test, &reg),
            Err(Error::Policy)
        );
    }
    for r in [
        pair("test-b").to_file(),
        pair("unlisted").to_file(),
        key_file("test-a.pub.asc"),
    ] {
        assert_eq!(
            check_with(&c, &p, &e.encode(), &r, BuildKind::Test, &reg),
            Err(Error::Policy)
        );
    }
}

#[test]
fn q1_withdrawn_crypto_field() {
    let mut p = both();
    p[0] += 1;
    encode_text(&mut p, "crypto");
    encode_text(&mut p, "hybrid");
    assert_eq!(
        segl_container::policy::parse_policy(&p, BuildKind::Test).err(),
        Some(Error::Policy)
    );
}

#[test]
fn k1_each_algorithm_is_needed() {
    let p = both();
    let (s, root, c) = (
        policy_sig("test-a", &p),
        pair("test-a").to_file(),
        stored("base.sbx"),
    );
    for (id, _) in segl_container::verify::ALGORITHMS {
        for st in ["suspended", "removed"] {
            assert_eq!(
                check_with(&c, &p, &s, &root, BuildKind::Test, &registry(id, st)),
                Err(Error::Sig),
                "{id}"
            );
        }
        for set in ["outside", "only for existing tests"] {
            let t: String = segl_container::verify::ALGORITHMS
                .iter()
                .map(|(i, m)| {
                    format!(
                        "[[algorithm]]\nid = \"{i}\"\nstatus = \"proposed\"\ncipher_set = \"{}\"\n",
                        if *i == id { set } else { m }
                    )
                })
                .collect();
            assert_eq!(
                check_with(
                    &c,
                    &p,
                    &s,
                    &root,
                    BuildKind::Test,
                    &Registry::parse(&t).unwrap()
                ),
                Err(Error::Sig)
            );
        }
    }
}

#[test]
fn s4_s5_other_hashes() {
    for h in [2u8, 8, 9, 12, 14] {
        let mut e = good("test-a");
        assert_eq!(e.pgp[5], 10);
        e.pgp[5] = h;
        refused(&with(&[e]));
    }
}

#[test]
fn l2_policy_not_deterministic() {
    let p = both();
    let mut n = vec![];
    encode_text(&mut n, "version");
    let i = p.windows(n.len()).position(|w| w == n).unwrap() + n.len();
    let bad = [&p[..i], &[0x18, 0x01], &p[i + 1..]].concat();
    assert!(segl_container::policy::parse_policy(&bad, BuildKind::Test).is_err());
}

#[test]
fn n5_library_with_a_build() {
    let (m, p) = base();
    let mut man = segl_container::manifest::parse_manifest(&m, BuildKind::Test).unwrap();
    man.builds.push(segl_container::manifest::BuildEntry {
        target: "linux-x86_64".into(),
        path: man.files[0].path.clone(),
    });
    let m2 =
        segl_container::manifest::encode_manifest_for(&man, true, man.source_hash, "0.0.0", "none");
    assert_eq!(check(&signed("test-a", &m2, &p)), Err(Error::Manifest));
}

#[test]
fn openpgp_parser_is_strict() {
    let e = good("test-a");
    assert!(openpgp::parse(&e.pgp).is_ok());
    for n in 0..e.pgp.len() {
        assert!(openpgp::parse(&e.pgp[..n]).is_err());
    }
    // Version 3, text signature, and a changed unhashed area.
    for (at, v) in [(2usize, 3u8), (3, 1)] {
        let mut b = e.pgp.clone();
        b[at] = v;
        assert!(openpgp::parse(&b).is_err());
    }
    let hashed = u16::from_be_bytes([e.pgp[6], e.pgp[7]]) as usize;
    let mut b = e.pgp.clone();
    b[9] = 0x80 | 100; // unknown critical subpacket
    assert!(openpgp::parse(&b).is_err());
    let mut b = e.pgp.clone();
    b[8 + hashed + 3] = 20;
    assert!(openpgp::parse(&b).is_err());
}
