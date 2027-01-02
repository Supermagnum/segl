//! Published answers for the container tool (`docs/published-tests.md`).

use segl_container::cbor::{self, Decoder};
use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};

fn root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../tests/published")
}

fn hex(s: &str) -> Vec<u8> {
    if s == "-" {
        return vec![];
    }
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

fn show(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn files(dir: &Path, out: &mut BTreeSet<String>) {
    for e in fs::read_dir(dir).unwrap() {
        let p = e.unwrap().path();
        if p.is_dir() {
            files(&p, out);
        } else {
            out.insert(p.strip_prefix(root()).unwrap().to_str().unwrap().into());
        }
    }
}

/// Every stored file is listed with source, version, licence and SHA3-512.
#[test]
fn stored_files_are_unchanged_and_described() {
    let list = fs::read_to_string(root().join("SOURCES.tsv")).unwrap();
    let mut listed = BTreeSet::from(["SOURCES.tsv".to_string()]);
    for l in list.lines().skip(1) {
        let f: Vec<&str> = l.split('\t').collect();
        assert_eq!(f.len(), 5, "{l}");
        assert!(f.iter().all(|x| !x.is_empty()), "{l}");
        let d = fs::read(root().join(f[0])).unwrap();
        assert_eq!(show(&segl_container::sha3_512(&d)), f[4], "{}", f[0]);
        assert!(listed.insert(f[0].into()));
    }
    let mut found = BTreeSet::new();
    files(&root(), &mut found);
    assert_eq!(listed, found);
}

#[test]
fn acvp_sha3_512() {
    let t = include_str!("../../../tests/published/sha3-512.vec");
    assert_eq!(t.lines().count(), 86);
    for l in t.lines() {
        let f: Vec<&str> = l.split(' ').collect();
        assert_eq!(
            segl_container::sha3_512(&hex(f[1]))[..],
            hex(f[2]),
            "{}",
            f[0]
        );
    }
}

/// Reads one value with the typed readers and writes it again.
fn again(d: &[u8], at: &mut usize, out: &mut Vec<u8>) {
    let mut r = Decoder::new(&d[*at..]);
    let start = d.len();
    match d[*at] >> 5 {
        0 => cbor::encode_uint(out, r.uint().unwrap()),
        1 => {
            r.skip_value().unwrap();
            out.extend(&d[*at..d.len() - r.remaining()]);
        }
        2 => cbor::encode_bytes(out, r.bytes().unwrap()),
        3 => cbor::encode_text(out, r.text().unwrap()),
        4 => {
            let n = r.array_len().unwrap();
            cbor::encode_array_header(out, n);
            *at = start - r.remaining();
            for _ in 0..n {
                again(d, at, out);
            }
            return;
        }
        5 => {
            let keys = r.map_start().unwrap();
            cbor::encode_map_header(out, keys.len() as u64);
            for (k, pos) in keys {
                cbor::encode_text(out, &k);
                let mut p = *at + pos;
                again(d, &mut p, out);
            }
        }
        _ => panic!("unexpected type"),
    }
    *at = start - r.remaining();
}

#[test]
fn rfc8949_appendix_a() {
    let t = include_str!("../../../tests/published/rfc8949.vec");
    let (mut good, mut bad) = (0, 0);
    for l in t.lines() {
        let f: Vec<&str> = l.split('\t').collect();
        let d = hex(f[0]);
        let mut r = Decoder::new(&d);
        let read = r.skip_value().is_ok() && r.finished();
        if f[1] == "ok" {
            assert!(read, "{l}");
            let mut out = vec![];
            again(&d, &mut 0, &mut out);
            assert_eq!(out, d, "{l}");
            if let Ok(n) = f[2].parse::<u64>() {
                assert_eq!(Decoder::new(&d).uint().unwrap(), n);
            }
            good += 1;
        } else {
            assert!(["tag", "float", "simple", "indefinite", "mapkey"].contains(&f[1]));
            assert!(!read, "{l}");
            bad += 1;
        }
    }
    assert_eq!((good, bad), (33, 48));
}

#[cfg(feature = "test-signing")]
mod signed {
    use super::*;
    use segl_container::format::Pair;
    use segl_container::helper::{built_path, Helper};
    use segl_container::openpgp;
    use sha2::{Digest, Sha512};

    const MSG: &[u8] = b"segl published test";

    #[test]
    fn wycheproof_ecdsa() {
        let t = include_str!("../../../tests/published/wycheproof-ecdsa.vec");
        let h = Helper::open(&built_path("segl-crypto-helper")).unwrap();
        let lines: Vec<&str> = t.lines().collect();
        let (passed, unused) = std::thread::scope(|s| {
            let hs: Vec<_> = (0..16)
                .map(|i| {
                    let (h, lines) = (&h, &lines);
                    s.spawn(move || {
                        let (mut p, mut u) = (0, 0);
                        for l in lines.iter().skip(i).step_by(16) {
                            let f: Vec<&str> = l.split(' ').collect();
                            let sig = hex(f[4]);
                            if sig.len() != 128 {
                                assert_eq!(f[1], "invalid");
                                u += 1;
                                continue;
                            }
                            let digest = Sha512::digest(hex(f[3]));
                            let got = h.ecdsa(&hex(f[2]), &digest, &sig).unwrap();
                            assert_eq!(got, f[1] == "valid", "vector {}", f[0]);
                            p += 1;
                        }
                        (p, u)
                    })
                })
                .collect();
            hs.into_iter()
                .map(|x| x.join().unwrap())
                .fold((0, 0), |a, b| (a.0 + b.0, a.1 + b.1))
        });
        assert_eq!((passed, unused), (319, 18));
    }

    #[test]
    fn xmss_reference_vector() {
        let t = include_str!("../../../tests/published/xmss-shake256-16-256.txt");
        let f = |n: &str| {
            hex(t
                .lines()
                .filter_map(|l| l.split_once(" = "))
                .find(|(k, _)| *k == n)
                .unwrap()
                .1)
        };
        let h = Helper::open(&built_path("segl-crypto-helper")).unwrap();
        assert!(h.xmss(&f("pk"), &f("msg"), &f("sig")).unwrap());
        assert!(!h.xmss(&f("pk"), b"other", &f("sig")).unwrap());
    }

    /// Sequoia always adds a salt notation, so its form is not that of `S6`.
    /// The helper still accepts the ECDSA value inside it.
    #[test]
    fn sequoia_signature() {
        let sig = include_bytes!("../../../tests/published/sequoia-default.sig");
        assert!(openpgp::parse(sig).is_err());
        assert_eq!(sig[..3], [0xc2, 0xc0, 0x3d]);
        let body = &sig[3..];
        let old = [&[0x88, body.len() as u8][..], body].concat();
        assert!(openpgp::parse(&old).is_err());

        let end = 6 + u16::from_be_bytes([body[4], body[5]]) as usize;
        let mut rest = &body[end + 4..];
        let mut value = [0u8; 128];
        for half in value.chunks_mut(64) {
            let n = (u16::from_be_bytes([rest[0], rest[1]]) as usize).div_ceil(8);
            half[64 - n..].copy_from_slice(&rest[2..2 + n]);
            rest = &rest[2 + n..];
        }
        assert!(rest.is_empty());
        let digest = |m: &[u8]| {
            let mut h = Sha512::new();
            h.update(m);
            h.update(&body[..end]);
            h.update([4, 0xff]);
            h.update((end as u32).to_be_bytes());
            h.finalize()
        };
        assert_eq!(digest(MSG)[..2], body[end + 2..end + 4]);
        let pair = Pair::from_file(include_bytes!("../../../tests/keys/test-a.pair")).unwrap();
        let h = Helper::open(&built_path("segl-crypto-helper")).unwrap();
        assert!(h.ecdsa(pair.point(), &digest(MSG), &value).unwrap());
        assert!(!h.ecdsa(pair.point(), &digest(b"other"), &value).unwrap());
    }
}
