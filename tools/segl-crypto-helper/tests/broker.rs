//! Tests of `segl-crypto-broker` (section 16.13).

use std::io::{Read, Write};
use std::os::fd::OwnedFd;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

const REFUSED: u32 = 1;
const LIMIT: u32 = 4;

fn unhex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

fn req(op: u8, kind: u8, what: u8, key: &[u8], ctx: &[u8], data: &[u8], count: u32) -> Vec<u8> {
    let mut b = b"SGC1".to_vec();
    b.extend([op, kind, what, 0]);
    b.extend((key.len() as u16).to_le_bytes());
    b.extend((ctx.len() as u16).to_le_bytes());
    b.extend((data.len() as u32).to_le_bytes());
    b.extend(count.to_le_bytes());
    b.extend([0; 4]);
    b.extend(key);
    b.extend(ctx);
    b.extend(data);
    b
}

struct B {
    child: Child,
    s: UnixStream,
}
impl Drop for B {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn plain() -> PathBuf {
    env!("CARGO_BIN_EXE_segl-crypto-broker").into()
}

/// The separate build with the operations of `J80`.
fn vectors() -> &'static Path {
    static V: std::sync::OnceLock<PathBuf> = std::sync::OnceLock::new();
    V.get_or_init(|| {
        let v = plain()
            .with_file_name("examples")
            .join("segl-crypto-vectors");
        assert!(
            v.is_file(),
            "run the whole `cargo test`, which builds {}",
            v.display()
        );
        v
    })
}

impl B {
    fn at(exe: &Path, args: &[&str]) -> B {
        let (a, b) = UnixStream::pair().unwrap();
        a.set_read_timeout(Some(Duration::from_secs(60))).unwrap();
        let child = Command::new(exe)
            .args(args)
            .env_clear()
            .env("BOTAN_THREAD_POOL_SIZE", "none")
            .stdin(Stdio::from(OwnedFd::from(b.try_clone().unwrap())))
            .stdout(Stdio::from(OwnedFd::from(b)))
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let mut x = B { child, s: a };
        let mut r = [0u8; 8];
        x.s.read_exact(&mut r).unwrap();
        assert_eq!(&r, b"SEGLCRY!");
        assert!(segl_loader::helper_is_confined(x.child.id()));
        x
    }
    fn new() -> B {
        B::at(&plain(), &[])
    }
    fn raw(&mut self, r: &[u8]) -> (u32, Vec<u8>) {
        self.s.write_all(r).unwrap();
        let mut h = [0u8; 12];
        self.s.read_exact(&mut h).unwrap();
        assert_eq!(&h[..4], b"SGA1");
        let st = u32::from_le_bytes(h[4..8].try_into().unwrap());
        let mut d = vec![0; u32::from_le_bytes(h[8..].try_into().unwrap()) as usize];
        self.s.read_exact(&mut d).unwrap();
        assert!(st == 0 || d.is_empty());
        (st, d)
    }
    fn ok(&mut self, r: &[u8]) -> Vec<u8> {
        let (s, d) = self.raw(r);
        assert_eq!(s, 0);
        d
    }
    fn key(&mut self) -> Vec<u8> {
        self.ok(&req(1, 0, 0, b"", b"", b"", 0))
    }
    fn pass(&mut self, p: &[u8], salt: &[u8]) -> Vec<u8> {
        self.ok(&req(2, 0, 0, p, b"", salt, 0))
    }
    fn seal(&mut self, k: &[u8], what: u8, d: &[u8], c: &[u8]) -> Vec<u8> {
        self.ok(&req(4, kind(k), what, k, c, d, 0))
    }
    fn open(&mut self, k: &[u8], what: u8, d: &[u8], c: &[u8]) -> (u32, Vec<u8>) {
        self.raw(&req(5, kind(k), what, k, c, d, 0))
    }
}
fn kind(k: &[u8]) -> u8 {
    if k.len() == 48 {
        2
    } else {
        1
    }
}

/// `J80`: operation 100 encrypts, 101 decrypts, with a chosen nonce.
fn aead(op: u8, k: &[u8], nonce: &[u8], ad: &[u8], d: &[u8]) -> Vec<u8> {
    req(op, 0, 0, k, &[nonce, ad].concat(), d, 0)
}

#[test]
fn cr1_rfc8439() {
    let mut b = B::at(vectors(), &[]);
    let key: Vec<u8> = (0x80..0xa0).collect();
    let nonce = unhex("070000004041424344454647");
    let ad = unhex("50515253c0c1c2c3c4c5c6c7");
    let text = b"Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.";
    let want = unhex("d31a8d34648e60db7b86afbc53ef7ec2a4aded51296e08fea9e2b5a736ee62d63dbea45e8ca9671282fafb69da92728b1a71de0a9e060b2905d6a5b67ecd3b3692ddbd7f2d778b8c9803aee328091b58fab324e4fad675945585808b4831d7bc3ff4def08e4b7a9de576d26586cec64b61161ae10b594f09e26a7e902ecbd0600691");
    assert_eq!(b.ok(&aead(100, &key, &nonce, &ad, text)), want);
    assert_eq!(b.ok(&aead(101, &key, &nonce, &ad, &want)), text);
    let mut bad = want.clone();
    bad[0] ^= 1;
    assert_eq!(b.raw(&aead(101, &key, &nonce, &ad, &bad)).0, REFUSED);
}

#[test]
fn cr1_rfc9106() {
    let mut b = B::at(vectors(), &[]);
    // Salt, secret and associated data of section 5.3.
    let d = [&[2u8; 16][..], &[3; 8], &[4; 12]].concat();
    let got = b.ok(&req(103, 0, 0, &[1; 32], b"", &d, 0));
    assert_eq!(
        got,
        unhex("0d640df58d78766c08c037a34a8b53c9d01ef0452d75b65eb52520e96b01e659")
    );
}

fn hkdf(k: &[u8], salt: &[u8], info: &[u8], n: usize) -> Vec<u8> {
    let mut o = vec![0; n];
    hkdf::SimpleHkdf::<sha3::Sha3_512>::new(Some(salt), k)
        .expand(info, &mut o)
        .unwrap();
    o
}

#[test]
fn cr2_hkdf_agrees_with_a_second_library() {
    let mut b = B::at(vectors(), &[]);
    for (n, k, s, i) in [
        (32, 32, 32, 100),
        (42, 22, 13, 10),
        (200, 80, 80, 80),
        (64, 100, 1, 300),
    ] {
        let f = |l: usize, m: u8| {
            (0..l)
                .map(|x| (x as u8).wrapping_mul(m))
                .collect::<Vec<u8>>()
        };
        let (k, s, i) = (f(k, 3), f(s, 5), f(i, 7));
        let got = b.ok(&req(102, 0, 0, &k, &s, &i, n));
        assert_eq!(got, hkdf(&k, &s, &i, n as usize));
    }
}

fn derive(k: &[u8], d: &[u8], c: &[u8]) -> Vec<u8> {
    let info = [b"segl-crypto-2 message\0", &d[..72], c].concat();
    hkdf(&k[..32], &d[40..72], &info, 64)
}

fn cipher(k: &[u8]) -> chacha20poly1305::ChaCha20Poly1305 {
    use chacha20poly1305::KeyInit;
    chacha20poly1305::ChaCha20Poly1305::new_from_slice(k).unwrap()
}

/// Opens sealed data with other libraries, following `K32` and `K33`.
fn outside(k: &[u8], d: &[u8], c: &[u8]) -> Vec<u8> {
    use chacha20poly1305::aead::{Aead, Payload};
    let m = derive(k, d, c);
    assert_eq!(d[72..104], m[32..]);
    let ad = [&d[..104], c].concat();
    cipher(&m[..32])
        .decrypt(
            &[0u8; 12].into(),
            Payload {
                msg: &d[104..],
                aad: &ad,
            },
        )
        .unwrap()
}

/// Seals with other libraries. The tag is valid for whatever `head` holds.
fn forge(k: &[u8], head: &[u8], c: &[u8], text: &[u8]) -> Vec<u8> {
    use chacha20poly1305::aead::{Aead, Payload};
    let ad = [head, c].concat();
    let body = cipher(k)
        .encrypt(
            &[0u8; 12].into(),
            Payload {
                msg: text,
                aad: &ad,
            },
        )
        .unwrap();
    [head, &body].concat()
}

#[test]
fn cr14_check_value_ties_data_to_one_key() {
    let mut b = B::new();
    let (k, k2) = (b.key(), b.key());
    let d = b.seal(&k, 1, b"some text", b"c");
    let m = derive(&k, &d, b"c");
    assert_eq!(forge(&m[..32], &d[..104], b"c", b"some text"), d);
    let other = derive(&k2, &d, b"c");
    let mut changed = d[72..104].to_vec();
    changed[31] ^= 0x80;
    for check in [&changed[..], &other[32..], &[0; 32], &m[..32]] {
        let head = [&d[..72], check].concat();
        let x = forge(&m[..32], &head, b"c", b"some text");
        assert_eq!(b.open(&k, 1, &x, b"c"), (REFUSED, vec![]));
    }
    // The check value of this key with content under another key.
    let x = forge(&other[..32], &d[..104], b"c", b"some text");
    assert_eq!(b.open(&k, 1, &x, b"c"), (REFUSED, vec![]));
    assert_eq!(b.open(&k2, 1, &x, b"c"), (REFUSED, vec![]));
}

#[test]
fn cr15_old_format_is_refused() {
    let mut b = B::new();
    let k = b.key();
    let d = b.seal(&k, 1, b"some text", b"c");
    let head = [b"SEGLCRY1", &d[8..72]].concat();
    let info = [b"segl-crypto-1 message\0", &head[..], b"c"].concat();
    let old = forge(
        &hkdf(&k, &head[40..72], &info, 32),
        &head,
        b"c",
        &[b'x'; 40],
    );
    assert_eq!(b.open(&k, 1, &old, b"c"), (REFUSED, vec![]));
    let mut new = d[..104].to_vec();
    new[..8].copy_from_slice(b"SEGLCRY1");
    let m = derive(&k, &new, b"c");
    new[72..].copy_from_slice(&m[32..]);
    let x = forge(&m[..32], &new, b"c", b"some text");
    assert_eq!(b.open(&k, 1, &x, b"c"), (REFUSED, vec![]));
}

#[test]
fn cr2_argon2_and_format_agree_with_other_libraries() {
    let mut b = B::new();
    let salt = [9u8; 16];
    // A zero byte inside the password must count.
    let pw = b"pass\0word";
    let k = b.pass(pw, &salt);
    let p = argon2::Params::new(65536, 3, 4, Some(32)).unwrap();
    let mut want = [0u8; 32];
    argon2::Argon2::new(argon2::Algorithm::Argon2id, argon2::Version::V0x13, p)
        .hash_password_into(pw, &salt, &mut want)
        .unwrap();
    assert_eq!(k, [&want[..], &salt].concat());
    let d = b.seal(&k, 1, b"hello", b"ctx");
    assert_eq!(&d[..12], b"SEGLCRY2\x02\x01\0\0");
    let w = |i: usize| u32::from_le_bytes(d[i..i + 4].try_into().unwrap());
    assert_eq!((w(12), w(16), w(20)), (65536, 3, 4));
    assert_eq!(&d[24..40], &salt);
    assert_eq!(outside(&k, &d, b"ctx"), b"hello");
    assert_eq!(b.ok(&req(6, 0, 0, b"", b"", &d, 0)), salt);

    // Wrong password, and another salt.
    let other = b.pass(b"pass\0worD", &salt);
    assert_eq!(b.open(&other, 1, &d, b"ctx").0, REFUSED);
    let mut moved = k.clone();
    moved[40] ^= 1;
    assert_eq!(b.open(&moved, 1, &d, b"ctx").0, REFUSED);
    // CR-5: weak and very large parameters.
    for (at, v) in [
        (12, 8u32),
        (12, 65535),
        (12, u32::MAX),
        (16, 1),
        (16, u32::MAX),
        (20, 1),
        (20, 255),
    ] {
        let mut x = d.clone();
        x[at..at + 4].copy_from_slice(&v.to_le_bytes());
        assert_eq!(b.open(&k, 1, &x, b"ctx").0, REFUSED);
        assert_eq!(b.raw(&req(6, 0, 0, b"", b"", &x, 0)).0, REFUSED);
    }
    for i in 0..d.len() * 8 {
        let mut x = d.clone();
        x[i / 8] ^= 1 << (i % 8);
        assert_eq!(b.open(&k, 1, &x, b"ctx").0, REFUSED, "bit {i}");
    }
    assert_eq!(b.open(&k, 1, &d, b"ctx"), (0, b"hello".to_vec()));
}

#[test]
fn cr3_every_fault_is_refused() {
    let mut b = B::new();
    let (k, k2) = (b.key(), b.key());
    let d = b.seal(&k, 1, b"some text", b"file a");
    assert_eq!(d.len(), 104 + 9 + 16);
    assert_eq!(&d[12..40], &[0; 28]);
    assert_eq!(outside(&k, &d, b"file a"), b"some text");
    for i in 0..d.len() * 8 {
        let mut x = d.clone();
        x[i / 8] ^= 1 << (i % 8);
        assert_eq!(b.open(&k, 1, &x, b"file a"), (REFUSED, vec![]), "bit {i}");
    }
    for n in 0..d.len() {
        assert_eq!(b.open(&k, 1, &d[..n], b"file a").0, REFUSED);
    }
    assert_eq!(
        b.open(&k, 1, &[&d[..], &[0]].concat(), b"file a").0,
        REFUSED
    );
    assert_eq!(b.open(&k2, 1, &d, b"file a").0, REFUSED);
    assert_eq!(b.open(&k, 1, &d, b"file b").0, REFUSED);
    let swapped = b.seal(&k, 1, b"other", b"file b");
    assert_eq!(b.open(&k, 1, &swapped, b"file a").0, REFUSED);
    for what in 2..=4 {
        assert_eq!(b.open(&k, what, &d, b"file a").0, REFUSED);
    }
    let as_pass = [&k[..], &[0; 16]].concat();
    assert_eq!(b.open(&as_pass, 1, &d, b"file a").0, REFUSED);
    assert_eq!(b.raw(&req(6, 0, 0, b"", b"", &d, 0)).0, REFUSED);
    assert_eq!(b.open(&k, 1, &d, b"file a"), (0, b"some text".to_vec()));

    // A sealed secret stays a secret.
    let s = b.seal(&k, 3, b"hidden", b"c");
    assert_eq!(b.open(&k, 1, &s, b"c").0, REFUSED);
    assert_eq!(b.open(&k, 2, &s, b"c").0, REFUSED);
    assert_eq!(b.open(&k, 3, &s, b"c"), (0, b"hidden".to_vec()));
    let w = b.seal(&k, 4, &k2, b"c");
    assert_eq!(b.open(&k, 4, &w, b"c"), (0, k2.clone()));
    let e = b.seal(&k, 2, b"", b"c");
    assert_eq!(b.open(&k, 2, &e, b"c"), (0, vec![]));
    let big = vec![0xa5u8; 1_048_456];
    let f = b.seal(&k, 2, &big, b"c");
    assert_eq!(f.len(), 1 << 20);
    assert_eq!(b.open(&k, 2, &f, b"c"), (0, big));
    // CR-11.
    let fake = [b"FAKE-NOT-ENCRYPTED".to_vec(), vec![0; 140]].concat();
    assert_eq!(b.open(&k, 1, &fake, b"c").0, REFUSED);
}

#[test]
fn cr4_two_encryptions_differ() {
    let mut b = B::new();
    let k = b.key();
    assert_ne!(k, b.key());
    let (x, y) = (b.seal(&k, 1, b"same", b"c"), b.seal(&k, 1, b"same", b"c"));
    assert_ne!(x[40..72], y[40..72]);
    assert_ne!(x[72..], y[72..]);
    // Also in another process with the same key.
    let z = B::new().seal(&k, 1, b"same", b"c");
    assert_ne!(x, z);
    let r = req(3, 0, 0, b"", b"", b"", 16);
    let (p, q) = (b.ok(&r), b.ok(&r));
    assert!(p.len() == 16 && p != q);
}

fn ends(b: &mut B, r: &[u8]) {
    let _ = b.s.write_all(r);
    let _ = b.s.shutdown(std::net::Shutdown::Write);
    let mut rest = vec![];
    let _ = b.s.read_to_end(&mut rest);
    assert!(rest.is_empty());
    assert_eq!(b.child.wait().unwrap().code(), Some(2), "{r:?}");
}

#[test]
fn cr7_damaged_requests() {
    let k = [7u8; 32];
    let good = req(4, 1, 1, &k, b"c", b"text", 0);
    let mut bad = vec![];
    for (at, v) in [
        (0, b'X'),
        (4, 0),
        (4, 7),
        (4, 100),
        (4, 102),
        (4, 103),
        (5, 0),
        (5, 3),
        (6, 0),
        (6, 5),
        (7, 1),
        (8, 31),
        (10, 0),
        (11, 2),
        (15, 1),
        (16, 1),
        (20, 1),
    ] {
        let mut r = good.clone();
        r[at] = v;
        bad.push(r);
    }
    bad.push(good[..10].to_vec());
    bad.push(good[..good.len() - 1].to_vec());
    bad.push(req(1, 0, 0, &k, b"", b"", 0));
    bad.push(req(3, 0, 0, b"", b"", b"", 0));
    bad.push(req(3, 0, 0, b"", b"", b"", 1025));
    bad.push(req(2, 0, 0, b"pw", b"", &[0; 15], 0));
    bad.push(req(2, 0, 0, b"\xff", b"", &[0; 16], 0));
    bad.push(req(4, 1, 1, &k, b"\xff", b"t", 0));
    bad.push(req(4, 1, 1, &k, b"c", b"\xff", 0));
    bad.push(req(4, 1, 4, &k, b"c", b"short", 0));
    bad.push(req(4, 1, 2, &k, b"c", &vec![0; 1_048_457], 0));
    bad.push(aead(100, &k, &[0; 12], b"", b"x"));
    for r in bad {
        ends(&mut B::new(), &r);
    }
    // A clean end is no fault.
    let mut b = B::new();
    b.s.shutdown(std::net::Shutdown::Write).unwrap();
    assert_eq!(b.child.wait().unwrap().code(), Some(0));
}

#[test]
fn cr8_a_slow_request_ends_the_broker() {
    let mut b = B::at(vectors(), &["1"]);
    let t = Instant::now();
    b.s.write_all(&req(104, 0, 0, b"", b"", b"", 0)).unwrap();
    let mut rest = vec![];
    let _ = b.s.read_to_end(&mut rest);
    assert!(rest.is_empty() && t.elapsed() < Duration::from_secs(10));
    assert_ne!(b.child.wait().unwrap().code(), Some(2));
}

/// The full limit of the real broker, with a request that never ends.
#[test]
#[ignore = "takes 20 seconds"]
fn cr8_full_limit_of_the_broker() {
    let mut b = B::new();
    let t = Instant::now();
    b.s.write_all(b"S").unwrap();
    let mut rest = vec![];
    let _ = b.s.read_to_end(&mut rest);
    let took = t.elapsed();
    println!("the broker ended after {took:?}");
    assert!(rest.is_empty());
    assert!(took >= Duration::from_secs(19) && took < Duration::from_secs(30));
    assert_ne!(b.child.wait().unwrap().code(), Some(2));
}

#[test]
fn j77_data_limit() {
    let mut b = B::new();
    let k = b.key();
    let big = vec![1u8; 1_048_456];
    let r = req(4, 1, 2, &k, b"c", &big, 0);
    let mut n = 0;
    while b.raw(&r).0 != LIMIT {
        n += 1;
        assert!(n < 300);
    }
    assert!(n > 100);
}

/// One published case: fields separated by spaces, `-` for no bytes.
fn cases(text: &str) -> Vec<Vec<&str>> {
    text.lines().map(|l| l.split(' ').collect()).collect()
}
fn hex(s: &str) -> Vec<u8> {
    if s == "-" {
        vec![]
    } else {
        unhex(s)
    }
}
macro_rules! published {
    ($f:literal) => {
        include_str!(concat!("../../../tests/published/", $f))
    };
}

/// Returns the numbers of passed and unused cases.
fn aead_cases(text: &str) -> (usize, usize) {
    let mut b = B::at(vectors(), &[]);
    let (mut passed, mut unused) = (0, 0);
    for c in cases(text) {
        let (k, n, ad, m, ct) = (hex(c[1]), hex(c[2]), hex(c[3]), hex(c[4]), hex(c[5]));
        if n.len() != 12 {
            assert_eq!(c[6], "invalid", "{}", c[0]);
            unused += 1;
            continue;
        }
        let got = b.raw(&aead(101, &k, &n, &ad, &ct));
        if c[6] == "valid" {
            assert_eq!(got, (0, m.clone()), "{}", c[0]);
            assert_eq!(b.ok(&aead(100, &k, &n, &ad, &m)), ct, "{}", c[0]);
        } else {
            assert_eq!(c[6], "invalid");
            assert_eq!(got, (REFUSED, vec![]), "{}", c[0]);
        }
        passed += 1;
    }
    (passed, unused)
}

#[test]
fn pub_rfc8439() {
    let t = published!("rfc8439.vec");
    assert_eq!(
        hex(cases(t)[0][4]),
        b"Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it."
    );
    assert_eq!(aead_cases(t), (2, 0));
}

#[test]
fn pub_wycheproof_chacha20_poly1305() {
    assert_eq!(
        aead_cases(published!("wycheproof-chacha20-poly1305.vec")),
        (316, 9)
    );
}

#[test]
fn pub_rfc9106() {
    let mut b = B::at(vectors(), &[]);
    let c = &cases(published!("rfc9106.vec"))[0];
    let d = [hex(c[2]), hex(c[3]), hex(c[4])].concat();
    assert_eq!(b.ok(&req(103, 0, 0, &hex(c[1]), b"", &d, 0)), hex(c[5]));
}

#[test]
fn pub_rfc5869_method() {
    let mut b = B::at(vectors(), &[]);
    let all = cases(published!("rfc5869.vec"));
    assert_eq!(all.len(), 3);
    for c in all {
        let want = hex(c[5]);
        let r = req(
            105,
            0,
            0,
            &hex(c[2]),
            &hex(c[3]),
            &hex(c[4]),
            want.len() as u32,
        );
        assert_eq!(b.ok(&r), want, "{}", c[0]);
    }
}

#[test]
fn pub_acvp_hkdf_sha3_512() {
    let mut b = B::at(vectors(), &[]);
    let all = cases(published!("hkdf-sha3-512.vec"));
    assert_eq!(all.len(), 50);
    for c in all {
        let want = hex(c[4]);
        let r = req(
            102,
            0,
            0,
            &hex(c[1]),
            &hex(c[2]),
            &hex(c[3]),
            want.len() as u32,
        );
        assert_eq!(b.ok(&r), want, "{}", c[0]);
    }
}

#[test]
fn pub_nist_hmac_sha3_512() {
    let mut b = B::at(vectors(), &[]);
    let all = cases(published!("hmac-sha3-512.vec"));
    assert_eq!(all.len(), 4);
    for c in all {
        let want = hex(c[3]);
        let got = b.ok(&req(106, 0, 0, &hex(c[1]), b"", &hex(c[2]), 0));
        assert_eq!(got[..want.len()], want, "{}", c[0]);
    }
}

#[test]
fn pub_acvp_shake256() {
    let mut b = B::at(vectors(), &[]);
    let all = cases(published!("shake256.vec"));
    assert_eq!(all.len(), 210);
    for c in all {
        let want = hex(c[2]);
        let r = req(107, 0, 0, b"", b"", &hex(c[1]), want.len() as u32);
        assert_eq!(b.ok(&r), want, "{}", c[0]);
    }
}

/// The pinned broker refuses every test operation.
#[test]
fn pub_broker_has_no_test_operations() {
    for op in 100..=107 {
        ends(&mut B::new(), &req(op, 0, 0, b"", b"", b"", 0));
    }
}

/// No Segl tool uses FrodoKEM yet, so this calls Botan directly.
#[test]
fn pub_frodokem_known_answer() {
    let t = published!("frodokem-1344-shake.txt");
    let f = |n: &str| {
        unhex(
            t.lines()
                .filter_map(|l| l.split_once(" = "))
                .find(|(k, _)| *k == n)
                .unwrap()
                .1,
        )
    };
    let der =
        |tag: u8, b: &[u8]| [&[tag, 0x82, (b.len() >> 8) as u8, b.len() as u8][..], b].concat();
    // Botan's identifier 1.3.6.1.4.1.25258.1.14.3.
    let alg = [
        0x30, 0x0d, 0x06, 0x0b, 0x2b, 0x06, 0x01, 0x04, 0x01, 0x81, 0xc5, 0x2a, 0x01, 0x0e, 0x03,
    ];
    let body = [&[2, 1, 0][..], &alg, &der(4, &f("sk"))].concat();
    let key = botan::Privkey::load_der(&der(0x30, &body)).unwrap();
    assert_eq!(key.pubkey().unwrap().raw_bytes().unwrap(), f("pk"));
    let d = botan::KeyDecapsulation::new(&key, "Raw").unwrap();
    assert_eq!(d.decrypt_shared_key(&f("ct"), &[], 32).unwrap(), f("ss"));
}
