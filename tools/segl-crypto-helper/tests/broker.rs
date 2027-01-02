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
    Path::new(env!("CARGO_BIN_EXE_segl-crypto-vectors"))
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

/// Opens sealed data with other libraries, following `K32` and `K33`.
fn outside(k: &[u8], d: &[u8], c: &[u8]) -> Vec<u8> {
    use chacha20poly1305::aead::{Aead, Payload};
    use chacha20poly1305::KeyInit;
    let info = [b"segl-crypto-1 message\0", &d[..72], c].concat();
    let m = hkdf(&k[..32], &d[40..72], &info, 32);
    let ad = [&d[..72], c].concat();
    chacha20poly1305::ChaCha20Poly1305::new_from_slice(&m)
        .unwrap()
        .decrypt(
            &[0u8; 12].into(),
            Payload {
                msg: &d[72..],
                aad: &ad,
            },
        )
        .unwrap()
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
    assert_eq!(&d[..12], b"SEGLCRY1\x02\x01\0\0");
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
    assert_eq!(d.len(), 72 + 9 + 16);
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
    let big = vec![0xa5u8; 1_048_488];
    let f = b.seal(&k, 2, &big, b"c");
    assert_eq!(f.len(), 1 << 20);
    assert_eq!(b.open(&k, 2, &f, b"c"), (0, big));
    // CR-11.
    let fake = [b"FAKE-NOT-ENCRYPTED".to_vec(), vec![0; 100]].concat();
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
    bad.push(req(4, 1, 2, &k, b"c", &vec![0; 1_048_489], 0));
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

#[test]
fn j77_data_limit() {
    let mut b = B::new();
    let k = b.key();
    let big = vec![1u8; 1_048_488];
    let r = req(4, 1, 2, &k, b"c", &big, 0);
    let mut n = 0;
    while b.raw(&r).0 != LIMIT {
        n += 1;
        assert!(n < 300);
    }
    assert!(n > 100);
}
