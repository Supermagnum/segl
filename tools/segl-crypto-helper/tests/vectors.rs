//! The helper process checks independent test vectors (`K4`).
use std::io::Write;
use std::process::{Command, Stdio};

#[path = "../../helper_protocol.rs"]
mod protocol;
use protocol::*;

const XMSS: &str = include_str!("../../segl-crypto-trial/tests/vectors/xmss-shake256-16-256.txt");
const ECDSA: &str = include_str!("../../segl-crypto-trial/tests/vectors/ecdsa-brainpoolP512r1.txt");

fn unhex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}
fn field(name: &str) -> Vec<u8> {
    unhex(
        XMSS.lines()
            .filter_map(|l| l.split_once(" = "))
            .find(|(k, _)| *k == name)
            .unwrap()
            .1,
    )
}

fn ask_raw(req: &[u8]) -> (Option<i32>, Vec<u8>) {
    let mut c = Command::new(env!("CARGO_BIN_EXE_segl-crypto-helper"))
        .env_clear()
        .env("BOTAN_THREAD_POOL_SIZE", "none")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let _ = c.stdin.take().unwrap().write_all(req);
    let o = c.wait_with_output().unwrap();
    (o.status.code(), o.stdout)
}
fn ask(op: u8, key: &[u8], msg: &[u8], sig: &[u8]) -> bool {
    let (code, out) = ask_raw(&request(op, key, msg, sig).unwrap());
    assert_eq!(code, Some(0));
    assert_eq!(&out[..READY.len()], READY);
    answer(&out[READY.len()..]).expect("malformed answer")
}

#[test]
fn xmss_reference_vector() {
    let (pk, msg, sig) = (field("pk"), field("msg"), field("sig"));
    assert!(ask(OP_XMSS, &pk, &msg, &sig));
    assert!(!ask(OP_XMSS, &pk, b"other", &sig));
    let mut bad = sig.clone();
    bad[100] ^= 1;
    assert!(!ask(OP_XMSS, &pk, &msg, &bad));
    let mut other_set = pk.clone();
    other_set[3] = 0x10;
    assert!(!ask(OP_XMSS, &other_set, &msg, &sig));
    let mut far = sig.clone();
    far[1] = 1;
    assert!(!ask(OP_XMSS, &pk, &msg, &far));
}

#[test]
fn ecdsa_wycheproof_vectors() {
    let lines: Vec<&str> = ECDSA.lines().filter(|l| !l.starts_with('#')).collect();
    let chunks: Vec<Vec<&str>> = (0..16)
        .map(|i| lines.iter().skip(i).step_by(16).copied().collect())
        .collect();
    let done: usize = std::thread::scope(|s| {
        let hs: Vec<_> = chunks
            .iter()
            .map(|c| {
                s.spawn(move || {
                    let mut n = 0;
                    for l in c {
                        let f: Vec<&str> = l.split(' ').collect();
                        let sig = unhex(f[4]);
                        if sig.len() != 128 {
                            // The message format has a fixed length for this field.
                            assert_eq!(f[1], "invalid");
                            assert!(request(OP_ECDSA, &unhex(f[2]), &unhex(f[3]), &sig).is_none());
                            continue;
                        }
                        assert_eq!(
                            ask(OP_ECDSA, &unhex(f[2]), &unhex(f[3]), &sig),
                            f[1] == "valid",
                            "vector {}",
                            f[0]
                        );
                        n += 1;
                    }
                    n
                })
            })
            .collect();
        hs.into_iter().map(|h| h.join().unwrap()).sum()
    });
    assert_eq!((done, lines.len() - done), (319, 18));
}

#[test]
fn malformed_requests_get_no_answer() {
    let good = request(OP_XMSS, &field("pk"), b"m", &field("sig")).unwrap();
    let mut magic = good.clone();
    magic[0] ^= 1;
    let mut op = good.clone();
    op[8] = 9;
    let mut huge = good.clone();
    huge[9..13].copy_from_slice(&u32::MAX.to_le_bytes());
    let mut extra = good.clone();
    extra.push(0);
    for bad in [
        magic,
        op,
        huge,
        extra,
        good[..good.len() - 1].to_vec(),
        vec![],
    ] {
        let (code, out) = ask_raw(&bad);
        assert_ne!(code, Some(0));
        assert_eq!(out, READY);
    }
    assert!(request(
        OP_XMSS,
        &field("pk"),
        &vec![0; MAX_MESSAGE + 1],
        &field("sig")
    )
    .is_none());
}
