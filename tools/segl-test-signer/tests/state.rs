//! XMSS state of the test signer (`K20`, `K21`, `J35` to `J37`).
use segl_test_signer::format::*;
use segl_test_signer::*;
use std::fs;
use std::path::PathBuf;
use std::process::Command;
use std::sync::atomic::{AtomicUsize, Ordering};

struct Dir(PathBuf);
impl Dir {
    fn new() -> Dir {
        static N: AtomicUsize = AtomicUsize::new(0);
        let d = std::env::temp_dir().join(format!(
            "segl-state-{}-{}",
            std::process::id(),
            N.fetch_add(1, Ordering::SeqCst)
        ));
        let _ = fs::remove_dir_all(&d);
        Dir(d)
    }
    fn file(&self, ext: &str) -> PathBuf {
        self.0.join(format!("k.{ext}"))
    }
    fn open(&self, floor: u32) -> Result<State, String> {
        State::open(&self.0, "k", &[7; 64], floor)
    }
}
impl Drop for Dir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}
fn made(first: u32) -> Dir {
    let d = Dir::new();
    State::create(&d.0, "k", &[7; 64], first).unwrap();
    d
}
/// A stand-in for the slow signature. Only the number matters here.
fn fake(n: u32) -> Result<Vec<u8>, String> {
    Ok([&n.to_be_bytes()[..], &[0; XMSS_SIG - 4]].concat())
}
fn number(s: &[u8]) -> u32 {
    u32::from_be_bytes(s[..4].try_into().unwrap())
}

#[test]
fn numbers_only_go_up() {
    let d = made(5);
    assert!(State::create(&d.0, "k", &[7; 64], 5).is_err());
    assert_eq!(number(&d.open(5).unwrap().sign(fake).unwrap()), 5);
    assert_eq!(number(&d.open(5).unwrap().sign(fake).unwrap()), 6);
}

#[test]
fn two_signers_at_once() {
    let d = made(0);
    let first = d.open(0).unwrap();
    assert!(d.open(0).err().unwrap().contains("in use"));
    let got = first.sign(|n| {
        assert!(d.open(0).is_err());
        fake(n)
    });
    assert_eq!(number(&got.unwrap()), 0);
    drop(first);
    assert_eq!(number(&d.open(0).unwrap().sign(fake).unwrap()), 1);
}

#[test]
fn stop_between_saving_and_release() {
    let d = made(0);
    let s = d.open(0).unwrap();
    let r = s.sign(|n| {
        // The next number is on disk before the signature exists.
        assert!(fs::read_to_string(d.file("state"))
            .unwrap()
            .contains(&format!("next = {}\n", n + 1)));
        Err("stopped".into())
    });
    assert!(r.is_err());
    drop(s);
    assert_eq!(number(&d.open(0).unwrap().sign(fake).unwrap()), 1);
}

#[test]
fn wrong_number_from_the_library_is_not_released() {
    let d = made(0);
    assert!(d.open(0).unwrap().sign(|n| fake(n + 1)).is_err());
}

#[test]
fn missing_state() {
    let d = Dir::new();
    assert!(d.open(0).is_err());
    for ext in ["state", "witness"] {
        let d = made(0);
        fs::remove_file(d.file(ext)).unwrap();
        assert!(d.open(0).is_err());
        assert!(State::create(&d.0, "k", &[7; 64], 0).is_err());
    }
}

#[test]
fn damaged_state() {
    for ext in ["state", "witness"] {
        let d = made(3);
        let good = fs::read(d.file(ext)).unwrap();
        for i in 0..good.len() {
            let mut bad = good.clone();
            bad[i] ^= 1;
            fs::write(d.file(ext), bad).unwrap();
            assert!(d.open(0).is_err(), "{ext} byte {i}");
        }
        for bad in [
            &good[..0],
            &good[..good.len() - 1],
            &[&good[..], b"\n"].concat(),
        ] {
            fs::write(d.file(ext), bad).unwrap();
            assert!(d.open(0).is_err());
        }
        fs::write(d.file(ext), &good).unwrap();
        assert!(State::open(&d.0, "k", &[8; 64], 0).is_err());
    }
}

#[test]
fn older_state_than_expected() {
    let d = made(3);
    assert!(d.open(4).err().unwrap().contains("older"));
    let old = fs::read(d.file("state")).unwrap();
    d.open(3).unwrap().sign(fake).unwrap();
    fs::write(d.file("state"), old).unwrap();
    assert!(d.open(3).err().unwrap().contains("older"));
}

#[test]
fn exhausted_key() {
    let d = made(XMSS_LIMIT - 1);
    assert_eq!(
        number(&d.open(0).unwrap().sign(fake).unwrap()),
        XMSS_LIMIT - 1
    );
    let e = d.open(0).unwrap().sign(|_| panic!("signed")).unwrap_err();
    assert!(e.contains("no numbers left"));
}

fn cli(args: &[&str]) -> (i32, String) {
    let o = Command::new(env!("CARGO_BIN_EXE_segl-test-signer"))
        .args(args)
        .output()
        .unwrap();
    assert!(String::from_utf8_lossy(&o.stderr).contains("TEST BUILD - NOT FOR RELEASE"));
    (
        o.status.code().unwrap(),
        String::from_utf8_lossy(&o.stderr).into(),
    )
}

#[test]
fn program_signs_once_and_refuses_the_rest() {
    let d = Dir::new();
    let s = d.0.to_str().unwrap();
    let key = listed().unwrap().remove(0);
    let id = key.key_id.as_str();
    let sign = ["sign", id, "container", "0", "--state", s];
    assert_eq!(cli(&sign).0, 3, "missing state");
    assert_eq!(cli(&["init", &"A".repeat(128), "--state", s]).0, 3);
    assert_eq!(cli(&["init", id, "--state", s]).0, 0);
    assert_eq!(cli(&["init", id, "--state", s]).0, 3);
    assert_eq!(
        cli(&["sign", &"A".repeat(128), "container", "0", "--state", s]).0,
        3
    );
    assert_eq!(cli(&["sign", id, "other", "0", "--state", s]).0, 2);

    let pair = Pair::from_file(&fs::read(keys_dir().join(&key.public)).unwrap()).unwrap();
    let held = State::open(&d.0, &key.id, &pair.id, key.first_number).unwrap();
    let (code, err) = cli(&sign);
    assert!(code == 3 && err.contains("in use"), "{err}");
    drop(held);

    let o = Command::new(env!("CARGO_BIN_EXE_segl-test-signer"))
        .args(sign)
        .output()
        .unwrap();
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    let e = Entry::from_file(&o.stdout).unwrap();
    assert_eq!((e.id, e.number()), (pair.id, key.first_number));
    assert_eq!(
        State::open(&d.0, &key.id, &pair.id, 0).unwrap().next(),
        key.first_number + 1
    );
}
