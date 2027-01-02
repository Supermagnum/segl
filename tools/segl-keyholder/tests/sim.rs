//! Tests for the simulated key holder. Only published test keys are used.

use segl_keyholder::loss::{Action, Disk, DiskKind, DiskState, Policy};
use segl_keyholder::sim::*;
use std::io::{Read, Write};
use std::os::unix::fs::DirBuilderExt;
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::process::{Command, Output, Stdio};
use std::sync::{Arc, Mutex};
use std::thread;

const SECRET: [u8; 64] = *b"0123456789\nabcdefghij0123456789abcdef0123456789abcdef0123456789a";

fn message() -> Vec<u8> {
    encrypt(TEST_PUBLIC, &SECRET).unwrap()
}

fn load(sim: &Simulator) {
    let mut c = sim.connect(&sim.loader).unwrap();
    assert_eq!(c.load(TEST_PASSWORD, TEST_SECRET), Ok(State::Loaded));
}

fn loaded() -> Simulator {
    let sim = Simulator::paired();
    load(&sim);
    sim
}

fn host(sim: &Simulator) -> Client {
    sim.connect(&sim.host).unwrap()
}

fn assert_refused(sim: &Simulator) {
    assert_eq!(
        host(sim).decrypt(&message()).map(|_| ()),
        Err(Error::Refused)
    );
}

#[test]
fn states_start_empty_and_pair_once() {
    let mut h = KeyHolder::new();
    assert_eq!(h.state(), State::Empty);
    let (a, b) = (Identity::generate(), Identity::generate());
    h.pair(&a.public, &b.public, TEST_FINGERPRINT).unwrap();
    assert_eq!(h.state(), State::Paired);
    assert!(h.pair(&a.public, &b.public, TEST_FINGERPRINT).is_err());
}

#[test]
fn load_remove_loader_and_decrypt() {
    let sim = Simulator::paired();
    assert_eq!(host(&sim).status(), Ok(State::Paired));
    assert_refused(&sim);
    load(&sim); // the loader connection is dropped here
    let mut c = host(&sim);
    assert_eq!(c.status(), Ok(State::Loaded));
    assert_eq!(&c.decrypt(&message()).unwrap()[..], &SECRET[..]);
}

#[test]
fn erasing_events_remove_the_key() {
    let sim = loaded();
    sim.event(Event::PowerLoss);
    assert!(sim.connect(&sim.host).is_err());
    assert!(!sim.holds_key());
    sim.event(Event::PowerOn);
    assert_eq!(host(&sim).status(), Ok(State::Paired));
    assert_refused(&sim);
    load(&sim);

    let mut open = host(&sim);
    sim.event(Event::Reset);
    assert!(!sim.holds_key());
    assert!(open.decrypt(&message()).is_err());
    assert_refused(&sim);
    load(&sim);

    assert_eq!(host(&sim).lock(), Ok(State::Erased));
    assert!(!sim.holds_key());
    assert_refused(&sim);
    load(&sim);

    sim.event(Event::Alarm);
    assert!(!sim.holds_key());
    assert_eq!(host(&sim).status(), Ok(State::Erased));
    assert_refused(&sim);
    let mut c = sim.connect(&sim.loader).unwrap();
    assert_eq!(c.load(TEST_PASSWORD, TEST_SECRET), Err(Error::Refused));
    drop(c);
    sim.event(Event::Reset);
    assert_refused(&sim);
    load(&sim);
    assert!(host(&sim).decrypt(&message()).is_ok());
}

#[test]
fn bad_loads_are_refused() {
    let sim = Simulator::paired();
    let mut c = sim.connect(&sim.loader).unwrap();
    assert_eq!(c.load(TEST_PASSWORD, OTHER_SECRET), Err(Error::Refused));
    assert_eq!(c.load(b"wrong", TEST_SECRET), Err(Error::Refused));
    assert_eq!(c.load(TEST_PASSWORD, TEST_PUBLIC), Err(Error::Refused));
    assert_eq!(c.load(TEST_PASSWORD, b"junk"), Err(Error::Refused));
    assert_eq!(
        c.raw(&[CMD_LOAD, 200, 0, 1]).unwrap().to_vec(),
        vec![REFUSED]
    );
    assert!(!sim.holds_key());
}

#[test]
fn roles_are_enforced() {
    let sim = Simulator::paired();
    assert_eq!(
        host(&sim).load(TEST_PASSWORD, TEST_SECRET),
        Err(Error::Refused)
    );
    load(&sim);
    let mut c = sim.connect(&sim.loader).unwrap();
    assert_eq!(c.decrypt(&message()).map(|_| ()), Err(Error::Refused));
    assert_eq!(c.load(TEST_PASSWORD, TEST_SECRET), Err(Error::Refused));
}

#[test]
fn unpaired_peers_are_refused() {
    let sim = loaded();
    assert!(sim.connect(&Identity::generate()).is_err());
    let other = Identity::generate();
    assert!(Client::connect(sim.socket(), &sim.host, &other.public).is_err());
}

#[test]
fn bad_messages_are_refused() {
    let sim = loaded();
    let mut c = host(&sim);
    let good = message();
    for at in [good.len() / 4, good.len() - 40, good.len() - 5] {
        let mut bad = good.clone();
        bad[at] ^= 1;
        assert_eq!(
            c.decrypt(&bad).map(|_| ()),
            Err(Error::Refused),
            "byte {at}"
        );
    }
    for bad in [
        good[..good.len() - 3].to_vec(),
        encrypt(OTHER_PUBLIC, &SECRET).unwrap(),
        encrypt(TEST_PUBLIC, &[7; 63]).unwrap(),
        encrypt(TEST_PUBLIC, &[7; 5000]).unwrap(),
        b"\xcb\x46b\x00\x00\x00\x00\x00"
            .iter()
            .chain(SECRET.iter())
            .copied()
            .collect(),
        vec![],
    ] {
        assert_eq!(c.decrypt(&bad).map(|_| ()), Err(Error::Refused));
    }
    assert!(c.decrypt(&good).is_ok());
}

/// A relay between client and key holder that records and can alter frames.
struct Relay {
    seen: Arc<Mutex<Vec<Vec<u8>>>>,
    to_holder: UnixStream,
    mode: Arc<Mutex<u8>>,
}

fn relay(sim: &Simulator) -> (UnixStream, Relay) {
    let (client, mut near) = UnixStream::pair().unwrap();
    let mut far = sim.socket();
    let seen = Arc::new(Mutex::new(Vec::new()));
    let mode = Arc::new(Mutex::new(0u8));
    let (mut near2, mut far2) = (near.try_clone().unwrap(), far.try_clone().unwrap());
    thread::spawn(move || {
        let _ = std::io::copy(&mut far2, &mut near2);
        let _ = near2.shutdown(std::net::Shutdown::Both);
    });
    let r = Relay {
        seen: seen.clone(),
        to_holder: far.try_clone().unwrap(),
        mode: mode.clone(),
    };
    thread::spawn(move || {
        while let Ok(mut f) = read_frame(&mut near) {
            seen.lock().unwrap().push(f.clone());
            match *mode.lock().unwrap() {
                1 => f[0] ^= 1,
                2 => {
                    let _ = far.write_all(&(f.len() as u32).to_le_bytes());
                    let _ = far.write_all(&f[..f.len() / 2]);
                    let _ = far.shutdown(std::net::Shutdown::Both);
                    return;
                }
                _ => {}
            }
            if write_frame(&mut far, &f).is_err() {
                return;
            }
        }
        let _ = far.shutdown(std::net::Shutdown::Both);
    });
    (client, r)
}

fn contains(hay: &[u8], needle: &[u8]) -> bool {
    hay.windows(needle.len()).any(|w| w == needle)
}

#[test]
fn wire_hides_password_and_refuses_changed_repeated_and_cut_frames() {
    let sim = Simulator::paired();
    let (s, r) = relay(&sim);
    let mut c = Client::connect(s, &sim.loader, &sim.holder_public).unwrap();
    c.load(TEST_PASSWORD, TEST_SECRET).unwrap();
    let wire = r.seen.lock().unwrap().concat();
    assert!(!contains(&wire, TEST_PASSWORD));
    assert!(!contains(&wire, b"PRIVATE KEY"));

    // A repeated frame on the same connection.
    let old = r.seen.lock().unwrap().last().unwrap().clone();
    write_frame(&mut &r.to_holder, &old).unwrap();
    assert!(c.status().is_err());

    // An old handshake on a new connection.
    let mut s = sim.socket();
    let frames = r.seen.lock().unwrap().clone();
    write_frame(&mut s, &frames[0]).unwrap();
    read_frame(&mut s).unwrap();
    let _ = write_frame(&mut s, &frames[1]);
    let mut rest = Vec::new();
    let _ = s.read_to_end(&mut rest);
    assert!(rest.is_empty());

    for mode in [1, 2] {
        let (s, r) = relay(&sim);
        let mut c = Client::connect(s, &sim.host, &sim.holder_public).unwrap();
        *r.mode.lock().unwrap() = mode;
        assert_eq!(c.decrypt(&message()).map(|_| ()), Err(Error::Closed));
    }

    let mut s = sim.socket();
    s.write_all(&u32::MAX.to_le_bytes()).unwrap();
    assert!(read_frame(&mut s).is_err());
}

#[test]
fn no_command_returns_the_key() {
    let sim = loaded();
    for cmd in 0..=255u8 {
        if cmd == CMD_LOCK {
            continue;
        }
        let mut c = host(&sim);
        match c.raw(&[cmd]) {
            Ok(reply) => assert!(reply.len() <= 2, "command {cmd}"),
            Err(e) => assert_eq!(e, Error::Closed),
        }
    }
    assert_eq!(
        host(&sim).raw(&[CMD_STATUS, 0]).unwrap().to_vec(),
        vec![REFUSED]
    );
    assert_eq!(host(&sim).lock(), Ok(State::Erased));
}

struct Temp(PathBuf);

impl Temp {
    fn new(name: &str) -> Temp {
        let p = std::env::temp_dir().join(format!("segl-kh-{name}-{}", std::process::id()));
        std::fs::DirBuilder::new().mode(0o700).create(&p).unwrap();
        Temp(p)
    }
}

impl Drop for Temp {
    fn drop(&mut self) {
        let _ = Command::new("gpgconf")
            .arg("--homedir")
            .arg(&self.0)
            .args(["--kill", "all"])
            .output();
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn run(cmd: &mut Command, input: &[u8]) -> Output {
    let mut child = cmd
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let _ = child.stdin.take().unwrap().write_all(input);
    child.wait_with_output().unwrap()
}

fn installed(tool: &str) -> bool {
    let ok = Command::new(tool).arg("--version").output().is_ok();
    if !ok {
        eprintln!("NOT RUN: {tool} is not installed");
    }
    ok
}

#[test]
fn gnupg_interoperates() {
    if !installed("gpg") {
        return;
    }
    let t = Temp::new("gpg");
    let gpg = |args: &[&str], input: &[u8]| {
        let mut c = Command::new("gpg");
        c.env_remove("GNUPGHOME").arg("--homedir").arg(&t.0);
        c.args([
            "--batch",
            "--no-tty",
            "--pinentry-mode",
            "loopback",
            "--passphrase",
        ]);
        c.arg(std::str::from_utf8(TEST_PASSWORD).unwrap())
            .args(args);
        let o = run(&mut c, input);
        assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
        o.stdout
    };
    gpg(&["--import"], TEST_SECRET);
    let sim = loaded();
    let mut c = host(&sim);
    let enc = [
        "--trust-model",
        "always",
        "-r",
        TEST_FINGERPRINT,
        "--encrypt",
    ];
    for extra in [None, Some("--armor"), Some("--compress-algo=none")] {
        let mut args: Vec<&str> = extra.into_iter().collect();
        args.extend(enc);
        let m = gpg(&args, &SECRET);
        assert_eq!(&c.decrypt(&m).unwrap()[..], &SECRET[..], "{extra:?}");
    }
    let mut bad = gpg(&enc, &SECRET);
    let at = bad.len() - 20;
    bad[at] ^= 1;
    assert_eq!(c.decrypt(&bad).map(|_| ()), Err(Error::Refused));
    assert_eq!(gpg(&["--decrypt"], &message()), SECRET.to_vec());
}

#[test]
fn cryptsetup_on_an_image() {
    if !installed("cryptsetup") {
        return;
    }
    let t = Temp::new("luks");
    let img = t.0.join("disk.img");
    std::fs::File::create(&img)
        .unwrap()
        .set_len(32 << 20)
        .unwrap();
    let cs = |args: &[&str], key: &[u8]| {
        let mut c = Command::new("cryptsetup");
        c.args([
            "--batch-mode",
            "--disable-locks",
            "--key-file",
            "/dev/stdin",
            "--keyfile-size",
            "64",
        ]);
        run(c.args(args).arg(&img), key)
    };
    let o = cs(
        &[
            "--type",
            "luks2",
            "--cipher",
            "camellia-xts-plain64",
            "--key-size",
            "512",
            "--hash",
            "sha3-512",
            "--pbkdf",
            "argon2id",
            "--pbkdf-memory",
            "65536",
            "--pbkdf-force-iterations",
            "4",
            "luksFormat",
        ],
        &SECRET,
    );
    let err = String::from_utf8_lossy(&o.stderr);
    if !o.status.success() && err.to_lowercase().contains("permission") {
        eprintln!("NOT RUN: cryptsetup needs more rights: {err}");
        return;
    }
    assert!(o.status.success(), "{err}");
    let dump = run(Command::new("cryptsetup").arg("luksDump").arg(&img), b"");
    let dump = String::from_utf8_lossy(&dump.stdout);
    assert!(
        dump.contains("camellia-xts-plain64") && dump.contains("argon2id"),
        "{dump}"
    );
    let sim = loaded();
    let got = host(&sim).decrypt(&message()).unwrap();
    assert!(cs(&["open", "--test-passphrase"], &got[..])
        .status
        .success());
    assert!(!cs(&["open", "--test-passphrase"], &[0; 64])
        .status
        .success());
}

#[test]
fn loss_reaction() {
    let mut d = Disk::new(DiskKind::Data, None).unwrap();
    assert_eq!(d.policy(), Policy::Suspend);
    assert_eq!(d.check(false), Action::None); // closed disks are not watched
    d.unlock().unwrap();
    assert!(d.unlock().is_err());
    assert_eq!(d.check(false), Action::None);
    assert_eq!(d.check(true), Action::None);
    assert_eq!(d.check(false), Action::None);
    assert_eq!(d.check(false), Action::Suspend);
    assert_eq!(d.state(), DiskState::Suspended);
    assert_eq!(d.check(false), Action::None);
    d.resume().unwrap();
    assert_eq!(d.state(), DiskState::Open);
    d.close().unwrap();
    assert!(d.resume().is_err());

    assert!(Disk::new(DiskKind::System, Some(Policy::Suspend)).is_err());
    let mut s = Disk::new(DiskKind::System, None).unwrap();
    s.unlock().unwrap();
    assert!(s.suspend().is_err());
    s.check(false);
    assert_eq!(s.check(false), Action::Shutdown);
    assert_eq!(s.check(false), Action::None);

    let mut k = Disk::new(DiskKind::Data, Some(Policy::Keep)).unwrap();
    k.unlock().unwrap();
    for _ in 0..3 {
        assert_eq!(k.check(false), Action::None);
    }
    assert_eq!(k.state(), DiskState::Open);
}

#[test]
fn release_build_refuses_simulation() {
    let t = Temp::new("rel");
    let exe = t.0.join("build-script");
    let src = concat!(env!("CARGO_MANIFEST_DIR"), "/build.rs");
    assert!(Command::new("rustc")
        .arg(src)
        .arg("-o")
        .arg(&exe)
        .status()
        .unwrap()
        .success());
    let go = |profile: &str| {
        let mut c = Command::new(&exe);
        c.env("CARGO_FEATURE_SIMULATED", "1")
            .env("PROFILE", profile);
        // Another test's child may briefly hold the new file open.
        for _ in 0..500 {
            match c.output() {
                Err(e) if e.kind() == std::io::ErrorKind::ExecutableFileBusy => {
                    thread::sleep(std::time::Duration::from_millis(10));
                }
                r => return r.unwrap(),
            }
        }
        c.output().unwrap()
    };
    assert!(go("debug").status.success());
    let o = go("release");
    assert!(!o.status.success());
    assert!(String::from_utf8_lossy(&o.stderr).contains("test-only"));
}

#[test]
fn shutdown_is_forced_after_30_seconds() {
    let mut s = Disk::new(DiskKind::System, None).unwrap();
    s.unlock().unwrap();
    assert_eq!(s.shutdown_tick(), Action::None);
    s.check(false);
    assert_eq!(s.check(false), Action::Shutdown);
    for _ in 0..29 {
        assert_eq!(s.shutdown_tick(), Action::None);
    }
    assert_eq!(s.shutdown_tick(), Action::ForceShutdown);
    assert_eq!(s.shutdown_tick(), Action::None);
}

/// One block through the kernel's `ecb(camellia)`. Python is used because
/// this crate has no `unsafe` code for such a socket.
const KERNEL_CAMELLIA: &str = r#"
import socket, sys
key, block, op = bytes.fromhex(sys.argv[1]), bytes.fromhex(sys.argv[2]), int(sys.argv[3])
try:
    s = socket.socket(socket.AF_ALG, socket.SOCK_SEQPACKET, 0)
    s.bind(("skcipher", "ecb(camellia)"))
except OSError as e:
    print(e)
    sys.exit(77)
s.setsockopt(socket.SOL_ALG, socket.ALG_SET_KEY, key)
c, _ = s.accept()
c.sendmsg_afalg([block], op=socket.ALG_OP_DECRYPT if op else socket.ALG_OP_ENCRYPT)
print(c.recv(16).hex())
"#;

/// RFC 3713 appendix A through the Linux kernel.
#[test]
fn rfc3713_camellia_through_the_kernel() {
    if !installed("python3") {
        return;
    }
    let cases = include_str!("../../../tests/published/rfc3713.vec");
    assert_eq!(cases.lines().count(), 3);
    for l in cases.lines() {
        let f: Vec<&str> = l.split(' ').collect();
        for (op, input, want) in [("0", f[2], f[3]), ("1", f[3], f[2])] {
            let mut c = Command::new("python3");
            let o = run(c.args(["-I", "-c", KERNEL_CAMELLIA, f[1], input, op]), b"");
            let got = String::from_utf8_lossy(&o.stdout);
            if o.status.code() == Some(77) {
                eprintln!("NOT RUN: the kernel offers no ecb(camellia): {got}");
                return;
            }
            assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
            assert_eq!(got.trim(), want, "{} bits", f[0]);
        }
    }
}
