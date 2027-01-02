//! Test signing with published keys (section 14.8). Never use this for real keys.
#![forbid(unsafe_code)]

use botan::{Privkey, RandomNumberGenerator};
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

#[path = "../../pair_format.rs"]
pub mod format;
use format::*;

type R<T> = Result<T, String>;
fn text<E: std::fmt::Display>(e: E) -> String {
    e.to_string()
}

pub fn keys_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../tests/keys")
}

pub fn listed() -> R<Vec<TestKey>> {
    parse_test_keys(include_str!("../../../tests/keys/test-keys.toml"))
        .ok_or("bad test key list".into())
}

fn record(kind: &str, id: &Id, next: u32) -> String {
    let body = format!("segl-xmss-{kind}-2\nkey = {}\nnext = {next}\n", upper(id));
    let sum = upper(&sha3_512(&[body.as_bytes()]));
    format!("{body}check = {sum}\n")
}

fn read_small(p: &Path, max: u64) -> R<Vec<u8>> {
    let m = fs::symlink_metadata(p).map_err(|_| format!("{} is missing", p.display()))?;
    if !m.is_file() {
        return Err(format!("{} is not a regular file", p.display()));
    }
    let mut b = Vec::new();
    File::open(p)
        .and_then(|f| f.take(max + 1).read_to_end(&mut b))
        .map_err(text)?;
    if b.len() as u64 > max {
        return Err(format!("{} is too large", p.display()));
    }
    Ok(b)
}

fn read_record(p: &Path, kind: &str, id: &Id) -> R<u32> {
    let b = read_small(p, 1024)?;
    let bad = || format!("{} is damaged", p.display());
    let s = std::str::from_utf8(&b).map_err(|_| bad())?;
    let n: u32 = s
        .lines()
        .nth(2)
        .and_then(|l| l.strip_prefix("next = "))
        .and_then(|n| n.parse().ok())
        .ok_or_else(bad)?;
    if n > XMSS_LIMIT || s != record(kind, id, n) {
        return Err(bad());
    }
    Ok(n)
}

/// Replaces a record, flushes it and its folder, and reads it back (`K20`).
fn store(dir: &Path, p: &Path, kind: &str, id: &Id, next: u32) -> R<()> {
    let tmp = p.with_extension("new");
    let _ = fs::remove_file(&tmp);
    let mut f = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&tmp)
        .map_err(text)?;
    f.write_all(record(kind, id, next).as_bytes())
        .map_err(text)?;
    f.sync_all().map_err(text)?;
    drop(f);
    fs::rename(&tmp, p).map_err(text)?;
    File::open(dir).and_then(|d| d.sync_all()).map_err(text)?;
    if read_record(p, kind, id)? != next {
        return Err("the stored state does not match".into());
    }
    Ok(())
}

fn lock(dir: &Path, name: &str, create: bool) -> R<File> {
    let p = dir.join(format!("{name}.lock"));
    let f = OpenOptions::new()
        .write(true)
        .create(create)
        .truncate(false)
        .mode(0o600)
        .open(&p)
        .map_err(|_| format!("XMSS state is missing: {}", p.display()))?;
    f.try_lock()
        .map_err(|_| "XMSS state is in use by another signer".to_string())?;
    Ok(f)
}

/// The locked XMSS state of one key.
pub struct State {
    dir: PathBuf,
    state: PathBuf,
    witness: PathBuf,
    id: Id,
    next: std::cell::Cell<u32>,
    _lock: File,
}

impl State {
    /// Creates the state once. Any leftover of an earlier state refuses this.
    pub fn create(dir: &Path, name: &str, id: &Id, first: u32) -> R<()> {
        if first > XMSS_LIMIT {
            return Err("bad first number".into());
        }
        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(dir)
            .map_err(text)?;
        let _l = lock(dir, name, true)?;
        let (s, w) = (
            dir.join(format!("{name}.state")),
            dir.join(format!("{name}.witness")),
        );
        if [&s, &w].iter().any(|p| fs::symlink_metadata(p).is_ok()) {
            return Err("XMSS state already exists".into());
        }
        store(dir, &s, "state", id, first)?;
        store(dir, &w, "witness", id, first)
    }

    /// `floor` is the lowest number that can still be unused.
    pub fn open(dir: &Path, name: &str, id: &Id, floor: u32) -> R<State> {
        let l = lock(dir, name, false)?;
        let (state, witness) = (
            dir.join(format!("{name}.state")),
            dir.join(format!("{name}.witness")),
        );
        let next = read_record(&state, "state", id)?;
        let seen = read_record(&witness, "witness", id)?;
        if next < seen.max(floor) {
            return Err(format!(
                "XMSS state {next} is older than expected ({})",
                seen.max(floor)
            ));
        }
        Ok(State {
            dir: dir.into(),
            state,
            witness,
            id: *id,
            next: next.into(),
            _lock: l,
        })
    }

    pub fn next(&self) -> u32 {
        self.next.get()
    }

    /// Stores the next number before `make` runs, and releases only a signature with the reserved number.
    pub fn sign(&self, make: impl FnOnce(u32) -> R<Vec<u8>>) -> R<Vec<u8>> {
        let n = self.next.get();
        if n >= XMSS_LIMIT {
            return Err("this XMSS key has no numbers left".into());
        }
        self.next.set(XMSS_LIMIT);
        store(&self.dir, &self.state, "state", &self.id, n + 1)?;
        store(&self.dir, &self.witness, "witness", &self.id, n + 1)?;
        self.next.set(n + 1);
        let sig = make(n)?;
        if sig.len() != XMSS_SIG || sig[..4] != n.to_be_bytes() {
            return Err("the XMSS signature has an unexpected number".into());
        }
        Ok(sig)
    }
}

/// Botan's raw XMSS private key: public key, number, two seeds, derivation method.
pub const XMSS_SECRET: usize = 137;

const PKCS8: [u8; 25] = [
    0x30, 0x81, 0x9f, 0x02, 0x01, 0x00, 0x30, 0x0b, 0x06, 0x09, 0x04, 0x00, 0x7f, 0x00, 0x0f, 0x01,
    0x01, 0x0d, 0x00, 0x04, 0x81, 0x8c, 0x04, 0x81, 0x89,
];

fn xmss_load(raw: &[u8], n: u32) -> R<Privkey> {
    if raw.len() != XMSS_SECRET {
        return Err("bad XMSS secret key".into());
    }
    let mut k = raw.to_vec();
    k[68..72].copy_from_slice(&n.to_be_bytes());

    Privkey::load_der(&[&PKCS8[..], &k].concat()).map_err(text)
}

pub fn xmss_generate() -> R<Vec<u8>> {
    let mut rng = RandomNumberGenerator::new_system().map_err(text)?;
    let k = Privkey::create("XMSS", "XMSS-SHAKE256_16_256", &mut rng).map_err(text)?;
    let d = k.der_encode().map_err(text)?;
    match d.strip_prefix(&PKCS8[..]) {
        Some(raw) if raw.len() == XMSS_SECRET => Ok(raw.to_vec()),
        _ => Err("unexpected XMSS key encoding".into()),
    }
}

pub fn xmss_sign(raw: &[u8], n: u32, msg: &[u8]) -> R<Vec<u8>> {
    let k = xmss_load(raw, n)?;
    let mut rng = RandomNumberGenerator::new_system().map_err(text)?;
    k.sign(msg, "", &mut rng).map_err(text)
}

/// A private temporary GnuPG home, removed afterwards.
pub struct Gpg(PathBuf);

impl Gpg {
    pub fn new(secret: &[u8]) -> R<Gpg> {
        let r = RandomNumberGenerator::new_system()
            .and_then(|mut g| g.read(8))
            .map_err(text)?;
        let dir = std::env::temp_dir().join(format!("segl-signer-{}", upper(&r)));
        fs::DirBuilder::new()
            .mode(0o700)
            .create(&dir)
            .map_err(text)?;
        let g = Gpg(dir);
        g.run(&["--import"], secret)?;
        Ok(g)
    }
    pub fn run(&self, args: &[&str], input: &[u8]) -> R<Vec<u8>> {
        let mut c = Command::new("gpg")
            .env("GNUPGHOME", &self.0)
            .env_remove("GPG_AGENT_INFO")
            .args(["--homedir"])
            .arg(&self.0)
            .args([
                "--batch",
                "--no-tty",
                "--no-options",
                "--pinentry-mode",
                "loopback",
                "--passphrase",
                "",
            ])
            .args(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|e| format!("cannot start gpg: {e}"))?;
        let mut i = c.stdin.take().ok_or("no pipe")?;
        let data = input.to_vec();
        let t = std::thread::spawn(move || i.write_all(&data));
        let o = c.wait_with_output().map_err(text)?;
        let _ = t.join();
        if !o.status.success() {
            return Err(format!(
                "gpg failed: {}",
                String::from_utf8_lossy(&o.stderr)
            ));
        }
        Ok(o.stdout)
    }
    pub fn sign(&self, msg: &[u8]) -> R<Vec<u8>> {
        self.run(
            &["--digest-algo", "SHA512", "--output", "-", "--detach-sign"],
            msg,
        )
    }
}

impl Drop for Gpg {
    fn drop(&mut self) {
        let _ = Command::new("gpgconf")
            .env("GNUPGHOME", &self.0)
            .arg("--homedir")
            .arg(&self.0)
            .args(["--kill", "all"])
            .output();
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// A listed test key with its secrets.
pub struct Signer {
    pub key: TestKey,
    pub pair: Pair,
    pgp: Vec<u8>,
    xmss: Vec<u8>,
}

impl Signer {
    pub fn find(key_id: &str) -> R<Signer> {
        let key = listed()?
            .into_iter()
            .find(|k| k.key_id == key_id)
            .ok_or("not a listed test key")?;
        let d = keys_dir();
        let pair = Pair::from_file(&read_small(&d.join(&key.public), PAIR_FILE as u64)?)
            .ok_or("bad key file")?;
        let pgp = read_small(&d.join(&key.secret), 65536)?;
        let xmss = read_small(&d.join(&key.xmss_secret), XMSS_SECRET as u64)?;
        if upper(&pair.id) != key.key_id || xmss.get(..XMSS_KEY) != Some(&pair.xmss[..]) {
            return Err("the key files do not match the test key list".into());
        }
        Ok(Signer {
            key,
            pair,
            pgp,
            xmss,
        })
    }

    pub fn sign(&self, dir: &Path, floor: u32, ecdsa: &[u8], xmss: &[u8]) -> R<Entry> {
        let state = State::open(
            dir,
            &self.key.id,
            &self.pair.id,
            floor.max(self.key.first_number),
        )?;
        if state.next() >= XMSS_LIMIT {
            return Err("this XMSS key has no numbers left".into());
        }
        let pgp = Gpg::new(&self.pgp)?.sign(ecdsa)?;
        if pgp.len() > MAX_PGP_SIG {
            return Err("the OpenPGP signature is too long".into());
        }
        let xmss = state.sign(|n| xmss_sign(&self.xmss, n, xmss))?;
        Ok(Entry {
            id: self.pair.id,
            pgp,
            xmss,
        })
    }
}
