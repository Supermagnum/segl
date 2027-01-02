//! Starts `segl-crypto-helper` and `segl-test-signer` (section 14.8).

use std::collections::HashSet;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::{mpsc, Mutex, OnceLock};
use std::time::{Duration, Instant};

use crate::format::{sha3_512, Id};

#[path = "../../helper_protocol.rs"]
mod protocol;
use protocol::*;

include!(concat!(env!("OUT_DIR"), "/pinned.rs"));

const LIMIT: Duration = Duration::from_secs(10);
const MAX_PROGRAM: u64 = 256 << 20;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HelperError {
    Missing,
    Replaced,
    Start,
    NoSandbox,
    Timeout,
    Crashed,
    BadAnswer,
    BadRequest,
}

/// Where the build put the program.
pub fn built_path(name: &str) -> PathBuf {
    Path::new(BUILT_IN).join(name)
}

/// Next to this program if it is there, otherwise where it was built.
/// The digest decides whether it may run, wherever it was found.
fn locate(name: &str) -> PathBuf {
    if let Ok(exe) = std::env::current_exe() {
        let near = exe.with_file_name(name);
        if near.symlink_metadata().is_ok() {
            return near;
        }
    }
    built_path(name)
}

fn read_pinned(path: &Path, digest: &Id) -> Result<Vec<u8>, HelperError> {
    let f = std::fs::File::open(path).map_err(|_| HelperError::Missing)?;
    let mut b = Vec::new();
    f.take(MAX_PROGRAM + 1)
        .read_to_end(&mut b)
        .map_err(|_| HelperError::Missing)?;
    if b.len() as u64 > MAX_PROGRAM || sha3_512(&[&b]) != *digest {
        return Err(HelperError::Replaced);
    }
    Ok(b)
}

/// The bytes of the crypto broker, when they are those this program was built with (`J74`).
pub fn crypto_broker() -> Option<Vec<u8>> {
    read_pinned(&locate("segl-crypto-broker"), &BROKER_DIGEST).ok()
}

pub struct Helper {
    _file: Option<std::fs::File>,
    path: String,
    limit: Duration,
    sandbox: bool,
}

fn spawn(c: &mut Command) -> std::io::Result<Child> {
    let mut left = 100;
    loop {
        match c.spawn() {
            Err(e) if e.kind() == std::io::ErrorKind::ExecutableFileBusy && left > 0 => {
                left -= 1;
                std::thread::sleep(Duration::from_millis(10));
            }
            r => return r,
        }
    }
}

impl Helper {
    /// Opens the helper only if its bytes are those this program was built with.
    pub fn open(path: &Path) -> Result<Helper, HelperError> {
        let b = read_pinned(path, &HELPER_DIGEST)?;
        let (file, path) = segl_loader::sealed_program(&b).ok_or(HelperError::Start)?;
        Ok(Helper {
            _file: Some(file),
            path,
            limit: LIMIT,
            sandbox: true,
        })
    }

    #[cfg(test)]
    pub fn stand_in(path: &Path, limit: Duration, sandbox: bool) -> Helper {
        Helper {
            _file: None,
            path: path.to_str().unwrap().into(),
            limit,
            sandbox,
        }
    }

    pub fn ecdsa(&self, point: &[u8], digest: &[u8], sig: &[u8]) -> Result<bool, HelperError> {
        self.ask(request(OP_ECDSA, point, digest, sig).ok_or(HelperError::BadRequest)?)
    }

    pub fn xmss(&self, key: &[u8], msg: &[u8], sig: &[u8]) -> Result<bool, HelperError> {
        self.ask(request(OP_XMSS, key, msg, sig).ok_or(HelperError::BadRequest)?)
    }

    fn ask(&self, req: Vec<u8>) -> Result<bool, HelperError> {
        let mut child = spawn(
            Command::new(&self.path)
                .env_clear()
                .env("BOTAN_THREAD_POOL_SIZE", "none")
                .current_dir("/")
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::null()),
        )
        .map_err(|_| HelperError::Start)?;
        let r = self.talk(&mut child, req);
        if r.is_err() {
            let _ = child.kill();
        }
        let _ = child.wait();
        r
    }

    fn talk(&self, child: &mut Child, req: Vec<u8>) -> Result<bool, HelperError> {
        let end = Instant::now() + self.limit;
        let left = || end.saturating_duration_since(Instant::now());
        let mut input = child.stdin.take().ok_or(HelperError::Start)?;
        let mut output = child.stdout.take().ok_or(HelperError::Start)?;
        let (tx, rx) = mpsc::channel::<Vec<u8>>();
        std::thread::spawn(move || {
            let mut ready = [0u8; 8];
            if output.read_exact(&mut ready).is_err() || tx.send(ready.to_vec()).is_err() {
                return;
            }
            let mut rest = Vec::new();
            // One byte more than allowed shows that there is too much.
            if output.take(9).read_to_end(&mut rest).is_ok() {
                let _ = tx.send(rest);
            }
        });
        let next = || {
            rx.recv_timeout(left()).map_err(|e| match e {
                mpsc::RecvTimeoutError::Timeout => HelperError::Timeout,
                mpsc::RecvTimeoutError::Disconnected => HelperError::Crashed,
            })
        };
        if next()? != READY {
            return Err(HelperError::BadAnswer);
        }
        if self.sandbox && !segl_loader::helper_is_confined(child.id()) {
            return Err(HelperError::NoSandbox);
        }
        std::thread::spawn(move || input.write_all(&req));
        let got = next()?;
        let verdict = answer(&got).ok_or(if got.is_empty() {
            HelperError::Crashed
        } else {
            HelperError::BadAnswer
        })?;
        loop {
            match child.try_wait().map_err(|_| HelperError::Crashed)? {
                Some(s) if s.success() => return Ok(verdict),
                Some(_) => return Err(HelperError::Crashed),
                None if left().is_zero() => return Err(HelperError::Timeout),
                None => std::thread::sleep(Duration::from_micros(200)),
            }
        }
    }
}

fn shared() -> Option<&'static Helper> {
    static H: OnceLock<Option<Helper>> = OnceLock::new();
    H.get_or_init(|| {
        Helper::open(&locate("segl-crypto-helper"))
            .map_err(|e| eprintln!("signature helper unavailable: {e:?}"))
            .ok()
    })
    .as_ref()
}

/// Whether the helper accepted exactly these inputs. Any failure is `false`.
/// Accepted inputs are remembered in this process by their SHA3-512 digest.
pub fn accepted(ecdsa: bool, key: &[u8], msg: &[u8], sig: &[u8]) -> bool {
    static SEEN: OnceLock<Mutex<HashSet<Id>>> = OnceLock::new();
    let seen = SEEN.get_or_init(Default::default);
    let tag = sha3_512(&[&[ecdsa as u8], key, sig, msg]);
    if seen.lock().is_ok_and(|s| s.contains(&tag)) {
        return true;
    }
    let Some(h) = shared() else { return false };
    let r = if ecdsa {
        h.ecdsa(key, msg, sig)
    } else {
        h.xmss(key, msg, sig)
    };
    match r {
        Ok(true) => {
            if let Ok(mut s) = seen.lock() {
                if s.len() < 1024 {
                    s.insert(tag);
                }
            }
            true
        }
        Ok(false) => false,
        Err(e) => {
            eprintln!("signature helper failed: {e:?}");
            false
        }
    }
}

/// Runs the separate test signer. Returns its exit code, output and messages.
pub fn run_signer(args: &[&str], input: &[u8]) -> Result<(i32, Vec<u8>, String), HelperError> {
    let b = read_pinned(&locate("segl-test-signer"), &SIGNER_DIGEST)?;
    let (_file, path) = segl_loader::sealed_program(&b).ok_or(HelperError::Start)?;
    let mut c = spawn(
        Command::new(path)
            .args(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped()),
    )
    .map_err(|_| HelperError::Start)?;
    let mut i = c.stdin.take().ok_or(HelperError::Start)?;
    let data = input.to_vec();
    std::thread::spawn(move || i.write_all(&data));
    let o = c.wait_with_output().map_err(|_| HelperError::Crashed)?;
    Ok((
        o.status.code().unwrap_or(5),
        o.stdout,
        String::from_utf8_lossy(&o.stderr).into(),
    ))
}
