//! Starts verified test programs in a Linux sandbox (sections 14.7 and 14.9).
#![deny(unsafe_op_in_unsafe_fn)]

use std::fmt;
use std::path::PathBuf;

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
mod broker;
#[cfg(all(test, target_os = "linux", target_arch = "x86_64"))]
mod broker_tests;
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
use broker::connect;
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
pub use broker::{area_ok, Grant};

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
mod filter;
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
mod sys;
#[cfg(all(test, target_os = "linux", target_arch = "x86_64"))]
mod tests;

pub const TARGET: &str = "linux-x86_64";
pub const ROLLBACK: &str = "rollback protection unavailable: no version counter is stored";

/// What the verifier found in a container that passed loading steps 1 to 8.
#[derive(Clone, Debug)]
pub struct Admitted {
    pub purpose: String,
    pub kind: String,
    pub profile: String,
    pub permissions: u64,
    /// The permissions themselves, when the verifier could read them all.
    pub grants: Vec<Grant>,
    pub dependencies: u64,
    pub bridges: u64,
    pub hardening_off: u64,
    /// Number of builds for this target.
    pub builds: usize,
    /// The program, copied from the verified bytes.
    pub program: Vec<u8>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Refusal {
    Verify { text: String, exit: i32 },
    Unsupported(String),
    Sandbox(String),
}

impl Refusal {
    pub fn exit_code(&self) -> i32 {
        match self {
            Refusal::Verify { exit, .. } => *exit,
            Refusal::Unsupported(_) => 2,
            Refusal::Sandbox(_) => 3,
        }
    }
}

impl fmt::Display for Refusal {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        match self {
            Refusal::Verify { text, .. } => write!(f, "{text}"),
            Refusal::Unsupported(m) => write!(f, "not supported yet: {m}"),
            Refusal::Sandbox(m) => write!(f, "L-SANDBOX\nthe sandbox cannot be set up: {m}"),
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Outcome {
    Exit(u8),
    /// The seccomp filter ended the process.
    Forbidden,
    /// The broker refused a damaged request.
    BadRequest,
    Signal(u8),
}

impl Outcome {
    /// Exit code and message of `segl-test run` (`J29`).
    pub fn report(self) -> (i32, Option<String>) {
        match self {
            Outcome::Exit(c @ (0 | 1)) => (c as i32, None),
            Outcome::Exit(c) => (5, Some(format!("the program ended with unexpected code {c}"))),
            Outcome::Forbidden => (
                5,
                Some("sandbox violation: the program made a forbidden system call and was stopped. This is not a Segl fault.".into()),
            ),
            Outcome::BadRequest => (
                5,
                Some("broker violation: the program sent a damaged or too large request and was stopped. This is not a Segl fault.".into()),
            ),
            Outcome::Signal(s) => (5, Some(format!("the program was stopped by signal {s}"))),
        }
    }
}

/// Verifies `container` and starts the program taken from those same bytes.
pub fn load(
    container: &[u8],
    verify: impl FnOnce(&[u8]) -> Result<Admitted, Refusal>,
) -> Result<Outcome, Refusal> {
    load_then(container, verify, &|| ())
}

/// Like `load`. `ready` runs after every check on the container and before the start.
pub fn load_then(
    container: &[u8],
    verify: impl FnOnce(&[u8]) -> Result<Admitted, Refusal>,
    ready: &dyn Fn(),
) -> Result<Outcome, Refusal> {
    load_areas(container, verify, &[], ready)
}

/// Like `load_then`, with a folder for each area of the manifest (`J39`).
pub fn load_areas(
    container: &[u8],
    verify: impl FnOnce(&[u8]) -> Result<Admitted, Refusal>,
    areas: &[(String, PathBuf)],
    ready: &dyn Fn(),
) -> Result<Outcome, Refusal> {
    load_crypto(container, verify, areas, ready, &|| None)
}

/// Like `load_areas`. `crypto` gives the checked bytes of the crypto broker (`J74`).
pub fn load_crypto(
    container: &[u8],
    verify: impl FnOnce(&[u8]) -> Result<Admitted, Refusal>,
    areas: &[(String, PathBuf)],
    ready: &dyn Fn(),
    crypto: &dyn Fn() -> Option<Vec<u8>>,
) -> Result<Outcome, Refusal> {
    let a = verify(container)?;
    admit(&a)?;
    start_with(&a, areas, ready, crypto)
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn start_with(
    a: &Admitted,
    areas: &[(String, PathBuf)],
    ready: &dyn Fn(),
    crypto: &dyn Fn() -> Option<Vec<u8>>,
) -> Result<Outcome, Refusal> {
    let mut plan = connect(&a.grants, areas)?;
    if let Some(c) = plan.as_mut().and_then(|p| p.crypto.as_mut()) {
        *c = crypto().ok_or(Refusal::Sandbox(
            "the crypto broker is missing or replaced".into(),
        ))?;
    }
    ready();
    match plan {
        None => start(&a.program),
        Some(p) => sys::run_brokered(&a.program, p, sys::Opts::default()),
    }
}

#[cfg(not(all(target_os = "linux", target_arch = "x86_64")))]
fn start_with(
    a: &Admitted,
    _: &[(String, PathBuf)],
    ready: &dyn Fn(),
    _: &dyn Fn() -> Option<Vec<u8>>,
) -> Result<Outcome, Refusal> {
    ready();
    start(&a.program)
}

#[cfg(not(all(target_os = "linux", target_arch = "x86_64")))]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Grant {
    pub id: String,
    pub args: Vec<(String, Option<String>)>,
}

#[cfg(not(all(target_os = "linux", target_arch = "x86_64")))]
pub fn area_ok(_: &str) -> bool {
    false
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn granted(a: &Admitted) -> bool {
    a.grants.len() as u64 == a.permissions && broker::rights(&a.grants).is_some()
}

#[cfg(not(all(target_os = "linux", target_arch = "x86_64")))]
fn granted(a: &Admitted) -> bool {
    a.permissions == 0
}

#[cfg(test)]
fn load_with(
    container: &[u8],
    verify: impl FnOnce(&[u8]) -> Result<Admitted, Refusal>,
    start: impl FnOnce(&[u8]) -> Result<Outcome, Refusal>,
) -> Result<Outcome, Refusal> {
    let a = verify(container)?;
    admit(&a)?;
    start(&a.program)
}

fn admit(a: &Admitted) -> Result<(), Refusal> {
    let checks = [
        (
            a.purpose == "test",
            "containers that are not test containers",
        ),
        (a.kind == "program", "starting anything but a program"),
        (a.profile == "server", "profiles other than server"),
        (granted(a), "programs with permissions"),
        (
            a.dependencies <= 16,
            "programs with more than 16 dependencies",
        ),
        (a.bridges == 0, "programs with bridges"),
        (a.hardening_off == 0, "programs with hardening turned off"),
        (a.builds == 1, "more than one build for this target"),
    ];
    if let Some(c) = checks.iter().find(|c| !c.0) {
        return Err(Refusal::Unsupported(c.1.into()));
    }
    match elf_kind(&a.program) {
        None => Err(Refusal::Verify {
            text: "L-TARGET\nthe build is not a static position-independent ELF file".into(),
            exit: 3,
        }),
        Some(false) => Err(Refusal::Unsupported("a build with writable code".into())),
        Some(true) => Ok(()),
    }
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn elf_ok(b: &[u8]) -> bool {
    elf_kind(b) == Some(true)
}

/// `None` unless `b` is a static position-independent ELF file.
/// Otherwise whether no segment is both writable and executable.
fn elf_kind(b: &[u8]) -> Option<bool> {
    if b.len() < 64 || &b[..7] != b"\x7fELF\x02\x01\x01" {
        return None;
    }
    let u16_at = |i: usize| u16::from_le_bytes([b[i], b[i + 1]]);
    let word = |h: &[u8], i: usize| u32::from_le_bytes([h[i], h[i + 1], h[i + 2], h[i + 3]]);
    if u16_at(16) != 3 || u16_at(18) != 62 || u16_at(54) != 56 {
        return None;
    }
    let mut o = [0u8; 8];
    o.copy_from_slice(&b[32..40]);
    let (off, n) = (u64::from_le_bytes(o), u16_at(56) as u64);
    let end = off.checked_add(n * 56)?;
    if n == 0 || end > b.len() as u64 {
        return None;
    }
    let heads = || b[off as usize..end as usize].chunks(56);
    if heads().any(|h| word(h, 0) == 3) {
        return None;
    }
    Some(heads().all(|h| word(h, 4) & 3 != 3))
}

/// Whether a `PT_NOTE` segment holds the note for tasks (`J30`).
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn wants_tasks(b: &[u8]) -> bool {
    let q = |h: &[u8], i: usize| -> usize {
        let mut o = [0u8; 8];
        o.copy_from_slice(&h[i..i + 8]);
        usize::try_from(u64::from_le_bytes(o)).unwrap_or(usize::MAX)
    };
    if !elf_ok(b) {
        return false;
    }
    let off = q(b, 32);
    let n = u16::from_le_bytes([b[56], b[57]]) as usize;
    b[off..off + n * 56].chunks(56).any(|h| {
        let (at, len) = (q(h, 8), q(h, 32));
        h[..4] == [4, 0, 0, 0]
            && len == filter::NOTE.len()
            && b.get(at..at.saturating_add(len)) == Some(filter::NOTE)
    })
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn start(program: &[u8]) -> Result<Outcome, Refusal> {
    sys::run(program, None)
}

#[cfg(not(all(target_os = "linux", target_arch = "x86_64")))]
fn start(_: &[u8]) -> Result<Outcome, Refusal> {
    Err(Refusal::Sandbox("only linux-x86_64 has a sandbox".into()))
}

// Shared with `segl-crypto-helper` and its caller (section 14.8).

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
mod helper {
    use std::fs::File;
    use std::io::{self, Read, Write};

    use crate::{sys, Refusal};

    /// Confines this process for good: no files, no network, no new processes.
    pub fn confine_helper() -> Result<(), Refusal> {
        sys::confine().map_err(|l| Refusal::Sandbox(l.name().into()))
    }

    /// Confines this process as the crypto broker (`J75`). The process that
    /// waits ends it when one request takes longer than `seconds`.
    pub fn confine_crypto(seconds: u64) -> Result<Busy, Refusal> {
        sys::confine_crypto(seconds)
            .map(Busy)
            .map_err(|l| Refusal::Sandbox(l.name().into()))
    }

    /// Tells the waiting process whether a request is being served.
    pub struct Busy(&'static std::sync::atomic::AtomicU64);

    impl Busy {
        pub fn begin(&self) {
            self.0.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        }
        pub fn end(&self) {
            self.0.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        }
    }

    /// Fills `b` from the operating system. `false` when that fails.
    pub fn os_random(b: &mut [u8]) -> bool {
        sys::random(b)
    }

    /// Overwrites `b` in a way the compiler keeps.
    pub fn wipe(b: &mut [u8]) {
        sys::wipe(b)
    }

    /// Ends this process without running exit handlers.
    pub fn end_helper(code: u8) -> ! {
        sys::end(code)
    }

    /// Reads descriptor 0 and writes descriptor 1.
    pub struct HelperPipe;

    impl Read for HelperPipe {
        fn read(&mut self, b: &mut [u8]) -> io::Result<usize> {
            sys::pipe_read(b).ok_or(io::ErrorKind::Other.into())
        }
    }

    impl Write for HelperPipe {
        fn write(&mut self, b: &[u8]) -> io::Result<usize> {
            if sys::pipe_write(b) {
                Ok(b.len())
            } else {
                Err(io::ErrorKind::Other.into())
            }
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    /// Copies a program into a sealed `memfd` and returns it with a path that starts it.
    pub fn sealed_program(program: &[u8]) -> Option<(File, String)> {
        use std::os::fd::AsRawFd;
        let f = sys::sealed_file(program)?;
        let path = format!("/proc/self/fd/{}", f.as_raw_fd());
        Some((f, path))
    }

    /// Whether the child `pid` runs under one more seccomp filter than this process.
    pub fn helper_is_confined(pid: u32) -> bool {
        sys::is_filtered(pid)
    }
}

#[cfg(not(all(target_os = "linux", target_arch = "x86_64")))]
mod helper {
    use std::fs::File;
    use std::io::{self, Read, Write};

    use crate::Refusal;

    pub fn confine_helper() -> Result<(), Refusal> {
        Err(Refusal::Sandbox("only linux-x86_64 has a sandbox".into()))
    }
    pub struct Busy;
    impl Busy {
        pub fn begin(&self) {}
        pub fn end(&self) {}
    }
    pub fn confine_crypto(_: u64) -> Result<Busy, Refusal> {
        confine_helper().map(|_| Busy)
    }
    pub fn os_random(_: &mut [u8]) -> bool {
        false
    }
    pub fn wipe(b: &mut [u8]) {
        b.fill(0);
    }
    pub fn end_helper(code: u8) -> ! {
        std::process::exit(code.into())
    }
    pub struct HelperPipe;
    impl Read for HelperPipe {
        fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
            Err(io::ErrorKind::Unsupported.into())
        }
    }
    impl Write for HelperPipe {
        fn write(&mut self, _: &[u8]) -> io::Result<usize> {
            Err(io::ErrorKind::Unsupported.into())
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }
    pub fn sealed_program(_: &[u8]) -> Option<(File, String)> {
        None
    }
    pub fn helper_is_confined(_: u32) -> bool {
        false
    }
}

pub use helper::*;

/// A pseudo terminal for tests outside this crate.
#[cfg(all(feature = "test-terminal", target_os = "linux", target_arch = "x86_64"))]
pub struct TestTerminal {
    master: std::fs::File,
    slave: std::os::fd::OwnedFd,
}

#[cfg(all(feature = "test-terminal", target_os = "linux", target_arch = "x86_64"))]
impl TestTerminal {
    pub fn new() -> Option<TestTerminal> {
        let (m, slave) = sys::pty()?;
        Some(TestTerminal {
            master: m.into(),
            slave,
        })
    }
    fn fd(&self) -> i32 {
        std::os::fd::AsRawFd::as_raw_fd(&self.slave)
    }
    pub fn end(&self) -> std::process::Stdio {
        self.slave.try_clone().expect("terminal").into()
    }
    pub fn modes(&self) -> String {
        format!("{:?}", sys::terminal(self.fd()))
    }
    pub fn echo(&self) -> bool {
        sys::terminal(self.fd()).is_some_and(|t| t.echo())
    }
    pub fn enter(&mut self, b: &[u8]) {
        std::io::Write::write_all(&mut self.master, b).expect("terminal");
    }
    /// What was shown since the last call.
    pub fn shown(&mut self) -> Vec<u8> {
        let fd = std::os::fd::AsRawFd::as_raw_fd(&self.master);
        let mut out = vec![];
        let mut b = [0u8; 4096];
        while sys::ready(fd, false, std::time::Instant::now()) {
            match sys::read_some(fd, &mut b) {
                Ok(n @ 1..) => out.extend(&b[..n]),
                _ => break,
            }
        }
        out
    }
}
