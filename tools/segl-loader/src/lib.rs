//! Starts verified test programs without permissions in a Linux sandbox (section 14.7).
#![deny(unsafe_op_in_unsafe_fn)]

use std::fmt;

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
    load_with(container, verify, |p| {
        ready();
        start(p)
    })
}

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
        (a.permissions == 0, "programs with permissions"),
        (a.dependencies == 0, "programs with dependencies"),
        (a.bridges == 0, "programs with bridges"),
        (a.hardening_off == 0, "programs with hardening turned off"),
        (a.builds == 1, "more than one build for this target"),
        (
            elf_ok(&a.program),
            "a build that is not a static position-independent ELF file without writable code",
        ),
    ];
    match checks.iter().find(|c| !c.0) {
        Some(c) => Err(Refusal::Unsupported(c.1.into())),
        None => Ok(()),
    }
}

fn elf_ok(b: &[u8]) -> bool {
    if b.len() < 64 || &b[..7] != b"\x7fELF\x02\x01\x01" {
        return false;
    }
    let u16_at = |i: usize| u16::from_le_bytes([b[i], b[i + 1]]);
    let word = |h: &[u8], i: usize| u32::from_le_bytes([h[i], h[i + 1], h[i + 2], h[i + 3]]);
    if u16_at(16) != 3 || u16_at(18) != 62 || u16_at(54) != 56 {
        return false;
    }
    let mut o = [0u8; 8];
    o.copy_from_slice(&b[32..40]);
    let (off, n) = (u64::from_le_bytes(o), u16_at(56) as u64);
    let Some(end) = off.checked_add(n * 56) else {
        return false;
    };
    if n == 0 || end > b.len() as u64 {
        return false;
    }
    b[off as usize..end as usize].chunks(56).all(|h| {
        let (kind, flags) = (word(h, 0), word(h, 4));
        kind != 3 && flags & 3 != 3
    })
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
