//! System calls and process start. This is the only file with `unsafe`.

use std::arch::asm;
use std::ffi::CStr;
use std::sync::atomic::{AtomicU32, Ordering};

use crate::filter::{self, Insn, PROGRAM_FD};
use crate::{Outcome, Refusal};

const MEMORY: u64 = 4 << 30;
const RLIMIT_CORE: usize = 4;
const RLIMIT_NPROC: usize = 6;
const RLIMIT_AS: usize = 9;
/// `main` and at most 64 tasks.
const THREADS: u64 = 65;
const FD: usize = PROGRAM_FD as usize;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Layer {
    Memfd,
    User,
    Mount,
    Pid,
    Net,
    Ipc,
    Root,
    Limits,
    Descriptors,
    NoNewPrivs,
    Landlock,
    Seccomp,
    Start,
}

impl Layer {
    #[cfg(test)]
    pub const ALL: [Layer; 11] = [
        Layer::User,
        Layer::Mount,
        Layer::Pid,
        Layer::Net,
        Layer::Ipc,
        Layer::Root,
        Layer::Limits,
        Layer::Descriptors,
        Layer::NoNewPrivs,
        Layer::Landlock,
        Layer::Seccomp,
    ];
    const EVERY: [Layer; 13] = [
        Layer::Memfd,
        Layer::User,
        Layer::Mount,
        Layer::Pid,
        Layer::Net,
        Layer::Ipc,
        Layer::Root,
        Layer::Limits,
        Layer::Descriptors,
        Layer::NoNewPrivs,
        Layer::Landlock,
        Layer::Seccomp,
        Layer::Start,
    ];
    pub fn name(self) -> &'static str {
        match self {
            Layer::Memfd => "sealed memfd",
            Layer::User => "user namespace",
            Layer::Mount => "mount namespace",
            Layer::Pid => "PID namespace",
            Layer::Net => "network namespace",
            Layer::Ipc => "IPC namespace",
            Layer::Root => "empty file system",
            Layer::Limits => "resource limits",
            Layer::Descriptors => "closed descriptors",
            Layer::NoNewPrivs => "no_new_privs",
            Layer::Landlock => "Landlock",
            Layer::Seccomp => "seccomp",
            Layer::Start => "process start",
        }
    }
}

/// Only tests can leave a layer out.
#[derive(Clone, Copy)]
struct Skip(Option<Layer>);
impl Skip {
    fn on(self, l: Layer) -> bool {
        !cfg!(test) || self.0 != Some(l)
    }
}

/// # Safety
/// `n` and the arguments must form a valid Linux system call.
unsafe fn sc(n: usize, a: usize, b: usize, c: usize, d: usize, e: usize) -> isize {
    let r: isize;
    // SAFETY: the caller vouches for the call. `syscall` changes only rax, rcx and r11.
    unsafe {
        asm!("syscall", inlateout("rax") n as isize => r, in("rdi") a, in("rsi") b,
             in("rdx") c, in("r10") d, in("r8") e, in("r9") 0usize,
             lateout("rcx") _, lateout("r11") _, options(nostack));
    }
    r
}

/// A call that takes no pointers.
fn call(n: usize, a: usize, b: usize, c: usize) -> isize {
    assert!(matches!(
        n,
        3 | 11 | 33 | 39 | 272 | 72 | 77 | 102 | 107 | 110 | 157 | 231 | 292 | 436 | 446
    ));
    // SAFETY: the calls above take integers only. The callers in this file
    // pass values that keep memory valid.
    unsafe { sc(n, a, b, c, 0, 0) }
}

fn p(s: &CStr) -> usize {
    s.as_ptr() as usize
}

fn open(path: &CStr, flags: usize) -> isize {
    // SAFETY: `path` is a C string.
    unsafe { sc(257, -100isize as usize, p(path), flags | 0x80000, 0, 0) }
}

fn close(fd: usize) {
    call(3, fd, 0, 0);
}

fn write_all(fd: usize, mut b: &[u8]) -> bool {
    while !b.is_empty() {
        // SAFETY: `b` is valid for its length.
        let n = unsafe { sc(1, fd, b.as_ptr() as usize, b.len(), 0, 0) };
        if n == -4 {
            continue;
        }
        if n <= 0 {
            return false;
        }
        b = &b[n as usize..];
    }
    true
}

fn put(path: &CStr, b: &[u8]) -> bool {
    let fd = open(path, 1);
    if fd < 0 {
        return false;
    }
    let ok = write_all(fd as usize, b);
    close(fd as usize);
    ok
}

const SEALS: usize = 0xf; // SEAL, SHRINK, GROW, WRITE

fn sealed(program: &[u8]) -> Option<usize> {
    let name = p(c"segl");
    // SAFETY: `name` is a C string. Flags: close on exec, sealing, executable.
    let mut fd = unsafe { sc(319, name, 0x13, 0, 0, 0) };
    if fd == -22 {
        // SAFETY: as above, for kernels before 6.3.
        fd = unsafe { sc(319, name, 0x3, 0, 0, 0) };
    }
    if fd < 0 {
        return None;
    }
    let fd = fd as usize;
    if write_all(fd, program)
        && call(72, fd, 1033, SEALS) == 0
        && call(72, fd, 1034, 0) & SEALS as isize == SEALS as isize
    {
        Some(fd)
    } else {
        close(fd);
        None
    }
}

const SPACES: [(Layer, usize, &CStr); 5] = [
    (Layer::User, 0x1000_0000, c"/proc/self/ns/user"),
    (Layer::Mount, 0x0002_0000, c"/proc/self/ns/mnt"),
    (Layer::Pid, 0x2000_0000, c"/proc/self/ns/pid"),
    (Layer::Net, 0x4000_0000, c"/proc/self/ns/net"),
    (Layer::Ipc, 0x0800_0000, c"/proc/self/ns/ipc"),
];

fn space(path: &CStr) -> Option<[u8; 64]> {
    let mut b = [0u8; 64];
    // SAFETY: `path` is a C string and `b` is writable for its length.
    let n = unsafe { sc(89, p(path), b.as_mut_ptr() as usize, b.len(), 0, 0) };
    (n > 0).then_some(b)
}

/// Shared between the loader and the child.
#[repr(C)]
struct Shared {
    /// 1 + index of the failed layer.
    failed: AtomicU32,
    /// 1: the child is ready. 2: the loader agrees. 3: the loader refuses.
    state: AtomicU32,
}

struct Plan<'a> {
    fd: usize,
    skip: Skip,
    parent: isize,
    before: [[u8; 64]; 5],
    uid: Vec<u8>,
    gid: Vec<u8>,
    filter: &'a [Insn],
    limits: [(usize, u64); 3],
}

pub fn run(program: &[u8], skip: Option<Layer>) -> Result<Outcome, Refusal> {
    let no = |l: Layer| Refusal::Sandbox(l.name().into());
    let skip = Skip(if cfg!(test) { skip } else { None });
    let mut before = [[0u8; 64]; 5];
    for (b, s) in before.iter_mut().zip(SPACES) {
        *b = space(s.2).ok_or(no(s.0))?;
    }
    let tasks = crate::wants_tasks(program);
    let f = filter::build(tasks);
    let limits = [
        (RLIMIT_AS, MEMORY),
        (RLIMIT_NPROC, if tasks { THREADS } else { 0 }),
        (RLIMIT_CORE, 1),
    ];
    let uid = format!("0 {} 1", call(102, 0, 0, 0)).into_bytes();
    let gid = format!("0 {} 1", call(107, 0, 0, 0)).into_bytes();
    let fd = sealed(program).ok_or(no(Layer::Memfd))?;
    let plan = Plan {
        fd,
        skip,
        parent: call(39, 0, 0, 0),
        before,
        uid,
        gid,
        filter: &f,
        limits,
    };
    let r = spawn(&plan);
    close(fd);
    r
}

fn spawn(plan: &Plan) -> Result<Outcome, Refusal> {
    let no = |l: Layer| Refusal::Sandbox(l.name().into());
    // SAFETY: a fresh shared anonymous mapping.
    let page = unsafe { sc(9, 0, 4096, 3, 0x21, usize::MAX) };
    if page < 0 && page > -4096 {
        return Err(no(Layer::Start));
    }
    // SAFETY: the page is zeroed, aligned and lives until the unmap below.
    let sh = unsafe { &*(page as *const Shared) };
    let mut flags = 17; // SIGCHLD
    for s in SPACES {
        if plan.skip.on(s.0) {
            flags |= s.1;
        }
    }
    // SAFETY: without CLONE_VM this is a fork. The child only makes system
    // calls and never returns into the caller.
    let pid = unsafe { sc(56, flags, 0, 0, 0, 0) };
    if pid == 0 {
        let l = child(plan, sh);
        let i = Layer::EVERY.iter().position(|x| *x == l).unwrap_or(0);
        sh.failed.store(i as u32 + 1, Ordering::SeqCst);
        die();
    }
    let r = if pid < 0 {
        Err(no(Layer::User))
    } else {
        wait(pid as usize, sh)
    };
    call(11, page as usize, 4096, 0);
    r
}

fn die() -> ! {
    loop {
        call(231, 127, 0, 0);
    }
}

fn wait4(pid: usize, flags: usize) -> Option<u32> {
    let mut st = 0u32;
    loop {
        // SAFETY: `st` is a valid place for the status.
        let r = unsafe { sc(61, pid, &mut st as *mut u32 as usize, flags, 0, 0) };
        match r {
            -4 => continue,
            0 => return None,
            r if r < 0 => return Some(0xffff),
            _ => return Some(st),
        }
    }
}

fn status(pid: &str, key: &str) -> Option<u32> {
    let s = std::fs::read_to_string(format!("/proc/{pid}/status")).ok()?;
    s.lines()
        .find_map(|l| l.strip_prefix(key)?.trim().parse().ok())
}

/// Whether the child has one more filter than the loader.
fn filtered(pid: usize) -> bool {
    let c = pid.to_string();
    match (
        status("self", "Seccomp_filters:"),
        status(&c, "Seccomp_filters:"),
    ) {
        (Some(a), Some(b)) => status(&c, "Seccomp:") == Some(2) && b == a + 1,
        _ => false,
    }
}

fn wait(pid: usize, sh: &Shared) -> Result<Outcome, Refusal> {
    let mut done = None;
    while sh.state.load(Ordering::SeqCst) == 0 {
        done = wait4(pid, 1);
        if done.is_some() {
            break;
        }
        std::thread::sleep(std::time::Duration::from_micros(200));
    }
    if done.is_none() {
        let ok = filtered(pid);
        if !ok {
            let i = Layer::EVERY
                .iter()
                .position(|x| *x == Layer::Seccomp)
                .unwrap_or(0);
            sh.failed.store(i as u32 + 1, Ordering::SeqCst);
        }
        sh.state.store(if ok { 2 } else { 3 }, Ordering::SeqCst);
    }
    let st = done.or_else(|| wait4(pid, 0)).unwrap_or(0xffff);
    let f = sh.failed.load(Ordering::SeqCst) as usize;
    if f != 0 {
        let l = Layer::EVERY.get(f - 1).copied().unwrap_or(Layer::Start);
        return Err(Refusal::Sandbox(l.name().into()));
    }
    if st == 0xffff || sh.state.load(Ordering::SeqCst) != 2 {
        return Err(Refusal::Sandbox(Layer::Start.name().into()));
    }
    Ok(match (st & 0x7f) as u8 {
        0 => Outcome::Exit((st >> 8) as u8),
        31 => Outcome::Forbidden,
        s => Outcome::Signal(s),
    })
}

fn mount(src: &CStr, at: &CStr, kind: Option<&CStr>, flags: usize, data: Option<&CStr>) -> bool {
    let (k, d) = (kind.map_or(0, p), data.map_or(0, p));
    // SAFETY: every pointer is a C string or null.
    unsafe { sc(165, p(src), p(at), k, flags, d) == 0 }
}

fn chdir(at: &CStr) -> bool {
    // SAFETY: `at` is a C string.
    unsafe { sc(80, p(at), 0, 0, 0, 0) == 0 }
}

/// Whether the directory holds nothing but `.` and `..`.
fn empty(fd: usize) -> bool {
    let mut b = [0u8; 1024];
    loop {
        // SAFETY: `b` is writable for its length.
        let n = unsafe { sc(217, fd, b.as_mut_ptr() as usize, b.len(), 0, 0) };
        if n <= 0 {
            return n == 0;
        }
        let mut i = 0;
        while i + 19 < n as usize {
            let len = u16::from_le_bytes([b[i + 16], b[i + 17]]) as usize;
            let name = &b[i + 19..];
            if len == 0 || !(name.starts_with(b".\0") || name.starts_with(b"..\0")) {
                return false;
            }
            i += len;
        }
    }
}

/// Whether every open descriptor is 1, 2, 3 or `dir` itself.
fn only_ours(dir: usize) -> bool {
    only_between(dir, 1, FD)
}

fn only_between(dir: usize, low: usize, high: usize) -> bool {
    let mut b = [0u8; 2048];
    loop {
        // SAFETY: `b` is writable for its length.
        let n = unsafe { sc(217, dir, b.as_mut_ptr() as usize, b.len(), 0, 0) };
        if n <= 0 {
            return n == 0;
        }
        let mut i = 0;
        while i + 19 < n as usize {
            let len = u16::from_le_bytes([b[i + 16], b[i + 17]]) as usize;
            if len == 0 {
                return false;
            }
            if b[i + 19] != b'.' {
                let mut v = 0usize;
                for c in b[i + 19..].iter().take_while(|c| c.is_ascii_digit()) {
                    v = v * 10 + (c - b'0') as usize;
                }
                if !(low..=high).contains(&v) && v != dir {
                    return false;
                }
            }
            i += len;
        }
    }
}

fn limit(which: usize, set: Option<u64>) -> Option<[u64; 2]> {
    let new = [set.unwrap_or(0); 2];
    let mut old = [0u64; 2];
    let np = if set.is_some() {
        new.as_ptr() as usize
    } else {
        0
    };
    // SAFETY: both arrays hold two 64-bit values.
    let r = unsafe { sc(302, 0, which, np, old.as_mut_ptr() as usize, 0) };
    (r == 0).then_some(old)
}

fn landlock() -> bool {
    // SAFETY: asks for the version only.
    let abi = unsafe { sc(444, 0, 0, 1, 0, 0) };
    if abi < 1 {
        return false;
    }
    let bits = match abi {
        1 => 13,
        2 => 14,
        3 | 4 => 15,
        _ => 16,
    };
    let attr: [u64; 3] = [
        (1 << bits) - 1,
        if abi >= 4 { 3 } else { 0 },
        if abi >= 6 { 3 } else { 0 },
    ];
    let size = match abi {
        1..=3 => 8,
        4 | 5 => 16,
        _ => 24,
    };
    // SAFETY: `attr` holds at least `size` bytes.
    let fd = unsafe { sc(444, attr.as_ptr() as usize, size, 0, 0, 0) };
    if fd < 0 {
        return false;
    }
    let ok = call(446, fd as usize, 0, 0) == 0;
    close(fd as usize);
    ok
}

#[repr(C)]
struct Prog {
    len: u16,
    insns: *const Insn,
}

/// Replaces the root with an empty read-only file system and checks it.
fn empty_root(make: bool) -> bool {
    const RO_SAFE: usize = 2 | 4 | 8; // nosuid, nodev, noexec
    if make {
        let ok = mount(c"none", c"/", None, (1 << 18) | 16384, None)
            && mount(c"none", c"/tmp", Some(c"tmpfs"), RO_SAFE, Some(c"size=4k,mode=0555"))
            && chdir(c"/tmp")
            // SAFETY: both are C strings.
            && unsafe { sc(155, p(c"."), p(c"."), 0, 0, 0) } == 0
            // SAFETY: a C string. MNT_DETACH.
            && unsafe { sc(166, p(c"."), 2, 0, 0, 0) } == 0
            && chdir(c"/")
            && mount(c"none", c"/", None, 32 | 1 | RO_SAFE, None);
        if !ok {
            return false;
        }
    }
    let mut st = [0u64; 16];
    // SAFETY: `st` is larger than `struct statfs`.
    if unsafe { sc(137, p(c"/"), st.as_mut_ptr() as usize, 0, 0, 0) } != 0
        || st[0] != 0x0102_1994
        || st[10] & 1 == 0
    {
        return false;
    }
    let root = open(c"/", 0x10000);
    if root < 0 || !empty(root as usize) {
        return false;
    }
    close(root as usize);
    true
}

/// Sets up the sandbox and starts the program. Returns only on failure.
fn child(plan: &Plan, sh: &Shared) -> Layer {
    let on = |l| plan.skip.on(l);
    // End with the loader. Inside a new PID namespace the parent reads as 0.
    if call(157, 1, 9, 0) != 0 {
        return Layer::Start;
    }
    let parent = call(110, 0, 0, 0);
    if parent != 0 && parent != plan.parent {
        return Layer::Start;
    }
    for (s, before) in SPACES.iter().zip(&plan.before) {
        match space(s.2) {
            Some(now) if now != *before => {}
            _ => return s.0,
        }
    }
    if call(39, 0, 0, 0) != 1 {
        return Layer::Pid;
    }
    if !(put(c"/proc/self/setgroups", b"deny")
        && put(c"/proc/self/uid_map", &plan.uid)
        && put(c"/proc/self/gid_map", &plan.gid))
    {
        return Layer::User;
    }

    // Move the program to its fixed descriptor, close on exec.
    if plan.fd == FD {
        call(72, FD, 2, 1);
    } else if call(292, plan.fd, FD, 0x80000) != FD as isize {
        return Layer::Memfd;
    }
    // Keep a view of the open descriptors for the later check.
    let dir = open(c"/proc/self/fd", 0x10000);
    if dir < 0 {
        return Layer::Descriptors;
    }
    let dir = dir as usize;

    if !empty_root(on(Layer::Root)) {
        return Layer::Root;
    }

    if on(Layer::Limits) {
        for (w, v) in plan.limits {
            if limit(w, Some(v)).is_none() {
                return Layer::Limits;
            }
        }
    }
    for (w, v) in plan.limits {
        if limit(w, None) != Some([v, v]) {
            return Layer::Limits;
        }
    }

    if on(Layer::Descriptors) {
        close(0);
        if dir > FD + 1 {
            call(436, FD + 1, dir - 1, 0);
        }
        call(436, dir + 1, u32::MAX as usize, 0);
    }
    if !only_ours(dir) {
        return Layer::Descriptors;
    }
    close(dir);
    if call(72, FD, 1, 0) != 1 {
        return Layer::Memfd;
    }

    if on(Layer::NoNewPrivs) && call(157, 38, 1, 0) != 0 {
        return Layer::NoNewPrivs;
    }
    if call(157, 39, 0, 0) != 1 {
        return Layer::NoNewPrivs;
    }

    if on(Layer::Landlock) && !landlock() {
        return Layer::Landlock;
    }
    if open(c"/", 0x10000) != -13 {
        return Layer::Landlock;
    }

    if on(Layer::Seccomp) {
        if !install(plan.filter) {
            return Layer::Seccomp;
        }
    }
    sh.state.store(1, Ordering::SeqCst);
    loop {
        match sh.state.load(Ordering::SeqCst) {
            1 => std::hint::spin_loop(),
            2 => break,
            _ => return Layer::Seccomp,
        }
    }
    let none = [0usize; 1];
    let n = none.as_ptr() as usize;
    // SAFETY: the path is an empty C string and both lists end with null.
    unsafe { sc(322, FD, p(c""), n, n, 0x1000) };
    Layer::Start
}

#[cfg(test)]
pub fn inheritable(fd: i32, to: u32) -> u32 {
    call(33, fd as usize, to as usize, 0) as u32
}

#[cfg(test)]
pub fn forget(fd: u32) {
    close(fd as usize);
}

#[cfg(test)]
pub fn sealed_is_fixed(b: &[u8]) -> bool {
    let fd = sealed(b).unwrap();
    // SAFETY: `b` is valid for its length.
    let w = unsafe { sc(18, fd, b.as_ptr() as usize, b.len(), 0, 0) };
    let t = call(77, fd, 0, 0);
    close(fd);
    w == -1 && t == -1
}

fn install(f: &[Insn]) -> bool {
    let prog = Prog {
        len: f.len() as u16,
        insns: f.as_ptr(),
    };
    // SAFETY: `prog` describes a live array of instructions.
    unsafe { sc(317, 1, 0, &prog as *const Prog as usize, 0, 0) == 0 }
}

/// Whether the child `pid` has one more filter than this process.
/// The helper does its work in its only child, inside its own namespaces.
pub fn is_filtered(pid: u32) -> bool {
    let Ok(kids) = std::fs::read_to_string(format!("/proc/{pid}/task/{pid}/children")) else {
        return false;
    };
    let Ok(kid) = kids.trim().parse::<usize>() else {
        return false;
    };
    let apart = SPACES.iter().all(|s| {
        let name = s.2.to_str().unwrap_or("").replace("/proc/self", "");
        match (
            std::fs::read_link(format!("/proc/self{name}")),
            std::fs::read_link(format!("/proc/{kid}{name}")),
        ) {
            (Ok(a), Ok(b)) => a != b,
            _ => false,
        }
    });
    apart && filtered(kid)
}

/// A sealed copy of `program`. The descriptor is closed when a program starts.
pub fn sealed_file(program: &[u8]) -> Option<std::fs::File> {
    use std::os::fd::FromRawFd;
    let fd = sealed(program)?;
    // SAFETY: `sealed` returns a new descriptor that nothing else owns.
    Some(unsafe { std::fs::File::from_raw_fd(fd as i32) })
}

/// Confines the calling process, which must have one thread (`J33`).
pub fn confine() -> Result<(), Layer> {
    let f = filter::helper();
    if !one_thread() || call(157, 1, 9, 0) != 0 {
        return Err(Layer::Start);
    }
    let dir = isolate(None)?;
    confine_with(None, &f, dir)
}

/// Moves into new namespaces. Only the child inside them returns.
/// The parent waits for it and ends with the same result.
fn isolate(skip: Option<Layer>) -> Result<usize, Layer> {
    let skip = Skip(if cfg!(test) { skip } else { None });
    let uid = format!("0 {} 1", call(102, 0, 0, 0)).into_bytes();
    let gid = format!("0 {} 1", call(107, 0, 0, 0)).into_bytes();
    let mut before = [[0u8; 64]; 5];
    let mut flags = 0;
    for (b, s) in before.iter_mut().zip(SPACES) {
        *b = space(s.2).ok_or(s.0)?;
        if skip.on(s.0) {
            flags |= s.1;
        }
    }
    if call(272, flags, 0, 0) != 0 {
        return Err(Layer::User);
    }
    if !(put(c"/proc/self/setgroups", b"deny")
        && put(c"/proc/self/uid_map", &uid)
        && put(c"/proc/self/gid_map", &gid))
    {
        return Err(Layer::User);
    }
    // SAFETY: the process has one thread here. The parent only waits.
    let pid = unsafe { sc(57, 0, 0, 0, 0, 0) };
    if pid < 0 {
        return Err(Layer::Start);
    }
    if pid > 0 {
        close(0);
        close(1);
        let st = wait4(pid as usize, 0).unwrap_or(0xffff);
        if cfg!(test) && st & 0x7f != 0 {
            end(200 + (st & 0x7f) as u8);
        }
        end(if st & 0x7f == 0 { (st >> 8) as u8 } else { 5 });
    }
    if call(157, 1, 9, 0) != 0 {
        return Err(Layer::Start);
    }
    for (s, before) in SPACES.iter().zip(&before) {
        match space(s.2) {
            Some(now) if now != *before => {}
            _ => return Err(s.0),
        }
    }
    if call(39, 0, 0, 0) != 1 {
        return Err(Layer::Pid);
    }
    // Kept open, because the empty root has no /proc.
    let dir = open(c"/proc/self/fd", 0x10000);
    if dir < 0 {
        return Err(Layer::Descriptors);
    }
    if !empty_root(skip.on(Layer::Root)) {
        return Err(Layer::Root);
    }
    Ok(dir as usize)
}

/// Whether this process has one thread and reports its number of filters.
/// The caller checks from outside that the filter is in place.
fn one_thread() -> bool {
    let mut b = [0u8; 4096];
    let fd = open(c"/proc/self/status", 0);
    if fd < 0 {
        return false;
    }
    // SAFETY: `b` is writable for its length.
    let n = unsafe { sc(0, fd as usize, b.as_mut_ptr() as usize, b.len(), 0, 0) };
    close(fd as usize);
    let Ok(text) = std::str::from_utf8(&b[..n.max(0) as usize]) else {
        return false;
    };
    let get = |k: &str| text.lines().find_map(|l| l.strip_prefix(k)).map(str::trim);
    get("Threads:") == Some("1") && get("Seccomp_filters:").is_some()
}

fn confine_with(skip: Option<Layer>, f: &[Insn], dir: usize) -> Result<(), Layer> {
    let skip = Skip(if cfg!(test) { skip } else { None });
    let on = |l| skip.on(l);
    // End with the caller.
    if call(157, 1, 9, 0) != 0 {
        return Err(Layer::Start);
    }
    let limits = [(RLIMIT_AS, 1u64 << 30), (RLIMIT_NPROC, 0), (RLIMIT_CORE, 1)];
    for (w, v) in limits {
        if on(Layer::Limits) && limit(w, Some(v)).is_none() {
            return Err(Layer::Limits);
        }
        if limit(w, None) != Some([v, v]) {
            return Err(Layer::Limits);
        }
    }
    if on(Layer::Descriptors) {
        close(2);
        if dir > 3 {
            call(436, 3, dir - 1, 0);
        }
        call(436, dir + 1, u32::MAX as usize, 0);
    }
    let closed = only_between(dir, 0, 1);
    close(dir);
    if !closed {
        return Err(Layer::Descriptors);
    }
    if on(Layer::NoNewPrivs) && call(157, 38, 1, 0) != 0 {
        return Err(Layer::NoNewPrivs);
    }
    if call(157, 39, 0, 0) != 1 {
        return Err(Layer::NoNewPrivs);
    }
    if on(Layer::Landlock) && !landlock() {
        return Err(Layer::Landlock);
    }
    if open(c"/", 0x10000) != -13 {
        return Err(Layer::Landlock);
    }
    if on(Layer::Seccomp) && !install(f) {
        return Err(Layer::Seccomp);
    }
    Ok(())
}

pub fn pipe_read(b: &mut [u8]) -> Option<usize> {
    loop {
        // SAFETY: `b` is writable for its length.
        let n = unsafe { sc(0, 0, b.as_mut_ptr() as usize, b.len(), 0, 0) };
        if n != -4 {
            return usize::try_from(n).ok();
        }
    }
}

pub fn pipe_write(b: &[u8]) -> bool {
    write_all(1, b)
}

pub fn end(code: u8) -> ! {
    loop {
        call(231, code as usize, 0, 0);
    }
}

/// Confines a forked child and makes one call there. Returns the wait status.
#[cfg(test)]
pub fn confined_try(skip: Option<Layer>, n: usize, a: [usize; 4]) -> u32 {
    let f = filter::helper();
    let fd = open(c"/", 0x10000);
    call(33, fd as usize, 200, 0);
    close(fd as usize);
    // SAFETY: the child only sets up the sandbox and exits.
    let pid = unsafe { sc(57, 0, 0, 0, 0, 0) };
    if pid == 0 {
        if isolate(skip)
            .and_then(|d| confine_with(skip, &f, d))
            .is_err()
        {
            end(100);
        }
        // SAFETY: the test passes no pointers.
        unsafe { sc(n, a[0], a[1], a[2], a[3], 0) };
        end(0);
    }
    close(200);
    match wait4(pid as usize, 0).unwrap() {
        st if st >> 8 > 200 => (st >> 8) - 200,
        st => st,
    }
}
