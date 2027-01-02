//! System calls and process start. This is the only file with `unsafe`.

use std::arch::asm;
use std::ffi::CStr;
use std::sync::atomic::{AtomicU32, AtomicU64, Ordering};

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
    Openat2,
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
    const EVERY: [Layer; 14] = [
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
        Layer::Openat2,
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
            Layer::Openat2 => "openat2",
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
        3 | 11
            | 33
            | 39
            | 62
            | 74
            | 91
            | 272
            | 72
            | 77
            | 102
            | 107
            | 110
            | 157
            | 231
            | 292
            | 436
            | 446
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
    /// 1 when the broker refused a damaged request.
    bad: AtomicU32,
    /// Result of a check that only tests make.
    probe: AtomicU32,
    /// 1 while the broker has changed the terminal (`J55`).
    hidden: AtomicU32,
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
    /// The connection to the broker.
    link: Option<usize>,
    /// The pipe for direct output.
    out: usize,
    watch: &'a Watch<'a>,
}

pub fn run(program: &[u8], skip: Option<Layer>) -> Result<Outcome, Refusal> {
    let d = || Refusal::Sandbox(Layer::Descriptors.name().into());
    let (from, to) = pipe().ok_or_else(d)?;
    let to = high(to.as_raw_fd()).ok_or_else(d)?;
    let w = Watch {
        link: None,
        crypto: None,
        out: raw(&to),
        give: std::cell::RefCell::new(vec![to]),
        from,
        broker: None,
        gone: Default::default(),
        tty: None,
    };
    run_linked(program, skip, &w)
}

fn run_linked(program: &[u8], skip: Option<Layer>, watch: &Watch) -> Result<Outcome, Refusal> {
    let no = |l: Layer| Refusal::Sandbox(l.name().into());
    let skip = Skip(if cfg!(test) { skip } else { None });
    let mut before = [[0u8; 64]; 5];
    for (b, s) in before.iter_mut().zip(SPACES) {
        *b = space(s.2).ok_or(no(s.0))?;
    }
    let tasks = crate::wants_tasks(program);
    let f = if watch.crypto.is_some() {
        filter::with_crypto(tasks)
    } else if watch.link.is_some() {
        filter::brokered(tasks)
    } else {
        filter::build(tasks)
    };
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
        link: watch.link,
        out: watch.out,
        watch,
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
        wait(pid as usize, sh, plan.watch)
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

fn wait(pid: usize, sh: &Shared, watch: &Watch) -> Result<Outcome, Refusal> {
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
    let st = done.unwrap_or_else(|| watch.wait(pid));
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
    landlock_with(&[])
}

fn landlock_with(rules: &[(usize, u64)]) -> bool {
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
    let mut ok = true;
    for &(dir, rights) in rules {
        // struct landlock_path_beneath_attr is packed: 8 bytes and 4 bytes.
        let mut r = [0u8; 12];
        r[..8].copy_from_slice(&rights.to_le_bytes());
        r[8..].copy_from_slice(&(dir as u32).to_le_bytes());
        // SAFETY: `r` has the layout of the rule of type 1.
        ok &= unsafe { sc(445, fd as usize, 1, r.as_ptr() as usize, 0, 0) } == 0;
    }
    let ok = ok && call(446, fd as usize, 0, 0) == 0;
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

    let mut last = FD;
    // The pipe and the connection were moved above 10 by the loader.
    let held = call(72, plan.fd, 0, 10);
    if held < 0 {
        return Layer::Memfd;
    }
    if call(292, held as usize, FD, 0x80000) != FD as isize {
        return Layer::Memfd;
    }
    if call(33, plan.out, 1, 0) != 1 || call(33, plan.out, 2, 0) != 2 {
        return Layer::Descriptors;
    }
    if let Some(link) = plan.link {
        if call(33, link, LINK, 0) != LINK as isize || !ignore_pipe() {
            return Layer::Descriptors;
        }
        last = LINK;
        if let Some((c, _)) = plan.watch.crypto {
            if call(33, c, CRYPTO, 0) != CRYPTO as isize {
                return Layer::Descriptors;
            }
            last = CRYPTO;
        }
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
        if dir > last + 1 {
            call(436, last + 1, dir - 1, 0);
        }
        call(436, dir + 1, u32::MAX as usize, 0);
    }
    if !(if plan.link.is_some() {
        only_between(dir, 1, last)
    } else {
        only_ours(dir)
    }) {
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

    if on(Layer::Seccomp) && !install(plan.filter) {
        return Layer::Seccomp;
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
    // `J54`: tells the runtime that descriptor 4 leads to a broker.
    let name = if plan.watch.crypto.is_some() {
        c"segl-crypto"
    } else {
        c"segl-broker"
    };
    let marked = [p(name), 0];
    let args = if plan.link.is_some() {
        marked.as_ptr() as usize
    } else {
        n
    };
    // SAFETY: the path is an empty C string and both lists end with null.
    unsafe { sc(322, FD, p(c""), args, n, 0x1000) };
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
    let dir = isolate(None, None)?;
    confine_with(None, &f, dir, 1 << 30)
}

/// Like `confine`, with less memory and a limit of time for each request (`J77`).
/// The returned counter is odd while a request is served.
pub fn confine_crypto(seconds: u64) -> Result<&'static AtomicU64, Layer> {
    let f = filter::helper();
    if !one_thread() || call(157, 1, 9, 0) != 0 || limit(RLIMIT_CORE, Some(1)).is_none() {
        return Err(Layer::Start);
    }
    // SAFETY: a fresh shared anonymous mapping.
    let page = unsafe { sc(9, 0, 4096, 3, 0x21, usize::MAX) };
    if page < 0 && page > -4096 {
        return Err(Layer::Start);
    }
    // SAFETY: the page is zeroed, aligned and never unmapped.
    let busy = unsafe { &*(page as *const AtomicU64) };
    let dir = isolate(None, Some((busy, seconds)))?;
    confine_with(None, &f, dir, 256 << 20)?;
    Ok(busy)
}

/// Waits for the crypto broker and ends it when one request takes too long.
fn supervise(pid: usize, busy: &AtomicU64, seconds: u64) -> u32 {
    let mut seen = (0, std::time::Instant::now());
    loop {
        if let Some(st) = wait4(pid, 1) {
            return st;
        }
        let now = busy.load(Ordering::SeqCst);
        if now != seen.0 {
            seen = (now, std::time::Instant::now());
        } else if now % 2 == 1 && seen.1.elapsed().as_secs() >= seconds {
            call(62, pid, 9, 0);
            wait4(pid, 0);
            return 9;
        }
        std::thread::sleep(std::time::Duration::from_millis(5));
    }
}

/// Moves into new namespaces. Only the child inside them returns.
/// The parent waits for it and ends with the same result.
fn isolate(skip: Option<Layer>, guard: Option<(&AtomicU64, u64)>) -> Result<usize, Layer> {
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
        let st = match guard {
            Some((busy, s)) => supervise(pid as usize, busy, s),
            None => wait4(pid as usize, 0).unwrap_or(0xffff),
        };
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

fn confine_with(skip: Option<Layer>, f: &[Insn], dir: usize, memory: u64) -> Result<(), Layer> {
    let skip = Skip(if cfg!(test) { skip } else { None });
    let on = |l| skip.on(l);
    // End with the caller.
    if call(157, 1, 9, 0) != 0 {
        return Err(Layer::Start);
    }
    let limits = [(RLIMIT_AS, memory), (RLIMIT_NPROC, 0), (RLIMIT_CORE, 1)];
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
        if isolate(skip, None)
            .and_then(|d| confine_with(skip, &f, d, 1 << 30))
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

// ----- broker (section 14.9) -----

use std::ffi::CString;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::path::Path;

const LINK: usize = filter::LINK_FD as usize;
const CRYPTO: usize = filter::CRYPTO_FD as usize;
const O_CLOEXEC: u64 = 0x80000;
const O_NOFOLLOW: u64 = 0x20000;
const O_PATH: u64 = 0x200000;
const O_DIRECTORY: u64 = 0x10000;
const O_NONBLOCK: u64 = 0x800;
const O_NOCTTY: u64 = 0x100;
/// Names an entry without opening it.
pub const LOOK: u64 = O_PATH | O_NOFOLLOW | O_CLOEXEC;
pub const FOLDER: u64 = O_PATH | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC;
/// A new file for writing only.
pub const NEW: u64 = 1 | 0x40 | 0x80 | O_NOFOLLOW | O_CLOEXEC | O_NOCTTY;
/// NO_XDEV, NO_MAGICLINKS, NO_SYMLINKS, BENEATH.
const RESOLVE: u64 = 0x0f;

fn res(r: isize) -> Result<usize, i32> {
    if r < 0 {
        Err(-r as i32)
    } else {
        Ok(r as usize)
    }
}

fn owned(r: isize) -> Result<OwnedFd, i32> {
    let fd = res(r)?;
    // SAFETY: the kernel has just returned this descriptor and nothing else owns it.
    Ok(unsafe { OwnedFd::from_raw_fd(fd as i32) })
}

fn raw(f: &OwnedFd) -> usize {
    f.as_raw_fd() as usize
}

/// A descriptor of the broker. Closing it makes one system call in every build.
pub struct Fd(i32);
impl Fd {
    pub fn as_raw_fd(&self) -> i32 {
        self.0
    }
    fn raw(&self) -> usize {
        self.0 as usize
    }
}
impl Drop for Fd {
    fn drop(&mut self) {
        close(self.0 as usize);
    }
}
impl From<OwnedFd> for Fd {
    fn from(f: OwnedFd) -> Fd {
        use std::os::fd::IntoRawFd;
        Fd(f.into_raw_fd())
    }
}
#[cfg(test)]
impl From<std::fs::File> for Fd {
    fn from(f: std::fs::File) -> Fd {
        OwnedFd::from(f).into()
    }
}
#[cfg(test)]
impl From<std::os::unix::net::UnixStream> for Fd {
    fn from(f: std::os::unix::net::UnixStream) -> Fd {
        OwnedFd::from(f).into()
    }
}
fn fd(r: isize) -> Result<Fd, i32> {
    res(r).map(|n| Fd(n as i32))
}

pub fn open_area(path: &Path) -> Option<Fd> {
    let c = CString::new(path.as_os_str().as_bytes()).ok()?;
    fd(open(&c, (O_PATH | O_DIRECTORY) as usize)).ok()
}

pub fn own_descriptors() -> Option<Fd> {
    fd(open(
        c"/proc/thread-self/fd",
        (O_PATH | O_DIRECTORY) as usize,
    ))
    .ok()
}

pub fn open_below(dir: i32, name: &CStr, flags: u64, mode: u64) -> Result<Fd, i32> {
    let how = [flags, mode, RESOLVE];
    loop {
        // SAFETY: `name` is a C string and `how` is a `struct open_how` of 24 bytes.
        let r = unsafe { sc(437, dir as usize, p(name), how.as_ptr() as usize, 24, 0) };
        if r != -4 {
            return fd(r);
        }
    }
}

/// Opens for reading the file that the descriptor `seen` names.
pub fn reopen(own: i32, seen: i32) -> Result<Fd, i32> {
    let n = CString::new(seen.to_string()).map_err(|_| 22)?;
    let flags = (O_CLOEXEC | O_NONBLOCK | O_NOCTTY) as usize;
    loop {
        // SAFETY: `n` is a C string.
        let r = unsafe { sc(257, own as usize, p(&n), flags, 0, 0) };
        if r != -4 {
            return fd(r);
        }
    }
}

pub struct Stat {
    pub id: (u64, u64),
    links: u64,
    mode: u32,
    pub size: u64,
}

impl Stat {
    /// An ordinary file with one name.
    pub fn plain(&self) -> bool {
        self.mode & 0xf000 == 0x8000 && self.links == 1
    }
    /// Read, write and execute bits only.
    pub fn access(&self) -> u32 {
        self.mode & 0o777
    }
}

pub fn stat(fd: i32) -> Result<Stat, i32> {
    let mut s = [0u64; 18];
    // SAFETY: `s` has the 144 bytes of `struct stat` on x86-64.
    res(unsafe { sc(5, fd as usize, s.as_mut_ptr() as usize, 0, 0, 0) })?;
    Ok(Stat {
        id: (s[0], s[1]),
        links: s[2],
        mode: s[3] as u32,
        size: s[6],
    })
}

pub fn read_some(fd: i32, b: &mut [u8]) -> Result<usize, i32> {
    loop {
        // SAFETY: `b` is writable for its length.
        let r = unsafe { sc(0, fd as usize, b.as_mut_ptr() as usize, b.len(), 0, 0) };
        if r != -4 {
            return res(r);
        }
    }
}

pub fn write_some(fd: i32, b: &[u8]) -> Result<usize, i32> {
    loop {
        // SAFETY: `b` is readable for its length.
        let r = unsafe { sc(1, fd as usize, b.as_ptr() as usize, b.len(), 0, 0) };
        match r {
            -4 => {}
            0 if !b.is_empty() => return Err(5),
            r => return res(r),
        }
    }
}

pub fn flush(fd: i32) -> Result<(), i32> {
    res(call(74, fd as usize, 0, 0)).map(|_| ())
}

pub fn set_mode(fd: i32, mode: u32) -> Result<(), i32> {
    res(call(91, fd as usize, (mode & 0o777) as usize, 0)).map(|_| ())
}

pub fn rename(dir: i32, from: &CStr, to: &CStr, fresh: bool) -> Result<(), i32> {
    let d = dir as usize;
    // SAFETY: both names are C strings. Flag 1 is RENAME_NOREPLACE.
    res(unsafe { sc(316, d, p(from), d, p(to), fresh as usize) }).map(|_| ())
}

pub fn remove(dir: i32, name: &CStr) {
    // SAFETY: `name` is a C string.
    unsafe { sc(263, dir as usize, p(name), 0, 0, 0) };
}

/// A number that differs between runs, for temporary names.
pub fn seed() -> u64 {
    let mut v = 0u64;
    // SAFETY: `v` is writable for 8 bytes.
    unsafe { sc(318, &mut v as *mut u64 as usize, 8, 0, 0, 0) };
    v
}

/// Fills `b` with random bytes of the kernel (`K37`).
pub fn random(mut b: &mut [u8]) -> bool {
    while !b.is_empty() {
        // SAFETY: `b` is writable for its length.
        match unsafe { sc(318, b.as_mut_ptr() as usize, b.len(), 0, 0, 0) } {
            -4 => {}
            n if n > 0 => b = &mut b[n as usize..],
            _ => return false,
        }
    }
    true
}

/// Whether `fd` is ready before `end`. Looks at least once.
pub fn ready(fd: i32, write: bool, end: std::time::Instant) -> bool {
    loop {
        let left = end.saturating_duration_since(std::time::Instant::now());
        let t = [left.as_secs(), left.subsec_nanos() as u64];
        let mut q = [fd as u32, if write { 4 } else { 1 }];
        // SAFETY: `q` is one `struct pollfd` and `t` a `timespec`.
        let r = unsafe { sc(271, q.as_mut_ptr() as usize, 1, t.as_ptr() as usize, 0, 8) };
        if r != -4 {
            return r != 0;
        }
    }
}

/// The modes of a terminal, as the kernel's `struct termios` of 36 bytes.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Terminal([u32; 9]);

const ISIG: u32 = 1;
const ECHO: u32 = 0x8 | 0x40; // ECHO and ECHONL

impl Terminal {
    pub fn hidden(&self) -> Terminal {
        let mut t = *self;
        t.0[3] &= !(ISIG | ECHO);
        t
    }
    #[cfg(any(test, feature = "test-terminal"))]
    pub fn echo(&self) -> bool {
        self.0[3] & 0x8 != 0
    }
}

/// `None` when `fd` is no terminal.
pub fn terminal(fd: i32) -> Option<Terminal> {
    let mut t = Terminal([0; 9]);
    // SAFETY: TCGETS writes 36 bytes into `t`.
    (unsafe { sc(16, fd as usize, 0x5401, t.0.as_mut_ptr() as usize, 0, 0) } == 0).then_some(t)
}

pub fn set_terminal(fd: i32, t: &Terminal) -> bool {
    // SAFETY: TCSETS reads 36 bytes from `t`.
    unsafe { sc(16, fd as usize, 0x5402, t.0.as_ptr() as usize, 0, 0) == 0 }
}

/// Overwrites `b` in a way the compiler keeps.
pub fn wipe(b: &mut [u8]) {
    for x in b.iter_mut() {
        // SAFETY: `x` is a valid, exclusive reference to one byte.
        unsafe { std::ptr::write_volatile(x, 0) };
    }
    std::sync::atomic::compiler_fence(Ordering::SeqCst);
}

/// Both ends of a new pseudo terminal.
#[cfg(any(test, feature = "test-terminal"))]
pub fn pty() -> Option<(OwnedFd, OwnedFd)> {
    let m = owned(open(c"/dev/ptmx", 2 | O_NOCTTY as usize)).ok()?;
    let (mut off, mut n) = (0i32, 0u32);
    // SAFETY: TIOCSPTLCK reads and TIOCGPTN writes one 32-bit integer.
    unsafe {
        res(sc(
            16,
            raw(&m),
            0x4004_5431,
            &mut off as *mut i32 as usize,
            0,
            0,
        ))
        .ok()?;
        res(sc(
            16,
            raw(&m),
            0x8004_5430,
            &mut n as *mut u32 as usize,
            0,
            0,
        ))
        .ok()?;
    }
    let name = CString::new(format!("/dev/pts/{n}")).ok()?;
    Some((m, owned(open(&name, 2 | O_NOCTTY as usize)).ok()?))
}

fn ignore_pipe() -> bool {
    let act = [1usize, 0, 0, 0]; // SIG_IGN
                                 // SAFETY: `act` is a kernel `sigaction` that ignores SIGPIPE.
    unsafe { sc(13, 13, act.as_ptr() as usize, 0, 8, 0) == 0 }
}

/// Only tests set these.
#[derive(Clone, Copy, Default)]
pub struct Opts {
    #[cfg(test)]
    pub skip: Option<Layer>,
    #[cfg(test)]
    pub die: bool,
    #[cfg(test)]
    pub crash: bool,
    #[cfg(test)]
    pub probe: bool,
    #[cfg(test)]
    pub console: Option<(i32, i32)>,
}

fn pair() -> Option<(OwnedFd, OwnedFd)> {
    let mut f = [0i32; 2];
    // SAFETY: `f` has room for two descriptors. Unix stream, close on exec.
    res(unsafe { sc(53, 1, 1 | O_CLOEXEC as usize, 0, f.as_mut_ptr() as usize, 0) }).ok()?;
    Some((owned(f[0] as isize).ok()?, owned(f[1] as isize).ok()?))
}

fn pipe() -> Option<(OwnedFd, OwnedFd)> {
    let mut f = [0i32; 2];
    // SAFETY: `f` has room for two descriptors.
    res(unsafe { sc(293, f.as_mut_ptr() as usize, O_CLOEXEC as usize, 0, 0, 0) }).ok()?;
    let r = (owned(f[0] as isize).ok()?, owned(f[1] as isize).ok()?);
    // Reading never waits, also when another process still holds the other end.
    res(call(72, f[0] as usize, 4, O_NONBLOCK as usize)).ok()?;
    Some(r)
}

/// A copy of `fd` numbered 10 or higher.
fn high(fd: i32) -> Option<OwnedFd> {
    owned(call(72, fd as usize, 1030, 10)).ok()
}

fn copy_or_none(fd: i32, want: bool) -> Option<OwnedFd> {
    match high(fd) {
        Some(f) if want => Some(f),
        // An unconnected end stands in for a descriptor the broker may not use.
        _ => high(pair()?.0.as_raw_fd()),
    }
}

/// What the loader looks after while a program runs.
struct Watch<'a> {
    link: Option<usize>,
    crypto: Option<(usize, usize)>,
    out: usize,
    /// The write end of the pipe and the connection, closed once the program has them.
    give: std::cell::RefCell<Vec<OwnedFd>>,
    from: OwnedFd,
    broker: Option<(usize, &'a Shared)>,
    gone: std::cell::Cell<bool>,
    tty: Option<(i32, Terminal)>,
}

/// Collects direct output within the limits of `J50`.
#[derive(Default)]
struct Direct {
    total: usize,
    held: Vec<u8>,
    tail: Vec<u8>,
}

impl Direct {
    const MAX: usize = 1 << 20;
    const TAIL: usize = 4096;

    /// `false` when everything was dropped.
    fn take(&mut self, b: &[u8]) -> bool {
        let (now, later) = b.split_at(b.len().min(Self::MAX - self.total));
        self.total += now.len();
        self.held.extend_from_slice(now);
        self.tail.extend_from_slice(later);
        let extra = self.tail.len().saturating_sub(Self::TAIL);
        self.tail.drain(..extra);
        !now.is_empty()
    }
    fn lines(&mut self) {
        if let Some(i) = self.held.iter().rposition(|&c| c == b'\n') {
            write_all(2, &crate::broker::clean(&self.held[..=i]));
            self.held.drain(..=i);
        }
    }
    fn end(mut self, st: u32) {
        if st != 0 && !self.tail.is_empty() {
            if self.held.last().is_some_and(|&c| c != b'\n') {
                self.held.push(b'\n');
            }
            self.held.extend(self.tail);
        }
        write_all(2, &crate::broker::clean(&self.held));
    }
}

impl Watch<'_> {
    /// Gives the terminal its modes back when the broker could not (`J55`).
    fn restore(&self) {
        if let (Some((_, sh)), Some((fd, t))) = (self.broker, &self.tty) {
            if sh.hidden.swap(0, Ordering::SeqCst) == 1 {
                set_terminal(*fd, t);
            }
        }
    }

    /// Waits for the program and passes its direct output on, cleaned (`J50`).
    fn wait(&self, pid: usize) -> u32 {
        self.give.borrow_mut().clear();
        let mut out = Direct::default();
        let mut b = [0u8; 4096];
        let mut open = true;
        let mut killed = false;
        let mut crypto = self.crypto.map(|c| c.1);
        loop {
            if open {
                let soon = std::time::Instant::now() + std::time::Duration::from_millis(5);
                if ready(self.from.as_raw_fd(), false, soon) {
                    match read_some(self.from.as_raw_fd(), &mut b) {
                        // Over the limit the processes are looked at after each read.
                        Ok(n @ 1..) => {
                            if out.take(&b[..n]) {
                                out.lines();
                                continue;
                            }
                        }
                        _ => open = false,
                    }
                }
            } else if self.broker.is_none() {
                let st = wait4(pid, 0).unwrap_or(0xffff);
                out.end(st);
                return st;
            } else {
                std::thread::sleep(std::time::Duration::from_millis(1));
            }
            if let Some((broker, sh)) = self.broker {
                if let Some(st) = crypto.and_then(|c| wait4(c, 1)) {
                    crypto = None;
                    if st == 2 << 8 {
                        sh.bad.store(1, Ordering::SeqCst);
                    }
                }
                if !self.gone.get() && wait4(broker, 1).is_some() {
                    self.gone.set(true);
                    self.restore();
                }
                if !killed && sh.bad.load(Ordering::SeqCst) == 1 {
                    call(62, pid, 9, 0);
                    killed = true;
                }
            }
            if let Some(st) = wait4(pid, 1) {
                while open {
                    match read_some(self.from.as_raw_fd(), &mut b) {
                        Ok(n @ 1..) => {
                            out.take(&b[..n]);
                        }
                        _ => open = false,
                    }
                }
                out.end(st);
                return st;
            }
        }
    }
}

/// Closes every descriptor except `keep` and the fixed one for reopening.
fn confine_broker(
    skip: Skip,
    keep: &[usize],
    rights: &[(usize, u64)],
    f: &[Insn],
) -> Result<usize, Layer> {
    let on = |l| skip.on(l);
    let fixed = filter::OWN_FD as usize;
    let dir = open(c"/proc/self/fd", 0x10000);
    if dir < 0 {
        return Err(Layer::Descriptors);
    }
    let dir = dir as usize;
    if call(292, dir, fixed, O_CLOEXEC as usize) != fixed as isize {
        return Err(Layer::Descriptors);
    }
    close(dir);
    if !empty_root(on(Layer::Root)) {
        return Err(Layer::Root);
    }
    let limits = [
        (RLIMIT_AS, 1u64 << 30),
        (RLIMIT_NPROC, 0),
        (RLIMIT_CORE, 1),
        (7, fixed as u64 + 1 + 8),
    ];
    for (w, v) in limits {
        if on(Layer::Limits) && limit(w, Some(v)).is_none() {
            return Err(Layer::Limits);
        }
        if limit(w, None) != Some([v, v]) {
            return Err(Layer::Limits);
        }
    }
    let mut keep = keep.to_vec();
    keep.push(fixed);
    keep.sort();
    if on(Layer::Descriptors) {
        let mut next = 0;
        for &k in &keep {
            if k > next {
                call(436, next, k - 1, 0);
            }
            next = k + 1;
        }
        call(436, next, u32::MAX as usize, 0);
    }
    let mut seen = 0;
    let mut b = [0u8; 4096];
    loop {
        // SAFETY: `b` is writable for its length.
        let n = unsafe { sc(217, fixed, b.as_mut_ptr() as usize, b.len(), 0, 0) };
        if n < 0 {
            return Err(Layer::Descriptors);
        }
        if n == 0 {
            break;
        }
        let mut i = 0;
        while i + 19 < n as usize {
            let len = u16::from_le_bytes([b[i + 16], b[i + 17]]) as usize;
            if len == 0 {
                return Err(Layer::Descriptors);
            }
            if b[i + 19] != b'.' {
                let mut v = 0usize;
                for c in b[i + 19..].iter().take_while(|c| c.is_ascii_digit()) {
                    v = v * 10 + (c - b'0') as usize;
                }
                if !keep.contains(&v) {
                    return Err(Layer::Descriptors);
                }
                seen += 1;
            }
            i += len;
        }
    }
    if seen != keep.len() || !ignore_pipe() {
        return Err(Layer::Descriptors);
    }
    if on(Layer::NoNewPrivs) && call(157, 38, 1, 0) != 0 {
        return Err(Layer::NoNewPrivs);
    }
    if call(157, 39, 0, 0) != 1 {
        return Err(Layer::NoNewPrivs);
    }
    if on(Layer::Landlock) && !landlock_with(rights) {
        return Err(Layer::Landlock);
    }
    if open(c"/", 0x10000) != -13 {
        return Err(Layer::Landlock);
    }
    if on(Layer::Seccomp) && !install(f) {
        return Err(Layer::Seccomp);
    }
    Ok(fixed)
}

pub fn run_brokered(
    program: &[u8],
    mut plan: crate::broker::Plan,
    o: Opts,
) -> Result<Outcome, Refusal> {
    let no = |l: Layer| Refusal::Sandbox(l.name().into());
    #[cfg(test)]
    let (skip, (cin, cout)) = (Skip(o.skip), o.console.unwrap_or((0, 1)));
    #[cfg(not(test))]
    let (skip, (cin, cout)) = {
        let _ = o;
        (Skip(None), (0, 1))
    };
    let root = open_area(Path::new("/")).ok_or(no(Layer::Start))?;
    if !skip.on(Layer::Openat2) || open_below(root.as_raw_fd(), c".", FOLDER, 0).is_err() {
        return Err(no(Layer::Openat2));
    }
    drop(root);
    let mut before = [[0u8; 64]; 5];
    for (b, s) in before.iter_mut().zip(SPACES) {
        *b = space(s.2).ok_or(no(s.0))?;
    }
    let uid = format!("0 {} 1", call(102, 0, 0, 0)).into_bytes();
    let gid = format!("0 {} 1", call(107, 0, 0, 0)).into_bytes();
    let d = || no(Layer::Descriptors);
    let up = |f: OwnedFd| high(f.as_raw_fd()).ok_or_else(d);
    let (ours, theirs) = pair().ok_or_else(d)?;
    let (from, to) = pipe().ok_or_else(d)?;
    let (ours, theirs, to) = (up(ours)?, up(theirs)?, up(to)?);
    let input = copy_or_none(cin, plan.line).ok_or_else(d)?;
    let output = copy_or_none(cout, plan.show).ok_or_else(d)?;
    let mut keep = vec![raw(&ours), raw(&input), raw(&output)];
    keep.extend(plan.areas.iter().map(|a| a.dir.raw()));
    if keep.iter().any(|&k| k >= filter::OWN_FD as usize) {
        return Err(d());
    }
    let rights: Vec<(usize, u64)> = plan
        .areas
        .iter()
        // READ_FILE; WRITE_FILE, REMOVE_FILE and MAKE_REG.
        .map(|a| {
            (
                a.dir.raw(),
                if a.read { 4 } else { 0 } | if a.write { 0x122 } else { 0 },
            )
        })
        .collect();
    let tty = if plan.line {
        terminal(input.as_raw_fd())
    } else {
        None
    };
    let guard = match tty {
        Some(t) => Some((high(input.as_raw_fd()).ok_or_else(d)?, t)),
        None => None,
    };
    let f = filter::broker(tty.map(|_| input.as_raw_fd() as u32));
    let crypto = match plan.crypto.take() {
        Some(bytes) => Some(CryptoBroker::start(&bytes)?),
        None => None,
    };
    let mut b = crate::broker::Broker::new(plan, input.into(), output.into());
    b.own = None;
    let parent = call(39, 0, 0, 0);
    // SAFETY: a fresh shared anonymous mapping.
    let page = unsafe { sc(9, 0, 4096, 3, 0x21, usize::MAX) };
    if page < 0 && page > -4096 {
        return Err(no(Layer::Start));
    }
    // SAFETY: the page is zeroed, aligned and lives until the unmap below.
    let sh = unsafe { &*(page as *const Shared) };
    let mut flags = 17;
    for s in SPACES {
        if skip.on(s.0) {
            flags |= s.1;
        }
    }
    // SAFETY: without CLONE_VM this is a fork. The child never returns into the caller.
    let pid = unsafe { sc(56, flags, 0, 0, 0, 0) };
    if pid == 0 {
        let fail = |l: Layer| -> ! {
            let i = Layer::EVERY.iter().position(|x| *x == l).unwrap_or(0);
            sh.failed.store(i as u32 + 1, Ordering::SeqCst);
            die()
        };
        if call(157, 1, 9, 0) != 0 {
            fail(Layer::Start);
        }
        let above = call(110, 0, 0, 0);
        if above != 0 && above != parent {
            fail(Layer::Start);
        }
        for (s, before) in SPACES.iter().zip(&before) {
            match space(s.2) {
                Some(now) if now != *before => {}
                _ => fail(s.0),
            }
        }
        if call(39, 0, 0, 0) != 1 {
            fail(Layer::Pid);
        }
        if !(put(c"/proc/self/setgroups", b"deny")
            && put(c"/proc/self/uid_map", &uid)
            && put(c"/proc/self/gid_map", &gid))
        {
            fail(Layer::User);
        }
        match confine_broker(skip, &keep, &rights, &f) {
            Ok(own) => b.own = Some(Fd(own as i32)),
            Err(l) => fail(l),
        }
        if let Some(t) = tty {
            b.share(t, &sh.hidden);
        }
        sh.state.store(1, Ordering::SeqCst);
        while sh.state.load(Ordering::SeqCst) == 1 {
            std::hint::spin_loop();
        }
        if sh.state.load(Ordering::SeqCst) != 2 {
            fail(Layer::Seccomp);
        }
        #[cfg(test)]
        {
            if o.probe {
                // Landlock itself must refuse writing.
                let r = open_below(rights[0].0 as i32, c"probe", NEW, 0o600);
                sh.probe
                    .store(if matches!(r, Err(13)) { 1 } else { 2 }, Ordering::SeqCst);
            }
            if o.crash {
                let mut h = [0u8; 32];
                let _ = read_some(ours.as_raw_fd(), &mut h);
                b.hide();
                end(0);
            }
            if o.die {
                let mut h = [0u8; 32];
                let _ = read_some(ours.as_raw_fd(), &mut h);
                end(0);
            }
        }
        if !crate::broker::serve(&mut b, ours.as_raw_fd()) {
            sh.bad.store(1, Ordering::SeqCst);
        }
        end(0);
    }
    drop(b);
    drop(ours);
    let r = (|| {
        if pid < 0 {
            return Err(no(Layer::User));
        }
        let pid = pid as usize;
        let mut done = None;
        let since = std::time::Instant::now();
        while sh.state.load(Ordering::SeqCst) == 0 {
            done = wait4(pid, 1);
            if done.is_none() && since.elapsed().as_secs() >= 10 {
                call(62, pid, 9, 0);
                done = wait4(pid, 0);
            }
            if done.is_some() {
                break;
            }
            std::thread::sleep(std::time::Duration::from_micros(200));
        }
        if done.is_none() && !filtered(pid) {
            let i = Layer::EVERY
                .iter()
                .position(|x| *x == Layer::Seccomp)
                .unwrap_or(0);
            sh.failed.store(i as u32 + 1, Ordering::SeqCst);
            sh.state.store(3, Ordering::SeqCst);
            done = wait4(pid, 0);
        }
        if done.is_some() {
            let f = sh.failed.load(Ordering::SeqCst) as usize;
            let l = Layer::EVERY
                .get(f.wrapping_sub(1))
                .copied()
                .unwrap_or(Layer::Start);
            return Err(no(l));
        }
        sh.state.store(2, Ordering::SeqCst);
        #[cfg(test)]
        if o.probe {
            while sh.probe.load(Ordering::SeqCst) == 0 && wait4(pid, 1).is_none() {
                std::thread::yield_now();
            }
            assert_eq!(sh.probe.load(Ordering::SeqCst), 1);
        }
        let mut give = vec![theirs, to];
        let mut second = None;
        if let Some(c) = &crypto {
            let l = c.link.take().ok_or_else(d)?;
            second = Some((raw(&l), c.pid));
            give.push(l);
        }
        let w = Watch {
            link: Some(raw(&give[0])),
            crypto: second,
            out: raw(&give[1]),
            give: std::cell::RefCell::new(give),
            from,
            broker: Some((pid, sh)),
            gone: Default::default(),
            tty: guard.as_ref().map(|(g, t)| (g.as_raw_fd(), *t)),
        };
        let r = run_linked(program, None, &w);
        if !w.gone.get() {
            // The broker ends by itself when the connection closes.
            drop(w.give.take());
            let mut over = false;
            for _ in 0..500 {
                over = wait4(pid, 1).is_some();
                if over {
                    break;
                }
                std::thread::sleep(std::time::Duration::from_millis(1));
            }
            if !over {
                call(62, pid, 9, 0);
                wait4(pid, 0);
            }
        }
        w.restore();
        if crypto.is_some_and(|c| c.finish()) {
            sh.bad.store(1, Ordering::SeqCst);
        }
        match r {
            Ok(_) if sh.bad.load(Ordering::SeqCst) == 1 => Ok(Outcome::BadRequest),
            r => r,
        }
    })();
    call(11, page as usize, 4096, 0);
    r
}

/// The crypto broker of one run (section 14.12).
struct CryptoBroker {
    pid: usize,
    link: std::cell::Cell<Option<OwnedFd>>,
}

impl CryptoBroker {
    fn start(program: &[u8]) -> Result<CryptoBroker, Refusal> {
        let no = |m: &str| Refusal::Sandbox(format!("crypto broker: {m}"));
        let file = sealed_file(program).ok_or(no("sealed memfd"))?;
        let (ours, theirs) = pair().ok_or(no("connection"))?;
        let ours = high(ours.as_raw_fd()).ok_or(no("connection"))?;
        let theirs = high(theirs.as_raw_fd()).ok_or(no("connection"))?;
        let file = high(file.as_raw_fd()).ok_or(no("connection"))?;
        let parent = call(39, 0, 0, 0);
        // SAFETY: a fork. The child only makes system calls and never returns.
        let pid = unsafe { sc(56, 17, 0, 0, 0, 0) };
        if pid < 0 {
            return Err(no("process start"));
        }
        if pid == 0 {
            let t = raw(&theirs);
            let ok = call(157, 1, 9, 0) == 0
                && call(110, 0, 0, 0) == parent
                && call(33, t, 0, 0) == 0
                && call(33, t, 1, 0) == 1
                && chdir(c"/");
            if ok {
                close(2);
                let args = [p(c"segl-crypto-broker"), 0];
                let env = [p(c"BOTAN_THREAD_POOL_SIZE=none"), 0];
                // SAFETY: the path is an empty C string and both lists end with null.
                unsafe {
                    sc(
                        322,
                        raw(&file),
                        p(c""),
                        args.as_ptr() as usize,
                        env.as_ptr() as usize,
                        0x1000,
                    )
                };
            }
            die();
        }
        drop(theirs);

        let end = std::time::Instant::now() + std::time::Duration::from_secs(10);
        let mut mark = [0u8; 8];
        let mut got = 0;
        while got < 8 && ready(ours.as_raw_fd(), false, end) {
            match read_some(ours.as_raw_fd(), &mut mark[got..]) {
                Ok(n @ 1..) => got += n,
                _ => break,
            }
        }
        let b = CryptoBroker {
            pid: pid as usize,
            link: Some(ours).into(),
        };
        if &mark != b"SEGLCRY!" || !is_filtered(b.pid as u32) {
            return Err(no("it did not confine itself"));
        }
        Ok(b)
    }

    /// Ends the broker. Whether it refused a damaged request.
    fn finish(self) -> bool {
        self.link.take();
        let mut st = wait4(self.pid, 1);
        for _ in 0..500 {
            if st.is_some() {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(1));
            st = wait4(self.pid, 1);
        }
        st == Some(2 << 8)
    }
}

impl Drop for CryptoBroker {
    fn drop(&mut self) {
        // `J81`. Only a child that was not collected yet is signalled.
        if wait4(self.pid, 1).is_none() {
            call(62, self.pid, 9, 0);
            wait4(self.pid, 0);
        }
    }
}

#[cfg(test)]
pub fn exchange(a: &Path, b: &Path) {
    let a = CString::new(a.as_os_str().as_bytes()).unwrap();
    let b = CString::new(b.as_os_str().as_bytes()).unwrap();
    let cwd = -100isize as usize;
    // SAFETY: both are C strings. Flag 2 is RENAME_EXCHANGE.
    unsafe { sc(316, cwd, p(&a), cwd, p(&b), 2) };
}

/// Runs `f` in a child where `dir` is a private tmpfs of 64 KiB.
#[cfg(test)]
pub fn on_small_disk(dir: &Path, f: impl FnOnce() -> bool) -> bool {
    let at = CString::new(dir.as_os_str().as_bytes()).unwrap();
    let uid = format!("0 {} 1", call(102, 0, 0, 0)).into_bytes();
    let gid = format!("0 {} 1", call(107, 0, 0, 0)).into_bytes();
    // SAFETY: a fork. The child ends here.
    let pid = unsafe { sc(56, 17 | 0x1000_0000 | 0x20000, 0, 0, 0, 0) };
    if pid == 0 {
        let ok = put(c"/proc/self/setgroups", b"deny")
            && put(c"/proc/self/uid_map", &uid)
            && put(c"/proc/self/gid_map", &gid)
            && mount(c"none", &at, Some(c"tmpfs"), 0, Some(c"size=64k"))
            && f();
        end(if ok { 0 } else { 1 });
    }
    pid > 0 && wait4(pid as usize, 0) == Some(0)
}

/// Makes one call under the broker's filter.
#[cfg(test)]
pub fn broker_try(n: usize, a: [usize; 4]) -> u32 {
    try_under(filter::broker(None), n, a)
}

#[cfg(test)]
pub fn broker_try_tty(fd: u32, a: [usize; 4]) -> u32 {
    try_under(filter::broker(Some(fd)), 16, a)
}

#[cfg(test)]
fn try_under(f: Vec<Insn>, n: usize, a: [usize; 4]) -> u32 {
    // SAFETY: a fork. The child ends here.
    let pid = unsafe { sc(57, 0, 0, 0, 0, 0) };
    if pid == 0 {
        limit(RLIMIT_CORE, Some(1));
        if call(157, 38, 1, 0) != 0 || !install(&f) {
            end(100);
        }
        // SAFETY: the test passes no pointers.
        unsafe { sc(n, a[0], a[1], a[2], a[3], 0) };
        end(0);
    }
    wait4(pid as usize, 0).unwrap()
}
