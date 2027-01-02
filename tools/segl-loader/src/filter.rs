//! The seccomp allowlist (`J28`).

/// One classic BPF instruction.
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct Insn {
    pub code: u16,
    pub jt: u8,
    pub jf: u8,
    pub k: u32,
}

const LOAD: u16 = 0x20;
const JEQ: u16 = 0x15;
const JGE: u16 = 0x35;
const RET: u16 = 0x06;
const ALLOW: u32 = 0x7fff_0000;
const KILL: u32 = 0x8000_0000; // SECCOMP_RET_KILL_PROCESS
const X86_64: u32 = 0xc000_003e;

/// Descriptor that holds the program until it starts.
pub const PROGRAM_FD: u32 = 3;

/// For each allowed call, the arguments that must have one of the given values.
/// An argument is compared in full, all 64 bits.
type Rule = (u32, &'static [(u32, &'static [u32])]);

const RULES: &[Rule] = &[
    // write: fault reports go to standard output or standard error.
    (1, &[(0, &[1, 2])]),
    // mmap: fresh private memory, readable and writable, never executable.
    (9, &[(0, &[0]), (2, &[3]), (3, &[0x4022])]),
    // mprotect: only to take all access away, for a guard page.
    (10, &[(2, &[0])]),
    // munmap: frees large blocks.
    (11, &[]),
    // exit_group: ends the program.
    (231, &[]),
    // execveat: starts the program. The descriptor is closed by that start.
    (322, &[(0, &[PROGRAM_FD]), (4, &[0x1000])]),
];

/// The flags of a thread: shared memory, files, signals and thread group.
pub const THREAD: u32 = 0x50f00;

/// Added for programs with tasks or a clock (`J30`).
const TASK_RULES: &[Rule] = &[
    // clone: starts the tasks. Only threads, never a new process.
    (56, &[(0, &[THREAD])]),
    // exit: ends one task.
    (60, &[]),
    // futex: private wait and wake, for locks.
    (202, &[(1, &[137, 129])]),
    // clock_gettime: the monotonic clock.
    (228, &[(0, &[1])]),
    // clock_nanosleep: waits on the monotonic clock until a fixed time.
    (230, &[(0, &[1]), (1, &[1])]),
    // seccomp: the runtime forbids `clone` in all threads before `main`.
    (317, &[(0, &[1]), (1, &[1])]),
];

/// The ELF note that asks for `TASK_RULES`.
pub const NOTE: &[u8] = b"\x05\0\0\0\0\0\0\0\x01\0\0\0Segl\0\0\0\0";

fn op(code: u16, k: u32) -> Insn {
    Insn {
        code,
        jt: 0,
        jf: 0,
        k,
    }
}
fn jeq(k: u32, jt: u8, jf: u8) -> Insn {
    Insn {
        code: JEQ,
        jt,
        jf,
        k,
    }
}

/// For the signature helper (`J33`). No files, no network, no new processes.
const HELPER_RULES: &[Rule] = &[
    // read: the request.
    (0, &[(0, &[0])]),
    // write: the answer.
    (1, &[(0, &[1])]),
    // mmap: private anonymous memory without execute permission.
    (9, &[(2, &[0, 1, 3]), (3, &[0x22, 0x4022, 0x20022])]),
    // mprotect: never executable.
    (10, &[(2, &[0, 1, 3])]),
    // munmap, brk, mremap, madvise: the memory allocator of the C library.
    (11, &[]),
    (12, &[]),
    (25, &[]),
    (28, &[]),
    // rt_sigreturn: returns from a signal handler.
    (15, &[]),
    // futex: locks inside the C and C++ libraries.
    (202, &[]),
    // exit_group: ends the helper.
    (231, &[]),
    // getrandom: randomness that Botan may ask for.
    (318, &[]),
];

/// The connection to the broker (`J40`).
pub const LINK_FD: u32 = 4;

/// Added for programs with a broker.
const LINK_RULES: &[Rule] = &[
    // read: answers of the broker.
    (0, &[(0, &[LINK_FD])]),
    // write: fault reports and requests to the broker.
    (1, &[(0, &[1, 2, LINK_FD])]),
];

/// The connection to the crypto broker (`J75`).
pub const CRYPTO_FD: u32 = 5;

const CRYPTO_RULES: &[Rule] = &[
    (0, &[(0, &[LINK_FD, CRYPTO_FD])]),
    (1, &[(0, &[1, 2, LINK_FD, CRYPTO_FD])]),
];

pub fn with_crypto(tasks: bool) -> Vec<Insn> {
    let more: &[Rule] = if tasks { TASK_RULES } else { &[] };
    compile(CRYPTO_RULES.iter().chain(&RULES[1..]).chain(more))
}

/// Where the broker keeps a view of its own descriptors.
pub const OWN_FD: u32 = 250;

/// For the broker (`J41`). No sockets, no new programs or processes.
const BROKER_RULES: &[Rule] = &[
    (0, &[]),               // read
    (1, &[]),               // write
    (3, &[]),               // close
    (5, &[]),               // fstat
    (74, &[]),              // fsync
    (263, &[(2, &[0])]),    // unlinkat, files only
    (271, &[]),             // ppoll
    (316, &[(4, &[0, 1])]), // renameat2, plain or without replacing
    (437, &[]),             // openat2
    // openat: only to reopen a file that was looked at, for reading.
    (257, &[(0, &[OWN_FD]), (2, &[0x80900])]),
    (228, &[]), // clock_gettime
    (318, &[]), // getrandom
    (9, &[(2, &[0, 1, 3]), (3, &[0x22, 0x4022, 0x20022])]),
    (10, &[(2, &[0, 1, 3])]),
    (11, &[]),
    (12, &[]),
    (25, &[]),
    (28, &[]),
    (15, &[]),
    (202, &[]),
    (231, &[]),
];

pub fn brokered(tasks: bool) -> Vec<Insn> {
    let more: &[Rule] = if tasks { TASK_RULES } else { &[] };
    compile(LINK_RULES.iter().chain(&RULES[1..]).chain(more))
}

pub fn broker(tty: Option<u32>) -> Vec<Insn> {
    let mut f = compile(BROKER_RULES.iter());
    if let Some(fd) = tty {
        f.pop();
        // ioctl: only reading and setting the modes of the input terminal (`J55`).
        f.extend([
            op(LOAD, 0),
            jeq(16, 0, 14),
            op(LOAD, 20),
            jeq(0, 1, 0),
            op(RET, KILL),
            op(LOAD, 16),
            jeq(fd, 1, 0),
            op(RET, KILL),
            op(LOAD, 28),
            jeq(0, 1, 0),
            op(RET, KILL),
            op(LOAD, 24),
            jeq(0x5401, 2, 0),
            jeq(0x5402, 1, 0),
            op(RET, KILL),
            op(RET, ALLOW),
            op(RET, KILL),
        ]);
    }
    f.pop();
    // fchmod: only read, write and execute bits (`J49`).
    f.extend([
        op(LOAD, 0),
        jeq(91, 0, 7),
        op(LOAD, 28),
        jeq(0, 1, 0),
        op(RET, KILL),
        op(LOAD, 24),
        Insn {
            code: JGE,
            jt: 0,
            jf: 1,
            k: 0o1000,
        },
        op(RET, KILL),
        op(RET, ALLOW),
        op(RET, KILL),
    ]);
    f
}

pub fn build(tasks: bool) -> Vec<Insn> {
    let more: &[Rule] = if tasks { TASK_RULES } else { &[] };
    compile(RULES.iter().chain(more))
}

pub fn helper() -> Vec<Insn> {
    compile(HELPER_RULES.iter())
}

fn compile<'a>(rules: impl Iterator<Item = &'a Rule>) -> Vec<Insn> {
    let mut f = vec![op(LOAD, 4), jeq(X86_64, 1, 0), op(RET, KILL)];
    for (nr, args) in rules {
        let mut body = Vec::new();
        for (i, values) in *args {
            let at = 16 + 8 * i;
            body.extend([op(LOAD, at + 4), jeq(0, 1, 0), op(RET, KILL), op(LOAD, at)]);
            let n = values.len();
            for (j, v) in values.iter().enumerate() {
                // A match jumps over the other comparisons and the refusal.
                body.push(jeq(*v, (n - j) as u8, 0));
            }
            body.push(op(RET, KILL));
        }
        body.push(op(RET, ALLOW));
        f.push(op(LOAD, 0));
        f.push(jeq(*nr, 0, body.len() as u8));
        f.extend(body);
    }
    f.push(op(RET, KILL));
    f
}
