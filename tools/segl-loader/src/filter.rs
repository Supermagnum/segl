//! The seccomp allowlist (`J28`).

/// One classic BPF instruction.
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct Insn {
    code: u16,
    jt: u8,
    jf: u8,
    k: u32,
}

const LOAD: u16 = 0x20;
const JEQ: u16 = 0x15;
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

pub fn build() -> Vec<Insn> {
    let mut f = vec![op(LOAD, 4), jeq(X86_64, 1, 0), op(RET, KILL)];
    for (nr, args) in RULES {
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
