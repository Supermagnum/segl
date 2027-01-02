//! Tests of the sandbox with small helper programs. Only test builds hold this file.

use std::os::fd::AsRawFd;

use crate::sys::{self, Layer};
use crate::{load, load_with, Admitted, Outcome, Refusal};

/// A static position-independent ELF file with one readable and executable segment.
pub fn elf(code: &[u8]) -> Vec<u8> {
    let len = 120 + code.len() as u64;
    let mut b = vec![0u8; 120];
    b[..7].copy_from_slice(b"\x7fELF\x02\x01\x01");
    b[16] = 3; // ET_DYN
    b[18] = 62; // x86-64
    b[20] = 1;
    b[24] = 120; // entry
    b[32] = 64; // program headers
    b[52] = 64;
    b[54] = 56;
    b[56] = 1;
    b[64] = 1; // PT_LOAD
    b[68] = 5; // read, execute
    b[96..104].copy_from_slice(&len.to_le_bytes());
    b[104..112].copy_from_slice(&len.to_le_bytes());
    b[113] = 0x10;
    b.extend_from_slice(code);
    b
}

#[derive(Default)]
pub struct Asm(pub Vec<u8>);
impl Asm {
    pub fn call(mut self, n: u32, args: &[u32]) -> Asm {
        let regs: [&[u8]; 6] = [
            &[0xbf],
            &[0xbe],
            &[0xba],
            &[0x41, 0xba],
            &[0x41, 0xb8],
            &[0x41, 0xb9],
        ];
        for (i, r) in regs.iter().enumerate() {
            self.0.extend_from_slice(r);
            self.0
                .extend_from_slice(&args.get(i).copied().unwrap_or(0).to_le_bytes());
        }
        self.0.push(0xb8);
        self.0.extend_from_slice(&n.to_le_bytes());
        self.0.extend_from_slice(&[0x0f, 0x05]);
        self
    }
    pub fn raw(mut self, b: &[u8]) -> Asm {
        self.0.extend_from_slice(b);
        self
    }
    pub fn exit(self, c: u32) -> Vec<u8> {
        elf(&self.call(231, &[c]).0)
    }
}

pub fn exits(c: u32) -> Vec<u8> {
    Asm::default().exit(c)
}

fn available() -> bool {
    match sys::run(&exits(0), None) {
        Ok(Outcome::Exit(0)) => true,
        Err(Refusal::Sandbox(_)) => false,
        o => panic!("{o:?}"),
    }
}

/// Runs `f` when this computer allows the sandbox. Otherwise checks the refusal.
pub fn sandbox(name: &str, f: impl FnOnce()) {
    if available() {
        f();
    } else {
        use std::io::Write;
        let _ = writeln!(std::io::stderr(), "NOT RUN: {name}");
        assert!(matches!(
            sys::run(&exits(0), None),
            Err(Refusal::Sandbox(_))
        ));
    }
}

fn run(p: &[u8]) -> Outcome {
    sys::run(p, None).unwrap()
}

#[test]
fn run8_refusal_when_unavailable() {
    if !available() {
        let r = load(b"x", |_| Ok(admitted(exits(0)))).unwrap_err();
        assert_eq!(r.exit_code(), 3);
        assert!(r.to_string().starts_with("L-SANDBOX"));
    }
}

#[test]
fn allowed_calls_work() {
    sandbox("allowed_calls_work", || {
        assert_eq!(run(&exits(0)), Outcome::Exit(0));
        assert_eq!(run(&exits(1)), Outcome::Exit(1));
        let p = Asm::default()
            .call(1, &[1, 0, 0])
            .call(1, &[2, 0, 0])
            .call(9, &[0, 8192, 3, 0x4022, u32::MAX, 0])
            .raw(&[0x48, 0x89, 0xc3]) // mov rbx, rax
            .raw(&[
                0x48, 0x89, 0xdf, 0xbe, 0, 0x10, 0, 0, 0x31, 0xd2, 0xb8, 10, 0, 0, 0, 0x0f, 0x05,
            ])
            .raw(&[
                0x48, 0x89, 0xdf, 0xbe, 0, 0x20, 0, 0, 0xb8, 11, 0, 0, 0, 0x0f, 0x05,
            ])
            .raw(&[0x89, 0xc7, 0xb8, 231, 0, 0, 0, 0x0f, 0x05]); // exit with munmap result
        assert_eq!(run(&elf(&p.0)), Outcome::Exit(0));
    });
}

#[test]
fn run6_forbidden_calls_end_the_process() {
    sandbox("run6_forbidden_calls_end_the_process", || {
        let cases: Vec<(&str, u32, Vec<u32>)> = vec![
            ("open", 2, vec![0, 0]),
            ("openat", 257, vec![0, 0]),
            ("socket", 41, vec![2, 1, 0]),
            ("execve", 59, vec![0, 0, 0]),
            ("execveat other descriptor", 322, vec![1, 0, 0, 0, 0x1000]),
            ("execveat with a path", 322, vec![3, 0, 0, 0, 0]),
            ("fork", 57, vec![]),
            ("clone", 56, vec![17]),
            ("clone3", 435, vec![]),
            ("ptrace", 101, vec![0]),
            ("mmap rwx", 9, vec![0, 4096, 7, 0x4022, u32::MAX, 0]),
            ("mmap exec", 9, vec![0, 4096, 5, 0x4022, u32::MAX, 0]),
            ("mmap shared", 9, vec![0, 4096, 3, 0x21, u32::MAX, 0]),
            ("mprotect rwx", 10, vec![0, 4096, 7]),
            ("mprotect exec", 10, vec![0, 4096, 5]),
            ("write 0", 1, vec![0, 0, 0]),
            ("write 3", 1, vec![3, 0, 0]),
            ("write 10", 1, vec![10, 0, 0]),
            ("read", 0, vec![0, 0, 0]),
            ("dup", 32, vec![1]),
            ("x32", 0x4000_0001, vec![1]),
        ];
        for (n, c, a) in cases {
            assert_eq!(
                run(&Asm::default().call(c, &a).exit(0)),
                Outcome::Forbidden,
                "{n}"
            );
        }
        // A call through the 32-bit entry.
        let p = Asm::default().raw(&[0xb8, 20, 0, 0, 0, 0xcd, 0x80]).exit(0);
        assert_eq!(run(&p), Outcome::Forbidden);
    });
}

#[test]
fn run6_program_descriptor_is_closed() {
    sandbox("run6_program_descriptor_is_closed", || {
        // The same call that started the program fails with EBADF.
        // The path is the zero byte at the end of the code.
        let p = Asm::default()
            .call(322, &[3, 0, 0, 0, 0x1000])
            .raw(&[0x48, 0x8d, 0x35, 18, 0, 0, 0]) // lea rsi, [rip+18]
            .raw(&[0xb8, 0x42, 1, 0, 0, 0x0f, 0x05])
            .raw(&[0xf7, 0xd8, 0x89, 0xc7, 0xb8, 231, 0, 0, 0, 0x0f, 0x05, 0]);
        assert_eq!(run(&elf(&p.0)), Outcome::Exit(9));
    });
}

#[test]
fn run6_inherited_descriptor_is_closed() {
    sandbox("run6_inherited_descriptor_is_closed", || {
        let f = std::fs::File::open("/dev/null").unwrap();
        let fd = sys::inheritable(f.as_raw_fd(), 50);
        assert_eq!(
            run(&Asm::default().call(1, &[fd, 0, 0]).exit(0)),
            Outcome::Forbidden
        );
        // The loader itself checks that nothing but 1, 2 and 3 is open.
        assert_eq!(run(&exits(0)), Outcome::Exit(0));
        sys::forget(fd);
    });
}

#[test]
fn run7_no_environment_and_no_arguments() {
    sandbox("run7_no_environment_and_no_arguments", || {
        // argc == 1, argv[0] is empty, argv[1] == 0, envp[0] == 0.
        let p = Asm::default()
            .raw(&[0x48, 0x8b, 0x3c, 0x24]) // mov rdi, [rsp]
            .raw(&[0x48, 0xff, 0xcf]) // dec rdi
            .raw(&[0x48, 0x8b, 0x44, 0x24, 0x08]) // mov rax, [rsp+8]
            .raw(&[0x0f, 0xb6, 0x00]) // movzx eax, byte [rax]
            .raw(&[0x48, 0x09, 0xc7]) // or rdi, rax
            .raw(&[0x48, 0x0b, 0x7c, 0x24, 0x10]) // or rdi, [rsp+16]
            .raw(&[0x48, 0x0b, 0x7c, 0x24, 0x18]) // or rdi, [rsp+24]
            .raw(&[0xb8, 231, 0, 0, 0, 0x0f, 0x05]);
        assert_eq!(run(&elf(&p.0)), Outcome::Exit(0));
    });
}

#[test]
fn memory_limit_holds() {
    sandbox("memory_limit_holds", || {
        let mut p = Asm::default().call(9, &[0, 1 << 30, 3, 0x4022, u32::MAX, 0]);
        for _ in 0..4 {
            p = p.call(9, &[0, 1 << 30, 3, 0x4022, u32::MAX, 0]);
        }
        let p = p.raw(&[0xf7, 0xd8, 0x89, 0xc7, 0xb8, 231, 0, 0, 0, 0x0f, 0x05]);
        assert_eq!(run(&elf(&p.0)), Outcome::Exit(12));
    });
}

#[test]
fn run8_each_missing_layer_is_refused() {
    sandbox("run8_each_missing_layer_is_refused", || {
        for l in Layer::ALL {
            let r = sys::run(&exits(0), Some(l));
            assert_eq!(r, Err(Refusal::Sandbox(l.name().into())), "{l:?}");
        }
    });
}

fn admitted(program: Vec<u8>) -> Admitted {
    Admitted {
        purpose: "test".into(),
        kind: "program".into(),
        profile: "server".into(),
        permissions: 0,
        grants: vec![],
        dependencies: 0,
        bridges: 0,
        hardening_off: 0,
        builds: 1,
        program,
    }
}

#[test]
fn run4_run5_refusals_start_nothing() {
    let never = |_: &[u8]| -> Result<Outcome, Refusal> { panic!("started") };
    let e = Refusal::Verify {
        text: "L-SIG".into(),
        exit: 3,
    };
    assert_eq!(load_with(b"x", |_| Err(e.clone()), never), Err(e));
    type Change = fn(&mut Admitted);
    let changes: [Change; 10] = [
        |a| a.purpose = "release".into(),
        |a| a.kind = "service".into(),
        |a| a.kind = "library".into(),
        |a| a.profile = "embedded".into(),
        |a| a.permissions = 1,
        |a| a.dependencies = 17,
        |a| a.bridges = 1,
        |a| a.hardening_off = 1,
        |a| a.builds = 2,
        |a| a.program[68] = 7, // writable and executable
    ];
    for c in changes {
        let mut a = admitted(exits(0));
        c(&mut a);
        let r = load_with(b"x", |_| Ok(a), never).unwrap_err();
        assert_eq!(r.exit_code(), 2);
    }
    // L-3 and L-7
    let other: [Change; 3] = [
        |a| a.program = b"#!/bin/sh\n".to_vec(),
        |a| a.program[16] = 2, // ET_EXEC
        |a| a.program[64] = 3, // PT_INTERP
    ];
    for c in other {
        let mut a = admitted(exits(0));
        c(&mut a);
        let r = load_with(b"x", |_| Ok(a), never).unwrap_err();
        assert_eq!(r.exit_code(), 3);
        assert!(r.to_string().starts_with("L-TARGET"));
    }
}

#[test]
fn run9_sealed_bytes_cannot_change() {
    assert!(sys::sealed_is_fixed(b"program"));
}

/// Adds a `PT_NOTE` header and the note for tasks.
pub fn noted(code: &[u8]) -> Vec<u8> {
    let mut b = elf(&[]);
    b.resize(176, 0);
    b[24] = 176;
    b[56] = 2;
    b.extend_from_slice(code);
    while b.len() % 4 != 0 {
        b.push(0);
    }
    let at = b.len() as u64;
    b.extend_from_slice(crate::filter::NOTE);
    let len = b.len() as u64;
    b[96..104].copy_from_slice(&len.to_le_bytes());
    b[104..112].copy_from_slice(&len.to_le_bytes());
    b[120] = 4;
    b[124] = 4;
    b[128..136].copy_from_slice(&at.to_le_bytes());
    b[152..160].copy_from_slice(&20u64.to_le_bytes());
    b[168] = 4;
    b
}

#[test]
fn run12_task_calls_need_the_note_and_stay_limited() {
    sandbox("run12_task_calls_need_the_note_and_stay_limited", || {
        let t = crate::filter::THREAD;
        let code = |n, a: &[u32]| Asm::default().call(n, a).call(231, &[0]).0;
        for (n, a) in [
            (228, vec![1, 0]),
            (230, vec![1, 1, 0]),
            (202, vec![0, 129, 1]),
        ] {
            assert_eq!(run(&noted(&code(n, &a))), Outcome::Exit(0));
            assert_eq!(run(&elf(&code(n, &a))), Outcome::Forbidden);
        }
        assert_eq!(run(&elf(&code(56, &[t]))), Outcome::Forbidden);
        for (n, a) in [
            (56, vec![17]),
            (56, vec![t | 0x1000_0000]),
            (56, vec![0x100]),
            (57, vec![]),
            (435, vec![]),
            (228, vec![0, 0]),
            (230, vec![1, 0, 0]),
            (202, vec![0, 0, 0]),
            (317, vec![1, 0, 0]),
            (157, vec![38, 1]),
            (2, vec![0, 0]),
        ] {
            assert_eq!(run(&noted(&code(n, &a))), Outcome::Forbidden, "{n} {a:?}");
        }
    });
}

#[test]
fn helper_sandbox_forbids_files_network_and_processes() {
    sandbox("helper", helper_sandbox);
}

fn helper_sandbox() {
    let t = |n, a| sys::confined_try(None, n, a);
    assert_eq!(t(12, [0; 4]), 0, "brk is allowed");
    for (n, a) in [
        (2, [0; 4]),             // open
        (257, [0; 4]),           // openat
        (41, [2, 1, 0, 0]),      // socket
        (56, [17, 0, 0, 0]),     // clone
        (57, [0; 4]),            // fork
        (59, [0; 4]),            // execve
        (101, [0; 4]),           // ptrace
        (62, [0; 4]),            // kill
        (1, [2, 0, 0, 0]),       // write elsewhere
        (0, [200, 0, 0, 0]),     // read elsewhere
        (9, [0, 4096, 7, 0x22]), // executable memory
        (10, [0, 4096, 5, 0]),   // executable memory
    ] {
        assert_eq!(t(n, a) & 0x7f, 31, "call {n}");
    }
    for l in [
        Layer::Limits,
        Layer::Descriptors,
        Layer::NoNewPrivs,
        Layer::Landlock,
        Layer::User,
        Layer::Mount,
        Layer::Pid,
        Layer::Net,
        Layer::Ipc,
        Layer::Root,
    ] {
        assert_eq!(sys::confined_try(Some(l), 12, [0; 4]) >> 8, 100, "{l:?}");
    }
    assert!(!crate::helper_is_confined(std::process::id()));
}
