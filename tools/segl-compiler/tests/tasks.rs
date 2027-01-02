//! Tasks and time. Passing these tests does not prove that there are no race conditions.
#![cfg(all(target_os = "linux", target_arch = "x86_64"))]

use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use segl_compiler::native::{link_tests, Entry};
use segl_compiler::sir::*;
use segl_compiler::{lower_path, recheck, run_in_order, End, Order};

/// Runs of each native test and the time each may take.
const RUNS: usize = 5;
const LIMIT: Duration = Duration::from_secs(10);

fn root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..")
}

struct Tmp(PathBuf);
impl Tmp {
    fn new() -> Tmp {
        static N: AtomicUsize = AtomicUsize::new(0);
        let d = std::env::temp_dir().join(format!(
            "seglc-tasks-{}-{}",
            std::process::id(),
            N.fetch_add(1, Ordering::SeqCst)
        ));
        fs::create_dir_all(&d).unwrap();
        Tmp(d)
    }
    fn prog(&self, body: &str) -> Program {
        let p = self.0.join("t.segl");
        fs::write(&p, format!("container body Test\n{body}\nend\n")).unwrap();
        lower_path(&p).unwrap_or_else(|e| panic!("{e:?}"))
    }
}
impl Drop for Tmp {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn entries(p: &Program) -> Vec<usize> {
    let mut v: Vec<usize> = (0..p.functions.len())
        .filter(|&i| p.functions[i].kind == FnKind::Test)
        .collect();
    v.extend(p.main);
    v
}

fn native(exe: &Path, n: usize) -> End {
    let mut c = loop {
        match Command::new(exe)
            .arg(n.to_string())
            .stderr(Stdio::piped())
            .spawn()
        {
            Err(e) if e.kind() == std::io::ErrorKind::ExecutableFileBusy => {
                std::thread::yield_now()
            }
            r => break r.unwrap(),
        }
    };
    let t = Instant::now();
    let st = loop {
        if let Some(s) = c.try_wait().unwrap() {
            break s;
        }
        if t.elapsed() > LIMIT {
            c.kill().unwrap();
            c.wait().unwrap();
            panic!("time limit reached");
        }
        std::thread::sleep(Duration::from_millis(1));
    };
    let mut err = String::new();
    c.stderr.take().unwrap().read_to_string(&mut err).unwrap();
    match (st.code(), err.trim_end()) {
        (Some(0), "") => End::Normal,
        (Some(1), "") => End::Failed,
        (Some(1), e) => End::Fault(e.into()),
        _ => panic!("{st:?}: {err}"),
    }
}

fn link(t: &Tmp, p: &Program) -> PathBuf {
    let exe = t.0.join("prog");
    let _ = fs::remove_file(&exe);
    let es: Vec<Entry> = entries(p).into_iter().map(Entry).collect();
    link_tests(p, &es, &exe).unwrap();
    exe
}

fn list(d: &Path) -> Vec<PathBuf> {
    let mut v: Vec<PathBuf> = fs::read_dir(d)
        .unwrap()
        .map(|e| e.unwrap().path())
        .collect();
    v.sort();
    v
}

/// Every stored test with tasks or a clock has one possible outcome.
#[test]
fn stored_tests_agree_in_every_order() {
    let mut files = list(&root().join("tests/run"));
    files.extend(list(&root().join("tests/projects")));
    files.push(root().join("examples/two_tasks"));
    let mut seen = 0;
    for f in files {
        let Ok(p) = lower_path(&f) else { continue };
        if !p.needs_tasks() {
            continue;
        }
        seen += 1;
        let t = Tmp::new();
        let exe = link(&t, &p);
        for (n, i) in entries(&p).into_iter().enumerate() {
            let want = run_in_order(&p, i, Order::Forward).unwrap();
            for o in Order::ALL {
                assert_eq!(
                    run_in_order(&p, i, o).unwrap(),
                    want,
                    "{} {o:?}",
                    f.display()
                );
            }
            for _ in 0..RUNS {
                assert_eq!(native(&exe, n), want, "{}", f.display());
            }
        }
    }
    assert!(seen >= 8);
}

const FIRST: &str = "protected W is
   who: i32 := 0
   fn claim(&mut self, k: i32) is
      if self.who == 0 then
         self.who := k
      end
   end
   fn get(&self) -> i32 is
      return self.who
   end
end
task A is
   W.claim(1)
end
task B is
   W.claim(2)
end
";

/// The winner depends on the order. Only the rule that one of them won holds everywhere.
#[test]
fn the_order_decides_a_race() {
    let t = Tmp::new();
    let wait = "loop every 1ms\nif W.get() != 0 then\nbreak\nend\nend\n";
    let p = t.prog(&format!(
        "{FIRST}test \"a won\" is\n{wait}assert(W.get() == 1)\nend"
    ));
    let i = entries(&p)[0];
    assert_eq!(run_in_order(&p, i, Order::First).unwrap(), End::Normal);
    assert!(matches!(
        run_in_order(&p, i, Order::Backward).unwrap(),
        End::Fault(_)
    ));
    for o in Order::ALL {
        assert_eq!(
            run_in_order(&p, i, o).unwrap(),
            run_in_order(&p, i, o).unwrap()
        );
    }
    let p = t.prog(&format!(
        "{FIRST}test \"one won\" is\n{wait}assert(W.get() == 1 or W.get() == 2)\nend"
    ));
    let exe = link(&t, &p);
    for o in Order::ALL {
        assert_eq!(run_in_order(&p, entries(&p)[0], o).unwrap(), End::Normal);
    }
    for _ in 0..RUNS {
        assert_eq!(native(&exe, 0), End::Normal);
    }
}

#[test]
fn a_task_has_its_own_stack_limit() {
    let t = Tmp::new();
    let p = t.prog("fn f(n: i64) -> i64 is\nreturn f(n + 1) + 1\nend\ntask A stack 16384 is\nlet x := f(0)\nend\ntest \"t\" is\nloop every 1ms\nend\nend");
    let exe = link(&t, &p);
    assert!(matches!(native(&exe, 0), End::Fault(f) if f.starts_with("F-POOL")));
}

#[test]
fn missed_starts_are_skipped() {
    assert_eq!(next_start(100, 10, 105), (110, 0));
    assert_eq!(next_start(100, 10, 110), (110, 0));
    assert_eq!(next_start(100, 10, 111), (120, 1));
    assert_eq!(next_start(100, 10, 135), (140, 3));
    assert_eq!(next_start(100, 0, 135), (135, 0));
    // The inner loop takes longer than the outer period.
    let t = Tmp::new();
    let p = t.prog("test \"t\" is\nlet a := Instant.now()\nlet mut n := 0\nloop every 10ms\nn += 1\nif n == 2 then\nbreak\nend\nlet mut k := 0\nloop every 25ms\nk += 1\nif k == 2 then\nbreak\nend\nend\nend\nassert(Instant.now() - a == 30ms)\nend");
    let tr = segl_compiler::trace(&p, 0).unwrap();
    assert_eq!(tr.missed, 2);
    assert_eq!(run_in_order(&p, 0, Order::Forward).unwrap(), End::Normal);
}

#[test]
fn only_programs_with_tasks_carry_the_note() {
    let t = Tmp::new();
    let has = |b: Vec<u8>| b.windows(5).any(|w| w == b"Segl\0");
    let p = t.prog("protected C is\nn: i32 := 0\nfn g(&self) -> i32 is\nreturn self.n\nend\nend\ntest \"t\" is\nlet x := C.g()\nend");
    assert!(!p.needs_tasks());
    assert!(!has(fs::read(link(&t, &p)).unwrap()));
    let p = t.prog("task A is\nend\ntest \"t\" is\nend");
    assert!(has(fs::read(link(&t, &p)).unwrap()));
}

#[test]
fn faulty_task_sir_is_refused() {
    let t = Tmp::new();
    let good =
        t.prog("protected C is\nfn g(&self) is\nend\nend\ntask A is\nend\ntest \"t\" is\nend");
    recheck(&good).unwrap();
    let pos = good.functions[0].pos;
    let call = |c: Callee, args: Vec<Op>| Inst {
        kind: InstKind::Call {
            dst: Place::new(0),
            callee: c,
            args,
        },
        pos,
    };
    let mut p = good.clone();
    p.shared.tasks.push(p.shared.tasks[0].clone());
    assert!(recheck(&p).is_err());
    let mut p = good.clone();
    p.shared.tasks[0].f = 0;
    assert!(recheck(&p).is_err());
    let mut p = good.clone();
    let f = p.shared.tasks[0].f;
    p.functions[1].blocks[0]
        .insts
        .insert(0, call(Callee::Fn(f), vec![]));
    assert!(recheck(&p).is_err());
    let mut p = good.clone();
    let z = Op::Const(Const::Int(0, Ty::Int(IntK::Inst)));
    p.functions[0].blocks[0]
        .insts
        .insert(0, call(Callee::Sys(Sys::Tick), vec![z.clone(), z]));
    assert!(recheck(&p).is_err());
}

#[test]
fn task_runtime_follows_the_unsafe_rule() {
    let dir = root().join("tools/segl-rt");
    let t = Tmp::new();
    let o = Command::new("cargo")
        .env("CARGO_TARGET_DIR", &t.0)
        .env("RUSTFLAGS", "--cfg tasks --cfg count")
        .current_dir(&dir)
        .args([
            "clippy",
            "--offline",
            "--",
            "-D",
            "clippy::undocumented_unsafe_blocks",
            "-D",
            "clippy::missing_safety_doc",
        ])
        .output()
        .unwrap();
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    assert!(!fs::read_to_string(dir.join("src/sync.rs"))
        .unwrap()
        .contains("unsafe"));
}

/// Links the task runtime with a stand-in for generated code that tries `clone`.
#[test]
fn threads_cannot_be_created_after_the_seal() {
    use std::os::unix::process::ExitStatusExt;
    let t = Tmp::new();
    let rt = root().join("tools/segl-rt/src/lib.rs");
    let run = |c: &mut Command| {
        let o = c.current_dir(&t.0).output().unwrap();
        assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    };
    run(Command::new("rustc")
        .args([
            "--crate-type",
            "lib",
            "--edition",
            "2021",
            "--emit",
            "obj",
            "-C",
            "panic=abort",
            "-C",
            "opt-level=2",
            "-C",
            "relocation-model=pic",
            "--cfg",
            "tasks",
            "-o",
            "rt.o",
        ])
        .arg(rt));
    for seal in [false, true] {
        let s = if seal { "call segl_rt_seal\n" } else { "" };
        // A thread made here exits at once. The caller then ends with 0.
        fs::write(t.0.join("p.s"), format!(".intel_syntax noprefix\n.text\n.globl segl_start\nsegl_start:\nsub rsp, 8\n{s}mov eax, 56\nmov edi, 0x50f00\nlea rsi, [rip+top]\nxor edx, edx\nxor r10d, r10d\nxor r8d, r8d\nsyscall\ntest rax, rax\njnz 1f\nmov eax, 60\nxor edi, edi\nsyscall\n1:\nxor eax, eax\nadd rsp, 8\nret\n.bss\n.balign 16\n.skip 4096\ntop:\n.skip 16\n.section .note.GNU-stack,\"\",@progbits\n")).unwrap();
        run(Command::new("as").args(["p.s", "-o", "p.o"]));
        run(Command::new("ld").args([
            "-pie",
            "--no-dynamic-linker",
            "-static",
            "-e",
            "_start",
            "-o",
            "out",
            "rt.o",
            "p.o",
        ]));
        let st = loop {
            match Command::new(t.0.join("out")).status() {
                Err(e) if e.kind() == std::io::ErrorKind::ExecutableFileBusy => {
                    std::thread::yield_now()
                }
                r => break r.unwrap(),
            }
        };
        if seal {
            assert_eq!(st.signal(), Some(31));
        } else {
            assert_eq!(st.code(), Some(0));
        }
    }
}

/// Several receivers share one channel. Each message arrives exactly once.
#[test]
fn receivers_share_a_channel() {
    let t = Tmp::new();
    let take = |n: &str| {
        format!("task {n} is\nloop\nselect\nwhen v := C.receive() => T.add(v)\nwhen v := D.receive() => T.add(v)\nwithin 5s => return\nend\nend\nend\n")
    };
    let p = t.prog(&format!(
        "channel C: i32 capacity 1\nchannel D: i32 capacity 3\nprotected T is\nn: i32 := 0\nfn add(&mut self, k: i32) is\nself.n += k\nend\nfn get(&self) -> i32 is\nreturn self.n\nend\nend\n{}{}test \"t\" is\nfor i in 1 .. 400 loop\nif i % 2 == 0 then\nassert(C.send(i, 5s).is_ok())\nelse\nassert(D.send(i, 5s).is_ok())\nend\nend\nloop every 1ms\nif T.get() >= 80200 then\nbreak\nend\nend\nassert(T.get() == 80200)\nend",
        take("A"),
        take("B")
    ));
    let exe = link(&t, &p);
    for o in Order::ALL {
        assert_eq!(run_in_order(&p, entries(&p)[0], o).unwrap(), End::Normal);
    }
    for _ in 0..RUNS {
        assert_eq!(native(&exe, 0), End::Normal);
    }
}

#[test]
fn values_left_in_channels_are_freed() {
    let t = Tmp::new();
    let head = "channel C: String capacity 1\nfn s() -> String is\nlet mut r := String.new()\nr.push_str(\"abc\")\nreturn r\nend\n";
    let body = "test \"t\" is\nlet _ := C.send(s(), 0ms)\nlet _ := C.send(s(), 1ms)\nselect\nwithin 2ms => ()\nend\nend";
    let p = t.prog(&format!("{head}{body}"));
    let tr = segl_compiler::trace(&p, entries(&p)[0]).unwrap();
    assert!(tr.allocations >= 2 && tr.live == 0);
    assert_eq!(native(&link(&t, &p), 0), End::Normal);
    // A task that still waits to send holds a value when `main` ends.
    let p = t.prog(&format!("{head}task A is\nlet _ := C.send(s(), 0ms)\nlet _ := C.send(s(), 5s)\nend\ntest \"t\" is\nselect\nwithin 2ms => ()\nend\nend"));
    for o in Order::ALL {
        assert_eq!(run_in_order(&p, entries(&p)[0], o).unwrap(), End::Normal);
    }
}

#[test]
fn faulty_channel_sir_is_refused() {
    let t = Tmp::new();
    let good = t.prog("channel C: String capacity 1\nchannel D: i32 capacity 1\nprotected O is\nfn g(&self) is\nend\nend\ntest \"t\" is\nlet _ := C.send(String.new(), 0ms)\nlet _ := C.receive(0ms)\nend");
    recheck(&good).unwrap();
    let edit = |f: &dyn Fn(&mut Callee, &mut Vec<Op>)| {
        let mut p = good.clone();
        for i in p
            .functions
            .iter_mut()
            .flat_map(|f| &mut f.blocks)
            .flat_map(|b| &mut b.insts)
        {
            if let InstKind::Call { callee, args, .. } = &mut i.kind {
                f(callee, args);
            }
        }
        p
    };
    let cases = [
        edit(&|c, _| {
            if *c == Callee::Sys(Sys::Send(0)) {
                *c = Callee::Sys(Sys::Send(1));
            }
        }),
        edit(&|c, _| {
            if *c == Callee::Sys(Sys::Receive(0)) {
                *c = Callee::Sys(Sys::Receive(1));
            }
        }),
        edit(&|c, _| {
            if *c == Callee::Sys(Sys::Receive(0)) {
                *c = Callee::Sys(Sys::Receive(9));
            }
        }),
        edit(&|c, a| {
            if *c == Callee::Sys(Sys::Send(0)) {
                if let Op::Move(p) = a[0].clone() {
                    a[0] = Op::Load(p);
                }
            }
        }),
        edit(&|c, a| {
            if *c == Callee::Sys(Sys::Receive(0)) {
                *c = Callee::Sys(Sys::Select(vec![9]));
                a.insert(0, a[0].clone());
            }
        }),
    ];
    for (n, p) in cases.iter().enumerate() {
        assert!(recheck(p).is_err(), "case {n}");
    }
    let mut p = good.clone();
    p.shared.channels[0].ty = Ty::Str;
    assert!(recheck(&p).is_err());
    let mut p = good.clone();
    let g = p.shared.objects[0].fns[0];
    let pos = p.functions[g].pos;
    p.functions[g].blocks[0].insts.insert(
        0,
        Inst {
            kind: InstKind::Call {
                dst: Place::new(0),
                callee: Callee::Sys(Sys::Receive(0)),
                args: vec![],
            },
            pos,
        },
    );
    assert!(recheck(&p).is_err());
}
