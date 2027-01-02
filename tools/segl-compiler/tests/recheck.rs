//! The second check on finished SIR, unreachable code, drop order and leaks.

use std::fs;
use std::path::PathBuf;
use std::process::Command;
use std::sync::atomic::{AtomicUsize, Ordering};

use segl_compiler::native::{link_traced, Entry};
use segl_compiler::sir::*;
use segl_compiler::{check_sir, lower_path, recheck, run_sir, trace, INTERNAL};

struct Tmp(PathBuf);
impl Tmp {
    fn new() -> Tmp {
        static N: AtomicUsize = AtomicUsize::new(0);
        let d = std::env::temp_dir().join(format!(
            "seglc-recheck-{}-{}",
            std::process::id(),
            N.fetch_add(1, Ordering::SeqCst)
        ));
        fs::create_dir_all(&d).unwrap();
        Tmp(d)
    }
    fn file(&self, body: &str) -> PathBuf {
        let p = self.0.join("t.segl");
        fs::write(&p, format!("container body Test\n{body}\nend\n")).unwrap();
        p
    }
}
impl Drop for Tmp {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

const P: Pos = Pos { line: 1, column: 1 };
const I: Ty = Ty::Int(IntK::I32);
fn pl(s: usize) -> Place {
    Place::new(s)
}
fn ld(s: usize) -> Op {
    Op::Load(pl(s))
}
fn mv(s: usize) -> Op {
    Op::Move(pl(s))
}
fn int(v: i128) -> Op {
    Op::Const(Const::Int(v, I))
}
fn set(s: usize, src: Op) -> InstKind {
    InstKind::Assign { dst: pl(s), src }
}
fn new(s: usize) -> InstKind {
    InstKind::Call {
        dst: pl(s),
        callee: Callee::Builtin(Builtin::StrNew),
        args: vec![],
    }
}
fn drop_(slot: usize) -> InstKind {
    InstKind::Drop { slot }
}
fn end(slot: usize) -> InstKind {
    InstKind::End { slot }
}
fn ret() -> InstKind {
    InstKind::Return(Op::Const(Const::Unit))
}
fn br(yes: usize, no: usize) -> InstKind {
    InstKind::Branch {
        cond: Op::Const(Const::Bool(true)),
        yes,
        no,
    }
}
fn borrow(d: usize, s: usize) -> InstKind {
    InstKind::Borrow {
        dst: pl(d),
        place: pl(s),
        mutable: false,
    }
}
fn add(d: usize, a: Op, b: Op) -> InstKind {
    InstKind::Arith {
        dst: pl(d),
        op: Arith::Add,
        mode: Mode::Trap,
        kind: IntK::I32,
        a,
        b,
    }
}
fn ovf(a: Op, b: Op) -> InstKind {
    InstKind::CheckOverflow {
        op: Arith::Add,
        kind: IntK::I32,
        a,
        b,
    }
}
fn div(d: usize, a: Op, b: Op) -> InstKind {
    InstKind::Arith {
        dst: pl(d),
        op: Arith::Div,
        mode: Mode::Wrap,
        kind: IntK::I32,
        a,
        b,
    }
}
fn pair() -> Ty {
    Ty::Tuple(vec![Ty::String, Ty::String])
}
fn mkpair(d: usize, a: usize, b: usize) -> InstKind {
    InstKind::Make {
        dst: pl(d),
        variant: None,
        fields: vec![mv(a), mv(b)],
    }
}
fn part(s: usize, i: usize) -> Op {
    Op::Move(pl(s).with(Proj::Field(i)))
}

// Slots: 0-2 String, 3 pair, 4-5 i32, 6 &i32, 7 [i32; 2], 8 usize, 9 range.
fn prog(blocks: Vec<Vec<InstKind>>) -> Program {
    let tys = [
        Ty::String,
        Ty::String,
        Ty::String,
        pair(),
        I,
        I,
        Ty::reference(false, I),
        Ty::Array(Box::new(I), 2),
        Ty::Int(IntK::Usize),
        Ty::Def(0),
    ];
    Program {
        name: "T".into(),
        version: "0.0.0".into(),
        file: "t".into(),
        path: "t".into(),
        kind: Kind::TestFile,
        defs: vec![Def {
            name: "R".into(),
            kind: DefKind::Range {
                base: IntK::I32,
                lo: 0,
                hi: 9,
            },
            copy: true,
            pos: P,
        }],
        functions: vec![Function {
            name: "t".into(),
            kind: FnKind::Test,
            params: 0,
            ret: Ty::Unit,
            ret_from: None,
            slots: tys
                .into_iter()
                .map(|ty| Slot {
                    name: "x".into(),
                    ty,
                    mutable: true,
                    temp: true,
                    pos: P,
                })
                .collect(),
            blocks: blocks
                .into_iter()
                .map(|b| Block {
                    insts: b.into_iter().map(|kind| Inst { kind, pos: P }).collect(),
                })
                .collect(),
            pos: P,
            dead: vec![],
        }],
        main: None,
        shared: Default::default(),
    }
}
fn arr() -> Vec<InstKind> {
    vec![
        InstKind::Make {
            dst: pl(7),
            variant: None,
            fields: vec![int(1), int(2)],
        },
        set(8, Op::Const(Const::Int(1, Ty::Int(IntK::Usize)))),
    ]
}
fn bnd() -> InstKind {
    InstKind::CheckBounds {
        idx: ld(8),
        place: pl(7),
    }
}
fn idx() -> InstKind {
    set(4, Op::Load(pl(7).with(Proj::Index(8))))
}
fn conv() -> InstKind {
    InstKind::Convert {
        dst: pl(9),
        a: ld(4),
        checked: false,
    }
}
fn rng() -> InstKind {
    InstKind::CheckRange {
        val: ld(4),
        lo: 0,
        hi: 9,
    }
}
fn with(mut a: Vec<InstKind>, b: Vec<InstKind>) -> Vec<InstKind> {
    a.extend(b);
    a
}

#[test]
fn sound_sir_is_accepted() {
    let good = vec![
        vec![vec![new(0), set(1, mv(0)), drop_(1), ret()]],
        vec![
            vec![new(0), br(1, 2)],
            vec![set(1, mv(0)), drop_(1), InstKind::Jump(3)],
            vec![InstKind::Jump(3)],
            vec![drop_(0), ret()],
        ],
        vec![vec![
            new(0),
            new(1),
            mkpair(3, 0, 1),
            set(2, part(3, 0)),
            drop_(2),
            drop_(3),
            ret(),
        ]],
        vec![vec![
            set(4, int(1)),
            borrow(6, 4),
            set(5, Op::Load(pl(6).with(Proj::Deref))),
            end(4),
            ret(),
        ]],
        vec![vec![
            set(4, int(1)),
            ovf(ld(4), int(1)),
            add(5, ld(4), int(1)),
            InstKind::CheckDivZero { val: ld(4) },
            div(5, int(8), ld(4)),
            rng(),
            conv(),
            ret(),
        ]],
        vec![with(arr(), vec![bnd(), idx(), ret()])],
    ];
    for g in good {
        let p = prog(g);
        check_sir(&p).unwrap();
        recheck(&p).unwrap();
    }
}

#[test]
fn faulty_sir_is_refused() {
    let cases: Vec<(&str, Vec<Vec<InstKind>>)> = vec![
        // Each owned value is dropped or moved exactly once.
        ("not dropped", vec![vec![new(0), ret()]]),
        (
            "not dropped",
            vec![vec![new(0), br(1, 2)], vec![drop_(0), ret()], vec![ret()]],
        ),
        ("not dropped", vec![vec![new(0), new(0), drop_(0), ret()]]),
        ("not dropped", vec![vec![new(0), end(0), ret()]]),
        (
            "not dropped",
            vec![
                vec![InstKind::Jump(1)],
                vec![new(0), br(1, 2)],
                vec![drop_(0), ret()],
            ],
        ),
        (
            "copied",
            vec![vec![new(0), set(1, ld(0)), drop_(0), drop_(1), ret()]],
        ),
        // No use after a move or a drop.
        (
            "after it was moved or dropped",
            vec![vec![
                new(0),
                set(1, mv(0)),
                set(2, mv(0)),
                drop_(1),
                drop_(2),
                ret(),
            ]],
        ),
        (
            "after it was moved or dropped",
            vec![vec![new(0), drop_(0), set(1, mv(0)), drop_(1), ret()]],
        ),
        (
            "after it was moved or dropped",
            vec![
                vec![new(0), br(1, 2)],
                vec![drop_(0), InstKind::Jump(2)],
                vec![set(1, mv(0)), drop_(1), ret()],
            ],
        ),
        (
            "after it was moved or dropped",
            vec![vec![set(4, int(1)), end(4), set(5, ld(4)), ret()]],
        ),
        (
            "after it was moved or dropped",
            vec![vec![
                new(0),
                new(1),
                mkpair(3, 0, 1),
                set(2, part(3, 0)),
                drop_(2),
                set(2, part(3, 0)),
                drop_(2),
                drop_(3),
                ret(),
            ]],
        ),
        (
            "after it was moved or dropped",
            vec![
                vec![
                    new(0),
                    new(1),
                    mkpair(3, 0, 1),
                    set(2, part(3, 1)),
                    drop_(2),
                    InstKind::Jump(1),
                ],
                vec![set(2, part(3, 1)), drop_(2), drop_(3), ret()],
            ],
        ),
        // No reference is used after its value ended.
        (
            "reference",
            vec![vec![
                set(4, int(1)),
                borrow(6, 4),
                end(4),
                set(5, Op::Load(pl(6).with(Proj::Deref))),
                ret(),
            ]],
        ),
        (
            "reference",
            vec![vec![
                set(4, int(1)),
                borrow(6, 4),
                end(4),
                set(4, int(2)),
                set(5, Op::Load(pl(6).with(Proj::Deref))),
                ret(),
            ]],
        ),
        (
            "reference",
            vec![
                vec![set(4, int(1)), borrow(6, 4), br(1, 2)],
                vec![end(4), InstKind::Jump(2)],
                vec![set(5, Op::Load(pl(6).with(Proj::Deref))), ret()],
            ],
        ),
        // Each check comes before its operation.
        (
            "check",
            vec![vec![add(5, int(1), int(1)), ovf(int(1), int(1)), ret()]],
        ),
        (
            "check",
            vec![vec![
                set(4, int(1)),
                ovf(ld(4), int(1)),
                set(4, int(9)),
                add(5, ld(4), int(1)),
                ret(),
            ]],
        ),
        (
            "check",
            vec![
                vec![br(1, 2)],
                vec![ovf(int(1), int(1)), InstKind::Jump(2)],
                vec![add(5, int(1), int(1)), ret()],
            ],
        ),
        ("check", vec![vec![div(5, int(8), int(2)), ret()]]),
        ("check", vec![with(arr(), vec![idx(), bnd(), ret()])]),
        (
            "check",
            vec![
                with(arr(), vec![br(1, 2)]),
                vec![bnd(), InstKind::Jump(2)],
                vec![idx(), ret()],
            ],
        ),
        (
            "check",
            vec![with(
                arr(),
                vec![
                    bnd(),
                    set(8, Op::Const(Const::Int(7, Ty::Int(IntK::Usize)))),
                    idx(),
                    ret(),
                ],
            )],
        ),
        ("check", vec![vec![set(4, int(1)), conv(), rng(), ret()]]),
    ];
    for (n, (want, c)) in cases.into_iter().enumerate() {
        let e = recheck(&prog(c)).expect_err(&format!("case {n}"));
        assert_eq!(e[0].code, INTERNAL);
        assert!(e[0].message.contains(want), "case {n}: {e:?}");
    }
}

#[test]
fn build_runs_the_second_check() {
    let t = Tmp::new();
    let d = t.0.join("t");
    fs::create_dir(&d).unwrap();
    fs::write(
        d.join("segl.toml"),
        "kind = \"program\"\ntargets = [\"linux-x86_64\"]\n",
    )
    .unwrap();
    fs::write(
        d.join("t.spec.segl"),
        "container T version 1.0.0\nprofile server\nend\n",
    )
    .unwrap();
    fs::write(
        d.join("t.segl"),
        "container body T\nfn main() is\nlet s := String.new()\nend\nend\n",
    )
    .unwrap();
    let mut c = segl_compiler::compile(&d).unwrap();
    for b in &mut c.program.functions[0].blocks {
        b.insts.retain(|i| !matches!(i.kind, InstKind::Drop { .. }));
    }
    let e = segl_compiler::native::build(&c).unwrap_err();
    assert_eq!(e[0].code, INTERNAL);
    assert!(!d.join("t").exists());
}

#[test]
fn unreachable_code_is_checked() {
    let t = Tmp::new();
    let pre = "fn eat(s: String) is\nend\n";
    for (body, code) in [
        ("fn f(s: String) is\nreturn\neat(s)\neat(s)\nend", "E0301"),
        ("fn f(s: String) is\neat(s)\nreturn\neat(s)\nend", "E0301"),
        ("fn f(s: String) is\nloop\nbreak\neat(s)\neat(s)\nend\nend", "E0301"),
        ("fn f(s: String, c: bool) is\nif c then\nreturn\nelse\nreturn\nend\neat(s)\neat(s)\nend", "E0301"),
        ("fn f(s: String) is\nloop\neat(s)\neat(s)\nend\nend", "E0301"),
        ("fn f() is\nreturn\nlet mut x := 1\nlet a := &mut x\nlet b := &mut x\n*a := 2\n*b := 3\nend", "E0302"),
    ] {
        let e = lower_path(&t.file(&format!("{pre}{body}"))).expect_err(body);
        assert_eq!(e[0].code, code, "{body}: {e:?}");
    }
    for body in [
        "fn f(s: String) is\nreturn\neat(s)\nend",
        "fn f(s: String) -> String is\nreturn s\nreturn String.new()\nend",
        "fn f(s: String, c: bool) is\nif c then\neat(s)\nreturn\nend\neat(s)\nend",
        "fn f(s: String) is\nwhile true loop\neat(s)\nbreak\nlet x := 1\nend\nend",
    ] {
        lower_path(&t.file(&format!("{pre}{body}"))).unwrap_or_else(|e| panic!("{body}: {e:?}"));
    }
}

#[test]
fn drops_run_in_reverse_order() {
    let t = Tmp::new();
    let p = lower_path(&t.file("fn g(p: String, q: String) is\nlet r := String.new()\nend\ntest \"t\" is\nlet a := String.new()\nlet b := String.new()\nif true then\nlet c := String.new()\nlet d := String.new()\nend\ng(String.new(), String.new())\nlet e := String.new()\nend")).unwrap();
    let want = ["d", "c", "r", "q", "p", "e", "b", "a"];
    let i = p
        .functions
        .iter()
        .position(|f| f.kind == FnKind::Test)
        .unwrap();
    assert_eq!(trace(&p, i).unwrap().drops, want);
    let exe = t.0.join("traced");
    link_traced(&p, &[Entry(i)], &exe).unwrap();
    let o = loop {
        match Command::new(&exe).output() {
            Err(e) if e.kind() == std::io::ErrorKind::ExecutableFileBusy => {
                std::thread::yield_now()
            }
            r => break r.unwrap(),
        }
    };
    assert!(o.status.success());
    let got: Vec<String> = String::from_utf8(o.stderr)
        .unwrap()
        .lines()
        .map(String::from)
        .collect();
    assert_eq!(got, want);
}

#[test]
fn interpreter_counts_allocations() {
    let t = Tmp::new();
    let mut p = lower_path(&t.file("test \"t\" is\nlet mut s := String.new()\ns.push_str(\"abc\")\nlet mut v: Vec<String> := Vec.new()\nv.push(s)\nend")).unwrap();
    let r = trace(&p, 0).unwrap();
    assert_eq!(r.allocations, 2);
    assert_eq!(r.live, 0);
    for b in &mut p.functions[0].blocks {
        b.insts.retain(|i| !matches!(i.kind, InstKind::Drop { .. }));
    }
    let e = run_sir(&p).unwrap_err();
    assert!(e[0].message.contains("not freed"), "{e:?}");
}

#[test]
fn checkers_have_no_catch_all_arms() {
    let src = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("src");
    for f in ["own.rs", "recheck.rs"] {
        let s = fs::read_to_string(src.join(f)).unwrap();
        assert!(!s.contains("_ =>") && !s.contains("_ if"), "{f}");
    }
    let s = fs::read_to_string(src.join("sir.rs")).unwrap();
    let part = &s[s.find("impl InstKind").unwrap()..s.find("pub fn ty_name").unwrap()];
    assert!(!part.contains("_ =>"));
    let r = fs::read_to_string(src.join("recheck.rs")).unwrap();
    assert!(!r.contains("crate::own") && !r.contains("check_sir"));
}

#[test]
fn unusual_programs_pass_both_checks() {
    let t = Tmp::new();
    let pre = "type R is range 0 .. 9\nfn eat(s: String) is\nend\nfn mk() -> (String, String) is\nreturn (String.new(), String.new())\nend\nfn opt() -> Option<String> is\nreturn Some(String.new())\nend\nfn two() -> (Option<String>, i32) is\nreturn (Some(String.new()), 1)\nend\nfn get(a: &[i32]) -> &i32 is\nreturn &a[0]\nend\nfn bump(a: &mut i32) -> usize is\n*a := 1\nreturn 0\nend\n";
    let mut bad = vec![];
    for body in [
        "fn f() is\nlet (a, _) := mk()\neat(a)\nend",
        "fn f() is\nmatch two() is\nwhen (Some(s), 1) =>\neat(s)\nwhen (Some(s), _) =>\neat(s)\nwhen (None, _) =>\nend\nend",
        "fn f() is\nmatch opt() is\nwhen Some(s) if s.len() > 0 =>\neat(s)\nwhen Some(s) =>\neat(s)\nwhen None =>\nend\nend",
        "fn f() -> Option<String> is\nlet s := opt()?\nreturn Some(s)\nend",
        "fn f(s: String) -> Option<String> is\nlet x := opt()?\nreturn Some(s)\nend",
        "fn f() is\nfor i in 0 .. 9 loop\nlet x: R := 1\nend\nlet a: R := 0\nlet b: R := 9\nfor i in a .. b loop\nend\nend",
        "fn f() is\nlet mut a := [1, 2, 3]\na[1] := a[0]\na[bump(&mut a[0])] := 3\nend",
        "fn f() is\nlet mut a := [1, 2, 3]\na[1] := a[bump(&mut a[0])]\nend",
        "fn f() is\nlet mut a := [1, 2, 3]\nlet s := &mut a\ns[1] := 4\nend",
        "fn f() is\nlet a := [1, 2, 3]\nlet r := get(&a)\nlet x := *r\nfor e in a loop\nlet y := *e\nend\nend",
        "fn f() is\nlet mut s := String.new()\nfor i in 0 .. 3 loop\neat(s)\ns := String.new()\nend\nend",
        "fn f(c: bool) is\nlet s := String.new()\nif c then\neat(s)\nend\nend",
        "fn f() is\nlet mut s := String.new()\ns.push_str(\"a\")\nlet v := s.as_str()\nlet n := v.len()\nend",
        "fn f() is\nlet mut v: Vec<String> := Vec.new()\nv.push(String.new())\nfor e in v loop\nend\nlet x := v.get(0)\nlet y := v.pop()\nv.clear()\nend",
        "fn f() is\nlet mut x := 1\nlet mut y := 2\nlet mut r := &x\nr := &y\nlet z := *r\nend",
        "fn f(a: [i32; 3], i: i32) is\nlet s := &a[i .. 2]\nlet x := s[0]\nend",
        "fn f(a: [i32; 3]) is\nlet s := a[0 .. 2]\nfor e in s loop\nend\nend",
        "fn f(s: String) -> i32\npost result >= 0\nis\neat(s)\nreturn 1\nend",
        "fn f(c: bool, s: String) -> i32\npost result >= 0\nis\nif c then\neat(s)\nreturn 1\nend\nreturn 2\nend",
        "fn f() is\nloop\nlet s := String.new()\nif true then\ncontinue\nend\nbreak\nend\nend",
        "fn f() is\nlet _ := mk()\nlet b := String.new() == String.new()\nend",
        "fn f(x: i32) -> R is\nreturn x\nend",
        "fn f() is\nlet mut a := [String.new(), String.new()]\na[0] := String.new()\nend",
        "fn f() is\nlet mut p := mk()\np.0 := String.new()\nend",
        "fn f(o: &Option<String>) is\nmatch o is\nwhen Some(_) =>\nwhen None =>\nend\nend",
    ] {
        if let Err(e) = lower_path(&t.file(&format!("{pre}{body}"))) {
            bad.push(format!("{body}\n=> {e:?}"));
        }
    }
    assert!(bad.is_empty(), "{}", bad.join("\n"));
}

#[test]
fn faulty_shared_sir_is_refused() {
    let t = Tmp::new();
    let good = lower_path(&t.file("protected C is\nn: i32 := 1\nfn g(&self) -> i32 is\nreturn self.n\nend\nend\nfn h() -> i32 is\nreturn 1\nend\ntest \"t\" is\nlet x := C.g()\nend")).unwrap();
    check_sir(&good).unwrap();
    recheck(&good).unwrap();
    let call = good.functions[2]
        .blocks
        .iter()
        .flat_map(|b| &b.insts)
        .find(|i| matches!(i.kind, InstKind::Call { .. }))
        .unwrap()
        .clone();
    let swap = |p: &mut Program, c: Callee| {
        for i in p.functions[2].blocks.iter_mut().flat_map(|b| &mut b.insts) {
            if let InstKind::Call { callee, .. } = &mut i.kind {
                *callee = c.clone();
            }
        }
    };
    let mut cases = vec![];
    let mut p = good.clone();
    swap(&mut p, Callee::Locked(1, 0));
    cases.push(p);
    let mut p = good.clone();
    swap(&mut p, Callee::Locked(0, 1));
    cases.push(p);
    let mut p = good.clone();
    p.shared.objects[0].init = 1;
    cases.push(p);
    let mut p = good.clone();
    let o = p.shared.objects[0].clone();
    p.shared.objects.push(o);
    cases.push(p);
    let mut p = good.clone();
    p.functions[0].blocks[0].insts.insert(0, call);
    cases.push(p);
    for (n, p) in cases.iter().enumerate() {
        assert!(recheck(p).is_err(), "case {n}");
    }
}
