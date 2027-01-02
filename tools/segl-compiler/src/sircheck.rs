//! Refuses faulty SIR: bad structure, wrong types and missing checks (`V5`).

use std::collections::HashSet;

use crate::error::Error;
use crate::sir::*;

pub const INTERNAL: &str = "internal";

pub fn check_sir(prog: &Program) -> Result<(), Vec<Error>> {
    let mut errs = Vec::new();
    let mut bad =
        |m: &str, p: Pos| errs.push(Error::new(INTERNAL, m, prog.path.clone(), p.line, p.column));
    if prog.main.is_some_and(|m| m >= prog.functions.len()) {
        bad("main is not a function", Pos { line: 1, column: 1 });
    }
    let ps = &prog.shared.permissions;
    if !permissions_ok(ps) || (!ps.is_empty() && !matches!(prog.kind, Kind::Program | Kind::Library)) {
        bad("malformed permissions", Pos { line: 1, column: 1 });
    }
    if let Some(p) = prog.secrets_ok() {
        bad("malformed secret type", p);
    }
    let secrets = prog.needs_secret();
    for o in &prog.shared.objects {
        let ok = ty_ok(prog, &o.ty)
            && !o.ty.tracks()
            && prog
                .functions
                .get(o.init)
                .is_some_and(|g| g.kind == FnKind::Init && g.params == 0 && g.ret == o.ty)
            && o.fns.iter().all(|&i| {
                prog.functions.get(i).is_some_and(|g| {
                g.kind == FnKind::User && g.params >= 1 && !g.ret.tracks() && g.ret_from.is_none()
                    && matches!(g.slots.first().map(|s| &s.ty), Some(Ty::Ref(_, t)) if **t == o.ty)
            })
            });
        if !ok {
            bad("malformed protected object", o.pos);
        }
    }
    for c in &prog.shared.channels {
        let error = ty_ok(prog, &c.error)
            && prog.is_copy(&c.error)
            && prog.variants(&c.error).is_some_and(|vs| {
                matches!(c.error, Ty::Def(_))
                    && vs.len() == CHANNEL_ERRORS.len()
                    && vs
                        .iter()
                        .zip(CHANNEL_ERRORS)
                        .all(|(v, n)| v.0 == n && v.1.is_empty())
            });
        if !error
            || !ty_ok(prog, &c.ty)
            || c.ty.tracks()
            || !(1..=MAX_CAPACITY).contains(&c.capacity)
        {
            bad("malformed channel", c.pos);
        }
    }
    let mut stacks = 0u64;
    for (n, t) in prog.shared.tasks.iter().enumerate() {
        stacks = stacks.saturating_add(t.stack);
        let ok = n < MAX_TASKS
            && t.stack > 0
            && stacks <= MAX_STACKS
            && (1..=31).contains(&t.priority)
            && prog
                .functions
                .get(t.f)
                .is_some_and(|g| g.kind == FnKind::Task && g.params == 0 && g.ret == Ty::Unit);
        if !ok {
            bad("malformed task", t.pos);
        }
    }
    for f in &prog.functions {
        if f.blocks.is_empty()
            || f.params > f.slots.len()
            || f.ret_from.is_some_and(|r| r >= f.params)
        {
            bad("malformed function", f.pos);
            continue;
        }
        if f.slots.iter().any(|s| !ty_ok(prog, &s.ty)) || !ty_ok(prog, &f.ret) {
            bad("malformed type", f.pos);
            continue;
        }
        let mut c = C {
            prog,
            f,
            bounds: HashSet::new(),
            errs: vec![],
        };
        // Index slots are written once, after their bounds check.
        let mut writes = vec![0u32; f.slots.len()];
        for b in &f.blocks {
            for i in &b.insts {
                if let Some(d) = i.kind.dst() {
                    if d.slot < f.slots.len() {
                        writes[d.slot] += 1;
                    }
                }
            }
        }
        for b in &f.blocks {
            for (n, i) in b.insts.iter().enumerate() {
                if secrets {
                    if let Err(m) = prog.keeps_secrets(f, &i.kind) {
                        c.errs.push((m, i.pos));
                    }
                }
                match &i.kind {
                    InstKind::CheckBounds { idx, place } => {
                        if let Some(Inst {
                            kind:
                                InstKind::Convert {
                                    dst,
                                    a,
                                    checked: false,
                                },
                            ..
                        }) = b.insts.get(n + 1)
                        {
                            if a == idx && dst.slot < writes.len() && writes[dst.slot] == 1 {
                                c.bounds.insert((dst.slot, place.clone()));
                            }
                        }
                        if let Op::Load(k) = idx {
                            if k.slot < writes.len() && writes[k.slot] == 1 && k.slot >= f.params {
                                c.bounds.insert((k.slot, place.clone()));
                            }
                        }
                    }
                    _ => {}
                }
            }
        }
        for b in &f.blocks {
            let n = b.insts.len();
            if n == 0
                || !b.insts[n - 1].kind.is_term()
                || b.insts[..n - 1].iter().any(|i| i.kind.is_term())
            {
                bad("block does not end with one terminator", f.pos);
                continue;
            }
            for k in 0..n {
                if let Err(m) = c.inst(&b.insts, k) {
                    c.errs.push((m, b.insts[k].pos));
                }
            }
        }
        for (m, p) in c.errs {
            bad(m, p);
        }
    }
    if errs.is_empty() {
        Ok(())
    } else {
        Err(errs)
    }
}

fn instant_result(op: Arith, a: IntK, b: IntK) -> Option<IntK> {
    match (op, a, b) {
        (Arith::Add, IntK::Inst, IntK::Dur) => Some(IntK::Inst),
        (Arith::Sub, IntK::Inst, IntK::Inst) => Some(IntK::Dur),
        _ => None,
    }
}

fn ty_ok(p: &Program, t: &Ty) -> bool {
    match t {
        Ty::Unknown => false,
        Ty::Def(d) => *d < p.defs.len(),
        Ty::Ref(_, i) => ty_ok(p, i),
        Ty::Slice(i) | Ty::SliceMut(i) | Ty::Vec(i) | Ty::Array(i, _) => !i.tracks() && ty_ok(p, i),
        Ty::Tuple(ts) => ts.iter().all(|i| !i.tracks() && ty_ok(p, i)),
        _ => t.parts().iter().all(|i| ty_ok(p, i)),
    }
}

struct C<'a> {
    prog: &'a Program,
    f: &'a Function,
    bounds: HashSet<(usize, Place)>,
    errs: Vec<(&'static str, Pos)>,
}

type R<T> = Result<T, &'static str>;

fn need(b: bool, m: &'static str) -> R<()> {
    if b {
        Ok(())
    } else {
        Err(m)
    }
}

impl C<'_> {
    fn place(&self, p: &Place) -> R<Ty> {
        let t = self.prog.place_ty(self.f, p).ok_or("bad place")?;
        for (i, x) in p.proj.iter().enumerate() {
            if let Proj::Index(k) = x {
                let base = Place {
                    slot: p.slot,
                    proj: p.proj[..i].to_vec(),
                };
                need(
                    self.bounds.contains(&(*k, base)),
                    "index without check_bounds",
                )?;
            }
        }
        Ok(t)
    }
    fn op(&self, o: &Op) -> R<Ty> {
        match o {
            Op::Const(Const::Unit) => Ok(Ty::Unit),
            Op::Const(Const::Bool(_)) => Ok(Ty::Bool),
            Op::Const(Const::Str(_)) => Ok(Ty::Str),
            Op::Const(Const::Float(v, k)) => {
                need(
                    k.get(*v).is_finite() && (*k == FloatK::F64 || *v <= u32::MAX as u64),
                    "bad constant",
                )?;
                Ok(Ty::Float(*k))
            }
            Op::Const(Const::Int(v, t)) => {
                let (lo, hi) = self.prog.bounds(t).ok_or("bad constant")?;
                need(*v >= lo && *v <= hi, "constant outside its type")?;
                Ok(t.clone())
            }
            Op::Load(p) => self.place(p),
            Op::Move(p) => self.place(p),
        }
    }
    fn int(&self, o: &Op) -> R<IntK> {
        self.prog
            .int_kind(&self.op(o)?)
            .ok_or("expected an integer")
    }
    /// A value that owns memory can only be moved into a new owner.
    fn owned(&self, o: &Op, t: &Ty) -> R<()> {
        self.same(o, t)?;
        need(
            !(matches!(o, Op::Load(_)) && self.prog.needs_drop(t)),
            "copy of an owned value",
        )
    }
    fn same(&self, o: &Op, t: &Ty) -> R<()> {
        need(self.op(o)? == *t, "type mismatch")
    }
    fn whole(&self, d: &Place) -> R<Ty> {
        need(d.proj.is_empty(), "result must be a whole slot")?;
        self.place(d)
    }

    fn inst(&self, b: &[Inst], n: usize) -> R<()> {
        let before = &b[..n];
        match &b[n].kind {
            InstKind::Assign { dst, src } => self.owned(src, &self.place(dst)?),
            InstKind::Make {
                dst,
                variant,
                fields,
            } => {
                let t = self.whole(dst)?;
                let want = match (variant, &t) {
                    (Some(v), _) => self
                        .prog
                        .variants(&t)
                        .and_then(|mut vs| (*v < vs.len()).then(|| vs.swap_remove(*v).1)),
                    (None, Ty::Array(e, len)) => {
                        need(*len == fields.len() as u64, "wrong array length")?;
                        Some(vec![(**e).clone(); fields.len()])
                    }
                    (None, _) => self.prog.fields(&t),
                }
                .ok_or("bad constructor")?;
                need(want.len() == fields.len(), "wrong number of fields")?;
                for (o, w) in fields.iter().zip(&want) {
                    self.owned(o, w)?;
                }
                Ok(())
            }
            InstKind::Borrow {
                dst,
                place,
                mutable,
            } => {
                let (d, t) = (self.whole(dst)?, self.place(place)?);
                let arr = matches!((&t, &d), (Ty::Array(a, _), Ty::Slice(b)) if a == b)
                    || matches!((&t, &d), (Ty::Array(a, _), Ty::SliceMut(b)) if a == b && *mutable);
                need(arr || d == Ty::reference(*mutable, t), "bad borrow")
            }
            InstKind::Slice { dst, place, lo, hi } => {
                let (d, t) = (self.whole(dst)?, self.place(place)?);
                self.int(lo)?;
                self.int(hi)?;
                for x in [lo, hi] {
                    need(
                        before.iter().any(|i| matches!(&i.kind, InstKind::CheckBounds { idx, place: p } if idx == x && p == place)),
                        "slice without check_bounds",
                    )?;
                }
                need(
                    self.prog
                        .elem(&t)
                        .is_some_and(|e| d == Ty::Slice(Box::new(e))),
                    "bad slice",
                )
            }
            InstKind::Len { dst, place } => {
                let t = self.place(place)?;
                need(self.whole(dst)? == Ty::Int(IntK::Usize), "len gives usize")?;
                need(
                    matches!(t, Ty::String | Ty::Str) || self.prog.elem(&t).is_some(),
                    "len of this type",
                )
            }
            InstKind::IsVariant {
                dst,
                place,
                variant,
            } => {
                need(self.whole(dst)? == Ty::Bool, "expected bool")?;
                let vs = self
                    .prog
                    .variants(&self.place(place)?)
                    .ok_or("not an enum")?;
                need(*variant < vs.len(), "no such variant")
            }
            InstKind::Arith {
                dst,
                op,
                mode,
                kind,
                a,
                b: y,
            } => {
                let d = self.whole(dst)?;
                if *kind == IntK::Inst {
                    let (x, z) = (self.int(a)?, self.int(y)?);
                    let r = instant_result(*op, x, z).ok_or("bad Instant arithmetic")?;
                    need(
                        *mode == Mode::Trap && d == Ty::Int(r),
                        "bad Instant arithmetic",
                    )?;
                    return need(
                        before.iter().any(|i| matches!(&i.kind, InstKind::CheckOverflow { op: o, kind: k, a: p, b: q } if o == op && k == kind && p == a && q == y)),
                        "arithmetic without check_overflow",
                    );
                }
                need(
                    self.int(a)? == *kind && self.int(y)? == *kind,
                    "arithmetic on another type",
                )?;
                need(
                    *kind != IntK::Dur
                        || (*mode == Mode::Trap && matches!(op, Arith::Add | Arith::Sub)),
                    "bad Duration arithmetic",
                )?;
                if op.divides() {
                    need(
                        before
                            .iter()
                            .any(|i| matches!(&i.kind, InstKind::CheckDivZero { val } if val == y)),
                        "division without check_divzero",
                    )?;
                }
                match mode {
                    Mode::Checked => need(
                        d == Ty::Option(Box::new(Ty::Int(*kind))),
                        "checked result must be Option",
                    ),
                    Mode::Trap => {
                        if op.can_overflow() {
                            need(
                                before.iter().any(|i| matches!(&i.kind, InstKind::CheckOverflow { op: o, kind: k, a: x, b: z } if o == op && k == kind && x == a && z == y)),
                                "arithmetic without check_overflow",
                            )?;
                        }
                        self.result(&d, *kind, dst, &b[n + 1..])
                    }
                    Mode::Wrap => self.result(&d, *kind, dst, &b[n + 1..]),
                }
            }
            InstKind::Float {
                dst,
                op,
                kind,
                a,
                b: y,
            } => {
                let t = Ty::Float(*kind);
                self.same(a, &t)?;
                self.same(y, &t)?;
                let d = self.whole(dst)?;
                if *op == FloatOp::Div {
                    need(
                        before
                            .iter()
                            .any(|i| matches!(&i.kind, InstKind::CheckDivZero { val } if val == y)),
                        "division without check_divzero",
                    )?;
                }
                let want = if *op == FloatOp::Bits {
                    Ty::Int(IntK::I64)
                } else {
                    t
                };
                need(d == want, "wrong result type")
            }
            InstKind::Not { dst, a } => {
                need(self.whole(dst)? == Ty::Bool, "expected bool")?;
                self.same(a, &Ty::Bool)
            }
            InstKind::Cmp { dst, op, a, b } => {
                need(self.whole(dst)? == Ty::Bool, "expected bool")?;
                let (x, y) = (self.op(a)?, self.op(b)?);
                let (kx, ky) = (self.prog.int_kind(&x), self.prog.int_kind(&y));
                need(
                    x == y || (kx.is_some() && kx == ky),
                    "comparison of different types",
                )?;
                let scalar =
                    kx.is_some() || matches!(x, Ty::Bool | Ty::Str | Ty::String | Ty::Float(_));
                need(
                    scalar || (matches!(op, Cmp::Eq | Cmp::Ne) && matches!(x, Ty::Def(_))),
                    "type cannot be compared",
                )
            }
            InstKind::Convert { dst, a, checked } => {
                let from = self.op(a)?;
                let d = self.whole(dst)?;
                let to = match &d {
                    Ty::Result(t, e) if *checked && **e == Ty::RangeError => (**t).clone(),
                    _ if !*checked => d.clone(),
                    _ => return Err("bad try_from"),
                };
                if matches!(from, Ty::Float(_)) || matches!(to, Ty::Float(_)) {
                    let num = |t: &Ty| {
                        matches!(t, Ty::Float(_))
                            || (self.prog.number(t).is_some() && !self.prog.is_wide(t))
                    };
                    need(num(&from) && num(&to), "bad conversion")?;
                    return need(
                        *checked || self.prog.float_lossless(&from, &to),
                        "conversion can lose information",
                    );
                }
                self.prog.bounds(&from).ok_or("expected an integer")?;
                let d = self.whole(dst)?;
                if *checked {
                    return need(
                        matches!(&d, Ty::Result(t, e) if **e == Ty::RangeError && self.prog.int_kind(t).is_some()),
                        "bad try_from",
                    );
                }
                need(
                    self.prog.number(&from).is_some() && self.prog.number(&d).is_some(),
                    "bad conversion",
                )?;
                let (lo, hi) = self.prog.bounds(&d).ok_or("expected an integer")?;
                if self.prog.covers(&from, &d) {
                    return Ok(());
                }
                let (fk, tk) = (
                    self.int(a)?,
                    self.prog.int_kind(&d).ok_or("expected an integer")?,
                );
                let ranged = before.iter().any(|i| matches!(&i.kind, InstKind::CheckRange { val, lo: l, hi: h } if val == a && fk.key(*l) >= tk.key(lo) && fk.key(*h) <= tk.key(hi)));
                let index = d == Ty::Int(IntK::Usize)
                    && matches!(before.last().map(|i| &i.kind), Some(InstKind::CheckBounds { idx, .. }) if idx == a);
                need(ranged || index, "conversion without check_range")
            }
            InstKind::Call { dst, callee, args } => {
                let d = self.whole(dst)?;
                match callee {
                    Callee::Fn(i) => {
                        let g = self.prog.functions.get(*i).ok_or("no such function")?;
                        need(
                            matches!(g.kind, FnKind::User | FnKind::Invariant)
                                && g.params == args.len()
                                && g.slots.len() >= g.params,
                            "bad call",
                        )?;
                        need(g.ret == d, "wrong result type")?;
                        for (a, s) in args.iter().zip(&g.slots) {
                            self.owned(a, &s.ty)?;
                        }
                        Ok(())
                    }
                    Callee::Locked(o, i) => {
                        let o = self.prog.shared.objects.get(*o).ok_or("no such object")?;
                        need(o.fns.contains(i), "function does not belong to the object")?;
                        let g = self.prog.functions.get(*i).ok_or("no such function")?;
                        need(
                            g.params == args.len() + 1 && g.slots.len() >= g.params,
                            "bad call",
                        )?;
                        need(g.ret == d, "wrong result type")?;
                        for (a, s) in args.iter().zip(&g.slots[1..]) {
                            self.owned(a, &s.ty)?;
                        }
                        Ok(())
                    }
                    Callee::Sys(s) => {
                        let ts: Vec<Ty> = args.iter().map(|a| self.op(a)).collect::<R<_>>()?;
                        let (i, du) = (Ty::Int(IntK::Inst), Ty::Int(IntK::Dur));
                        let ok = match s {
                            Sys::Now => ts.is_empty() && d == i,
                            Sys::Io(op, area) => {
                                need(
                                    self.prog.io_allowed(*op, area, self.f.kind),
                                    "io call without its permission",
                                )?;
                                self.prog.io_params(*op, &ts)
                                    && matches!(&d, Ty::Result(a, e)
                                        if self.prog.io_result(*op, a) && self.prog.io_error_fits(*op, e))
                            }
                            Sys::Tick => ts == [i.clone(), du] && d == i,
                            Sys::Send(c) => {
                                let c =
                                    self.prog.shared.channels.get(*c).ok_or("no such channel")?;
                                need(args.len() == 2, "bad runtime call")?;
                                self.owned(&args[0], &c.ty)?;
                                ts[1] == du
                                    && d == Ty::Result(
                                        Box::new(Ty::Unit),
                                        Box::new(c.error.clone()),
                                    )
                            }
                            Sys::Receive(c) => {
                                let c =
                                    self.prog.shared.channels.get(*c).ok_or("no such channel")?;
                                ts == [du]
                                    && d == Ty::Result(
                                        Box::new(c.ty.clone()),
                                        Box::new(c.error.clone()),
                                    )
                            }
                            Sys::Select(cs) => {
                                ts == [i, du]
                                    && d == Ty::Int(IntK::Usize)
                                    && cs.iter().all(|&c| c < self.prog.shared.channels.len())
                            }
                        };
                        need(ok, "bad runtime call")
                    }
                    Callee::Builtin(bi) => {
                        let ts: Vec<Ty> = args.iter().map(|a| self.op(a)).collect::<R<_>>()?;
                        let vec_of = |m: bool| match ts.first() {
                            Some(Ty::Ref(x, t)) if *x == m => match &**t {
                                Ty::Vec(e) => Some((**e).clone()),
                                _ => None,
                            },
                            _ => None,
                        };
                        let s = |m: bool| ts.first() == Some(&Ty::reference(m, Ty::String));
                        let ok = match bi {
                            Builtin::VecNew => ts.is_empty() && matches!(d, Ty::Vec(_)),
                            Builtin::VecPush => {
                                ts.len() == 2
                                    && vec_of(true).as_ref() == Some(&ts[1])
                                    && d == Ty::Unit
                            }
                            Builtin::VecPop => {
                                ts.len() == 1
                                    && vec_of(true).is_some_and(|e| d == Ty::Option(Box::new(e)))
                            }
                            Builtin::VecGet => {
                                ts.len() == 2
                                    && self.prog.int_kind(&ts[1]).is_some()
                                    && vec_of(false).is_some_and(|e| {
                                        d == Ty::Option(Box::new(Ty::reference(false, e)))
                                    })
                            }
                            Builtin::VecClear => {
                                ts.len() == 1 && vec_of(true).is_some() && d == Ty::Unit
                            }
                            Builtin::StrNew => ts.is_empty() && d == Ty::String,
                            Builtin::StrPush => {
                                ts.len() == 2 && s(true) && ts[1] == Ty::Str && d == Ty::Unit
                            }
                            Builtin::StrAsStr => ts.len() == 1 && s(false) && d == Ty::Str,
                            Builtin::StrClear => ts.len() == 1 && s(true) && d == Ty::Unit,
                            Builtin::StrPushInt => {
                                ts.len() == 2
                                    && s(true)
                                    && self.prog.number(&ts[1]).is_some()
                                    && d == Ty::Unit
                            }
                            Builtin::StrByte => {
                                ts.len() == 2
                                    && ts[0] == Ty::Str
                                    && self.prog.int_kind(&ts[1]).is_some()
                                    && d == Ty::Option(Box::new(Ty::Int(IntK::U8)))
                            }
                        };
                        need(ok, "bad built-in call")?;
                        need(
                            !(*bi == Builtin::VecPush
                                && matches!(args[1], Op::Load(_))
                                && self.prog.needs_drop(&ts[1])),
                            "copy of an owned value",
                        )
                    }
                }
            }
            InstKind::Drop { slot } | InstKind::End { slot } => {
                need(*slot < self.f.slots.len(), "no such slot")
            }
            InstKind::CheckRange { val, lo, hi } => {
                self.int(val)?;
                need(lo <= hi, "empty range")
            }
            InstKind::CheckOverflow { op, kind, a, b } => {
                if *kind == IntK::Inst {
                    return need(
                        instant_result(*op, self.int(a)?, self.int(b)?).is_some(),
                        "bad Instant arithmetic",
                    );
                }
                need(
                    self.int(a)? == *kind && self.int(b)? == *kind,
                    "arithmetic on another type",
                )?;
                if op.divides() {
                    need(
                        before
                            .iter()
                            .any(|i| matches!(&i.kind, InstKind::CheckDivZero { val } if val == b)),
                        "division without check_divzero",
                    )?;
                }
                Ok(())
            }
            InstKind::CheckDivZero { val } if matches!(self.op(val)?, Ty::Float(_)) => Ok(()),
            InstKind::CheckDivZero { val } => self.int(val).map(|_| ()),
            InstKind::CheckBounds { idx, place } => {
                self.int(idx)?;
                need(
                    self.prog.elem(&self.place(place)?).is_some(),
                    "not a collection",
                )
            }
            InstKind::Check { val, .. } => self.same(val, &Ty::Bool),
            InstKind::Jump(t) => need(*t < self.f.blocks.len(), "no such block"),
            InstKind::Branch { cond, yes, no } => {
                need(
                    *yes < self.f.blocks.len() && *no < self.f.blocks.len(),
                    "no such block",
                )?;
                self.same(cond, &Ty::Bool)
            }
            InstKind::Return(o) => self.owned(o, &self.f.ret),
            InstKind::Fault(_) => Ok(()),
        }
    }

    fn result(&self, d: &Ty, k: IntK, dst: &Place, after: &[Inst]) -> R<()> {
        need(self.prog.int_kind(d) == Some(k), "wrong result type")?;
        let (lo, hi) = self.prog.bounds(d).ok_or("expected an integer")?;
        if (lo, hi) == (k.min(), k.max()) || !dst.proj.is_empty() {
            return Ok(());
        }
        if self.f.slots[dst.slot].temp
            && matches!(after.first().map(|i| &i.kind), Some(InstKind::Jump(_)))
        {
            // The step of a `for` loop, which stops at the upper bound.
            return Ok(());
        }
        need(
            matches!(after.first().map(|i| &i.kind), Some(InstKind::CheckRange { val: Op::Load(p), lo: l, hi: h }) if p == dst && *l >= lo && *h <= hi),
            "result without check_range",
        )
    }
}
