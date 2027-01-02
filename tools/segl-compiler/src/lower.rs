//! Checks the types in a function body and lowers it to SIR.

use std::collections::BTreeMap;

use crate::ast::*;
use crate::check::*;
use crate::sir::*;

type V = (Op, Ty);

fn unit() -> V {
    (Op::Const(Const::Unit), Ty::Unit)
}
fn int(v: i128, k: IntK) -> Op {
    Op::Const(Const::Int(k.enc(v), Ty::Int(k)))
}

#[derive(Clone)]
enum Pat {
    Any,
    Bind(String, Ty),
    Lit(Const),
    Variant(usize, Vec<Pat>),
    Tuple(Vec<Pat>),
}

struct LoopCx {
    brk: usize,
    cont: usize,
    depth: usize,
    has_break: bool,
}

#[derive(Clone, Copy, PartialEq)]
enum Ctx {
    Body,
    Pre,
    Post,
}

struct L<'a> {
    cx: &'a mut Cx,
    f: Function,
    cur: usize,
    dead: bool,
    scopes: Vec<Vec<(String, usize)>>,
    owned: Vec<Vec<usize>>,
    temps: Vec<usize>,
    loops: Vec<LoopCx>,
    ctx: Ctx,
    sig: Option<Sig>,
    exit: Option<(usize, usize)>,
    olds: Vec<(Expr, usize, Ty)>,
    infer: BTreeMap<Pos, Ty>,
    pending: BTreeMap<usize, Pos>,
    found: BTreeMap<Pos, Ty>,
    extend: bool,
    inv_fields: Vec<(String, Place, Ty)>,
    probed: Vec<(*const Expr, Option<Ty>)>,
    /// Places where the code left its block, for checking unreachable code.
    left: Vec<(usize, usize)>,
}

pub fn function(cx: &mut Cx, i: usize) -> R<Function> {
    let sig = cx.sigs[i].clone();
    let mut infer = BTreeMap::new();
    loop {
        let mut l = L::new(
            cx,
            &sig.name,
            FnKind::User,
            sig.ret.clone(),
            sig.decl.sig.pos,
            &infer,
        );
        l.f.ret_from = sig.ret_from;
        l.sig = Some(sig.clone());
        let r = l.function_body(&sig);
        match l.finish(r, &mut infer) {
            Some(r) => return r,
            None => continue,
        }
    }
}

pub fn test(cx: &mut Cx, t: &TestDecl) -> R<Function> {
    let mut infer = BTreeMap::new();
    loop {
        let mut l = L::new(cx, &t.name, FnKind::Test, Ty::Unit, t.pos, &infer);
        let r = l.block(&t.body).and_then(|_| l.do_return(unit().0, t.pos));
        match l.finish(r, &mut infer) {
            Some(r) => return r,
            None => continue,
        }
    }
}

pub fn task(cx: &mut Cx, t: &TaskDecl) -> R<Function> {
    let mut infer = BTreeMap::new();
    loop {
        let mut l = L::new(cx, &t.name, FnKind::Task, Ty::Unit, t.pos, &infer);
        let r = l.block(&t.body).and_then(|_| l.do_return(unit().0, t.pos));
        if let Some(r) = l.finish(r, &mut infer) {
            return r;
        }
    }
}

/// A function with only its signature, used while a generic body is checked alone.
pub fn stub(sig: &Sig) -> Function {
    let pos = sig.decl.sig.pos;
    Function {
        name: sig.name.clone(),
        kind: FnKind::User,
        params: sig.params.len(),
        ret: sig.ret.clone(),
        ret_from: sig.ret_from,
        slots: sig
            .params
            .iter()
            .map(|(n, t)| Slot {
                name: n.clone(),
                ty: t.clone(),
                mutable: false,
                temp: false,
                pos,
            })
            .collect(),
        blocks: vec![Block {
            insts: vec![Inst {
                kind: InstKind::Fault(Fault::Assert),
                pos,
            }],
        }],
        pos,
        dead: vec![],
    }
}

/// Builds the start value of a protected object (`P21`).
pub fn init(cx: &mut Cx, i: usize) -> R<Function> {
    let o = cx.prog.shared.objects[i].clone();
    let vals = cx.start_values(i)?;
    let mut infer = BTreeMap::new();
    loop {
        let name = format!("init {}", o.name);
        let mut l = L::new(cx, &name, FnKind::Init, o.ty.clone(), o.pos, &infer);
        let r = (|| {
            let mut ops = vec![];
            for (e, t) in &vals {
                let v = l.expr_as(e, t)?;
                ops.push(l.fix(v, e.pos));
            }
            let (op, _) = l.make(o.ty.clone(), None, ops, o.pos);
            if l.cx.has_invariant(&o.ty) {
                if let Op::Load(p) | Op::Move(p) = &op {
                    l.call_inv(p, &o.ty, o.pos);
                }
            }
            l.do_return(op, o.pos)
        })();
        if let Some(r) = l.finish(r, &mut infer) {
            return r;
        }
    }
}

pub fn invariant(cx: &mut Cx, t: &Ty) -> R<Function> {
    let pos = match t {
        Ty::Def(d) => cx.prog.defs[*d].pos,
        _ => Pos { line: 1, column: 1 },
    };
    let name = format!("invariant {}", cx.prog.ty_name(t));
    let mut l = L::new(
        cx,
        &name,
        FnKind::Invariant,
        Ty::Unit,
        pos,
        &BTreeMap::new(),
    );
    let s = l.slot("self", Ty::reference(false, t.clone()), false, pos);
    l.f.params = 1;
    l.ctx = Ctx::Pre;
    let p = Place::new(s).with(Proj::Deref);
    l.walk_invariant(&p, t, pos, true)?;
    l.emit(InstKind::Return(unit().0), pos);
    Ok(l.f)
}

impl<'a> L<'a> {
    fn new(
        cx: &'a mut Cx,
        name: &str,
        kind: FnKind,
        ret: Ty,
        pos: Pos,
        infer: &BTreeMap<Pos, Ty>,
    ) -> Self {
        cx.units.here = unit_of(pos);
        L {
            cx,
            f: Function {
                name: name.into(),
                kind,
                params: 0,
                ret,
                ret_from: None,
                slots: vec![],
                blocks: vec![Block { insts: vec![] }],
                pos,
                dead: vec![],
            },
            cur: 0,
            dead: false,
            scopes: vec![vec![]],
            owned: vec![vec![]],
            temps: vec![],
            loops: vec![],
            ctx: Ctx::Body,
            sig: None,
            exit: None,
            olds: vec![],
            infer: infer.clone(),
            pending: BTreeMap::new(),
            found: BTreeMap::new(),
            extend: false,
            inv_fields: vec![],
            probed: vec![],
            left: vec![],
        }
    }

    /// Returns None when another pass is needed to fill in inferred `Vec` types.
    fn finish(mut self, r: R<()>, infer: &mut BTreeMap<Pos, Ty>) -> Option<R<Function>> {
        if !self.found.is_empty() {
            infer.extend(self.found);
            return None;
        }
        if let Err(e) = r {
            return Some(Err(e));
        }
        if let Some(p) = self.pending.values().min() {
            return Some(err("E0201", "the element type of this Vec is unknown", *p));
        }
        for b in &mut self.f.blocks {
            if b.insts.is_empty() {
                b.insts.push(Inst {
                    kind: InstKind::Fault(Fault::Assert),
                    pos: self.f.pos,
                });
            }
        }
        Some(Ok(self.f))
    }

    fn tn(&self, t: &Ty) -> String {
        self.cx.prog.ty_name(t)
    }
    fn mismatch<T>(&self, want: &Ty, got: &Ty, pos: Pos) -> R<T> {
        err(
            "E0201",
            format!("expected {}, found {}", self.tn(want), self.tn(got)),
            pos,
        )
    }
    fn leave(&mut self) {
        self.left
            .push((self.cur, self.f.blocks[self.cur].insts.len()));
    }
    fn emit(&mut self, kind: InstKind, pos: Pos) {
        self.f.blocks[self.cur].insts.push(Inst { kind, pos });
    }
    fn new_block(&mut self) -> usize {
        self.f.blocks.push(Block { insts: vec![] });
        self.f.blocks.len() - 1
    }
    fn goto(&mut self, b: usize, pos: Pos) {
        if !self.dead {
            self.emit(InstKind::Jump(b), pos);
        }
        self.dead = true;
    }
    fn start(&mut self, b: usize) {
        self.cur = b;
        self.dead = false;
    }
    fn branch(&mut self, cond: Op, yes: usize, no: usize, pos: Pos) {
        self.emit(InstKind::Branch { cond, yes, no }, pos);
        self.dead = true;
    }
    fn slot(&mut self, name: &str, ty: Ty, mutable: bool, pos: Pos) -> usize {
        self.f.slots.push(Slot {
            name: name.into(),
            ty,
            mutable,
            temp: false,
            pos,
        });
        self.f.slots.len() - 1
    }
    fn temp(&mut self, ty: Ty, pos: Pos) -> usize {
        let s = self.slot("tmp", ty, true, pos);
        self.f.slots[s].temp = true;
        s
    }
    /// A temporary that is released at the end of the statement.
    fn owned_temp(&mut self, ty: Ty, pos: Pos) -> usize {
        let s = self.temp(ty, pos);
        self.temps.push(s);
        s
    }
    fn take(&self, p: Place, t: &Ty) -> Op {
        if self.cx.prog.is_copy(t) {
            Op::Load(p)
        } else {
            Op::Move(p)
        }
    }
    fn release(&mut self, s: usize, pos: Pos) {
        if self.cx.prog.needs_drop(&self.f.slots[s].ty) {
            self.emit(InstKind::Drop { slot: s }, pos);
        } else {
            self.emit(InstKind::End { slot: s }, pos);
        }
    }
    fn release_temps(&mut self, from: usize, pos: Pos) {
        let ts: Vec<usize> = self.temps.split_off(from.min(self.temps.len()));
        if !self.dead {
            for s in ts.into_iter().rev() {
                self.release(s, pos);
            }
        }
    }
    fn release_scopes(&mut self, depth: usize, pos: Pos) {
        let ts = self.temps.clone();
        for s in ts.into_iter().rev() {
            self.release(s, pos);
        }
        for d in (depth..self.owned.len()).rev() {
            for s in self.owned[d].clone().into_iter().rev() {
                self.release(s, pos);
            }
        }
    }
    fn lookup(&self, n: &str) -> Option<usize> {
        for sc in self.scopes.iter().rev() {
            if let Some((_, s)) = sc.iter().rev().find(|(m, _)| m == n) {
                return Some(*s);
            }
        }
        None
    }
    fn bind(&mut self, n: &str, t: Ty, mutable: bool, pos: Pos) -> R<usize> {
        check_name(n, pos)?;
        if self
            .scopes
            .last()
            .is_some_and(|sc| sc.iter().any(|(m, _)| m == n))
        {
            return err(
                "E0102",
                format!("{n} is already declared in this block"),
                pos,
            );
        }
        let s = self.slot(n, t, mutable, pos);
        self.scopes.last_mut().unwrap().push((n.into(), s));
        self.owned.last_mut().unwrap().push(s);
        Ok(s)
    }
    fn open(&mut self) {
        self.scopes.push(vec![]);
        self.owned.push(vec![]);
    }
    fn close(&mut self, pos: Pos) {
        let o = self.owned.pop().unwrap_or_default();
        self.scopes.pop();
        if !self.dead {
            for s in o.into_iter().rev() {
                self.release(s, pos);
            }
        }
    }
    /// Stores an operand in a fresh temporary unless it already is a stable one.
    fn spill(&mut self, v: V, pos: Pos) -> Place {
        let (op, t) = v;
        if let Op::Load(p) | Op::Move(p) = &op {
            if p.proj.is_empty() && self.f.slots[p.slot].temp && self.temps.contains(&p.slot) {
                return p.clone();
            }
        }
        let s = self.owned_temp(t, pos);
        let p = Place::new(s);
        self.emit(
            InstKind::Assign {
                dst: p.clone(),
                src: op,
            },
            pos,
        );
        p
    }
    /// Keeps the value of an operand fixed while later operands run (G4).
    fn fix(&mut self, v: V, pos: Pos) -> Op {
        match &v.0 {
            Op::Const(_) => v.0,
            Op::Load(p) | Op::Move(p) if p.proj.is_empty() && self.f.slots[p.slot].temp => v.0,
            _ => {
                let t = v.1.clone();
                let p = self.spill(v, pos);
                self.take(p, &t)
            }
        }
    }
    fn out(&mut self, t: Ty, pos: Pos) -> (Place, V) {
        let p = Place::new(self.owned_temp(t.clone(), pos));
        let op = self.take(p.clone(), &t);
        (p, (op, t))
    }

    // ----- functions and contracts -----

    fn function_body(&mut self, sig: &Sig) -> R<()> {
        let pos = sig.decl.sig.pos;
        for (n, t) in &sig.params {
            let s = self.slot(n, t.clone(), false, pos);
            self.scopes[0].push((n.clone(), s));
            self.owned[0].push(s);
        }
        self.f.params = sig.params.len();
        let cs = &sig.decl.sig.contracts;
        self.ctx = Ctx::Pre;
        for c in cs.iter().filter(|c| c.kind == ContractKind::Pre) {
            self.contract(&c.expr, Fault::Pre)?;
        }
        // old(x) is evaluated on entry.
        for c in cs.iter().filter(|c| c.kind == ContractKind::Post) {
            let mut found = Vec::new();
            find_olds(&c.expr, &mut found);
            for e in found {
                let ExprKind::Call { args, .. } = &e.kind else {
                    continue;
                };
                if args.len() != 1 {
                    return err("E0201", "old takes one argument", e.pos);
                }
                let (p, t) = self.inspect(&args[0].value, None)?;
                if !self.cx.prog.is_copy(&t) {
                    return err("E0403", "old(x) needs a Copy type", e.pos);
                }
                let s = self.temp(t.clone(), e.pos);
                self.emit(
                    InstKind::Assign {
                        dst: Place::new(s),
                        src: Op::Load(p),
                    },
                    e.pos,
                );
                self.olds.push((e.clone(), s, t));
            }
        }
        self.release_temps(0, pos);
        self.ctx = Ctx::Body;
        let has_post = cs.iter().any(|c| c.kind == ContractKind::Post);
        let inv = sig.public
            && (self.cx.has_invariant(&sig.ret)
                || sig.params.iter().any(|p| self.cx.mut_invariant(&p.1)));
        let mut kept = Vec::new();
        if inv {
            for (i, (_, t)) in sig.params.iter().enumerate() {
                if self.cx.mut_invariant(t) {
                    // The body may move the parameter, so the check uses a copy of the references.
                    let k = self.temp(t.clone(), pos);
                    self.f.slots[k].name = "invariant".into();
                    self.emit(
                        InstKind::Assign {
                            dst: Place::new(k),
                            src: Op::Load(Place::new(i)),
                        },
                        pos,
                    );
                    kept.push((k, t.clone()));
                }
            }
        }
        if has_post || inv {
            let r = self.slot("result", sig.ret.clone(), false, pos);
            let b = self.new_block();
            self.exit = Some((b, r));
        }
        let body = sig.decl.body.clone().unwrap_or_default();
        let mut returned = false;
        self.block(&body)?;
        if !self.dead {
            if sig.ret != Ty::Unit {
                return err("E0201", "function can end without returning a value", pos);
            }
            self.do_return(unit().0, pos)?;
        }
        for b in &self.f.blocks {
            if let Some(i) = b.insts.last() {
                match (&i.kind, self.exit) {
                    (InstKind::Return(_), _) => returned = true,
                    (InstKind::Jump(t), Some((e, _))) if *t == e => returned = true,
                    _ => {}
                }
            }
        }
        if sig.ret.has_ref() && sig.ret_from.is_none() && !returned {
            return err(
                "E0303",
                "a returned reference needs self or exactly one reference parameter",
                pos,
            );
        }
        if let Some((b, r)) = self.exit {
            self.start(b);
            let rp = Place::new(r);
            if inv {
                for (k, t) in &kept {
                    self.walk_mut(&Place::new(*k), t, pos)?;
                }
                if self.cx.has_invariant(&sig.ret) {
                    self.call_inv(&rp, &sig.ret, pos);
                }
                // A returned &mut may lead to a record the caller could not reach before.
                if self.cx.mut_invariant(&sig.ret) {
                    self.walk_mut(&rp, &sig.ret, pos)?;
                }
            }
            self.scopes.push(vec![("result".into(), r)]);
            self.ctx = Ctx::Post;
            for c in cs.iter().filter(|c| c.kind == ContractKind::Post) {
                self.contract(&c.expr, Fault::Post)?;
            }
            self.ctx = Ctx::Body;
            self.scopes.pop();
            self.release_scopes(0, pos);
            let op = self.take(rp, &sig.ret);
            self.emit(InstKind::Return(op), pos);
        }
        Ok(())
    }

    fn contract(&mut self, e: &Expr, fault: Fault) -> R<()> {
        let (op, _) = self.expr_as(e, &Ty::Bool)?;
        self.emit(InstKind::Check { fault, val: op }, e.pos);
        self.release_temps(0, e.pos);
        Ok(())
    }

    fn call_inv(&mut self, p: &Place, t: &Ty, pos: Pos) {
        let f = self.cx.invariant_fn(t);
        let r = Place::new(self.temp(Ty::reference(false, t.clone()), pos));
        self.emit(
            InstKind::Borrow {
                dst: r.clone(),
                place: p.clone(),
                mutable: false,
            },
            pos,
        );
        let d = Place::new(self.temp(Ty::Unit, pos));
        self.emit(
            InstKind::Call {
                dst: d,
                callee: Callee::Fn(f),
                args: vec![Op::Load(r)],
            },
            pos,
        );
    }

    fn each(
        &mut self,
        p: &Place,
        pos: Pos,
        body: &mut dyn FnMut(&mut Self, Place) -> R<()>,
    ) -> R<()> {
        let i = Place::new(self.temp(Ty::Int(IntK::Usize), pos));
        let n = Place::new(self.temp(Ty::Int(IntK::Usize), pos));
        let c = Place::new(self.temp(Ty::Bool, pos));
        self.emit(
            InstKind::Assign {
                dst: i.clone(),
                src: int(0, IntK::Usize),
            },
            pos,
        );
        self.emit(
            InstKind::Len {
                dst: n.clone(),
                place: p.clone(),
            },
            pos,
        );
        let (head, inner, done) = (self.new_block(), self.new_block(), self.new_block());
        self.goto(head, pos);
        self.start(head);
        self.emit(
            InstKind::Cmp {
                dst: c.clone(),
                op: Cmp::Lt,
                a: Op::Load(i.clone()),
                b: Op::Load(n),
            },
            pos,
        );
        self.branch(Op::Load(c), inner, done, pos);
        self.start(inner);
        let k = self.temp(Ty::Int(IntK::Usize), pos);
        self.emit(
            InstKind::Assign {
                dst: Place::new(k),
                src: Op::Load(i.clone()),
            },
            pos,
        );
        self.emit(
            InstKind::CheckBounds {
                idx: Op::Load(Place::new(k)),
                place: p.clone(),
            },
            pos,
        );
        body(self, p.with(Proj::Index(k)))?;
        self.emit(
            InstKind::Arith {
                dst: i.clone(),
                op: Arith::Add,
                mode: Mode::Wrap,
                kind: IntK::Usize,
                a: Op::Load(i),
                b: int(1, IntK::Usize),
            },
            pos,
        );
        self.goto(head, pos);
        self.start(done);
        Ok(())
    }

    fn each_variant(
        &mut self,
        p: &Place,
        t: &Ty,
        pos: Pos,
        body: &mut dyn FnMut(&mut Self, Place, &Ty) -> R<()>,
    ) -> R<()> {
        let vs = self.cx.prog.variants(t).unwrap_or_default();
        let done = self.new_block();
        for (vi, (_, fs)) in vs.iter().enumerate() {
            if fs.is_empty() {
                continue;
            }
            let c = Place::new(self.temp(Ty::Bool, pos));
            self.emit(
                InstKind::IsVariant {
                    dst: c.clone(),
                    place: p.clone(),
                    variant: vi,
                },
                pos,
            );
            let (yes, no) = (self.new_block(), self.new_block());
            self.branch(Op::Load(c), yes, no, pos);
            self.start(yes);
            for (fi, ft) in fs.iter().enumerate() {
                body(self, p.with(Proj::Variant(vi, fi)), ft)?;
            }
            self.goto(done, pos);
            self.start(no);
        }
        self.goto(done, pos);
        self.start(done);
        Ok(())
    }

    fn walk_invariant(&mut self, p: &Place, t: &Ty, pos: Pos, top: bool) -> R<()> {
        if !self.cx.has_invariant(t) {
            return Ok(());
        }
        if !top {
            if let Ty::Def(_) = t {
                self.call_inv(p, t, pos);
                return Ok(());
            }
        }
        match t {
            Ty::Def(d) => {
                if let DefKind::Record { fields, .. } = self.cx.prog.defs[*d].kind.clone() {
                    for (i, (_, ft)) in fields.iter().enumerate() {
                        self.walk_invariant(&p.with(Proj::Field(i)), ft, pos, false)?;
                    }
                    let invs = self
                        .cx
                        .invs
                        .iter()
                        .find(|x| x.0 == *d)
                        .map(|x| x.1.clone())
                        .unwrap_or_default();
                    self.inv_fields = fields
                        .iter()
                        .enumerate()
                        .map(|(i, (n, ft))| (n.clone(), p.with(Proj::Field(i)), ft.clone()))
                        .collect();
                    for e in invs {
                        self.contract(&e, Fault::Invariant)?;
                    }
                } else {
                    self.each_variant(p, t, pos, &mut |l, q, ft| {
                        l.walk_invariant(&q, ft, pos, false)
                    })?;
                }
            }
            Ty::Tuple(ts) => {
                for (i, ft) in ts.iter().enumerate() {
                    self.walk_invariant(&p.with(Proj::Field(i)), ft, pos, false)?;
                }
            }
            Ty::Array(e, _) | Ty::Vec(e) => {
                let e = (**e).clone();
                self.each(p, pos, &mut |l, q| l.walk_invariant(&q, &e, pos, false))?;
            }
            Ty::Option(_) | Ty::Result(..) => {
                self.each_variant(p, t, pos, &mut |l, q, ft| {
                    l.walk_invariant(&q, ft, pos, false)
                })?;
            }
            _ => return unsupported("invariant check for this type", pos),
        }
        Ok(())
    }

    fn walk_mut(&mut self, p: &Place, t: &Ty, pos: Pos) -> R<()> {
        if !self.cx.mut_invariant(t) {
            return Ok(());
        }
        match t {
            Ty::Ref(true, i) => self.call_inv(&p.with(Proj::Deref), i, pos),
            Ty::SliceMut(e) => {
                let e = (**e).clone();
                self.each(p, pos, &mut |l, q| {
                    l.call_inv(&q, &e, pos);
                    Ok(())
                })?;
            }
            Ty::Tuple(ts) => {
                for (i, ft) in ts.iter().enumerate() {
                    self.walk_mut(&p.with(Proj::Field(i)), ft, pos)?;
                }
            }
            Ty::Array(e, _) => {
                let e = (**e).clone();
                self.each(p, pos, &mut |l, q| l.walk_mut(&q, &e, pos))?;
            }
            Ty::Option(_) | Ty::Result(..) => {
                self.each_variant(p, t, pos, &mut |l, q, ft| l.walk_mut(&q, ft, pos))?;
            }
            _ => return unsupported("invariant check for this type", pos),
        }
        Ok(())
    }

    fn do_return(&mut self, op: Op, pos: Pos) -> R<()> {
        if self.dead {
            return Ok(());
        }
        let ret = self.f.ret.clone();
        if ret.has_ref() && self.f.ret_from.is_none() {
            return err(
                "E0303",
                "a returned reference needs self or exactly one reference parameter",
                pos,
            );
        }
        let s = match self.exit {
            Some((_, r)) => r,
            None => self.temp(ret.clone(), pos),
        };
        self.emit(
            InstKind::Assign {
                dst: Place::new(s),
                src: op,
            },
            pos,
        );
        self.leave();
        match self.exit {
            Some((b, _)) => {
                // Parameters stay alive for post and invariant checks.
                let ts = self.temps.clone();
                for t in ts.into_iter().rev() {
                    self.release(t, pos);
                }
                for d in (0..self.owned.len()).rev() {
                    for t in self.owned[d].clone().into_iter().rev() {
                        if t >= self.f.params {
                            self.release(t, pos);
                        }
                    }
                }
                self.goto(b, pos);
            }
            None => {
                self.release_scopes(0, pos);
                let o = self.take(Place::new(s), &ret);
                self.emit(InstKind::Return(o), pos);
                self.dead = true;
            }
        }
        Ok(())
    }

    // ----- statements -----

    fn block(&mut self, b: &[Stmt]) -> R<()> {
        self.open();
        let mut last = self.f.pos;
        let mut gone = false;
        for s in b {
            if self.dead {
                // Unreachable code is still checked, in a block nothing jumps to.
                gone = true;
                let nb = self.new_block();
                if self.left.is_empty() {
                    self.leave();
                }
                for (from, at) in std::mem::take(&mut self.left) {
                    self.f.dead.push(Dead { from, at, to: nb });
                }
                self.start(nb);
            }
            last = stmt_pos(s);
            self.left.clear();
            self.stmt(s)?;
        }
        if gone {
            if !self.dead {
                self.leave();
                self.emit(InstKind::Fault(Fault::Assert), last);
            }
            self.dead = true;
        }
        self.close(last);
        Ok(())
    }

    fn cond(&mut self, e: &Expr) -> R<Op> {
        let m = self.temps.len();
        let (v, _) = self.expr_as(e, &Ty::Bool)?;
        let c = Place::new(self.temp(Ty::Bool, e.pos));
        self.emit(
            InstKind::Assign {
                dst: c.clone(),
                src: v,
            },
            e.pos,
        );
        self.release_temps(m, e.pos);
        Ok(Op::Load(c))
    }

    fn stmt(&mut self, s: &Stmt) -> R<()> {
        let m = self.temps.len();
        let pos = stmt_pos(s);
        match s {
            Stmt::Let {
                mutable,
                pattern,
                ty,
                value,
                ..
            } => {
                let want = match ty {
                    Some(t) => Some(self.cx.resolve(t)?),
                    None => None,
                };
                if *pattern == Pattern::Wild {
                    match &want {
                        Some(w) => {
                            self.expr_as(value, w)?;
                        }
                        None => {
                            self.inspect(value, None)?;
                        }
                    }
                    self.release_temps(m, pos);
                    return Ok(());
                }
                self.extend = matches!(
                    value.kind,
                    ExprKind::Unary {
                        op: UnaryOp::Ref | UnaryOp::RefMut,
                        ..
                    }
                );
                let v = match &want {
                    Some(w) => self.expr_as(value, w)?,
                    None => self.expr(value, None)?,
                };
                self.extend = false;
                let (op, t) = v;
                if t.has_unknown() {
                    let Some(n) = bind_name(pattern) else {
                        return err(
                            "E0201",
                            "the element type of this Vec is unknown",
                            value.pos,
                        );
                    };
                    let s = self.bind(n, t, *mutable, value.pos)?;
                    self.pending.insert(s, root_pos(value));
                    self.release_temps(m, pos);
                    return Ok(());
                }
                let pat = self.pattern(pattern, &t, value.pos)?;
                if !irrefutable(&pat) {
                    return err("E0203", "this pattern does not cover every case", value.pos);
                }
                if let Pat::Bind(n, t) = pat {
                    let s = self.bind(&n, t, *mutable, value.pos)?;
                    self.emit(
                        InstKind::Assign {
                            dst: Place::new(s),
                            src: op,
                        },
                        ret_pos(value),
                    );
                } else {
                    let p = self.spill((op, t), value.pos);
                    self.bind_pat(&pat, &p, *mutable, value.pos, true)?;
                }
            }
            Stmt::Return { value, .. } => {
                let ret = self.f.ret.clone();
                match value {
                    Some(e) => {
                        let (op, _) = self.expr_as(e, &ret)?;
                        let at = if ret.has_ref() && self.f.ret_from.is_none() {
                            e.pos
                        } else {
                            ret_pos(e)
                        };
                        self.do_return(op, at)?;
                    }
                    None => {
                        if ret != Ty::Unit {
                            return err("E0201", "return needs a value", pos);
                        }
                        self.do_return(unit().0, pos)?;
                    }
                }
            }
            Stmt::Break { .. } | Stmt::Continue { .. } => {
                let Some(lp) = self.loops.last_mut() else {
                    return err("", "break or continue outside a loop", pos);
                };
                let target = if matches!(s, Stmt::Break { .. }) {
                    lp.has_break = true;
                    lp.brk
                } else {
                    lp.cont
                };
                let d = lp.depth;
                self.leave();
                self.release_scopes(d, pos);
                self.goto(target, pos);
            }
            Stmt::If {
                arms, otherwise, ..
            } => {
                let done = self.new_block();
                let mut live = false;
                for (c, b) in arms {
                    let op = self.cond(c)?;
                    let (yes, no) = (self.new_block(), self.new_block());
                    self.branch(op, yes, no, c.pos);
                    self.start(yes);
                    self.block(b)?;
                    live |= !self.dead;
                    self.goto(done, pos);
                    self.start(no);
                }
                if let Some(b) = otherwise {
                    self.block(b)?;
                }
                live |= !self.dead;
                self.goto(done, pos);
                self.start(done);
                self.dead = !live;
            }
            Stmt::Loop { every, body, .. } => {
                let (head, done) = (self.new_block(), self.new_block());
                let mut cont = head;
                let mut tick = None;
                if let Some(e) = every {
                    let dur = Ty::Int(IntK::Dur);
                    let (d, _) = self.expr_as(e, &dur)?;
                    if self.cx.const_duration(e) == Some(0) {
                        return err("E0202", "loop every needs a period above 0", e.pos);
                    }
                    let keep = Place::new(self.temp(dur, pos));
                    self.emit(
                        InstKind::Assign {
                            dst: keep.clone(),
                            src: d,
                        },
                        pos,
                    );
                    self.release_temps(m, pos);
                    let at = Place::new(self.temp(Ty::Int(IntK::Inst), pos));
                    self.emit(
                        InstKind::Call {
                            dst: at.clone(),
                            callee: Callee::Sys(Sys::Now),
                            args: vec![],
                        },
                        pos,
                    );
                    cont = self.new_block();
                    tick = Some((at, keep));
                }
                self.goto(head, pos);
                self.start(head);
                let brk = self.loop_body(body, done, cont, pos)?;
                if let Some((at, d)) = tick {
                    self.start(cont);
                    let args = vec![Op::Load(at.clone()), Op::Load(d)];
                    self.emit(
                        InstKind::Call {
                            dst: at,
                            callee: Callee::Sys(Sys::Tick),
                            args,
                        },
                        pos,
                    );
                    self.goto(head, pos);
                }
                if !brk {
                    self.left.push((head, 0));
                }
                self.start(done);
                self.dead = !brk;
            }
            Stmt::While { cond, body, .. } => {
                let (head, inner, done) = (self.new_block(), self.new_block(), self.new_block());
                self.goto(head, pos);
                self.start(head);
                let op = self.cond(cond)?;
                self.branch(op, inner, done, cond.pos);
                self.start(inner);
                self.loop_body(body, done, head, pos)?;
                self.start(done);
            }
            Stmt::For {
                pattern,
                range,
                body,
                ..
            } => self.for_stmt(pattern, range, body, pos)?,
            Stmt::Select { arms, within, .. } => self.select_stmt(arms, within, pos)?,
            Stmt::Match { value, arms, .. } => self.match_stmt(value, arms, pos)?,
            Stmt::Expr {
                expr, assign: None, ..
            } => {
                let (_, t) = self.expr(expr, None)?;
                if matches!(t, Ty::Result(..)) {
                    return err(
                        "E0204",
                        "unused Result; use let _ := to discard it",
                        expr.pos,
                    );
                }
            }
            Stmt::Expr {
                expr,
                assign: Some((op, rhs)),
                ..
            } => self.assign(expr, *op, rhs)?,
        }
        self.release_temps(m, pos);
        Ok(())
    }

    fn loop_body(&mut self, body: &[Stmt], brk: usize, cont: usize, pos: Pos) -> R<bool> {
        self.loops.push(LoopCx {
            brk,
            cont,
            depth: self.owned.len(),
            has_break: false,
        });
        let saved = std::mem::take(&mut self.temps);
        self.block(body)?;
        self.temps = saved;
        self.goto(cont, pos);
        Ok(self.loops.pop().is_some_and(|l| l.has_break))
    }

    fn assign(&mut self, lhs: &Expr, op: AssignOp, rhs: &Expr) -> R<()> {
        let at = root_pos(lhs);
        let Some((p, t)) = self.place(lhs)? else {
            return err("E0201", "cannot assign to this expression", at);
        };
        if t.has_unknown() {
            return err("E0201", "the element type of this Vec is unknown", at);
        }
        self.writable(&p, at)?;
        if op == AssignOp::Set {
            let v = self.expr_as(rhs, &t)?;
            let src = self.fix(v, ret_pos(rhs));
            if p.proj.is_empty() && self.cx.prog.needs_drop(&t) {
                self.emit(InstKind::Drop { slot: p.slot }, at);
            }
            let w = if t.tracks() { ret_pos(rhs) } else { at };
            self.emit(InstKind::Assign { dst: p, src }, w);
            return Ok(());
        }
        let a = match op {
            AssignOp::Add => Arith::Add,
            AssignOp::Sub => Arith::Sub,
            AssignOp::Mul => Arith::Mul,
            _ => Arith::Div,
        };
        if matches!(t, Ty::Float(_)) {
            let cur = self.fix((Op::Load(p.clone()), t.clone()), at);
            let b = self.expr(rhs, Some(&t))?;
            let (src, _) = self.float(a, (cur, t), b, at)?;
            self.emit(InstKind::Assign { dst: p, src }, at);
            return Ok(());
        }
        if self.cx.prog.int_kind(&t).is_none() {
            return err("E0201", "arithmetic needs integers", at);
        };
        let cur = self.fix((Op::Load(p.clone()), t.clone()), at);
        let hint = self.arith_hint(&t);
        let (b, bt) = self.expr(rhs, Some(&hint))?;
        if t == Ty::Int(IntK::Inst) {
            let (src, _) = self.instant(a, (cur, t.clone()), (b, bt), at)?;
            let src = self
                .coerce(
                    (
                        src,
                        if a == Arith::Add {
                            t.clone()
                        } else {
                            Ty::Int(IntK::Dur)
                        },
                    ),
                    &t,
                    at,
                    None,
                )?
                .0;
            self.emit(InstKind::Assign { dst: p, src }, at);
            return Ok(());
        }
        let (rt, rk) = self.arith_ty(&t, &bt, at)?;
        self.dur_op(a, rk, at)?;
        let v = self.arith(a, Mode::Trap, rk, cur, b, rt, at);
        let (src, _) = self.coerce(v, &t, at, None)?;
        self.emit(InstKind::Assign { dst: p, src }, at);
        Ok(())
    }

    /// Whether a place may be changed or mutably borrowed.
    fn writable(&self, p: &Place, at: Pos) -> R<()> {
        let s = &self.f.slots[p.slot];
        let mut t = s.ty.clone();
        let mut ok = s.mutable;
        if t.is_slice() && !p.proj.is_empty() {
            ok = matches!(t, Ty::SliceMut(_));
        }
        for pr in &p.proj {
            match pr {
                Proj::Deref => {
                    if let Ty::Ref(m, i) = t {
                        ok = m;
                        t = *i;
                    }
                }
                Proj::Field(i) => t = self.cx.prog.fields(&t).unwrap_or_default().swap_remove(*i),
                Proj::Variant(v, i) => {
                    t = self
                        .cx
                        .prog
                        .variants(&t)
                        .unwrap_or_default()
                        .swap_remove(*v)
                        .1
                        .swap_remove(*i)
                }
                Proj::Index(_) => {
                    if t.is_slice() {
                        ok = matches!(t, Ty::SliceMut(_));
                    }
                    t = self.cx.prog.elem(&t).unwrap_or(Ty::Unit);
                }
            }
        }
        if ok {
            Ok(())
        } else {
            err(
                "E0302",
                "this value cannot be changed; it needs let mut or &mut",
                at,
            )
        }
    }

    fn for_stmt(&mut self, pattern: &Pattern, range: &Expr, body: &[Stmt], pos: Pos) -> R<()> {
        let outer = self.temps.len();
        self.open();
        if let ExprKind::Range {
            start,
            end: Some(end),
        } = &range.kind
        {
            let (a, b) = self.pair(start, end, None)?;
            if a.1 != b.1 {
                return err(
                    "E0201",
                    format!(
                        "for bounds have different types: {} and {}",
                        self.tn(&a.1),
                        self.tn(&b.1)
                    ),
                    end.pos,
                );
            }
            let t = a.1.clone();
            let Some(k) = self.cx.prog.number(&t) else {
                return err("E0201", "for bounds must be integers", start.pos);
            };
            let Some(name) = bind_name(pattern).or(if *pattern == Pattern::Wild {
                Some("_")
            } else {
                None
            }) else {
                return err("E0201", "the loop variable must be a name", start.pos);
            };
            let i = Place::new(self.temp(t.clone(), pos));
            let hi = Place::new(self.temp(t.clone(), pos));
            self.emit(
                InstKind::Assign {
                    dst: i.clone(),
                    src: a.0,
                },
                pos,
            );
            self.emit(
                InstKind::Assign {
                    dst: hi.clone(),
                    src: b.0,
                },
                pos,
            );
            self.release_temps(outer, pos);
            let c = Place::new(self.temp(Ty::Bool, pos));
            self.emit(
                InstKind::Cmp {
                    dst: c.clone(),
                    op: Cmp::Le,
                    a: Op::Load(i.clone()),
                    b: Op::Load(hi.clone()),
                },
                pos,
            );
            let (inner, next, step, done) = (
                self.new_block(),
                self.new_block(),
                self.new_block(),
                self.new_block(),
            );
            self.branch(Op::Load(c.clone()), inner, done, pos);
            self.start(inner);
            self.open();
            if name != "_" {
                let s = self.bind(name, t.clone(), false, start.pos)?;
                self.emit(
                    InstKind::Assign {
                        dst: Place::new(s),
                        src: Op::Load(i.clone()),
                    },
                    pos,
                );
            }
            self.loop_body(body, done, next, pos)?;
            self.close(pos);
            self.start(next);
            self.emit(
                InstKind::Cmp {
                    dst: c.clone(),
                    op: Cmp::Eq,
                    a: Op::Load(i.clone()),
                    b: Op::Load(hi),
                },
                pos,
            );
            self.branch(Op::Load(c), done, step, pos);
            self.start(step);
            self.emit(
                InstKind::Arith {
                    dst: i.clone(),
                    op: Arith::Add,
                    mode: Mode::Wrap,
                    kind: k,
                    a: Op::Load(i),
                    b: int(1, k),
                },
                pos,
            );
            self.goto(inner, pos);
            self.start(done);
            self.close(pos);
            return Ok(());
        }
        let at = root_pos(range);
        let (p, t) = self.inspect(range, None)?;
        let (p, t) = deref(p, t);
        let Some(e) = self.cx.prog.elem(&t) else {
            return err("E0201", "for needs an array, a slice or a Vec", at);
        };
        if e.has_unknown() {
            return err("E0201", "the element type of this Vec is unknown", at);
        }
        no_ref_in(&e, "a collection", at)?;
        let keep: Vec<usize> = self.temps.split_off(outer);
        self.owned.last_mut().unwrap().extend(keep);
        let rt = Ty::reference(false, t.clone());
        let h = Place::new(self.temp(rt, at));
        self.emit(
            InstKind::Borrow {
                dst: h.clone(),
                place: p,
                mutable: false,
            },
            at,
        );
        self.owned.last_mut().unwrap().push(h.slot);
        let base = if t.is_slice() { h } else { h.with(Proj::Deref) };
        let i = Place::new(self.temp(Ty::Int(IntK::Usize), pos));
        let n = Place::new(self.temp(Ty::Int(IntK::Usize), pos));
        let c = Place::new(self.temp(Ty::Bool, pos));
        self.emit(
            InstKind::Assign {
                dst: i.clone(),
                src: int(0, IntK::Usize),
            },
            pos,
        );
        self.emit(
            InstKind::Len {
                dst: n.clone(),
                place: base.clone(),
            },
            at,
        );
        let (head, inner, next, done) = (
            self.new_block(),
            self.new_block(),
            self.new_block(),
            self.new_block(),
        );
        self.goto(head, pos);
        self.start(head);
        self.emit(
            InstKind::Cmp {
                dst: c.clone(),
                op: Cmp::Lt,
                a: Op::Load(i.clone()),
                b: Op::Load(n.clone()),
            },
            pos,
        );
        self.branch(Op::Load(c), inner, done, pos);
        self.start(inner);
        let k = self.temp(Ty::Int(IntK::Usize), pos);
        self.emit(
            InstKind::Assign {
                dst: Place::new(k),
                src: Op::Load(i.clone()),
            },
            pos,
        );
        self.emit(
            InstKind::CheckBounds {
                idx: Op::Load(Place::new(k)),
                place: base.clone(),
            },
            at,
        );
        let el = base.with(Proj::Index(k));
        self.open();
        if matches!(pattern, Pattern::Tuple(_)) {
            return unsupported("tuple patterns in for loops", at);
        } else {
            let r = Ty::reference(false, e);
            let pat = self.pattern(pattern, &r, at)?;
            match pat {
                Pat::Bind(nm, r) => {
                    let s = self.bind(&nm, r, false, at)?;
                    self.emit(
                        InstKind::Borrow {
                            dst: Place::new(s),
                            place: el,
                            mutable: false,
                        },
                        at,
                    );
                }
                Pat::Any => {}
                _ => return err("E0201", "the loop variable must be a name", at),
            }
        }
        self.loops.push(LoopCx {
            brk: done,
            cont: next,
            depth: self.owned.len() - 1,
            has_break: false,
        });
        let saved = std::mem::take(&mut self.temps);
        self.block(body)?;
        self.temps = saved;
        self.close(pos);
        self.goto(next, pos);
        self.loops.pop();
        self.start(next);
        self.emit(
            InstKind::Arith {
                dst: i.clone(),
                op: Arith::Add,
                mode: Mode::Wrap,
                kind: IntK::Usize,
                a: Op::Load(i),
                b: int(1, IntK::Usize),
            },
            pos,
        );
        self.goto(head, pos);
        self.start(done);
        // The collection stays borrowed until the loop is over.
        self.emit(
            InstKind::Len {
                dst: n,
                place: base,
            },
            at,
        );
        self.close(pos);
        Ok(())
    }

    // ----- patterns -----

    fn pattern(&mut self, p: &Pattern, t: &Ty, pos: Pos) -> R<Pat> {
        match p {
            Pattern::Wild => Ok(Pat::Any),
            Pattern::Literal(Literal::Decimal(_)) => {
                err("E0201", "a floating-point literal cannot be a pattern", pos)
            }
            Pattern::Literal(l) => {
                let e = Expr {
                    pos,
                    paren: false,
                    kind: ExprKind::Literal(l.clone()),
                };
                match (self.expr(&e, Some(t))?, t) {
                    ((Op::Const(c), lt), _) if lt == *t => Ok(Pat::Lit(c)),
                    ((_, lt), _) => self.mismatch(t, &lt, pos),
                }
            }
            Pattern::Tuple(ps) => {
                let ts = match t {
                    Ty::Tuple(ts) => ts.clone(),
                    Ty::Unit => vec![],
                    _ => {
                        return err(
                            "E0201",
                            format!("tuple pattern does not match {}", self.tn(t)),
                            pos,
                        )
                    }
                };
                if ts.len() != ps.len() {
                    return err("E0201", "tuple pattern has the wrong number of parts", pos);
                }
                let mut out = Vec::new();
                for (p, t) in ps.iter().zip(&ts) {
                    out.push(self.pattern(p, t, pos)?);
                }
                Ok(Pat::Tuple(out))
            }
            Pattern::Name { parts, args } => {
                let name = parts.last().unwrap();
                let vs = self.cx.prog.variants(t).unwrap_or_default();
                let qualified = parts.len() > 1;
                if qualified || args.is_some() || vs.iter().any(|v| v.0 == *name) {
                    self.cx.open_def(t, pos)?;
                    if !qualified
                        && matches!(t, Ty::Def(d) if self.cx.conc.crypto_error != Some(*d) && self.cx.owner(self.cx.def_name(*d)) != self.cx.units.here)
                    {
                        return err(
                            "E0201",
                            format!("write the full name of variant {name} of {}", self.tn(t)),
                            pos,
                        );
                    }
                }
                let key = self.cx.bare(name);
                let owner = match t {
                    Ty::Def(d) if self.cx.gen.of.contains_key(d) => self.cx.gen.of[d].0.clone(),
                    _ => self.tn(t),
                };
                if qualified && (parts.len() != 2 || owner != parts[0]) {
                    return err("E0101", format!("unknown variant {}", parts.join(".")), pos);
                }
                if let Some(vi) = vs.iter().position(|v| v.0 == *name) {
                    let fs = &vs[vi].1;
                    let args = args.as_deref().unwrap_or(&[]);
                    if args.len() != fs.len() {
                        return err("E0201", format!("{name} has {} fields", fs.len()), pos);
                    }
                    let mut out = Vec::new();
                    for (a, f) in args.iter().zip(fs) {
                        out.push(self.pattern(a, f, pos)?);
                    }
                    return Ok(Pat::Variant(vi, out));
                }
                if qualified {
                    return err("E0101", format!("unknown variant {}", parts.join(".")), pos);
                }
                if args.is_some()
                    || self.cx.variants.contains_key(&key)
                    || self.cx.gen.variants.contains_key(&key)
                    || matches!(name.as_str(), "Some" | "None" | "Ok" | "Err")
                {
                    return err(
                        "E0201",
                        format!("{name} is not a variant of {}", self.tn(t)),
                        pos,
                    );
                }
                if self.cx.is_const(name) {
                    return unsupported("constants in patterns", pos);
                }
                Ok(Pat::Bind(name.clone(), t.clone()))
            }
        }
    }

    fn moves(&self, p: &Pat) -> bool {
        match p {
            Pat::Bind(_, t) => !self.cx.prog.is_copy(t),
            Pat::Variant(_, ps) | Pat::Tuple(ps) => ps.iter().any(|p| self.moves(p)),
            _ => false,
        }
    }

    fn test_pat(&mut self, pat: &Pat, p: &Place, fail: usize, pos: Pos) {
        match pat {
            Pat::Any | Pat::Bind(..) => {}
            Pat::Lit(c) => {
                let d = Place::new(self.temp(Ty::Bool, pos));
                self.emit(
                    InstKind::Cmp {
                        dst: d.clone(),
                        op: Cmp::Eq,
                        a: Op::Load(p.clone()),
                        b: Op::Const(c.clone()),
                    },
                    pos,
                );
                let ok = self.new_block();
                self.branch(Op::Load(d), ok, fail, pos);
                self.start(ok);
            }
            Pat::Variant(v, ps) => {
                let d = Place::new(self.temp(Ty::Bool, pos));
                self.emit(
                    InstKind::IsVariant {
                        dst: d.clone(),
                        place: p.clone(),
                        variant: *v,
                    },
                    pos,
                );
                let ok = self.new_block();
                self.branch(Op::Load(d), ok, fail, pos);
                self.start(ok);
                for (i, q) in ps.iter().enumerate() {
                    self.test_pat(q, &p.with(Proj::Variant(*v, i)), fail, pos);
                }
            }
            Pat::Tuple(ps) => {
                for (i, q) in ps.iter().enumerate() {
                    self.test_pat(q, &p.with(Proj::Field(i)), fail, pos);
                }
            }
        }
    }

    fn bind_pat(&mut self, pat: &Pat, p: &Place, mutable: bool, pos: Pos, owned: bool) -> R<()> {
        match pat {
            Pat::Bind(n, t) => {
                if !owned && !self.cx.prog.is_copy(t) {
                    return err(
                        "E0301",
                        "cannot move a value out of a field, an element or a reference",
                        pos,
                    );
                }
                let s = self.bind(n, t.clone(), mutable, pos)?;
                let src = self.take(p.clone(), t);
                self.emit(
                    InstKind::Assign {
                        dst: Place::new(s),
                        src,
                    },
                    pos,
                );
            }
            Pat::Variant(v, ps) => {
                for (i, q) in ps.iter().enumerate() {
                    self.bind_pat(q, &p.with(Proj::Variant(*v, i)), mutable, pos, owned)?;
                }
            }
            Pat::Tuple(ps) => {
                for (i, q) in ps.iter().enumerate() {
                    self.bind_pat(q, &p.with(Proj::Field(i)), mutable, pos, owned)?;
                }
            }
            _ => {}
        }
        Ok(())
    }

    fn match_stmt(&mut self, value: &Expr, arms: &[MatchArm], pos: Pos) -> R<()> {
        let outer = self.temps.len();
        let at = root_pos(value);
        self.open();
        let (p, t) = self.inspect(value, None)?;
        if t.has_unknown() {
            return err("E0201", "the element type of this Vec is unknown", at);
        }
        let (p, t) = deref(p, t);
        let keep: Vec<usize> = self.temps.split_off(outer);
        self.owned.last_mut().unwrap().extend(keep);
        let mut pats = Vec::new();
        let mut rows = Vec::new();
        for a in arms {
            let pat = self.pattern(&a.pattern, &t, pos)?;
            if a.guard.is_none() {
                rows.push(vec![pat.clone()]);
            }
            pats.push(pat);
        }
        let mut budget = 20000;
        if !self.covered(&rows, std::slice::from_ref(&t), &mut budget) {
            return err("E0203", "match does not cover every case", pos);
        }
        let is_temp = self.f.slots[p.slot].temp;
        let done = self.new_block();
        let mut live = false;
        for (a, pat) in arms.iter().zip(&pats) {
            let next = self.new_block();
            self.test_pat(pat, &p, next, a.pos);
            self.open();
            let bpos = if matches!(pat, Pat::Bind(..)) {
                at
            } else {
                a.pos
            };
            if self.moves(pat) {
                if !p.proj.is_empty() {
                    self.bind_pat(pat, &p, false, bpos, false)?;
                }
                if let Some(g) = &a.guard {
                    // The guard looks at the bindings before anything is moved.
                    self.guard_bind(pat, &p, bpos)?;
                    let c = self.guard(g, &p, &t)?;
                    self.inv_fields.clear();
                    self.scopes.pop();
                    let ok = self.new_block();
                    self.branch(c, ok, next, g.pos);
                    self.start(ok);
                }
                let src = if is_temp {
                    p.clone()
                } else {
                    let s = self.temp(t.clone(), at);
                    self.owned.last_mut().unwrap().push(s);
                    self.emit(
                        InstKind::Assign {
                            dst: Place::new(s),
                            src: Op::Move(p.clone()),
                        },
                        at,
                    );
                    Place::new(s)
                };
                self.bind_pat(pat, &src, false, bpos, true)?;
            } else {
                self.bind_pat(pat, &p, false, bpos, false)?;
                if let Some(g) = &a.guard {
                    let c = self.guard(g, &p, &t)?;
                    let ok = self.new_block();
                    self.branch(c, ok, next, g.pos);
                    self.start(ok);
                }
            }
            self.block(&a.body)?;
            self.close(a.pos);
            live |= !self.dead;
            self.goto(done, a.pos);
            self.start(next);
        }
        self.emit(InstKind::Fault(Fault::Assert), pos);
        self.start(done);
        self.dead = !live;
        self.close(pos);
        Ok(())
    }

    /// The matched value is borrowed while a guard runs, so the guard cannot change it.
    fn guard(&mut self, g: &Expr, p: &Place, t: &Ty) -> R<Op> {
        let h = Place::new(self.temp(Ty::Ref(false, Box::new(t.clone())), g.pos));
        self.emit(
            InstKind::Borrow {
                dst: h.clone(),
                place: p.clone(),
                mutable: false,
            },
            g.pos,
        );
        let c = self.cond(g)?;
        let k = Place::new(self.temp(Ty::Ref(false, Box::new(t.clone())), g.pos));
        self.emit(
            InstKind::Assign {
                dst: k,
                src: Op::Load(h),
            },
            g.pos,
        );
        Ok(c)
    }

    fn guard_bind(&mut self, pat: &Pat, p: &Place, pos: Pos) -> R<()> {
        self.scopes.push(vec![]);
        self.guard_walk(pat, p, pos)
    }

    fn guard_walk(&mut self, pat: &Pat, p: &Place, pos: Pos) -> R<()> {
        match pat {
            Pat::Bind(n, t) => {
                check_name(n, pos)?;
                self.inv_fields.push((n.clone(), p.clone(), t.clone()));
            }
            Pat::Variant(v, ps) => {
                for (i, q) in ps.iter().enumerate() {
                    self.guard_walk(q, &p.with(Proj::Variant(*v, i)), pos)?;
                }
            }
            Pat::Tuple(ps) => {
                for (i, q) in ps.iter().enumerate() {
                    self.guard_walk(q, &p.with(Proj::Field(i)), pos)?;
                }
            }
            _ => {}
        }
        Ok(())
    }

    /// True when the rows cover every combination of values.
    fn covered(&self, rows: &[Vec<Pat>], ts: &[Ty], budget: &mut u32) -> bool {
        if *budget == 0 {
            return false;
        }
        *budget -= 1;
        if rows.iter().any(|r| r.iter().all(irrefutable)) {
            return true;
        }
        if ts.is_empty() || rows.is_empty() {
            return false;
        }
        let t = &ts[0];
        let ctors: Option<Vec<(usize, Vec<Ty>)>> = match t {
            Ty::Bool => Some(vec![(0, vec![]), (1, vec![])]),
            Ty::Tuple(f) => Some(vec![(0, f.clone())]),
            Ty::Unit => Some(vec![(0, vec![])]),
            _ => self
                .cx
                .prog
                .variants(t)
                .map(|v| v.into_iter().enumerate().map(|(i, v)| (i, v.1)).collect()),
        };
        let wild = |p: &Pat| matches!(p, Pat::Any | Pat::Bind(..));
        let Some(ctors) = ctors else {
            let rest: Vec<Vec<Pat>> = rows
                .iter()
                .filter(|r| wild(&r[0]))
                .map(|r| r[1..].to_vec())
                .collect();
            return self.covered(&rest, &ts[1..], budget);
        };
        if rows.iter().all(|r| wild(&r[0])) {
            let rest: Vec<Vec<Pat>> = rows.iter().map(|r| r[1..].to_vec()).collect();
            return self.covered(&rest, &ts[1..], budget);
        }
        for (c, fs) in ctors {
            let mut sub = Vec::new();
            for r in rows {
                let mut n: Vec<Pat> = match &r[0] {
                    Pat::Any | Pat::Bind(..) => vec![Pat::Any; fs.len()],
                    Pat::Lit(Const::Bool(b)) if (*b as usize) == c => vec![],
                    Pat::Lit(_) => continue,
                    Pat::Variant(v, ps) if *v == c => ps.clone(),
                    Pat::Variant(..) => continue,
                    Pat::Tuple(ps) => ps.clone(),
                };
                n.extend_from_slice(&r[1..]);
                sub.push(n);
            }
            let mut nt = fs;
            nt.extend_from_slice(&ts[1..]);
            if !self.covered(&sub, &nt, budget) {
                return false;
            }
        }
        true
    }

    // ----- places and coercion -----

    fn var(&self, n: &str) -> Option<(Place, Ty)> {
        if let Some((_, p, t)) = self.inv_fields.iter().rev().find(|x| x.0 == n) {
            return Some((p.clone(), t.clone()));
        }
        self.lookup(n)
            .map(|s| (Place::new(s), self.f.slots[s].ty.clone()))
    }

    fn static_name(&self, e: &Expr) -> Option<String> {
        match &e.kind {
            ExprKind::Name(p) if self.var(&p[0]).is_none() && !self.cx.is_const(&p[0]) => {
                let n = &p[0];
                if self.cx.types.contains_key(n)
                    || self.cx.gen.types.contains_key(n)
                    || self.cx.gen.env.contains_key(n)
                    || self.cx.conc.objects.contains_key(n)
                    || self.cx.conc.channels.contains_key(n)
                    || check_name(n, e.pos).is_err() && !matches!(n.as_str(), "None")
                {
                    return Some(n.clone());
                }
                None
            }
            _ => None,
        }
    }

    fn is_place(&self, e: &Expr) -> bool {
        match &e.kind {
            ExprKind::Name(p) => self.var(&p[0]).is_some(),
            ExprKind::SelfKw => self.var("self").is_some(),
            ExprKind::Field { base, .. } => self.static_name(base).is_none(),
            ExprKind::TupleField { .. } => true,
            ExprKind::Index {
                index: Index::Expr(_),
                ..
            } => true,
            ExprKind::Unary {
                op: UnaryOp::Deref, ..
            } => true,
            _ => false,
        }
    }

    fn place(&mut self, e: &Expr) -> R<Option<(Place, Ty)>> {
        if let ExprKind::Name(p) = &e.kind {
            if self.var(&p[0]).is_none() && self.cx.is_const(&p[0]) {
                return err("E0302", "a constant cannot be changed", e.pos);
            }
        }
        if let ExprKind::Field { base, name } = &e.kind {
            if let Some(n) = self.static_name(base).filter(|n| {
                self.cx.conc.objects.contains_key(n) || self.cx.conc.channels.contains_key(n)
            }) {
                return err("E0101", format!("unknown name {n}.{name}"), root_pos(e));
            }
        }
        if !self.is_place(e) {
            return Ok(None);
        }
        self.inspect(e, None).map(Some)
    }

    /// Evaluates an expression to a place that can be read without moving it.
    fn inspect(&mut self, e: &Expr, want: Option<&Ty>) -> R<(Place, Ty)> {
        match &e.kind {
            ExprKind::Name(p) => {
                if let Some(v) = self.var(&p[0]) {
                    return Ok(v);
                }
            }
            ExprKind::SelfKw => {
                return match self.var("self") {
                    Some(v) => Ok(v),
                    None => err("E0101", "self is not available here", e.pos),
                };
            }
            ExprKind::Field { base, name } if self.static_name(base).is_none() => {
                let (p, t) = self.inspect(base, None)?;
                let (p, t) = deref(p, t);
                self.cx.open_def(&t, e.pos)?;
                if let Ty::Def(d) = &t {
                    if let DefKind::Record { fields, .. } = &self.cx.prog.defs[*d].kind {
                        if let Some(i) = fields.iter().position(|f| f.0 == *name) {
                            return Ok((p.with(Proj::Field(i)), fields[i].1.clone()));
                        }
                    }
                }
                return err(
                    "E0101",
                    format!("{} has no field {name}", self.tn(&t)),
                    e.pos,
                );
            }
            ExprKind::TupleField { base, index } => {
                let (p, t) = self.inspect(base, None)?;
                let (p, t) = deref(p, t);
                if let Ty::Tuple(ts) = &t {
                    if let Some(i) = index.parse::<usize>().ok().filter(|i| *i < ts.len()) {
                        return Ok((p.with(Proj::Field(i)), ts[i].clone()));
                    }
                }
                return err(
                    "E0201",
                    format!("{} has no part {index}", self.tn(&t)),
                    e.pos,
                );
            }
            ExprKind::Index {
                base,
                index: Index::Expr(ix),
            } => {
                let (p, t) = self.inspect(base, None)?;
                let (p, t) = deref(p, t);
                let el = match &t {
                    Ty::Array(el, _) | Ty::Slice(el) | Ty::SliceMut(el) => (**el).clone(),
                    _ => return err("E0201", format!("{} cannot be indexed", self.tn(&t)), e.pos),
                };
                let i = self.index(ix)?;
                let k = self.temp(Ty::Int(IntK::Usize), ix.pos);
                let kp = Place::new(k);
                self.emit(
                    InstKind::CheckBounds {
                        idx: i.clone(),
                        place: p.clone(),
                    },
                    root_pos(e),
                );
                self.emit(
                    InstKind::Convert {
                        dst: kp,
                        a: i,
                        checked: false,
                    },
                    ix.pos,
                );
                return Ok((p.with(Proj::Index(k)), el));
            }
            ExprKind::Unary {
                op: UnaryOp::Deref,
                expr,
            } => {
                let (p, t) = self.inspect(expr, None)?;
                return match t {
                    Ty::Ref(_, i) => Ok((p.with(Proj::Deref), *i)),
                    _ => err("E0201", "* needs a reference", e.pos),
                };
            }
            _ => {}
        }
        let v = self.expr(e, want)?;
        let t = v.1.clone();
        if t.has_unknown() {
            return err("E0201", "the element type of this Vec is unknown", e.pos);
        }
        Ok((self.spill(v, e.pos), t))
    }

    fn index(&mut self, e: &Expr) -> R<Op> {
        let (op, t) = self.expr(e, None)?;
        let ok = match &t {
            Ty::Int(k) => !k.time(),
            Ty::Def(d) => matches!(self.cx.prog.defs[*d].kind, DefKind::Range { .. }),
            _ => false,
        };
        if !ok {
            return err(
                "E0201",
                "an index must be an integer or a range type",
                e.pos,
            );
        }
        Ok(self.fix((op, t), e.pos))
    }

    fn expr_as(&mut self, e: &Expr, want: &Ty) -> R<V> {
        if matches!(self.ctx, Ctx::Pre | Ctx::Post) {
            if let ExprKind::Unary {
                op: UnaryOp::RefMut,
                ..
            } = e.kind
            {
                return err("E0401", "a contract cannot borrow mutably", e.pos);
            }
        }
        let v = self.expr(e, Some(want))?;
        self.coerce(v, want, root_pos(e), Some(e))
    }

    fn coerce(&mut self, v: V, want: &Ty, pos: Pos, e: Option<&Expr>) -> R<V> {
        let (op, t) = v;
        if let Some(e) = e {
            if matches!(e.kind, ExprKind::Name(_)) && self.cx.storable(&t, want) {
                if let Op::Const(Const::Int(c, _)) = &op {
                    let (lo, hi) = self.cx.prog.bounds(want).unwrap();
                    if *c < lo || *c > hi {
                        return err("E0202", "constant outside its range", pos);
                    }
                }
            }
        }
        match (&t, want) {
            (Ty::Ref(true, a), Ty::Ref(m, b)) if a == b => {
                if let Some(p) = op.place().cloned() {
                    let named = !(p.proj.is_empty() && self.f.slots[p.slot].temp);
                    if named || !*m {
                        return Ok(self.borrow(p.with(Proj::Deref), (**a).clone(), *m, pos));
                    }
                }
                Ok((op, t))
            }
            (Ty::SliceMut(a), Ty::Slice(b) | Ty::SliceMut(b)) if a == b => {
                let m = matches!(want, Ty::SliceMut(_));
                if let Some(p) = op.place().cloned() {
                    let named = !(p.proj.is_empty() && self.f.slots[p.slot].temp);
                    if named || !m {
                        return Ok(self.borrow(p, t, m, pos));
                    }
                }
                Ok((op, t))
            }
            _ if t == *want => Ok((op, t)),
            (Ty::Ref(false, a), Ty::Ref(true, b)) | (Ty::Slice(a), Ty::SliceMut(b)) if a == b => {
                err("E0302", "a shared reference cannot be used as &mut", pos)
            }
            (Ty::Ref(m1, a), Ty::Slice(b) | Ty::SliceMut(b)) if matches!(&**a, Ty::Array(x, _) if x == b) =>
            {
                let m = matches!(want, Ty::SliceMut(_));
                if m && !*m1 {
                    return err("E0302", "a shared reference cannot be used as &mut", pos);
                }
                let p = self.spill((op, t), pos);
                let (dst, out) = self.out(want.clone(), pos);
                self.emit(
                    InstKind::Borrow {
                        dst,
                        place: p.with(Proj::Deref),
                        mutable: m,
                    },
                    pos,
                );
                Ok(out)
            }
            _ if self.cx.storable(&t, want) => {
                let (lo, hi) = self.cx.prog.bounds(want).unwrap();
                let op = self.fix((op, t), pos);
                self.emit(
                    InstKind::CheckRange {
                        val: op.clone(),
                        lo,
                        hi,
                    },
                    pos,
                );
                let (dst, out) = self.out(want.clone(), pos);
                self.emit(
                    InstKind::Convert {
                        dst,
                        a: op,
                        checked: false,
                    },
                    pos,
                );
                Ok(out)
            }
            _ if t.has_unknown() => err("E0201", "the element type of this Vec is unknown", pos),
            _ => self.mismatch(want, &t, pos),
        }
    }

    fn borrow(&mut self, p: Place, t: Ty, m: bool, pos: Pos) -> V {
        let (dst, out) = self.out(Ty::reference(m, t), pos);
        self.emit(
            InstKind::Borrow {
                dst,
                place: p,
                mutable: m,
            },
            pos,
        );
        out
    }

    // ----- expressions -----

    fn literal(&self, v: i128, want: Option<&Ty>, pos: Pos) -> R<V> {
        if let Some(w @ (Ty::Float(_) | Ty::Int(IntK::Dur | IntK::Inst))) = want {
            return self.mismatch(w, &Ty::Int(IntK::I32), pos);
        }
        let t = match want {
            Some(w) if self.cx.prog.int_kind(w).is_some() => w.clone(),
            _ => Ty::Int(IntK::I32),
        };
        let (lo, hi) = self.cx.prog.bounds(&t).unwrap();
        if v < lo || v > hi {
            return err(
                "E0202",
                format!("constant outside the range of {}", self.tn(&t)),
                pos,
            );
        }
        Ok((Op::Const(Const::Int(v, t.clone())), t))
    }

    fn arith_hint(&self, t: &Ty) -> Ty {
        match t {
            Ty::Def(d) => match self.cx.prog.defs[*d].kind {
                DefKind::Range { base, .. } => Ty::Int(base),
                _ => t.clone(),
            },
            _ => t.clone(),
        }
    }

    fn is_new(&self, t: &Ty) -> bool {
        matches!(t, Ty::Def(d) if matches!(self.cx.prog.defs[*d].kind, DefKind::New { .. }))
    }

    fn number(&self, t: &Ty) -> Option<IntK> {
        match t {
            Ty::Int(k) if !k.time() => Some(*k),
            _ => None,
        }
    }

    /// Arithmetic with an `Instant` (`T39`).
    fn instant(&mut self, op: Arith, a: V, b: V, pos: Pos) -> R<V> {
        let (i, d) = (Ty::Int(IntK::Inst), Ty::Int(IntK::Dur));
        let rt = match op {
            Arith::Add if a.1 == i && b.1 == d => i,
            Arith::Sub if a.1 == i && b.1 == i => d,
            _ => {
                return err(
                    "E0201",
                    "Instant allows only Instant + Duration and Instant - Instant",
                    pos,
                )
            }
        };
        let a = self.fix(a, pos);
        let b = self.fix(b, pos);
        Ok(self.arith(op, Mode::Trap, IntK::Inst, a, b, rt, pos))
    }

    fn sys(&mut self, s: Sys, args: Vec<Op>, t: Ty, pos: Pos) -> R<V> {
        if matches!(self.ctx, Ctx::Pre | Ctx::Post) {
            return err("E0401", "a contract cannot wait or read the clock", pos);
        }
        let (dst, out) = self.out(t, pos);
        self.emit(
            InstKind::Call {
                dst,
                callee: Callee::Sys(s),
                args,
            },
            pos,
        );
        Ok(out)
    }

    fn dur_op(&self, op: Arith, k: IntK, pos: Pos) -> R<()> {
        if k == IntK::Dur && !matches!(op, Arith::Add | Arith::Sub) {
            return err("E0201", "Duration allows only + and -", pos);
        }
        Ok(())
    }

    fn arith_ty(&self, a: &Ty, b: &Ty, pos: Pos) -> R<(Ty, IntK)> {
        let (Some(ka), Some(kb)) = (self.cx.prog.int_kind(a), self.cx.prog.int_kind(b)) else {
            return err(
                "E0201",
                format!(
                    "arithmetic needs integers, found {} and {}",
                    self.tn(a),
                    self.tn(b)
                ),
                pos,
            );
        };
        if self.is_new(a) || self.is_new(b) {
            if a != b {
                return err("E0201", "a new type does not mix with other types", pos);
            }
            return Ok((a.clone(), ka));
        }
        if ka != kb {
            return err(
                "E0201",
                format!(
                    "arithmetic on different types {} and {}",
                    self.tn(a),
                    self.tn(b)
                ),
                pos,
            );
        }
        Ok((Ty::Int(ka), ka))
    }

    fn float_op(&mut self, op: FloatOp, kind: FloatK, a: Op, b: Op, pos: Pos) -> V {
        if op == FloatOp::Div {
            self.emit(InstKind::CheckDivZero { val: b.clone() }, pos);
        }
        let (dst, out) = self.out(Ty::Float(kind), pos);
        self.emit(
            InstKind::Float {
                dst,
                op,
                kind,
                a,
                b,
            },
            pos,
        );
        out
    }

    fn float(&mut self, op: Arith, a: V, b: V, pos: Pos) -> R<V> {
        let (Ty::Float(k), true) = (&a.1, a.1 == b.1) else {
            return err(
                "E0201",
                format!(
                    "arithmetic on different types {} and {}",
                    self.tn(&a.1),
                    self.tn(&b.1)
                ),
                pos,
            );
        };
        let k = *k;
        let o = match op {
            Arith::Add => FloatOp::Add,
            Arith::Sub => FloatOp::Sub,
            Arith::Mul => FloatOp::Mul,
            Arith::Div => FloatOp::Div,
            _ => return err("E0201", "% needs integers", pos),
        };
        let a = self.fix(a, pos);
        let b = self.fix(b, pos);
        Ok(self.float_op(o, k, a, b, pos))
    }

    #[allow(clippy::too_many_arguments)]
    fn arith(&mut self, op: Arith, mode: Mode, kind: IntK, a: Op, b: Op, rt: Ty, pos: Pos) -> V {
        if op.divides() {
            self.emit(InstKind::CheckDivZero { val: b.clone() }, pos);
        }
        if mode == Mode::Trap && op.can_overflow() {
            self.emit(
                InstKind::CheckOverflow {
                    op,
                    kind,
                    a: a.clone(),
                    b: b.clone(),
                },
                pos,
            );
        }
        let ot = if mode == Mode::Checked {
            Ty::Option(Box::new(rt.clone()))
        } else {
            rt.clone()
        };
        let (dst, out) = self.out(ot, pos);
        self.emit(
            InstKind::Arith {
                dst: dst.clone(),
                op,
                mode,
                kind,
                a,
                b,
            },
            pos,
        );
        if self.is_new(&rt) {
            let (lo, hi) = self.cx.prog.bounds(&rt).unwrap();
            if lo != kind.min() || hi != kind.max() {
                self.emit(
                    InstKind::CheckRange {
                        val: Op::Load(dst),
                        lo,
                        hi,
                    },
                    pos,
                );
            }
        }
        out
    }

    /// Evaluates two operands. A literal takes its type from the other side.
    fn pair(&mut self, l: &Expr, r: &Expr, hint: Option<&Ty>) -> R<(V, V)> {
        self.pair_with(l, r, hint, false)
    }

    fn pair_with(&mut self, l: &Expr, r: &Expr, hint: Option<&Ty>, arith: bool) -> R<(V, V)> {
        let hint = hint.map(|h| if arith { self.arith_hint(h) } else { h.clone() });
        if loose(l) && !loose(r) {
            let b = self.expr(r, hint.as_ref())?;
            let h = if arith {
                self.arith_hint(&b.1)
            } else {
                b.1.clone()
            };
            let a = self.expr(l, Some(&h))?;
            return Ok((a, b));
        }
        let a = self.expr(l, hint.as_ref())?;
        let h = if arith {
            self.arith_hint(&a.1)
        } else {
            a.1.clone()
        };
        let at = a.1.clone();
        let ao = self.fix(a, l.pos);
        let b = self.expr(r, Some(&h))?;
        Ok(((ao, at), b))
    }

    fn can_eq(&self, t: &Ty) -> bool {
        match t {
            _ if self.cx.prog.key(t).is_some() => false,
            _ if self.cx.prog.secret(t).is_some() => true,
            _ if self.cx.prog.holds_secret(t) => false,
            Ty::Def(d) if self.cx.is_opaque(*d) => false,
            Ty::Def(d)
                if self.cx.is_closed(self.cx.def_name(*d))
                    && self.cx.prog.int_kind(t).is_none() =>
            {
                false
            }
            Ty::Int(_) | Ty::Float(_) | Ty::Bool | Ty::Str | Ty::String => true,
            Ty::Def(d) => match &self.cx.prog.defs[*d].kind {
                DefKind::Range { .. } | DefKind::New { .. } => true,
                DefKind::Record { fields, .. } => fields.iter().all(|f| self.can_eq(&f.1)),
                DefKind::Enum { variants } => {
                    variants.iter().all(|v| v.1.iter().all(|f| self.can_eq(f)))
                }
            },
            _ => false,
        }
    }

    fn expr(&mut self, e: &Expr, want: Option<&Ty>) -> R<V> {
        let pos = e.pos;
        if let Some(v) = lit_value(e) {
            if let Some((w, k)) = want.and_then(|w| self.cx.prog.int_kind(w).map(|k| (w, k))) {
                if k.wide() {
                    let v = wide_lit(e, k)?;
                    return self.literal(v, Some(w), pos);
                }
            }
            return self.literal(v, want, pos);
        }
        if float_lit(e).is_some() {
            let k = match want {
                Some(Ty::Float(k)) => *k,
                _ => FloatK::F64,
            };
            return Ok((Op::Const(float_value(e, k)?), Ty::Float(k)));
        }
        if self.is_place(e) {
            let (p, t) = self.inspect(e, None)?;
            if t.has_unknown() {
                if let Some(w @ Ty::Vec(_)) = want {
                    if let Some(at) = self.pending.get(&p.slot) {
                        self.found.insert(*at, w.clone());
                        return Ok((unit().0, w.clone()));
                    }
                }
                return err("E0201", "the element type of this Vec is unknown", pos);
            }
            if matches!(self.ctx, Ctx::Pre | Ctx::Post) && !self.cx.prog.is_copy(&t) {
                if matches!(t, Ty::Ref(true, _) | Ty::SliceMut(_)) {
                    return Ok((Op::Load(p), t));
                }
                return err("E0301", "a contract cannot move a value", root_pos(e));
            }
            return Ok((self.take(p, &t), t));
        }
        match &e.kind {
            ExprKind::Literal(l) => match l {
                Literal::True => Ok((Op::Const(Const::Bool(true)), Ty::Bool)),
                Literal::False => Ok((Op::Const(Const::Bool(false)), Ty::Bool)),
                Literal::String(s) => Ok((Op::Const(Const::Str(s.clone())), Ty::Str)),
                Literal::Decimal(_) => err("E0202", "constant outside its range", pos),
                Literal::Duration(s) => Ok((Op::Const(duration(s, pos)?), Ty::Int(IntK::Dur))),
                Literal::Int(_) => err("E0202", "constant outside its range", pos),
            },
            ExprKind::Name(p) => {
                let n = &p[0];
                if self.cx.is_const(n) {
                    let (c, t) = self.cx.const_named(n, pos)?;
                    return Ok((Op::Const(c), t));
                }
                if n == "None" {
                    return match want {
                        Some(w @ Ty::Option(_)) => Ok(self.make(w.clone(), Some(1), vec![], pos)),
                        _ => err("E0201", "None needs an expected Option type", pos),
                    };
                }
                if let Some((d, v)) = self.error_variant(n, want, pos) {
                    return self.variant(d, v, &[], pos);
                }
                if let Some((g, v)) = self.generic_variant(n, want, pos)? {
                    return self.generic_make(&g, Some(v), &[], want, pos);
                }
                if let Some((d, v)) = self.find_variant(n, want, pos)? {
                    return self.variant(d, v, &[], pos);
                }
                if n == "Console" || n == "Storage" || CRYPTO && n == "Crypto" {
                    return err("E0201", format!("{n} is a module and not a value"), pos);
                }
                if self.cx.conc.channels.contains_key(n) {
                    return err("E0201", "a channel is not a value", pos);
                }
                if self.cx.conc.objects.contains_key(n) {
                    return err("E0201", "a protected object is not a value", pos);
                }
                if self.cx.fns.contains_key(n) || self.cx.gen.fns.contains_key(n) {
                    return err("E0201", "a function is not a value", pos);
                }
                err("E0101", format!("unknown name {n}"), pos)
            }
            ExprKind::Field { base, name } => {
                let tn = self.static_name(base).unwrap_or_default();
                if tn == "Channel_Error" {
                    self.cx.channel_error(pos);
                }
                if tn == "Io_Error" {
                    self.cx.io_error(pos);
                }
                if CRYPTO && tn == "Crypto_Error" {
                    self.cx.crypto_error(pos);
                }
                if let Some(v) = self.generic_qualified(&tn, name) {
                    return self.generic_make(&tn, Some(v), &[], want, pos);
                }
                let Some((d, v)) = self.qualified(&tn, name) else {
                    return err("E0101", format!("unknown name {tn}.{name}"), pos);
                };
                self.variant(d, v, &[], pos)
            }
            ExprKind::Record { name, fields } => {
                self.cx.open_type(name, pos)?;
                if let Some(g) = self.cx.gen.types.get(name) {
                    let TypeDef::Record { fields: fs, .. } = g.def.clone() else {
                        return err("E0201", format!("{name} is not a record"), pos);
                    };
                    let mut items: Vec<(&Type, &Expr)> = Vec::new();
                    let mut order: Vec<usize> = Vec::new();
                    for (n, x, _) in fields {
                        let Some(i) = fs.iter().position(|f| f.name == *n) else {
                            return err("E0101", format!("{name} has no field {n}"), x.pos);
                        };
                        if order.contains(&i) {
                            return err("E0102", format!("field {n} is given twice"), x.pos);
                        }
                        order.push(i);
                        items.push((&fs[i].ty, x));
                    }
                    if let Some(i) = (0..fs.len()).find(|i| !order.contains(i)) {
                        return err("E0201", format!("field {} is missing", fs[i].name), pos);
                    }
                    let (d, ops) = self.generic_fields(name, &items, want, pos)?;
                    let mut out = vec![unit().0; ops.len()];
                    for (i, o) in order.into_iter().zip(ops) {
                        out[i] = o;
                    }
                    return Ok(self.make(Ty::Def(d), None, out, pos));
                }
                if self.cx.conc.objects.contains_key(name) {
                    return err("E0201", "a protected object is not a value", pos);
                }
                let Some(&d) = self.cx.types.get(name) else {
                    return err("E0101", format!("unknown type {name}"), pos);
                };
                let DefKind::Record { fields: fs, .. } = self.cx.prog.defs[d].kind.clone() else {
                    return err("E0201", format!("{name} is not a record"), pos);
                };
                let mut vals: Vec<Option<Op>> = vec![None; fs.len()];
                for (n, x, at) in fields {
                    let Some(i) = fs.iter().position(|f| f.0 == *n) else {
                        return err("E0101", format!("{name} has no field {n}"), x.pos);
                    };
                    if vals[i].is_some() {
                        return err("E0102", format!("field {n} is given twice"), x.pos);
                    }
                    let v = self.expr_as(x, &fs[i].1)?;
                    vals[i] = Some(self.fix(v, *at));
                }
                let mut out = Vec::new();
                for (i, v) in vals.into_iter().enumerate() {
                    match v {
                        Some(v) => out.push(v),
                        None => return err("E0201", format!("field {} is missing", fs[i].0), pos),
                    }
                }
                Ok(self.make(Ty::Def(d), None, out, pos))
            }
            ExprKind::Tuple(es) => {
                if es.is_empty() {
                    return Ok(unit());
                }
                let hints = match want {
                    Some(Ty::Tuple(ts)) if ts.len() == es.len() => Some(ts.clone()),
                    _ => None,
                };
                let (mut ops, mut ts) = (vec![], vec![]);
                for (i, x) in es.iter().enumerate() {
                    let v = match &hints {
                        Some(h) => self.expr_as(x, &h[i])?,
                        None => self.known(x)?,
                    };
                    no_ref_in(&v.1, "a tuple", x.pos)?;
                    ts.push(v.1.clone());
                    ops.push(self.fix(v, x.pos));
                }
                Ok(self.make(Ty::Tuple(ts), None, ops, pos))
            }
            ExprKind::Array(es) => {
                let mut el = match want {
                    Some(Ty::Array(t, n)) => {
                        if *n != es.len() as u64 {
                            return err(
                                "E0201",
                                format!("expected {n} elements, found {}", es.len()),
                                pos,
                            );
                        }
                        Some((**t).clone())
                    }
                    _ => None,
                };
                let mut ops = vec![];
                for x in es {
                    let v = match &el {
                        Some(t) => self.expr_as(x, t)?,
                        None => self.known(x)?,
                    };
                    no_ref_in(&v.1, "an array", x.pos)?;
                    el = Some(v.1.clone());
                    ops.push(self.fix(v, x.pos));
                }
                let Some(el) = el else {
                    return err("E0201", "an empty array needs an expected type", pos);
                };
                Ok(self.make(Ty::Array(Box::new(el), es.len() as u64), None, ops, pos))
            }
            ExprKind::Unary { op, expr } => self.unary(*op, expr, want, pos),
            ExprKind::Binary { op, left, right } => self.binary(*op, left, right, want, pos),
            ExprKind::Index {
                base,
                index: Index::Range(a, b),
            } => {
                let (p, t) = self.inspect(base, None)?;
                let (p, t) = deref(p, t);
                let el = match &t {
                    Ty::Array(el, _) | Ty::Slice(el) | Ty::SliceMut(el) => el.clone(),
                    _ => return err("E0201", format!("{} cannot be sliced", self.tn(&t)), e.pos),
                };
                no_ref_in(&el, "a slice", pos)?;
                let lo = self.index(a)?;
                let hi = self.index(b)?;
                self.emit(
                    InstKind::CheckBounds {
                        idx: lo.clone(),
                        place: p.clone(),
                    },
                    root_pos(e),
                );
                self.emit(
                    InstKind::CheckBounds {
                        idx: hi.clone(),
                        place: p.clone(),
                    },
                    root_pos(e),
                );
                let (dst, out) = self.out(Ty::Slice(el), root_pos(e));
                self.emit(
                    InstKind::Slice {
                        dst,
                        place: p,
                        lo,
                        hi,
                    },
                    root_pos(e),
                );
                Ok(out)
            }
            ExprKind::Call { callee, args } => {
                if args.iter().any(|a| a.name.is_some()) {
                    return unsupported("named arguments", pos);
                }
                self.call(callee, args, want, root_pos(e))
            }
            ExprKind::Try(inner) => self.try_expr(inner, pos),
            _ => err("E0201", "this expression has no value here", pos),
        }
    }

    fn known(&mut self, e: &Expr) -> R<V> {
        let v = self.expr(e, None)?;
        if v.1.has_unknown() {
            return err("E0201", "the element type of this Vec is unknown", e.pos);
        }
        Ok(v)
    }

    fn make(&mut self, t: Ty, variant: Option<usize>, fields: Vec<Op>, pos: Pos) -> V {
        let (dst, out) = self.out(t, pos);
        self.emit(
            InstKind::Make {
                dst,
                variant,
                fields,
            },
            pos,
        );
        out
    }

    fn find_variant(&self, n: &str, want: Option<&Ty>, pos: Pos) -> R<Option<(usize, usize)>> {
        let Some(c) = self.cx.variants.get(&self.cx.bare(n)) else {
            return Ok(None);
        };
        if let Some(Ty::Def(d)) = want {
            if let Some(x) = c.iter().find(|x| x.0 == *d) {
                return Ok(Some(*x));
            }
        }
        if c.len() > 1 {
            return err(
                "E0201",
                format!("{n} is a variant of several enums; write the enum name"),
                pos,
            );
        }
        Ok(Some(c[0]))
    }

    fn qualified(&self, tn: &str, n: &str) -> Option<(usize, usize)> {
        let d = if tn == "Channel_Error" {
            self.cx.conc.error?
        } else if tn == "Io_Error" {
            self.cx.conc.io_error?
        } else if CRYPTO && tn == "Crypto_Error" {
            self.cx.conc.crypto_error?
        } else {
            *self.cx.types.get(tn)?
        };
        let vs = self.cx.prog.variants(&Ty::Def(d))?;
        Some((d, vs.iter().position(|v| v.0 == n)?))
    }

    fn variant(&mut self, d: usize, v: usize, args: &[Arg], pos: Pos) -> R<V> {
        let t = Ty::Def(d);
        self.cx.open_def(&t, pos)?;
        let (n, fs) = self.cx.prog.variants(&t).unwrap().swap_remove(v);
        if fs.len() != args.len() {
            return err("E0201", format!("{n} has {} fields", fs.len()), pos);
        }
        let ops = self.args(args, &fs)?;
        Ok(self.make(t, Some(v), ops, pos))
    }

    fn args(&mut self, args: &[Arg], ts: &[Ty]) -> R<Vec<Op>> {
        let mut ops = vec![];
        for (a, t) in args.iter().zip(ts) {
            let v = self.expr_as(&a.value, t)?;
            ops.push(self.fix(v, a.value.pos));
        }
        Ok(ops)
    }

    fn unary(&mut self, op: UnaryOp, x: &Expr, want: Option<&Ty>, pos: Pos) -> R<V> {
        match op {
            UnaryOp::Not => {
                let (a, _) = self.expr_as(x, &Ty::Bool)?;
                let (dst, out) = self.out(Ty::Bool, pos);
                self.emit(InstKind::Not { dst, a }, pos);
                Ok(out)
            }
            UnaryOp::Neg => {
                let h = want.map(|w| self.arith_hint(w));
                let v = self.expr(x, h.as_ref())?;
                if let Ty::Float(k) = v.1 {
                    let a = self.fix(v, pos);
                    return Ok(self.float_op(FloatOp::Neg, k, a.clone(), a, pos));
                }
                let (rt, k) = self.arith_ty(&v.1, &v.1, pos)?;
                if !k.signed() {
                    return err("E0201", "cannot negate an unsigned integer", pos);
                }
                let a = self.fix(v, pos);
                Ok(self.arith(Arith::Sub, Mode::Trap, k, int(0, k), a, rt, pos))
            }
            UnaryOp::BitNot => {
                let v = self.expr(x, want)?;
                let Some(k) = self.number(&v.1) else {
                    return err("E0201", "~ needs an integer", pos);
                };
                let ones = if k.signed() || k.wide() { -1 } else { k.max() };
                Ok(self.arith(
                    Arith::Xor,
                    Mode::Trap,
                    k,
                    v.0,
                    int(ones, k),
                    Ty::Int(k),
                    pos,
                ))
            }
            UnaryOp::Ref | UnaryOp::RefMut => {
                let m = op == UnaryOp::RefMut;
                let extend = std::mem::take(&mut self.extend);
                if m && matches!(self.ctx, Ctx::Pre | Ctx::Post) {
                    return err("E0401", "a contract cannot borrow mutably", pos);
                }
                let hint = match want {
                    Some(Ty::Ref(_, i)) => Some((**i).clone()),
                    _ => None,
                };
                let mark = self.temps.len();
                let (p, t) = self.inspect(x, hint.as_ref())?;
                if t.has_unknown() {
                    return err("E0201", "the element type of this Vec is unknown", pos);
                }
                if extend {
                    let keep: Vec<usize> = self.temps.split_off(mark);
                    self.owned.last_mut().unwrap().extend(keep);
                }
                if t.tracks() && !t.is_slice() {
                    return err(
                        "E0201",
                        "a reference to a value that holds references is not allowed",
                        pos,
                    );
                }
                if m {
                    if t.is_slice() && !matches!(t, Ty::SliceMut(_)) {
                        return err("E0302", "a shared slice cannot be borrowed mutably", pos);
                    }
                    self.writable(&p, pos)?;
                }
                Ok(self.borrow(p, t, m, pos))
            }
            UnaryOp::Deref => err("E0201", "* needs a reference", pos),
        }
    }

    fn binary(&mut self, op: BinOp, l: &Expr, r: &Expr, want: Option<&Ty>, pos: Pos) -> R<V> {
        use BinOp::*;
        match op {
            And | Or => {
                let (a, _) = self.expr_as(l, &Ty::Bool)?;
                let (dst, out) = self.out(Ty::Bool, pos);
                self.emit(
                    InstKind::Assign {
                        dst: dst.clone(),
                        src: a,
                    },
                    pos,
                );
                let (rhs, done) = (self.new_block(), self.new_block());
                let c = Op::Load(dst.clone());
                if op == And {
                    self.branch(c, rhs, done, pos);
                } else {
                    self.branch(c, done, rhs, pos);
                }
                self.start(rhs);
                let b = self.cond(r)?;
                self.emit(InstKind::Assign { dst, src: b }, pos);
                self.goto(done, pos);
                self.start(done);
                Ok(out)
            }
            Eq | Ne | Lt | Le | Gt | Ge => {
                let c = match op {
                    Eq => Cmp::Eq,
                    Ne => Cmp::Ne,
                    Lt => Cmp::Lt,
                    Le => Cmp::Le,
                    Gt => Cmp::Gt,
                    _ => Cmp::Ge,
                };
                let side = |s: &mut Self, x: &Expr, h: Option<&Ty>| -> R<(Op, Ty)> {
                    if s.is_place(x) {
                        let (p, t) = s.inspect(x, None)?;
                        if s.cx.prog.is_copy(&t) {
                            let o = s.fix((Op::Load(p), t.clone()), x.pos);
                            return Ok((o, t));
                        }
                        return Ok((Op::Load(p), t));
                    }
                    let (o, t) = s.expr(x, h)?;
                    let o = match o {
                        Op::Move(p) => Op::Load(p),
                        o => o,
                    };
                    Ok((o, t))
                };
                let ((a, at), (b, bt)) = if loose(l) && !loose(r) {
                    let b = side(self, r, None)?;
                    let a = side(self, l, Some(&b.1))?;
                    (a, b)
                } else {
                    let a = side(self, l, None)?;
                    // The left operand is read first (G4), so the right one cannot change it.
                    let hold = match &a.0 {
                        Op::Load(p)
                            if !self.cx.prog.is_copy(&a.1) && !self.f.slots[p.slot].temp =>
                        {
                            let h =
                                Place::new(self.temp(Ty::Ref(false, Box::new(a.1.clone())), pos));
                            self.emit(
                                InstKind::Borrow {
                                    dst: h.clone(),
                                    place: p.clone(),
                                    mutable: false,
                                },
                                pos,
                            );
                            Some((h, a.1.clone()))
                        }
                        _ => None,
                    };
                    let b = side(self, r, Some(&a.1))?;
                    if let Some((h, t)) = hold {
                        let k = Place::new(self.temp(Ty::Ref(false, Box::new(t)), pos));
                        self.emit(
                            InstKind::Assign {
                                dst: k,
                                src: Op::Load(h),
                            },
                            pos,
                        );
                    }
                    (a, b)
                };
                let scalar = |t: &Ty| {
                    self.cx.prog.int_kind(t).is_some()
                        || matches!(t, Ty::Bool | Ty::Str | Ty::String | Ty::Float(_))
                };
                let same = at == bt;
                let allowed = if matches!(c, Cmp::Eq | Cmp::Ne) {
                    self.can_eq(&at)
                } else {
                    scalar(&at)
                };
                if !same || !allowed {
                    return err(
                        "E0201",
                        format!("cannot compare {} with {}", self.tn(&at), self.tn(&bt)),
                        pos,
                    );
                }
                let (dst, out) = self.out(Ty::Bool, pos);
                self.emit(InstKind::Cmp { dst, op: c, a, b }, pos);
                Ok(out)
            }
            BitOr | BitXor | BitAnd | Shl | Shr => {
                if matches!(op, BitOr | BitXor | BitAnd) {
                    for x in [l, r] {
                        if let ExprKind::Binary { op: o, .. } = &x.kind {
                            if !x.paren && matches!(o, BitOr | BitXor | BitAnd) && *o != op {
                                return err("E0206", "mixed |, ^ and & without parentheses", pos);
                            }
                        }
                    }
                }
                let (a, b) = self.pair(l, r, want)?;
                let Some(k) = self.number(&a.1) else {
                    return err("E0201", "bit operators need integers", pos);
                };
                if a.1 != b.1 {
                    return self.mismatch(&a.1, &b.1, pos);
                }
                let o = match op {
                    BitOr => Arith::Or,
                    BitXor => Arith::Xor,
                    BitAnd => Arith::And,
                    Shl => Arith::Shl,
                    _ => Arith::Shr,
                };
                let b = self.fix(b, pos);
                Ok(self.arith(o, Mode::Trap, k, a.0, b, Ty::Int(k), pos))
            }
            _ => {
                let (a, b) = self.pair_with(l, r, want, true)?;
                let o = match op {
                    Add => Arith::Add,
                    Sub => Arith::Sub,
                    Mul => Arith::Mul,
                    Div => Arith::Div,
                    _ => Arith::Rem,
                };
                if matches!(a.1, Ty::Float(_)) || matches!(b.1, Ty::Float(_)) {
                    return self.float(o, a, b, pos);
                }
                if a.1 == Ty::Int(IntK::Inst) || b.1 == Ty::Int(IntK::Inst) {
                    return self.instant(o, a, b, pos);
                }
                let (rt, k) = self.arith_ty(&a.1, &b.1, pos)?;
                self.dur_op(o, k, pos)?;
                let a = self.fix(a, pos);
                let b = self.fix(b, pos);
                Ok(self.arith(o, Mode::Trap, k, a, b, rt, pos))
            }
        }
    }

    fn try_expr(&mut self, x: &Expr, pos: Pos) -> R<V> {
        if matches!(self.ctx, Ctx::Pre | Ctx::Post) {
            return err("E0401", "a contract cannot use ?", pos);
        }
        let ret = self.f.ret.clone();
        if !matches!(ret, Ty::Option(_) | Ty::Result(..)) {
            return err(
                "E0201",
                "? needs a function that returns Option or Result",
                pos,
            );
        }
        let v = self.expr(x, Some(&ret))?;
        let t = v.1.clone();
        let inner = match (&t, &ret) {
            (Ty::Option(i), Ty::Option(_)) => (**i).clone(),
            (Ty::Result(i, e), Ty::Result(_, re)) if e == re => (**i).clone(),
            _ => {
                return err(
                    "E0201",
                    format!(
                        "? on {} does not fit a function that returns {}",
                        self.tn(&t),
                        self.tn(&ret)
                    ),
                    pos,
                )
            }
        };
        let p = self.spill(v, root_pos(x));
        let c = Place::new(self.temp(Ty::Bool, pos));
        self.emit(
            InstKind::IsVariant {
                dst: c.clone(),
                place: p.clone(),
                variant: 0,
            },
            pos,
        );
        let (yes, no) = (self.new_block(), self.new_block());
        self.branch(Op::Load(c), yes, no, pos);
        self.start(no);
        let saved = self.temps.clone();
        let left = self.left.len();
        let fields = match &t {
            Ty::Result(_, e) => vec![self.take(p.with(Proj::Variant(1, 0)), e)],
            _ => vec![],
        };
        let (o, _) = self.make(ret, Some(1), fields, pos);
        self.do_return(o, pos)?;
        self.temps = saved;
        self.left.truncate(left);
        self.start(yes);
        Ok((self.take(p.with(Proj::Variant(0, 0)), &inner), inner))
    }

    // ----- calls -----

    fn user_call(&mut self, i: usize, recv: Option<Op>, args: &[Arg], pos: Pos) -> R<V> {
        let sig = self.cx.sig_at(i).clone();
        self.cx.callable(&sig, pos)?;
        if matches!(self.ctx, Ctx::Pre | Ctx::Post) && sig.params.iter().any(|p| p.1.has_mut_ref())
        {
            return err(
                "E0401",
                "a contract cannot call a function with &mut parameters",
                pos,
            );
        }
        let skip = recv.is_some() as usize;
        if sig.has_self && recv.is_none() {
            return err("E0201", "this method needs a receiver", pos);
        }
        let ts: Vec<Ty> = sig.params[skip..].iter().map(|p| p.1.clone()).collect();
        if ts.len() != args.len() {
            return err(
                "E0201",
                format!("{} takes {} arguments", sig.name, ts.len()),
                pos,
            );
        }
        let mut ops: Vec<Op> = recv.into_iter().collect();
        ops.extend(self.args(args, &ts)?);
        if matches!(self.ctx, Ctx::Pre | Ctx::Post) {
            self.cx.conc.in_contract.push((i, pos));
        }
        let (dst, out) = self.out(sig.ret.clone(), pos);
        self.emit(
            InstKind::Call {
                dst,
                callee: Callee::Fn(i),
                args: ops,
            },
            pos,
        );
        Ok(out)
    }

    fn locked_call(&mut self, o: usize, name: &str, args: &[Arg], pos: Pos) -> R<V> {
        let obj = self.cx.prog.shared.objects[o].clone();
        let Ty::Def(d) = obj.ty else { unreachable!() };
        let Some(&i) = self.cx.methods.get(&(d, name.to_string())) else {
            return err("E0101", format!("{} has no function {name}", obj.name), pos);
        };
        if matches!(self.ctx, Ctx::Pre | Ctx::Post) {
            return err("E0401", "a contract cannot call a protected object", pos);
        }
        let sig = self.cx.sigs[i].clone();
        let ts: Vec<Ty> = sig.params[1..].iter().map(|p| p.1.clone()).collect();
        if ts.len() != args.len() {
            return err(
                "E0201",
                format!("{} takes {} arguments", sig.name, ts.len()),
                pos,
            );
        }
        let ops = self.args(args, &ts)?;
        let (dst, out) = self.out(sig.ret.clone(), pos);
        self.emit(
            InstKind::Call {
                dst,
                callee: Callee::Locked(o, i),
                args: ops,
            },
            pos,
        );
        Ok(out)
    }

    /// A variant of `Channel_Error` named alone (`P32`).
    fn error_variant(&mut self, n: &str, want: Option<&Ty>, pos: Pos) -> Option<(usize, usize)> {
        let key = self.cx.bare(n);
        let own = self.cx.variants.contains_key(&key) || self.cx.gen.variants.contains_key(&key);
        let n = n.split_once("..").map_or(n, |x| x.1);
        if let Some(v) = CRYPTO_ERRORS.iter().position(|x| CRYPTO && *x == n) {
            let wanted = self
                .cx
                .conc
                .crypto_error
                .is_some_and(|d| want == Some(&Ty::Def(d)));
            if wanted || !own && n == "Invalid_Input" {
                return Some((self.cx.crypto_error(pos), v));
            }
        }
        if let Some(v) = IO_ERRORS.iter().position(|x| *x == n) {
            let wanted = self
                .cx
                .conc
                .io_error
                .is_some_and(|d| want == Some(&Ty::Def(d)));
            if wanted || !own && !CHANNEL_ERRORS.contains(&n) {
                return Some((self.cx.io_error(pos), v));
            }
        }
        let v = CHANNEL_ERRORS.iter().position(|x| *x == n)?;
        let wanted = self
            .cx
            .conc
            .error
            .is_some_and(|d| want == Some(&Ty::Def(d)));
        if own && !wanted {
            return None;
        }
        Some((self.cx.channel_error(pos), v))
    }

    /// A call of `Console` or `Storage` (`T42` to `T49`).
    fn io_call(&mut self, tn: &str, name: &str, args: &[Arg], pos: Pos) -> R<V> {
        let Some(op) = IoOp::ALL
            .into_iter()
            .find(|o| o.name() == (tn, name) && (CRYPTO || !o.extended()))
        else {
            return err("E0101", format!("{tn} has no function {name}"), pos);
        };
        if matches!(self.ctx, Ctx::Pre | Ctx::Post) {
            return err("E0401", format!("a contract cannot use {tn}"), pos);
        }
        if op.permission().is_none() {
            if self.f.kind != FnKind::Test {
                return err(
                    "E0201",
                    format!("{tn}.{name} exists only in a test block"),
                    pos,
                );
            }
            if !matches!(self.cx.prog.kind, Kind::Program | Kind::Library) {
                return unsupported(&format!("{tn} outside a program"), pos);
            }
        }
        let ts = op.params();
        let skip = op.has_area() as usize;
        if ts.len() + skip != args.len() {
            return err(
                "E0201",
                format!("{tn}.{name} takes {} arguments", ts.len() + skip),
                pos,
            );
        }
        for a in args {
            self.no_secret(&a.value)?;
        }
        let mut area = String::new();
        if op.has_area() {
            let a = &args[0].value;
            match &a.kind {
                ExprKind::Literal(Literal::String(s)) if area_ok(s) => area = s.clone(),
                ExprKind::Literal(Literal::String(_)) if op.permission().is_some() => {
                    return err("E0601", "the container lists no such area", pos)
                }
                _ => return err("E0201", "the area must be a text literal", a.pos),
            }
        }
        if !self.cx.io_here(op, &area, self.f.kind) {
            let id = op.permission().unwrap_or("");
            let need = if op.has_area() {
                format!("{id}(area => \"{area}\")")
            } else {
                id.to_string()
            };
            return err(
                "E0601",
                format!("{tn}.{name} needs requires {need} in the specification file"),
                pos,
            );
        }
        let ops = self.args(&args[skip..], &ts)?;
        let e = Ty::Def(self.cx.io_error(pos));
        let r = if op == IoOp::ReadSecret {
            self.cx.secret_of(Ty::String, pos)?
        } else {
            op.result()
        };
        let t = Ty::Result(Box::new(r), Box::new(e));
        self.sys(Sys::Io(op, area), ops, t, pos)
    }

    /// A call of `Crypto` (`T52` to `T55`).
    fn crypto_call(&mut self, name: &str, args: &[Arg], pos: Pos) -> R<V> {
        use Content::*;
        let make = |k: bool, w: Content| match name {
            "new_key" => Some(Crypt::NewKey),
            "key_from_password" => Some(Crypt::FromPassword),
            "random_bytes" => Some(Crypt::Random),
            "salt_of" => Some(Crypt::SaltOf),
            "seal" => Some(Crypt::Seal(k, w)),
            "seal_secret" => Some(Crypt::Seal(k, Secret)),
            "seal_key" => Some(Crypt::Seal(k, Key)),
            "open" => Some(Crypt::Open(k, Text)),
            "open_bytes" => Some(Crypt::Open(k, Bytes)),
            "open_secret" => Some(Crypt::Open(k, Secret)),
            "open_key" => Some(Crypt::Open(k, Key)),
            _ => None,
        };
        let Some(mut c) = make(false, Text) else {
            return err("E0101", format!("Crypto has no function {name}"), pos);
        };
        if matches!(self.ctx, Ctx::Pre | Ctx::Post) {
            return err("E0401", "a contract cannot use Crypto", pos);
        }
        let n = c.params().len();
        if n != args.len() {
            return err("E0201", format!("Crypto.{name} takes {n} arguments"), pos);
        }
        if !self.cx.io_here(IoOp::Crypto(c), "", self.f.kind) {
            return err(
                "E0601",
                format!("Crypto.{name} needs requires crypto.use in the specification file"),
                pos,
            );
        }
        if matches!(c, Crypt::Seal(..) | Crypt::Open(..)) {
            let a = &args[0].value;
            let t = self.probe(a)?;
            let k = match &t {
                Ty::Ref(false, x) => self.cx.prog.key(x),
                _ => None,
            };
            let Some(k) = k else {
                return err(
                    "E0201",
                    format!("expected &Seal_Key or &Password_Key, found {}", self.tn(&t)),
                    root_pos(a),
                );
            };
            let mut w = Text;
            if name == "seal" {
                self.no_secret(&args[1].value)?;
                if matches!(self.probe(&args[1].value), Ok(Ty::Ref(false, x)) if *x == bytes_ty()) {
                    w = Bytes;
                }
            }
            c = make(k, w).unwrap_or(c);
        }
        let mut ts = vec![];
        for (a, s) in args.iter().zip(c.params()) {
            if matches!(s, Shape::Text | Shape::Count | Shape::BytesRef) {
                self.no_secret(&a.value)?;
            }
            ts.push(self.cx.shape(s, pos)?);
        }
        let ops = self.args(args, &ts)?;
        let r = match c.result() {
            Shape::Text => Ty::String,
            s => self.cx.shape(s, pos)?,
        };
        let e = Ty::Def(self.cx.crypto_error(pos));
        self.sys(
            Sys::Io(IoOp::Crypto(c), String::new()),
            ops,
            Ty::Result(Box::new(r), Box::new(e)),
            pos,
        )
    }

    /// `M21` and `M39`.
    fn no_secret(&mut self, e: &Expr) -> R<()> {
        if matches!(e.kind, ExprKind::Literal(_)) {
            return Ok(());
        }
        if let ExprKind::Call { callee, args } = &e.kind {
            if matches!(&callee.kind, ExprKind::Name(p) if matches!(p[0].as_str(), "Some" | "Ok" | "Err"))
            {
                return args.iter().try_for_each(|a| self.no_secret(&a.value));
            }
        }
        if let ExprKind::Tuple(es) | ExprKind::Array(es) = &e.kind {
            return es.iter().try_for_each(|x| self.no_secret(x));
        }
        match self.probe(e) {
            Ok(t) => self.not_secret(&t, root_pos(e)),
            Err(_) => Ok(()),
        }
    }
    fn not_secret(&self, t: &Ty, pos: Pos) -> R<()> {
        if self.cx.prog.holds_secret(t) {
            return err(
                "E0305",
                format!(
                    "{} holds a secret and cannot be shown, stored or turned into text",
                    self.tn(t)
                ),
                pos,
            );
        }
        Ok(())
    }

    /// Whether `e` reads a variable outside a call (`M36`).
    fn reads_var(&self, e: &Expr) -> bool {
        match &e.kind {
            _ if self.is_place(e) => true,
            ExprKind::Unary { expr, .. } | ExprKind::Try(expr) => self.reads_var(expr),
            ExprKind::Binary { left, right, .. } => self.reads_var(left) || self.reads_var(right),
            _ => false,
        }
    }

    /// `Secret.new(x)` (`M20`, `M36`).
    fn secret_new(&mut self, args: &[Arg], want: Option<&Ty>, pos: Pos) -> R<V> {
        if args.len() != 1 {
            return err("E0201", "Secret.new takes one argument", pos);
        }
        let x = &args[0].value;
        let inner = want
            .filter(|w| self.cx.prog.key(w).is_none())
            .and_then(|w| self.cx.prog.secret(w))
            .cloned();
        let v = match &inner {
            Some(t) => self.expr_as(x, t)?,
            None => self.known(x)?,
        };
        if self.cx.prog.is_copy(&v.1) && self.reads_var(x) {
            return err(
                "E0304",
                "Secret.new of a Copy variable would leave a copy behind",
                root_pos(x),
            );
        }
        let t = self.cx.secret_of(v.1.clone(), pos)?;
        let o = self.fix(v, pos);
        Ok(self.make(t, None, vec![o], pos))
    }

    /// Adds the text of `v` to the `String` behind `r` (`T40`).
    fn push_text(&mut self, r: Op, v: V, pos: Pos) -> R<V> {
        let (x, t) = v;
        self.not_secret(&t, pos)?;
        let s = |s: &str| Op::Const(Const::Str(s.into()));
        match t {
            Ty::Str => Ok(self.builtin(Builtin::StrPush, vec![r, x], Ty::Unit, pos)),
            Ty::Bool => {
                let (dst, out) = self.out(Ty::Str, pos);
                let (yes, no, done) = (self.new_block(), self.new_block(), self.new_block());
                self.branch(x, yes, no, pos);
                for (b, w) in [(yes, "true"), (no, "false")] {
                    self.start(b);
                    self.emit(
                        InstKind::Assign {
                            dst: dst.clone(),
                            src: s(w),
                        },
                        pos,
                    );
                    self.goto(done, pos);
                }
                self.start(done);
                Ok(self.builtin(Builtin::StrPush, vec![r, out.0], Ty::Unit, pos))
            }
            t if self.cx.prog.number(&t).is_some() => {
                Ok(self.builtin(Builtin::StrPushInt, vec![r, x], Ty::Unit, pos))
            }
            t => err(
                "E0201",
                format!("{} cannot be turned into text", self.tn(&t)),
                pos,
            ),
        }
    }

    fn channel_call(&mut self, c: usize, name: &str, args: &[Arg], pos: Pos) -> R<V> {
        let ch = self.cx.prog.shared.channels[c].clone();
        if matches!(self.ctx, Ctx::Pre | Ctx::Post) {
            return err("E0401", "a contract cannot use a channel", pos);
        }
        let dur = Ty::Int(IntK::Dur);
        let (s, ts, ok) = match name {
            "send" => (Sys::Send(c), vec![ch.ty, dur], Ty::Unit),
            "receive" => (Sys::Receive(c), vec![dur], ch.ty),
            _ => return err("E0101", format!("{} has no function {name}", ch.name), pos),
        };
        if ts.len() != args.len() {
            return err("E0201", format!("{name} takes {} arguments", ts.len()), pos);
        }
        let ops = self.args(args, &ts)?;
        self.sys(s, ops, Ty::Result(Box::new(ok), Box::new(ch.error)), pos)
    }

    fn sys_into(&mut self, dst: &Place, s: Sys, args: Vec<Op>, pos: Pos) {
        self.emit(
            InstKind::Call {
                dst: dst.clone(),
                callee: Callee::Sys(s),
                args,
            },
            pos,
        );
    }

    /// `select` (`P11`, `P31`).
    fn select_stmt(&mut self, arms: &[SelectArm], within: &(Expr, Vec<Stmt>), pos: Pos) -> R<()> {
        let mut chans = Vec::new();
        let mut pats = Vec::new();
        for a in arms {
            let at = root_pos(&a.value);
            let hit = match &a.value.kind {
                ExprKind::Call { callee, args } => match &callee.kind {
                    ExprKind::Field { base, name } if name == "receive" => self
                        .static_name(base)
                        .and_then(|n| self.cx.conc.channels.get(&n).copied())
                        .map(|c| (c, args.len())),
                    _ => None,
                },
                _ => None,
            };
            let Some((c, n)) = hit else {
                return err("E0201", "a select branch needs receive on a channel", at);
            };
            if n != 0 {
                return err(
                    "E0201",
                    "receive in select takes no arguments; within gives the timeout",
                    at,
                );
            }
            let t = self.cx.prog.shared.channels[c].ty.clone();
            let pat = match &a.pattern {
                Some(p) => self.pattern(p, &t, at)?,
                None => Pat::Any,
            };
            if !irrefutable(&pat) {
                return err("E0203", "this pattern does not cover every case", at);
            }
            chans.push(c);
            pats.push(pat);
        }
        let m = self.temps.len();
        let dur = Ty::Int(IntK::Dur);
        let (d, _) = self.expr_as(&within.0, &dur)?;
        let keep = Place::new(self.temp(dur, pos));
        self.emit(
            InstKind::Assign {
                dst: keep.clone(),
                src: d,
            },
            pos,
        );
        self.release_temps(m, pos);
        let from = Place::new(self.temp(Ty::Int(IntK::Inst), pos));
        self.sys_into(&from, Sys::Now, vec![], pos);
        let which = Place::new(self.temp(Ty::Int(IntK::Usize), pos));
        let c = Place::new(self.temp(Ty::Bool, pos));
        let (head, done) = (self.new_block(), self.new_block());
        self.goto(head, pos);
        self.start(head);
        self.sys_into(
            &which,
            Sys::Select(chans.clone()),
            vec![Op::Load(from), Op::Load(keep)],
            pos,
        );
        let mut live = false;
        for (i, (a, pat)) in arms.iter().zip(&pats).enumerate() {
            let at = root_pos(&a.value);
            let ch = self.cx.prog.shared.channels[chans[i]].clone();
            self.emit(
                InstKind::Cmp {
                    dst: c.clone(),
                    op: Cmp::Eq,
                    a: Op::Load(which.clone()),
                    b: int(i as i128, IntK::Usize),
                },
                at,
            );
            let (yes, next, got, lost) = (
                self.new_block(),
                self.new_block(),
                self.new_block(),
                self.new_block(),
            );
            self.branch(Op::Load(c.clone()), yes, next, at);
            self.start(yes);
            let rt = Ty::Result(Box::new(ch.ty.clone()), Box::new(ch.error));
            let r = self.temp(rt, at);
            let rp = Place::new(r);
            self.sys_into(&rp, Sys::Receive(chans[i]), vec![int(0, IntK::Dur)], at);
            self.emit(
                InstKind::IsVariant {
                    dst: c.clone(),
                    place: rp.clone(),
                    variant: 0,
                },
                at,
            );
            self.branch(Op::Load(c.clone()), got, lost, at);
            // Another task took the value first.
            self.start(lost);
            self.release(r, at);
            self.goto(head, at);
            self.start(got);
            self.open();
            self.owned.last_mut().unwrap().push(r);
            self.bind_pat(pat, &rp.with(Proj::Variant(0, 0)), false, at, true)?;
            self.block(&a.body)?;
            self.close(at);
            live |= !self.dead;
            self.goto(done, at);
            self.start(next);
        }
        self.block(&within.1)?;
        live |= !self.dead;
        self.goto(done, pos);
        self.start(done);
        self.dead = !live;
        Ok(())
    }

    // ----- generics -----

    /// The type of an expression, without keeping any code for it.
    fn probe(&mut self, e: &Expr) -> R<Ty> {
        let key = e as *const Expr;
        if let Some((_, Some(t))) = self.probed.iter().find(|p| p.0 == key) {
            return Ok(t.clone());
        }
        let (f, cur, dead, temps) = (self.f.clone(), self.cur, self.dead, self.temps.clone());
        let r = self.known(e).map(|v| v.1);
        (self.f, self.cur, self.dead, self.temps) = (f, cur, dead, temps);
        if let Ok(t) = &r {
            self.probed.push((key, Some(t.clone())));
        }
        r
    }

    fn weak(&self, e: &Expr) -> bool {
        let variant = |n: &str| self.cx.gen.variants.contains_key(&self.cx.bare(n));
        match &e.kind {
            _ if loose(e) => true,
            ExprKind::Name(p) => p[0] == "None" || self.var(&p[0]).is_none() && variant(&p[0]),
            ExprKind::Call { callee, args } => match &callee.kind {
                ExprKind::Name(p) => match p[0].as_str() {
                    "Ok" | "Err" => true,
                    "Some" => args.iter().all(|a| self.weak(&a.value)),
                    n => variant(n) || self.cx.gen.fns.contains_key(n),
                },
                ExprKind::Field { base, name } => {
                    name == "new"
                        || self
                            .static_name(base)
                            .is_some_and(|t| self.cx.gen.types.contains_key(&t))
                }
                _ => false,
            },
            ExprKind::Record { name, .. } => self.cx.gen.types.contains_key(name),
            ExprKind::Tuple(es) | ExprKind::Array(es) => es.iter().all(|x| self.weak(x)),
            _ => false,
        }
    }

    /// Infers type arguments (`T34`).
    fn infer_args(
        &mut self,
        n: &str,
        gs: &[Generic],
        items: &[(&Type, &Expr)],
        mut env: Env,
        pos: Pos,
    ) -> R<Vec<Ty>> {
        let mut failed = None;
        for round in 0..3 {
            for (t, x) in items {
                let r = if !self.weak(x) {
                    0
                } else if loose(x) {
                    2
                } else {
                    1
                };
                if r != round || !self.cx.open_params(t, &env, gs) {
                    continue;
                }
                match self.probe(x) {
                    Ok(a) => self.cx.unify(t, &a, gs, &mut env),
                    Err(e) => {
                        failed.get_or_insert(e);
                    }
                }
            }
        }
        self.cx
            .solved(n, gs, &env, pos)
            .map_err(|e| failed.unwrap_or(e))
    }

    fn generic_call(&mut self, n: &str, args: &[Arg], want: Option<&Ty>, pos: Pos) -> R<V> {
        let sig = self.cx.gen.fns[n].0.sig.clone();
        if sig.params.len() != args.len() {
            return err(
                "E0201",
                format!("{n} takes {} arguments", sig.params.len()),
                pos,
            );
        }
        let mut items = Vec::new();
        for (p, a) in sig.params.iter().zip(args) {
            match p {
                Param::Named { ty, .. } => items.push((ty, &a.value)),
                _ => return err("E0201", "self is only allowed in an impl", sig.pos),
            }
        }
        let mut env = Env::new();
        if let (Some(r), Some(w)) = (&sig.ret, want) {
            self.cx.unify(r, w, &sig.generics, &mut env);
        }
        let ts = self.infer_args(n, &sig.generics, &items, env, pos)?;
        let i = self.cx.fn_copy(n, ts, pos)?;
        self.user_call(i, None, args, pos)
    }

    fn generic_qualified(&self, tn: &str, n: &str) -> Option<usize> {
        self.cx
            .gen
            .variants
            .get(&self.cx.variant_key(tn, n))?
            .iter()
            .find(|v| v.0 == tn)
            .map(|v| v.1)
    }

    fn generic_variant(&self, n: &str, want: Option<&Ty>, pos: Pos) -> R<Option<(String, usize)>> {
        let key = self.cx.bare(n);
        let Some(c) = self.cx.gen.variants.get(&key) else {
            return Ok(None);
        };
        let plain = self.cx.variants.get(&key);
        if let Some(Ty::Def(d)) = want {
            if let Some((g, _)) = self.cx.gen.of.get(d) {
                if let Some(x) = c.iter().find(|x| x.0 == *g) {
                    return Ok(Some(x.clone()));
                }
            }
            if plain.is_some_and(|p| p.iter().any(|x| x.0 == *d)) {
                return Ok(None);
            }
        }
        if c.len() > 1 || plain.is_some() {
            return err(
                "E0201",
                format!("{n} is a variant of several enums; write the enum name"),
                pos,
            );
        }
        Ok(Some(c[0].clone()))
    }

    fn generic_fields(
        &mut self,
        n: &str,
        items: &[(&Type, &Expr)],
        want: Option<&Ty>,
        pos: Pos,
    ) -> R<(usize, Vec<Op>)> {
        let gs = self.cx.gen.types[n].generics.clone();
        let d = match want {
            Some(Ty::Def(d)) if self.cx.gen.of.get(d).is_some_and(|o| o.0 == n) => *d,
            _ => {
                let ts = self.infer_args(n, &gs, items, Env::new(), pos)?;
                self.cx.type_copy(n, ts, pos)?
            }
        };
        let env: Env = gs
            .into_iter()
            .map(|g| g.name)
            .zip(self.cx.gen.of[&d].1.clone())
            .collect();
        let mut ops = Vec::new();
        for (t, x) in items {
            let t = self.cx.resolve_in(t, &env)?;
            let v = self.expr_as(x, &t)?;
            ops.push(self.fix(v, x.pos));
        }
        Ok((d, ops))
    }

    fn generic_make(
        &mut self,
        n: &str,
        v: Option<usize>,
        args: &[Arg],
        want: Option<&Ty>,
        pos: Pos,
    ) -> R<V> {
        self.cx.open_type(n, pos)?;
        let TypeDef::Enum(vs) = self.cx.gen.types[n].def.clone() else {
            return err("E0101", format!("unknown name {n}"), pos);
        };
        let var = &vs[v.unwrap_or(0)];
        if var.fields.len() != args.len() {
            return err(
                "E0201",
                format!("{} has {} fields", var.name, var.fields.len()),
                pos,
            );
        }
        let items: Vec<(&Type, &Expr)> = var
            .fields
            .iter()
            .zip(args)
            .map(|(f, a)| (&f.1, &a.value))
            .collect();
        let (d, ops) = self.generic_fields(n, &items, want, pos)?;
        Ok(self.make(Ty::Def(d), v, ops, pos))
    }

    fn builtin(&mut self, b: Builtin, args: Vec<Op>, t: Ty, pos: Pos) -> V {
        let (dst, out) = self.out(t, pos);
        self.emit(
            InstKind::Call {
                dst,
                callee: Callee::Builtin(b),
                args,
            },
            pos,
        );
        out
    }

    fn call(&mut self, callee: &Expr, args: &[Arg], want: Option<&Ty>, pos: Pos) -> R<V> {
        fn arg<'x>(args: &'x [Arg], n: &str, pos: Pos) -> R<&'x Expr> {
            if args.len() != 1 {
                return err("E0201", format!("{n} takes one argument"), pos);
            }
            Ok(&args[0].value)
        }
        let one = |n: &str| arg(args, n, pos);
        match &callee.kind {
            ExprKind::Name(p) => {
                let n = p[0].as_str();
                if self.var(n).is_some() {
                    return err("E0201", format!("{n} is not a function"), pos);
                }
                if let Some(&i) = self.cx.fns.get(n) {
                    return self.user_call(i, None, args, pos);
                }
                if self.cx.gen.fns.contains_key(n) {
                    return self.generic_call(n, args, want, pos);
                }
                match n {
                    "Some" => {
                        let x = one(n)?;
                        let v = match want {
                            Some(Ty::Option(t)) => self.expr_as(x, t)?,
                            _ => self.known(x)?,
                        };
                        let t = Ty::Option(Box::new(v.1.clone()));
                        let o = self.fix(v, pos);
                        Ok(self.make(t, Some(0), vec![o], pos))
                    }
                    "Ok" | "Err" => {
                        let x = one(n)?;
                        let Some(w @ Ty::Result(a, b)) = want else {
                            return err("E0201", format!("{n} needs an expected Result type"), pos);
                        };
                        let (vi, t) = if n == "Ok" { (0, a) } else { (1, b) };
                        let v = self.expr_as(x, t)?;
                        let o = self.fix(v, pos);
                        Ok(self.make(w.clone(), Some(vi), vec![o], pos))
                    }
                    "assert" => {
                        let (val, _) = self.expr_as(one(n)?, &Ty::Bool)?;
                        self.emit(
                            InstKind::Check {
                                fault: Fault::Assert,
                                val,
                            },
                            pos,
                        );
                        Ok(unit())
                    }
                    "old" if self.ctx == Ctx::Post => {
                        let x = one(n)?;
                        let hit = self.olds.iter().find(|(e, _, _)| {
                            matches!(&e.kind, ExprKind::Call { args, .. } if args[0].value == *x)
                        });
                        match hit {
                            Some((_, s, t)) => Ok((Op::Load(Place::new(*s)), t.clone())),
                            None => err("E0201", "old cannot be nested", pos),
                        }
                    }
                    _ if (n.starts_with("wrapping_") || n.starts_with("checked_"))
                        && check_name(n, pos).is_err() =>
                    {
                        if args.len() != 2 {
                            return err("E0201", format!("{n} takes two arguments"), pos);
                        }
                        let (m, o) = n.split_once('_').unwrap();
                        let mode = if m == "checked" {
                            Mode::Checked
                        } else {
                            Mode::Wrap
                        };
                        let o = match o {
                            "add" => Arith::Add,
                            "sub" => Arith::Sub,
                            "mul" => Arith::Mul,
                            _ => Arith::Div,
                        };
                        let h = match (mode, want) {
                            (Mode::Checked, Some(Ty::Option(t))) => Some((**t).clone()),
                            (Mode::Wrap, w) => w.cloned(),
                            _ => None,
                        };
                        let (a, b) = self.pair(&args[0].value, &args[1].value, h.as_ref())?;
                        let Some(k) = self.number(&a.1) else {
                            return err("E0201", format!("{n} needs integers"), pos);
                        };
                        if a.1 != b.1 {
                            return self.mismatch(&a.1, &b.1, pos);
                        }
                        let a = self.fix(a, pos);
                        let b = self.fix(b, pos);
                        Ok(self.arith(o, mode, k, a, b, Ty::Int(k), pos))
                    }
                    _ if self.generic_variant(n, want, pos)?.is_some() => {
                        let (g, v) = self.generic_variant(n, want, pos)?.unwrap();
                        self.generic_make(&g, Some(v), args, want, pos)
                    }
                    _ => match self.find_variant(n, want, pos)? {
                        Some((d, v)) => self.variant(d, v, args, pos),
                        None => err("E0101", format!("unknown name {n}"), pos),
                    },
                }
            }
            ExprKind::Field { base, name } => {
                if let Some(tn) = self.static_name(base) {
                    return self.static_call(&tn, name, args, want, pos);
                }
                self.method(base, name, args, pos)
            }
            _ => err("E0201", "this expression cannot be called", pos),
        }
    }

    fn static_call(
        &mut self,
        tn: &str,
        name: &str,
        args: &[Arg],
        want: Option<&Ty>,
        pos: Pos,
    ) -> R<V> {
        let none = || {
            if args.is_empty() {
                Ok(())
            } else {
                err("E0201", "new takes no arguments", pos)
            }
        };
        if let Some(&c) = self.cx.conc.channels.get(tn) {
            return self.channel_call(c, name, args, pos);
        }
        if let Some(&o) = self.cx.conc.objects.get(tn) {
            return self.locked_call(o, name, args, pos);
        }
        match (tn, name) {
            ("Secret", "new") => return self.secret_new(args, want, pos),
            ("Secret", _) => return err("E0101", format!("Secret has no function {name}"), pos),
            ("Console" | "Storage", _) => return self.io_call(tn, name, args, pos),
            ("Crypto", _) if CRYPTO => return self.crypto_call(name, args, pos),
            ("String", "from") => {
                if args.len() != 1 {
                    return err("E0201", "String.from takes one argument", pos);
                }
                self.no_secret(&args[0].value)?;
                let v = self.known(&args[0].value)?;
                let t = v.1.clone();
                let x = self.fix(v, pos);
                let out = self.builtin(Builtin::StrNew, vec![], Ty::String, pos);
                let p = out.0.place().cloned().unwrap_or(Place::new(0));
                let r = self.borrow(p, Ty::String, true, pos).0;
                self.push_text(r, (x, t), pos)?;
                return Ok(out);
            }
            ("Instant", "now") => {
                if !args.is_empty() {
                    return err("E0201", "now takes no arguments", pos);
                }
                return self.sys(Sys::Now, vec![], Ty::Int(IntK::Inst), pos);
            }
            ("String", "new") => {
                none()?;
                return Ok(self.builtin(Builtin::StrNew, vec![], Ty::String, pos));
            }
            ("Vec", "new") => {
                none()?;
                let t = match want {
                    Some(w @ Ty::Vec(_)) => w.clone(),
                    _ => match self.infer.get(&pos) {
                        Some(t) => t.clone(),
                        None => return Ok((unit().0, Ty::Vec(Box::new(Ty::Unknown)))),
                    },
                };
                return Ok(self.builtin(Builtin::VecNew, vec![], t, pos));
            }
            _ => {}
        }
        if self.cx.gen.types.contains_key(tn) {
            if let Some((gs, sig)) = self.cx.method_decl(tn, name) {
                if matches!(sig.params.first(), Some(Param::SelfParam { .. })) {
                    return err("E0201", "this method needs a receiver", pos);
                }
                if sig.params.len() != args.len() {
                    return err(
                        "E0201",
                        format!("{tn}.{name} takes {} arguments", sig.params.len()),
                        pos,
                    );
                }
                let mut items = Vec::new();
                for (p, a) in sig.params.iter().zip(args) {
                    match p {
                        Param::Named { ty, .. } => items.push((ty, &a.value)),
                        _ => return err("E0201", "self must be the first parameter", sig.pos),
                    }
                }
                let mut env = Env::new();
                if let (Some(r), Some(w)) = (&sig.ret, want) {
                    self.cx.unify(r, w, &gs, &mut env);
                }
                let ts = self.infer_args(tn, &gs, &items, env, pos)?;
                let d = self.cx.type_copy(tn, ts, pos)?;
                let Some(i) = self.cx.method(d, name, pos)? else {
                    return err("E0101", format!("unknown name {tn}.{name}"), pos);
                };
                return self.user_call(i, None, args, pos);
            }
            return match self.generic_qualified(tn, name) {
                Some(v) => self.generic_make(tn, Some(v), args, want, pos),
                None => err("E0101", format!("unknown name {tn}.{name}"), pos),
            };
        }
        if self.cx.gen.env.contains_key(tn) {
            return err("E0101", format!("type parameter {tn} has no {name}"), pos);
        }
        if let Some(&d) = self.cx.types.get(tn) {
            if let Some(&i) = self.cx.methods.get(&(d, name.to_string())) {
                return self.user_call(i, None, args, pos);
            }
            if let Some((d, v)) = self.qualified(tn, name) {
                return self.variant(d, v, args, pos);
            }
        }
        if name != "from" && name != "try_from" {
            return err("E0101", format!("unknown name {tn}.{name}"), pos);
        }
        if args.len() != 1 {
            return err("E0201", format!("{name} takes one argument"), pos);
        }
        let to = self.cx.named(tn, &[], pos)?;
        if self.cx.prog.number(&to).is_none() && !matches!(to, Ty::Float(_)) {
            return err("E0201", format!("{tn} has no {name}"), pos);
        }
        let (a, from) = self.expr(&args[0].value, None)?;
        let a = self.fix((a, from.clone()), pos);
        if matches!(to, Ty::Float(_)) || matches!(from, Ty::Float(_)) {
            if self.cx.prog.is_wide(&to) || self.cx.prog.is_wide(&from) {
                return unsupported("conversion between 128-bit integers and floats", pos);
            }
            let checked = name == "try_from";
            let num = |t: &Ty| matches!(t, Ty::Float(_)) || self.cx.prog.number(t).is_some();
            if !num(&from) {
                return err(
                    "E0201",
                    format!("cannot convert {} to {tn}", self.tn(&from)),
                    pos,
                );
            }
            if !checked && !self.cx.prog.float_lossless(&from, &to) {
                return err(
                    "E0201",
                    format!(
                        "{} does not always fit in {tn}; use try_from",
                        self.tn(&from)
                    ),
                    pos,
                );
            }
            let rt = if checked {
                Ty::Result(Box::new(to), Box::new(Ty::RangeError))
            } else {
                to
            };
            let (dst, out) = self.out(rt, pos);
            self.emit(InstKind::Convert { dst, a, checked }, pos);
            return Ok(out);
        }
        let Some(_) = self.cx.prog.number(&from) else {
            return err(
                "E0201",
                format!("cannot convert {} to {tn}", self.tn(&from)),
                pos,
            );
        };
        if name == "from" {
            if !self.cx.prog.covers(&from, &to) {
                return err(
                    "E0201",
                    format!(
                        "{} does not always fit in {tn}; use try_from",
                        self.tn(&from)
                    ),
                    pos,
                );
            }
            let (dst, out) = self.out(to, pos);
            self.emit(
                InstKind::Convert {
                    dst,
                    a,
                    checked: false,
                },
                pos,
            );
            Ok(out)
        } else {
            let (dst, out) = self.out(Ty::Result(Box::new(to), Box::new(Ty::RangeError)), pos);
            self.emit(
                InstKind::Convert {
                    dst,
                    a,
                    checked: true,
                },
                pos,
            );
            Ok(out)
        }
    }

    fn receiver(&mut self, p: Place, t: Ty, m: bool, pos: Pos) -> R<Op> {
        if m {
            if matches!(self.ctx, Ctx::Pre | Ctx::Post) {
                return err("E0401", "a contract cannot call a &mut method", pos);
            }
            self.writable(&p, pos)?;
        }
        if t.tracks() {
            return err(
                "E0201",
                "a reference to a value that holds references is not allowed",
                pos,
            );
        }
        Ok(self.borrow(p, t, m, pos).0)
    }

    fn method(&mut self, base: &Expr, name: &str, args: &[Arg], pos: Pos) -> R<V> {
        let (p0, t0) = self.inspect(base, None)?;
        let (p, t) = deref(p0, t0);
        let arity = |n: usize| {
            if args.len() == n {
                Ok(())
            } else {
                err("E0201", format!("{name} takes {n} arguments"), pos)
            }
        };
        if t.has_unknown() {
            let at = self.pending.get(&p.slot).copied().unwrap_or(pos);
            if name == "push" && args.len() == 1 {
                let (_, el) = self.known(&args[0].value)?;
                vec_elem_ok(&el, pos)?;
                self.found.insert(at, Ty::Vec(Box::new(el)));
                return Ok(unit());
            }
            return err("E0201", "the element type of this Vec is unknown", at);
        }
        match (&t, name) {
            (Ty::Result(..), "is_ok" | "is_err") => {
                arity(0)?;
                let (dst, out) = self.out(Ty::Bool, pos);
                let variant = (name == "is_err") as usize;
                self.emit(
                    InstKind::IsVariant {
                        dst,
                        place: p,
                        variant,
                    },
                    pos,
                );
                Ok(out)
            }
            (
                Ty::Array(..) | Ty::Slice(_) | Ty::SliceMut(_) | Ty::Vec(_) | Ty::String | Ty::Str,
                "len",
            ) => {
                arity(0)?;
                let (dst, out) = self.out(Ty::Int(IntK::Usize), pos);
                self.emit(InstKind::Len { dst, place: p }, pos);
                Ok(out)
            }
            (Ty::Vec(el), "push" | "pop" | "get" | "clear") => {
                let el = (**el).clone();
                let r = self.receiver(p, t.clone(), name != "get", pos)?;
                Ok(match name {
                    "push" => {
                        arity(1)?;
                        let v = self.expr_as(&args[0].value, &el)?;
                        let v = self.fix(v, pos);
                        self.builtin(Builtin::VecPush, vec![r, v], Ty::Unit, pos)
                    }
                    "pop" => {
                        arity(0)?;
                        self.builtin(Builtin::VecPop, vec![r], Ty::Option(Box::new(el)), pos)
                    }
                    "get" => {
                        arity(1)?;
                        let i = self.index(&args[0].value)?;
                        let rt = Ty::Option(Box::new(Ty::reference(false, el)));
                        self.builtin(Builtin::VecGet, vec![r, i], rt, pos)
                    }
                    _ => {
                        arity(0)?;
                        self.builtin(Builtin::VecClear, vec![r], Ty::Unit, pos)
                    }
                })
            }
            (Ty::String, "push") => {
                arity(1)?;
                self.no_secret(&args[0].value)?;
                let r = self.receiver(p, t.clone(), true, pos)?;
                let v = self.known(&args[0].value)?;
                self.push_text(r, v, pos)
            }
            (Ty::String | Ty::Str, "byte") => {
                arity(1)?;
                let s = if t == Ty::Str {
                    self.fix((Op::Load(p), Ty::Str), pos)
                } else {
                    let r = self.receiver(p, t.clone(), false, pos)?;
                    self.builtin(Builtin::StrAsStr, vec![r], Ty::Str, pos).0
                };
                let i = self.index(&args[0].value)?;
                let rt = Ty::Option(Box::new(Ty::Int(IntK::U8)));
                Ok(self.builtin(Builtin::StrByte, vec![s, i], rt, pos))
            }
            (Ty::String, "push_str" | "as_str" | "clear") => {
                let r = self.receiver(p, t.clone(), name != "as_str", pos)?;
                Ok(match name {
                    "push_str" => {
                        arity(1)?;
                        self.no_secret(&args[0].value)?;
                        let (v, _) = self.expr_as(&args[0].value, &Ty::Str)?;
                        self.builtin(Builtin::StrPush, vec![r, v], Ty::Unit, pos)
                    }
                    "as_str" => {
                        arity(0)?;
                        self.builtin(Builtin::StrAsStr, vec![r], Ty::Str, pos)
                    }
                    _ => {
                        arity(0)?;
                        self.builtin(Builtin::StrClear, vec![r], Ty::Unit, pos)
                    }
                })
            }
            (Ty::Def(d), _) => {
                if !self.cx.sees(self.cx.owner(self.cx.def_name(*d))) {
                    self.cx.open_def(&t, pos)?;
                }
                let Some(i) = self.cx.method(*d, name, pos)? else {
                    return err(
                        "E0101",
                        format!("{} has no method {name}", self.tn(&t)),
                        pos,
                    );
                };
                let sig = self.cx.sig_at(i);
                self.cx.callable(sig, pos)?;
                if !sig.has_self {
                    return err("E0201", format!("{name} takes no self"), pos);
                }
                let m = matches!(sig.params[0].1, Ty::Ref(true, _));
                if matches!(self.ctx, Ctx::Pre | Ctx::Post)
                    && sig.params.iter().any(|p| p.1.has_mut_ref())
                {
                    return err(
                        "E0401",
                        "a contract cannot call a function with &mut parameters",
                        pos,
                    );
                }
                if !matches!(sig.params[0].1, Ty::Ref(..)) {
                    if matches!(self.ctx, Ctx::Pre | Ctx::Post) && !self.cx.prog.is_copy(&t) {
                        return err("E0301", "a contract cannot move a value", root_pos(base));
                    }
                    let op = self.take(p, &t);
                    let r = self.fix((op, t), root_pos(base));
                    return self.user_call(i, Some(r), args, pos);
                }
                let r = self.receiver(p, t.clone(), m, pos)?;
                self.user_call(i, Some(r), args, pos)
            }
            _ => err(
                "E0101",
                format!("{} has no method {name}", self.tn(&t)),
                pos,
            ),
        }
    }
}

fn deref(p: Place, t: Ty) -> (Place, Ty) {
    match t {
        Ty::Ref(_, i) => (p.with(Proj::Deref), *i),
        t => (p, t),
    }
}

fn irrefutable(p: &Pat) -> bool {
    match p {
        Pat::Any | Pat::Bind(..) => true,
        Pat::Tuple(ps) => ps.iter().all(irrefutable),
        _ => false,
    }
}

fn bind_name(p: &Pattern) -> Option<&str> {
    match p {
        Pattern::Name { parts, args: None } if parts.len() == 1 => Some(&parts[0]),
        _ => None,
    }
}

/// True for an expression whose type depends on its context.
fn loose(e: &Expr) -> bool {
    if lit_value(e).is_some() || float_lit(e).is_some() {
        return true;
    }
    match &e.kind {
        ExprKind::Binary {
            op:
                BinOp::Add
                | BinOp::Sub
                | BinOp::Mul
                | BinOp::Div
                | BinOp::Rem
                | BinOp::BitAnd
                | BinOp::BitOr
                | BinOp::BitXor
                | BinOp::Shl
                | BinOp::Shr,
            left,
            right,
        } => loose(left) && loose(right),
        ExprKind::Call { callee, args } => {
            args.len() == 1
                && matches!(&callee.kind, ExprKind::Field { base, name }
                    if name == "new" && matches!(&base.kind, ExprKind::Name(p) if p[0] == "Secret"))
                && (loose(&args[0].value)
                    || matches!(&args[0].value.kind, ExprKind::Array(_))
                    || matches!(&args[0].value.kind, ExprKind::Call { callee, .. }
                        if matches!(&callee.kind, ExprKind::Field { base, name }
                            if name == "new" && matches!(&base.kind, ExprKind::Name(p) if p[0] == "Vec"))))
        }
        ExprKind::Unary {
            op: UnaryOp::Neg | UnaryOp::BitNot,
            expr,
        } => loose(expr),
        _ => false,
    }
}

fn root_pos(e: &Expr) -> Pos {
    match &e.kind {
        ExprKind::Field { base, .. }
        | ExprKind::TupleField { base, .. }
        | ExprKind::Index { base, .. } => root_pos(base),
        ExprKind::Call { callee, .. } => root_pos(callee),
        _ => e.pos,
    }
}

/// Position for a returned expression: the first reference written inside a constructor.
fn ret_pos(e: &Expr) -> Pos {
    fn inner(e: &Expr) -> Option<Pos> {
        match &e.kind {
            ExprKind::Unary { op: UnaryOp::Ref | UnaryOp::RefMut, .. } => Some(e.pos),
            ExprKind::Tuple(es) | ExprKind::Array(es) => es.iter().find_map(inner),
            ExprKind::Call { callee, args } => args.iter().find_map(|a| inner(&a.value)).or_else(|| {
                let ctor = matches!(&callee.kind, ExprKind::Name(p) if matches!(p[0].as_str(), "Some" | "Ok" | "Err"));
                (ctor && args.len() == 1 && matches!(args[0].value.kind, ExprKind::Name(_))).then(|| args[0].value.pos)
            }),
            _ => None,
        }
    }
    inner(e).unwrap_or_else(|| root_pos(e))
}

fn stmt_pos(s: &Stmt) -> Pos {
    match s {
        Stmt::Let { pos, .. }
        | Stmt::Return { pos, .. }
        | Stmt::Break { pos, .. }
        | Stmt::Continue { pos, .. }
        | Stmt::If { pos, .. }
        | Stmt::Match { pos, .. }
        | Stmt::Loop { pos, .. }
        | Stmt::While { pos, .. }
        | Stmt::For { pos, .. }
        | Stmt::Select { pos, .. }
        | Stmt::Expr { pos, .. } => *pos,
    }
}

fn find_olds(e: &Expr, out: &mut Vec<Expr>) {
    match &e.kind {
        ExprKind::Call { callee, args } => {
            if matches!(&callee.kind, ExprKind::Name(p) if p[0] == "old") {
                out.push(e.clone());
                return;
            }
            find_olds(callee, out);
            for a in args {
                find_olds(&a.value, out);
            }
        }
        ExprKind::Record { fields, .. } => fields.iter().for_each(|f| find_olds(&f.1, out)),
        ExprKind::Tuple(es) | ExprKind::Array(es) => es.iter().for_each(|x| find_olds(x, out)),
        ExprKind::Unary { expr, .. } | ExprKind::Try(expr) => find_olds(expr, out),
        ExprKind::Binary { left, right, .. } => {
            find_olds(left, out);
            find_olds(right, out);
        }
        ExprKind::Field { base, .. } | ExprKind::TupleField { base, .. } => find_olds(base, out),
        ExprKind::Index { base, index } => {
            find_olds(base, out);
            match index {
                Index::Expr(i) => find_olds(i, out),
                Index::Range(a, b) => {
                    find_olds(a, out);
                    find_olds(b, out);
                }
            }
        }
        _ => {}
    }
}
