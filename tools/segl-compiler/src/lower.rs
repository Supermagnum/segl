use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use crate::ast::*;
use crate::check::{check_path, Checked, IntK, Ty};
use crate::error::Error;
use crate::sir::*;

pub fn lower_path(path: &Path) -> Result<Program, Vec<Error>> {
    let checked = check_path(path)?;
    lower_checked(&checked)
}

pub fn lower_checked(checked: &Checked) -> Result<Program, Vec<Error>> {
    let mut l = Lower::new(checked.path.clone());
    l.collect(checked.spec.as_ref(), checked.body.as_ref());
    l.lower_files(checked.spec.as_ref(), checked.body.as_ref());
    if l.errors.is_empty() {
        let name = checked
            .body
            .as_ref()
            .or(checked.spec.as_ref())
            .map(|f| f.name.clone())
            .unwrap_or_else(|| "Test".into());
        let version = checked
            .body
            .as_ref()
            .or(checked.spec.as_ref())
            .and_then(|f| f.version.clone())
            .unwrap_or_else(|| "0.0.0".into());
        Ok(Program {
            path: checked.path.clone(),
            name,
            version,
            functions: l.functions,
        })
    } else {
        Err(l.errors)
    }
}

#[derive(Clone)]
struct TypeInfo {
    def: TypeDefKind,
}

#[derive(Clone)]
enum TypeDefKind {
    Range { lo: i128, hi: i128, base: IntK },
    New {
        base: Ty,
        lo: Option<i128>,
        hi: Option<i128>,
    },
    Enum { variants: Vec<Variant> },
    Record {
        fields: Vec<(String, Ty)>,
        invariants: Vec<Expr>,
    },
    Private,
}

struct Lower {
    path: String,
    errors: Vec<Error>,
    types: BTreeMap<String, TypeInfo>,
    copy_types: BTreeSet<String>,
    fns: BTreeMap<String, (Vec<(String, Ty)>, Ty)>,
    functions: Vec<Function>,
    slots: Vec<(String, Ty)>,
    locals: Vec<BTreeMap<String, u32>>,
    blocks: Vec<Block>,
    cur: usize,
    temp: u32,
    block_n: u32,
    ret: Ty,
    loops: Vec<(String, String)>,
    terminated: bool,
    in_post: bool,
    posts: Vec<Expr>,
    pres: Vec<Expr>,
    result_slot: Option<u32>,
    old_slots: Vec<(Expr, u32)>,
    mut_records: Vec<(u32, Ty)>,
}

impl Lower {
    fn new(path: String) -> Self {
        Self {
            path,
            errors: Vec::new(),
            types: BTreeMap::new(),
            copy_types: BTreeSet::new(),
            fns: BTreeMap::new(),
            functions: Vec::new(),
            slots: Vec::new(),
            locals: vec![BTreeMap::new()],
            blocks: Vec::new(),
            cur: 0,
            temp: 0,
            block_n: 0,
            ret: Ty::Unit,
            loops: Vec::new(),
            terminated: false,
            in_post: false,
            posts: Vec::new(),
            pres: Vec::new(),
            result_slot: None,
            old_slots: Vec::new(),
            mut_records: Vec::new(),
        }
    }

    fn err(&mut self, msg: impl Into<String>, pos: &Pos) {
        self.errors.push(Error::new(
            "",
            msg,
            self.path.clone(),
            pos.line,
            pos.column,
        ));
    }

    fn unsupported(&mut self, what: &str, pos: &Pos) {
        self.err(format!("not supported yet: {what}"), pos);
    }

    fn collect(&mut self, spec: Option<&File>, body: Option<&File>) {
        for file in [spec, body].into_iter().flatten() {
            for d in &file.decls {
                if let Decl::Type(t) = d {
                    self.collect_type(t);
                }
            }
        }
        for file in [spec, body].into_iter().flatten() {
            for d in &file.decls {
                match d {
                    Decl::Fn(f) => {
                        let params = self.named_params(&f.sig);
                        let ret = f
                            .sig
                            .ret
                            .as_ref()
                            .map(|t| self.resolve_ty(t))
                            .unwrap_or(Ty::Unit);
                        self.fns.insert(f.sig.name.clone(), (params, ret));
                    }
                    Decl::Impl(i) => {
                        if i.trait_ty.as_ref().is_some_and(|t| match &t.kind {
                            TypeKind::Name { parts, .. } => {
                                parts.last().map(|s| s.as_str()) == Some("Copy")
                            }
                            _ => false,
                        }) {
                            if let TypeKind::Name { parts, .. } = &i.ty.kind {
                                if let Some(n) = parts.last() {
                                    self.copy_types.insert(n.clone());
                                }
                            }
                        }
                        for f in &i.fns {
                            let params = self.named_params(&f.sig);
                            let ret = f
                                .sig
                                .ret
                                .as_ref()
                                .map(|t| self.resolve_ty(t))
                                .unwrap_or(Ty::Unit);
                            let key = format!("{}.{}", type_key(&i.ty), f.sig.name);
                            self.fns.insert(key, (params, ret));
                        }
                    }
                    _ => {}
                }
            }
        }
    }

    fn collect_type(&mut self, t: &TypeDecl) {
        match &t.def {
            TypeDef::Private => {
                self.types.insert(
                    t.name.clone(),
                    TypeInfo {
                        def: TypeDefKind::Private,
                    },
                );
            }
            TypeDef::Range(a, b) => {
                let lo = const_int(a).unwrap_or(0);
                let hi = const_int(b).unwrap_or(0);
                let base = range_base(lo, hi);
                self.types.insert(
                    t.name.clone(),
                    TypeInfo {
                        def: TypeDefKind::Range { lo, hi, base },
                    },
                );
            }
            TypeDef::New { base, range } => {
                let base = self.resolve_ty(base);
                let (lo, hi) = if let Some((a, b)) = range {
                    (const_int(a), const_int(b))
                } else {
                    (None, None)
                };
                self.types.insert(
                    t.name.clone(),
                    TypeInfo {
                        def: TypeDefKind::New { base, lo, hi },
                    },
                );
            }
            TypeDef::Enum(variants) => {
                self.types.insert(
                    t.name.clone(),
                    TypeInfo {
                        def: TypeDefKind::Enum {
                            variants: variants.clone(),
                        },
                    },
                );
            }
            TypeDef::Record {
                fields,
                invariants,
                layout,
            } => {
                if layout.is_some() {
                    self.unsupported("record layout", &t.pos);
                }
                let fs = fields
                    .iter()
                    .map(|f| (f.name.clone(), self.resolve_ty(&f.ty)))
                    .collect();
                self.types.insert(
                    t.name.clone(),
                    TypeInfo {
                        def: TypeDefKind::Record {
                            fields: fs,
                            invariants: invariants.clone(),
                        },
                    },
                );
            }
            TypeDef::Delta { .. } => self.unsupported("fixed-point types", &t.pos),
        }
    }

    fn lower_files(&mut self, _spec: Option<&File>, body: Option<&File>) {
        if let Some(body) = body {
            for d in &body.decls {
                match d {
                    Decl::Fn(f) => {
                        if let Some(stmts) = &f.body {
                            self.lower_fn(&f.sig, stmts, false);
                        }
                    }
                    Decl::Impl(i) => {
                        for f in &i.fns {
                            if let Some(stmts) = &f.body {
                                self.lower_fn(&f.sig, stmts, false);
                            }
                        }
                    }
                    Decl::Test(t) => {
                        self.lower_test(t);
                    }
                    _ => {}
                }
            }
        }
    }

    fn lower_test(&mut self, t: &TestDecl) {
        self.begin_fn();
        self.ret = Ty::Unit;
        self.lower_block(&t.body);
        if !self.terminated {
            self.drop_all(t.pos.clone());
            self.emit(
                t.pos.clone(),
                None,
                InstKind::Return { val: None },
            );
        }
        self.functions.push(Function {
            name: format!("test {}", t.name),
            params: Vec::new(),
            ret: Ty::Unit,
            slots: std::mem::take(&mut self.slots),
            blocks: std::mem::take(&mut self.blocks),
            is_test: true,
        });
    }

    fn lower_fn(&mut self, sig: &Signature, stmts: &[Stmt], is_test: bool) {
        self.begin_fn();
        self.ret = sig
            .ret
            .as_ref()
            .map(|t| self.resolve_ty(t))
            .unwrap_or(Ty::Unit);
        let mut params = Vec::new();
        for p in &sig.params {
            match p {
                Param::SelfParam { mutable } => {
                    let ty = Ty::Ref {
                        mutable: *mutable,
                        inner: Box::new(Ty::Unit),
                    };
                    let s = self.add_slot("self", ty.clone());
                    params.push(("self".into(), ty));
                    let _ = s;
                }
                Param::Named { name, ty } => {
                    let t = self.resolve_ty(ty);
                    self.add_slot(name, t.clone());
                    params.push((name.clone(), t));
                }
            }
        }
        self.enter_contracts(sig);
        self.lower_block(stmts);
        if !self.terminated {
            if self.ret == Ty::Unit {
                self.emit_fn_exit(sig.pos.clone(), None);
            } else {
                self.err("function does not return a value", &sig.pos);
                self.emit(
                    sig.pos.clone(),
                    None,
                    InstKind::Fault { code: "F-ASSERT" },
                );
            }
        }
        self.functions.push(Function {
            name: sig.name.clone(),
            params,
            ret: self.ret.clone(),
            slots: std::mem::take(&mut self.slots),
            blocks: std::mem::take(&mut self.blocks),
            is_test,
        });
    }

    fn begin_fn(&mut self) {
        self.slots.clear();
        self.locals = vec![BTreeMap::new()];
        self.blocks = vec![Block {
            name: "entry".into(),
            insts: Vec::new(),
        }];
        self.cur = 0;
        self.temp = 0;
        self.block_n = 0;
        self.loops.clear();
        self.terminated = false;
        self.in_post = false;
        self.posts.clear();
        self.pres.clear();
        self.result_slot = None;
        self.old_slots.clear();
        self.mut_records.clear();
    }

    fn enter_contracts(&mut self, sig: &Signature) {
        for c in &sig.contracts {
            match c.kind {
                ContractKind::Pre => self.pres.push(c.expr.clone()),
                ContractKind::Post => self.posts.push(c.expr.clone()),
            }
        }
        if !self.posts.is_empty() {
            let s = self.add_slot("$result", self.ret.clone());
            self.result_slot = Some(s);
        }
        let mut olds = Vec::new();
        for p in &self.posts.clone() {
            collect_old(p, &mut olds);
        }
        for (i, inner) in olds.into_iter().enumerate() {
            let (v, ty) = self.lower_expr(&inner, None);
            let slot = self.add_slot(&format!("$old{i}"), ty);
            self.emit(
                inner.pos.clone(),
                None,
                InstKind::Store {
                    place: Place::Slot(slot),
                    val: v,
                },
            );
            self.old_slots.push((inner, slot));
        }
        for pre in self.pres.clone() {
            let (v, _) = self.lower_expr(&pre, Some(&Ty::Bool));
            self.emit(pre.pos.clone(), None, InstKind::CheckPre { val: v });
        }
        for (i, (_, ty)) in self.slots.iter().enumerate() {
            if let Ty::Ref {
                mutable: true,
                inner,
            } = ty
            {
                if matches!(inner.as_ref(), Ty::Record { .. }) {
                    self.mut_records.push((i as u32, ty.clone()));
                }
            }
        }
    }

    fn emit_fn_exit(&mut self, pos: Pos, val: Option<Value>) {
        if self.terminated {
            return;
        }
        if let Some(v) = &val {
            if let Some(s) = self.result_slot {
                self.emit(
                    pos.clone(),
                    None,
                    InstKind::Store {
                        place: Place::Slot(s),
                        val: v.clone(),
                    },
                );
            }
            self.check_record_invariants(v, &self.ret.clone(), &pos);
        }
        self.in_post = true;
        for post in self.posts.clone() {
            let (v, _) = self.lower_expr(&post, Some(&Ty::Bool));
            self.emit(post.pos.clone(), None, InstKind::CheckPost { val: v });
        }
        self.in_post = false;
        for (slot, ty) in self.mut_records.clone() {
            let ptr = self.load_read_slot(slot, pos.clone());
            let inner = match ty {
                Ty::Ref { inner, .. } => *inner,
                other => other,
            };
            let t = self.new_temp();
            self.emit(
                pos.clone(),
                Some(t),
                InstKind::Load {
                    place: Place::Deref { ptr },
                },
            );
            self.check_record_invariants(&Value::Temp(t), &inner, &pos);
        }
        self.drop_all(pos.clone());
        self.emit(pos, None, InstKind::Return { val });
    }

    fn check_record_invariants(&mut self, val: &Value, ty: &Ty, pos: &Pos) {
        let Ty::Record { name } = ty else {
            return;
        };
        let Some(TypeInfo {
            def:
                TypeDefKind::Record {
                    fields,
                    invariants,
                },
        }) = self.types.get(name).cloned()
        else {
            return;
        };
        if invariants.is_empty() {
            return;
        }
        let slot = self.add_slot("$inv", ty.clone());
        self.emit(
            pos.clone(),
            None,
            InstKind::Store {
                place: Place::Slot(slot),
                val: val.clone(),
            },
        );
        self.locals.push(BTreeMap::new());
        for (i, (fname, fty)) in fields.iter().enumerate() {
            let t = self.new_temp();
            self.emit(
                pos.clone(),
                Some(t),
                InstKind::Load {
                    place: Place::Field {
                        base: Box::new(Place::Slot(slot)),
                        index: i as u32,
                    },
                },
            );
            let fs = self.add_slot(fname, fty.clone());
            self.emit(
                pos.clone(),
                None,
                InstKind::Store {
                    place: Place::Slot(fs),
                    val: Value::Temp(t),
                },
            );
        }
        for inv in invariants {
            let (v, _) = self.lower_expr(&inv, Some(&Ty::Bool));
            self.emit(
                inv.pos.clone(),
                None,
                InstKind::CheckInvariant { val: v },
            );
        }
        self.locals.pop();
    }

    fn named_params(&mut self, sig: &Signature) -> Vec<(String, Ty)> {
        sig.params
            .iter()
            .filter_map(|p| match p {
                Param::Named { name, ty } => Some((name.clone(), self.resolve_ty(ty))),
                _ => None,
            })
            .collect()
    }

    fn add_slot(&mut self, name: &str, ty: Ty) -> u32 {
        let i = self.slots.len() as u32;
        self.slots.push((name.to_string(), ty));
        self.locals.last_mut().unwrap().insert(name.to_string(), i);
        i
    }

    fn lookup(&self, name: &str) -> Option<u32> {
        for s in self.locals.iter().rev() {
            if let Some(i) = s.get(name) {
                return Some(*i);
            }
        }
        None
    }

    fn slot_ty(&self, i: u32) -> Ty {
        self.slots[i as usize].1.clone()
    }

    fn new_temp(&mut self) -> u32 {
        let t = self.temp;
        self.temp += 1;
        t
    }

    fn new_block(&mut self, prefix: &str) -> String {
        self.block_n += 1;
        let name = format!("{prefix}{}", self.block_n);
        self.blocks.push(Block {
            name: name.clone(),
            insts: Vec::new(),
        });
        name
    }

    fn switch(&mut self, name: &str) {
        if let Some(i) = self.blocks.iter().position(|b| b.name == name) {
            self.cur = i;
            self.terminated = self.blocks[i]
                .insts
                .last()
                .is_some_and(|inst| is_terminator(&inst.kind));
        }
    }

    fn emit(&mut self, pos: Pos, dest: Option<u32>, kind: InstKind) {
        if self.terminated {
            return;
        }
        let term = is_terminator(&kind);
        self.blocks[self.cur].insts.push(Inst { pos, dest, kind });
        if term {
            self.terminated = true;
        }
    }

    fn jump(&mut self, pos: Pos, target: String) {
        self.emit(pos, None, InstKind::Jump { target });
    }

    fn lower_block(&mut self, stmts: &[Stmt]) {
        self.locals.push(BTreeMap::new());
        for s in stmts {
            self.lower_stmt(s);
        }
        if !self.terminated {
            self.drop_scope(Pos { line: 1, column: 1 });
        }
        self.locals.pop();
    }

    fn is_copy(&self, t: &Ty) -> bool {
        match t {
            Ty::Int(_)
            | Ty::F32
            | Ty::F64
            | Ty::Bool
            | Ty::Duration
            | Ty::Instant
            | Ty::Unit
            | Ty::RangeError
            | Ty::ChannelError => true,
            Ty::Ref { mutable: false, .. } => true,
            Ty::Range { .. } | Ty::New { .. } => true,
            Ty::Record { name } | Ty::Enum { name } => {
                if !self.copy_types.contains(name) {
                    return false;
                }
                if let Some(info) = self.types.get(name) {
                    match &info.def {
                        TypeDefKind::Record { fields, .. } => {
                            fields.iter().all(|(_, ft)| self.is_copy(ft))
                        }
                        TypeDefKind::Enum { .. } => true,
                        _ => false,
                    }
                } else {
                    false
                }
            }
            _ => false,
        }
    }

    fn place_ty(&self, p: &Place) -> Ty {
        match p {
            Place::Slot(s) => self.slot_ty(*s),
            Place::Field { base, index } => {
                let bt = self.place_ty(base);
                let core = bt.deref_ty();
                if let Ty::Record { name } = core {
                    if let Some(TypeInfo {
                        def: TypeDefKind::Record { fields, .. },
                    }) = self.types.get(name)
                    {
                        return fields
                            .get(*index as usize)
                            .map(|(_, t)| t.clone())
                            .unwrap_or(Ty::Unit);
                    }
                }
                Ty::Unit
            }
            Place::Index { base, .. } => match self.place_ty(base).deref_ty() {
                Ty::Array(i, _) | Ty::Slice(i) | Ty::Vec(i) => *i.clone(),
                _ => Ty::Unit,
            },
            Place::Deref { .. } => Ty::Unit,
        }
    }

    fn drop_scope(&mut self, pos: Pos) {
        let mut slots: Vec<u32> = self
            .locals
            .last()
            .map(|m| m.values().copied().collect())
            .unwrap_or_default();
        slots.sort_unstable();
        for s in slots.into_iter().rev() {
            if !self.is_copy(&self.slot_ty(s)) {
                self.emit(
                    pos.clone(),
                    None,
                    InstKind::Drop {
                        place: Place::Slot(s),
                    },
                );
            }
        }
    }

    fn drop_all(&mut self, pos: Pos) {
        let mut slots: Vec<u32> = (0..self.slots.len() as u32).collect();
        slots.reverse();
        for s in slots {
            if !self.is_copy(&self.slot_ty(s)) {
                self.emit(
                    pos.clone(),
                    None,
                    InstKind::Drop {
                        place: Place::Slot(s),
                    },
                );
            }
        }
    }

    fn lower_stmt(&mut self, s: &Stmt) {
        if self.terminated {
            return;
        }
        match s {
            Stmt::Let {
                pattern,
                ty,
                value,
                ..
            } => {
                let expected = ty.as_ref().map(|t| self.resolve_ty(t));
                let (v, vt) = self.lower_expr(value, expected.as_ref());
                let bind = expected.unwrap_or(vt);
                let stored = self.coerce(v, &bind, &value.pos);
                self.bind_pattern(pattern, stored, &bind, &value.pos);
            }
            Stmt::Return(v) => {
                if let Some(e) = v {
                    let (val, ty) = self.lower_expr(e, Some(&self.ret.clone()));
                    let stored = self.coerce(val, &self.ret.clone(), &e.pos);
                    let _ = ty;
                    self.emit_fn_exit(e.pos.clone(), Some(stored));
                } else {
                    self.emit_fn_exit(Pos { line: 1, column: 1 }, None);
                }
            }
            Stmt::Break => {
                if let Some((_, brk)) = self.loops.last() {
                    let t = brk.clone();
                    self.jump(Pos { line: 1, column: 1 }, t);
                }
            }
            Stmt::Continue => {
                if let Some((cont, _)) = self.loops.last() {
                    let t = cont.clone();
                    self.jump(Pos { line: 1, column: 1 }, t);
                }
            }
            Stmt::If { arms, otherwise } => self.lower_if(arms, otherwise.as_deref()),
            Stmt::Match { value, arms, pos } => self.lower_match(value, arms, pos),
            Stmt::Loop { every, body } => {
                if every.is_some() {
                    self.unsupported("loop every", &Pos { line: 1, column: 1 });
                }
                self.lower_loop(body);
            }
            Stmt::While { cond, body } => self.lower_while(cond, body),
            Stmt::For {
                pattern,
                range,
                body,
            } => self.lower_for(pattern, range, body),
            Stmt::Select { .. } => self.unsupported("select", &Pos { line: 1, column: 1 }),
            Stmt::Expr { expr, assign } => {
                if let Some((op, rhs)) = assign {
                    self.lower_assign(expr, op.clone(), rhs);
                } else {
                    let _ = self.lower_expr(expr, None);
                }
            }
        }
    }

    fn lower_if(&mut self, arms: &[(Expr, Vec<Stmt>)], otherwise: Option<&[Stmt]>) {
        let join = self.new_block("endif");
        let mut fell = otherwise.is_none();
        for (i, (cond, body)) in arms.iter().enumerate() {
            let (c, _) = self.lower_expr(cond, Some(&Ty::Bool));
            let then_b = self.new_block("then");
            let else_b = if i + 1 < arms.len() || otherwise.is_some() {
                self.new_block("else")
            } else {
                join.clone()
            };
            self.emit(
                cond.pos.clone(),
                None,
                InstKind::Branch {
                    cond: c,
                    then_b: then_b.clone(),
                    else_b: else_b.clone(),
                },
            );
            self.switch(&then_b);
            self.lower_block(body);
            if !self.terminated {
                fell = true;
                self.jump(cond.pos.clone(), join.clone());
            }
            self.switch(&else_b);
        }
        if let Some(body) = otherwise {
            self.lower_block(body);
            if !self.terminated {
                fell = true;
                self.jump(Pos { line: 1, column: 1 }, join.clone());
            }
        }
        self.switch(&join);
        if !fell && self.blocks[self.cur].insts.is_empty() {
            self.emit(
                Pos { line: 1, column: 1 },
                None,
                InstKind::Fault { code: "F-ASSERT" },
            );
        }
    }

    fn lower_loop(&mut self, body: &[Stmt]) {
        let head = self.new_block("loop");
        let end = self.new_block("endloop");
        self.jump(Pos { line: 1, column: 1 }, head.clone());
        self.switch(&head);
        self.loops.push((head.clone(), end.clone()));
        self.lower_block(body);
        if !self.terminated {
            self.jump(Pos { line: 1, column: 1 }, head);
        }
        self.loops.pop();
        self.switch(&end);
    }

    fn lower_while(&mut self, cond: &Expr, body: &[Stmt]) {
        let head = self.new_block("while");
        let body_b = self.new_block("wbody");
        let end = self.new_block("endwhile");
        self.jump(cond.pos.clone(), head.clone());
        self.switch(&head);
        let (c, _) = self.lower_expr(cond, Some(&Ty::Bool));
        self.emit(
            cond.pos.clone(),
            None,
            InstKind::Branch {
                cond: c,
                then_b: body_b.clone(),
                else_b: end.clone(),
            },
        );
        self.switch(&body_b);
        self.loops.push((head.clone(), end.clone()));
        self.lower_block(body);
        if !self.terminated {
            self.jump(cond.pos.clone(), head);
        }
        self.loops.pop();
        self.switch(&end);
    }

    fn lower_for(&mut self, pattern: &Pattern, range: &Expr, body: &[Stmt]) {
        match &range.kind {
            ExprKind::Range {
                start,
                end: Some(end),
            } => {
                let s_lit = is_int_lit(start);
                let e_lit = is_int_lit(end);
                let (sv, ev, sty) = if s_lit && e_lit {
                    let (sv, sty) = self.lower_expr(start, Some(&Ty::Int(IntK::I32)));
                    let (ev, _) = self.lower_expr(end, Some(&Ty::Int(IntK::I32)));
                    (sv, ev, sty)
                } else if s_lit {
                    let (ev, sty) = self.lower_expr(end, None);
                    let (sv, _) = self.lower_expr(start, Some(&sty));
                    (sv, ev, sty)
                } else if e_lit {
                    let (sv, sty) = self.lower_expr(start, None);
                    let (ev, _) = self.lower_expr(end, Some(&sty));
                    (sv, ev, sty)
                } else {
                    let (sv, sty) = self.lower_expr(start, None);
                    let (ev, _) = self.lower_expr(end, Some(&sty));
                    (sv, ev, sty)
                };
                let end_slot = self.add_slot("$end", sty.clone());
                self.emit(
                    end.pos.clone(),
                    None,
                    InstKind::Store {
                        place: Place::Slot(end_slot),
                        val: ev,
                    },
                );
                let i_slot = match pattern {
                    Pattern::Name { parts, args } if args.is_none() && parts.len() == 1 => {
                        self.locals.push(BTreeMap::new());
                        let s = self.add_slot(&parts[0], sty.clone());
                        self.emit(
                            start.pos.clone(),
                            None,
                            InstKind::Store {
                                place: Place::Slot(s),
                                val: sv,
                            },
                        );
                        s
                    }
                    _ => {
                        self.err("for pattern must be a name", &range.pos);
                        return;
                    }
                };
                let head = self.new_block("for");
                let body_b = self.new_block("fbody");
                let step = self.new_block("fstep");
                let end_b = self.new_block("endfor");
                self.jump(range.pos.clone(), head.clone());
                self.switch(&head);
                let iv = self.load_slot(i_slot, range.pos.clone());
                let ev = self.load_slot(end_slot, range.pos.clone());
                let cmp_t = self.new_temp();
                self.emit(
                    range.pos.clone(),
                    Some(cmp_t),
                    InstKind::Cmp {
                        op: CmpOp::Le,
                        a: iv,
                        b: ev,
                    },
                );
                self.emit(
                    range.pos.clone(),
                    None,
                    InstKind::Branch {
                        cond: Value::Temp(cmp_t),
                        then_b: body_b.clone(),
                        else_b: end_b.clone(),
                    },
                );
                self.switch(&body_b);
                self.loops.push((step.clone(), end_b.clone()));
                self.lower_block(body);
                if !self.terminated {
                    self.jump(range.pos.clone(), step.clone());
                }
                self.loops.pop();
                self.switch(&step);
                let iv = self.load_slot(i_slot, range.pos.clone());
                let one = self.const_int(1, &sty, range.pos.clone());
                let base = arith_base(&sty);
                let sum = self.new_temp();
                self.emit(
                    range.pos.clone(),
                    Some(sum),
                    InstKind::Add {
                        ty: base.clone(),
                        a: iv,
                        b: one,
                    },
                );
                let checked = self.new_temp();
                self.emit(
                    range.pos.clone(),
                    Some(checked),
                    InstKind::CheckOverflow {
                        ty: base,
                        val: Value::Temp(sum),
                    },
                );
                let stored = self.coerce(Value::Temp(checked), &sty, &range.pos);
                self.emit(
                    range.pos.clone(),
                    None,
                    InstKind::Store {
                        place: Place::Slot(i_slot),
                        val: stored,
                    },
                );
                self.jump(range.pos.clone(), head);
                self.switch(&end_b);
                if !self.terminated {
                    self.drop_scope(range.pos.clone());
                }
                self.locals.pop();
            }
            _ => {
                let (coll, cty) = self.lower_expr(range, None);
                let inner = match cty.deref_ty() {
                    Ty::Array(i, _) | Ty::Slice(i) => *i.clone(),
                    Ty::Vec(_) | Ty::String => {
                        self.unsupported("Vec or String", &range.pos);
                        Ty::Unit
                    }
                    _ => {
                        self.err("for collection must be an array or slice", &range.pos);
                        Ty::Unit
                    }
                };
                self.locals.push(BTreeMap::new());
                let i_slot = self.add_slot("$i", Ty::Int(IntK::Usize));
                let zero = self.const_int(0, &Ty::Int(IntK::Usize), range.pos.clone());
                self.emit(
                    range.pos.clone(),
                    None,
                    InstKind::Store {
                        place: Place::Slot(i_slot),
                        val: zero,
                    },
                );
                let coll_slot = self.add_slot("$coll", cty.clone());
                self.emit(
                    range.pos.clone(),
                    None,
                    InstKind::Store {
                        place: Place::Slot(coll_slot),
                        val: coll,
                    },
                );
                let x_ty = Ty::Ref {
                    mutable: false,
                    inner: Box::new(inner),
                };
                let x_slot = match pattern {
                    Pattern::Name { parts, args } if args.is_none() && parts.len() == 1 => {
                        self.add_slot(&parts[0], x_ty.clone())
                    }
                    _ => {
                        self.err("for pattern must be a name", &range.pos);
                        return;
                    }
                };
                let head = self.new_block("forin");
                let body_b = self.new_block("fib");
                let step = self.new_block("fis");
                let end_b = self.new_block("efor");
                self.jump(range.pos.clone(), head.clone());
                self.switch(&head);
                let cv = self.load_read_slot(coll_slot, range.pos.clone());
                let len_t = self.new_temp();
                self.emit(
                    range.pos.clone(),
                    Some(len_t),
                    InstKind::Len { base: cv },
                );
                let iv = self.load_slot(i_slot, range.pos.clone());
                let cmp_t = self.new_temp();
                self.emit(
                    range.pos.clone(),
                    Some(cmp_t),
                    InstKind::Cmp {
                        op: CmpOp::Lt,
                        a: iv.clone(),
                        b: Value::Temp(len_t),
                    },
                );
                self.emit(
                    range.pos.clone(),
                    None,
                    InstKind::Branch {
                        cond: Value::Temp(cmp_t),
                        then_b: body_b.clone(),
                        else_b: end_b.clone(),
                    },
                );
                self.switch(&body_b);
                let idx_place = Place::Index {
                    base: Box::new(Place::Slot(coll_slot)),
                    index: iv.clone(),
                };
                self.emit(
                    range.pos.clone(),
                    None,
                    InstKind::Index {
                        base: Place::Slot(coll_slot),
                        index: iv.clone(),
                    },
                );
                self.emit(
                    range.pos.clone(),
                    None,
                    InstKind::CheckBounds {
                        index: iv,
                        len: Value::Temp(len_t),
                    },
                );
                let pref = self.new_temp();
                self.emit(
                    range.pos.clone(),
                    Some(pref),
                    InstKind::Borrow {
                        place: idx_place,
                        mutable: false,
                    },
                );
                self.emit(
                    range.pos.clone(),
                    None,
                    InstKind::Store {
                        place: Place::Slot(x_slot),
                        val: Value::Temp(pref),
                    },
                );
                self.loops.push((step.clone(), end_b.clone()));
                self.lower_block(body);
                if !self.terminated {
                    self.jump(range.pos.clone(), step.clone());
                }
                self.loops.pop();
                self.switch(&step);
                let iv = self.load_slot(i_slot, range.pos.clone());
                let one = self.const_int(1, &Ty::Int(IntK::Usize), range.pos.clone());
                let sum = self.new_temp();
                self.emit(
                    range.pos.clone(),
                    Some(sum),
                    InstKind::Add {
                        ty: Ty::Int(IntK::Usize),
                        a: iv,
                        b: one,
                    },
                );
                let checked = self.new_temp();
                self.emit(
                    range.pos.clone(),
                    Some(checked),
                    InstKind::CheckOverflow {
                        ty: Ty::Int(IntK::Usize),
                        val: Value::Temp(sum),
                    },
                );
                self.emit(
                    range.pos.clone(),
                    None,
                    InstKind::Store {
                        place: Place::Slot(i_slot),
                        val: Value::Temp(checked),
                    },
                );
                self.jump(range.pos.clone(), head);
                self.switch(&end_b);
                if !self.terminated {
                    self.drop_scope(range.pos.clone());
                }
                self.locals.pop();
            }
        }
    }

    fn lower_match(&mut self, value: &Expr, arms: &[MatchArm], pos: &Pos) {
        let (v, vt) = self.lower_expr(value, None);
        let scr = self.add_slot("$m", vt.clone());
        self.emit(
            value.pos.clone(),
            None,
            InstKind::Store {
                place: Place::Slot(scr),
                val: v,
            },
        );
        let join = self.new_block("endmatch");
        let mut fell = false;
        for arm in arms {
            let body_b = self.new_block("arm");
            let next = self.new_block("nextarm");
            let matched = self.pattern_cond(&arm.pattern, scr, &vt, pos);
            let after_pat = if arm.guard.is_some() {
                self.new_block("guard")
            } else {
                body_b.clone()
            };
            self.emit(
                pos.clone(),
                None,
                InstKind::Branch {
                    cond: matched,
                    then_b: after_pat.clone(),
                    else_b: next.clone(),
                },
            );
            if let Some(g) = &arm.guard {
                self.switch(&after_pat);
                self.locals.push(BTreeMap::new());
                self.bind_match_pattern(&arm.pattern, scr, &vt, pos);
                let (gv, _) = self.lower_expr(g, Some(&Ty::Bool));
                self.emit(
                    g.pos.clone(),
                    None,
                    InstKind::Branch {
                        cond: gv,
                        then_b: body_b.clone(),
                        else_b: next.clone(),
                    },
                );
                if !self.terminated {
                    self.drop_scope(pos.clone());
                }
                self.locals.pop();
            }
            self.switch(&body_b);
            self.locals.push(BTreeMap::new());
            self.bind_match_pattern(&arm.pattern, scr, &vt, pos);
            self.lower_block(&arm.body);
            if !self.terminated {
                self.drop_scope(pos.clone());
            }
            self.locals.pop();
            if !self.terminated {
                fell = true;
                self.jump(pos.clone(), join.clone());
            }
            self.switch(&next);
        }
        if fell {
            if !self.terminated {
                self.jump(pos.clone(), join.clone());
            }
            self.switch(&join);
        } else {
            if !self.terminated {
                self.emit(
                    pos.clone(),
                    None,
                    InstKind::Fault { code: "F-ASSERT" },
                );
            }
            self.switch(&join);
            if self.blocks[self.cur].insts.is_empty() {
                self.emit(
                    pos.clone(),
                    None,
                    InstKind::Fault { code: "F-ASSERT" },
                );
            }
        }
    }

    fn pattern_cond(&mut self, p: &Pattern, scr: u32, vt: &Ty, pos: &Pos) -> Value {
        match p {
            Pattern::Wild => Value::Bool(true),
            Pattern::Literal(Literal::True) => {
                let v = self.load_read_slot(scr, pos.clone());
                let t = self.new_temp();
                self.emit(
                    pos.clone(),
                    Some(t),
                    InstKind::Cmp {
                        op: CmpOp::Eq,
                        a: v,
                        b: Value::Bool(true),
                    },
                );
                Value::Temp(t)
            }
            Pattern::Literal(Literal::False) => {
                let v = self.load_read_slot(scr, pos.clone());
                let t = self.new_temp();
                self.emit(
                    pos.clone(),
                    Some(t),
                    InstKind::Cmp {
                        op: CmpOp::Eq,
                        a: v,
                        b: Value::Bool(false),
                    },
                );
                Value::Temp(t)
            }
            Pattern::Literal(Literal::Int(s)) => {
                let v = self.load_read_slot(scr, pos.clone());
                let n = parse_int(s).unwrap_or(0);
                let t = self.new_temp();
                self.emit(
                    pos.clone(),
                    Some(t),
                    InstKind::Cmp {
                        op: CmpOp::Eq,
                        a: v,
                        b: Value::Int(n),
                    },
                );
                Value::Temp(t)
            }
            Pattern::Name { parts, args: _ } => {
                let name = parts.last().cloned().unwrap_or_default();
                if self.is_variant(vt, &name) {
                    let tag = self.variant_index(vt, &name);
                    let v = self.load_read_slot(scr, pos.clone());
                    let tt = self.new_temp();
                    self.emit(pos.clone(), Some(tt), InstKind::Tag { val: v });
                    let t = self.new_temp();
                    self.emit(
                        pos.clone(),
                        Some(t),
                        InstKind::Cmp {
                            op: CmpOp::Eq,
                            a: Value::Temp(tt),
                            b: Value::Int(tag as i128),
                        },
                    );
                    Value::Temp(t)
                } else {
                    Value::Bool(true)
                }
            }
            _ => Value::Bool(true),
        }
    }

    fn bind_match_pattern(&mut self, p: &Pattern, scr: u32, vt: &Ty, pos: &Pos) {
        match p {
            Pattern::Wild | Pattern::Literal(_) => {}
            Pattern::Tuple(ps) => {
                if let Ty::Tuple(ts) = vt.deref_ty() {
                    for (i, (pp, tt)) in ps.iter().zip(ts.iter()).enumerate() {
                        let field = self.add_slot(&format!("${i}"), tt.clone());
                        let v = self.load_read_slot(scr, pos.clone());
                        let pt = self.new_temp();
                        self.emit(
                            pos.clone(),
                            Some(pt),
                            InstKind::Payload {
                                val: v,
                                index: i as u32,
                            },
                        );
                        self.emit(
                            pos.clone(),
                            None,
                            InstKind::Store {
                                place: Place::Slot(field),
                                val: Value::Temp(pt),
                            },
                        );
                        self.bind_match_pattern(pp, field, tt, pos);
                    }
                }
            }
            Pattern::Name { parts, args } => {
                let name = parts.last().cloned().unwrap_or_default();
                if self.is_variant(vt, &name) {
                    if let Some(ps) = args {
                        let fts = self.variant_fields(vt, &name);
                        let v = self.load_read_slot(scr, pos.clone());
                        for (i, (pp, ft)) in ps.iter().zip(fts.iter()).enumerate() {
                            let field = self.add_slot(&format!("$p{i}"), ft.clone());
                            let pt = self.new_temp();
                            self.emit(
                                pos.clone(),
                                Some(pt),
                                InstKind::Payload {
                                    val: v.clone(),
                                    index: i as u32,
                                },
                            );
                            self.emit(
                                pos.clone(),
                                None,
                                InstKind::Store {
                                    place: Place::Slot(field),
                                    val: Value::Temp(pt),
                                },
                            );
                            self.bind_match_pattern(pp, field, ft, pos);
                        }
                    }
                } else if parts.len() == 1 {
                    let s = self.add_slot(&name, vt.clone());
                    let v = self.load_read_slot(scr, pos.clone());
                    self.emit(
                        pos.clone(),
                        None,
                        InstKind::Store {
                            place: Place::Slot(s),
                            val: v,
                        },
                    );
                }
            }
        }
    }

    fn bind_pattern(&mut self, p: &Pattern, val: Value, ty: &Ty, pos: &Pos) {
        match p {
            Pattern::Wild => {}
            Pattern::Name { parts, args } if args.is_none() && parts.len() == 1 => {
                let s = self.add_slot(&parts[0], ty.clone());
                self.emit(
                    pos.clone(),
                    None,
                    InstKind::Store {
                        place: Place::Slot(s),
                        val,
                    },
                );
                if needs_range_check(ty) {
                    let loaded = self.load_slot(s, pos.clone());
                    let t = self.new_temp();
                    self.emit(
                        pos.clone(),
                        Some(t),
                        InstKind::CheckRange {
                            ty: ty.clone(),
                            val: loaded,
                        },
                    );
                }
            }
            _ => {
                let s = self.add_slot("$let", ty.clone());
                self.emit(
                    pos.clone(),
                    None,
                    InstKind::Store {
                        place: Place::Slot(s),
                        val,
                    },
                );
                self.bind_match_pattern(p, s, ty, pos);
            }
        }
    }

    fn lower_assign(&mut self, place: &Expr, op: AssignOp, rhs: &Expr) {
        let (p, ty) = self.lower_place(place);
        let expected = ty.clone();
        let (rv, _) = self.lower_expr(rhs, Some(&expected));
        let stored = match op {
            AssignOp::Set => self.coerce(rv, &ty, &rhs.pos),
            _ => {
                let cur = self.load_place(&p, place.pos.clone());
                let base = arith_base(&ty);
                let t = self.new_temp();
                let kind = match op {
                    AssignOp::Add => InstKind::Add {
                        ty: base.clone(),
                        a: cur,
                        b: rv.clone(),
                    },
                    AssignOp::Sub => InstKind::Sub {
                        ty: base.clone(),
                        a: cur,
                        b: rv.clone(),
                    },
                    AssignOp::Mul => InstKind::Mul {
                        ty: base.clone(),
                        a: cur,
                        b: rv.clone(),
                    },
                    AssignOp::Div => InstKind::Div {
                        ty: base.clone(),
                        a: cur,
                        b: rv.clone(),
                    },
                    AssignOp::Set => unreachable!(),
                };
                if matches!(op, AssignOp::Div) {
                    self.emit(
                        place.pos.clone(),
                        Some(t),
                        kind,
                    );
                    self.emit(
                        place.pos.clone(),
                        None,
                        InstKind::CheckDivzero { val: rv },
                    );
                    let c = self.new_temp();
                    self.emit(
                        place.pos.clone(),
                        Some(c),
                        InstKind::CheckOverflow {
                            ty: base,
                            val: Value::Temp(t),
                        },
                    );
                    self.coerce(Value::Temp(c), &ty, &rhs.pos)
                } else {
                    self.emit(place.pos.clone(), Some(t), kind);
                    let c = self.new_temp();
                    self.emit(
                        place.pos.clone(),
                        Some(c),
                        InstKind::CheckOverflow {
                            ty: base,
                            val: Value::Temp(t),
                        },
                    );
                    self.coerce(Value::Temp(c), &ty, &rhs.pos)
                }
            }
        };
        self.emit(
            place_start_pos(place),
            None,
            InstKind::Store {
                place: p,
                val: stored.clone(),
            },
        );
        if needs_range_check(&ty) {
            let t = self.new_temp();
            self.emit(
                place.pos.clone(),
                Some(t),
                InstKind::CheckRange {
                    ty,
                    val: stored,
                },
            );
        }
    }

    fn coerce(&mut self, v: Value, ty: &Ty, pos: &Pos) -> Value {
        if needs_range_check(ty) {
            let t = self.new_temp();
            self.emit(
                pos.clone(),
                Some(t),
                InstKind::CheckRange {
                    ty: ty.clone(),
                    val: v,
                },
            );
            Value::Temp(t)
        } else {
            v
        }
    }

    fn lower_expr(&mut self, e: &Expr, expected: Option<&Ty>) -> (Value, Ty) {
        match &e.kind {
            ExprKind::Literal(lit) => self.lower_lit(lit, expected, e),
            ExprKind::Name(parts) if parts.len() == 1 => self.lower_name(&parts[0], expected, e),
            ExprKind::Record { name, fields } => self.lower_record(name, fields, e),
            ExprKind::Array(es) => self.lower_array(es, expected, e),
            ExprKind::Tuple(es) if es.is_empty() => (Value::Unit, Ty::Unit),
            ExprKind::Unary { op, expr } => self.lower_unary(*op, expr, expected, e),
            ExprKind::Binary { op, left, right } => self.lower_binary(*op, left, right, e),
            ExprKind::Field { base, name } => self.lower_field(base, name, expected, e),
            ExprKind::Index { base, index } => self.lower_index(base, index, e),
            ExprKind::Call { callee, args } => self.lower_call(callee, args, expected, e),
            ExprKind::Try(inner) => self.lower_try(inner, e),
            ExprKind::Tuple(es) => {
                let mut vals = Vec::new();
                let mut ts = Vec::new();
                for x in es {
                    let (v, t) = self.lower_expr(x, None);
                    vals.push(v);
                    ts.push(t);
                }
                let ty = Ty::Tuple(ts);
                let t = self.new_temp();
                self.emit(
                    e.pos.clone(),
                    Some(t),
                    InstKind::MakeArray {
                        ty: ty.clone(),
                        elems: vals,
                    },
                );
                (Value::Temp(t), ty)
            }
            ExprKind::SelfKw => {
                if let Some(s) = self.lookup("self") {
                    (self.load_slot(s, e.pos.clone()), self.slot_ty(s))
                } else {
                    self.err("unknown name", &e.pos);
                    (Value::Unit, Ty::Unit)
                }
            }
            _ => {
                self.err("expression is not supported yet", &e.pos);
                (Value::Unit, Ty::Unit)
            }
        }
    }

    fn lower_lit(&mut self, lit: &Literal, expected: Option<&Ty>, e: &Expr) -> (Value, Ty) {
        match lit {
            Literal::True => (Value::Bool(true), Ty::Bool),
            Literal::False => (Value::Bool(false), Ty::Bool),
            Literal::String(s) => (Value::Str(s.clone()), Ty::Str),
            Literal::Int(s) => {
                let n = parse_int(s).unwrap_or(0);
                let ty = expected.cloned().unwrap_or(Ty::Int(IntK::I32));
                let ty = match ty {
                    Ty::Range { .. } | Ty::New { .. } | Ty::Int(_) => ty,
                    Ty::Ref { inner, .. } => *inner,
                    _ => Ty::Int(IntK::I32),
                };
                (Value::Int(n), ty)
            }
            Literal::Decimal(_) => {
                self.unsupported("floating point", &e.pos);
                (Value::Int(0), Ty::F64)
            }
            Literal::Duration(_) => {
                self.unsupported("Duration", &e.pos);
                (Value::Int(0), Ty::Duration)
            }
        }
    }

    fn lower_name(&mut self, name: &str, expected: Option<&Ty>, e: &Expr) -> (Value, Ty) {
        if name == "result" && self.in_post {
            if let Some(s) = self.result_slot {
                let ty = self.slot_ty(s);
                return (self.load_read_slot(s, e.pos.clone()), ty);
            }
            return (Value::Unit, Ty::Unit);
        }
        if name == "None" {
            let ty = expected.cloned().unwrap_or(Ty::Option(Box::new(Ty::Unit)));
            let t = self.new_temp();
            self.emit(
                e.pos.clone(),
                Some(t),
                InstKind::MakeOption {
                    ty: ty.clone(),
                    some: None,
                },
            );
            return (Value::Temp(t), ty);
        }
        if let Some(s) = self.lookup(name) {
            let ty = self.slot_ty(s);
            return (self.load_slot(s, e.pos.clone()), ty);
        }
        if let Some((ty, tag)) = self.find_unit_variant(name, expected) {
            let t = self.new_temp();
            self.emit(
                e.pos.clone(),
                Some(t),
                InstKind::MakeEnum {
                    ty: ty.clone(),
                    variant: tag,
                    fields: Vec::new(),
                },
            );
            return (Value::Temp(t), ty);
        }
        self.err("unknown name", &e.pos);
        (Value::Unit, Ty::Unit)
    }

    fn lower_record(&mut self, name: &str, fields: &[(String, Expr)], e: &Expr) -> (Value, Ty) {
        let ty = Ty::Record {
            name: name.to_string(),
        };
        let fts = match self.types.get(name) {
            Some(TypeInfo {
                def: TypeDefKind::Record { fields, .. },
            }) => fields.clone(),
            _ => {
                self.err("unknown record", &e.pos);
                return (Value::Unit, Ty::Unit);
            }
        };
        let mut vals = Vec::new();
        for (n, ft) in &fts {
            if let Some((_, ex)) = fields.iter().find(|(fnm, _)| fnm == n) {
                let (v, _) = self.lower_expr(ex, Some(ft));
                vals.push(self.coerce(v, ft, &ex.pos));
            }
        }
        let t = self.new_temp();
        self.emit(
            e.pos.clone(),
            Some(t),
            InstKind::MakeRecord {
                ty: ty.clone(),
                fields: vals,
            },
        );
        self.check_record_invariants(&Value::Temp(t), &ty, &e.pos);
        (Value::Temp(t), ty)
    }

    fn lower_array(&mut self, es: &[Expr], expected: Option<&Ty>, e: &Expr) -> (Value, Ty) {
        let inner_exp = expected.and_then(|t| match t {
            Ty::Array(i, _) => Some(i.as_ref().clone()),
            _ => None,
        });
        let mut vals = Vec::new();
        let mut et = inner_exp.clone().unwrap_or(Ty::Unit);
        for (i, x) in es.iter().enumerate() {
            let (v, t) = self.lower_expr(x, inner_exp.as_ref());
            if i == 0 && inner_exp.is_none() {
                et = t;
            }
            vals.push(self.coerce(v, &et, &x.pos));
        }
        let ty = Ty::Array(Box::new(et), es.len() as u64);
        let t = self.new_temp();
        self.emit(
            e.pos.clone(),
            Some(t),
            InstKind::MakeArray {
                ty: ty.clone(),
                elems: vals,
            },
        );
        (Value::Temp(t), ty)
    }

    fn lower_unary(
        &mut self,
        op: UnaryOp,
        expr: &Expr,
        expected: Option<&Ty>,
        e: &Expr,
    ) -> (Value, Ty) {
        match op {
            UnaryOp::Not => {
                let (v, _) = self.lower_expr(expr, Some(&Ty::Bool));
                let t = self.new_temp();
                self.emit(e.pos.clone(), Some(t), InstKind::Not { a: v });
                (Value::Temp(t), Ty::Bool)
            }
            UnaryOp::Neg => {
                if let ExprKind::Literal(Literal::Int(s)) = &expr.kind {
                    let n = -parse_int(s).unwrap_or(0);
                    let ty = expected.cloned().unwrap_or(Ty::Int(IntK::I32));
                    return (Value::Int(n), ty);
                }
                let (v, ty) = self.lower_expr(expr, expected);
                let base = arith_base(&ty);
                let t = self.new_temp();
                self.emit(
                    e.pos.clone(),
                    Some(t),
                    InstKind::Neg {
                        ty: base.clone(),
                        a: v,
                    },
                );
                let c = self.new_temp();
                self.emit(
                    e.pos.clone(),
                    Some(c),
                    InstKind::CheckOverflow {
                        ty: base.clone(),
                        val: Value::Temp(t),
                    },
                );
                (Value::Temp(c), base)
            }
            UnaryOp::Deref => {
                let (p, ty) = self.lower_place(expr);
                let inner = match ty {
                    Ty::Ref { inner, .. } => *inner,
                    other => other,
                };
                // expr is a reference value, not a place of the inner
                let (rv, rty) = self.lower_expr(expr, None);
                let inner = match rty {
                    Ty::Ref { inner, .. } => *inner,
                    _ => inner,
                };
                let _ = p;
                let t = self.new_temp();
                self.emit(
                    e.pos.clone(),
                    Some(t),
                    InstKind::Load {
                        place: Place::Deref { ptr: rv },
                    },
                );
                (Value::Temp(t), inner)
            }
            UnaryOp::Ref | UnaryOp::RefMut => {
                let (p, ty) = self.lower_place(expr);
                let t = self.new_temp();
                self.emit(
                    e.pos.clone(),
                    Some(t),
                    InstKind::Borrow {
                        place: p,
                        mutable: matches!(op, UnaryOp::RefMut),
                    },
                );
                (
                    Value::Temp(t),
                    Ty::Ref {
                        mutable: matches!(op, UnaryOp::RefMut),
                        inner: Box::new(ty),
                    },
                )
            }
            UnaryOp::BitNot => {
                let (v, ty) = self.lower_expr(expr, expected);
                (v, ty)
            }
        }
    }

    fn lower_binary(&mut self, op: BinOp, left: &Expr, right: &Expr, e: &Expr) -> (Value, Ty) {
        match op {
            BinOp::And | BinOp::Or => self.lower_andor(op, left, right, e),
            BinOp::Eq | BinOp::Ne | BinOp::Lt | BinOp::Le | BinOp::Gt | BinOp::Ge => {
                let (lv, lt) = self.lower_expr(left, None);
                let (rv, _) = self.lower_expr(right, Some(&lt));
                let t = self.new_temp();
                let cop = match op {
                    BinOp::Eq => CmpOp::Eq,
                    BinOp::Ne => CmpOp::Ne,
                    BinOp::Lt => CmpOp::Lt,
                    BinOp::Le => CmpOp::Le,
                    BinOp::Gt => CmpOp::Gt,
                    _ => CmpOp::Ge,
                };
                self.emit(
                    e.pos.clone(),
                    Some(t),
                    InstKind::Cmp {
                        op: cop,
                        a: lv,
                        b: rv,
                    },
                );
                (Value::Temp(t), Ty::Bool)
            }
            BinOp::Add | BinOp::Sub | BinOp::Mul | BinOp::Div | BinOp::Rem => {
                let l_lit = is_int_lit(left);
                let r_lit = is_int_lit(right);
                let (lv, lt, rv) = if l_lit && !r_lit {
                    let (rv, rt) = self.lower_expr(right, None);
                    let expect = arith_base(&rt);
                    let (lv, lt) = self.lower_expr(left, Some(&expect));
                    (lv, lt, rv)
                } else {
                    let (lv, lt) = self.lower_expr(left, None);
                    let expect = arith_base(&lt);
                    let (rv, _) = self.lower_expr(right, Some(&expect));
                    (lv, lt, rv)
                };
                let expect = arith_base(&lt);
                let t = self.new_temp();
                let kind = match op {
                    BinOp::Add => InstKind::Add {
                        ty: expect.clone(),
                        a: lv,
                        b: rv.clone(),
                    },
                    BinOp::Sub => InstKind::Sub {
                        ty: expect.clone(),
                        a: lv,
                        b: rv.clone(),
                    },
                    BinOp::Mul => InstKind::Mul {
                        ty: expect.clone(),
                        a: lv,
                        b: rv.clone(),
                    },
                    BinOp::Div => InstKind::Div {
                        ty: expect.clone(),
                        a: lv,
                        b: rv.clone(),
                    },
                    _ => InstKind::Rem {
                        ty: expect.clone(),
                        a: lv,
                        b: rv.clone(),
                    },
                };
                self.emit(e.pos.clone(), Some(t), kind);
                if matches!(op, BinOp::Div | BinOp::Rem) {
                    self.emit(
                        e.pos.clone(),
                        None,
                        InstKind::CheckDivzero { val: rv },
                    );
                }
                let c = self.new_temp();
                self.emit(
                    e.pos.clone(),
                    Some(c),
                    InstKind::CheckOverflow {
                        ty: expect.clone(),
                        val: Value::Temp(t),
                    },
                );
                (Value::Temp(c), expect)
            }
            _ => {
                self.unsupported("bitwise operators", &e.pos);
                (Value::Int(0), Ty::Int(IntK::I32))
            }
        }
    }

    fn lower_andor(&mut self, op: BinOp, left: &Expr, right: &Expr, e: &Expr) -> (Value, Ty) {
        let (lv, _) = self.lower_expr(left, Some(&Ty::Bool));
        let slot = self.add_slot("$and", Ty::Bool);
        self.emit(
            e.pos.clone(),
            None,
            InstKind::Store {
                place: Place::Slot(slot),
                val: lv.clone(),
            },
        );
        let rhs_b = self.new_block("rhs");
        let skip = self.new_block("skip");
        let join = self.new_block("logic");
        if matches!(op, BinOp::And) {
            self.emit(
                e.pos.clone(),
                None,
                InstKind::Branch {
                    cond: lv,
                    then_b: rhs_b.clone(),
                    else_b: skip.clone(),
                },
            );
        } else {
            self.emit(
                e.pos.clone(),
                None,
                InstKind::Branch {
                    cond: lv,
                    then_b: skip.clone(),
                    else_b: rhs_b.clone(),
                },
            );
        }
        self.switch(&rhs_b);
        let (rv, _) = self.lower_expr(right, Some(&Ty::Bool));
        self.emit(
            e.pos.clone(),
            None,
            InstKind::Store {
                place: Place::Slot(slot),
                val: rv,
            },
        );
        self.jump(e.pos.clone(), join.clone());
        self.switch(&skip);
        self.jump(e.pos.clone(), join.clone());
        self.switch(&join);
        (self.load_slot(slot, e.pos.clone()), Ty::Bool)
    }

    fn lower_field(
        &mut self,
        base: &Expr,
        name: &str,
        expected: Option<&Ty>,
        e: &Expr,
    ) -> (Value, Ty) {
        if let ExprKind::Name(parts) = &base.kind {
            if parts.len() == 1 {
                let tn = &parts[0];
                if let Some((ty, tag)) = self.enum_variant(tn, name) {
                    let t = self.new_temp();
                    self.emit(
                        e.pos.clone(),
                        Some(t),
                        InstKind::MakeEnum {
                            ty: ty.clone(),
                            variant: tag,
                            fields: Vec::new(),
                        },
                    );
                    return (Value::Temp(t), ty);
                }
            }
        }
        let (p, ty) = self.lower_place(base);
        let core = ty.deref_ty().clone();
        if let Ty::Record { name: rn } = &core {
            if let Some(TypeInfo {
                def: TypeDefKind::Record { fields, .. },
            }) = self.types.get(rn).cloned()
            {
                if let Some((i, (_, ft))) = fields.iter().enumerate().find(|(_, (n, _))| n == name)
                {
                    let fp = Place::Field {
                        base: Box::new(p),
                        index: i as u32,
                    };
                    return (self.load_place(&fp, base.pos.clone()), ft.clone());
                }
            }
        }
        let _ = expected;
        self.err("unknown field", &e.pos);
        (Value::Unit, Ty::Unit)
    }

    fn lower_index(&mut self, base: &Expr, index: &Index, e: &Expr) -> (Value, Ty) {
        match index {
            Index::Expr(ix) => {
                let (p, bt) = self.lower_place(base);
                let (iv, _) = self.lower_expr(ix, None);
                let inner = match bt.deref_ty() {
                    Ty::Array(i, _) | Ty::Slice(i) => *i.clone(),
                    _ => {
                        self.err("index needs an array or slice", &e.pos);
                        Ty::Unit
                    }
                };
                let len = self.len_of(base, e);
                self.emit(
                    e.pos.clone(),
                    None,
                    InstKind::Index {
                        base: p.clone(),
                        index: iv.clone(),
                    },
                );
                self.emit(
                    e.pos.clone(),
                    None,
                    InstKind::CheckBounds {
                        index: iv.clone(),
                        len,
                    },
                );
                let place = Place::Index {
                    base: Box::new(p),
                    index: iv,
                };
                (self.load_place(&place, e.pos.clone()), inner)
            }
            Index::Range(a, b) => {
                let (bv, bt) = self.lower_expr(base, None);
                let (sv, _) = self.lower_expr(a, None);
                let (ev, _) = self.lower_expr(b, None);
                let inner = match bt.deref_ty() {
                    Ty::Array(i, _) | Ty::Slice(i) => i.clone(),
                    _ => Box::new(Ty::Unit),
                };
                let t = self.new_temp();
                self.emit(
                    e.pos.clone(),
                    Some(t),
                    InstKind::Slice {
                        base: bv,
                        start: sv,
                        end: ev,
                    },
                );
                (Value::Temp(t), Ty::Slice(inner))
            }
        }
    }

    fn lower_len_method(&mut self, base: &Expr, e: &Expr) -> (Value, Ty) {
        let v = self.len_of(base, e);
        (v, Ty::Int(IntK::Usize))
    }

    fn len_of(&mut self, base: &Expr, e: &Expr) -> Value {
        let v = if matches!(
            &base.kind,
            ExprKind::Name(_) | ExprKind::Field { .. } | ExprKind::Index { .. }
        ) {
            let (p, _) = self.lower_place(base);
            let t = self.new_temp();
            self.emit(
                e.pos.clone(),
                Some(t),
                InstKind::Load { place: p },
            );
            Value::Temp(t)
        } else {
            self.lower_expr(base, None).0
        };
        let t = self.new_temp();
        self.emit(e.pos.clone(), Some(t), InstKind::Len { base: v });
        Value::Temp(t)
    }

    fn lower_call(
        &mut self,
        callee: &Expr,
        args: &[Arg],
        expected: Option<&Ty>,
        e: &Expr,
    ) -> (Value, Ty) {
        if let ExprKind::Name(parts) = &callee.kind {
            if parts.len() == 1 {
                return self.lower_named_call(&parts[0], args, expected, e);
            }
        }
        if let ExprKind::Field { base, name } = &callee.kind {
            if let ExprKind::Name(parts) = &base.kind {
                if parts.len() == 1 {
                    let tn = &parts[0];
                    if name == "try_from" || name == "from" {
                        return self.lower_conv(tn, name, args, e);
                    }
                    if name == "new" && tn == "String" {
                        let t = self.new_temp();
                        self.emit(
                            e.pos.clone(),
                            Some(t),
                            InstKind::Const {
                                ty: Ty::String,
                                val: Value::Str(String::new()),
                            },
                        );
                        return (Value::Temp(t), Ty::String);
                    }
                    if name == "new" && (tn == "Vec" || tn == "Secret") {
                        self.unsupported(tn, &e.pos);
                        return (Value::Unit, Ty::Unit);
                    }
                    if let Some((ty, tag)) = self.enum_variant(tn, name) {
                        let mut fields = Vec::new();
                        let fts = self.variant_fields(&ty, name);
                        for (a, ft) in args.iter().zip(fts.iter()) {
                            let (v, _) = self.lower_expr(&a.value, Some(ft));
                            fields.push(v);
                        }
                        let t = self.new_temp();
                        self.emit(
                            e.pos.clone(),
                            Some(t),
                            InstKind::MakeEnum {
                                ty: ty.clone(),
                                variant: tag,
                                fields,
                            },
                        );
                        return (Value::Temp(t), ty);
                    }
                }
            }
            return self.lower_method(base, name, args, e);
        }
        self.err("expression is not callable", &e.pos);
        (Value::Unit, Ty::Unit)
    }

    fn lower_named_call(
        &mut self,
        name: &str,
        args: &[Arg],
        expected: Option<&Ty>,
        e: &Expr,
    ) -> (Value, Ty) {
        match name {
            "Some" => {
                let inner_exp = expected.and_then(|t| match t {
                    Ty::Option(i) => Some(i.as_ref().clone()),
                    _ => None,
                });
                let (v, t) = if args.len() == 1 {
                    self.lower_expr(&args[0].value, inner_exp.as_ref())
                } else {
                    (Value::Unit, Ty::Unit)
                };
                let ty = Ty::Option(Box::new(t));
                let d = self.new_temp();
                self.emit(
                    e.pos.clone(),
                    Some(d),
                    InstKind::MakeOption {
                        ty: ty.clone(),
                        some: Some(v),
                    },
                );
                (Value::Temp(d), ty)
            }
            "Ok" | "Err" => {
                let ty = expected.cloned().unwrap_or(Ty::Result(
                    Box::new(Ty::Unit),
                    Box::new(Ty::Unit),
                ));
                let (ok_t, err_t) = match &ty {
                    Ty::Result(a, b) => (a.as_ref().clone(), b.as_ref().clone()),
                    _ => (Ty::Unit, Ty::Unit),
                };
                let exp = if name == "Ok" { &ok_t } else { &err_t };
                let payload = if args.len() == 1 {
                    if matches!(&args[0].value.kind, ExprKind::Tuple(es) if es.is_empty())
                        && name == "Ok"
                    {
                        Value::Unit
                    } else {
                        self.lower_expr(&args[0].value, Some(exp)).0
                    }
                } else {
                    Value::Unit
                };
                let d = self.new_temp();
                self.emit(
                    e.pos.clone(),
                    Some(d),
                    InstKind::MakeResult {
                        ty: ty.clone(),
                        ok: name == "Ok",
                        payload,
                    },
                );
                (Value::Temp(d), ty)
            }
            "old" => {
                if args.len() == 1 {
                    if let Some((_, slot)) = self
                        .old_slots
                        .iter()
                        .find(|(ex, _)| expr_same(ex, &args[0].value))
                        .cloned()
                    {
                        let ty = self.slot_ty(slot);
                        return (self.load_read_slot(slot, e.pos.clone()), ty);
                    }
                }
                self.err("old value was not saved", &e.pos);
                (Value::Unit, Ty::Unit)
            }
            "assert" => {
                if args.len() == 1 {
                    let (v, _) = self.lower_expr(&args[0].value, Some(&Ty::Bool));
                    self.emit(
                        e.pos.clone(),
                        None,
                        InstKind::CheckAssert { val: v },
                    );
                }
                (Value::Unit, Ty::Unit)
            }
            other => {
                if let Some((params, ret)) = self.fns.get(other).cloned() {
                    let mut vs = Vec::new();
                    for (a, (_, pty)) in args.iter().zip(params.iter()) {
                        let (v, _) = self.lower_expr(&a.value, Some(pty));
                        vs.push(self.coerce(v, pty, &a.value.pos));
                    }
                    let d = if ret == Ty::Unit {
                        None
                    } else {
                        Some(self.new_temp())
                    };
                    self.emit(
                        e.pos.clone(),
                        d,
                        InstKind::Call {
                            name: other.to_string(),
                            args: vs,
                        },
                    );
                    (
                        d.map(Value::Temp).unwrap_or(Value::Unit),
                        ret,
                    )
                } else if let Some((ty, tag, fts)) = self.find_variant_call(other, expected) {
                    let mut fields = Vec::new();
                    for (a, ft) in args.iter().zip(fts.iter()) {
                        let (v, _) = self.lower_expr(&a.value, Some(ft));
                        fields.push(v);
                    }
                    let t = self.new_temp();
                    self.emit(
                        e.pos.clone(),
                        Some(t),
                        InstKind::MakeEnum {
                            ty: ty.clone(),
                            variant: tag,
                            fields,
                        },
                    );
                    (Value::Temp(t), ty)
                } else {
                    self.err("unknown name", &callee_pos(e));
                    (Value::Unit, Ty::Unit)
                }
            }
        }
    }

    fn lower_method(&mut self, base: &Expr, name: &str, args: &[Arg], e: &Expr) -> (Value, Ty) {
        if name == "len" {
            return self.lower_len_method(base, e);
        }
        let (recv, rty) = self.lower_expr(base, None);
        match (rty.deref_ty().clone(), name) {
            (Ty::Result(_, _), "is_ok") | (Ty::Result(_, _), "is_err") => {
                let tag = self.new_temp();
                self.emit(e.pos.clone(), Some(tag), InstKind::Tag { val: recv });
                let t = self.new_temp();
                let want = if name == "is_ok" { 0 } else { 1 };
                self.emit(
                    e.pos.clone(),
                    Some(t),
                    InstKind::Cmp {
                        op: CmpOp::Eq,
                        a: Value::Temp(tag),
                        b: Value::Int(want),
                    },
                );
                (Value::Temp(t), Ty::Bool)
            }
            (Ty::Array(_, _) | Ty::Slice(_), "len") => {
                unreachable!("len is lowered separately")
            }
            (Ty::Vec(_), _) => {
                self.unsupported("Vec", &e.pos);
                (Value::Unit, Ty::Unit)
            }
            (Ty::String, _) => {
                self.unsupported("String methods", &e.pos);
                (Value::Unit, Ty::Unit)
            }
            (core, _) => {
                let tname = type_key_ty(&core);
                let key = format!("{tname}.{name}");
                if let Some((params, ret)) = self.fns.get(&key).cloned() {
                    let mut vs = vec![recv];
                    for (a, (_, pty)) in args.iter().zip(params.iter()) {
                        vs.push(self.lower_expr(&a.value, Some(pty)).0);
                    }
                    let d = if ret == Ty::Unit {
                        None
                    } else {
                        Some(self.new_temp())
                    };
                    self.emit(
                        e.pos.clone(),
                        d,
                        InstKind::Call {
                            name: key,
                            args: vs,
                        },
                    );
                    (d.map(Value::Temp).unwrap_or(Value::Unit), ret)
                } else {
                    self.err("unknown name", &e.pos);
                    (Value::Unit, Ty::Unit)
                }
            }
        }
    }

    fn lower_conv(&mut self, tn: &str, name: &str, args: &[Arg], e: &Expr) -> (Value, Ty) {
        let dest = self.resolve_name(tn);
        if args.len() != 1 {
            self.err("conversion needs one argument", &e.pos);
            return (Value::Unit, dest);
        }
        let (src, src_ty) = self.lower_expr(&args[0].value, None);
        if name == "from" {
            let t = self.new_temp();
            self.emit(
                e.pos.clone(),
                Some(t),
                InstKind::FromConv {
                    dest: dest.clone(),
                    src,
                },
            );
            (Value::Temp(t), dest)
        } else {
            let rty = Ty::Result(Box::new(dest.clone()), Box::new(Ty::RangeError));
            let t = self.new_temp();
            self.emit(
                e.pos.clone(),
                Some(t),
                InstKind::TryFrom {
                    dest,
                    src,
                    src_ty,
                },
            );
            (Value::Temp(t), rty)
        }
    }

    fn lower_try(&mut self, inner: &Expr, e: &Expr) -> (Value, Ty) {
        let expected = match &self.ret {
            Ty::Result(_, _) | Ty::Option(_) => Some(self.ret.clone()),
            _ => None,
        };
        let (v, ty) = self.lower_expr(inner, expected.as_ref());
        let tag = self.new_temp();
        self.emit(e.pos.clone(), Some(tag), InstKind::Tag { val: v.clone() });
        let is_ok = self.new_temp();
        let ok_tag = match &ty {
            Ty::Result(_, _) => 0,
            Ty::Option(_) => 1, // Some = 1, None = 0
            _ => 0,
        };
        self.emit(
            e.pos.clone(),
            Some(is_ok),
            InstKind::Cmp {
                op: CmpOp::Eq,
                a: Value::Temp(tag),
                b: Value::Int(ok_tag),
            },
        );
        let good = self.new_block("tryok");
        let bad = self.new_block("trybad");
        let join_unused = good.clone();
        let _ = join_unused;
        self.emit(
            e.pos.clone(),
            None,
            InstKind::Branch {
                cond: Value::Temp(is_ok),
                then_b: good.clone(),
                else_b: bad.clone(),
            },
        );
        self.switch(&bad);
        match &ty {
            Ty::Result(ok, err) => {
                let payload = self.new_temp();
                self.emit(
                    e.pos.clone(),
                    Some(payload),
                    InstKind::Payload {
                        val: v.clone(),
                        index: 0,
                    },
                );
                let r = self.new_temp();
                let rty = Ty::Result(ok.clone(), err.clone());
                self.emit(
                    e.pos.clone(),
                    Some(r),
                    InstKind::MakeResult {
                        ty: rty,
                        ok: false,
                        payload: Value::Temp(payload),
                    },
                );
                self.emit_fn_exit(e.pos.clone(), Some(Value::Temp(r)));
            }
            Ty::Option(_) => {
                let n = self.new_temp();
                self.emit(
                    e.pos.clone(),
                    Some(n),
                    InstKind::MakeOption {
                        ty: ty.clone(),
                        some: None,
                    },
                );
                self.emit_fn_exit(e.pos.clone(), Some(Value::Temp(n)));
            }
            _ => {
                self.emit(
                    e.pos.clone(),
                    None,
                    InstKind::Fault { code: "F-ASSERT" },
                );
            }
        }
        self.switch(&good);
        let payload = self.new_temp();
        self.emit(
            e.pos.clone(),
            Some(payload),
            InstKind::Payload {
                val: v,
                index: 0,
            },
        );
        let inner_ty = match ty {
            Ty::Result(ok, _) => *ok,
            Ty::Option(inner) => *inner,
            other => other,
        };
        (Value::Temp(payload), inner_ty)
    }

    fn lower_place(&mut self, e: &Expr) -> (Place, Ty) {
        match &e.kind {
            ExprKind::Name(parts) if parts.len() == 1 => {
                if let Some(s) = self.lookup(&parts[0]) {
                    (Place::Slot(s), self.slot_ty(s))
                } else {
                    self.err("unknown name", &e.pos);
                    (Place::Slot(0), Ty::Unit)
                }
            }
            ExprKind::Field { base, name } => {
                let (p, ty) = self.lower_place(base);
                let core = ty.deref_ty().clone();
                if let Ty::Record { name: rn } = core {
                    if let Some(TypeInfo {
                        def: TypeDefKind::Record { fields, .. },
                    }) = self.types.get(&rn).cloned()
                    {
                        if let Some((i, (_, ft))) =
                            fields.iter().enumerate().find(|(_, (n, _))| n == name)
                        {
                            return (
                                Place::Field {
                                    base: Box::new(p),
                                    index: i as u32,
                                },
                                ft.clone(),
                            );
                        }
                    }
                }
                self.err("unknown field", &e.pos);
                (p, Ty::Unit)
            }
            ExprKind::Index {
                base,
                index: Index::Expr(ix),
            } => {
                let (p, bt) = self.lower_place(base);
                let (iv, _) = self.lower_expr(ix, None);
                let inner = match bt.deref_ty() {
                    Ty::Array(i, _) | Ty::Slice(i) => *i.clone(),
                    _ => Ty::Unit,
                };
                let len = self.len_of(base, e);
                self.emit(
                    e.pos.clone(),
                    None,
                    InstKind::Index {
                        base: p.clone(),
                        index: iv.clone(),
                    },
                );
                self.emit(
                    e.pos.clone(),
                    None,
                    InstKind::CheckBounds {
                        index: iv.clone(),
                        len,
                    },
                );
                (
                    Place::Index {
                        base: Box::new(p),
                        index: iv,
                    },
                    inner,
                )
            }
            ExprKind::Unary {
                op: UnaryOp::Deref,
                expr,
            } => {
                let (rv, rty) = self.lower_expr(expr, None);
                let inner = match rty {
                    Ty::Ref { inner, .. } => *inner,
                    other => other,
                };
                (Place::Deref { ptr: rv }, inner)
            }
            _ => {
                let (v, ty) = self.lower_expr(e, None);
                let s = self.add_slot("$tmp", ty.clone());
                self.emit(
                    e.pos.clone(),
                    None,
                    InstKind::Store {
                        place: Place::Slot(s),
                        val: v,
                    },
                );
                (Place::Slot(s), ty)
            }
        }
    }

    fn load_slot(&mut self, s: u32, pos: Pos) -> Value {
        self.load_place(&Place::Slot(s), pos)
    }

    fn load_read_slot(&mut self, s: u32, pos: Pos) -> Value {
        let t = self.new_temp();
        self.emit(
            pos,
            Some(t),
            InstKind::Load {
                place: Place::Slot(s),
            },
        );
        Value::Temp(t)
    }

    fn load_place(&mut self, p: &Place, pos: Pos) -> Value {
        let t = self.new_temp();
        let ty = match p {
            Place::Deref { .. } => {
                // A dereference is typed later by the checker from the pointer.
                // Copy is the common case for `*r` of an integer. Non-copy
                // dereferences are refused by the ownership checker.
                Ty::Int(IntK::I32)
            }
            other => self.place_ty(other),
        };
        let kind = if self.is_copy(&ty) || matches!(p, Place::Deref { .. }) {
            InstKind::Load { place: p.clone() }
        } else {
            InstKind::Move { place: p.clone() }
        };
        self.emit(pos, Some(t), kind);
        Value::Temp(t)
    }

    fn const_int(&mut self, n: i128, ty: &Ty, pos: Pos) -> Value {
        let t = self.new_temp();
        self.emit(
            pos,
            Some(t),
            InstKind::Const {
                ty: ty.clone(),
                val: Value::Int(n),
            },
        );
        Value::Temp(t)
    }

    fn resolve_ty(&mut self, ty: &Type) -> Ty {
        match &ty.kind {
            TypeKind::Bool => Ty::Bool,
            TypeKind::Ref { mutable, inner } => Ty::Ref {
                mutable: *mutable,
                inner: Box::new(self.resolve_ty(inner)),
            },
            TypeKind::Tuple(ts) => {
                if ts.is_empty() {
                    Ty::Unit
                } else {
                    Ty::Tuple(ts.iter().map(|t| self.resolve_ty(t)).collect())
                }
            }
            TypeKind::Array { inner, len } => {
                let inner = self.resolve_ty(inner);
                if let Some(len) = len {
                    let n = const_int(len).unwrap_or(0) as u64;
                    Ty::Array(Box::new(inner), n)
                } else {
                    Ty::Slice(Box::new(inner))
                }
            }
            TypeKind::Name { parts, args } => {
                let name = parts.last().cloned().unwrap_or_default();
                if name == "Vec" || name == "Secret" {
                    self.unsupported(&name, &ty.pos);
                }
                if name == "Option" && args.len() == 1 {
                    return Ty::Option(Box::new(self.resolve_ty(&args[0])));
                }
                if name == "Result" && args.len() == 2 {
                    return Ty::Result(
                        Box::new(self.resolve_ty(&args[0])),
                        Box::new(self.resolve_ty(&args[1])),
                    );
                }
                if name == "Vec" && args.len() == 1 {
                    return Ty::Vec(Box::new(self.resolve_ty(&args[0])));
                }
                self.resolve_name(&name)
            }
        }
    }

    fn resolve_name(&mut self, name: &str) -> Ty {
        if let Some(k) = parse_intk(name) {
            return Ty::Int(k);
        }
        match name {
            "bool" => Ty::Bool,
            "str" => Ty::Str,
            "String" => Ty::String,
            "f32" => Ty::F32,
            "f64" => Ty::F64,
            "Range_Error" => Ty::RangeError,
            _ => {
                if let Some(info) = self.types.get(name) {
                    match &info.def {
                        TypeDefKind::Range { lo, hi, base } => Ty::Range {
                            name: name.to_string(),
                            lo: *lo,
                            hi: *hi,
                            base: *base,
                        },
                        TypeDefKind::New { base, lo, hi } => Ty::New {
                            name: name.to_string(),
                            base: Box::new(base.clone()),
                            lo: *lo,
                            hi: *hi,
                        },
                        TypeDefKind::Enum { .. } => Ty::Enum {
                            name: name.to_string(),
                        },
                        TypeDefKind::Record { .. } => Ty::Record {
                            name: name.to_string(),
                        },
                        TypeDefKind::Private => Ty::Unit,
                    }
                } else {
                    Ty::Unit
                }
            }
        }
    }

    fn is_variant(&self, vt: &Ty, name: &str) -> bool {
        match vt.deref_ty() {
            Ty::Enum { name: en } => self.types.get(en).is_some_and(|i| match &i.def {
                TypeDefKind::Enum { variants } => variants.iter().any(|v| v.name == name),
                _ => false,
            }),
            Ty::Option(_) => name == "Some" || name == "None",
            Ty::Result(_, _) => name == "Ok" || name == "Err",
            _ => false,
        }
    }

    fn variant_index(&self, vt: &Ty, name: &str) -> u32 {
        match vt.deref_ty() {
            Ty::Option(_) if name == "None" => 0,
            Ty::Option(_) => 1,
            Ty::Result(_, _) if name == "Ok" => 0,
            Ty::Result(_, _) => 1,
            Ty::Enum { name: en } => self
                .types
                .get(en)
                .and_then(|i| match &i.def {
                    TypeDefKind::Enum { variants } => {
                        variants.iter().position(|v| v.name == name).map(|n| n as u32)
                    }
                    _ => None,
                })
                .unwrap_or(0),
            _ => 0,
        }
    }

    fn variant_fields(&mut self, vt: &Ty, name: &str) -> Vec<Ty> {
        match vt.deref_ty() {
            Ty::Option(inner) if name == "Some" => vec![inner.as_ref().clone()],
            Ty::Result(ok, _) if name == "Ok" => vec![ok.as_ref().clone()],
            Ty::Result(_, err) if name == "Err" => vec![err.as_ref().clone()],
            Ty::Enum { name: en } => {
                let fields = self.types.get(en).and_then(|info| match &info.def {
                    TypeDefKind::Enum { variants } => variants
                        .iter()
                        .find(|v| v.name == name)
                        .map(|v| v.fields.clone()),
                    _ => None,
                });
                fields
                    .unwrap_or_default()
                    .iter()
                    .map(|(_, t)| self.resolve_ty(t))
                    .collect()
            }
            _ => Vec::new(),
        }
    }

    fn find_unit_variant(&self, name: &str, expected: Option<&Ty>) -> Option<(Ty, u32)> {
        if let Some(exp) = expected {
            if self.is_variant(exp, name) {
                return Some((exp.deref_ty().clone(), self.variant_index(exp, name)));
            }
        }
        for (n, info) in &self.types {
            if let TypeDefKind::Enum { variants } = &info.def {
                if let Some((i, v)) = variants.iter().enumerate().find(|(_, v)| v.name == name) {
                    if v.fields.is_empty() {
                        return Some((
                            Ty::Enum {
                                name: n.clone(),
                            },
                            i as u32,
                        ));
                    }
                }
            }
        }
        None
    }

    fn enum_variant(&self, tn: &str, name: &str) -> Option<(Ty, u32)> {
        let info = self.types.get(tn)?;
        if let TypeDefKind::Enum { variants } = &info.def {
            let i = variants.iter().position(|v| v.name == name)?;
            if variants[i].fields.is_empty() {
                return Some((
                    Ty::Enum {
                        name: tn.to_string(),
                    },
                    i as u32,
                ));
            }
        }
        None
    }

    fn find_variant_call(
        &mut self,
        name: &str,
        expected: Option<&Ty>,
    ) -> Option<(Ty, u32, Vec<Ty>)> {
        if let Some(exp) = expected {
            if self.is_variant(exp, name) {
                let ty = exp.deref_ty().clone();
                let tag = self.variant_index(&ty, name);
                let fs = self.variant_fields(&ty, name);
                return Some((ty, tag, fs));
            }
        }
        let mut found = None;
        for (n, info) in &self.types {
            if let TypeDefKind::Enum { variants } = &info.def {
                if let Some((i, v)) = variants.iter().enumerate().find(|(_, v)| v.name == name) {
                    found = Some((n.clone(), i as u32, v.fields.clone()));
                    break;
                }
            }
        }
        let (n, tag, fields) = found?;
        let ty = Ty::Enum { name: n };
        let fs = fields.iter().map(|(_, t)| self.resolve_ty(t)).collect();
        Some((ty, tag, fs))
    }
}

trait DerefTy {
    fn deref_ty(&self) -> &Ty;
}

impl DerefTy for Ty {
    fn deref_ty(&self) -> &Ty {
        match self {
            Ty::Ref { inner, .. } => inner.deref_ty(),
            other => other,
        }
    }
}

fn place_start_pos(e: &Expr) -> Pos {
    match &e.kind {
        ExprKind::Field { base, .. } | ExprKind::Index { base, .. } => place_start_pos(base),
        ExprKind::Unary {
            op: UnaryOp::Deref,
            expr,
        } => place_start_pos(expr),
        _ => e.pos.clone(),
    }
}

fn is_int_lit(e: &Expr) -> bool {
    matches!(e.kind, ExprKind::Literal(Literal::Int(_)))
        || matches!(
            &e.kind,
            ExprKind::Unary {
                op: UnaryOp::Neg,
                expr
            } if matches!(expr.kind, ExprKind::Literal(Literal::Int(_)))
        )
}

fn type_key(ty: &Type) -> String {
    match &ty.kind {
        TypeKind::Name { parts, .. } => parts.last().cloned().unwrap_or_default(),
        _ => String::new(),
    }
}

fn type_key_ty(ty: &Ty) -> String {
    match ty {
        Ty::Record { name } | Ty::Enum { name } | Ty::Range { name, .. } | Ty::New { name, .. } => {
            name.clone()
        }
        _ => String::new(),
    }
}

fn arith_base(ty: &Ty) -> Ty {
    match ty.deref_ty() {
        Ty::Range { base, .. } => Ty::Int(*base),
        Ty::New { base, .. } => *base.clone(),
        other => other.clone(),
    }
}

fn needs_range_check(ty: &Ty) -> bool {
    matches!(
        ty,
        Ty::Range { .. } | Ty::New { lo: Some(_), .. }
    )
}

fn range_base(lo: i128, hi: i128) -> IntK {
    if lo >= IntK::I32.min_val() && hi <= IntK::I32.max_val() {
        IntK::I32
    } else if lo >= IntK::I64.min_val() && hi <= IntK::I64.max_val() {
        IntK::I64
    } else {
        IntK::I128
    }
}

fn parse_intk(name: &str) -> Option<IntK> {
    Some(match name {
        "i8" => IntK::I8,
        "i16" => IntK::I16,
        "i32" => IntK::I32,
        "i64" => IntK::I64,
        "i128" => IntK::I128,
        "u8" => IntK::U8,
        "u16" => IntK::U16,
        "u32" => IntK::U32,
        "u64" => IntK::U64,
        "u128" => IntK::U128,
        "usize" => IntK::Usize,
        _ => return None,
    })
}

fn const_int(e: &Expr) -> Option<i128> {
    match &e.kind {
        ExprKind::Literal(Literal::Int(s)) => parse_int(s),
        ExprKind::Unary {
            op: UnaryOp::Neg,
            expr,
        } => const_int(expr).map(|v| -v),
        _ => None,
    }
}

fn parse_int(s: &str) -> Option<i128> {
    let t: String = s.chars().filter(|c| *c != '_').collect();
    if let Some(h) = t.strip_prefix("0x") {
        u128::from_str_radix(h, 16).ok().map(|v| v as i128)
    } else if let Some(b) = t.strip_prefix("0b") {
        u128::from_str_radix(b, 2).ok().map(|v| v as i128)
    } else {
        t.parse::<i128>()
            .ok()
            .or_else(|| t.parse::<u128>().ok().map(|v| v as i128))
    }
}

fn callee_pos(e: &Expr) -> Pos {
    e.pos.clone()
}

fn collect_old(e: &Expr, out: &mut Vec<Expr>) {
    match &e.kind {
        ExprKind::Call { callee, args } => {
            if let ExprKind::Name(parts) = &callee.kind {
                if parts.len() == 1 && parts[0] == "old" && args.len() == 1 {
                    out.push(args[0].value.clone());
                    return;
                }
            }
            collect_old(callee, out);
            for a in args {
                collect_old(&a.value, out);
            }
        }
        ExprKind::Record { fields, .. } => {
            for (_, v) in fields {
                collect_old(v, out);
            }
        }
        ExprKind::Tuple(es) | ExprKind::Array(es) => {
            for x in es {
                collect_old(x, out);
            }
        }
        ExprKind::Unary { expr, .. } => collect_old(expr, out),
        ExprKind::Binary { left, right, .. } => {
            collect_old(left, out);
            collect_old(right, out);
        }
        ExprKind::Field { base, .. } | ExprKind::TupleField { base, .. } => collect_old(base, out),
        ExprKind::Index { base, index } => {
            collect_old(base, out);
            match index {
                Index::Expr(x) => collect_old(x, out),
                Index::Range(a, b) => {
                    collect_old(a, out);
                    collect_old(b, out);
                }
            }
        }
        ExprKind::Try(inner) => collect_old(inner, out),
        ExprKind::Range { start, end } => {
            collect_old(start, out);
            if let Some(end) = end {
                collect_old(end, out);
            }
        }
        _ => {}
    }
}

fn expr_same(a: &Expr, b: &Expr) -> bool {
    match (&a.kind, &b.kind) {
        (ExprKind::Literal(x), ExprKind::Literal(y)) => x == y,
        (ExprKind::SelfKw, ExprKind::SelfKw) => true,
        (ExprKind::Name(x), ExprKind::Name(y)) => x == y,
        (
            ExprKind::Record {
                name: n1,
                fields: f1,
            },
            ExprKind::Record {
                name: n2,
                fields: f2,
            },
        ) => {
            n1 == n2
                && f1.len() == f2.len()
                && f1
                    .iter()
                    .zip(f2.iter())
                    .all(|((a, x), (b, y))| a == b && expr_same(x, y))
        }
        (ExprKind::Tuple(x), ExprKind::Tuple(y)) | (ExprKind::Array(x), ExprKind::Array(y)) => {
            x.len() == y.len() && x.iter().zip(y.iter()).all(|(p, q)| expr_same(p, q))
        }
        (ExprKind::Unary { op: o1, expr: e1 }, ExprKind::Unary { op: o2, expr: e2 }) => {
            o1 == o2 && expr_same(e1, e2)
        }
        (
            ExprKind::Binary {
                op: o1,
                left: l1,
                right: r1,
            },
            ExprKind::Binary {
                op: o2,
                left: l2,
                right: r2,
            },
        ) => o1 == o2 && expr_same(l1, l2) && expr_same(r1, r2),
        (ExprKind::Field { base: b1, name: n1 }, ExprKind::Field { base: b2, name: n2 })
        | (
            ExprKind::TupleField {
                base: b1,
                index: n1,
            },
            ExprKind::TupleField {
                base: b2,
                index: n2,
            },
        ) => n1 == n2 && expr_same(b1, b2),
        (ExprKind::Index { base: b1, index: i1 }, ExprKind::Index { base: b2, index: i2 }) => {
            expr_same(b1, b2)
                && match (i1, i2) {
                    (Index::Expr(x), Index::Expr(y)) => expr_same(x, y),
                    (Index::Range(a, b), Index::Range(c, d)) => expr_same(a, c) && expr_same(b, d),
                    _ => false,
                }
        }
        (ExprKind::Call { callee: c1, args: a1 }, ExprKind::Call { callee: c2, args: a2 }) => {
            expr_same(c1, c2)
                && a1.len() == a2.len()
                && a1
                    .iter()
                    .zip(a2.iter())
                    .all(|(x, y)| x.name == y.name && expr_same(&x.value, &y.value))
        }
        (ExprKind::Try(x), ExprKind::Try(y)) => expr_same(x, y),
        (ExprKind::Range { start: s1, end: e1 }, ExprKind::Range { start: s2, end: e2 }) => {
            expr_same(s1, s2)
                && match (e1, e2) {
                    (None, None) => true,
                    (Some(x), Some(y)) => expr_same(x, y),
                    _ => false,
                }
        }
        _ => false,
    }
}
