//! Several containers in one build (`D10` to `D22`).
//! Every declaration of a library gets the name `Lib.name`, and every
//! reference to it is rewritten to that name before checking.

#![cfg_attr(not(feature = "test-signing"), allow(dead_code))]

use super::*;

/// What the checker knows about the containers of a build.
#[derive(Default)]
pub struct Units {
    /// Canonical names of `private` types.
    closed: BTreeSet<String>,
    /// Canonical names of methods that only an `impl` of the specification file lists.
    exported: BTreeSet<(String, String)>,
    /// The container whose code is being lowered.
    pub here: usize,
    tests: Vec<TestDecl>,
    lib_tests: Vec<TestDecl>,
    on: bool,
}

#[derive(Default, Clone)]
struct Names {
    name: String,
    all: BTreeSet<String>,
    types: BTreeSet<String>,
    traits: BTreeSet<String>,
    consts: BTreeSet<String>,
    variants: BTreeSet<String>,
    public: BTreeSet<String>,
    closed: BTreeSet<String>,
}

fn io_variant(n: &str) -> bool {
    IO_ERRORS.contains(&n) || CRYPTO && CRYPTO_ERRORS.contains(&n)
}

fn names(src: &Source) -> Names {
    let mut n = Names::default();
    for (f, spec) in [(&src.spec, true), (&src.body, false)] {
        let Some(f) = f else { continue };
        n.name = f.name.clone();
        for d in &f.decls {
            let Some((name, _)) = decl_name(d) else {
                continue;
            };
            n.all.insert(name.into());
            if spec {
                n.public.insert(name.into());
            }
            match d {
                Decl::Type(t) => {
                    n.types.insert(name.into());
                    if t.def == TypeDef::Private {
                        n.closed.insert(name.into());
                    }
                    if let TypeDef::Enum(vs) = &t.def {
                        n.variants.extend(vs.iter().map(|v| v.name.clone()));
                    }
                }
                Decl::Trait(_) => {
                    n.traits.insert(name.into());
                }
                Decl::Const(_) => {
                    n.consts.insert(name.into());
                }
                _ => {}
            }
        }
    }
    n
}

pub fn uses_of(src: &Source) -> Vec<(String, String, String, Pos)> {
    let Some(s) = &src.spec else { return vec![] };
    s.clauses
        .iter()
        .zip(&s.clause_pos)
        .filter_map(|(c, p)| match c {
            Clause::Use {
                name,
                minver,
                signer,
            } => Some((name.clone(), minver.clone(), signer.clone(), *p)),
            _ => None,
        })
        .collect()
}

struct W<'a> {
    me: &'a Names,
    root: &'a Names,
    libs: Vec<&'a Names>,
    unit: usize,
    spec: bool,
    scope: Vec<String>,
    params: Vec<String>,
}

impl W<'_> {
    fn pos(&self, p: &mut Pos) {
        *p = unit_pos(*p, self.unit, self.spec);
    }
    fn full(&self, n: &str) -> String {
        if self.unit == 0 {
            n.into()
        } else {
            format!("{}.{n}", self.me.name)
        }
    }
    fn lib(&self, n: &str) -> Option<&Names> {
        self.libs.iter().find(|l| l.name == n).copied()
    }
    fn fresh(&self, n: &str, p: Pos) -> R<()> {
        if self.lib(n).is_some() {
            return err("E0102", format!("{n} is the name of a used library"), p);
        }
        Ok(())
    }
    fn decl(&self, n: &mut String, p: Pos) -> R<()> {
        self.fresh(n, p)?;
        check_name(n, p)?;
        *n = self.full(n);
        Ok(())
    }
    fn local(&mut self, n: &str, p: Pos) -> R<()> {
        self.fresh(n, p)?;
        self.scope.push(n.into());
        Ok(())
    }
    /// The canonical name of `lib.item`.
    fn import(&self, lib: &Names, item: &str, p: Pos) -> R<String> {
        let full = format!("{}.{item}", lib.name);
        if lib.public.contains(item) {
            Ok(full)
        } else if lib.all.contains(item) {
            err("E0101", format!("{full} is private to {}", lib.name), p)
        } else {
            err(
                "E0101",
                format!("{} has no public name {item}", lib.name),
                p,
            )
        }
    }
    fn generics(&mut self, gs: &mut [Generic], p: Pos) -> R<()> {
        for g in gs {
            self.fresh(&g.name, p)?;
            if self.unit > 0 && self.me.types.contains(&g.name) {
                return err(
                    "E0102",
                    format!("type parameter {} is already used", g.name),
                    p,
                );
            }
            self.params.push(g.name.clone());
            if let Some(b) = &mut g.bound {
                let bs: Vec<String> = b
                    .split('+')
                    .map(|x| {
                        if self.me.traits.contains(x) {
                            self.full(x)
                        } else {
                            x.into()
                        }
                    })
                    .collect();
                *b = bs.join("+");
            }
        }
        Ok(())
    }
    fn ty(&mut self, t: &mut Type) -> R<()> {
        self.pos(&mut t.pos);
        let p = t.pos;
        match &mut t.kind {
            TypeKind::Bool => {}
            TypeKind::Ref { inner, .. } => self.ty(inner)?,
            TypeKind::Array { inner, len } => {
                self.ty(inner)?;
                if let Some(l) = len {
                    self.expr(l)?;
                }
            }
            TypeKind::Tuple(ts) => {
                for t in ts {
                    self.ty(t)?;
                }
            }
            TypeKind::Name { parts, args } => {
                for a in args {
                    self.ty(a)?;
                }
                if parts.len() == 2 {
                    if let Some(l) = self.lib(&parts[0]) {
                        let full = self.import(l, &parts[1], p)?;
                        if l.traits.contains(&parts[1]) {
                            return err(
                                "E0101",
                                format!("{full} is a trait of another container"),
                                p,
                            );
                        }
                        *parts = vec![full];
                        return Ok(());
                    }
                }
                if parts.len() == 1 && !self.params.contains(&parts[0]) {
                    let n = &parts[0];
                    if self.me.types.contains(n) {
                        if self.spec && self.unit > 0 && !self.me.public.contains(n) {
                            return err(
                                "E0101",
                                format!("a public declaration mentions the private type {n}"),
                                p,
                            );
                        }
                        parts[0] = self.full(n);
                    } else if self.unit > 0 {
                        // Never reach a name of the container being built.
                        if !is_builtin(n) {
                            return err("E0101", format!("unknown type {n}"), p);
                        }
                    }
                }
            }
        }
        Ok(())
    }
    fn pattern(&mut self, pat: &mut Pattern, p: Pos) -> R<()> {
        match pat {
            Pattern::Wild | Pattern::Literal(_) => {}
            Pattern::Tuple(ps) => {
                for x in ps {
                    self.pattern(x, p)?;
                }
            }
            Pattern::Name { parts, args } => {
                if parts.len() >= 2 {
                    if let Some(l) = self.lib(&parts[0]) {
                        let full = self.import(l, &parts[1], p)?;
                        if parts.len() == 2 {
                            if l.consts.contains(&parts[1]) {
                                return unsupported("constants in patterns", p);
                            }
                            return err("E0101", format!("{full} is not a variant"), p);
                        }
                        parts.splice(0..2, [full]);
                    } else if self.unit > 0 && parts.len() == 2 {
                        if self.me.types.contains(&parts[0]) {
                            parts[0] = self.full(&parts[0]);
                        } else if !is_builtin(&parts[0]) {
                            return err("E0101", format!("unknown variant {}", parts.join(".")), p);
                        }
                    }
                } else if args.is_none() {
                    let n = parts[0].clone();
                    if self.unit > 0 && self.me.consts.contains(&n) {
                        return unsupported("constants in patterns", p);
                    }
                    if !self.me.variants.contains(&n)
                        && !matches!(n.as_str(), "Some" | "None" | "Ok" | "Err")
                    {
                        if self.unit > 0 && io_variant(&n) && self.me.all.contains(&n) {
                            return unsupported("a pattern named like an Io_Error variant and a declaration of the library", p);
                        }
                        if !io_variant(&n) {
                            self.local(&n, p)?;
                        } else {
                            self.fresh(&n, p)?;
                        }
                    }
                }
                for a in args.iter_mut().flatten() {
                    self.pattern(a, p)?;
                }
            }
        }
        Ok(())
    }
    fn expr(&mut self, e: &mut Expr) -> R<()> {
        self.pos(&mut e.pos);
        let p = e.pos;
        match &mut e.kind {
            ExprKind::Literal(_) | ExprKind::SelfKw => {}
            ExprKind::Name(parts) => {
                let n = &parts[0];
                if self.lib(n).is_some() {
                    return err("E0101", format!("{n} is a library; write {n}.name"), p);
                }
                if self.unit > 0 && !self.scope.contains(n) {
                    if self.me.all.contains(n) {
                        parts[0] = self.full(n);
                    } else if self.me.variants.contains(n)
                        || io_variant(n) && self.root.all.contains(n)
                    {
                        parts[0] = format!("{}..{n}", self.me.name);
                    } else if !is_builtin(n) && !io_variant(n) && !self.params.contains(n) {
                        // Keep the name away from the container being built.
                        parts[0] = self.full(n);
                    }
                }
            }
            ExprKind::Record { name, fields } => {
                if let Some((l, t)) = name.split_once('.') {
                    if let Some(l) = self.lib(l) {
                        *name = self.import(l, t, p)?;
                    } else if self.unit > 0 {
                        return err("E0101", format!("unknown type {name}"), p);
                    }
                } else if self.unit > 0 && !is_builtin(name) {
                    *name = self.full(name);
                }
                for (_, x, at) in fields {
                    self.pos(at);
                    self.expr(x)?;
                }
            }
            ExprKind::Tuple(es) | ExprKind::Array(es) => {
                for x in es {
                    self.expr(x)?;
                }
            }
            ExprKind::Unary { expr, .. }
            | ExprKind::Try(expr)
            | ExprKind::TupleField { base: expr, .. } => self.expr(expr)?,
            ExprKind::Binary { left, right, .. } => {
                self.expr(left)?;
                self.expr(right)?;
            }
            ExprKind::Field { base, name } => {
                if let ExprKind::Name(parts) = &base.kind {
                    if let Some(l) = self.lib(&parts[0]) {
                        let full = self.import(l, name, p)?;
                        e.pos = unit_pos(base.pos, self.unit, self.spec);
                        e.kind = ExprKind::Name(vec![full]);
                        return Ok(());
                    }
                }
                self.expr(base)?;
            }
            ExprKind::Index { base, index } => {
                self.expr(base)?;
                match index {
                    Index::Expr(x) => self.expr(x)?,
                    Index::Range(a, b) => {
                        self.expr(a)?;
                        self.expr(b)?;
                    }
                }
            }
            ExprKind::Call { callee, args } => {
                self.expr(callee)?;
                for a in args {
                    self.expr(&mut a.value)?;
                }
            }
            ExprKind::Range { start, end } => {
                self.expr(start)?;
                if let Some(x) = end {
                    self.expr(x)?;
                }
            }
        }
        Ok(())
    }
    fn block(&mut self, b: &mut [Stmt]) -> R<()> {
        let mark = self.scope.len();
        for s in b {
            self.stmt(s)?;
        }
        self.scope.truncate(mark);
        Ok(())
    }
    fn stmt(&mut self, s: &mut Stmt) -> R<()> {
        match s {
            Stmt::Let {
                pos,
                pattern,
                ty,
                value,
                ..
            } => {
                self.pos(pos);
                if let Some(t) = ty {
                    self.ty(t)?;
                }
                self.expr(value)?;
                self.pattern(pattern, *pos)
            }
            Stmt::Return { pos, value } => {
                self.pos(pos);
                value.iter_mut().try_for_each(|v| self.expr(v))
            }
            Stmt::Break { pos } | Stmt::Continue { pos } => {
                self.pos(pos);
                Ok(())
            }
            Stmt::If {
                pos,
                arms,
                otherwise,
            } => {
                self.pos(pos);
                for (c, b) in arms {
                    self.expr(c)?;
                    self.block(b)?;
                }
                otherwise.iter_mut().try_for_each(|b| self.block(b))
            }
            Stmt::Match { pos, value, arms } => {
                self.pos(pos);
                self.expr(value)?;
                for a in arms {
                    self.pos(&mut a.pos);
                    let mark = self.scope.len();
                    self.pattern(&mut a.pattern, a.pos)?;
                    if let Some(g) = &mut a.guard {
                        self.expr(g)?;
                    }
                    self.block(&mut a.body)?;
                    self.scope.truncate(mark);
                }
                Ok(())
            }
            Stmt::Loop { pos, every, body } => {
                self.pos(pos);
                if let Some(e) = every {
                    self.expr(e)?;
                }
                self.block(body)
            }
            Stmt::While { pos, cond, body } => {
                self.pos(pos);
                self.expr(cond)?;
                self.block(body)
            }
            Stmt::For {
                pos,
                pattern,
                range,
                body,
            } => {
                self.pos(pos);
                self.expr(range)?;
                let mark = self.scope.len();
                self.pattern(pattern, *pos)?;
                self.block(body)?;
                self.scope.truncate(mark);
                Ok(())
            }
            Stmt::Select { pos, arms, within } => {
                self.pos(pos);
                for a in arms {
                    self.expr(&mut a.value)?;
                    let mark = self.scope.len();
                    if let Some(x) = &mut a.pattern {
                        self.pattern(x, *pos)?;
                    }
                    self.block(&mut a.body)?;
                    self.scope.truncate(mark);
                }
                self.expr(&mut within.0)?;
                self.block(&mut within.1)
            }
            Stmt::Expr { pos, expr, assign } => {
                self.pos(pos);
                self.expr(expr)?;
                assign.iter_mut().try_for_each(|a| self.expr(&mut a.1))
            }
        }
    }
    fn func(&mut self, f: &mut FnDecl) -> R<()> {
        let outer = self.params.len();
        let s = &mut f.sig;
        self.pos(&mut s.pos);
        self.generics(&mut s.generics, s.pos)?;
        self.scope.clear();
        for p in &mut s.params {
            if let Param::Named { name, ty } = p {
                self.ty(ty)?;
                self.local(name, s.pos)?;
            }
        }
        if let Some(t) = &mut s.ret {
            self.ty(t)?;
        }
        for c in &mut s.contracts {
            self.expr(&mut c.expr)?;
        }
        if let Some(b) = &mut f.body {
            self.block(b)?;
        }
        self.scope.clear();
        self.params.truncate(outer);
        Ok(())
    }
    fn konst(&mut self, c: &mut ConstDecl) -> R<()> {
        self.pos(&mut c.pos);
        self.ty(&mut c.ty)?;
        self.expr(&mut c.value)
    }
    fn file(&mut self, f: &mut File) -> R<()> {
        self.pos(&mut f.pos);
        for p in &mut f.clause_pos {
            self.pos(p);
        }
        for c in &mut f.clauses {
            if let Clause::Requires(r) = c {
                for (_, e) in &mut r.args {
                    self.pos(&mut e.pos);
                }
            }
        }
        for d in &mut f.decls {
            self.params.clear();
            self.scope.clear();
            match d {
                Decl::Type(t) => {
                    self.pos(&mut t.pos);
                    let p = t.pos;
                    if self.unit > 0
                        && self.me.closed.contains(&t.name)
                        && !matches!(
                            t.def,
                            TypeDef::Private | TypeDef::Record { .. } | TypeDef::Enum(_)
                        )
                    {
                        return unsupported(
                            "a private type of a library that is not a record or enum",
                            p,
                        );
                    }
                    self.decl(&mut t.name, p)?;
                    self.generics(&mut t.generics, p)?;
                    match &mut t.def {
                        TypeDef::Private => {}
                        TypeDef::New { base, range } => {
                            self.ty(base)?;
                            if let Some((a, b)) = range {
                                self.expr(a)?;
                                self.expr(b)?;
                            }
                        }
                        TypeDef::Range(a, b) => {
                            self.expr(a)?;
                            self.expr(b)?;
                        }
                        TypeDef::Delta { delta, range } => {
                            self.expr(delta)?;
                            self.expr(&mut range.0)?;
                            self.expr(&mut range.1)?;
                        }
                        TypeDef::Enum(vs) => {
                            for v in vs {
                                self.fresh(&v.name, p)?;
                                if self.unit > 0 && self.me.consts.contains(&v.name) {
                                    return err(
                                        "E0102",
                                        format!("variant {} is declared twice", v.name),
                                        p,
                                    );
                                }
                                for (_, t) in &mut v.fields {
                                    self.ty(t)?;
                                }
                            }
                        }
                        TypeDef::Record {
                            layout,
                            fields,
                            invariants,
                        } => {
                            if let Some(l) = layout {
                                self.ty(l)?;
                            }
                            for x in fields.iter_mut() {
                                self.pos(&mut x.pos);
                                self.ty(&mut x.ty)?;
                            }
                            self.scope = fields.iter().map(|x| x.name.clone()).collect();
                            for e in invariants {
                                self.expr(e)?;
                            }
                        }
                    }
                }
                Decl::Const(c) => {
                    self.konst(c)?;
                    self.decl(&mut c.name, c.pos)?;
                }
                Decl::Fn(f) => {
                    self.func(f)?;
                    let p = f.sig.pos;
                    if self.unit > 0 && f.sig.name == "main" {
                        return err("E0904", "a library has no main", p);
                    }
                    self.decl(&mut f.sig.name, p)?;
                }
                Decl::Trait(t) => {
                    self.pos(&mut t.pos);
                    self.decl(&mut t.name, t.pos)?;
                    self.generics(&mut t.generics, t.pos)?;
                    for f in &mut t.fns {
                        self.func(f)?;
                    }
                }
                Decl::Impl(i) => {
                    self.pos(&mut i.pos);
                    if let TypeKind::Name { parts, .. } = &i.ty.kind {
                        if parts.len() > 1 && self.lib(&parts[0]).is_some() {
                            return err(
                                "E0201",
                                "impl needs a type declared in this container",
                                i.pos,
                            );
                        }
                    }
                    self.generics(&mut i.generics, i.pos)?;
                    self.ty(&mut i.ty)?;
                    if let Some(t) = &mut i.trait_ty {
                        if let TypeKind::Name { parts, .. } = &mut t.kind {
                            if parts.len() == 1 && self.me.traits.contains(&parts[0]) {
                                parts[0] = self.full(&parts[0]);
                            } else if self.unit > 0 && parts[0] != "Copy" {
                                return err(
                                    "E0101",
                                    "unknown trait",
                                    unit_pos(t.pos, self.unit, self.spec),
                                );
                            }
                        }
                        self.pos(&mut t.pos);
                    }
                    for f in &mut i.fns {
                        self.func(f)?;
                    }
                }
                Decl::Protected(o) => {
                    self.fresh(&o.name, o.pos)?;
                    for c in &mut o.fields {
                        self.konst(c)?;
                    }
                    for f in &mut o.fns {
                        self.func(f)?;
                    }
                }
                Decl::Channel(c) => {
                    self.fresh(&c.name, c.pos)?;
                    self.ty(&mut c.ty)?;
                    self.expr(&mut c.capacity)?;
                }
                Decl::Task(t) => {
                    self.fresh(&t.name, t.pos)?;
                    self.block(&mut t.body)?;
                }
                Decl::Bridge(b) => self.pos(&mut b.pos),
                Decl::Test(t) => {
                    self.pos(&mut t.pos);
                    self.block(&mut t.body)?;
                }
            }
        }
        Ok(())
    }
}

/// Checks a container with its libraries. `libs` come after the libraries they use.
pub fn check_units(mut root: Source, mut libs: Vec<(Source, Unit)>) -> Result<Checked, Vec<Error>> {
    let mut cx = new_cx(&root);
    cx.units.on = true;
    let mut all: Vec<Names> = vec![names(&root)];
    all.extend(libs.iter().map(|l| names(&l.0)));
    let mut units = vec![Unit {
        name: cx.prog.name.clone(),
        version: cx.prog.version.clone(),
        file: cx.prog.file.clone(),
        spec_path: root.spec_path.clone(),
        body_path: root.body_path.clone(),
        ..Unit::default()
    }];
    units.extend(libs.iter().map(|l| l.1.clone()));
    let fail = |e: E, path: &str| {
        vec![Error::new(
            e.code,
            e.msg,
            path,
            line_of(e.pos),
            e.pos.column,
        )]
    };
    let mut srcs: Vec<&mut Source> = vec![&mut root];
    srcs.extend(libs.iter_mut().map(|l| &mut l.0));
    for (u, src) in srcs.iter_mut().enumerate() {
        let mut used = Vec::new();
        for (n, _, _, p) in uses_of(src) {
            let Some(i) = all.iter().skip(1).position(|l| l.name == n).map(|i| i + 1) else {
                return Err(fail(
                    E {
                        code: "E0701",
                        msg: format!("library {n} was not given"),
                        pos: p,
                    },
                    &src.spec_path,
                ));
            };
            if is_builtin(&n) || n == all[u].name {
                let msg = format!("{n} cannot be the name of a used library");
                return Err(fail(
                    E {
                        code: "E0102",
                        msg,
                        pos: p,
                    },
                    &src.spec_path,
                ));
            }
            used.push(i);
        }
        let me = &all[u];
        if u > 0 {
            cx.units
                .closed
                .extend(me.closed.iter().map(|n| format!("{}.{n}", me.name)));
        }
        units[u].uses = used.clone();
        let mut w = W {
            me,
            root: &all[0],
            libs: used.iter().map(|&i| &all[i]).collect(),
            unit: u,
            spec: true,
            scope: vec![],
            params: vec![],
        };
        if let Some(f) = &mut src.spec {
            w.file(f).map_err(|e| fail(e, &src.spec_path))?;
            for d in &f.decls {
                if let Decl::Impl(i) = d {
                    if let TypeKind::Name { parts, .. } = &i.ty.kind {
                        for f in &i.fns {
                            cx.units
                                .exported
                                .insert((parts[0].clone(), f.sig.name.clone()));
                        }
                    }
                }
            }
        }
        w.spec = false;
        if let Some(f) = &mut src.body {
            w.file(f).map_err(|e| fail(e, &src.body_path))?;
        }
    }
    cx.prog.shared.border.units = units;
    let fix = |cx: &Cx, mut e: Error| {
        let p = Pos {
            line: e.line,
            column: e.column,
        };
        if unit_of(p) > 0 {
            (e.path, e.line) = cx.prog.place_of(p);
        }
        e
    };
    let mut errs = Vec::new();
    let n = srcs.len();
    for u in (1..n).chain([0]) {
        cx.units.here = u;
        cx.prog.shared.permissions.clear();
        let mut at = srcs[u].body_path.clone();
        if let Err(e) = cx.declare(srcs[u], &mut at) {
            return Err(vec![fix(
                &cx,
                Error::new(e.code, e.msg, at, e.pos.line, e.pos.column),
            )]);
        }
        let mine = std::mem::take(&mut cx.prog.shared.permissions);
        let b = &mut cx.prog.shared.border;
        b.units[u].permissions = mine.clone();
        for &d in &b.units[u].uses {
            for g in &b.units[d].permissions {
                if !mine.contains(g) {
                    // Name the library furthest down that needs it.
                    let mut who = d;
                    while let Some(&x) = b.units[who]
                        .uses
                        .iter()
                        .find(|&&x| b.units[x].permissions.contains(g))
                    {
                        who = x;
                    }
                    let need = match &g.area {
                        Some(a) => format!("{}(area => \"{a}\")", g.id),
                        None => g.id.clone(),
                    };
                    let pos = uses_of(srcs[u])
                        .into_iter()
                        .find(|x| x.0 == b.units[d].name)
                        .map(|x| x.3)
                        .unwrap_or_default();
                    let msg = format!(
                        "library {} needs requires {need}, which {} does not list",
                        b.units[who].name, b.units[u].name
                    );
                    errs.push(Error::new(
                        "E0603",
                        msg,
                        srcs[u].spec_path.clone(),
                        line_of(pos),
                        pos.column,
                    ));
                }
            }
        }
        if !errs.is_empty() {
            return Err(errs);
        }
        cx.prog.shared.permissions = mine;
    }
    let at = root.body_path.clone();
    let r = cx.bodies(&at, &mut errs);
    if let Err(e) = r {
        errs.push(Error::new(e.code, e.msg, at, e.pos.line, e.pos.column));
    }
    if !errs.is_empty() {
        let mut errs: Vec<Error> = errs.into_iter().map(|e| fix(&cx, e)).collect();
        errs.sort_by_key(|e| (e.path.clone(), e.line, e.column));
        return Err(errs);
    }
    cx.record_border();
    Ok(Checked {
        program: cx.prog,
        targets: root.targets,
        dir: root.dir,
        read: root.read,
    })
}

impl Cx {
    pub fn many(&self) -> bool {
        self.units.on
    }
    pub fn keep_tests(&mut self, ts: Vec<&TestDecl>) {
        let to = if self.units.here == 0 {
            &mut self.units.tests
        } else {
            &mut self.units.lib_tests
        };
        to.extend(ts.into_iter().cloned());
    }
    pub fn kept_tests(&mut self) -> (Vec<TestDecl>, Vec<TestDecl>) {
        (
            std::mem::take(&mut self.units.tests),
            std::mem::take(&mut self.units.lib_tests),
        )
    }
    /// The container that declared a canonical name.
    pub fn owner(&self, n: &str) -> usize {
        let Some((l, _)) = n.split_once('.') else {
            return 0;
        };
        self.prog
            .shared
            .border
            .units
            .iter()
            .skip(1)
            .position(|u| u.name == l)
            .map_or(0, |i| i + 1)
    }
    pub fn def_name(&self, d: usize) -> &str {
        match self.gen.of.get(&d) {
            Some((n, _)) => n,
            None => &self.prog.defs[d].name,
        }
    }
    /// The key under which bare variants of this container are found.
    pub fn variant_key(&self, owner: &str, v: &str) -> String {
        match self.owner(owner) {
            0 => v.into(),
            u => format!("{}.{v}", self.prog.shared.border.units[u].name),
        }
    }
    /// The key of a bare variant seen from the current container.
    pub fn bare(&self, v: &str) -> String {
        if let Some((l, v)) = v.split_once("..") {
            return format!("{l}.{v}");
        }
        match self.units.here {
            0 => v.into(),
            u => format!("{}.{v}", self.prog.shared.border.units[u].name),
        }
    }
    pub fn sees(&self, u: usize) -> bool {
        u == self.units.here
            || self.prog.shared.border.units[self.units.here]
                .uses
                .contains(&u)
    }
    pub fn is_closed(&self, n: &str) -> bool {
        self.many()
            && !(CRYPTO && n == "Crypto_Error")
            && self.owner(n) != self.units.here
            && (self.units.closed.contains(n) || !self.sees(self.owner(n)))
    }
    pub fn open_type(&self, n: &str, pos: Pos) -> R<()> {
        if !self.is_closed(n) {
            return Ok(());
        }
        let l = &self.prog.shared.border.units[self.owner(n)].name;
        if self.sees(self.owner(n)) {
            err(
                "E0101",
                format!("the content of {n} is private to {l}"),
                pos,
            )
        } else {
            err(
                "E0101",
                format!("{n} is closed here; add a use clause for {l}"),
                pos,
            )
        }
    }
    pub fn open_def(&self, t: &Ty, pos: Pos) -> R<()> {
        match t {
            Ty::Def(d) if self.many() => self.open_type(self.def_name(*d), pos),
            _ => Ok(()),
        }
    }
    pub fn callable(&self, sig: &Sig, pos: Pos) -> R<()> {
        let u = unit_of(sig.decl.sig.pos);
        if u == self.units.here {
            return Ok(());
        }
        let l = &self.prog.shared.border.units[u].name;
        if !self.sees(u) {
            return err(
                "E0101",
                format!("{} is closed here; add a use clause for {l}", sig.name),
                pos,
            );
        }
        if !self.exported(sig) {
            return err("E0101", format!("{} is private to {l}", sig.name), pos);
        }
        Ok(())
    }
    /// `D16`: a method is public only when an `impl` of the specification file lists it.
    fn exported(&self, sig: &Sig) -> bool {
        if !sig.public {
            return false;
        }
        match &sig.owner {
            Some(t) => self
                .units
                .exported
                .contains(&(t.clone(), sig.decl.sig.name.clone())),
            None => true,
        }
    }
    pub fn io_here(&self, op: IoOp, area: &str, kind: FnKind) -> bool {
        if !self.prog.io_allowed(op, area, kind) {
            return false;
        }
        match op.permission() {
            Some(id) if self.many() => self.prog.shared.border.units[self.units.here]
                .permissions
                .iter()
                .any(|p| p.id == id && p.area.as_deref().unwrap_or("") == area),
            _ => true,
        }
    }
    fn record_border(&mut self) {
        let mut fns = vec![Origin::default(); self.prog.functions.len()];
        for (i, o) in fns.iter_mut().enumerate() {
            let f = &self.prog.functions[i];
            o.unit = unit_of(f.pos);
            if f.kind == FnKind::User {
                o.public = self.exported(self.sig_at(i));
            }
        }
        let defs = (0..self.prog.defs.len())
            .map(|d| {
                let n = self.def_name(d);
                DefOrigin {
                    unit: self.owner(n),
                    closed: self.units.closed.contains(n),
                }
            })
            .collect();
        self.prog.shared.border.fns = fns;
        self.prog.shared.border.defs = defs;
    }
}
