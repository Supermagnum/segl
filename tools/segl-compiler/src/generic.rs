//! Generic functions and types (`T34` to `T37`). Each use with new type
//! arguments becomes its own copy.

use super::*;

pub const MAX_COPIES: usize = 1000;
pub const MAX_DEPTH: usize = 32;
/// Parts of one copied type, counting each use of a nested type.
const MAX_PARTS: u64 = 10_000;

pub type Env = BTreeMap<String, Ty>;

/// Work that is found while bodies are lowered.
#[derive(Clone)]
pub enum Extra {
    Inv(Ty),
    Copy(usize),
    Init(usize),
    Task(usize),
}

/// A generic `impl` block (`T38`).
#[derive(Clone)]
struct GImpl {
    decl: ImplDecl,
    target: String,
    tr: Option<String>,
    public: Vec<bool>,
}

pub type Later = (Vec<Generic>, Vec<Ty>, Pos);

#[derive(Default)]
pub struct Gen {
    pub types: BTreeMap<String, TypeDecl>,
    pub fns: BTreeMap<String, (FnDecl, bool)>,
    /// Variant name to the generic enums that declare it.
    pub variants: BTreeMap<String, Vec<(String, usize)>>,
    pub traits: BTreeMap<String, TraitDecl>,
    pub impls: BTreeSet<(usize, String)>,
    /// Type parameters of the body being lowered.
    pub env: Env,
    pub depth: usize,
    /// Generic name and arguments of each copied type.
    pub of: BTreeMap<usize, (String, Vec<Ty>)>,
    copies: Vec<(String, Vec<Ty>, usize)>,
    fn_copies: Vec<(String, Vec<Ty>, usize)>,
    pub extra: Vec<Extra>,
    /// Environment and depth of each copied function, by index into `sigs`.
    pub sig_env: BTreeMap<usize, (Env, usize)>,
    /// Stand-ins for type parameters while a generic body is checked alone.
    opaque: BTreeMap<usize, Vec<String>>,
    checking: bool,
    count: usize,
    parts: BTreeMap<usize, u64>,
    /// Bounds that were met before the impls were read.
    pub later: Option<Vec<Later>>,
    /// Function index to index into `sigs`, for copies.
    pub at: BTreeMap<usize, usize>,
    gimpls: Vec<GImpl>,
    pub def_paths: BTreeMap<usize, String>,
}

pub fn bounds(g: &Generic) -> Vec<String> {
    g.bound
        .as_deref()
        .map(|b| b.split('+').map(String::from).collect())
        .unwrap_or_default()
}

fn mentions(t: &Type, env: &Env, gs: &[Generic]) -> bool {
    match &t.kind {
        TypeKind::Bool => false,
        TypeKind::Ref { inner, .. } | TypeKind::Array { inner, .. } => mentions(inner, env, gs),
        TypeKind::Tuple(ts) => ts.iter().any(|t| mentions(t, env, gs)),
        TypeKind::Name { parts, args } => {
            gs.iter()
                .any(|g| g.name == parts[0] && !env.contains_key(&g.name))
                || args.iter().any(|t| mentions(t, env, gs))
        }
    }
}

impl Cx {
    pub fn check_generics(&self, gs: &[Generic], pos: Pos) -> R<()> {
        let mut seen = BTreeSet::new();
        for g in gs {
            check_name(&g.name, pos)?;
            if !seen.insert(&g.name)
                || self.types.contains_key(&g.name)
                || self.gen.types.contains_key(&g.name)
            {
                return err(
                    "E0102",
                    format!("type parameter {} is already used", g.name),
                    pos,
                );
            }
            for b in bounds(g) {
                if b != "Copy" && !self.gen.traits.contains_key(&b) {
                    return err("E0101", format!("unknown trait {b}"), pos);
                }
            }
        }
        Ok(())
    }

    fn spend(&mut self, pos: Pos) -> R<()> {
        self.gen.count += 1;
        if self.gen.count > MAX_COPIES {
            return err(
                "E1005",
                format!("generics need more than {MAX_COPIES} copies"),
                pos,
            );
        }
        if self.gen.depth >= MAX_DEPTH {
            return err(
                "E1005",
                format!("copies of generics are nested more than {MAX_DEPTH} deep"),
                pos,
            );
        }
        Ok(())
    }

    pub fn sig_at(&self, i: usize) -> &Sig {
        &self.sigs[*self.gen.at.get(&i).unwrap_or(&i)]
    }

    pub fn bind_later(&mut self) -> R<()> {
        for (gs, args, pos) in self.gen.later.take().unwrap_or_default() {
            self.bind(&gs, &args, pos)?;
        }
        Ok(())
    }

    fn bind(&mut self, gs: &[Generic], args: &[Ty], pos: Pos) -> R<Env> {
        if let Some(l) = &mut self.gen.later {
            l.push((gs.to_vec(), args.to_vec(), pos));
            for a in args {
                if a.tracks() {
                    return err("E0201", "a type argument cannot be a reference or str", pos);
                }
            }
            return Ok(gs
                .iter()
                .map(|g| g.name.clone())
                .zip(args.iter().cloned())
                .collect());
        }
        let mut env = Env::new();
        for (g, a) in gs.iter().zip(args) {
            if a.tracks() {
                return err("E0201", "a type argument cannot be a reference or str", pos);
            }
            if a.has_unknown() {
                return err("E0201", "the element type of this Vec is unknown", pos);
            }
            for b in bounds(g) {
                if !self.meets(a, &b, 0) {
                    return err(
                        "E0201",
                        format!("{} does not implement {b}", self.prog.ty_name(a)),
                        pos,
                    );
                }
            }
            env.insert(g.name.clone(), a.clone());
        }
        Ok(env)
    }

    fn meets(&self, a: &Ty, b: &str, depth: usize) -> bool {
        match a {
            Ty::Def(d) if self.gen.opaque.contains_key(d) => {
                self.gen.opaque[d].iter().any(|x| x == b)
            }
            _ if b == "Copy" => self.prog.is_copy(a),
            Ty::Def(d) => {
                if let Some((n, args)) = self.gen.of.get(d) {
                    depth < 256
                        && self.gen.gimpls.iter().any(|g| {
                            g.target == *n
                                && g.tr.as_deref() == Some(b)
                                && self.applies(g, args, depth + 1)
                        })
                } else {
                    self.gen.impls.contains(&(*d, b.to_string()))
                }
            }
            _ => false,
        }
    }

    fn applies(&self, g: &GImpl, args: &[Ty], depth: usize) -> bool {
        g.decl
            .generics
            .iter()
            .zip(args)
            .all(|(p, a)| bounds(p).iter().all(|b| self.meets(a, b, depth)))
    }

    pub fn add_impl(&mut self, i: &ImplDecl, tr: Option<String>, public: Vec<bool>) -> R<()> {
        self.check_generics(&i.generics, i.pos)?;
        let shape_err = || {
            err("E0201", "a generic impl needs a generic type whose arguments are the impl's type parameters in order", i.pos)
        };
        let TypeKind::Name { parts, args } = &i.ty.kind else {
            return shape_err();
        };
        let target = parts.join(".");
        let Some(t) = self.gen.types.get(&target).cloned() else {
            if self.types.contains_key(&target) || is_builtin(&target) {
                return shape_err();
            }
            return err("E0101", format!("unknown type {target}"), i.ty.pos);
        };
        if args.len() != i.generics.len()
            || args.len() != t.generics.len()
            || args
                .iter()
                .zip(&i.generics)
                .any(|(a, g)| simple(a) != Some(g.name.as_str()))
        {
            return shape_err();
        }
        for (g, o) in i.generics.iter().zip(&t.generics) {
            let have = bounds(g);
            if let Some(b) = bounds(o).into_iter().find(|b| !have.contains(b)) {
                return err(
                    "E0201",
                    format!("{} needs the bound {b} of {target}", g.name),
                    i.pos,
                );
            }
        }
        if let Some(tn) = &tr {
            if tn == "Copy" {
                return unsupported("impl Copy for a generic type", i.pos);
            }
            if self
                .gen
                .gimpls
                .iter()
                .any(|g| g.target == target && g.tr == tr)
            {
                return err("E0102", "trait is implemented twice", i.pos);
            }
            let td = &self.gen.traits[tn];
            for tf in &td.fns {
                let Some(f) = i.fns.iter().find(|f| f.sig.name == tf.sig.name) else {
                    return err(
                        "E0402",
                        format!("method {} of {tn} is missing", tf.sig.name),
                        i.pos,
                    );
                };
                if !same_shape(&tf.sig, &f.sig) {
                    return err(
                        "E0402",
                        format!("method does not match trait {tn}"),
                        f.sig.pos,
                    );
                }
            }
            for f in &i.fns {
                if !td.fns.iter().any(|tf| tf.sig.name == f.sig.name) {
                    return err(
                        "E0402",
                        format!("method is not part of trait {tn}"),
                        f.sig.pos,
                    );
                }
            }
        }
        let mut seen: BTreeSet<String> = self
            .gen
            .gimpls
            .iter()
            .filter(|g| g.target == target)
            .flat_map(|g| g.decl.fns.iter().map(|f| f.sig.name.clone()))
            .collect();
        for f in &i.fns {
            let n = &f.sig.name;
            if !f.sig.generics.is_empty() {
                return unsupported("methods with their own type parameters", f.sig.pos);
            }
            check_name(n, f.sig.pos)?;
            if matches!(n.as_str(), "from" | "try_from") {
                return err("E0102", "from and try_from are built-in names", f.sig.pos);
            }
            let variant = matches!(&t.def, TypeDef::Enum(vs) if vs.iter().any(|v| v.name == *n));
            if variant || !seen.insert(n.clone()) {
                return err("E0102", "method is declared twice", f.sig.pos);
            }
        }
        self.gen.gimpls.push(GImpl {
            decl: i.clone(),
            target,
            tr,
            public,
        });
        Ok(())
    }

    fn find_method(&self, n: &str, m: &str) -> Option<(GImpl, usize)> {
        self.gen
            .gimpls
            .iter()
            .filter(|g| g.target == n)
            .find_map(|g| {
                g.decl
                    .fns
                    .iter()
                    .position(|f| f.sig.name == m)
                    .map(|k| (g.clone(), k))
            })
    }

    /// The type parameters and signature of a method of a generic type.
    pub fn method_decl(&self, n: &str, m: &str) -> Option<(Vec<Generic>, Signature)> {
        self.find_method(n, m)
            .map(|(g, k)| (g.decl.generics.clone(), g.decl.fns[k].sig.clone()))
    }

    /// Finds a method, making the copy for a generic type when needed.
    pub fn method(&mut self, d: usize, m: &str, pos: Pos) -> R<Option<usize>> {
        let key = (d, m.to_string());
        if let Some(&i) = self.methods.get(&key) {
            return Ok(Some(i));
        }
        let Some((n, args)) = self.gen.of.get(&d).cloned() else {
            return Ok(None);
        };
        let Some((g, k)) = self.find_method(&n, m) else {
            return Ok(None);
        };
        let env = self.bind(&g.decl.generics, &args, pos)?;
        self.spend(pos)?;
        let saved = std::mem::replace(&mut self.gen.env, env.clone());
        let sig = self.signature(&g.decl.fns[k], Some(Ty::Def(d)), g.public[k]);
        self.gen.env = saved;
        let mut sig = sig?;
        sig.name = format!("{}.{m}", self.prog.defs[d].name);
        sig.owner = Some(n);
        let i = self.sigs.len();
        self.sigs.push(sig);
        self.gen.sig_env.insert(i, (env, self.gen.depth + 1));
        let at = self.inv_base + self.gen.extra.len();
        self.gen.extra.push(Extra::Copy(i));
        self.gen.at.insert(at, i);
        self.methods.insert(key, at);
        Ok(Some(at))
    }

    fn copy_name(&self, n: &str, args: &[Ty]) -> String {
        let a: Vec<String> = args.iter().map(|t| self.prog.ty_name(t)).collect();
        format!("{n}<{}>", a.join(", "))
    }

    pub fn type_copy(&mut self, n: &str, args: Vec<Ty>, pos: Pos) -> R<usize> {
        let t = self.gen.types[n].clone();
        if args.len() != t.generics.len() {
            return err(
                "E0201",
                format!("{n} takes {} type arguments", t.generics.len()),
                pos,
            );
        }
        if let Some(c) = self.gen.copies.iter().find(|c| c.0 == n && c.1 == args) {
            if self.resolving.contains(&c.2) {
                return err("E0201", "type contains itself", pos);
            }
            return Ok(c.2);
        }
        let env = self.bind(&t.generics, &args, pos)?;
        self.spend(pos)?;
        let id = self.prog.defs.len();
        self.prog.defs.push(Def {
            name: self.copy_name(n, &args),
            kind: DefKind::Record {
                fields: vec![],
                invariant: None,
            },
            copy: false,
            pos: t.pos,
        });
        self.gen.copies.push((n.into(), args.clone(), id));
        self.gen.of.insert(id, (n.into(), args));
        self.pending.insert(id, t);
        let saved = std::mem::replace(&mut self.gen.env, env);
        self.gen.depth += 1;
        let r = self.resolve_def(id);
        self.gen.depth -= 1;
        self.gen.env = saved;
        if r.is_err() {
            self.resolving.remove(&id);
            self.pending.remove(&id);
        }
        r?;
        let n = self.expanded(&Ty::Def(id));
        if n > MAX_PARTS {
            return err(
                "E1005",
                format!("a copy of this generic type has more than {MAX_PARTS} parts"),
                pos,
            );
        }
        self.gen.parts.insert(id, n);
        if self.resolving.is_empty() {
            self.layout_check(&Ty::Def(id), &mut vec![], &mut 0, pos)?;
        }
        Ok(id)
    }

    fn expanded(&self, t: &Ty) -> u64 {
        let mut n = 1u64;
        match t {
            Ty::Def(d) => {
                if let Some(k) = self.gen.parts.get(d) {
                    return *k;
                }
                if !self.gen.of.contains_key(d) {
                    return 1;
                }
                let mut fs = self.prog.fields(t).unwrap_or_default();
                for v in self.prog.variants(t).unwrap_or_default() {
                    fs.extend(v.1);
                }
                for f in &fs {
                    n = n.saturating_add(self.expanded(f));
                }
            }
            Ty::Vec(e) => n = n.saturating_add(self.expanded(e)),
            _ => {
                for p in t.parts() {
                    n = n.saturating_add(self.expanded(p));
                }
            }
        }
        n
    }

    pub fn fn_copy(&mut self, n: &str, args: Vec<Ty>, pos: Pos) -> R<usize> {
        if let Some(c) = self.gen.fn_copies.iter().find(|c| c.0 == n && c.1 == args) {
            return Ok(c.2);
        }
        let (f, public) = self.gen.fns[n].clone();
        let env = self.bind(&f.sig.generics, &args, pos)?;
        self.spend(pos)?;
        let saved = std::mem::replace(&mut self.gen.env, env.clone());
        let sig = self.signature(&f, None, public);
        self.gen.env = saved;
        let mut sig = sig?;
        sig.name = self.copy_name(n, &args);
        let i = self.sigs.len();
        self.sigs.push(sig);
        self.gen.sig_env.insert(i, (env, self.gen.depth + 1));
        let at = self.inv_base + self.gen.extra.len();
        self.gen.extra.push(Extra::Copy(i));
        self.gen.at.insert(at, i);
        self.gen.fn_copies.push((n.into(), args, at));
        Ok(at)
    }

    pub fn open_params(&self, t: &Type, env: &Env, gs: &[Generic]) -> bool {
        mentions(t, env, gs)
    }

    /// Resolves a written type of a generic declaration.
    pub fn resolve_in(&mut self, t: &Type, env: &Env) -> R<Ty> {
        let saved = std::mem::replace(&mut self.gen.env, env.clone());
        let r = self.resolve(t);
        self.gen.env = saved;
        r
    }

    /// Learns type arguments by matching a written type with a known one.
    pub fn unify(&self, t: &Type, a: &Ty, gs: &[Generic], env: &mut Env) {
        match (&t.kind, a) {
            (TypeKind::Name { parts, args }, _)
                if args.is_empty() && gs.iter().any(|g| g.name == parts[0]) =>
            {
                env.entry(parts[0].clone()).or_insert_with(|| a.clone());
            }
            (TypeKind::Ref { inner, .. }, Ty::Ref(_, x)) => {
                if let (
                    TypeKind::Array {
                        inner: el,
                        len: None,
                    },
                    Ty::Array(e, _),
                ) = (&inner.kind, &**x)
                {
                    self.unify(el, e, gs, env);
                } else {
                    self.unify(inner, x, gs, env);
                }
            }
            (TypeKind::Ref { inner, .. }, Ty::Slice(x) | Ty::SliceMut(x)) => {
                if let TypeKind::Array {
                    inner: el,
                    len: None,
                } = &inner.kind
                {
                    self.unify(el, x, gs, env);
                }
            }
            (TypeKind::Array { inner, .. }, Ty::Array(x, _)) => self.unify(inner, x, gs, env),
            (TypeKind::Tuple(ts), Ty::Tuple(xs)) => {
                for (t, x) in ts.iter().zip(xs) {
                    self.unify(t, x, gs, env);
                }
            }
            (TypeKind::Name { parts, args }, _) if !args.is_empty() => {
                let xs: Vec<Ty> = match (parts[0].as_str(), a) {
                    ("Option", Ty::Option(x)) | ("Vec", Ty::Vec(x)) => vec![(**x).clone()],
                    ("Secret", _) => {
                        match self.prog.secret(a).filter(|_| self.prog.key(a).is_none()) {
                            Some(x) => vec![x.clone()],
                            None => return,
                        }
                    }
                    ("Result", Ty::Result(x, y)) => vec![(**x).clone(), (**y).clone()],
                    (n, Ty::Def(d)) => match self.gen.of.get(d) {
                        Some((m, xs)) if m == n => xs.clone(),
                        _ => return,
                    },
                    _ => return,
                };
                for (t, x) in args.iter().zip(&xs) {
                    self.unify(t, x, gs, env);
                }
            }
            _ => {}
        }
    }

    pub fn solved(&self, n: &str, gs: &[Generic], env: &Env, pos: Pos) -> R<Vec<Ty>> {
        gs.iter()
            .map(|g| match env.get(&g.name) {
                Some(t) => Ok(t.clone()),
                None => err(
                    "E0201",
                    format!("cannot infer type parameter {} of {n}", g.name),
                    pos,
                ),
            })
            .collect()
    }

    fn stand_ins(&mut self, gs: &[Generic], pos: Pos) -> R<Vec<Ty>> {
        let mut out = Vec::new();
        for g in gs {
            let bs = bounds(g);
            let id = self.prog.defs.len();
            let copy = bs.iter().any(|b| b == "Copy");
            self.prog.defs.push(Def {
                name: g.name.clone(),
                kind: DefKind::Record {
                    fields: vec![("<hidden>".into(), if copy { Ty::Unit } else { Ty::String })],
                    invariant: None,
                },
                copy,
                pos,
            });
            self.gen.opaque.insert(id, bs.clone());
            for b in bs.iter().filter(|b| *b != "Copy") {
                for f in self.gen.traits[b].fns.clone() {
                    let key = (id, f.sig.name.clone());
                    if self.methods.contains_key(&key) {
                        return err(
                            "E0102",
                            format!("method {} is in two bounds", f.sig.name),
                            pos,
                        );
                    }
                    let mut sig = self.signature(&f, Some(Ty::Def(id)), false)?;
                    sig.name = format!("{}.{}", g.name, f.sig.name);
                    let i = self.sigs.len();
                    self.sigs.push(sig);
                    let at = self.inv_base + self.gen.extra.len();
                    self.gen.extra.push(Extra::Copy(i));
                    self.gen.at.insert(at, i);
                    self.methods.insert(key, at);
                }
            }
            out.push(Ty::Def(id));
        }
        Ok(out)
    }

    pub fn is_opaque(&self, d: usize) -> bool {
        self.gen.opaque.contains_key(&d)
    }

    pub fn lower_extra(&mut self, from: usize) -> Vec<R<Function>> {
        let mut out = Vec::new();
        let mut k = from;
        while k < self.gen.extra.len() {
            let r = match self.gen.extra[k].clone() {
                Extra::Inv(t) => lower::invariant(self, &t),
                Extra::Init(i) => lower::init(self, i),
                Extra::Task(i) => {
                    let t = self.task_decl(i);
                    lower::task(self, &t)
                }
                Extra::Copy(i) => {
                    if self.gen.checking {
                        // In the separate check only stand-in bodies are lowered.
                        Ok(lower::stub(&self.sigs[i]))
                    } else {
                        let (env, depth) = self.gen.sig_env.get(&i).cloned().unwrap_or_default();
                        self.gen.env = env;
                        self.gen.depth = depth;
                        let r = lower::function(self, i);
                        self.gen.env.clear();
                        self.gen.depth = 0;
                        r
                    }
                }
            };
            out.push(r);
            k += 1;
        }
        out
    }

    /// Checks each generic declaration alone, whether it is used or not (`T36`).
    pub fn check_alone(&mut self) -> Vec<E> {
        let mut errs = Vec::new();
        let keep = self.prog.clone();
        let base = self.gen.extra.len();
        self.gen.checking = true;
        self.gen.count = 0;
        self.gen.depth = 0;
        let types: Vec<TypeDecl> = self.gen.types.values().cloned().collect();
        for t in types {
            let r = self
                .stand_ins(&t.generics, t.pos)
                .and_then(|a| self.type_copy(&t.name, a, t.pos));
            if let Err(e) = r {
                errs.push(e);
            }
        }
        let fns: Vec<(FnDecl, bool)> = self.gen.fns.values().cloned().collect();
        let mut bodies = Vec::new();
        for (f, public) in fns {
            let pos = f.sig.pos;
            let r = (|| {
                let a = self.stand_ins(&f.sig.generics, pos)?;
                let env = self.bind(&f.sig.generics, &a, pos)?;
                self.gen.env = env;
                let sig = self.signature(&f, None, public)?;
                let i = self.sigs.len();
                self.sigs.push(sig);
                let at = self.gen.extra.len();
                self.gen.extra.push(Extra::Copy(i));
                let r = lower::function(self, i)?;
                bodies.push((at, r));
                Ok(())
            })();
            self.gen.env.clear();
            if let Err(e) = r {
                errs.push(e);
            }
        }
        for g in self.gen.gimpls.clone() {
            let r = (|| {
                let a = self.stand_ins(&g.decl.generics, g.decl.pos)?;
                let d = self.type_copy(&g.target, a, g.decl.pos)?;
                for f in &g.decl.fns {
                    let at = self.method(d, &f.sig.name, f.sig.pos)?.unwrap_or(0);
                    let i = self.gen.at[&at];
                    self.gen.env = self.gen.sig_env[&i].0.clone();
                    let r = lower::function(self, i)?;
                    bodies.push((at - self.inv_base, r));
                }
                Ok(())
            })();
            self.gen.env.clear();
            if let Err(e) = r {
                errs.push(e);
            }
        }
        if errs.is_empty() {
            let mut extra: Vec<Function> = Vec::new();
            for r in self.lower_extra(base) {
                match r {
                    Ok(f) => extra.push(f),
                    Err(e) => errs.push(e),
                }
            }
            if errs.is_empty() {
                let mut only = Vec::new();
                for (at, f) in bodies {
                    extra[at - base] = f;
                    only.push(self.inv_base + at);
                }
                self.prog.functions.extend(extra);
                errs.extend(self.check_effects());
                for i in only {
                    if let Err((code, msg, pos)) = crate::own::check_one(&self.prog, i) {
                        errs.push(E { code, msg, pos });
                    }
                }
            }
        }
        self.prog = keep;
        errs
    }
}
