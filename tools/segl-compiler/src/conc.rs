//! Protected objects, tasks and channels (section 7).

use super::*;

#[derive(Default)]
pub struct Conc {
    /// Name to index in `Program::shared::objects`.
    pub objects: BTreeMap<String, usize>,
    decls: Vec<ProtectedDecl>,
    /// Calls made from contracts.
    pub in_contract: Vec<(usize, Pos)>,
}

impl Cx {
    pub fn add_object(&mut self, p: &ProtectedDecl) -> R<()> {
        let mut fields: Vec<(String, Ty)> = Vec::new();
        for f in &p.fields {
            if fields.iter().any(|o| o.0 == f.name) {
                return err(
                    "E0102",
                    format!("field {} is declared twice", f.name),
                    f.pos,
                );
            }
            let t = self.resolve(&f.ty)?;
            no_ref_in(&t, "a protected object", f.ty.pos)?;
            fields.push((f.name.clone(), t));
        }
        let id = self.prog.defs.len();
        self.prog.defs.push(Def {
            name: p.name.clone(),
            kind: DefKind::Record {
                fields,
                invariant: None,
            },
            copy: false,
            pos: p.pos,
        });
        let ty = Ty::Def(id);
        self.layout_check(&ty, &mut vec![], &mut 0, p.pos)?;
        let mut fns = Vec::new();
        for f in &p.fns {
            let pos = f.sig.pos;
            check_name(&f.sig.name, pos)?;
            if !f.sig.generics.is_empty() {
                return unsupported("generics", pos);
            }
            let key = (id, f.sig.name.clone());
            if self.methods.contains_key(&key) {
                return err("E0102", "method is declared twice", pos);
            }
            if !matches!(
                f.sig.params.first(),
                Some(Param::SelfParam { by_ref: true, .. })
            ) {
                return err(
                    "E0201",
                    "a function of a protected object takes &self or &mut self",
                    pos,
                );
            }
            let mut sig = self.signature(f, Some(ty.clone()), true)?;
            if sig.ret.tracks() {
                return err(
                    "E0303",
                    "a function of a protected object cannot return a reference",
                    pos,
                );
            }
            sig.ret_from = None;
            sig.name = format!("{}.{}", p.name, f.sig.name);
            self.methods.insert(key, self.sigs.len());
            fns.push(self.sigs.len());
            self.sigs.push(sig);
        }
        self.conc
            .objects
            .insert(p.name.clone(), self.conc.decls.len());
        self.conc.decls.push(p.clone());
        self.prog.shared.objects.push(Object {
            name: p.name.clone(),
            ty,
            init: 0,
            fns,
            pos: p.pos,
        });
        Ok(())
    }

    pub fn plan_objects(&mut self) {
        for i in 0..self.conc.decls.len() {
            self.prog.shared.objects[i].init = self.inv_base + self.gen.extra.len();
            self.gen.extra.push(Extra::Init(i));
        }
    }

    /// The start values of an object, with scalar constants evaluated.
    pub fn start_values(&mut self, i: usize) -> R<Vec<(Expr, Ty)>> {
        let d = self.conc.decls[i].clone();
        let ts = self
            .prog
            .fields(&self.prog.shared.objects[i].ty)
            .unwrap_or_default();
        let mut out = Vec::new();
        for (f, t) in d.fields.into_iter().zip(ts) {
            let e = self.constant(f.value, Some(&t))?;
            out.push((e, t));
        }
        Ok(out)
    }

    fn is_ctor(&self, n: &str) -> bool {
        matches!(n, "Some" | "None" | "Ok" | "Err")
            || self.variants.contains_key(n)
            || self.gen.variants.contains_key(n)
    }

    fn constant(&mut self, mut e: Expr, want: Option<&Ty>) -> R<Expr> {
        let no = |pos| err("E0201", "expected a constant", pos);
        let scalar = want
            .filter(|t| self.prog.int_kind(t).is_some() || matches!(t, Ty::Bool | Ty::Float(_)));
        if let Some(t) = scalar {
            let r = self
                .const_eval(&e, Some(t))
                .and_then(|v| self.const_fit(v, t, e.pos));
            match r {
                Err(x) if x.code == "E0101" => return no(x.pos),
                r => r?,
            };
        }
        let owner = |x: &Expr| match &x.kind {
            ExprKind::Name(p) => Some(p[0].clone()),
            _ => None,
        };
        let parts = |s: &mut Self, es: &mut Vec<Expr>, ts: Vec<Ty>| -> R<()> {
            for (i, x) in es.drain(..).enumerate().collect::<Vec<_>>() {
                es.push(s.constant(x, ts.get(i))?);
            }
            Ok(())
        };
        match &mut e.kind {
            ExprKind::Literal(_) => {}
            ExprKind::Unary { .. } | ExprKind::Binary { .. } => {
                if scalar.is_none() {
                    match self.const_eval(&e, None) {
                        Err(x) if x.code == "E0101" => return no(x.pos),
                        r => r?,
                    };
                }
            }
            ExprKind::Name(p) => {
                if !self.is_const(&p[0]) && !self.is_ctor(&p[0]) {
                    return no(e.pos);
                }
            }
            ExprKind::Field { base, .. } => {
                if owner(base).is_none_or(|o| {
                    !(self.types.contains_key(&o) || self.gen.types.contains_key(&o))
                }) {
                    return no(e.pos);
                }
            }
            ExprKind::Tuple(es) => {
                let ts = match want {
                    Some(Ty::Tuple(ts)) => ts.clone(),
                    _ => vec![],
                };
                parts(self, es, ts)?;
            }
            ExprKind::Array(es) => {
                let ts = match want {
                    Some(Ty::Array(t, _)) => vec![(**t).clone(); es.len()],
                    _ => vec![],
                };
                parts(self, es, ts)?;
            }
            ExprKind::Record { name, fields } => {
                let known = match self.types.get(name).map(|d| &self.prog.defs[*d].kind) {
                    Some(DefKind::Record { fields, .. }) => fields.clone(),
                    _ => vec![],
                };
                for (n, x, _) in fields.iter_mut() {
                    let t = known.iter().find(|k| k.0 == *n).map(|k| &k.1);
                    *x = self.constant(x.clone(), t)?;
                }
            }
            ExprKind::Call { callee, args } => {
                let mut ts = vec![];
                match &callee.kind {
                    ExprKind::Name(p) if self.is_ctor(&p[0]) => match (p[0].as_str(), want) {
                        ("Some", Some(Ty::Option(t)))
                        | ("Ok", Some(Ty::Result(t, _)))
                        | ("Err", Some(Ty::Result(_, t))) => ts.push((**t).clone()),
                        (n, Some(w)) => {
                            if let Some((_, f)) = self
                                .prog
                                .variants(w)
                                .unwrap_or_default()
                                .into_iter()
                                .find(|v| v.0 == n)
                            {
                                ts = f;
                            }
                        }
                        _ => {}
                    },
                    ExprKind::Field { base, name } => match owner(base).as_deref() {
                        Some("Vec" | "String") if name == "new" => {}
                        Some(o) if self.types.contains_key(o) || self.gen.types.contains_key(o) => {
                            let vs = match self.types.get(o) {
                                Some(d) => self.prog.variants(&Ty::Def(*d)).unwrap_or_default(),
                                None => {
                                    want.and_then(|w| self.prog.variants(w)).unwrap_or_default()
                                }
                            };
                            match vs.into_iter().find(|v| v.0 == *name) {
                                Some(v) => ts = v.1,
                                None if self
                                    .gen
                                    .variants
                                    .get(name)
                                    .is_some_and(|v| v.iter().any(|x| x.0 == o)) => {}
                                None => return no(e.pos),
                            }
                        }
                        _ => return no(e.pos),
                    },
                    _ => return no(e.pos),
                }
                for (i, a) in args.iter_mut().enumerate() {
                    a.value = self.constant(a.value.clone(), ts.get(i))?;
                }
            }
            _ => return no(e.pos),
        }
        Ok(e)
    }

    /// `P3` and `C3` along every chain of calls.
    pub fn check_effects(&self) -> Vec<E> {
        let mut errs = Vec::new();
        if self.prog.shared.objects.is_empty() {
            return errs;
        }
        let fs = &self.prog.functions;
        let calls = |f: &Function| -> Vec<(Callee, Pos)> {
            f.blocks
                .iter()
                .flat_map(|b| &b.insts)
                .filter_map(|i| match &i.kind {
                    InstKind::Call { callee, .. } => Some((callee.clone(), i.pos)),
                    _ => None,
                })
                .collect()
        };
        let all: Vec<_> = fs.iter().map(calls).collect();
        let mut hit = vec![false; fs.len()];
        loop {
            let mut grew = false;
            for (i, cs) in all.iter().enumerate() {
                if !hit[i]
                    && cs
                        .iter()
                        .any(|(c, _)| c.blocks() || c.target().is_some_and(|t| hit[t]))
                {
                    hit[i] = true;
                    grew = true;
                }
            }
            if !grew {
                break;
            }
        }
        let mut push = |code, msg: &str, pos| {
            errs.push(E {
                code,
                msg: msg.into(),
                pos,
            })
        };
        for o in &self.prog.shared.objects {
            for &f in &o.fns {
                if let Some((_, pos)) = all[f]
                    .iter()
                    .find(|(c, _)| c.blocks() || c.target().is_some_and(|t| hit[t]))
                {
                    push(
                        "E0503",
                        "code in a protected object cannot wait or call a protected object",
                        *pos,
                    );
                }
            }
        }
        let mut seen = BTreeSet::new();
        for &(f, pos) in &self.conc.in_contract {
            if hit.get(f) == Some(&true) && seen.insert(pos) {
                push(
                    "E0401",
                    "a contract cannot call a function that waits or touches a protected object",
                    pos,
                );
            }
        }
        errs
    }
}
