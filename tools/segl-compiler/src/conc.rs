//! Protected objects, tasks and channels (section 7).

use super::*;

#[derive(Default)]
pub struct Conc {
    /// Name to index in `Program::shared::objects`.
    pub objects: BTreeMap<String, usize>,
    /// Name to index in `Program::shared::channels`.
    pub channels: BTreeMap<String, usize>,
    /// The definition of `Channel_Error`, made when first used.
    pub error: Option<usize>,
    /// The definition of `Io_Error`, made when first used.
    pub io_error: Option<usize>,
    pub crypto_error: Option<usize>,
    channel_bytes: u64,
    decls: Vec<ProtectedDecl>,
    tasks: Vec<TaskDecl>,
    /// Calls made from contracts.
    pub in_contract: Vec<(usize, Pos)>,
}

impl Cx {
    pub fn io_error(&mut self, pos: Pos) -> usize {
        if let Some(d) = self.conc.io_error {
            return d;
        }
        let d = self.prog.defs.len();
        self.prog.defs.push(Def {
            name: "Io_Error".into(),
            kind: DefKind::Enum {
                variants: IO_ERRORS.iter().map(|n| (n.to_string(), vec![])).collect(),
            },
            copy: true,
            pos,
        });
        self.conc.io_error = Some(d);
        d
    }

    pub fn crypto_error(&mut self, pos: Pos) -> usize {
        if let Some(d) = self.conc.crypto_error {
            return d;
        }
        let d = self.prog.defs.len();
        self.prog.defs.push(Def {
            name: "Crypto_Error".into(),
            kind: DefKind::Enum {
                variants: CRYPTO_ERRORS
                    .iter()
                    .map(|n| (n.to_string(), vec![]))
                    .collect(),
            },
            copy: true,
            pos,
        });
        self.conc.crypto_error = Some(d);
        d
    }

    /// The type of an argument of a `Crypto` call. A key is held like a secret.
    pub fn shape(&mut self, s: Shape, pos: Pos) -> R<Ty> {
        let r = |t| Ty::Ref(false, Box::new(t));
        Ok(match s {
            Shape::Text => Ty::Str,
            Shape::Count => Ty::Int(IntK::Usize),
            Shape::Bytes => bytes_ty(),
            Shape::BytesRef => r(bytes_ty()),
            Shape::Secret => self.secret_of(Ty::String, pos)?,
            Shape::SecretRef => r(self.secret_of(Ty::String, pos)?),
            Shape::KeyRef(k) => r(self.shape(Shape::Key(k), pos)?),
            Shape::Key(k) => {
                if let Some(d) = (0..self.prog.defs.len())
                    .map(Ty::Def)
                    .find(|d| self.prog.key(d) == Some(k))
                {
                    return Ok(d);
                }
                self.prog.defs.push(Def {
                    name: key_name(k).into(),
                    kind: DefKind::Record {
                        fields: vec![(SECRET.into(), Ty::String)],
                        invariant: None,
                    },
                    copy: false,
                    pos,
                });
                Ty::Def(self.prog.defs.len() - 1)
            }
        })
    }

    /// `A8` to `A12`.
    pub fn add_permission(&mut self, p: &Permission, pos: Pos) -> R<()> {
        let id = p.parts.join(".");
        let storage = match id.as_str() {
            "console.write" | "console.read" => false,
            "crypto.use" if CRYPTO => false,
            "storage.read" | "storage.write" => true,
            _ => return unsupported("permissions", pos),
        };
        if !matches!(self.prog.kind, Kind::Program | Kind::Library) {
            return unsupported("permissions outside a program", pos);
        }
        let area = match (storage, &p.args[..]) {
            (false, []) => None,
            (false, _) => return err("E0604", format!("{id} takes no arguments"), pos),
            (true, [(k, e)]) if k == "area" => match &e.kind {
                ExprKind::Literal(Literal::String(a)) if area_ok(a) => Some(a.clone()),
                _ => {
                    return err(
                        "E0604",
                        "area is a text literal of a to z, 0 to 9 and _, at most 64 characters, starting with a letter",
                        e.pos,
                    )
                }
            },
            (true, _) => {
                return err(
                    "E0604",
                    format!("{id} needs exactly one argument, area => \"name\""),
                    pos,
                )
            }
        };
        let g = Grant { id, area };
        let ps = &mut self.prog.shared.permissions;
        if ps.contains(&g) {
            return err("E0102", "this permission is listed twice", pos);
        }
        ps.push(g);
        if !permissions_ok(ps) {
            return err("E1003", "a program can name at most 16 areas", pos);
        }
        Ok(())
    }

    pub fn channel_error(&mut self, pos: Pos) -> usize {
        if let Some(d) = self.conc.error {
            return d;
        }
        let d = self.prog.defs.len();
        self.prog.defs.push(Def {
            name: "Channel_Error".into(),
            kind: DefKind::Enum {
                variants: CHANNEL_ERRORS
                    .iter()
                    .map(|n| (n.to_string(), vec![]))
                    .collect(),
            },
            copy: true,
            pos,
        });
        self.conc.error = Some(d);
        d
    }

    /// Bytes a value takes in memory.
    fn stored(&self, t: &Ty) -> u64 {
        let sum = |fs: &[Ty]| {
            fs.iter()
                .fold(0u64, |a, f| a.saturating_add(self.stored(f)))
        };
        match t {
            Ty::Vec(_) | Ty::String => 24,
            Ty::Array(x, n) => self.stored(x).saturating_mul(*n),
            _ if self.prog.is_wide(t) => 16,
            _ => {
                if let Some(fs) = self.prog.fields(t) {
                    sum(&fs)
                } else if let Some(vs) = self.prog.variants(t) {
                    8 + vs.iter().map(|v| sum(&v.1)).max().unwrap_or(0)
                } else {
                    8
                }
            }
        }
    }

    pub fn add_channel(&mut self, c: &ChannelDecl) -> R<()> {
        let ty = self.resolve(&c.ty)?;
        no_ref_in(&ty, "a channel", c.ty.pos)?;
        let at = c.capacity.pos;
        let n = match self.const_int(&c.capacity) {
            Err(x) if x.code == "E0101" => return err("E0201", "expected a constant", x.pos),
            r => r?,
        };
        if n < 1 {
            return err("E0202", "capacity must be at least 1", at);
        }
        if n > MAX_CAPACITY as i128 {
            return err("E1003", "capacity is larger than 65536", at);
        }
        self.conc.channel_bytes = self
            .conc
            .channel_bytes
            .saturating_add(self.stored(&ty).max(8).saturating_mul(n as u64));
        if self.conc.channel_bytes > MAX_CHANNEL_BYTES {
            return err("E1003", "channels need more than 16 MiB", at);
        }
        let error = Ty::Def(self.channel_error(c.pos));
        self.conc
            .channels
            .insert(c.name.clone(), self.prog.shared.channels.len());
        self.prog.shared.channels.push(Channel {
            name: c.name.clone(),
            ty,
            capacity: n as u64,
            error,
            pos: c.pos,
        });
        Ok(())
    }

    pub fn add_task(&mut self, t: &TaskDecl) -> R<()> {
        let num = |s: &str| int_lit(s).unwrap_or(i128::MAX);
        let priority = t.priority.as_deref().map_or(1, num);
        if !(1..=31).contains(&priority) {
            return err("E0504", "priority must be from 1 to 31", t.pos);
        }
        let stack = t.stack.as_deref().map_or(8 << 20, num);
        if stack == 0 {
            return err("E0202", "stack must be larger than 0", t.pos);
        }
        let used: i128 = self.prog.shared.tasks.iter().map(|x| x.stack as i128).sum();
        if self.conc.tasks.len() >= MAX_TASKS || used.saturating_add(stack) > MAX_STACKS as i128 {
            return err("E1006", "too many tasks or too much stack for tasks", t.pos);
        }
        self.conc.tasks.push(t.clone());
        self.prog.shared.tasks.push(Task {
            name: t.name.clone(),
            f: 0,
            stack: stack as u64,
            priority: priority as u8,
            pos: t.pos,
        });
        Ok(())
    }

    pub fn task_decl(&self, i: usize) -> TaskDecl {
        self.conc.tasks[i].clone()
    }

    /// The value of `d` in `loop every` when it is a constant.
    pub fn const_duration(&mut self, e: &Expr) -> Option<i128> {
        match self.const_eval(e, Some(&Ty::Int(IntK::Dur))) {
            Ok(Const::Int(v, Ty::Int(IntK::Dur))) => Some(v),
            _ => None,
        }
    }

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
        for i in 0..self.conc.tasks.len() {
            self.prog.shared.tasks[i].f = self.inv_base + self.gen.extra.len();
            self.gen.extra.push(Extra::Task(i));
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
            || CHANNEL_ERRORS.contains(&n)
            || IO_ERRORS.contains(&n)
            || CRYPTO && CRYPTO_ERRORS.contains(&n)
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
                    !(o == "Channel_Error"
                        || o == "Io_Error"
                        || CRYPTO && o == "Crypto_Error"
                        || self.types.contains_key(&o)
                        || self.gen.types.contains_key(&o))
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
        let reach = |bad: fn(&Callee) -> bool| {
            let mut hit = vec![false; fs.len()];
            loop {
                let mut grew = false;
                for (i, cs) in all.iter().enumerate() {
                    if !hit[i]
                        && cs
                            .iter()
                            .any(|(c, _)| bad(c) || c.target().is_some_and(|t| hit[t]))
                    {
                        hit[i] = true;
                        grew = true;
                    }
                }
                if !grew {
                    return hit;
                }
            }
        };
        let hit = reach(Callee::blocks);
        let impure = reach(Callee::impure);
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
            if impure.get(f) == Some(&true) && seen.insert(pos) {
                push(
                    "E0401",
                    "a contract cannot call a function that waits, reads the clock or touches shared data",
                    pos,
                );
            }
        }
        errs
    }
}
