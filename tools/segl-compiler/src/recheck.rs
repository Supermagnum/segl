//! A second check on finished SIR. It shares no analysis with the ownership
//! checker or the first SIR check. A failure is a defect in the compiler.

use std::collections::{BTreeMap, BTreeSet, VecDeque};

use crate::error::Error;
use crate::sir::*;
use crate::sircheck::INTERNAL;

const LEAK: &str = "an owned value was not dropped or moved";
const USED: &str = "a value is used after it was moved or dropped, or before it was set";
const STALE: &str = "a reference is used after its value ended";
const COPY: &str = "an owned value is copied";
const ORDER: &str = "an operation has no check before it";
const BAD: &str = "malformed SIR";
const LEAKS: &str = "a secret is exposed or misused";

/// The content type of a secret. Found here without the helpers of the first check.
fn inner<'a>(prog: &'a Program, t: &Ty) -> Option<&'a Ty> {
    let Ty::Def(d) = t else { return None };
    let Def { name, kind, .. } = prog.defs.get(*d)?;
    let DefKind::Record { fields, .. } = kind else {
        return None;
    };
    let f = fields.first()?;
    ((name.starts_with("Secret<") || name == "Seal_Key" || name == "Password_Key") && f.0 == SECRET)
        .then_some(&f.1)
}

/// The name of a key type (`T53`).
fn key<'a>(prog: &'a Program, t: &Ty) -> Option<&'a str> {
    inner(prog, t)?;
    let Ty::Def(d) = t else { return None };
    let n = prog.defs.get(*d)?.name.as_str();
    matches!(n, "Seal_Key" | "Password_Key").then_some(n)
}

fn hidden_text(prog: &Program, t: &Ty) -> bool {
    inner(prog, t) == Some(&Ty::String) && key(prog, t).is_none()
}

fn octets(t: &Ty) -> bool {
    matches!(t, Ty::Vec(e) if **e == Ty::Int(IntK::U8))
}

fn lent(t: &Ty) -> R<&Ty> {
    match t {
        Ty::Ref(false, x) => Ok(x),
        Ty::Ref(true, _)
        | Ty::Unit
        | Ty::Bool
        | Ty::Int(_)
        | Ty::Float(_)
        | Ty::Def(_)
        | Ty::Tuple(_)
        | Ty::Array(..)
        | Ty::Slice(_)
        | Ty::SliceMut(_)
        | Ty::Option(_)
        | Ty::Result(..)
        | Ty::Vec(_)
        | Ty::Str
        | Ty::String
        | Ty::RangeError
        | Ty::Unknown => Err(LEAKS),
    }
}

/// The table of section 5.5 for `Crypto`.
fn crypto_call(prog: &Program, c: Crypt, a: &[Ty], r: &Ty) -> R<()> {
    let named = |k: bool| if k { "Password_Key" } else { "Seal_Key" };
    let ok = match (c, a) {
        (Crypt::NewKey, []) => key(prog, r) == Some("Seal_Key"),
        (Crypt::FromPassword, [p, s]) => {
            hidden_text(prog, lent(p)?) && octets(lent(s)?) && key(prog, r) == Some("Password_Key")
        }
        (Crypt::Random, [n]) => *n == Ty::Int(IntK::Usize) && octets(r),
        (Crypt::SaltOf, [d]) => octets(lent(d)?) && octets(r),
        (Crypt::Seal(k, w), [x, d, ctx]) => {
            let d = match w {
                Content::Text => *d == Ty::Str,
                Content::Bytes => octets(lent(d)?),
                Content::Secret => hidden_text(prog, lent(d)?),
                Content::Key => key(prog, lent(d)?) == Some("Seal_Key"),
            };
            d && key(prog, lent(x)?) == Some(named(k)) && *ctx == Ty::Str && octets(r)
        }
        (Crypt::Open(k, w), [x, d, ctx]) => {
            let r = match w {
                Content::Text => *r == Ty::String,
                Content::Bytes => octets(r),
                Content::Secret => hidden_text(prog, r),
                Content::Key => key(prog, r) == Some("Seal_Key"),
            };
            r && key(prog, lent(x)?) == Some(named(k)) && octets(lent(d)?) && *ctx == Ty::Str
        }
        (
            Crypt::NewKey
            | Crypt::FromPassword
            | Crypt::Random
            | Crypt::SaltOf
            | Crypt::Seal(..)
            | Crypt::Open(..),
            _,
        ) => false,
    };
    must(ok, LEAKS)
}

/// Whether a secret lies inside `t`. `through` follows references.
fn sealed(prog: &Program, t: &Ty, through: bool) -> bool {
    let go = |t: &Ty| sealed(prog, t, through);
    match t {
        Ty::Def(d) => {
            inner(prog, t).is_some()
                || match prog.defs.get(*d).map(|d| &d.kind) {
                    Some(DefKind::Record { fields, .. }) => fields.iter().any(|f| go(&f.1)),
                    Some(DefKind::Enum { variants }) => variants.iter().any(|v| v.1.iter().any(go)),
                    Some(DefKind::Range { .. } | DefKind::New { .. }) | None => false,
                }
        }
        Ty::Tuple(ts) => ts.iter().any(go),
        Ty::Array(e, _) | Ty::Option(e) | Ty::Vec(e) => go(e),
        Ty::Result(a, b) => go(a) || go(b),
        Ty::Ref(_, e) | Ty::Slice(e) | Ty::SliceMut(e) => through && go(e),
        Ty::Unit
        | Ty::Bool
        | Ty::Int(_)
        | Ty::Float(_)
        | Ty::Str
        | Ty::String
        | Ty::RangeError
        | Ty::Unknown => false,
    }
}

fn secret_types(prog: &Program) -> Result<(), (&'static str, Pos)> {
    let plain = |t: &Ty| match t {
        Ty::Bool => true,
        Ty::Int(k) => !matches!(k, IntK::Dur | IntK::Inst),
        Ty::Def(d) => matches!(
            prog.defs.get(*d).map(|d| &d.kind),
            Some(DefKind::Range { .. } | DefKind::New { .. })
        ),
        Ty::Unit
        | Ty::Float(_)
        | Ty::Tuple(_)
        | Ty::Array(..)
        | Ty::Slice(_)
        | Ty::SliceMut(_)
        | Ty::Option(_)
        | Ty::Result(..)
        | Ty::Ref(..)
        | Ty::Vec(_)
        | Ty::Str
        | Ty::String
        | Ty::RangeError
        | Ty::Unknown => false,
    };
    for (i, d) in prog.defs.iter().enumerate() {
        let t = Ty::Def(i);
        let ok = match inner(prog, &t) {
            Some(x) => {
                !d.copy
                    && (key(prog, &t).is_none() || *x == Ty::String)
                    && matches!(&d.kind, DefKind::Record { fields, invariant: None } if fields.len() == 1)
                    && match x {
                        Ty::String => true,
                        Ty::Array(e, _) | Ty::Vec(e) => plain(e),
                        x => plain(x),
                    }
            }
            None => !(d.copy && sealed(prog, &t, false)),
        };
        must(ok, LEAKS).map_err(|m| (m, d.pos))?;
    }
    Ok(())
}

type R<T> = Result<T, &'static str>;

fn must(ok: bool, m: &'static str) -> R<()> {
    if ok {
        Ok(())
    } else {
        Err(m)
    }
}

pub fn recheck(prog: &Program) -> Result<(), Vec<Error>> {
    if let Err((m, p)) = shared(prog).and_then(|_| borders(prog)) {
        let (path, line) = prog.place_of(p);
        return Err(vec![Error::new(
            INTERNAL,
            format!("second check: {m}"),
            path,
            line,
            p.column,
        )]);
    }
    for f in &prog.functions {
        if let Err((m, p)) = function(prog, f) {
            let (path, line) = prog.place_of(p);
            return Err(vec![Error::new(
                INTERNAL,
                format!("second check in {}: {m}", f.name),
                path,
                line,
                p.column,
            )]);
        }
    }
    Ok(())
}

const CROSSES: &str = "the border between containers is crossed";

/// `J63`, checked apart from the first ownership check.
fn borders(prog: &Program) -> Result<(), (&'static str, Pos)> {
    let tab = &prog.shared.border;
    let start = Pos { line: 1, column: 1 };
    if *tab == Border::default() {
        return Ok(());
    }
    let count = tab.units.len();
    must(
        count > 0 && tab.fns.len() == prog.functions.len() && tab.defs.len() == prog.defs.len(),
        BAD,
    )
    .map_err(|m| (m, start))?;
    must(tab.units[0].permissions == prog.shared.permissions, BAD).map_err(|m| (m, start))?;
    for (u, unit) in tab.units.iter().enumerate() {
        for &dep in &unit.uses {
            must(dep > 0 && dep < count && dep != u, BAD).map_err(|m| (m, start))?;
            for need in &tab.units[dep].permissions {
                must(unit.permissions.contains(need), CROSSES).map_err(|m| (m, start))?;
            }
        }
    }
    must(
        tab.defs.iter().all(|d| d.unit < count) && tab.fns.iter().all(|o| o.unit < count),
        BAD,
    )
    .map_err(|m| (m, start))?;
    // For each container, the types whose content it may not see or compare.
    for me in 0..count {
        let shut: Vec<bool> = tab.defs.iter().map(|d| d.closed && d.unit != me).collect();
        let mut hides = shut.clone();
        loop {
            let mut more = false;
            for (d, def) in prog.defs.iter().enumerate() {
                let has = |t: &Ty| matches!(t, Ty::Def(x) if hides.get(*x) == Some(&true));
                let now = match &def.kind {
                    DefKind::Record { fields, .. } => fields.iter().any(|f| has(&f.1)),
                    DefKind::Enum { variants } => variants.iter().flat_map(|v| &v.1).any(has),
                    DefKind::Range { .. } | DefKind::New { .. } => false,
                };
                if now && !hides[d] {
                    hides[d] = true;
                    more = true;
                }
            }
            if !more {
                break;
            }
        }
        let is = |set: &[bool], t: &Ty| matches!(t, Ty::Def(x) if set.get(*x) == Some(&true));
        for (f, o) in prog.functions.iter().zip(&tab.fns) {
            if o.unit != me {
                continue;
            }
            let checker = f.kind == FnKind::Invariant;
            must(me == 0 || checker || f.kind == FnKind::User, CROSSES).map_err(|m| (m, f.pos))?;
            // Walks a place and gives the type at its end.
            let walk = |p: &Place| -> R<Ty> {
                let mut t = f.slots.get(p.slot).ok_or(BAD)?.ty.clone();
                for step in &p.proj {
                    must(checker || !is(&shut, &t), CROSSES)?;
                    t = match (step, t) {
                        (Proj::Deref, Ty::Ref(_, x)) => *x,
                        (
                            Proj::Index(_),
                            Ty::Array(x, _) | Ty::Vec(x) | Ty::Slice(x) | Ty::SliceMut(x),
                        ) => *x,
                        (Proj::Field(i), Ty::Tuple(mut xs)) if *i < xs.len() => xs.swap_remove(*i),
                        (Proj::Variant(_, i), Ty::Option(x)) if *i == 0 => *x,
                        (Proj::Variant(v, i), Ty::Result(x, y)) if *i == 0 => {
                            if *v == 0 {
                                *x
                            } else {
                                *y
                            }
                        }
                        (Proj::Field(i), Ty::Def(d)) => match &prog.defs.get(d).ok_or(BAD)?.kind {
                            DefKind::Record { fields, .. } => fields.get(*i).ok_or(BAD)?.1.clone(),
                            DefKind::Enum { .. } | DefKind::Range { .. } | DefKind::New { .. } => {
                                return Err(BAD)
                            }
                        },
                        (Proj::Variant(v, i), Ty::Def(d)) => {
                            match &prog.defs.get(d).ok_or(BAD)?.kind {
                                DefKind::Enum { variants } => {
                                    variants.get(*v).ok_or(BAD)?.1.get(*i).ok_or(BAD)?.clone()
                                }
                                DefKind::Record { .. }
                                | DefKind::Range { .. }
                                | DefKind::New { .. } => return Err(BAD),
                            }
                        }
                        (Proj::Deref | Proj::Index(_) | Proj::Field(_) | Proj::Variant(..), _) => {
                            return Err(BAD)
                        }
                    };
                }
                Ok(t)
            };
            let op = |o: &Op| -> R<Ty> {
                match o {
                    Op::Const(_) => Ok(Ty::Unit),
                    Op::Load(p) | Op::Move(p) => walk(p),
                }
            };
            for inst in f.blocks.iter().flat_map(|b| &b.insts) {
                let r = (|| -> R<()> {
                    match &inst.kind {
                        InstKind::Assign { dst, src } => {
                            walk(dst)?;
                            op(src)?;
                        }
                        InstKind::Make { dst, fields, .. } => {
                            must(checker || !is(&shut, &walk(dst)?), CROSSES)?;
                            for x in fields {
                                op(x)?;
                            }
                        }
                        InstKind::IsVariant { dst, place, .. } => {
                            walk(dst)?;
                            must(checker || !is(&shut, &walk(place)?), CROSSES)?;
                        }
                        InstKind::Borrow { dst, place, .. } | InstKind::Len { dst, place } => {
                            walk(dst)?;
                            walk(place)?;
                        }
                        InstKind::Slice { dst, place, lo, hi } => {
                            walk(dst)?;
                            walk(place)?;
                            op(lo)?;
                            op(hi)?;
                        }
                        InstKind::Cmp { dst, a, b, .. } => {
                            walk(dst)?;
                            must(
                                checker || !(is(&hides, &op(a)?) || is(&hides, &op(b)?)),
                                CROSSES,
                            )?;
                        }
                        InstKind::Arith { dst, a, b, .. } | InstKind::Float { dst, a, b, .. } => {
                            walk(dst)?;
                            op(a)?;
                            op(b)?;
                        }
                        InstKind::Not { dst, a } | InstKind::Convert { dst, a, .. } => {
                            walk(dst)?;
                            op(a)?;
                        }
                        InstKind::Call { dst, callee, args } => {
                            walk(dst)?;
                            for x in args {
                                op(x)?;
                            }
                            match callee {
                                Callee::Fn(t) | Callee::Locked(_, t) => {
                                    let to = tab.fns.get(*t).ok_or(BAD)?;
                                    if to.unit != me && prog.functions[*t].kind != FnKind::Invariant
                                    {
                                        must(
                                            to.public && tab.units[me].uses.contains(&to.unit),
                                            CROSSES,
                                        )?;
                                    }
                                }
                                Callee::Sys(Sys::Io(c, area)) => {
                                    let need = match c {
                                        IoOp::Write => Some("console.write"),
                                        IoOp::ReadLine | IoOp::ReadSecret => Some("console.read"),
                                        IoOp::Read | IoOp::ReadBytes => Some("storage.read"),
                                        IoOp::Create
                                        | IoOp::Replace
                                        | IoOp::CreateBytes
                                        | IoOp::ReplaceBytes => Some("storage.write"),
                                        IoOp::Crypto(_) => Some("crypto.use"),
                                        IoOp::TestInput | IoOp::TestOutput | IoOp::TestFile => None,
                                    };
                                    if let Some(need) = need {
                                        let mine = &tab.units[me].permissions;
                                        must(
                                            mine.iter().any(|g| {
                                                g.id == need
                                                    && g.area.clone().unwrap_or_default() == *area
                                            }),
                                            CROSSES,
                                        )?;
                                    }
                                }
                                Callee::Sys(Sys::Send(_) | Sys::Receive(_) | Sys::Select(_)) => {
                                    must(me == 0, CROSSES)?
                                }
                                Callee::Sys(Sys::Now | Sys::Tick) | Callee::Builtin(_) => {}
                            }
                        }
                        InstKind::CheckBounds { idx, place } => {
                            op(idx)?;
                            walk(place)?;
                        }
                        InstKind::CheckOverflow { a, b, .. } => {
                            op(a)?;
                            op(b)?;
                        }
                        InstKind::CheckRange { val, .. }
                        | InstKind::CheckDivZero { val }
                        | InstKind::Check { val, .. }
                        | InstKind::Branch { cond: val, .. }
                        | InstKind::Return(val) => {
                            op(val)?;
                        }
                        InstKind::Drop { .. }
                        | InstKind::End { .. }
                        | InstKind::Jump(_)
                        | InstKind::Fault(_) => {}
                    }
                    Ok(())
                })();
                r.map_err(|m| (m, inst.pos))?;
            }
        }
    }
    Ok(())
}

/// Each shared value has one owner, and nothing waits while a lock is held.
fn shared(prog: &Program) -> Result<(), (&'static str, Pos)> {
    secret_types(prog)?;
    let mut seen = BTreeSet::new();
    let mut todo = Vec::new();
    for o in &prog.shared.objects {
        let at = |m| (m, o.pos);
        let g = prog.functions.get(o.init).ok_or(at(BAD))?;
        must(
            g.kind == FnKind::Init && g.params == 0 && g.ret == o.ty && !o.ty.tracks(),
            BAD,
        )
        .map_err(at)?;
        must(seen.insert(o.init), BAD).map_err(at)?;
        for &i in &o.fns {
            let g = prog.functions.get(i).ok_or(at(BAD))?;
            must(seen.insert(i) && g.params > 0, BAD).map_err(at)?;
            let Some(Ty::Ref(_, t)) = g.slots.first().map(|s| &s.ty) else {
                return Err(at(BAD));
            };
            must(**t == o.ty, BAD).map_err(at)?;
            must(!g.ret.tracks(), STALE).map_err(at)?;
            todo.push(i);
        }
    }
    for t in &prog.shared.tasks {
        let g = prog.functions.get(t.f).ok_or((BAD, t.pos))?;
        must(
            g.kind == FnKind::Task && g.params == 0 && g.ret == Ty::Unit && seen.insert(t.f),
            BAD,
        )
        .map_err(|m| (m, t.pos))?;
    }
    for c in &prog.shared.channels {
        must(c.capacity > 0, BAD).map_err(|m| (m, c.pos))?;
        must(!c.ty.tracks() && !c.error.tracks(), STALE).map_err(|m| (m, c.pos))?;
    }
    let mut done = BTreeSet::new();
    while let Some(i) = todo.pop() {
        if !done.insert(i) {
            continue;
        }
        let g = prog
            .functions
            .get(i)
            .ok_or((BAD, Pos { line: 1, column: 1 }))?;
        for inst in g.blocks.iter().flat_map(|b| &b.insts) {
            if let InstKind::Call { callee, .. } = &inst.kind {
                match callee {
                    Callee::Fn(n) => todo.push(*n),
                    Callee::Locked(..)
                    | Callee::Sys(
                        Sys::Tick | Sys::Send(_) | Sys::Receive(_) | Sys::Select(_) | Sys::Io(..),
                    ) => return Err(("a wait while a lock is held", inst.pos)),
                    Callee::Builtin(_) | Callee::Sys(Sys::Now) => {}
                }
            }
        }
    }
    Ok(())
}

const LIVE: u8 = 1;
const GONE: u8 = 2;

/// What a reference held in a slot may point to.
#[derive(Clone, Default, PartialEq)]
struct Held {
    /// Local slots.
    slots: BTreeSet<usize>,
    /// Parameters whose target it may point to.
    params: BTreeSet<usize>,
    stale: bool,
}

impl Held {
    fn add(&mut self, o: &Held) {
        self.slots.extend(&o.slots);
        self.params.extend(&o.params);
        self.stale |= o.stale;
    }
}

/// A fact that holds on every path to this point.
#[derive(Clone, PartialEq)]
enum Fact {
    Overflow(Arith, IntK, Op, Op),
    NonZero(Op),
    Range(Op, i128, i128),
    /// The flag is true when the length cannot change while the slot lives.
    Bounds(Op, Place, bool),
    Differ(Place, Place),
}

fn touches(o: &Op, s: usize) -> bool {
    match o {
        Op::Const(_) => false,
        Op::Load(p) | Op::Move(p) => p.slot == s,
    }
}

impl Fact {
    fn about(&self, s: usize) -> bool {
        match self {
            Fact::Overflow(_, _, a, b) => touches(a, s) || touches(b, s),
            Fact::NonZero(a) | Fact::Range(a, _, _) => touches(a, s),
            Fact::Bounds(a, p, _) => touches(a, s) || p.slot == s,
            Fact::Differ(a, b) => a.slot == s || b.slot == s,
        }
    }
}

#[derive(Clone, PartialEq)]
struct St {
    slot: Vec<u8>,
    /// Parts taken out of a slot.
    parts: BTreeMap<usize, Vec<Vec<Proj>>>,
    held: BTreeMap<usize, Held>,
    facts: Vec<Fact>,
}

impl St {
    fn join(&mut self, o: &St) -> bool {
        let before = self.clone();
        for (a, b) in self.slot.iter_mut().zip(&o.slot) {
            *a |= *b;
        }
        for (s, ps) in &o.parts {
            let e = self.parts.entry(*s).or_default();
            for p in ps {
                if !e.contains(p) {
                    e.push(p.clone());
                }
            }
        }
        for (s, h) in &o.held {
            self.held.entry(*s).or_default().add(h);
        }
        self.facts.retain(|x| o.facts.contains(x));
        *self != before
    }
    fn held(&self, s: usize) -> Held {
        self.held.get(&s).cloned().unwrap_or_default()
    }
    fn forget(&mut self, s: usize) {
        self.facts.retain(|x| !x.about(s));
    }
    /// Contents change. The length of an array stays.
    fn change(&mut self, s: usize) {
        self.facts.retain(|x| match x {
            Fact::Bounds(a, _, true) => !touches(a, s),
            Fact::Bounds(_, _, false)
            | Fact::Overflow(..)
            | Fact::NonZero(_)
            | Fact::Range(..)
            | Fact::Differ(..) => !x.about(s),
        });
    }
    fn learn(&mut self, x: Fact) {
        if !self.facts.contains(&x) {
            self.facts.push(x);
        }
    }
    fn knows(&self, x: &Fact) -> R<()> {
        must(self.facts.contains(x), ORDER)
    }
    /// The value in `s` ends.
    fn kill(&mut self, s: usize) {
        self.slot[s] = GONE;
        self.parts.remove(&s);
        self.held.remove(&s);
        self.forget(s);
        for h in self.held.values_mut() {
            if h.slots.remove(&s) {
                h.stale = true;
            }
        }
    }
}

fn overlap(a: &[Proj], b: &[Proj]) -> bool {
    a.iter().zip(b).all(|(x, y)| x == y)
}

struct V<'a> {
    prog: &'a Program,
    f: &'a Function,
    owns: Vec<bool>,
    /// Whether errors stop the walk. They are ignored while states settle.
    strict: bool,
}

fn function(prog: &Program, f: &Function) -> Result<(), (&'static str, Pos)> {
    let at = |m| (m, f.pos);
    if f.blocks.is_empty() || f.params > f.slots.len() {
        return Err(at(BAD));
    }
    let secrets = (0..prog.defs.len()).any(|i| inner(prog, &Ty::Def(i)).is_some());
    let mut v = V {
        prog,
        f,
        owns: f.slots.iter().map(|s| prog.needs_drop(&s.ty)).collect(),
        strict: false,
    };
    if secrets {
        for i in f.blocks.iter().flat_map(|b| &b.insts) {
            v.guard(&i.kind).map_err(|m| (m, i.pos))?;
        }
    }
    let mut st = St {
        slot: vec![GONE; f.slots.len()],
        parts: BTreeMap::new(),
        held: BTreeMap::new(),
        facts: vec![],
    };
    for i in 0..f.params {
        st.slot[i] = LIVE;
        if f.slots[i].ty.tracks() {
            st.held.insert(
                i,
                Held {
                    params: BTreeSet::from([i]),
                    ..Held::default()
                },
            );
        }
    }
    let mut entry: Vec<Option<St>> = vec![None; f.blocks.len()];
    entry[0] = Some(st);
    let mut todo = VecDeque::from([0usize]);
    let mut steps = 0usize;
    while let Some(b) = todo.pop_front() {
        steps += 1;
        if steps > 200 * f.blocks.len() + 10_000 {
            return Err(at("the states do not settle"));
        }
        let Some(mut st) = entry[b].clone() else {
            continue;
        };
        for (n, i) in f.blocks[b].insts.iter().enumerate() {
            v.inst(b, n, &mut st).map_err(|m| (m, i.pos))?;
        }
        for (s, out) in v.next(b, st).map_err(at)? {
            let changed = match &mut entry[s] {
                Some(e) => e.join(&out),
                e @ None => {
                    *e = Some(out);
                    true
                }
            };
            if changed && !todo.contains(&s) {
                todo.push_back(s);
            }
        }
    }
    v.strict = true;
    for (b, e) in entry.into_iter().enumerate() {
        if let Some(mut st) = e {
            for (n, i) in f.blocks[b].insts.iter().enumerate() {
                v.inst(b, n, &mut st).map_err(|m| (m, i.pos))?;
            }
        }
    }
    Ok(())
}

impl V<'_> {
    /// Rules for secrets that hold whatever path is taken.
    fn guard(&self, k: &InstKind) -> R<()> {
        let prog = self.prog;
        let closed = |p: &Place| -> R<()> {
            let mut q = Place::new(p.slot);
            for x in &p.proj {
                must(inner(prog, &self.ty(&q)?).is_none(), LEAKS)?;
                q.proj.push(*x);
            }
            Ok(())
        };
        for p in k
            .dst()
            .into_iter()
            .chain(k.inspected())
            .chain(k.ops().into_iter().filter_map(Op::place))
        {
            closed(p)?;
        }
        let moved = |o: &Op| -> R<()> {
            must(
                !(matches!(o, Op::Load(_)) && sealed(prog, &self.op_ty(o)?, false)),
                COPY,
            )
        };
        match k {
            InstKind::Assign { src, .. } | InstKind::Return(src) => moved(src),
            InstKind::Make { dst, fields, .. } => {
                fields.iter().try_for_each(moved)?;
                must(key(prog, &self.ty(dst)?).is_none(), LEAKS)?;
                if let Some(x) = inner(prog, &self.ty(dst)?) {
                    for o in fields {
                        if let Some(p) = o.place() {
                            let copied = !matches!(x, Ty::String | Ty::Vec(_) | Ty::Array(..));
                            must(!copied || self.f.slots[p.slot].temp, LEAKS)?;
                        }
                    }
                }
                Ok(())
            }
            InstKind::Cmp { op, a, b, .. } => {
                let (x, y) = (self.op_ty(a)?, self.op_ty(b)?);
                if sealed(prog, &x, true) || sealed(prog, &y, true) {
                    must(
                        x == y && inner(prog, &x).is_some() && key(prog, &x).is_none(),
                        LEAKS,
                    )?;
                    must(matches!(op, Cmp::Eq | Cmp::Ne), LEAKS)?;
                }
                Ok(())
            }
            InstKind::Convert { a, .. } => must(!sealed(prog, &self.op_ty(a)?, true), LEAKS),
            InstKind::Call { dst, callee, args } => {
                args.iter().try_for_each(moved)?;
                if let Callee::Sys(Sys::Io(IoOp::Crypto(c), _)) = callee {
                    let Ty::Result(a, _) = self.ty(dst)? else {
                        return Err(BAD);
                    };
                    let ts = args.iter().map(|o| self.op_ty(o)).collect::<R<Vec<Ty>>>()?;
                    return crypto_call(prog, *c, &ts, &a);
                }
                let out = matches!(
                    callee,
                    Callee::Sys(Sys::Io(..))
                        | Callee::Builtin(
                            Builtin::StrPush | Builtin::StrPushInt | Builtin::StrByte
                        )
                );
                for o in args {
                    must(!(out && sealed(prog, &self.op_ty(o)?, true)), LEAKS)?;
                }
                Ok(())
            }
            InstKind::Borrow { .. }
            | InstKind::Slice { .. }
            | InstKind::Len { .. }
            | InstKind::IsVariant { .. }
            | InstKind::Arith { .. }
            | InstKind::Float { .. }
            | InstKind::Not { .. }
            | InstKind::Drop { .. }
            | InstKind::End { .. }
            | InstKind::CheckRange { .. }
            | InstKind::CheckOverflow { .. }
            | InstKind::CheckDivZero { .. }
            | InstKind::CheckBounds { .. }
            | InstKind::Check { .. }
            | InstKind::Branch { .. }
            | InstKind::Jump(_)
            | InstKind::Fault(_) => {
                for o in k.ops() {
                    must(!sealed(prog, &self.op_ty(o)?, false), LEAKS)?;
                }
                Ok(())
            }
        }
    }
    fn need(&self, ok: bool, m: &'static str) -> R<()> {
        must(ok || !self.strict, m)
    }
    fn known(&self, st: &St, x: Fact) -> R<()> {
        self.need(st.knows(&x).is_ok(), ORDER)
    }
    fn ty(&self, p: &Place) -> R<Ty> {
        self.prog.place_ty(self.f, p).ok_or(BAD)
    }
    fn op_ty(&self, o: &Op) -> R<Ty> {
        match o {
            Op::Const(Const::Unit) => Ok(Ty::Unit),
            Op::Const(Const::Bool(_)) => Ok(Ty::Bool),
            Op::Const(Const::Int(_, t)) => Ok(t.clone()),
            Op::Const(Const::Float(_, k)) => Ok(Ty::Float(*k)),
            Op::Const(Const::Str(_)) => Ok(Ty::Str),
            Op::Load(p) | Op::Move(p) => self.ty(p),
        }
    }

    fn next(&self, b: usize, st: St) -> R<Vec<(usize, St)>> {
        let insts = &self.f.blocks[b].insts;
        let out = match &insts.last().ok_or(BAD)?.kind {
            InstKind::Jump(t) => vec![(*t, st)],
            InstKind::Branch { cond, yes, no } => {
                let mut other = st.clone();
                if insts.len() >= 2 {
                    if let InstKind::Cmp {
                        dst,
                        op: Cmp::Eq,
                        a: Op::Load(x),
                        b: Op::Load(y),
                    } = &insts[insts.len() - 2].kind
                    {
                        if *cond == Op::Load(dst.clone())
                            && x.proj.is_empty()
                            && y.proj.is_empty()
                            && x != dst
                            && y != dst
                        {
                            other.learn(Fact::Differ(x.clone(), y.clone()));
                        }
                    }
                }
                vec![(*yes, st), (*no, other)]
            }
            InstKind::Return(_) | InstKind::Fault(_) => vec![],
            InstKind::Assign { .. }
            | InstKind::Make { .. }
            | InstKind::Borrow { .. }
            | InstKind::Slice { .. }
            | InstKind::Len { .. }
            | InstKind::IsVariant { .. }
            | InstKind::Arith { .. }
            | InstKind::Float { .. }
            | InstKind::Not { .. }
            | InstKind::Cmp { .. }
            | InstKind::Convert { .. }
            | InstKind::Call { .. }
            | InstKind::Drop { .. }
            | InstKind::End { .. }
            | InstKind::CheckRange { .. }
            | InstKind::CheckOverflow { .. }
            | InstKind::CheckDivZero { .. }
            | InstKind::CheckBounds { .. }
            | InstKind::Check { .. } => return Err(BAD),
        };
        must(out.iter().all(|o| o.0 < self.f.blocks.len()), BAD)?;
        Ok(out)
    }

    /// Number of projections before the place leaves its own slot.
    fn inside(&self, p: &Place) -> usize {
        if self.f.slots[p.slot].ty.is_slice() {
            return 0;
        }
        p.proj
            .iter()
            .position(|x| *x == Proj::Deref)
            .unwrap_or(p.proj.len())
    }

    fn through(&self, p: &Place) -> bool {
        (self.f.slots[p.slot].ty.is_slice() && !p.proj.is_empty()) || p.proj.contains(&Proj::Deref)
    }

    fn access(&self, st: &St, p: &Place, tag_only: bool) -> R<()> {
        self.ty(p)?;
        self.need(st.slot[p.slot] == LIVE, USED)?;
        let k = self.inside(p);
        if let Some(ps) = st.parts.get(&p.slot) {
            let mine = &p.proj[..k];
            for q in ps {
                let hit = if tag_only {
                    q.len() <= mine.len() && overlap(q, mine)
                } else {
                    overlap(q, mine)
                };
                self.need(!hit, USED)?;
            }
        }
        if self.through(p) {
            self.need(!st.held(p.slot).stale, STALE)?;
        }
        for (i, x) in p.proj.iter().enumerate() {
            match x {
                Proj::Index(n) => {
                    self.need(st.slot[*n] == LIVE, USED)?;
                    let base = Place {
                        slot: p.slot,
                        proj: p.proj[..i].to_vec(),
                    };
                    self.known(st, self.bounds(&Op::Load(Place::new(*n)), &base)?)?;
                }
                Proj::Deref | Proj::Field(_) | Proj::Variant(..) => {}
            }
        }
        Ok(())
    }

    /// Reads an operand without taking it.
    fn look(&self, st: &St, o: &Op) -> R<()> {
        match o {
            Op::Const(_) => Ok(()),
            Op::Load(p) => {
                self.access(st, p, false)?;
                if self.ty(p)?.tracks() {
                    self.need(!st.held(p.slot).stale, STALE)?;
                }
                Ok(())
            }
            Op::Move(_) => Err("an operand that is only read is moved"),
        }
    }

    /// Takes an operand into a new owner and returns the references it carries.
    fn take(&self, st: &mut St, o: &Op) -> R<Held> {
        let p = match o {
            Op::Const(_) => return Ok(Held::default()),
            Op::Load(p) | Op::Move(p) => p,
        };
        self.access(st, p, false)?;
        let t = self.ty(p)?;
        let h = if t.tracks() {
            st.held(p.slot)
        } else {
            Held::default()
        };
        self.need(!h.stale, STALE)?;
        match o {
            Op::Move(_) => {
                if p.proj.is_empty() {
                    st.kill(p.slot);
                } else {
                    must(
                        p.proj.iter().all(|x| match x {
                            Proj::Field(_) | Proj::Variant(..) => true,
                            Proj::Deref | Proj::Index(_) => false,
                        }),
                        "a value is moved out of an element or a reference",
                    )?;
                    st.parts.entry(p.slot).or_default().push(p.proj.clone());
                    st.forget(p.slot);
                    for x in st.held.values_mut() {
                        if x.slots.remove(&p.slot) {
                            x.stale = true;
                        }
                    }
                }
            }
            Op::Load(_) | Op::Const(_) => must(!self.prog.needs_drop(&t), COPY)?,
        }
        Ok(h)
    }

    fn define(&self, st: &mut St, d: &Place, h: Held) -> R<()> {
        must(d.proj.is_empty() && d.slot < st.slot.len(), BAD)?;
        let s = d.slot;
        if self.owns[s] {
            self.need(st.slot[s] == GONE, LEAK)?;
        }
        st.forget(s);
        st.parts.remove(&s);
        st.slot[s] = LIVE;
        if h == Held::default() {
            st.held.remove(&s);
        } else {
            st.held.insert(s, h);
        }
        Ok(())
    }

    fn point(&self, st: &St, p: &Place) -> R<Held> {
        self.access(st, p, false)?;
        let t = self.ty(p)?;
        if self.through(p) || t.is_slice() {
            let h = st.held(p.slot);
            self.need(!h.stale, STALE)?;
            return Ok(h);
        }
        let mut h = if t.tracks() {
            st.held(p.slot)
        } else {
            Held::default()
        };
        h.slots.insert(p.slot);
        Ok(h)
    }

    fn bounds(&self, i: &Op, p: &Place) -> R<Fact> {
        let fixed = match self.ty(p)? {
            Ty::Array(..) => true,
            // A slice in its own slot keeps its length until that slot is written.
            Ty::Slice(_) | Ty::SliceMut(_) => p.proj.is_empty(),
            Ty::Unit
            | Ty::Bool
            | Ty::Int(_)
            | Ty::Float(_)
            | Ty::Def(_)
            | Ty::Tuple(_)
            | Ty::Option(_)
            | Ty::Result(..)
            | Ty::Ref(..)
            | Ty::Vec(_)
            | Ty::Str
            | Ty::String
            | Ty::RangeError
            | Ty::Unknown => false,
        };
        Ok(Fact::Bounds(i.clone(), p.clone(), fixed))
    }

    fn inst(&self, b: usize, n: usize, st: &mut St) -> R<()> {
        let insts = &self.f.blocks[b].insts;
        match &insts[n].kind {
            InstKind::Assign { dst, src } => {
                let h = self.take(st, src)?;
                if dst.proj.is_empty() {
                    return self.define(st, dst, h);
                }
                self.access(st, dst, false)?;
                st.change(dst.slot);
                if self.through(dst) {
                    for s in st.held(dst.slot).slots {
                        st.change(s);
                    }
                }
                if h != Held::default() {
                    st.held.entry(dst.slot).or_default().add(&h);
                }
            }
            InstKind::Make { dst, fields, .. } => {
                let mut h = Held::default();
                for o in fields {
                    h.add(&self.take(st, o)?);
                }
                self.define(st, dst, h)?;
            }
            InstKind::Borrow { dst, place, .. } => {
                let h = self.point(st, place)?;
                self.define(st, dst, h)?;
            }
            InstKind::Slice { dst, place, lo, hi } => {
                self.look(st, lo)?;
                self.look(st, hi)?;
                self.known(st, self.bounds(lo, place)?)?;
                self.known(st, self.bounds(hi, place)?)?;
                let h = self.point(st, place)?;
                self.define(st, dst, h)?;
            }
            InstKind::Len { dst, place } => {
                self.access(st, place, false)?;
                if self.ty(place)?.tracks() {
                    self.need(!st.held(place.slot).stale, STALE)?;
                }
                self.define(st, dst, Held::default())?;
            }
            InstKind::IsVariant { dst, place, .. } => {
                self.access(st, place, true)?;
                self.define(st, dst, Held::default())?;
            }
            InstKind::Arith {
                dst,
                op,
                mode,
                kind,
                a,
                b: y,
            } => {
                self.look(st, a)?;
                self.look(st, y)?;
                let (div, over) = nature(*op);
                if div {
                    self.known(st, Fact::NonZero(y.clone()))?;
                }
                let ranged = match mode {
                    Mode::Trap => {
                        if over {
                            self.known(st, Fact::Overflow(*op, *kind, a.clone(), y.clone()))?;
                        }
                        true
                    }
                    Mode::Wrap => true,
                    Mode::Checked => false,
                };
                if ranged {
                    let (lo, hi) = self.prog.bounds(&self.ty(dst)?).ok_or(BAD)?;
                    if (lo, hi) != (kind.min(), kind.max()) {
                        let after = match insts.get(n + 1).map(|i| &i.kind) {
                            Some(InstKind::CheckRange {
                                val: Op::Load(p),
                                lo: l,
                                hi: u,
                            }) => p == dst && *l >= lo && *u <= hi,
                            Some(_) | None => false,
                        };
                        // The counter of a `for` loop steps only while it differs
                        // from the upper bound, which has the same type.
                        let step = *op == Arith::Add
                            && *a == Op::Load(dst.clone())
                            && matches!(y, Op::Const(Const::Int(c, _)) if *c == kind.enc(1))
                            && st.facts.iter().any(|x| match x {
                                Fact::Differ(p, q) => {
                                    p == dst && self.ty(p).ok() == self.ty(q).ok()
                                }
                                Fact::Overflow(..)
                                | Fact::NonZero(_)
                                | Fact::Range(..)
                                | Fact::Bounds(..) => false,
                            });
                        self.need(after || step, ORDER)?;
                    }
                }
                self.define(st, dst, Held::default())?;
            }
            InstKind::Float {
                dst, op, a, b: y, ..
            } => {
                self.look(st, a)?;
                self.look(st, y)?;
                match op {
                    FloatOp::Div => self.known(st, Fact::NonZero(y.clone()))?,
                    FloatOp::Add | FloatOp::Sub | FloatOp::Mul | FloatOp::Neg | FloatOp::Bits => {}
                }
                self.define(st, dst, Held::default())?;
            }
            InstKind::Not { dst, a } => {
                self.look(st, a)?;
                self.define(st, dst, Held::default())?;
            }
            InstKind::Cmp { dst, a, b: y, .. } => {
                self.look(st, a)?;
                self.look(st, y)?;
                self.define(st, dst, Held::default())?;
            }
            InstKind::Convert { dst, a, checked } => {
                self.look(st, a)?;
                let (from, to) = (self.op_ty(a)?, self.ty(dst)?);
                let mut carried = Vec::new();
                if !*checked {
                    match (self.prog.int_kind(&from), self.prog.int_kind(&to)) {
                        (Some(fk), Some(tk)) => {
                            let (lo, hi) = self.prog.bounds(&to).ok_or(BAD)?;
                            let mut ok = self.prog.covers(&from, &to);
                            for x in &st.facts {
                                match x {
                                    Fact::Range(o, l, u) => {
                                        ok |= o == a
                                            && fk.key(*l) >= tk.key(lo)
                                            && fk.key(*u) <= tk.key(hi);
                                    }
                                    Fact::Bounds(o, p, fixed) => {
                                        if o == a && to == Ty::Int(IntK::Usize) {
                                            ok = true;
                                            carried.push(Fact::Bounds(
                                                Op::Load(dst.clone()),
                                                p.clone(),
                                                *fixed,
                                            ));
                                        }
                                    }
                                    Fact::Overflow(..) | Fact::NonZero(_) | Fact::Differ(..) => {}
                                }
                            }
                            self.need(ok, ORDER)?;
                        }
                        (Some(_) | None, Some(_) | None) => {
                            self.need(self.prog.float_lossless(&from, &to), ORDER)?;
                        }
                    }
                }
                self.define(st, dst, Held::default())?;
                for x in carried {
                    st.learn(x);
                }
            }
            InstKind::Call { dst, callee, args } => {
                let mut hs = Vec::new();
                for o in args {
                    hs.push(self.take(st, o)?);
                }
                let from = match callee {
                    Callee::Fn(i) => {
                        let g = self.prog.functions.get(*i).ok_or(BAD)?;
                        must(g.params == args.len(), BAD)?;
                        must(!matches!(g.kind, FnKind::Init | FnKind::Task), BAD)?;
                        g.ret_from
                    }
                    Callee::Locked(o, i) => {
                        let o = self.prog.shared.objects.get(*o).ok_or(BAD)?;
                        let g = self.prog.functions.get(*i).ok_or(BAD)?;
                        must(o.fns.contains(i) && g.params == args.len() + 1, BAD)?;
                        must(!self.ty(dst)?.tracks(), STALE)?;
                        None
                    }
                    Callee::Sys(Sys::Io(op, area)) => {
                        let want = match op {
                            IoOp::Write => "console.write",
                            IoOp::ReadLine | IoOp::ReadSecret => "console.read",
                            IoOp::Read | IoOp::ReadBytes => "storage.read",
                            IoOp::Create
                            | IoOp::Replace
                            | IoOp::CreateBytes
                            | IoOp::ReplaceBytes => "storage.write",
                            IoOp::Crypto(_) => "crypto.use",
                            IoOp::TestInput | IoOp::TestOutput | IoOp::TestFile => "",
                        };
                        let granted = if want.is_empty() {
                            self.f.kind == FnKind::Test
                        } else {
                            self.prog.shared.permissions.iter().any(|p| {
                                p.id == want
                                    && match &p.area {
                                        Some(a) => a == area && !a.is_empty(),
                                        None => area.is_empty(),
                                    }
                            })
                        };
                        must(granted, "an io call without its permission")?;
                        let Ty::Result(a, _) = self.ty(dst)? else {
                            return Err(BAD);
                        };
                        let text = matches!(op, IoOp::ReadLine | IoOp::Read | IoOp::TestOutput);
                        if let IoOp::Crypto(c) = op {
                            let ts = args.iter().map(|o| self.op_ty(o)).collect::<R<Vec<Ty>>>()?;
                            crypto_call(self.prog, *c, &ts, &a)?;
                        } else if *op == IoOp::ReadBytes {
                            must(octets(&a), BAD)?;
                        } else if *op == IoOp::ReadSecret {
                            must(hidden_text(self.prog, &a), LEAKS)?;
                        } else {
                            must(*a == if text { Ty::String } else { Ty::Unit }, BAD)?;
                        }
                        None
                    }
                    Callee::Sys(Sys::Now) => {
                        must(args.is_empty(), BAD)?;
                        None
                    }
                    Callee::Sys(Sys::Tick) => {
                        must(args.len() == 2, BAD)?;
                        None
                    }
                    Callee::Sys(Sys::Send(c)) => {
                        let c = self.prog.shared.channels.get(*c).ok_or(BAD)?;
                        must(args.len() == 2, BAD)?;
                        let sent = self.op_ty(&args[0])?;
                        must(!sent.tracks(), STALE)?;
                        must(sent == c.ty, BAD)?;
                        must(
                            self.ty(dst)?
                                == Ty::Result(Box::new(Ty::Unit), Box::new(c.error.clone())),
                            BAD,
                        )?;
                        None
                    }
                    Callee::Sys(Sys::Receive(c)) => {
                        let c = self.prog.shared.channels.get(*c).ok_or(BAD)?;
                        must(args.len() == 1, BAD)?;
                        must(
                            self.ty(dst)?
                                == Ty::Result(Box::new(c.ty.clone()), Box::new(c.error.clone())),
                            BAD,
                        )?;
                        None
                    }
                    Callee::Sys(Sys::Select(cs)) => {
                        must(
                            args.len() == 2
                                && cs.iter().all(|&c| c < self.prog.shared.channels.len()),
                            BAD,
                        )?;
                        None
                    }
                    Callee::Builtin(x) => match x {
                        Builtin::VecGet | Builtin::StrAsStr => Some(0),
                        Builtin::VecNew
                        | Builtin::VecPush
                        | Builtin::VecPop
                        | Builtin::VecClear
                        | Builtin::StrNew
                        | Builtin::StrPush
                        | Builtin::StrClear
                        | Builtin::StrPushInt
                        | Builtin::StrByte => None,
                    },
                };
                for (o, h) in args.iter().zip(&hs) {
                    if self.op_ty(o)?.has_mut_ref() {
                        for s in &h.slots {
                            st.change(*s);
                        }
                    }
                }
                let t = self.ty(dst)?;
                let h = match from {
                    Some(i) if t.tracks() => hs.get(i).cloned().ok_or(BAD)?,
                    Some(_) | None => {
                        must(!t.has_ref(), "a returned reference has no source")?;
                        Held::default()
                    }
                };
                self.define(st, dst, h)?;
            }
            InstKind::Drop { slot } => {
                must(*slot < st.slot.len(), BAD)?;
                st.kill(*slot);
            }
            InstKind::End { slot } => {
                must(*slot < st.slot.len(), BAD)?;
                if self.owns[*slot] {
                    self.need(st.slot[*slot] == GONE, LEAK)?;
                }
                st.kill(*slot);
            }
            InstKind::CheckRange { val, lo, hi } => {
                self.look(st, val)?;
                st.learn(Fact::Range(val.clone(), *lo, *hi));
            }
            InstKind::CheckOverflow { op, kind, a, b: y } => {
                self.look(st, a)?;
                self.look(st, y)?;
                if nature(*op).0 {
                    self.known(st, Fact::NonZero(y.clone()))?;
                }
                st.learn(Fact::Overflow(*op, *kind, a.clone(), y.clone()));
            }
            InstKind::CheckDivZero { val } => {
                self.look(st, val)?;
                st.learn(Fact::NonZero(val.clone()));
            }
            InstKind::CheckBounds { idx, place } => {
                self.look(st, idx)?;
                self.access(st, place, false)?;
                st.learn(self.bounds(idx, place)?);
            }
            InstKind::Check { val, .. } | InstKind::Branch { cond: val, .. } => {
                self.look(st, val)?;
            }
            InstKind::Return(o) => {
                let h = self.take(st, o)?;
                self.need(
                    h.slots.is_empty(),
                    "a reference to a local value is returned",
                )?;
                self.need(
                    h.params.iter().all(|p| Some(*p) == self.f.ret_from),
                    "a returned reference comes from another parameter",
                )?;
                for (s, own) in self.owns.iter().enumerate() {
                    if *own {
                        self.need(st.slot[s] == GONE, LEAK)?;
                    }
                }
            }
            InstKind::Jump(_) | InstKind::Fault(_) => {}
        }
        Ok(())
    }
}

/// Whether the operation divides and whether it can overflow.
fn nature(op: Arith) -> (bool, bool) {
    match op {
        Arith::Add | Arith::Sub | Arith::Mul | Arith::Shl | Arith::Shr => (false, true),
        Arith::Div | Arith::Rem => (true, true),
        Arith::And | Arith::Or | Arith::Xor => (false, false),
    }
}
