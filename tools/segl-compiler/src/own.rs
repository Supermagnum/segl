//! Ownership checking on SIR (`M1` to `M32`).

use std::collections::{BTreeMap, BTreeSet};

use crate::error::Error;
use crate::sir::*;

pub fn check_own(prog: &Program) -> Result<(), Vec<Error>> {
    let mut errs = Vec::new();
    if let Some(p) = prog.secrets_ok() {
        let m = "a secret cannot be Copy or hold this type";
        return Err(vec![Error::new(
            "E0201",
            m,
            prog.path.clone(),
            p.line,
            p.column,
        )]);
    }
    if let Err((code, msg, pos)) = border(prog) {
        let (path, line) = prog.place_of(pos);
        return Err(vec![Error::new(code, msg, path, line, pos.column)]);
    }
    for f in &prog.functions {
        if let Err((code, msg, pos)) = check_fn(prog, f) {
            let (path, line) = prog.place_of(pos);
            errs.push(Error::new(code, msg, path, line, pos.column));
        }
    }
    errs.sort_by_key(|e| (e.line, e.column));
    if errs.is_empty() {
        Ok(())
    } else {
        Err(errs)
    }
}

pub fn check_one(prog: &Program, i: usize) -> Result<(), (&'static str, String, Pos)> {
    check_fn(prog, &prog.functions[i])
}

type Fail = (&'static str, String, Pos);

/// `J63`: calls, access and permissions across the border between containers.
fn border(prog: &Program) -> Result<(), Fail> {
    let b = &prog.shared.border;
    if b.units.is_empty() && b.fns.is_empty() && b.defs.is_empty() {
        return Ok(());
    }
    let fail = |code, m: &str, p| Err((code, m.to_string(), p));
    let top = Pos { line: 1, column: 1 };
    let n = b.units.len();
    if n == 0
        || b.fns.len() != prog.functions.len()
        || b.defs.len() != prog.defs.len()
        || b.fns.iter().any(|o| o.unit >= n)
        || b.defs.iter().any(|o| o.unit >= n)
        || b.units
            .iter()
            .enumerate()
            .any(|(i, u)| u.uses.iter().any(|&x| x == 0 || x == i || x >= n))
        || b.units[0].permissions != prog.shared.permissions
    {
        return fail("E0201", "malformed table of containers", top);
    }
    for u in &b.units {
        for &x in &u.uses {
            if b.units[x]
                .permissions
                .iter()
                .any(|g| !u.permissions.contains(g))
            {
                return fail("E0603", "a permission of a library is missing", top);
            }
        }
    }
    let closed = |t: &Ty, here: usize| matches!(t, Ty::Def(d) if b.defs.get(*d).is_some_and(|o| o.closed && o.unit != here));
    fn holds(prog: &Program, t: &Ty, here: usize, depth: u32) -> bool {
        let Ty::Def(d) = t else { return false };
        let o = prog.shared.border.defs[*d];
        if o.closed && o.unit != here {
            return true;
        }
        if depth > 64 {
            return true;
        }
        match &prog.defs[*d].kind {
            DefKind::Record { fields, .. } => {
                fields.iter().any(|f| holds(prog, &f.1, here, depth + 1))
            }
            DefKind::Enum { variants } => variants
                .iter()
                .any(|v| v.1.iter().any(|f| holds(prog, f, here, depth + 1))),
            DefKind::Range { .. } | DefKind::New { .. } => false,
        }
    }
    for (f, o) in prog.functions.iter().zip(&b.fns) {
        let here = o.unit;
        let inv = f.kind == FnKind::Invariant;
        if here > 0 && !matches!(f.kind, FnKind::User | FnKind::Invariant) {
            return fail(
                "E0201",
                "this kind of function cannot come from a library",
                f.pos,
            );
        }
        for i in f.blocks.iter().flat_map(|b| &b.insts) {
            let k = &i.kind;
            if let InstKind::Call { callee, .. } = k {
                match callee {
                    Callee::Fn(t) | Callee::Locked(_, t) => {
                        let to = b.fns[*t];
                        if prog.functions[*t].kind != FnKind::Invariant && to.unit != here {
                            if !to.public {
                                return fail(
                                    "E0101",
                                    "call of a private function of another container",
                                    i.pos,
                                );
                            }
                            if !b.units[here].uses.contains(&to.unit) {
                                return fail(
                                    "E0101",
                                    "call into a container that is not used",
                                    i.pos,
                                );
                            }
                        }
                    }
                    Callee::Sys(Sys::Io(op, area)) => {
                        if let Some(id) = op.permission() {
                            let g = Grant {
                                id: id.into(),
                                area: op.has_area().then(|| area.clone()),
                            };
                            if !b.units[here].permissions.contains(&g) {
                                return fail(
                                    "E0601",
                                    "the container of this call has no such permission",
                                    i.pos,
                                );
                            }
                        }
                    }
                    Callee::Sys(Sys::Send(_) | Sys::Receive(_) | Sys::Select(_)) if here > 0 => {
                        return fail("E0201", "a library cannot use channels", i.pos);
                    }
                    Callee::Sys(
                        Sys::Now | Sys::Tick | Sys::Send(_) | Sys::Receive(_) | Sys::Select(_),
                    )
                    | Callee::Builtin(_) => {}
                }
            }
            if inv {
                continue;
            }
            let places = k
                .ops()
                .into_iter()
                .filter_map(|o| o.place())
                .chain(k.dst())
                .chain(k.inspected());
            for p in places {
                for j in 0..p.proj.len() {
                    let q = Place {
                        slot: p.slot,
                        proj: p.proj[..j].to_vec(),
                    };
                    if prog.place_ty(f, &q).is_some_and(|t| closed(&t, here)) {
                        return fail(
                            "E0101",
                            "access to a private type of another container",
                            i.pos,
                        );
                    }
                }
            }
            let opened = match k {
                InstKind::Make { dst, .. } => Some(dst),
                InstKind::IsVariant { place, .. } => Some(place),
                InstKind::Cmp { a, .. } => {
                    if a.place()
                        .and_then(|p| prog.place_ty(f, p))
                        .is_some_and(|t| holds(prog, &t, here, 0))
                    {
                        return fail(
                            "E0201",
                            "comparison of a private type of another container",
                            i.pos,
                        );
                    }
                    None
                }
                InstKind::Assign { .. }
                | InstKind::Borrow { .. }
                | InstKind::Slice { .. }
                | InstKind::Len { .. }
                | InstKind::Arith { .. }
                | InstKind::Float { .. }
                | InstKind::Not { .. }
                | InstKind::Convert { .. }
                | InstKind::Call { .. }
                | InstKind::Drop { .. }
                | InstKind::End { .. }
                | InstKind::CheckRange { .. }
                | InstKind::CheckOverflow { .. }
                | InstKind::CheckDivZero { .. }
                | InstKind::CheckBounds { .. }
                | InstKind::Check { .. }
                | InstKind::Jump(_)
                | InstKind::Branch { .. }
                | InstKind::Return(_)
                | InstKind::Fault(_) => None,
            };
            if opened
                .and_then(|p| prog.place_ty(f, p))
                .is_some_and(|t| closed(&t, here))
            {
                return fail(
                    "E0101",
                    "access to a private type of another container",
                    i.pos,
                );
            }
        }
    }
    Ok(())
}

/// A borrowed place. The path stops at the first index (`M29`).
#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd)]
enum Root {
    Slot(usize),
    /// What parameter `i` points to.
    Param(usize),
}

#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd)]
struct Loc {
    root: Root,
    path: Vec<(usize, usize)>,
}

impl Loc {
    fn overlaps(&self, o: &Loc) -> bool {
        self.root == o.root && self.path.iter().zip(&o.path).all(|(a, b)| a == b)
    }
    fn then(&self, rest: &[(usize, usize)]) -> Loc {
        let mut l = self.clone();
        l.path.extend_from_slice(rest);
        l
    }
}

#[derive(Clone, Debug)]
struct Loan {
    loc: Loc,
    mutable: bool,
    /// Loans this one may have been borrowed through.
    parents: BTreeSet<usize>,
    /// Loans this one was borrowed through on every path.
    sure: BTreeSet<usize>,
    /// Loans that may stand both above and below this one, because of a loop.
    tangled: BTreeSet<usize>,
}

#[derive(Clone, Default, PartialEq)]
struct State {
    moved: BTreeSet<usize>,
    /// Loans each slot may hold.
    holds: BTreeMap<usize, BTreeSet<usize>>,
    /// Where the value in each slot was last stored.
    stored: BTreeMap<usize, BTreeSet<Pos>>,
}

impl State {
    fn merge(&mut self, o: &State) -> bool {
        let mut ch = false;
        for m in &o.moved {
            ch |= self.moved.insert(*m);
        }
        for (k, v) in &o.holds {
            let e = self.holds.entry(*k).or_default();
            for x in v {
                ch |= e.insert(*x);
            }
        }
        for (k, v) in &o.stored {
            let e = self.stored.entry(*k).or_default();
            for x in v {
                ch |= e.insert(*x);
            }
        }
        ch
    }
    fn of(&self, s: usize) -> BTreeSet<usize> {
        self.holds.get(&s).cloned().unwrap_or_default()
    }
}

/// Splits a place into the slot, whether it goes through a reference, and the path.
fn split(f: &Function, p: &Place, whole: bool) -> (bool, Vec<(usize, usize)>) {
    let mut through = false;
    let mut rest: &[Proj] = &p.proj;
    if f.slots[p.slot].ty.is_slice() && !whole {
        through = true;
    } else if let Some(i) = rest.iter().position(|x| *x == Proj::Deref) {
        through = true;
        rest = &rest[i + 1..];
    }
    let mut path = Vec::new();
    for x in rest {
        match x {
            Proj::Field(i) => path.push((0, *i)),
            Proj::Variant(v, i) => path.push((v + 1, *i)),
            Proj::Index(_) | Proj::Deref => break,
        }
    }
    (through, path)
}

fn uses(k: &InstKind) -> Vec<usize> {
    let mut u = Vec::new();
    for o in k.ops() {
        if let Some(p) = o.place() {
            u.push(p.slot);
        }
    }
    if let Some(p) = k.inspected() {
        u.push(p.slot);
    }
    if let Some(d) = k.dst() {
        if !d.proj.is_empty() {
            u.push(d.slot);
        }
    }
    u
}

fn defines(k: &InstKind) -> Option<usize> {
    k.dst().filter(|d| d.proj.is_empty()).map(|d| d.slot)
}

struct C<'a> {
    prog: &'a Program,
    f: &'a Function,
    loans: Vec<Loan>,
    ids: BTreeMap<(usize, usize, Loc, bool), usize>,
    internal: BTreeSet<usize>,
    grew: bool,
    errs: Vec<Fail>,
    report: bool,
}

fn check_fn(prog: &Program, f: &Function) -> Result<(), Fail> {
    let nb = f.blocks.len();
    if prog.needs_secret() {
        for i in f.blocks.iter().flat_map(|b| &b.insts) {
            if let Err(m) = prog.keeps_secrets(f, &i.kind) {
                let code = if m == "copy of a secret" {
                    "E0301"
                } else if m == "secret passed to output" {
                    "E0305"
                } else if m.contains("named") {
                    "E0304"
                } else {
                    "E0201"
                };
                return Err((code, m.into(), i.pos));
            }
        }
    }
    let mut internal = BTreeSet::new();
    for b in &f.blocks {
        for i in &b.insts {
            if let InstKind::Call {
                callee: Callee::Fn(n),
                args,
                ..
            } = &i.kind
            {
                if prog.functions[*n].kind == FnKind::Invariant {
                    internal.extend(args.iter().filter_map(|a| a.place()).map(|p| p.slot));
                }
            }
        }
    }
    let mut c = C {
        prog,
        f,
        loans: vec![],
        ids: BTreeMap::new(),
        internal,
        grew: false,
        errs: vec![],
        report: false,
    };
    let mut start = State::default();
    for (i, slot) in f.slots[..f.params].iter().enumerate() {
        let t = &slot.ty;
        if t.tracks() {
            let id = c.loan(
                (usize::MAX, i),
                Loc {
                    root: Root::Param(i),
                    path: vec![],
                },
                t.has_mut_ref(),
            );
            start.holds.insert(i, BTreeSet::from([id]));
        }
    }
    let mut outside = vec![false; nb];
    let mut entry = region(&mut c, 0, start, &outside)?;
    for d in &f.dead {
        if d.to >= nb || d.from >= nb || d.at > f.blocks[d.from].insts.len() {
            return Err(("E0302", "unreachable code cannot be checked".into(), f.pos));
        }
    }
    // Unreachable code starts with the state before the code left its block.
    // Each region is checked alone, so that it cannot change the live code.
    for d in &f.dead {
        if entry[d.to].is_some() {
            continue;
        }
        let mut st: Option<State> = None;
        for x in f.dead.iter().filter(|x| x.to == d.to) {
            let Some(mut s) = entry[x.from].clone() else {
                continue;
            };
            for (n, i) in f.blocks[x.from].insts[..x.at].iter().enumerate() {
                c.inst((x.from, n), i, &mut s, &BTreeSet::new());
            }
            match &mut st {
                Some(e) => {
                    e.merge(&s);
                }
                None => st = Some(s),
            }
        }
        let Some(st) = st else { continue };
        for (o, e) in outside.iter_mut().zip(&entry) {
            *o = e.is_some();
        }
        for (e, n) in entry.iter_mut().zip(region(&mut c, d.to, st, &outside)?) {
            if n.is_some() {
                *e = n;
            }
        }
    }
    // The first error met along the paths is reported. Later ones often follow from it.
    match c.errs.into_iter().next() {
        Some(e) => Err(e),
        None => Ok(()),
    }
}

fn region(
    c: &mut C,
    root: usize,
    start: State,
    outside: &[bool],
) -> Result<Vec<Option<State>>, Fail> {
    let f = c.f;
    let nb = f.blocks.len();
    let next = |b: usize| -> Vec<usize> {
        let mut s = f.blocks[b]
            .insts
            .last()
            .map(|x| x.kind.succ())
            .unwrap_or_default();
        s.retain(|x| !outside[*x]);
        s
    };
    c.report = false;
    // Reachable blocks in reverse postorder.
    let mut order = Vec::new();
    let mut seen = outside.to_vec();
    let mut stack = vec![(root, 0usize)];
    seen[root] = true;
    while let Some((b, i)) = stack.pop() {
        let succ = next(b);
        if i < succ.len() {
            stack.push((b, i + 1));
            let s = succ[i];
            if !seen[s] {
                seen[s] = true;
                stack.push((s, 0));
            }
        } else {
            order.push(b);
        }
    }
    order.reverse();

    // Liveness.
    let step = |k: &InstKind, live: &mut BTreeSet<usize>| {
        if let Some(d) = defines(k) {
            live.remove(&d);
        }
        for u in uses(k) {
            if f.slots[u].ty.tracks() {
                live.insert(u);
            }
        }
    };
    let mut live_in: Vec<BTreeSet<usize>> = vec![BTreeSet::new(); nb];
    let out_of = |b: usize, live_in: &Vec<BTreeSet<usize>>| -> BTreeSet<usize> {
        let mut l = BTreeSet::new();
        for s in next(b) {
            l.extend(live_in[s].iter().copied());
        }
        l
    };
    loop {
        let mut changed = false;
        for &b in order.iter().rev() {
            let mut l = out_of(b, &live_in);
            for i in f.blocks[b].insts.iter().rev() {
                step(&i.kind, &mut l);
            }
            if l != live_in[b] {
                live_in[b] = l;
                changed = true;
            }
        }
        if !changed {
            break;
        }
    }

    let mut entry: Vec<Option<State>> = vec![None; nb];
    entry[root] = Some(start);
    let mut rounds = 0;
    loop {
        rounds += 1;
        if rounds > 1000 {
            return Err((
                "E0302",
                "ownership in this function cannot be proved".into(),
                f.pos,
            ));
        }
        let mut changed = false;
        for &b in &order {
            let Some(mut st) = entry[b].clone() else {
                continue;
            };
            for (n, i) in f.blocks[b].insts.iter().enumerate() {
                c.inst((b, n), i, &mut st, &BTreeSet::new());
            }
            for s in next(b) {
                match &mut entry[s] {
                    Some(e) => changed |= e.merge(&st),
                    e @ None => {
                        *e = Some(st.clone());
                        changed = true;
                    }
                }
            }
        }
        if !changed && !std::mem::take(&mut c.grew) {
            break;
        }
        c.grew = false;
    }
    c.settle();
    // First look for errors that need no second turn of a loop.
    let mut rank = vec![0; nb];
    for (r, &b) in order.iter().enumerate() {
        rank[b] = r;
    }
    let mut first: Vec<Option<State>> = vec![None; nb];
    first[root] = entry[root].clone();
    for &b in &order {
        let Some(mut st) = first[b].clone() else {
            continue;
        };
        for (n, i) in f.blocks[b].insts.iter().enumerate() {
            c.inst((b, n), i, &mut st, &BTreeSet::new());
        }
        for s in next(b) {
            if rank[s] > rank[b] {
                match &mut first[s] {
                    Some(e) => {
                        e.merge(&st);
                    }
                    e @ None => *e = Some(st.clone()),
                }
            }
        }
    }
    c.report = true;
    for states in [&first, &entry] {
        if !c.errs.is_empty() {
            break;
        }
        for &b in &order {
            let Some(mut st) = states[b].clone() else {
                continue;
            };
            let insts = &f.blocks[b].insts;
            let mut after = vec![BTreeSet::new(); insts.len()];
            let mut l = out_of(b, &live_in);
            for (n, i) in insts.iter().enumerate().rev() {
                after[n] = l.clone();
                step(&i.kind, &mut l);
            }
            for (n, i) in insts.iter().enumerate() {
                c.inst((b, n), i, &mut st, &after[n]);
            }
        }
    }
    c.report = false;
    Ok(entry)
}

#[derive(Clone, Copy, PartialEq)]
enum Acc {
    Read,
    Write,
    Move,
}

impl C<'_> {
    fn fail(&mut self, code: &'static str, msg: &str, pos: Pos) {
        if self.report {
            self.errs.push((code, msg.into(), pos));
        }
    }

    fn loan(&mut self, at: (usize, usize), loc: Loc, mutable: bool) -> usize {
        let key = (at.0, at.1, loc.clone(), mutable);
        if let Some(i) = self.ids.get(&key) {
            return *i;
        }
        self.loans.push(Loan {
            loc,
            mutable,
            parents: BTreeSet::new(),
            sure: BTreeSet::new(),
            tangled: BTreeSet::new(),
        });
        self.ids.insert(key, self.loans.len() - 1);
        self.loans.len() - 1
    }

    /// Finds reborrows that a loop puts above and below each other.
    fn settle(&mut self) {
        let n = self.loans.len();
        loop {
            let mut ch = false;
            for i in 0..n {
                let up: Vec<usize> = self.loans[i]
                    .parents
                    .iter()
                    .flat_map(|p| self.loans[*p].parents.iter().copied())
                    .collect();
                for u in up {
                    ch |= self.loans[i].parents.insert(u);
                }
            }
            if !ch {
                break;
            }
        }
        for i in 0..n {
            let t: BTreeSet<usize> = self.loans[i]
                .parents
                .iter()
                .copied()
                .filter(|j| *j != i && self.loans[*j].parents.contains(&i))
                .collect();
            self.loans[i].sure.retain(|j| *j != i && !t.contains(j));
            self.loans[i].tangled = t;
        }
    }

    fn name(&self, s: usize) -> String {
        let sl = &self.f.slots[s];
        if sl.temp {
            "this value".into()
        } else {
            sl.name.to_string()
        }
    }

    /// Loans that are in use after the current instruction, except those held by `skip`.
    fn active(
        &self,
        st: &State,
        live: &BTreeSet<usize>,
        skip: Option<usize>,
        extra: &BTreeSet<usize>,
    ) -> BTreeSet<usize> {
        let mut a = extra.clone();
        for s in live {
            if Some(*s) != skip {
                if let Some(h) = st.holds.get(s) {
                    a.extend(h.iter().copied());
                }
            }
        }
        a
    }

    fn access(&mut self, st: &State, p: &Place, acc: Acc, act: &BTreeSet<usize>, pos: Pos) {
        self.access_as(st, p, acc, act, pos, false)
    }

    fn access_as(
        &mut self,
        st: &State,
        p: &Place,
        acc: Acc,
        act: &BTreeSet<usize>,
        pos: Pos,
        whole: bool,
    ) {
        if !self.report {
            return;
        }
        if st.moved.contains(&p.slot) {
            let m = format!("{} is used after it was moved", self.name(p.slot));
            self.fail("E0301", &m, pos);
            return;
        }
        let (through, path) = split(self.f, p, whole);
        let (locs, mine): (Vec<Loc>, BTreeSet<usize>) = if through {
            let mine = st.of(p.slot);
            let locs = mine
                .iter()
                .map(|l| self.loans[*l].loc.then(&path))
                .collect();
            let mut ok = mine.clone();
            let mut sure: Option<BTreeSet<usize>> = None;
            for l in &mine {
                let s = &self.loans[*l].sure;
                sure = Some(match sure {
                    Some(x) => x.intersection(s).copied().collect(),
                    None => s.clone(),
                });
            }
            ok.extend(sure.unwrap_or_default());
            (locs, ok)
        } else {
            (
                vec![Loc {
                    root: Root::Slot(p.slot),
                    path,
                }],
                BTreeSet::new(),
            )
        };
        for l in act {
            if mine.contains(l) {
                continue;
            }
            let loan = &self.loans[*l];
            if mine.iter().any(|m| self.loans[*m].tangled.contains(l)) {
                let m = format!(
                    "the order of reborrows of {} in a loop cannot be proved",
                    self.name(p.slot)
                );
                self.fail("E0302", &m, pos);
                return;
            }
            if (acc != Acc::Read || loan.mutable) && locs.iter().any(|x| x.overlaps(&loan.loc)) {
                let m = format!("{} is used while it is borrowed", self.name(p.slot));
                self.fail("E0302", &m, pos);
                return;
            }
        }
    }

    /// Loans that a new reference to `p` carries.
    fn borrow(
        &mut self,
        at: (usize, usize),
        st: &State,
        p: &Place,
        mutable: bool,
    ) -> BTreeSet<usize> {
        let (through, path) = split(self.f, p, false);
        if !through {
            let id = self.loan(
                at,
                Loc {
                    root: Root::Slot(p.slot),
                    path,
                },
                mutable,
            );
            return BTreeSet::from([id]);
        }
        let mut out = BTreeSet::new();
        for l in st.of(p.slot) {
            let parent = self.loans[l].clone();
            if !parent.mutable {
                out.insert(l);
            } else {
                let fresh = self.loans.len();
                let id = self.loan(at, parent.loc.then(&path), mutable);
                let mut may = parent.parents.clone();
                may.insert(l);
                let mut sure = parent.sure.clone();
                sure.insert(l);
                let me = &mut self.loans[id];
                let before = (me.parents.len(), me.sure.len());
                me.parents.extend(may);
                if id == fresh {
                    me.sure = sure;
                } else {
                    me.sure.retain(|x| sure.contains(x));
                }
                self.grew |= before != (me.parents.len(), me.sure.len());
                out.insert(id);
            }
        }
        out
    }

    fn carried(&self, st: &State, o: &Op) -> BTreeSet<usize> {
        match o.place() {
            Some(p) => {
                if self.prog.place_ty(self.f, p).is_some_and(|t| t.tracks()) {
                    st.of(p.slot)
                } else {
                    BTreeSet::new()
                }
            }
            None => BTreeSet::new(),
        }
    }

    fn read_op(&mut self, st: &mut State, o: &Op, act: &BTreeSet<usize>, pos: Pos) {
        match o {
            Op::Load(p) => self.access_as(st, p, Acc::Read, act, pos, p.proj.is_empty()),
            Op::Move(p) => {
                let partial = p.proj.iter().any(|x| match x {
                    Proj::Variant(..) | Proj::Field(_) => false,
                    Proj::Deref | Proj::Index(_) => true,
                }) || (!p.proj.is_empty() && !self.f.slots[p.slot].temp);
                if partial {
                    self.fail(
                        "E0301",
                        "cannot move a value out of a field, an element or a reference",
                        pos,
                    );
                    return;
                }
                self.access_as(st, p, Acc::Move, act, pos, p.proj.is_empty());
                if p.proj.is_empty() {
                    st.moved.insert(p.slot);
                    st.holds.remove(&p.slot);
                }
            }
            Op::Const(_) => {}
        }
    }

    fn inst(&mut self, at: (usize, usize), i: &Inst, st: &mut State, live: &BTreeSet<usize>) {
        let pos = i.pos;
        let none = BTreeSet::new();
        let act = if self.report {
            self.active(st, live, None, &none)
        } else {
            BTreeSet::new()
        };
        let mut new: BTreeSet<usize> = BTreeSet::new();
        let internal =
            |p: &Place| self.f.slots[p.slot].temp && self.f.slots[p.slot].name == "invariant";
        if i.kind.dst().is_some_and(internal) || i.kind.inspected().is_some_and(internal) {
            return;
        }
        match &i.kind {
            // Invariant checks are made by the compiler and only read.
            InstKind::Borrow { dst, .. } if self.internal.contains(&dst.slot) => {}
            InstKind::Call {
                callee: Callee::Fn(n),
                ..
            } if self.prog.functions[*n].kind == FnKind::Invariant => {}
            InstKind::Assign { dst, src } => {
                new = self.carried(st, src);
                // Overwriting a whole slot ends what that slot held.
                let a = if self.report && dst.proj.is_empty() {
                    let mut a = self.active(st, live, Some(dst.slot), &new);
                    if src.place().is_some_and(|p| p.slot == dst.slot) {
                        a.extend(st.of(dst.slot));
                    }
                    a
                } else {
                    act.clone()
                };
                self.read_op(st, src, &a, pos);
                if dst.proj.is_empty() {
                    st.moved.remove(&dst.slot);
                    self.access_as(st, dst, Acc::Write, &a, pos, true);
                } else {
                    self.access(st, dst, Acc::Write, &act, pos);
                }
            }
            InstKind::Make { fields, .. } => {
                let mut a = act.clone();
                for o in fields {
                    let c = self.carried(st, o);
                    self.read_op(st, o, &a, pos);
                    a.extend(c.iter().copied());
                    new.extend(c);
                }
            }
            InstKind::Call { dst, callee, args } => {
                let mut a = act.clone();
                let mut all = Vec::new();
                for o in args {
                    let c = self.carried(st, o);
                    self.read_op(st, o, &a, pos);
                    // Two arguments must not share a `&mut` loan.
                    if self.report
                        && c.iter().any(|l| {
                            self.loans[*l].mutable
                                && all.iter().any(|x: &BTreeSet<usize>| x.contains(l))
                        })
                    {
                        self.fail("E0302", "the same &mut reference is passed twice", pos);
                    }
                    a.extend(c.iter().copied());
                    all.push(c);
                }
                let tracks = self.f.slots[dst.slot].ty.tracks();
                let from = match callee {
                    Callee::Fn(n) => {
                        let g = &self.prog.functions[*n];
                        if g.ret.has_ref() && g.ret_from.is_none() {
                            self.fail("E0303", "the source of this reference is unknown", pos);
                        }
                        g.ret_from
                    }
                    Callee::Locked(_, n) => {
                        if self.prog.functions[*n].ret.tracks() {
                            self.fail("E0303", "a protected object cannot return a reference", pos);
                        }
                        None
                    }
                    Callee::Sys(Sys::Now | Sys::Tick | Sys::Select(_) | Sys::Io(..)) => None,
                    Callee::Sys(Sys::Send(c) | Sys::Receive(c)) => {
                        if self.prog.shared.channels[*c].ty.tracks() {
                            self.fail("E0303", "a channel cannot carry a reference", pos);
                        }
                        None
                    }
                    Callee::Builtin(b) => b.returns_ref().then_some(0),
                };
                if tracks {
                    if let Some(c) = from.and_then(|n| all.get(n)) {
                        new = c.clone();
                    }
                }
            }
            InstKind::Borrow { place, mutable, .. } => {
                self.access(
                    st,
                    place,
                    if *mutable { Acc::Write } else { Acc::Read },
                    &act,
                    pos,
                );
                new = self.borrow(at, st, place, *mutable);
                // The same instruction may have made a loan on an earlier turn of a loop.
                if self.report
                    && *mutable
                    && new
                        .iter()
                        .any(|l| self.loans[*l].mutable && act.contains(l))
                {
                    self.fail(
                        "E0302",
                        "a &mut reference from an earlier turn of the loop is still in use",
                        pos,
                    );
                }
            }
            InstKind::Slice { place, .. } => {
                self.access(st, place, Acc::Read, &act, pos);
                new = self.borrow(at, st, place, false);
            }
            InstKind::Len { place, .. }
            | InstKind::IsVariant { place, .. }
            | InstKind::CheckBounds { place, .. } => {
                self.access(st, place, Acc::Read, &act, pos);
            }
            InstKind::Drop { slot } | InstKind::End { slot } => {
                if self.report {
                    for h in live {
                        if h == slot {
                            continue;
                        }
                        for l in st.of(*h) {
                            if self.loans[l].loc.root == Root::Slot(*slot) {
                                let where_ = st
                                    .stored
                                    .get(h)
                                    .and_then(|s| s.iter().next_back().copied())
                                    .unwrap_or(pos);
                                let m = format!("a reference outlives {}", self.name(*slot));
                                self.fail("E0303", &m, where_);
                            }
                        }
                    }
                }
                st.holds.remove(slot);
                st.moved.remove(slot);
                st.stored.remove(slot);
                return;
            }
            InstKind::Return(o) => {
                if self.report {
                    for l in self.carried(st, o) {
                        let ok = match (&self.loans[l].loc.root, self.f.ret_from) {
                            (Root::Param(p), Some(q)) => *p == q,
                            (Root::Param(_), None) | (Root::Slot(_), Some(_) | None) => false,
                        };
                        if !ok {
                            let w = o
                                .place()
                                .and_then(|p| st.stored.get(&p.slot))
                                .and_then(|s| s.iter().next_back().copied())
                                .unwrap_or(pos);
                            self.fail("E0303", "this reference cannot be returned", w);
                        }
                    }
                }
                if let Some(p) = o.place() {
                    self.access_as(st, p, Acc::Read, &none, pos, true);
                }
                return;
            }
            k @ (InstKind::Arith { .. }
            | InstKind::Float { .. }
            | InstKind::Not { .. }
            | InstKind::Cmp { .. }
            | InstKind::Convert { .. }
            | InstKind::CheckRange { .. }
            | InstKind::CheckOverflow { .. }
            | InstKind::CheckDivZero { .. }
            | InstKind::Check { .. }
            | InstKind::Jump(_)
            | InstKind::Branch { .. }
            | InstKind::Fault(_)) => {
                for o in k.ops() {
                    self.read_op(st, o, &act, pos);
                }
            }
        }
        if let Some(d) = i.kind.dst() {
            if d.proj.is_empty() {
                st.moved.remove(&d.slot);
                if new.is_empty() {
                    st.holds.remove(&d.slot);
                    st.stored.remove(&d.slot);
                } else {
                    st.holds.insert(d.slot, new);
                    st.stored.insert(d.slot, BTreeSet::from([pos]));
                }
            } else if !new.is_empty() {
                st.holds.entry(d.slot).or_default().extend(new);
                st.stored.insert(d.slot, BTreeSet::from([pos]));
            }
        }
    }
}
