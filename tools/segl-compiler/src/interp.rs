//! Runs SIR without producing machine code.

use crate::error::Error;
use crate::sir::*;
use crate::sircheck::INTERNAL;

#[path = "sched.rs"]
mod sched;
pub use sched::Order;
use sched::{Out, Sched};

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TestResult {
    pub name: String,
    pub ok: bool,
    pub fault: Option<String>,
}

/// How a run of `main` ended.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum End {
    Normal,
    Failed,
    Fault(String),
}

#[derive(Clone, Debug)]
enum Val {
    Gone,
    Unit,
    Bool(bool),
    Int(i128),
    Float(u64, FloatK),
    Str(Buf<u8>),
    List(Buf<Val>),
    Enum(usize, Vec<Val>),
    Secret(Box<Val>),
    Ref(Addr),
    Slice(Addr, usize, usize),
}

/// Contents of a string or a list, and the allocation that holds them.
#[derive(Clone, Debug)]
struct Buf<T> {
    items: Vec<T>,
    /// 0 when nothing is allocated.
    id: usize,
}

impl<T> From<Vec<T>> for Buf<T> {
    fn from(items: Vec<T>) -> Self {
        Buf { items, id: 0 }
    }
}
impl<T: PartialEq> PartialEq for Buf<T> {
    fn eq(&self, o: &Self) -> bool {
        self.items == o.items
    }
}
impl<T> std::ops::Deref for Buf<T> {
    type Target = Vec<T>;
    fn deref(&self) -> &Vec<T> {
        &self.items
    }
}
impl<T> std::ops::DerefMut for Buf<T> {
    fn deref_mut(&mut self) -> &mut Vec<T> {
        &mut self.items
    }
}

/// What a run did with memory. Only tests ask for the list of drops.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct Trace {
    /// Names of the variables that were dropped, in order.
    pub drops: Vec<String>,
    pub allocations: usize,
    /// Allocations still held.
    pub live: usize,
    /// Missed starts of `loop every` (`P8`).
    pub missed: u64,
    /// Secrets that were overwritten (`M38`).
    pub wiped: usize,
}

impl PartialEq for Val {
    fn eq(&self, o: &Val) -> bool {
        match (self, o) {
            (Val::Gone, Val::Gone) | (Val::Unit, Val::Unit) => true,
            (Val::Bool(a), Val::Bool(b)) => a == b,
            (Val::Int(a), Val::Int(b)) => a == b,
            (Val::Float(a, k), Val::Float(b, _)) => k.get(*a) == k.get(*b),
            (Val::Str(a), Val::Str(b)) => a == b,
            (Val::List(a), Val::List(b)) => a == b,
            (Val::Secret(a), Val::Secret(b)) => same_secret(a, b),
            (Val::Enum(s, a), Val::Enum(t, b)) => s == t && a == b,
            (Val::Ref(a), Val::Ref(b)) => a == b,
            (Val::Slice(a, b, c), Val::Slice(x, y, z)) => (a, b, c) == (x, y, z),
            _ => false,
        }
    }
}

/// Overwrites a value as far as safe Rust allows (`M41`).
fn wipe(v: &mut Val) {
    match v {
        Val::Str(s) => {
            s.items.fill(0);
            std::hint::black_box(&s.items);
        }
        Val::List(l) => l.items.iter_mut().for_each(wipe),
        Val::Enum(_, l) => l.iter_mut().for_each(wipe),
        Val::Secret(x) => wipe(x),
        _ => {}
    }
    *v = Val::Gone;
    std::hint::black_box(v);
}

/// Looks at every part of two secrets of equal length (`M37`).
fn same_secret(a: &Val, b: &Val) -> bool {
    fn diff(a: &Val, b: &Val) -> u128 {
        match (a, b) {
            (Val::Int(x), Val::Int(y)) => (*x ^ *y) as u128,
            (Val::Bool(x), Val::Bool(y)) => (*x ^ *y) as u128,
            (Val::List(x), Val::List(y)) => x
                .iter()
                .zip(y.iter())
                .fold(0, |d, (x, y)| d | std::hint::black_box(diff(x, y))),
            _ => 1,
        }
    }
    match (a, b) {
        (Val::Str(x), Val::Str(y)) => {
            x.len() == y.len()
                && x.iter()
                    .zip(y.iter())
                    .fold(0u8, |d, (x, y)| d | std::hint::black_box(x ^ y))
                    == 0
        }
        (Val::List(x), Val::List(y)) => x.len() == y.len() && diff(a, b) == 0,
        _ => diff(a, b) == 0,
    }
}

#[derive(Clone, Debug, PartialEq)]
struct Addr {
    frame: usize,
    slot: usize,
    path: Vec<usize>,
}

enum Stop {
    Fault(Fault, Pos),
    Bug(&'static str),
}
type R<T> = Result<T, Stop>;

fn bug<T>(m: &'static str) -> R<T> {
    Err(Stop::Bug(m))
}

struct Frame {
    f: usize,
    slots: Vec<Val>,
    block: usize,
    pc: usize,
    ret: Option<Addr>,
}

struct M<'a> {
    prog: &'a Program,
    frames: Vec<Frame>,
    trace: Trace,
    record: bool,
    live: std::collections::HashSet<usize>,
    objects: Vec<Val>,
    sched: Sched,
    secrets: bool,
}

pub fn run_sir(prog: &Program) -> Result<Vec<TestResult>, Vec<Error>> {
    let mut out = Vec::new();
    for (i, f) in prog.functions.iter().enumerate() {
        if f.kind == FnKind::Test {
            out.push(run_test(prog, i)?);
        }
    }
    Ok(out)
}

pub fn run_one(prog: &Program, name: &str) -> Result<TestResult, Vec<Error>> {
    match prog
        .functions
        .iter()
        .position(|f| f.kind == FnKind::Test && f.name == name)
    {
        Some(i) => run_test(prog, i),
        None => Err(vec![Error::new(
            "",
            format!("unknown test {name}"),
            prog.path.clone(),
            1,
            1,
        )]),
    }
}

fn run_test(prog: &Program, i: usize) -> Result<TestResult, Vec<Error>> {
    let name = prog.functions[i].name.clone();
    Ok(match run(prog, i)? {
        Ok(_) => TestResult {
            name,
            ok: true,
            fault: None,
        },
        Err(f) => TestResult {
            name,
            ok: false,
            fault: Some(f),
        },
    })
}

pub fn run_main(prog: &Program) -> Result<End, Vec<Error>> {
    let Some(i) = prog.main else {
        return Err(vec![Error::new(
            "E0901",
            "missing main",
            prog.path.clone(),
            1,
            1,
        )]);
    };
    Ok(match run(prog, i)? {
        Ok(Val::Enum(1, _)) => End::Failed,
        Ok(_) => End::Normal,
        Err(f) => End::Fault(f),
    })
}

fn run(prog: &Program, i: usize) -> Result<Result<Val, String>, Vec<Error>> {
    run_with(prog, i, false).map(|x| x.0)
}

/// Runs one function without parameters and records its drops and allocations.
pub fn trace(prog: &Program, i: usize) -> Result<Trace, Vec<Error>> {
    if prog.functions.get(i).is_none_or(|f| f.params != 0) {
        return Err(vec![Error::new(
            INTERNAL,
            "no such entry",
            prog.path.clone(),
            1,
            1,
        )]);
    }
    run_with(prog, i, true).map(|x| x.1)
}

type Ran = (Result<Val, String>, Trace);

/// Runs one function without parameters, with the tasks in the given order.
pub fn run_in_order(prog: &Program, i: usize, order: Order) -> Result<End, Vec<Error>> {
    if prog.functions.get(i).is_none_or(|f| f.params != 0) {
        return Err(vec![Error::new(
            INTERNAL,
            "no such entry",
            prog.path.clone(),
            1,
            1,
        )]);
    }
    Ok(match run_ordered(prog, i, false, order)?.0 {
        Ok(Val::Enum(1, _)) => End::Failed,
        Ok(_) => End::Normal,
        Err(f) => End::Fault(f),
    })
}

fn run_with(prog: &Program, i: usize, record: bool) -> Result<Ran, Vec<Error>> {
    run_ordered(prog, i, record, Order::default())
}

fn run_ordered(prog: &Program, i: usize, record: bool, order: Order) -> Result<Ran, Vec<Error>> {
    let mut m = M {
        prog,
        frames: vec![],
        trace: Trace::default(),
        record,
        live: Default::default(),
        objects: vec![],
        sched: Sched::new(order),
        secrets: prog.needs_secret(),
    };
    let end = match m.start(i) {
        Ok(mut v) => m.free(&mut v).and_then(|()| {
            for mut o in std::mem::take(&mut m.objects) {
                m.free(&mut o)?;
            }
            if m.live.is_empty() {
                Ok(v)
            } else {
                bug("memory was not freed")
            }
        }),
        e @ Err(Stop::Fault(..)) => {
            // `F2` and `F5`.
            m.wipe_all();
            e
        }
        e @ Err(_) => e,
    };
    m.trace.live = m.live.len();
    let end = match end {
        Ok(v) => Ok(v),
        Err(Stop::Fault(f, p)) => Err(prog.fault_text(f, p)),
        Err(Stop::Bug(b)) => return Err(vec![Error::new(INTERNAL, b, prog.path.clone(), 1, 1)]),
    };
    Ok((end, m.trace))
}

fn int(v: &Val) -> R<i128> {
    match v {
        Val::Int(i) => Ok(*i),
        _ => bug("expected an integer"),
    }
}
fn boolean(v: &Val) -> R<bool> {
    match v {
        Val::Bool(b) => Ok(*b),
        _ => bug("expected a bool"),
    }
}
/// True when the value holds heap memory.
fn owns(v: &Val) -> bool {
    match v {
        Val::Str(s) => s.id != 0,
        Val::List(l) => l.id != 0 || l.iter().any(owns),
        Val::Enum(_, l) => l.iter().any(owns),
        Val::Secret(_) => true,
        _ => false,
    }
}
fn option(v: Option<Val>) -> Val {
    match v {
        Some(v) => Val::Enum(0, vec![v]),
        None => Val::Enum(1, vec![]),
    }
}

/// Frame number that stands for the protected objects.
const SHARED: usize = usize::MAX;

impl M<'_> {
    fn start(&mut self, i: usize) -> R<Val> {
        for o in &self.prog.shared.objects {
            self.push(o.init, vec![], None);
            let Out::Done(v) = self.exec()? else {
                return bug("start value waits");
            };
            self.objects.push(v);
        }
        self.schedule(i)
    }

    fn push(&mut self, f: usize, args: Vec<Val>, ret: Option<Addr>) {
        let mut slots = vec![Val::Gone; self.prog.functions[f].slots.len()];
        for (i, a) in args.into_iter().enumerate() {
            slots[i] = a;
        }
        self.frames.push(Frame {
            f,
            slots,
            block: 0,
            pc: 0,
            ret,
        });
    }

    fn get(&self, a: &Addr) -> R<&Val> {
        let slots = if a.frame == SHARED {
            Some(&self.objects)
        } else {
            self.frames.get(a.frame).map(|f| &f.slots)
        };
        let mut v = slots
            .and_then(|s| s.get(a.slot))
            .ok_or(Stop::Bug("dangling reference"))?;
        for &i in &a.path {
            v = match v {
                Val::List(l) => l.get(i).ok_or(Stop::Bug("bad path"))?,
                Val::Enum(_, l) => l.get(i).ok_or(Stop::Bug("bad path"))?,
                _ => return bug("bad path"),
            };
        }
        Ok(v)
    }
    fn get_mut(&mut self, a: &Addr) -> R<&mut Val> {
        let slots = if a.frame == SHARED {
            Some(&mut self.objects)
        } else {
            self.frames.get_mut(a.frame).map(|f| &mut f.slots)
        };
        let mut v = slots
            .and_then(|s| s.get_mut(a.slot))
            .ok_or(Stop::Bug("dangling reference"))?;
        for &i in &a.path {
            v = match v {
                Val::List(l) => l.get_mut(i).ok_or(Stop::Bug("bad path"))?,
                Val::Enum(_, l) => l.get_mut(i).ok_or(Stop::Bug("bad path"))?,
                _ => return bug("bad path"),
            };
        }
        Ok(v)
    }

    fn addr(&self, p: &Place) -> R<Addr> {
        let fr = self.frames.len() - 1;
        let mut a = Addr {
            frame: fr,
            slot: p.slot,
            path: vec![],
        };
        for x in &p.proj {
            match x {
                Proj::Deref => match self.get(&a)? {
                    Val::Ref(r) => a = r.clone(),
                    _ => return bug("expected a reference"),
                },
                Proj::Field(i) => a.path.push(*i),
                Proj::Variant(v, i) => match self.get(&a)? {
                    Val::Enum(t, _) if t == v => a.path.push(*i),
                    _ => return bug("wrong variant"),
                },
                Proj::Index(k) => {
                    let i = int(&self.frames[fr].slots[*k])? as usize;
                    match self.get(&a)? {
                        Val::Slice(b, s, n) => {
                            if i >= *n {
                                return bug("index outside slice");
                            }
                            let i = s + i;
                            a = b.clone();
                            a.path.push(i);
                        }
                        _ => a.path.push(i),
                    }
                }
            }
        }
        Ok(a)
    }

    fn read(&self, p: &Place) -> R<&Val> {
        let v = self.get(&self.addr(p)?)?;
        if *v == Val::Gone {
            return bug("read of a moved or unset value");
        }
        Ok(v)
    }
    fn write(&mut self, p: &Place, v: Val) -> R<()> {
        let a = self.addr(p)?;
        *self.get_mut(&a)? = v;
        Ok(())
    }
    /// Writes a new value and refuses to lose heap memory that was there.
    fn overwrite(&mut self, p: &Place, v: Val) -> R<()> {
        let a = self.addr(p)?;
        let mut old = std::mem::replace(self.get_mut(&a)?, v);
        if p.proj.is_empty() {
            if owns(&old) {
                return bug("memory was overwritten without drop");
            }
            return Ok(());
        }
        self.free(&mut old)
    }
    fn alloc(&mut self) -> usize {
        self.trace.allocations += 1;
        self.live.insert(self.trace.allocations);
        self.trace.allocations
    }
    fn free_id(&mut self, id: usize) -> R<()> {
        if id != 0 && !self.live.remove(&id) {
            return bug("memory freed twice");
        }
        Ok(())
    }
    fn free(&mut self, v: &mut Val) -> R<()> {
        match v {
            Val::Str(s) => {
                let id = s.id;
                if self.secrets {
                    wipe(v);
                }
                self.free_id(id)
            }
            Val::List(l) => {
                for x in l.iter_mut() {
                    self.free(x)?;
                }
                self.free_id(l.id)
            }
            Val::Enum(_, l) => l.iter_mut().try_for_each(|x| self.free(x)),
            Val::Secret(x) => {
                self.trace.wiped += 1;
                self.free(x)?;
                wipe(x);
                Ok(())
            }
            _ => Ok(()),
        }
    }
    fn wipe_all(&mut self) {
        let mut all = std::mem::take(&mut self.objects);
        all.extend(self.sched.rest());
        for f in std::mem::take(&mut self.frames) {
            all.extend(f.slots);
        }
        for mut v in all {
            let _ = self.free(&mut v);
        }
    }
    fn too_long(&self, b: Builtin, vs: &[Val]) -> R<bool> {
        let [Val::Ref(a), x] = vs else {
            return Ok(false);
        };
        Ok(match (b, self.get(a)?, x) {
            (Builtin::VecPush, Val::List(l), _) => l.len() + 1 > crate::MAX_ITEMS,
            (Builtin::StrPush, Val::Str(s), Val::Str(x)) => s.len() + x.len() > crate::MAX_ITEMS,
            _ => false,
        })
    }
    fn op(&mut self, o: &Op) -> R<Val> {
        Ok(match o {
            Op::Const(Const::Unit) => Val::Unit,
            Op::Const(Const::Bool(b)) => Val::Bool(*b),
            Op::Const(Const::Int(i, _)) => Val::Int(*i),
            Op::Const(Const::Float(v, k)) => Val::Float(*v, *k),
            Op::Const(Const::Str(s)) => Val::Str(s.clone().into_bytes().into()),
            Op::Load(p) => self.read(p)?.clone(),
            Op::Move(p) => {
                let a = self.addr(p)?;
                let v = std::mem::replace(self.get_mut(&a)?, Val::Gone);
                if v == Val::Gone {
                    return bug("move of a moved or unset value");
                }
                v
            }
        })
    }
    fn op_ty(&self, o: &Op) -> R<Ty> {
        match o {
            Op::Const(Const::Int(_, t)) => Ok(t.clone()),
            Op::Load(p) | Op::Move(p) => self.ty(p),
            _ => bug("expected an integer"),
        }
    }
    /// An index. Values that cannot be valid become -1.
    fn index(&mut self, o: &Op) -> R<i128> {
        let v = self.num(o)?;
        if self.prog.int_kind(&self.op_ty(o)?) == Some(IntK::U128) {
            return Ok(i128::try_from(IntK::U128.raw(v)).unwrap_or(-1));
        }
        Ok(v)
    }
    fn num(&mut self, o: &Op) -> R<i128> {
        int(&self.op(o)?)
    }
    fn len(&self, p: &Place) -> R<usize> {
        match self.read(p)? {
            Val::List(l) => Ok(l.len()),
            Val::Slice(_, _, n) => Ok(*n),
            Val::Str(s) => Ok(s.len()),
            _ => bug("len of this value"),
        }
    }
    fn base(&self, p: &Place) -> R<(Addr, usize, usize)> {
        match self.read(p)? {
            Val::Slice(b, s, n) => Ok((b.clone(), *s, *n)),
            Val::List(l) => Ok((self.addr(p)?, 0, l.len())),
            _ => bug("expected a collection"),
        }
    }
    fn ty(&self, p: &Place) -> R<Ty> {
        let f = &self.prog.functions[self.frames[self.frames.len() - 1].f];
        self.prog.place_ty(f, p).ok_or(Stop::Bug("bad place"))
    }
    fn jump(&mut self, b: usize) {
        let f = self.frames.last_mut().unwrap();
        f.block = b;
        f.pc = 0;
    }

    fn exec(&mut self) -> R<Out> {
        let prog = self.prog;
        loop {
            if self.sched.locked.is_none() {
                if self.sched.left == 0 && (self.sched.many || self.sched.sleeps()) {
                    return Ok(Out::Yield);
                }
                self.sched.left = self.sched.left.saturating_sub(1);
            }
            let fr = self.frames.last_mut().unwrap();
            let inst = prog.functions[fr.f].blocks[fr.block]
                .insts
                .get(fr.pc)
                .ok_or(Stop::Bug("ran off a block"))?;
            fr.pc += 1;
            let fault = |f: Fault| -> R<Out> { Err(Stop::Fault(f, inst.pos)) };
            match &inst.kind {
                InstKind::Assign { dst, src } => {
                    let v = self.op(src)?;
                    self.overwrite(dst, v)?;
                }
                InstKind::Make {
                    dst,
                    variant,
                    fields,
                } => {
                    let mut vs = Vec::with_capacity(fields.len());
                    for o in fields {
                        vs.push(self.op(o)?);
                    }
                    let v = match variant {
                        Some(t) => Val::Enum(*t, vs),
                        None if self.secrets && prog.secret(&self.ty(dst)?).is_some() => {
                            Val::Secret(Box::new(vs.pop().ok_or(Stop::Bug("empty secret"))?))
                        }
                        None => Val::List(vs.into()),
                    };
                    self.overwrite(dst, v)?;
                }
                InstKind::Borrow { dst, place, .. } => {
                    let v = if self.ty(dst)?.is_slice() {
                        let (b, s, n) = self.base(place)?;
                        Val::Slice(b, s, n)
                    } else {
                        Val::Ref(self.addr(place)?)
                    };
                    self.write(dst, v)?;
                }
                InstKind::Slice { dst, place, lo, hi } => {
                    let (lo, hi) = (self.index(lo)? as usize, self.index(hi)? as usize);
                    let (b, s, _) = self.base(place)?;
                    let n = if hi < lo { 0 } else { hi - lo + 1 };
                    self.write(dst, Val::Slice(b, s + lo, n))?;
                }
                InstKind::Len { dst, place } => {
                    let n = self.len(place)?;
                    self.write(dst, Val::Int(n as i128))?;
                }
                InstKind::IsVariant {
                    dst,
                    place,
                    variant,
                } => {
                    let Val::Enum(t, _) = self.read(place)? else {
                        return bug("expected an enum");
                    };
                    let v = t == variant;
                    self.write(dst, Val::Bool(v))?;
                }
                InstKind::Arith {
                    dst,
                    op,
                    mode,
                    kind,
                    a,
                    b,
                } => {
                    let (x, y) = (self.num(a)?, self.num(b)?);
                    let (v, o) = arith(*op, *kind, x, y);
                    let v = match mode {
                        Mode::Checked => option((!o).then_some(Val::Int(v))),
                        _ => Val::Int(v),
                    };
                    self.write(dst, v)?;
                }
                InstKind::Float {
                    dst,
                    op,
                    kind,
                    a,
                    b,
                } => {
                    let (Val::Float(x, _), Val::Float(y, _)) = (self.op(a)?, self.op(b)?) else {
                        return bug("expected a float");
                    };
                    let v = kind.arith(*op, x, y);
                    let v = if *op == FloatOp::Bits {
                        Val::Int(v as i64 as i128)
                    } else {
                        Val::Float(v, *kind)
                    };
                    self.write(dst, v)?;
                }
                InstKind::Not { dst, a } => {
                    let v = boolean(&self.op(a)?)?;
                    self.write(dst, Val::Bool(!v))?;
                }
                InstKind::Cmp { dst, op, a, b } => {
                    if let (true, Some(x), Some(y)) = (self.secrets, a.place(), b.place()) {
                        if let (Val::Secret(x), Val::Secret(y)) = (self.read(x)?, self.read(y)?) {
                            let v = same_secret(x, y) == (*op == Cmp::Eq);
                            self.write(dst, Val::Bool(v))?;
                            continue;
                        }
                    }
                    let (x, y) = (self.op(a)?, self.op(b)?);
                    if let (Val::Float(p, k), Val::Float(q, _)) = (&x, &y) {
                        let (p, q) = (k.get(*p), k.get(*q));
                        let v = match op {
                            Cmp::Eq => p == q,
                            Cmp::Ne => p != q,
                            Cmp::Lt => p < q,
                            Cmp::Le => p <= q,
                            Cmp::Gt => p > q,
                            Cmp::Ge => p >= q,
                        };
                        self.write(dst, Val::Bool(v))?;
                        continue;
                    }
                    let v = match op {
                        Cmp::Eq => x == y,
                        Cmp::Ne => x != y,
                        _ => {
                            let o = match (&x, &y) {
                                (Val::Int(p), Val::Int(q)) => p.cmp(q),
                                (Val::Bool(p), Val::Bool(q)) => p.cmp(q),
                                (Val::Str(p), Val::Str(q)) => p.items.cmp(&q.items),
                                _ => return bug("cannot order these values"),
                            };
                            match op {
                                Cmp::Lt => o.is_lt(),
                                Cmp::Le => o.is_le(),
                                Cmp::Gt => o.is_gt(),
                                _ => o.is_ge(),
                            }
                        }
                    };
                    self.write(dst, Val::Bool(v))?;
                }
                InstKind::Convert { dst, a, checked } => {
                    let d = self.ty(dst)?;
                    let to = match &d {
                        Ty::Result(t, _) if *checked => (**t).clone(),
                        _ => d,
                    };
                    let src = self.op(a)?;
                    if matches!(src, Val::Float(..)) || matches!(to, Ty::Float(_)) {
                        let r = match (src, &to) {
                            (Val::Float(x, k), Ty::Float(t)) => {
                                let (v, w) = (k.get(x), t.put(k.get(x)));
                                (v.is_nan() || t.get(w) == v).then_some(Val::Float(w, *t))
                            }
                            (Val::Int(x), Ty::Float(t)) => {
                                let w = t.from_int(x);
                                (float_to_int(t.get(w), x, x) == Some(x))
                                    .then_some(Val::Float(w, *t))
                            }
                            (Val::Float(x, k), _) => {
                                let (lo, hi) =
                                    prog.bounds(&to).ok_or(Stop::Bug("bad conversion"))?;
                                float_to_int(k.get(x), lo, hi).map(Val::Int)
                            }
                            _ => return bug("bad conversion"),
                        };
                        let v = match (r, *checked) {
                            (Some(v), false) => v,
                            (Some(v), true) => Val::Enum(0, vec![v]),
                            (None, true) => Val::Enum(1, vec![Val::Unit]),
                            (None, false) => return bug("lossy conversion"),
                        };
                        self.write(dst, v)?;
                        continue;
                    }
                    let x = self.num(a)?;
                    let v = if *checked {
                        let Ty::Result(t, _) = self.ty(dst)? else {
                            return bug("bad try_from");
                        };
                        match prog.convert(x, &self.op_ty(a)?, &t) {
                            Some(v) => Val::Enum(0, vec![Val::Int(v)]),
                            None => Val::Enum(1, vec![Val::Unit]),
                        }
                    } else {
                        Val::Int(
                            prog.convert(x, &self.op_ty(a)?, &self.ty(dst)?)
                                .ok_or(Stop::Bug("bad conversion"))?,
                        )
                    };
                    self.write(dst, v)?;
                }
                InstKind::Call { dst, callee, args } => {
                    let mut vs = Vec::with_capacity(args.len());
                    if let Some(held) = self.sched.held.take() {
                        vs = held;
                    } else {
                        for o in args {
                            vs.push(self.op(o)?);
                        }
                    }
                    if matches!(callee, Callee::Builtin(Builtin::VecGet | Builtin::StrByte)) {
                        vs[1] = Val::Int(self.index(&args[1])?);
                    }
                    if matches!(callee, Callee::Builtin(Builtin::StrPushInt)) {
                        let k = prog
                            .number(&self.op_ty(&args[1])?)
                            .ok_or(Stop::Bug("bad integer"))?;
                        vs[1] = Val::Str(k.text(int(&vs[1])?).into_bytes().into());
                    }
                    match callee {
                        Callee::Fn(i) | Callee::Locked(_, i) => {
                            if let Callee::Locked(o, _) = callee {
                                self.sched.locked = Some(self.frames.len());
                                vs.insert(
                                    0,
                                    Val::Ref(Addr {
                                        frame: SHARED,
                                        slot: *o,
                                        path: vec![],
                                    }),
                                );
                            }
                            if self.frames.len() >= crate::MAX_CALL_DEPTH {
                                return fault(Fault::Pool);
                            }
                            let a = self.addr(dst)?;
                            self.push(*i, vs, Some(a));
                        }
                        Callee::Sys(s) => match self.sys(s, vs)? {
                            Some(v) => self.overwrite(dst, v)?,
                            // The same call runs again when the task wakes.
                            None => {
                                self.frames.last_mut().unwrap().pc -= 1;
                                return Ok(Out::Yield);
                            }
                        },
                        Callee::Builtin(b) => {
                            let b = &match b {
                                Builtin::StrPushInt => Builtin::StrPush,
                                b => *b,
                            };
                            if self.too_long(*b, &vs)? {
                                return fault(Fault::Pool);
                            }
                            let v = self.builtin(*b, vs)?;
                            self.overwrite(dst, v)?;
                        }
                    }
                }
                InstKind::Drop { slot } => {
                    let fr = self.frames.last_mut().unwrap();
                    let mut old = std::mem::replace(&mut fr.slots[*slot], Val::Gone);
                    let s = &prog.functions[fr.f].slots[*slot];
                    if self.record && !s.temp && old != Val::Gone {
                        self.trace.drops.push(s.name.clone());
                    }
                    self.free(&mut old)?;
                }
                InstKind::End { slot } => {
                    let fr = self.frames.last_mut().unwrap();
                    if owns(&std::mem::replace(&mut fr.slots[*slot], Val::Gone)) {
                        return bug("memory was not freed");
                    }
                }
                InstKind::CheckRange { val, lo, hi } => {
                    let x = self.num(val)?;
                    if x < *lo || x > *hi {
                        return fault(Fault::Range);
                    }
                }
                InstKind::CheckOverflow { op, kind, a, b } => {
                    let (x, y) = (self.num(a)?, self.num(b)?);
                    if arith(*op, *kind, x, y).1 {
                        return fault(Fault::Overflow);
                    }
                }
                InstKind::CheckDivZero { val } => {
                    if let Val::Float(x, k) = self.op(val)? {
                        if k.get(x) == 0.0 {
                            return fault(Fault::DivZero);
                        }
                        continue;
                    }
                    let z = prog.int_kind(&self.op_ty(val)?).unwrap_or(IntK::I64).enc(0);
                    if self.num(val)? == z {
                        return fault(Fault::DivZero);
                    }
                }
                InstKind::CheckBounds { idx, place } => {
                    let i = self.index(idx)?;
                    if i < 0 || i >= self.len(place)? as i128 {
                        return fault(Fault::Bounds);
                    }
                }
                InstKind::Check { fault: f, val } => {
                    if !boolean(&self.op(val)?)? {
                        return fault(*f);
                    }
                }
                InstKind::Jump(b) => self.jump(*b),
                InstKind::Branch { cond, yes, no } => {
                    let c = boolean(&self.op(cond)?)?;
                    self.jump(if c { *yes } else { *no });
                }
                InstKind::Return(o) => {
                    let v = self.op(o)?;
                    let done = self.frames.pop().unwrap();
                    if self.sched.locked == Some(self.frames.len()) {
                        self.sched.locked = None;
                        self.sched.left = 0;
                    }
                    for x in &done.slots {
                        if owns(x) {
                            return bug("memory was not freed");
                        }
                    }
                    match done.ret {
                        Some(a) => {
                            if owns(&std::mem::replace(self.get_mut(&a)?, v)) {
                                return bug("memory was overwritten without drop");
                            }
                        }
                        None => return Ok(Out::Done(v)),
                    }
                }
                InstKind::Fault(f) => return fault(*f),
            }
        }
    }

    fn builtin(&mut self, b: Builtin, mut vs: Vec<Val>) -> R<Val> {
        match b {
            Builtin::VecNew => return Ok(Val::List(vec![].into())),
            Builtin::StrNew => return Ok(Val::Str(vec![].into())),
            Builtin::StrByte => {
                let [Val::Str(s), Val::Int(i)] = &vs[..] else {
                    return bug("bad built-in call");
                };
                let b = usize::try_from(*i).ok().and_then(|i| s.get(i));
                return Ok(option(b.map(|&b| Val::Int(b as i128))));
            }
            _ => {}
        }
        let arg = if vs.len() > 1 {
            vs.pop().unwrap()
        } else {
            Val::Unit
        };
        let Some(Val::Ref(a)) = vs.pop() else {
            return bug("expected a reference");
        };
        let grows = match (b, self.get(&a)?, &arg) {
            (Builtin::VecPush, Val::List(l), _) => l.id == 0,
            (Builtin::StrPush, Val::Str(s), Val::Str(x)) => s.id == 0 && !x.is_empty(),
            _ => false,
        };
        let id = if grows { self.alloc() } else { 0 };
        let mut gone = Vec::new();
        let target = self.get_mut(&a)?;
        let out = match (b, target, arg) {
            (Builtin::VecPush, Val::List(l), x) => {
                l.id += id;
                l.push(x);
                Val::Unit
            }
            (Builtin::VecPop, Val::List(l), _) => option(l.pop()),
            (Builtin::VecGet, Val::List(l), Val::Int(i)) => {
                if i >= 0 && i < l.len() as i128 {
                    let mut r = a;
                    r.path.push(i as usize);
                    option(Some(Val::Ref(r)))
                } else {
                    option(None)
                }
            }
            (Builtin::VecClear, Val::List(l), _) => {
                gone = std::mem::take(&mut l.items);
                Val::Unit
            }
            (Builtin::StrPush, Val::Str(s), Val::Str(x)) => {
                s.id += id;
                s.extend(x.items);
                Val::Unit
            }
            (Builtin::StrAsStr, Val::Str(s), _) => Val::Str(s.items.clone().into()),
            (Builtin::StrClear, Val::Str(s), _) => {
                s.items.fill(0);
                std::hint::black_box(&s.items);
                s.clear();
                Val::Unit
            }
            _ => return bug("bad built-in call"),
        };
        for x in &mut gone {
            self.free(x)?;
        }
        Ok(out)
    }
}
