use std::collections::BTreeMap;

use crate::ast::Pos;
use crate::check::{IntK, Ty};
use crate::error::Error;
use crate::sir::*;

#[derive(Clone, Debug)]
pub struct TestResult {
    pub name: String,
    pub ok: bool,
    pub fault: Option<String>,
}

#[derive(Clone, Debug)]
enum RVal {
    Unit,
    Bool(bool),
    Int(i128),
    Str(String),
    Record(Vec<RVal>),
    Enum { tag: u32, fields: Vec<RVal> },
    Array(Vec<RVal>),
    Slice { data: Vec<RVal>, start: usize, len: usize },
    Option(Option<Box<RVal>>),
    Result { ok: bool, payload: Box<RVal> },
    Ref(RefPlace),
    Tuple(Vec<RVal>),
}

#[derive(Clone, Debug)]
struct RefPlace {
    slot: u32,
    path: Vec<PathElem>,
}

#[derive(Clone, Debug)]
enum PathElem {
    Field(u32),
    Index(i128),
}

pub fn run_sir(prog: &Program) -> Result<Vec<TestResult>, Vec<Error>> {
    let mut out = Vec::new();
    for f in &prog.functions {
        if !f.is_test {
            continue;
        }
        match run_fn(prog, f, &[]) {
            Ok(_) => out.push(TestResult {
                name: f.name.clone(),
                ok: true,
                fault: None,
            }),
            Err(fault) => out.push(TestResult {
                name: f.name.clone(),
                ok: false,
                fault: Some(fault),
            }),
        }
    }
    Ok(out)
}

pub fn run_one(prog: &Program, name: &str) -> Result<TestResult, Vec<Error>> {
    let Some(f) = prog.functions.iter().find(|f| f.name == name && f.is_test) else {
        return Err(vec![Error::new(
            "",
            format!("unknown test {name}"),
            prog.path.clone(),
            1,
            1,
        )]);
    };
    match run_fn(prog, f, &[]) {
        Ok(_) => Ok(TestResult {
            name: f.name.clone(),
            ok: true,
            fault: None,
        }),
        Err(fault) => Ok(TestResult {
            name: f.name.clone(),
            ok: false,
            fault: Some(fault),
        }),
    }
}

fn run_fn(prog: &Program, f: &Function, args: &[RVal]) -> Result<RVal, String> {
    let mut slots: Vec<RVal> = f.slots.iter().map(|(_, t)| default_val(t)).collect();
    for (i, a) in args.iter().enumerate() {
        if i < slots.len() {
            slots[i] = a.clone();
        }
    }
    let mut temps: BTreeMap<u32, RVal> = BTreeMap::new();
    let mut block = f.blocks[0].name.clone();
    loop {
        let Some(b) = f.blocks.iter().find(|b| b.name == block) else {
            return Err(format!("missing block {block}"));
        };
        let mut jumped = false;
        for inst in &b.insts {
            match exec(prog, f, inst, &mut slots, &mut temps)? {
                Flow::Next => {}
                Flow::Jump(t) => {
                    block = t;
                    jumped = true;
                    break;
                }
                Flow::Return(v) => return Ok(v),
            }
        }
        if !jumped {
            return Err("block ended without a terminator".into());
        }
    }
}

enum Flow {
    Next,
    Jump(String),
    Return(RVal),
}

fn exec(
    prog: &Program,
    _f: &Function,
    inst: &Inst,
    slots: &mut [RVal],
    temps: &mut BTreeMap<u32, RVal>,
) -> Result<Flow, String> {
    let pos = &inst.pos;
    let set = |temps: &mut BTreeMap<u32, RVal>, v: RVal| {
        if let Some(d) = inst.dest {
            temps.insert(d, v);
        }
    };
    match &inst.kind {
        InstKind::Const { val, .. } | InstKind::CopyVal { val } => {
            set(temps, eval_val(val, slots, temps)?);
        }
        InstKind::Load { place } => {
            let v = load_place(place, slots, temps)?;
            set(temps, v);
        }
        InstKind::Store { place, val } => {
            let v = eval_val(val, slots, temps)?;
            store_place(place, v, slots, temps)?;
        }
        InstKind::Add { ty, a, b } => {
            let x = as_int(&eval_val(a, slots, temps)?)?;
            let y = as_int(&eval_val(b, slots, temps)?)?;
            let r = x.checked_add(y).unwrap_or(overflow_sentinel(ty, x, y, true));
            set(temps, RVal::Int(r));
        }
        InstKind::Sub { ty, a, b } => {
            let x = as_int(&eval_val(a, slots, temps)?)?;
            let y = as_int(&eval_val(b, slots, temps)?)?;
            let r = x.checked_sub(y).unwrap_or(overflow_sentinel(ty, x, y, false));
            set(temps, RVal::Int(r));
        }
        InstKind::Mul { ty, a, b } => {
            let x = as_int(&eval_val(a, slots, temps)?)?;
            let y = as_int(&eval_val(b, slots, temps)?)?;
            let r = x.checked_mul(y).unwrap_or(overflow_sentinel(ty, x, y, true));
            set(temps, RVal::Int(r));
        }
        InstKind::Div { ty, a, b } => {
            let x = as_int(&eval_val(a, slots, temps)?)?;
            let y = as_int(&eval_val(b, slots, temps)?)?;
            if y == 0 {
                set(temps, RVal::Int(0));
            } else {
                let r = x.checked_div(y).unwrap_or(overflow_sentinel(ty, x, y, false));
                set(temps, RVal::Int(r));
            }
        }
        InstKind::Rem { a, b, .. } => {
            let x = as_int(&eval_val(a, slots, temps)?)?;
            let y = as_int(&eval_val(b, slots, temps)?)?;
            if y == 0 {
                set(temps, RVal::Int(0));
            } else {
                set(temps, RVal::Int(x % y));
            }
        }
        InstKind::Neg { ty, a } => {
            let x = as_int(&eval_val(a, slots, temps)?)?;
            let r = x.checked_neg().unwrap_or_else(|| {
                let _ = ty;
                i128::MAX
            });
            set(temps, RVal::Int(r));
        }
        InstKind::Not { a } => {
            let v = eval_val(a, slots, temps)?;
            match v {
                RVal::Bool(b) => set(temps, RVal::Bool(!b)),
                _ => return Err(fault_text(prog, "F-ASSERT", pos)),
            }
        }
        InstKind::Cmp { op, a, b } => {
            let x = eval_val(a, slots, temps)?;
            let y = eval_val(b, slots, temps)?;
            set(temps, RVal::Bool(cmp(*op, &x, &y)));
        }
        InstKind::Field { .. } | InstKind::Index { .. } => {}
        InstKind::Slice { base, start, end } => {
            let b = eval_val(base, slots, temps)?;
            let i = as_int(&eval_val(start, slots, temps)?)?;
            let j = as_int(&eval_val(end, slots, temps)?)?;
            match slice_of(&b, i, j) {
                Ok(s) => set(temps, s),
                Err(_) => return Err(fault_text(prog, "F-BOUNDS", pos)),
            }
        }
        InstKind::Len { base } => {
            let b = eval_val(base, slots, temps)?;
            set(temps, RVal::Int(len_of(&b) as i128));
        }
        InstKind::Call { name, args } => {
            let mut vs = Vec::new();
            for a in args {
                vs.push(eval_val(a, slots, temps)?);
            }
            let Some(callee) = prog.functions.iter().find(|c| c.name == *name) else {
                return Err(format!("missing function {name}"));
            };
            match run_fn(prog, callee, &vs) {
                Ok(v) => set(temps, v),
                Err(e) => return Err(e),
            }
        }
        InstKind::Move { place } => {
            let v = load_place(place, slots, temps)?;
            set(temps, v);
        }
        InstKind::Borrow { place, .. } => {
            let r = place_to_ref(place, temps)?;
            set(temps, RVal::Ref(r));
        }
        InstKind::Drop { .. } => {}
        InstKind::Jump { target } => return Ok(Flow::Jump(target.clone())),
        InstKind::Branch {
            cond,
            then_b,
            else_b,
        } => {
            let c = eval_val(cond, slots, temps)?;
            match c {
                RVal::Bool(true) => return Ok(Flow::Jump(then_b.clone())),
                RVal::Bool(false) => return Ok(Flow::Jump(else_b.clone())),
                _ => return Err(fault_text(prog, "F-ASSERT", pos)),
            }
        }
        InstKind::Return { val } => {
            let v = if let Some(v) = val {
                eval_val(v, slots, temps)?
            } else {
                RVal::Unit
            };
            return Ok(Flow::Return(v));
        }
        InstKind::CheckRange { ty, val } => {
            let v = eval_val(val, slots, temps)?;
            if !in_range(ty, &v) {
                return Err(fault_text(prog, "F-RANGE", pos));
            }
            set(temps, v);
        }
        InstKind::CheckOverflow { ty, val } => {
            let v = eval_val(val, slots, temps)?;
            let n = as_int(&v)?;
            if !int_fits(ty, n) {
                return Err(fault_text(prog, "F-OVERFLOW", pos));
            }
            set(temps, v);
        }
        InstKind::CheckDivzero { val } => {
            let n = as_int(&eval_val(val, slots, temps)?)?;
            if n == 0 {
                return Err(fault_text(prog, "F-DIVZERO", pos));
            }
        }
        InstKind::CheckBounds { index, len } => {
            let i = as_int(&eval_val(index, slots, temps)?)?;
            let n = as_int(&eval_val(len, slots, temps)?)?;
            if i < 0 || i >= n {
                return Err(fault_text(prog, "F-BOUNDS", pos));
            }
        }
        InstKind::CheckPre { val } => {
            if !as_bool(&eval_val(val, slots, temps)?)? {
                return Err(fault_text(prog, "F-PRE", pos));
            }
        }
        InstKind::CheckPost { val } => {
            if !as_bool(&eval_val(val, slots, temps)?)? {
                return Err(fault_text(prog, "F-POST", pos));
            }
        }
        InstKind::CheckInvariant { val } => {
            if !as_bool(&eval_val(val, slots, temps)?)? {
                return Err(fault_text(prog, "F-INVARIANT", pos));
            }
        }
        InstKind::CheckAssert { val } => {
            if !as_bool(&eval_val(val, slots, temps)?)? {
                return Err(fault_text(prog, "F-ASSERT", pos));
            }
        }
        InstKind::Fault { code } => return Err(fault_text(prog, code, pos)),
        InstKind::MakeRecord { fields, .. } => {
            let mut vs = Vec::new();
            for x in fields {
                vs.push(eval_val(x, slots, temps)?);
            }
            set(temps, RVal::Record(vs));
        }
        InstKind::MakeEnum {
            variant, fields, ..
        } => {
            let mut vs = Vec::new();
            for x in fields {
                vs.push(eval_val(x, slots, temps)?);
            }
            set(
                temps,
                RVal::Enum {
                    tag: *variant,
                    fields: vs,
                },
            );
        }
        InstKind::MakeArray { elems, .. } => {
            let mut vs = Vec::new();
            for x in elems {
                vs.push(eval_val(x, slots, temps)?);
            }
            set(temps, RVal::Array(vs));
        }
        InstKind::MakeOption { some, .. } => {
            let v = if let Some(x) = some {
                Some(Box::new(eval_val(x, slots, temps)?))
            } else {
                None
            };
            set(temps, RVal::Option(v));
        }
        InstKind::MakeResult { ok, payload, .. } => {
            set(
                temps,
                RVal::Result {
                    ok: *ok,
                    payload: Box::new(eval_val(payload, slots, temps)?),
                },
            );
        }
        InstKind::Tag { val } => {
            let v = eval_val(val, slots, temps)?;
            let tag = match v {
                RVal::Enum { tag, .. } => tag as i128,
                RVal::Option(None) => 0,
                RVal::Option(Some(_)) => 1,
                RVal::Result { ok: true, .. } => 0,
                RVal::Result { ok: false, .. } => 1,
                _ => 0,
            };
            set(temps, RVal::Int(tag));
        }
        InstKind::Payload { val, index } => {
            let v = eval_val(val, slots, temps)?;
            let p = match v {
                RVal::Enum { fields, .. } => fields.get(*index as usize).cloned().unwrap_or(RVal::Unit),
                RVal::Option(Some(x)) => *x,
                RVal::Result { payload, .. } => *payload,
                RVal::Tuple(xs) | RVal::Array(xs) | RVal::Record(xs) => {
                    xs.get(*index as usize).cloned().unwrap_or(RVal::Unit)
                }
                other => other,
            };
            set(temps, p);
        }
        InstKind::TryFrom { dest, src, .. } => {
            let v = eval_val(src, slots, temps)?;
            let n = as_int(&v)?;
            if in_range_int(dest, n) {
                set(
                    temps,
                    RVal::Result {
                        ok: true,
                        payload: Box::new(RVal::Int(n)),
                    },
                );
            } else {
                set(
                    temps,
                    RVal::Result {
                        ok: false,
                        payload: Box::new(RVal::Unit),
                    },
                );
            }
        }
        InstKind::FromConv { src, .. } => {
            set(temps, eval_val(src, slots, temps)?);
        }
    }
    Ok(Flow::Next)
}

fn overflow_sentinel(_ty: &Ty, _x: i128, _y: i128, _add: bool) -> i128 {
    // Outside every integer type used here, so check_overflow faults.
    i128::MAX
}

fn fault_text(prog: &Program, code: &str, pos: &Pos) -> String {
    format!(
        "{}:{}: {}:{}:{}: {code}",
        prog.name, prog.version, prog.path, pos.line, pos.column
    )
}

fn eval_val(v: &Value, slots: &[RVal], temps: &BTreeMap<u32, RVal>) -> Result<RVal, String> {
    Ok(match v {
        Value::Temp(n) => temps.get(n).cloned().unwrap_or(RVal::Unit),
        Value::Slot(n) => slots.get(*n as usize).cloned().unwrap_or(RVal::Unit),
        Value::Int(n) => RVal::Int(*n),
        Value::Bool(b) => RVal::Bool(*b),
        Value::Unit => RVal::Unit,
        Value::Str(s) => RVal::Str(s.clone()),
    })
}

fn load_place(p: &Place, slots: &[RVal], temps: &BTreeMap<u32, RVal>) -> Result<RVal, String> {
    match p {
        Place::Slot(n) => Ok(slots.get(*n as usize).cloned().unwrap_or(RVal::Unit)),
        Place::Field { base, index } => {
            let b = load_place(base, slots, temps)?;
            match b {
                RVal::Record(fs) => Ok(fs.get(*index as usize).cloned().unwrap_or(RVal::Unit)),
                other => Ok(other),
            }
        }
        Place::Index { base, index } => {
            let b = load_place(base, slots, temps)?;
            let i = as_int(&eval_val(index, slots, temps)?)?;
            index_val(&b, i)
        }
        Place::Deref { ptr } => {
            let r = eval_val(ptr, slots, temps)?;
            match r {
                RVal::Ref(rp) => load_ref(&rp, slots),
                other => Ok(other),
            }
        }
    }
}

fn store_place(
    p: &Place,
    v: RVal,
    slots: &mut [RVal],
    temps: &BTreeMap<u32, RVal>,
) -> Result<(), String> {
    match p {
        Place::Slot(n) => {
            if let Some(s) = slots.get_mut(*n as usize) {
                *s = v;
            }
            Ok(())
        }
        Place::Field { base, index } => {
            let mut b = load_place(base, slots, temps)?;
            if let RVal::Record(fs) = &mut b {
                if let Some(f) = fs.get_mut(*index as usize) {
                    *f = v;
                }
            }
            store_place(base, b, slots, temps)
        }
        Place::Index { base, index } => {
            let mut b = load_place(base, slots, temps)?;
            let i = as_int(&eval_val(index, slots, temps)?)?;
            set_index(&mut b, i, v)?;
            store_place(base, b, slots, temps)
        }
        Place::Deref { ptr } => {
            let r = eval_val(ptr, slots, temps)?;
            match r {
                RVal::Ref(rp) => store_ref(&rp, v, slots),
                _ => Ok(()),
            }
        }
    }
}

fn place_to_ref(p: &Place, temps: &BTreeMap<u32, RVal>) -> Result<RefPlace, String> {
    match p {
        Place::Slot(n) => Ok(RefPlace {
            slot: *n,
            path: Vec::new(),
        }),
        Place::Field { base, index } => {
            let mut r = place_to_ref(base, temps)?;
            r.path.push(PathElem::Field(*index));
            Ok(r)
        }
        Place::Index { base, index } => {
            let dummy = [RVal::Unit];
            let i = as_int(&eval_val(index, &dummy, temps)?)?;
            let mut r = place_to_ref(base, temps)?;
            r.path.push(PathElem::Index(i));
            Ok(r)
        }
        Place::Deref { ptr } => match eval_val(ptr, &[], temps)? {
            RVal::Ref(r) => Ok(r),
            _ => Err("borrow of a non-reference".into()),
        },
    }
}

fn load_ref(r: &RefPlace, slots: &[RVal]) -> Result<RVal, String> {
    let mut v = slots.get(r.slot as usize).cloned().unwrap_or(RVal::Unit);
    for p in &r.path {
        v = match (p, v) {
            (PathElem::Field(i), RVal::Record(fs)) => {
                fs.get(*i as usize).cloned().unwrap_or(RVal::Unit)
            }
            (PathElem::Index(i), other) => index_val(&other, *i)?,
            (_, other) => other,
        };
    }
    Ok(v)
}

fn store_ref(r: &RefPlace, val: RVal, slots: &mut [RVal]) -> Result<(), String> {
    if r.path.is_empty() {
        if let Some(s) = slots.get_mut(r.slot as usize) {
            *s = val;
        }
        return Ok(());
    }
    let mut cur = slots.get(r.slot as usize).cloned().unwrap_or(RVal::Unit);
    set_path(&mut cur, &r.path, val)?;
    if let Some(s) = slots.get_mut(r.slot as usize) {
        *s = cur;
    }
    Ok(())
}

fn set_path(v: &mut RVal, path: &[PathElem], val: RVal) -> Result<(), String> {
    if path.is_empty() {
        *v = val;
        return Ok(());
    }
    match (&path[0], v) {
        (PathElem::Field(i), RVal::Record(fs)) => {
            if let Some(f) = fs.get_mut(*i as usize) {
                set_path(f, &path[1..], val)?;
            }
        }
        (PathElem::Index(i), other) => {
            if path.len() == 1 {
                set_index(other, *i, val)?;
            }
        }
        _ => {}
    }
    Ok(())
}

fn index_val(b: &RVal, i: i128) -> Result<RVal, String> {
    match b {
        RVal::Array(xs) => {
            if i < 0 || i as usize >= xs.len() {
                Err("bounds".into())
            } else {
                Ok(xs[i as usize].clone())
            }
        }
        RVal::Slice { data, start, len } => {
            if i < 0 || (i as usize) >= *len {
                Err("bounds".into())
            } else {
                Ok(data[start + i as usize].clone())
            }
        }
        _ => Ok(RVal::Unit),
    }
}

fn set_index(b: &mut RVal, i: i128, v: RVal) -> Result<(), String> {
    match b {
        RVal::Array(xs) => {
            if i < 0 || i as usize >= xs.len() {
                Err("bounds".into())
            } else {
                xs[i as usize] = v;
                Ok(())
            }
        }
        RVal::Slice { data, start, len } => {
            if i < 0 || (i as usize) >= *len {
                Err("bounds".into())
            } else {
                data[*start + i as usize] = v;
                Ok(())
            }
        }
        _ => Ok(()),
    }
}

fn slice_of(b: &RVal, i: i128, j: i128) -> Result<RVal, String> {
    let (data, len) = match b {
        RVal::Array(xs) => (xs.clone(), xs.len()),
        RVal::Slice { data, start, len } => (data[*start..*start + *len].to_vec(), *len),
        _ => return Err("slice".into()),
    };
    if j < i {
        if i < 0 || j < 0 || i as usize >= len || j as usize >= len {
            return Err("bounds".into());
        }
        return Ok(RVal::Slice {
            data,
            start: 0,
            len: 0,
        });
    }
    if i < 0 || j < 0 || i as usize >= len || j as usize >= len {
        return Err("bounds".into());
    }
    let start = i as usize;
    let n = (j - i + 1) as usize;
    Ok(RVal::Slice {
        data,
        start,
        len: n,
    })
}

fn len_of(b: &RVal) -> usize {
    match b {
        RVal::Array(xs) => xs.len(),
        RVal::Slice { len, .. } => *len,
        RVal::Str(s) => s.len(),
        _ => 0,
    }
}

fn cmp(op: CmpOp, a: &RVal, b: &RVal) -> bool {
    match (a, b) {
        (RVal::Int(x), RVal::Int(y)) => match op {
            CmpOp::Eq => x == y,
            CmpOp::Ne => x != y,
            CmpOp::Lt => x < y,
            CmpOp::Le => x <= y,
            CmpOp::Gt => x > y,
            CmpOp::Ge => x >= y,
        },
        (RVal::Bool(x), RVal::Bool(y)) => match op {
            CmpOp::Eq => x == y,
            CmpOp::Ne => x != y,
            _ => false,
        },
        (RVal::Str(x), RVal::Str(y)) => match op {
            CmpOp::Eq => x == y,
            CmpOp::Ne => x != y,
            CmpOp::Lt => x < y,
            CmpOp::Le => x <= y,
            CmpOp::Gt => x > y,
            CmpOp::Ge => x >= y,
        },
        (RVal::Record(x), RVal::Record(y)) => {
            let eq = x.len() == y.len() && x.iter().zip(y.iter()).all(|(p, q)| cmp(CmpOp::Eq, p, q));
            match op {
                CmpOp::Eq => eq,
                CmpOp::Ne => !eq,
                _ => false,
            }
        }
        (RVal::Unit, RVal::Unit) => matches!(op, CmpOp::Eq),
        _ => false,
    }
}

fn as_int(v: &RVal) -> Result<i128, String> {
    match v {
        RVal::Int(n) => Ok(*n),
        _ => Err("expected integer".into()),
    }
}

fn as_bool(v: &RVal) -> Result<bool, String> {
    match v {
        RVal::Bool(b) => Ok(*b),
        _ => Err("expected bool".into()),
    }
}

fn in_range(ty: &Ty, v: &RVal) -> bool {
    match v {
        RVal::Int(n) => in_range_int(ty, *n),
        _ => true,
    }
}

fn in_range_int(ty: &Ty, n: i128) -> bool {
    match ty {
        Ty::Range { lo, hi, .. } => n >= *lo && n <= *hi,
        Ty::New { lo: Some(lo), hi: Some(hi), .. } => n >= *lo && n <= *hi,
        Ty::New { base, .. } => in_range_int(base, n),
        Ty::Int(k) => int_fits(&Ty::Int(*k), n),
        _ => true,
    }
}

fn int_fits(ty: &Ty, n: i128) -> bool {
    match ty {
        Ty::Int(k) => n >= k.min_val() && n <= k.max_val() || (*k == IntK::U128 && n >= 0),
        Ty::Range { base, .. } => int_fits(&Ty::Int(*base), n),
        other => {
            let _ = other;
            n != i128::MAX
        }
    }
}

fn default_val(t: &Ty) -> RVal {
    match t {
        Ty::Unit => RVal::Unit,
        Ty::Bool => RVal::Bool(false),
        Ty::Int(_) | Ty::Range { .. } | Ty::New { .. } => RVal::Int(0),
        Ty::Str | Ty::String => RVal::Str(String::new()),
        Ty::Array(inner, n) => RVal::Array((0..*n).map(|_| default_val(inner)).collect()),
        Ty::Slice(inner) => RVal::Slice {
            data: vec![default_val(inner)],
            start: 0,
            len: 0,
        },
        Ty::Record { .. } => RVal::Record(Vec::new()),
        Ty::Enum { .. } => RVal::Enum {
            tag: 0,
            fields: Vec::new(),
        },
        Ty::Option(_) => RVal::Option(None),
        Ty::Result(ok, _) => RVal::Result {
            ok: true,
            payload: Box::new(default_val(ok)),
        },
        Ty::Tuple(ts) => RVal::Tuple(ts.iter().map(default_val).collect()),
        Ty::Ref { .. } => RVal::Ref(RefPlace {
            slot: 0,
            path: Vec::new(),
        }),
        _ => RVal::Unit,
    }
}
