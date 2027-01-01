use std::collections::{BTreeMap, BTreeSet};

use crate::ast::{Decl, File, TypeDef, TypeKind};
use crate::check::{check_path, Ty};
use crate::error::Error;
use crate::sir::{Function, InstKind, Place, Program, Value};
use std::path::Path;

#[derive(Clone)]
struct TypeInfo {
    fields: Vec<Ty>,
}

struct Types {
    records: BTreeMap<String, TypeInfo>,
    copy_types: BTreeSet<String>,
}

pub fn check_own_path(path: &Path) -> Result<(), Vec<Error>> {
    let checked = check_path(path)?;
    let prog = crate::lower::lower_checked(&checked)?;
    crate::sircheck::check_sir(&prog)?;
    check_own(&checked.spec, &checked.body, &prog)
}

pub fn check_own(spec: &Option<File>, body: &Option<File>, prog: &Program) -> Result<(), Vec<Error>> {
    let types = collect_types(spec, body);
    let mut errors = Vec::new();
    for f in &prog.functions {
        check_fn(f, &types, &prog.path, &mut errors);
        if !errors.is_empty() {
            break;
        }
    }
    if errors.is_empty() {
        Ok(())
    } else {
        Err(errors)
    }
}

fn collect_types(spec: &Option<File>, body: &Option<File>) -> Types {
    let mut records = BTreeMap::new();
    let mut named = BTreeMap::new();
    let mut copy_types = BTreeSet::new();
    for file in [spec.as_ref(), body.as_ref()].into_iter().flatten() {
        for d in &file.decls {
            if let Decl::Type(t) = d {
                match &t.def {
                    TypeDef::Range(_, _) => {
                        named.insert(
                            t.name.clone(),
                            Ty::Range {
                                name: t.name.clone(),
                                lo: 0,
                                hi: 0,
                                base: crate::check::IntK::I32,
                            },
                        );
                    }
                    TypeDef::New { .. } => {
                        named.insert(
                            t.name.clone(),
                            Ty::New {
                                name: t.name.clone(),
                                base: Box::new(Ty::Int(crate::check::IntK::I32)),
                                lo: None,
                                hi: None,
                            },
                        );
                    }
                    TypeDef::Enum { .. } => {
                        named.insert(
                            t.name.clone(),
                            Ty::Enum {
                                name: t.name.clone(),
                            },
                        );
                    }
                    TypeDef::Record { .. } => {
                        named.insert(
                            t.name.clone(),
                            Ty::Record {
                                name: t.name.clone(),
                            },
                        );
                    }
                    _ => {}
                }
            }
        }
    }
    for file in [spec.as_ref(), body.as_ref()].into_iter().flatten() {
        for d in &file.decls {
            match d {
                Decl::Type(t) => {
                    if let TypeDef::Record { fields, .. } = &t.def {
                        records.insert(
                            t.name.clone(),
                            TypeInfo {
                                fields: fields
                                    .iter()
                                    .map(|f| resolve_ty(&f.ty, &named))
                                    .collect(),
                            },
                        );
                    }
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
                                copy_types.insert(n.clone());
                            }
                        }
                    }
                }
                _ => {}
            }
        }
    }
    Types {
        records,
        copy_types,
    }
}

fn resolve_ty(ty: &crate::ast::Type, named: &BTreeMap<String, Ty>) -> Ty {
    match &ty.kind {
        TypeKind::Bool => Ty::Bool,
        TypeKind::Ref { mutable, inner } => Ty::Ref {
            mutable: *mutable,
            inner: Box::new(resolve_ty(inner, named)),
        },
        TypeKind::Array { inner, len } => {
            let inner = resolve_ty(inner, named);
            if let Some(len) = len {
                let n = array_len(len);
                Ty::Array(Box::new(inner), n)
            } else {
                Ty::Slice(Box::new(inner))
            }
        }
        TypeKind::Tuple(ts) => {
            if ts.is_empty() {
                Ty::Unit
            } else {
                Ty::Tuple(ts.iter().map(|t| resolve_ty(t, named)).collect())
            }
        }
        TypeKind::Name { parts, args } => {
            let name = parts.last().cloned().unwrap_or_default();
            if let Some(k) = parse_intk(&name) {
                return Ty::Int(k);
            }
            match name.as_str() {
                "bool" => Ty::Bool,
                "str" => Ty::Str,
                "String" => Ty::String,
                "f32" => Ty::F32,
                "f64" => Ty::F64,
                "Option" if args.len() == 1 => Ty::Option(Box::new(resolve_ty(&args[0], named))),
                "Result" if args.len() == 2 => Ty::Result(
                    Box::new(resolve_ty(&args[0], named)),
                    Box::new(resolve_ty(&args[1], named)),
                ),
                "Vec" if args.len() == 1 => Ty::Vec(Box::new(resolve_ty(&args[0], named))),
                other => named.get(other).cloned().unwrap_or(Ty::Record {
                    name: other.to_string(),
                }),
            }
        }
    }
}

fn array_len(e: &crate::ast::Expr) -> u64 {
    match &e.kind {
        crate::ast::ExprKind::Literal(crate::ast::Literal::Int(s)) => {
            s.chars()
                .filter(|c| *c != '_')
                .collect::<String>()
                .parse()
                .unwrap_or(0)
        }
        _ => 0,
    }
}

fn parse_intk(name: &str) -> Option<crate::check::IntK> {
    use crate::check::IntK::*;
    Some(match name {
        "i8" => I8,
        "i16" => I16,
        "i32" => I32,
        "i64" => I64,
        "i128" => I128,
        "u8" => U8,
        "u16" => U16,
        "u32" => U32,
        "u64" => U64,
        "u128" => U128,
        "usize" => Usize,
        _ => return None,
    })
}

fn is_copy(ty: &Ty, types: &Types) -> bool {
    match ty {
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
            if !types.copy_types.contains(name) {
                return false;
            }
            if let Some(info) = types.records.get(name) {
                info.fields.iter().all(|f| is_copy(f, types))
            } else {
                true
            }
        }
        _ => false,
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum SlotOwn {
    Uninit,
    Live,
    Moved,
}

#[derive(Clone, Debug, Eq, PartialEq)]
enum Origin {
    Param(u32),
    Local,
    Unknown,
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct Canon {
    slot: u32,
    path: Vec<PathBit>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
enum PathBit {
    Field(u32),
    Index,
}

#[derive(Clone, Debug)]
struct Borrow {
    place: Canon,
    mutable: bool,
}

#[derive(Clone, Debug)]
struct State {
    slots: Vec<SlotOwn>,
    borrows: BTreeMap<u32, Borrow>,
    next_borrow: u32,
    temp_holds: BTreeMap<u32, BTreeSet<u32>>,
    slot_holds: Vec<BTreeSet<u32>>,
    slot_fresh: Vec<bool>,
    temp_origin: BTreeMap<u32, Origin>,
    slot_origin: Vec<Origin>,
    temp_ty: BTreeMap<u32, Ty>,
    borrow_src: BTreeMap<u32, (u32, u32)>,
}

impl State {
    fn new(f: &Function) -> Self {
        let n = f.slots.len();
        let mut slots = vec![SlotOwn::Uninit; n];
        let mut slot_origin = vec![Origin::Unknown; n];
        for i in 0..f.params.len().min(n) {
            slots[i] = SlotOwn::Live;
            if matches!(f.slots[i].1, Ty::Ref { .. }) {
                slot_origin[i] = Origin::Param(i as u32);
            }
        }
        Self {
            slots,
            borrows: BTreeMap::new(),
            next_borrow: 0,
            temp_holds: BTreeMap::new(),
            slot_holds: vec![BTreeSet::new(); n],
            slot_fresh: vec![false; n],
            temp_origin: BTreeMap::new(),
            slot_origin,
            temp_ty: BTreeMap::new(),
            borrow_src: BTreeMap::new(),
        }
    }

    fn merge_from(&mut self, other: &State) -> bool {
        let mut changed = false;
        for i in 0..self.slots.len() {
            let m = match (self.slots[i], other.slots[i]) {
                (SlotOwn::Moved, _) | (_, SlotOwn::Moved) => SlotOwn::Moved,
                (SlotOwn::Uninit, _) | (_, SlotOwn::Uninit) => SlotOwn::Uninit,
                _ => SlotOwn::Live,
            };
            if m != self.slots[i] {
                self.slots[i] = m;
                changed = true;
            }
            let h = self.slot_holds[i]
                .union(&other.slot_holds[i])
                .copied()
                .collect::<BTreeSet<_>>();
            if h != self.slot_holds[i] {
                self.slot_holds[i] = h;
                changed = true;
            }
            if other.slot_fresh[i] && !self.slot_fresh[i] {
                self.slot_fresh[i] = true;
                changed = true;
            }
            if self.slot_origin[i] != other.slot_origin[i] && other.slot_origin[i] != Origin::Unknown
            {
                if self.slot_origin[i] == Origin::Unknown {
                    self.slot_origin[i] = other.slot_origin[i].clone();
                    changed = true;
                } else if self.slot_origin[i] != other.slot_origin[i] {
                    self.slot_origin[i] = Origin::Unknown;
                    changed = true;
                }
            }
        }
        for (id, b) in &other.borrows {
            if !self.borrows.contains_key(id) {
                self.borrows.insert(*id, b.clone());
                changed = true;
            }
        }
        if other.next_borrow > self.next_borrow {
            self.next_borrow = other.next_borrow;
            changed = true;
        }
        for (t, h) in &other.temp_holds {
            let e = self.temp_holds.entry(*t).or_default();
            let before = e.len();
            e.extend(h.iter().copied());
            if e.len() != before {
                changed = true;
            }
        }
        for (t, o) in &other.temp_origin {
            self.temp_origin.entry(*t).or_insert_with(|| o.clone());
        }
        for (t, ty) in &other.temp_ty {
            self.temp_ty.entry(*t).or_insert_with(|| ty.clone());
        }
        for (id, p) in &other.borrow_src {
            self.borrow_src.entry(*id).or_insert(*p);
        }
        changed
    }
}

fn check_fn(f: &Function, types: &Types, path: &str, errors: &mut Vec<Error>) {
    if f.blocks.is_empty() {
        return;
    }
    let live = liveness(f);
    let mut in_state: Vec<Option<State>> = vec![None; f.blocks.len()];
    in_state[0] = Some(State::new(f));
    let mut iter = 0;
    loop {
        iter += 1;
        if iter > f.blocks.len() * 8 + 16 {
            errors.push(Error::new(
                "E0302",
                "ownership could not be proved",
                path.to_string(),
                1,
                1,
            ));
            return;
        }
        let mut changed = false;
        for bi in 0..f.blocks.len() {
            let Some(mut st) = in_state[bi].clone() else {
                continue;
            };
            let b = &f.blocks[bi];
            for (ii, inst) in b.insts.iter().enumerate() {
                let borrow_id = (bi as u32) * 10_000 + (ii as u32);
                if let Err(e) = step(f, types, path, &mut st, inst, &live[bi][ii], borrow_id) {
                    errors.push(e);
                    return;
                }
            }
            for succ in succs(f, b) {
                if let Some(si) = f.blocks.iter().position(|x| x.name == succ) {
                    match &mut in_state[si] {
                        None => {
                            in_state[si] = Some(st.clone());
                            changed = true;
                        }
                        Some(cur) => {
                            if cur.merge_from(&st) {
                                changed = true;
                            }
                        }
                    }
                }
            }
        }
        if !changed {
            break;
        }
    }
}

#[derive(Clone)]
struct LiveAfter {
    temps: BTreeSet<u32>,
    slots: BTreeSet<u32>,
}

fn liveness(f: &Function) -> Vec<Vec<LiveAfter>> {
    let n = f.blocks.len();
    let mut live_in_t: Vec<BTreeSet<u32>> = vec![BTreeSet::new(); n];
    let mut live_in_s: Vec<BTreeSet<u32>> = vec![BTreeSet::new(); n];
    loop {
        let mut changed = false;
        for bi in (0..n).rev() {
            let b = &f.blocks[bi];
            let mut t = BTreeSet::new();
            let mut s = BTreeSet::new();
            for succ in succs(f, b) {
                if let Some(si) = f.blocks.iter().position(|x| x.name == succ) {
                    t.extend(live_in_t[si].iter().copied());
                    s.extend(live_in_s[si].iter().copied());
                }
            }
            for inst in b.insts.iter().rev() {
                kill_def(inst, &mut t, &mut s);
                gen_use(inst, &mut t, &mut s);
            }
            if t != live_in_t[bi] || s != live_in_s[bi] {
                live_in_t[bi] = t;
                live_in_s[bi] = s;
                changed = true;
            }
        }
        if !changed {
            break;
        }
    }
    let mut out = Vec::new();
    for bi in 0..n {
        let b = &f.blocks[bi];
        let mut after = vec![
            LiveAfter {
                temps: BTreeSet::new(),
                slots: BTreeSet::new(),
            };
            b.insts.len()
        ];
        let mut t = BTreeSet::new();
        let mut s = BTreeSet::new();
        for succ in succs(f, b) {
            if let Some(si) = f.blocks.iter().position(|x| x.name == succ) {
                t.extend(live_in_t[si].iter().copied());
                s.extend(live_in_s[si].iter().copied());
            }
        }
        for ii in (0..b.insts.len()).rev() {
            after[ii] = LiveAfter {
                temps: t.clone(),
                slots: s.clone(),
            };
            kill_def(&b.insts[ii], &mut t, &mut s);
            gen_use(&b.insts[ii], &mut t, &mut s);
        }
        out.push(after);
    }
    out
}

fn succs(f: &Function, b: &crate::sir::Block) -> Vec<String> {
    let _ = f;
    match b.insts.last().map(|i| &i.kind) {
        Some(InstKind::Jump { target }) => vec![target.clone()],
        Some(InstKind::Branch { then_b, else_b, .. }) => vec![then_b.clone(), else_b.clone()],
        _ => Vec::new(),
    }
}

fn kill_def(inst: &crate::sir::Inst, temps: &mut BTreeSet<u32>, slots: &mut BTreeSet<u32>) {
    if let Some(d) = inst.dest {
        temps.remove(&d);
    }
    if let InstKind::Store { place, .. } = &inst.kind {
        if let Place::Slot(s) = place {
            slots.remove(s);
        }
    }
}

fn gen_use(inst: &crate::sir::Inst, temps: &mut BTreeSet<u32>, slots: &mut BTreeSet<u32>) {
    let mut vals = Vec::new();
    collect_vals(&inst.kind, &mut vals);
    for v in vals {
        match v {
            Value::Temp(n) => {
                temps.insert(*n);
            }
            Value::Slot(n) => {
                slots.insert(*n);
            }
            _ => {}
        }
    }
    match &inst.kind {
        InstKind::Load { place }
        | InstKind::Move { place }
        | InstKind::Borrow { place, .. }
        | InstKind::Drop { place }
        | InstKind::Field { base: place, .. }
        | InstKind::Index { base: place, .. } => place_use(place, temps, slots),
        InstKind::Store { place, .. } => {
            if !matches!(place, Place::Slot(_)) {
                place_use(place, temps, slots);
            }
        }
        _ => {}
    }
}

fn place_use(p: &Place, temps: &mut BTreeSet<u32>, slots: &mut BTreeSet<u32>) {
    match p {
        Place::Slot(s) => {
            slots.insert(*s);
        }
        Place::Field { base, .. } => place_use(base, temps, slots),
        Place::Index { base, index } => {
            place_use(base, temps, slots);
            match index {
                Value::Temp(n) => {
                    temps.insert(*n);
                }
                Value::Slot(n) => {
                    slots.insert(*n);
                }
                _ => {}
            }
        }
        Place::Deref { ptr } => match ptr {
            Value::Temp(n) => {
                temps.insert(*n);
            }
            Value::Slot(n) => {
                slots.insert(*n);
            }
            _ => {}
        },
    }
}

fn collect_vals<'a>(k: &'a InstKind, out: &mut Vec<&'a Value>) {
    match k {
        InstKind::Const { val, .. } | InstKind::CopyVal { val } => out.push(val),
        InstKind::Store { val, .. } => out.push(val),
        InstKind::Add { a, b, .. }
        | InstKind::Sub { a, b, .. }
        | InstKind::Mul { a, b, .. }
        | InstKind::Div { a, b, .. }
        | InstKind::Rem { a, b, .. }
        | InstKind::Cmp { a, b, .. } => {
            out.push(a);
            out.push(b);
        }
        InstKind::Neg { a, .. } | InstKind::Not { a } => out.push(a),
        InstKind::Index { index, .. } => out.push(index),
        InstKind::Slice { base, start, end } => {
            out.push(base);
            out.push(start);
            out.push(end);
        }
        InstKind::Len { base } => out.push(base),
        InstKind::Call { args, .. } => {
            for a in args {
                out.push(a);
            }
        }
        InstKind::Branch { cond, .. } => out.push(cond),
        InstKind::Return { val: Some(v) } => out.push(v),
        InstKind::CheckRange { val, .. }
        | InstKind::CheckOverflow { val, .. }
        | InstKind::CheckDivzero { val }
        | InstKind::CheckPre { val }
        | InstKind::CheckPost { val }
        | InstKind::CheckInvariant { val }
        | InstKind::CheckAssert { val } => out.push(val),
        InstKind::CheckBounds { index, len } => {
            out.push(index);
            out.push(len);
        }
        InstKind::MakeRecord { fields, .. }
        | InstKind::MakeArray { elems: fields, .. }
        | InstKind::MakeEnum { fields, .. } => {
            for f in fields {
                out.push(f);
            }
        }
        InstKind::MakeOption { some: Some(v), .. } => out.push(v),
        InstKind::MakeResult { payload, .. } => out.push(payload),
        InstKind::Tag { val } | InstKind::Payload { val, .. } => out.push(val),
        InstKind::TryFrom { src, .. } | InstKind::FromConv { src, .. } => out.push(src),
        _ => {}
    }
}

fn step(
    f: &Function,
    types: &Types,
    path: &str,
    st: &mut State,
    inst: &crate::sir::Inst,
    live: &LiveAfter,
    borrow_id: u32,
) -> Result<(), Error> {
    match &inst.kind {
        InstKind::Borrow { place, mutable } => {
            let canon = canon_place(f, st, place)?;
            check_not_moved(st, &canon, path, inst)?;
            check_borrow_conflict(st, &canon, *mutable, path, inst)?;
            let id = borrow_id;
            if id + 1 > st.next_borrow {
                st.next_borrow = id + 1;
            }
            st.borrows.insert(
                id,
                Borrow {
                    place: canon.clone(),
                    mutable: *mutable,
                },
            );
            st.borrow_src
                .insert(id, (inst.pos.line, inst.pos.column));
            if let Some(d) = inst.dest {
                st.temp_holds.insert(d, BTreeSet::from([id]));
                let origin = origin_of_place(f, st, &canon);
                st.temp_origin.insert(d, origin);
                st.temp_ty.insert(
                    d,
                    Ty::Ref {
                        mutable: *mutable,
                        inner: Box::new(place_ty(f, types, st, place)),
                    },
                );
            }
        }
        InstKind::Load { place } => {
            let ty = place_ty(f, types, st, place);
            check_read(f, st, place, path, inst)?;
            if let Place::Slot(s) = place {
                if (*s as usize) < st.slot_fresh.len() {
                    st.slot_fresh[*s as usize] = false;
                }
            }
            if let Some(d) = inst.dest {
                if matches!(ty, Ty::Ref { .. }) {
                    copy_holds_from_place(st, place, d);
                }
                st.temp_ty.insert(d, ty);
                st.temp_origin
                    .insert(d, origin_of_value_place(f, st, place));
            }
        }
        InstKind::Move { place } => {
            let ty = place_ty(f, types, st, place);
            let held = if matches!(ty, Ty::Ref { .. }) {
                match place {
                    Place::Slot(s) => st
                        .slot_holds
                        .get(*s as usize)
                        .cloned()
                        .unwrap_or_default(),
                    Place::Deref { ptr } => holds_of(st, ptr),
                    _ => BTreeSet::new(),
                }
            } else {
                BTreeSet::new()
            };
            let origin = origin_of_value_place(f, st, place);
            check_move(f, types, st, place, path, inst)?;
            if let Place::Slot(s) = place {
                if (*s as usize) < st.slot_fresh.len() {
                    st.slot_fresh[*s as usize] = false;
                }
            }
            if let Some(d) = inst.dest {
                if matches!(ty, Ty::Ref { .. }) {
                    st.temp_holds.insert(d, held);
                }
                st.temp_ty.insert(d, ty);
                st.temp_origin.insert(d, origin);
            }
        }
        InstKind::Store { place, val } => {
            if let Place::Slot(s) = place {
                let i = *s as usize;
                if i < st.slots.len() && st.slots[i] == SlotOwn::Live {
                    check_write(f, st, place, path, inst)?;
                } else if i < st.slots.len() && st.slots[i] == SlotOwn::Moved {
                    // Reassignment after a move restores ownership.
                }
                if i < st.slots.len() {
                    st.slots[i] = SlotOwn::Live;
                    st.slot_holds[i] = holds_of(st, val);
                    st.slot_origin[i] = origin_of_val(st, val);
                    st.slot_fresh[i] = !st.slot_holds[i].is_empty();
                }
            } else {
                check_write(f, st, place, path, inst)?;
            }
        }
        InstKind::Drop { place } => {
            let canon = canon_place(f, st, place)?;
            match slot_own(st, canon.slot) {
                SlotOwn::Moved | SlotOwn::Uninit => {
                    // M18: a moved value is not dropped again. An uninitialised
                    // slot owns nothing.
                }
                SlotOwn::Live => {
                    check_write(f, st, place, path, inst)?;
                    if canon.path.is_empty() {
                        let i = canon.slot as usize;
                        if i < st.slots.len() {
                            st.slots[i] = SlotOwn::Moved;
                            st.slot_holds[i].clear();
                            st.slot_fresh[i] = false;
                        }
                    }
                }
            }
        }
        InstKind::Return { val } => {
            if matches!(f.ret, Ty::Ref { .. }) {
                check_return_ref(f, st, val.as_ref(), path, inst)?;
            }
        }
        InstKind::Call { args, .. } => {
            for a in args {
                use_val(st, a, types, path, inst)?;
            }
        }
        _ => {
            let mut vals = Vec::new();
            collect_vals(&inst.kind, &mut vals);
            for v in vals {
                use_val(st, v, types, path, inst)?;
            }
            if let Some(d) = inst.dest {
                transfer_holds(st, &inst.kind, d);
            }
        }
    }
    if let Some(d) = inst.dest {
        if !st.temp_ty.contains_key(&d) {
            if let Some(ty) = dest_ty(f, types, inst) {
                st.temp_ty.insert(d, ty);
            }
        }
    }
    expire(st, live);
    Ok(())
}

fn expire(st: &mut State, live: &LiveAfter) {
    let mut live_ids = BTreeSet::new();
    for (t, hs) in &st.temp_holds {
        if live.temps.contains(t) {
            live_ids.extend(hs.iter().copied());
        }
    }
    for (i, hs) in st.slot_holds.iter().enumerate() {
        if live.slots.contains(&(i as u32)) || st.slot_fresh.get(i).copied().unwrap_or(false) {
            live_ids.extend(hs.iter().copied());
        }
    }
    st.borrows.retain(|id, _| live_ids.contains(id));
}

fn dest_ty(f: &Function, types: &Types, inst: &crate::sir::Inst) -> Option<Ty> {
    match &inst.kind {
        InstKind::Const { ty, .. } => Some(ty.clone()),
        InstKind::Load { place } | InstKind::Move { place } => {
            Some(place_ty(f, types, &State::new(f), place))
        }
        InstKind::Borrow { place, mutable } => Some(Ty::Ref {
            mutable: *mutable,
            inner: Box::new(place_ty(f, types, &State::new(f), place)),
        }),
        InstKind::MakeRecord { ty, .. }
        | InstKind::MakeEnum { ty, .. }
        | InstKind::MakeArray { ty, .. }
        | InstKind::MakeOption { ty, .. }
        | InstKind::MakeResult { ty, .. } => Some(ty.clone()),
        InstKind::Add { ty, .. }
        | InstKind::Sub { ty, .. }
        | InstKind::Mul { ty, .. }
        | InstKind::Div { ty, .. }
        | InstKind::Rem { ty, .. }
        | InstKind::Neg { ty, .. }
        | InstKind::CheckRange { ty, .. }
        | InstKind::CheckOverflow { ty, .. } => Some(ty.clone()),
        InstKind::Cmp { .. } | InstKind::Not { .. } | InstKind::Tag { .. } => Some(Ty::Bool),
        InstKind::Len { .. } => Some(Ty::Int(crate::check::IntK::Usize)),
        InstKind::Call { name, .. } => {
            let _ = name;
            None
        }
        _ => None,
    }
}

fn transfer_holds(st: &mut State, kind: &InstKind, dest: u32) {
    match kind {
        InstKind::CopyVal { val } => {
            st.temp_holds.insert(dest, holds_of(st, val));
            st.temp_origin.insert(dest, origin_of_val(st, val));
        }
        InstKind::Const { .. } => {
            st.temp_holds.insert(dest, BTreeSet::new());
            st.temp_origin.insert(dest, Origin::Unknown);
        }
        _ => {}
    }
}

fn use_val(
    st: &State,
    v: &Value,
    types: &Types,
    path: &str,
    inst: &crate::sir::Inst,
) -> Result<(), Error> {
    match v {
        Value::Temp(t) => {
            if let Some(ty) = st.temp_ty.get(t) {
                if matches!(ty, Ty::Ref { .. }) {
                    return Ok(());
                }
                let _ = types;
            }
            Ok(())
        }
        Value::Slot(s) => {
            if slot_own(st, *s) == SlotOwn::Moved {
                return Err(err("E0301", "use of a moved value", path, inst));
            }
            Ok(())
        }
        _ => Ok(()),
    }
}

fn check_return_ref(
    f: &Function,
    st: &State,
    val: Option<&Value>,
    path: &str,
    inst: &crate::sir::Inst,
) -> Result<(), Error> {
    let Some(v) = val else {
        return Err(err("E0303", "returned reference is missing", path, inst));
    };
    let origin = origin_of_val(st, v);
    let ref_params: Vec<u32> = f
        .params
        .iter()
        .enumerate()
        .filter(|(_, (_, t))| matches!(t, Ty::Ref { .. }))
        .map(|(i, _)| i as u32)
        .collect();
    let src = match v {
        Value::Temp(t) => st.borrow_src_of_temp(*t),
        Value::Slot(s) => st.borrow_src_of_slot(*s),
        _ => None,
    };
    match origin {
        Origin::Local | Origin::Unknown => {
            let (line, col) = src.unwrap_or((inst.pos.line, inst.pos.column));
            Err(Error::new(
                "E0303",
                "reference outlives the value it points to",
                path.to_string(),
                line,
                col,
            ))
        }
        Origin::Param(_) => {
            if ref_params.len() != 1 {
                Err(err(
                    "E0303",
                    "returned reference does not follow M4",
                    path,
                    inst,
                ))
            } else {
                Ok(())
            }
        }
    }
}

impl State {
    fn borrow_src_of_temp(&self, t: u32) -> Option<(u32, u32)> {
        let hs = self.temp_holds.get(&t)?;
        let id = hs.iter().next()?;
        self.borrow_src.get(id).copied()
    }

    fn borrow_src_of_slot(&self, s: u32) -> Option<(u32, u32)> {
        let hs = self.slot_holds.get(s as usize)?;
        let id = hs.iter().next()?;
        self.borrow_src.get(id).copied()
    }
}

fn check_read(
    f: &Function,
    st: &State,
    place: &Place,
    path: &str,
    inst: &crate::sir::Inst,
) -> Result<(), Error> {
    let canon = canon_place(f, st, place)?;
    check_not_moved(st, &canon, path, inst)?;
    if through_own_borrow(st, place) {
        return Ok(());
    }
    for b in st.borrows.values() {
        if overlap(&b.place, &canon) && b.mutable {
            return Err(err(
                "E0302",
                "value is borrowed as mutable",
                path,
                inst,
            ));
        }
    }
    Ok(())
}

fn check_write(
    f: &Function,
    st: &State,
    place: &Place,
    path: &str,
    inst: &crate::sir::Inst,
) -> Result<(), Error> {
    let canon = canon_place(f, st, place)?;
    check_not_moved(st, &canon, path, inst)?;
    if through_own_borrow(st, place) {
        return Ok(());
    }
    for b in st.borrows.values() {
        if overlap(&b.place, &canon) {
            return Err(err("E0302", "value is borrowed", path, inst));
        }
    }
    Ok(())
}

fn check_move(
    f: &Function,
    types: &Types,
    st: &mut State,
    place: &Place,
    path: &str,
    inst: &crate::sir::Inst,
) -> Result<(), Error> {
    match place {
        Place::Field { .. } => {
            let ty = place_ty(f, types, st, place);
            if !is_copy(&ty, types) {
                return Err(err(
                    "E0301",
                    "moving a field out of a record is not allowed",
                    path,
                    inst,
                ));
            }
        }
        Place::Index { .. } => {
            let ty = place_ty(f, types, st, place);
            if !is_copy(&ty, types) {
                return Err(err(
                    "E0301",
                    "moving an element out of a collection is not allowed",
                    path,
                    inst,
                ));
            }
        }
        Place::Deref { .. } => {
            let ty = place_ty(f, types, st, place);
            if !is_copy(&ty, types) {
                return Err(err(
                    "E0302",
                    "cannot move a value through a reference",
                    path,
                    inst,
                ));
            }
        }
        Place::Slot(_) => {}
    }
    let ty = place_ty(f, types, st, place);
    if is_copy(&ty, types) {
        return check_read(f, st, place, path, inst);
    }
    check_write(f, st, place, path, inst)?;
    if let Place::Slot(s) = place {
        let i = *s as usize;
        if i < st.slots.len() {
            st.slots[i] = SlotOwn::Moved;
            st.slot_holds[i].clear();
        }
    }
    Ok(())
}

fn check_borrow_conflict(
    st: &State,
    canon: &Canon,
    mutable: bool,
    path: &str,
    inst: &crate::sir::Inst,
) -> Result<(), Error> {
    for b in st.borrows.values() {
        if overlap(&b.place, canon) && (mutable || b.mutable) {
            return Err(err("E0302", "conflicting borrows", path, inst));
        }
    }
    Ok(())
}

fn check_not_moved(
    st: &State,
    canon: &Canon,
    path: &str,
    inst: &crate::sir::Inst,
) -> Result<(), Error> {
    match slot_own(st, canon.slot) {
        SlotOwn::Moved => Err(err("E0301", "use of a moved value", path, inst)),
        SlotOwn::Uninit => Err(err("E0301", "use of an uninitialised value", path, inst)),
        SlotOwn::Live => Ok(()),
    }
}

fn through_own_borrow(st: &State, place: &Place) -> bool {
    match place {
        Place::Deref { ptr } => {
            let hs = holds_of(st, ptr);
            hs.iter().any(|id| st.borrows.contains_key(id))
        }
        Place::Field { base, .. } | Place::Index { base, .. } => through_own_borrow(st, base),
        Place::Slot(_) => false,
    }
}

fn overlap(a: &Canon, b: &Canon) -> bool {
    if a.slot != b.slot {
        return false;
    }
    let n = a.path.len().min(b.path.len());
    for i in 0..n {
        match (&a.path[i], &b.path[i]) {
            (PathBit::Field(x), PathBit::Field(y)) if x != y => return false,
            (PathBit::Index, _) | (_, PathBit::Index) => return true,
            _ => {}
        }
    }
    true
}

fn canon_place(f: &Function, st: &State, place: &Place) -> Result<Canon, Error> {
    match place {
        Place::Slot(s) => Ok(Canon {
            slot: *s,
            path: Vec::new(),
        }),
        Place::Field { base, index } => {
            let mut c = canon_place(f, st, base)?;
            c.path.push(PathBit::Field(*index));
            Ok(c)
        }
        Place::Index { base, .. } => {
            let mut c = canon_place(f, st, base)?;
            c.path.push(PathBit::Index);
            Ok(c)
        }
        Place::Deref { ptr } => {
            if let Some(c) = place_of_ref(st, ptr) {
                Ok(c)
            } else if let Value::Slot(s) = ptr {
                Ok(Canon {
                    slot: *s,
                    path: Vec::new(),
                })
            } else {
                Ok(Canon {
                    slot: 0,
                    path: Vec::new(),
                })
            }
        }
    }
}

fn place_of_ref(st: &State, ptr: &Value) -> Option<Canon> {
    let hs = holds_of(st, ptr);
    let id = *hs.iter().next()?;
    st.borrows.get(&id).map(|b| b.place.clone())
}

fn holds_of(st: &State, v: &Value) -> BTreeSet<u32> {
    match v {
        Value::Temp(t) => st.temp_holds.get(t).cloned().unwrap_or_default(),
        Value::Slot(s) => st
            .slot_holds
            .get(*s as usize)
            .cloned()
            .unwrap_or_default(),
        _ => BTreeSet::new(),
    }
}

fn origin_of_val(st: &State, v: &Value) -> Origin {
    match v {
        Value::Temp(t) => st.temp_origin.get(t).cloned().unwrap_or(Origin::Unknown),
        Value::Slot(s) => st
            .slot_origin
            .get(*s as usize)
            .cloned()
            .unwrap_or(Origin::Unknown),
        _ => Origin::Unknown,
    }
}

fn origin_of_place(f: &Function, st: &State, canon: &Canon) -> Origin {
    if (canon.slot as usize) < f.params.len() {
        Origin::Param(canon.slot)
    } else if let Some(o) = st.slot_origin.get(canon.slot as usize) {
        if matches!(o, Origin::Param(_)) {
            o.clone()
        } else {
            Origin::Local
        }
    } else {
        Origin::Local
    }
}

fn origin_of_value_place(f: &Function, st: &State, place: &Place) -> Origin {
    match place {
        Place::Slot(s) => st
            .slot_origin
            .get(*s as usize)
            .cloned()
            .unwrap_or(Origin::Unknown),
        Place::Deref { ptr } => origin_of_val(st, ptr),
        _ => {
            let _ = f;
            Origin::Unknown
        }
    }
}

fn copy_holds_from_place(st: &mut State, place: &Place, dest: u32) {
    match place {
        Place::Slot(s) => {
            let h = st
                .slot_holds
                .get(*s as usize)
                .cloned()
                .unwrap_or_default();
            st.temp_holds.insert(dest, h);
        }
        Place::Deref { ptr } => {
            st.temp_holds.insert(dest, holds_of(st, ptr));
        }
        _ => {
            st.temp_holds.insert(dest, BTreeSet::new());
        }
    }
}

fn slot_own(st: &State, s: u32) -> SlotOwn {
    st.slots
        .get(s as usize)
        .copied()
        .unwrap_or(SlotOwn::Uninit)
}

fn place_ty(f: &Function, types: &Types, st: &State, place: &Place) -> Ty {
    match place {
        Place::Slot(s) => f
            .slots
            .get(*s as usize)
            .map(|(_, t)| t.clone())
            .unwrap_or(Ty::Unit),
        Place::Field { base, index } => {
            let bt = place_ty(f, types, st, base);
            let core = deref_all(&bt);
            if let Ty::Record { name } = core {
                types
                    .records
                    .get(name)
                    .and_then(|r| r.fields.get(*index as usize).cloned())
                    .unwrap_or(Ty::Unit)
            } else if let Ty::Enum { name } = core {
                let _ = name;
                Ty::Unit
            } else {
                Ty::Unit
            }
        }
        Place::Index { base, .. } => {
            let bt = place_ty(f, types, st, base);
            match deref_all(&bt) {
                Ty::Array(i, _) | Ty::Slice(i) | Ty::Vec(i) => *i.clone(),
                _ => Ty::Unit,
            }
        }
        Place::Deref { ptr } => match ptr {
            Value::Slot(s) => match f.slots.get(*s as usize).map(|(_, t)| t) {
                Some(Ty::Ref { inner, .. }) => *inner.clone(),
                _ => Ty::Unit,
            },
            Value::Temp(t) => match st.temp_ty.get(t) {
                Some(Ty::Ref { inner, .. }) => *inner.clone(),
                _ => Ty::Unit,
            },
            _ => Ty::Unit,
        },
    }
}

fn deref_all(t: &Ty) -> &Ty {
    match t {
        Ty::Ref { inner, .. } => deref_all(inner),
        other => other,
    }
}

fn err(code: &'static str, msg: &str, path: &str, inst: &crate::sir::Inst) -> Error {
    Error::new(
        code,
        msg,
        path.to_string(),
        inst.pos.line,
        inst.pos.column,
    )
}
