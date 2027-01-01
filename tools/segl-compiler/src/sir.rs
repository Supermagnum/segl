use crate::ast::Pos;
use crate::check::Ty;

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Program {
    pub path: String,
    pub name: String,
    pub version: String,
    pub functions: Vec<Function>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Function {
    pub name: String,
    pub params: Vec<(String, Ty)>,
    pub ret: Ty,
    pub slots: Vec<(String, Ty)>,
    pub blocks: Vec<Block>,
    pub is_test: bool,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Block {
    pub name: String,
    pub insts: Vec<Inst>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Inst {
    pub pos: Pos,
    pub dest: Option<u32>,
    pub kind: InstKind,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Value {
    Temp(u32),
    Slot(u32),
    Int(i128),
    Bool(bool),
    Unit,
    Str(String),
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Place {
    Slot(u32),
    Field { base: Box<Place>, index: u32 },
    Index { base: Box<Place>, index: Value },
    Deref { ptr: Value },
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum InstKind {
    Const {
        ty: Ty,
        val: Value,
    },
    Load {
        place: Place,
    },
    Store {
        place: Place,
        val: Value,
    },
    Add {
        ty: Ty,
        a: Value,
        b: Value,
    },
    Sub {
        ty: Ty,
        a: Value,
        b: Value,
    },
    Mul {
        ty: Ty,
        a: Value,
        b: Value,
    },
    Div {
        ty: Ty,
        a: Value,
        b: Value,
    },
    Rem {
        ty: Ty,
        a: Value,
        b: Value,
    },
    Neg {
        ty: Ty,
        a: Value,
    },
    Not {
        a: Value,
    },
    Cmp {
        op: CmpOp,
        a: Value,
        b: Value,
    },
    Field {
        base: Place,
        index: u32,
    },
    Index {
        base: Place,
        index: Value,
    },
    Slice {
        base: Value,
        start: Value,
        end: Value,
    },
    Len {
        base: Value,
    },
    Call {
        name: String,
        args: Vec<Value>,
    },
    Move {
        place: Place,
    },
    Borrow {
        place: Place,
        mutable: bool,
    },
    Drop {
        place: Place,
    },
    Jump {
        target: String,
    },
    Branch {
        cond: Value,
        then_b: String,
        else_b: String,
    },
    Return {
        val: Option<Value>,
    },
    CheckRange {
        ty: Ty,
        val: Value,
    },
    CheckOverflow {
        ty: Ty,
        val: Value,
    },
    CheckDivzero {
        val: Value,
    },
    CheckBounds {
        index: Value,
        len: Value,
    },
    CheckPre {
        val: Value,
    },
    CheckPost {
        val: Value,
    },
    CheckInvariant {
        val: Value,
    },
    CheckAssert {
        val: Value,
    },
    Fault {
        code: &'static str,
    },
    MakeRecord {
        ty: Ty,
        fields: Vec<Value>,
    },
    MakeEnum {
        ty: Ty,
        variant: u32,
        fields: Vec<Value>,
    },
    MakeArray {
        ty: Ty,
        elems: Vec<Value>,
    },
    MakeOption {
        ty: Ty,
        some: Option<Value>,
    },
    MakeResult {
        ty: Ty,
        ok: bool,
        payload: Value,
    },
    Tag {
        val: Value,
    },
    Payload {
        val: Value,
        index: u32,
    },
    TryFrom {
        dest: Ty,
        src: Value,
        src_ty: Ty,
    },
    FromConv {
        dest: Ty,
        src: Value,
    },
    CopyVal {
        val: Value,
    },
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CmpOp {
    Eq,
    Ne,
    Lt,
    Le,
    Gt,
    Ge,
}

impl Program {
    pub fn display(&self) -> String {
        let mut out = String::new();
        out.push_str(&format!(
            "program {} version {} file {}\n",
            self.name, self.version, self.path
        ));
        for f in &self.functions {
            out.push_str(&format!("fn {} -> {}\n", f.name, ty_name(&f.ret)));
            for (n, t) in &f.params {
                out.push_str(&format!("  param {n}: {}\n", ty_name(t)));
            }
            for (i, (n, t)) in f.slots.iter().enumerate() {
                out.push_str(&format!("  slot {i} {n}: {}\n", ty_name(t)));
            }
            for b in &f.blocks {
                out.push_str(&format!("  block {}\n", b.name));
                for inst in &b.insts {
                    out.push_str(&format!(
                        "    {}:{} {}\n",
                        inst.pos.line,
                        inst.pos.column,
                        inst_text(inst)
                    ));
                }
            }
        }
        out
    }
}

fn inst_text(inst: &Inst) -> String {
    let d = inst
        .dest
        .map(|n| format!("%{n} = "))
        .unwrap_or_default();
    let k = match &inst.kind {
        InstKind::Const { ty, val } => format!("const {} {}", ty_name(ty), val_text(val)),
        InstKind::Load { place } => format!("load {}", place_text(place)),
        InstKind::Store { place, val } => format!("store {} {}", place_text(place), val_text(val)),
        InstKind::Add { ty, a, b } => format!("add {} {} {}", ty_name(ty), val_text(a), val_text(b)),
        InstKind::Sub { ty, a, b } => format!("sub {} {} {}", ty_name(ty), val_text(a), val_text(b)),
        InstKind::Mul { ty, a, b } => format!("mul {} {} {}", ty_name(ty), val_text(a), val_text(b)),
        InstKind::Div { ty, a, b } => format!("div {} {} {}", ty_name(ty), val_text(a), val_text(b)),
        InstKind::Rem { ty, a, b } => format!("rem {} {} {}", ty_name(ty), val_text(a), val_text(b)),
        InstKind::Neg { ty, a } => format!("neg {} {}", ty_name(ty), val_text(a)),
        InstKind::Not { a } => format!("not {}", val_text(a)),
        InstKind::Cmp { op, a, b } => format!("cmp {op:?} {} {}", val_text(a), val_text(b)),
        InstKind::Field { base, index } => format!("field {} {index}", place_text(base)),
        InstKind::Index { base, index } => {
            format!("index {} {}", place_text(base), val_text(index))
        }
        InstKind::Slice { base, start, end } => {
            format!("slice {} {} {}", val_text(base), val_text(start), val_text(end))
        }
        InstKind::Len { base } => format!("len {}", val_text(base)),
        InstKind::Call { name, args } => {
            let a: Vec<String> = args.iter().map(val_text).collect();
            format!("call {name} {}", a.join(" "))
        }
        InstKind::Move { place } => format!("move {}", place_text(place)),
        InstKind::Borrow { place, mutable } => {
            format!("borrow{} {}", if *mutable { "_mut" } else { "" }, place_text(place))
        }
        InstKind::Drop { place } => format!("drop {}", place_text(place)),
        InstKind::Jump { target } => format!("jump {target}"),
        InstKind::Branch {
            cond,
            then_b,
            else_b,
        } => format!("branch {} {then_b} {else_b}", val_text(cond)),
        InstKind::Return { val } => match val {
            Some(v) => format!("return {}", val_text(v)),
            None => "return".into(),
        },
        InstKind::CheckRange { ty, val } => format!("check_range {} {}", ty_name(ty), val_text(val)),
        InstKind::CheckOverflow { ty, val } => {
            format!("check_overflow {} {}", ty_name(ty), val_text(val))
        }
        InstKind::CheckDivzero { val } => format!("check_divzero {}", val_text(val)),
        InstKind::CheckBounds { index, len } => {
            format!("check_bounds {} {}", val_text(index), val_text(len))
        }
        InstKind::CheckPre { val } => format!("check_pre {}", val_text(val)),
        InstKind::CheckPost { val } => format!("check_post {}", val_text(val)),
        InstKind::CheckInvariant { val } => format!("check_invariant {}", val_text(val)),
        InstKind::CheckAssert { val } => format!("check_assert {}", val_text(val)),
        InstKind::Fault { code } => format!("fault {code}"),
        InstKind::MakeRecord { ty, fields } => {
            let a: Vec<String> = fields.iter().map(val_text).collect();
            format!("record {} {}", ty_name(ty), a.join(" "))
        }
        InstKind::MakeEnum {
            ty,
            variant,
            fields,
        } => {
            let a: Vec<String> = fields.iter().map(val_text).collect();
            format!("enum {} {variant} {}", ty_name(ty), a.join(" "))
        }
        InstKind::MakeArray { ty, elems } => {
            let a: Vec<String> = elems.iter().map(val_text).collect();
            format!("array {} {}", ty_name(ty), a.join(" "))
        }
        InstKind::MakeOption { ty, some } => match some {
            Some(v) => format!("some {} {}", ty_name(ty), val_text(v)),
            None => format!("none {}", ty_name(ty)),
        },
        InstKind::MakeResult { ty, ok, payload } => {
            format!(
                "{} {} {}",
                if *ok { "ok" } else { "err" },
                ty_name(ty),
                val_text(payload)
            )
        }
        InstKind::Tag { val } => format!("tag {}", val_text(val)),
        InstKind::Payload { val, index } => format!("payload {} {index}", val_text(val)),
        InstKind::TryFrom { dest, src, src_ty } => {
            format!(
                "try_from {} {} {}",
                ty_name(dest),
                ty_name(src_ty),
                val_text(src)
            )
        }
        InstKind::FromConv { dest, src } => format!("from {} {}", ty_name(dest), val_text(src)),
        InstKind::CopyVal { val } => format!("copy {}", val_text(val)),
    };
    format!("{d}{k}")
}

fn val_text(v: &Value) -> String {
    match v {
        Value::Temp(n) => format!("%{n}"),
        Value::Slot(n) => format!("s{n}"),
        Value::Int(n) => n.to_string(),
        Value::Bool(b) => b.to_string(),
        Value::Unit => "()".into(),
        Value::Str(s) => format!("{s:?}"),
    }
}

fn place_text(p: &Place) -> String {
    match p {
        Place::Slot(n) => format!("s{n}"),
        Place::Field { base, index } => format!("{}.{index}", place_text(base)),
        Place::Index { base, index } => format!("{}[{}]", place_text(base), val_text(index)),
        Place::Deref { ptr } => format!("*{}", val_text(ptr)),
    }
}

pub fn ty_name(t: &Ty) -> String {
    match t {
        Ty::Unit => "()".into(),
        Ty::Bool => "bool".into(),
        Ty::Int(k) => k.name().into(),
        Ty::F32 => "f32".into(),
        Ty::F64 => "f64".into(),
        Ty::Str => "str".into(),
        Ty::String => "String".into(),
        Ty::Duration => "Duration".into(),
        Ty::Instant => "Instant".into(),
        Ty::Range { name, .. } | Ty::New { name, .. } | Ty::Enum { name } | Ty::Record { name } => {
            name.clone()
        }
        Ty::Array(i, n) => format!("[{}; {n}]", ty_name(i)),
        Ty::Slice(i) => format!("[{}]", ty_name(i)),
        Ty::Tuple(ts) => {
            let p: Vec<String> = ts.iter().map(ty_name).collect();
            format!("({})", p.join(", "))
        }
        Ty::Option(i) => format!("Option<{}>", ty_name(i)),
        Ty::Result(a, b) => format!("Result<{}, {}>", ty_name(a), ty_name(b)),
        Ty::Ref { mutable, inner } => {
            if *mutable {
                format!("&mut {}", ty_name(inner))
            } else {
                format!("&{}", ty_name(inner))
            }
        }
        Ty::Vec(i) => format!("Vec<{}>", ty_name(i)),
        Ty::InferVec => "Vec<_>".into(),
        Ty::RangeError => "Range_Error".into(),
        Ty::ChannelError => "Channel_Error".into(),
    }
}

pub fn is_terminator(k: &InstKind) -> bool {
    matches!(
        k,
        InstKind::Jump { .. }
            | InstKind::Branch { .. }
            | InstKind::Return { .. }
            | InstKind::Fault { .. }
    )
}
