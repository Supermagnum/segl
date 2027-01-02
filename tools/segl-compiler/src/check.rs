//! Names, types, declarations and the match between specification and body.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use crate::ast::*;
use crate::error::Error;
use crate::lower;
use crate::project::{load, Source};
use crate::sir::*;

#[path = "conc.rs"]
mod conc;
#[path = "generic.rs"]
mod generic;
#[path = "units.rs"]
mod units;
pub use conc::Conc;
pub use generic::{Env, Extra, Gen};
#[cfg(feature = "test-signing")]
pub use units::{check_units, uses_of};

pub struct E {
    pub code: &'static str,
    pub msg: String,
    pub pos: Pos,
}
pub type R<T> = Result<T, E>;

pub fn err<T>(code: &'static str, msg: impl Into<String>, pos: Pos) -> R<T> {
    Err(E {
        code,
        msg: msg.into(),
        pos,
    })
}
pub fn unsupported<T>(what: &str, pos: Pos) -> R<T> {
    err("", format!("not supported yet: {what}"), pos)
}

pub struct Checked {
    pub program: Program,
    pub targets: Vec<String>,
    pub dir: std::path::PathBuf,
    pub read: Vec<(String, [u8; 64])>,
}

pub fn check_path(path: &Path) -> Result<Checked, Vec<Error>> {
    let src = load(path)?;
    crate::on_big_stack(move || check_source(src))
}

pub fn check_source(src: Source) -> Result<Checked, Vec<Error>> {
    let main_path = if src.body.is_some() {
        src.body_path.clone()
    } else {
        src.spec_path.clone()
    };
    let mut cx = new_cx(&src);
    let mut errs: Vec<Error> = Vec::new();
    let mut at = main_path.clone();
    let r = cx.run(&src, &mut at, &mut errs);
    if let Err(e) = r {
        errs.push(Error::new(e.code, e.msg, at, e.pos.line, e.pos.column));
    }
    if !errs.is_empty() {
        let sp = src.spec_path.clone();
        errs.sort_by_key(|e| (e.path != sp, e.line, e.column));
        return Err(errs);
    }
    Ok(Checked {
        program: cx.prog,
        targets: src.targets,
        dir: src.dir,
        read: src.read,
    })
}

fn new_cx(src: &Source) -> Cx {
    let main_path = if src.body.is_some() {
        src.body_path.clone()
    } else {
        src.spec_path.clone()
    };
    let any = src.spec.as_ref().or(src.body.as_ref());
    let name = any.map(|f| f.name.clone()).unwrap_or_default();
    let version = src
        .spec
        .as_ref()
        .and_then(|f| f.version.clone())
        .unwrap_or_else(|| "0.0.0".into());
    let file = Path::new(&main_path)
        .file_name()
        .map(|s| s.to_string_lossy().to_string())
        .unwrap_or_default();
    Cx {
        prog: Program {
            name,
            version,
            file,
            path: main_path.clone(),
            kind: src.kind,
            defs: vec![],
            functions: vec![],
            main: None,
            shared: Shared::default(),
        },
        types: BTreeMap::new(),
        pending: BTreeMap::new(),
        resolving: BTreeSet::new(),
        consts: BTreeMap::new(),
        const_decls: BTreeMap::new(),
        fns: BTreeMap::new(),
        methods: BTreeMap::new(),
        sigs: vec![],
        variants: BTreeMap::new(),
        invs: vec![],
        inv_fns: vec![],
        inv_base: 0,
        gen: Gen::default(),
        conc: Conc::default(),
        units: units::Units::default(),
    }
}

#[derive(Clone)]
pub struct Sig {
    pub name: String,
    pub params: Vec<(String, Ty)>,
    pub has_self: bool,
    pub ret: Ty,
    pub ret_from: Option<usize>,
    pub public: bool,
    /// The type of the `impl` that holds this method.
    pub owner: Option<String>,
    pub decl: FnDecl,
}

pub struct Cx {
    pub prog: Program,
    pub types: BTreeMap<String, usize>,
    pending: BTreeMap<usize, TypeDecl>,
    resolving: BTreeSet<usize>,
    pub consts: BTreeMap<String, (Const, Ty)>,
    const_decls: BTreeMap<String, ConstDecl>,
    pub fns: BTreeMap<String, usize>,
    pub methods: BTreeMap<(usize, String), usize>,
    pub sigs: Vec<Sig>,
    pub variants: BTreeMap<String, Vec<(usize, usize)>>,
    /// Invariant expressions of each record.
    pub invs: Vec<(usize, Vec<Expr>)>,
    pub inv_fns: Vec<(Ty, usize)>,
    inv_base: usize,
    pub gen: Gen,
    pub conc: Conc,
    pub units: units::Units,
}

const BUILTINS: &[&str] = &[
    "Copy",
    "Option",
    "Some",
    "None",
    "Result",
    "Ok",
    "Err",
    "Range_Error",
    "Secret",
    "Channel_Error",
    "Io_Error",
    "Console",
    "Storage",
    "assert",
    "wrapping_add",
    "wrapping_sub",
    "wrapping_mul",
    "wrapping_div",
    "checked_add",
    "checked_sub",
    "checked_mul",
    "checked_div",
    "old",
    "result",
    "Vec",
    "String",
    "i8",
    "i16",
    "i32",
    "i64",
    "i128",
    "u8",
    "u16",
    "u32",
    "u64",
    "u128",
    "usize",
    "f32",
    "f64",
    "bool",
    "str",
    "Duration",
    "Instant",
];

pub fn is_builtin(n: &str) -> bool {
    BUILTINS.contains(&n)
        || CRYPTO && matches!(n, "Crypto" | "Seal_Key" | "Password_Key" | "Crypto_Error")
}

pub fn check_name(n: &str, pos: Pos) -> R<()> {
    if is_builtin(n) {
        return err("E0102", format!("{n} is a reserved or built-in name"), pos);
    }
    Ok(())
}

/// Text of a syntax tree without positions, for comparing two files.
fn shape<T: std::fmt::Debug>(t: &T) -> String {
    let s = format!("{t:?}");
    let mut out = String::new();
    let mut rest = s.as_str();
    while let Some(i) = rest.find("Pos { line:") {
        out.push_str(&rest[..i]);
        let j = rest[i..].find('}').unwrap_or(0);
        rest = &rest[i + j + 1..];
    }
    out.push_str(rest);
    out
}

fn decl_name(d: &Decl) -> Option<(&str, Pos)> {
    match d {
        Decl::Type(t) => Some((&t.name, t.pos)),
        Decl::Const(c) => Some((&c.name, c.pos)),
        Decl::Fn(f) => Some((&f.sig.name, f.sig.pos)),
        Decl::Trait(t) => Some((&t.name, t.pos)),
        Decl::Protected(p) => Some((&p.name, p.pos)),
        Decl::Channel(c) => Some((&c.name, c.pos)),
        Decl::Task(t) => Some((&t.name, t.pos)),
        _ => None,
    }
}

fn gate(d: &Decl) -> R<()> {
    let g = |g: &[Generic], pos| {
        if g.is_empty() {
            Ok(())
        } else {
            unsupported("generics", pos)
        }
    };
    match d {
        Decl::Type(t) if !t.generics.is_empty() => match &t.def {
            TypeDef::Enum(_) => Ok(()),
            TypeDef::Record {
                layout: None,
                invariants,
                ..
            } if invariants.is_empty() => Ok(()),
            TypeDef::Record { layout: None, .. } => {
                unsupported("invariants on generic records", t.pos)
            }
            _ => unsupported("generics on this kind of type", t.pos),
        },
        Decl::Fn(f) if !f.sig.generics.is_empty() && f.sig.name == "main" => {
            err("E0903", "main cannot be generic", f.sig.pos)
        }
        Decl::Trait(t) => g(&t.generics, t.pos),
        Decl::Bridge(b) => unsupported("bridges", b.pos),
        _ => Ok(()),
    }
}

fn shared_decl(d: &Decl) -> Option<(&'static str, Pos)> {
    match d {
        Decl::Protected(p) => Some(("protected objects", p.pos)),
        Decl::Channel(c) => Some(("channels", c.pos)),
        Decl::Task(t) => Some(("tasks", t.pos)),
        _ => None,
    }
}

fn simple(t: &Type) -> Option<&str> {
    match &t.kind {
        TypeKind::Name { parts, args } if parts.len() == 1 && args.is_empty() => Some(&parts[0]),
        _ => None,
    }
}

fn mag_lit(s: &str) -> Option<u128> {
    if let Some(h) = s.strip_prefix("0x") {
        u128::from_str_radix(h, 16).ok()
    } else if let Some(b) = s.strip_prefix("0b") {
        u128::from_str_radix(b, 2).ok()
    } else {
        s.parse::<u128>().ok()
    }
}

pub fn int_lit(s: &str) -> Option<i128> {
    i128::try_from(mag_lit(s)?).ok()
}

/// Sign and magnitude of an integer literal. The magnitude is `None` above 128 bits.
pub fn lit_parts(e: &Expr) -> Option<(bool, Option<u128>)> {
    match &e.kind {
        ExprKind::Literal(Literal::Int(s)) => Some((false, mag_lit(s))),
        ExprKind::Unary {
            op: UnaryOp::Neg,
            expr,
        } => match &expr.kind {
            ExprKind::Literal(Literal::Int(s)) => Some((true, mag_lit(s))),
            _ => None,
        },
        _ => None,
    }
}

/// Value of an integer literal, with an optional minus sign.
pub fn lit_value(e: &Expr) -> Option<i128> {
    let (neg, m) = lit_parts(e)?;
    Some(
        m.and_then(|m| IntK::I128.make(neg, m))
            .unwrap_or(if neg { i128::MIN } else { i128::MAX }),
    )
}

/// The stored value of a literal in a 128-bit type.
pub fn wide_lit(e: &Expr, k: IntK) -> R<i128> {
    match lit_parts(e) {
        Some((neg, Some(m))) if k.make(neg, m).is_some() => Ok(k.make(neg, m).unwrap()),
        _ => err(
            "E0202",
            format!("constant outside the range of {}", k.name()),
            e.pos,
        ),
    }
}

/// A decimal literal with an optional minus sign.
pub fn float_lit(e: &Expr) -> Option<(&str, bool)> {
    match &e.kind {
        ExprKind::Literal(Literal::Decimal(s)) => Some((s, false)),
        ExprKind::Unary {
            op: UnaryOp::Neg,
            expr,
        } => match &expr.kind {
            ExprKind::Literal(Literal::Decimal(s)) => Some((s, true)),
            _ => None,
        },
        _ => None,
    }
}

pub fn float_value(e: &Expr, k: FloatK) -> R<Const> {
    let (s, neg) = float_lit(e).unwrap_or(("", false));
    let bits = match k {
        FloatK::F32 => s
            .parse::<f32>()
            .ok()
            .filter(|v| v.is_finite())
            .map(|v| v.to_bits() as u64),
        FloatK::F64 => s
            .parse::<f64>()
            .ok()
            .filter(|v| v.is_finite())
            .map(|v| v.to_bits()),
    };
    match bits {
        Some(b) => Ok(Const::Float(if neg { b | k.sign() } else { b }, k)),
        None => err(
            "E0202",
            format!("constant outside the range of {}", k.name()),
            e.pos,
        ),
    }
}

/// Nanoseconds in a duration literal.
pub fn duration(s: &str, pos: Pos) -> R<Const> {
    let at = s.trim_end_matches(['n', 'u', 'm', 's', ' ']).len();
    let scale = match s[at..].trim() {
        "ns" => 1,
        "us" => 1_000,
        "ms" => 1_000_000,
        _ => 1_000_000_000u128,
    };
    match mag_lit(&s[..at]).and_then(|v| v.checked_mul(scale)) {
        Some(v) if v <= u64::MAX as u128 => Ok(Const::Int(v as i128, Ty::Int(IntK::Dur))),
        _ => err("E0202", "constant outside the range of Duration", pos),
    }
}

fn delta_ok(e: &Expr) -> bool {
    let pow = |mut v: u128| {
        if v == 0 {
            return false;
        }
        if v.is_power_of_two() {
            return true;
        }
        while v % 10 == 0 {
            v /= 10;
        }
        v == 1
    };
    match &e.kind {
        ExprKind::Literal(Literal::Int(s)) => int_lit(s).is_some_and(|v| pow(v as u128)),
        ExprKind::Literal(Literal::Decimal(s)) => {
            let (a, b) = s.split_once('.').unwrap_or((s, ""));
            let b = b.trim_end_matches('0');
            if b.is_empty() {
                return a.parse::<u128>().is_ok_and(pow);
            }
            if a.bytes().any(|c| c != b'0') || b.len() > 30 {
                return false;
            }
            let Ok(v) = b.parse::<u128>() else {
                return false;
            };
            let den = 10u128.pow(b.len() as u32);
            let (mut x, mut y) = (v, den);
            while y != 0 {
                (x, y) = (y, x % y);
            }
            v / x == 1 && pow(den / x)
        }
        _ => false,
    }
}

impl Cx {
    fn run(&mut self, src: &Source, at: &mut String, errs: &mut Vec<Error>) -> R<()> {
        self.declare(src, at)?;
        self.bodies(at, errs)
    }

    fn declare(&mut self, src: &Source, at: &mut String) -> R<()> {
        let empty: Vec<Decl> = vec![];
        let spec_decls = src.spec.as_ref().map(|f| &f.decls).unwrap_or(&empty);
        let body_decls = src.body.as_ref().map(|f| &f.decls).unwrap_or(&empty);
        let has_spec = src.spec.is_some();
        let mismatch = |s: Pos, b: Pos| -> (String, Pos) {
            if src.from_spec {
                (src.spec_path.clone(), s)
            } else {
                (src.body_path.clone(), b)
            }
        };
        macro_rules! differ {
            ($s:expr, $b:expr, $m:expr) => {{
                let (p, pos) = mismatch($s, $b);
                *at = p;
                return err("E0402", $m, pos);
            }};
        }

        if let Some(spec) = &src.spec {
            *at = src.spec_path.clone();
            let profiles = spec
                .clauses
                .iter()
                .filter(|c| matches!(c, Clause::Profile(_)))
                .count();
            if profiles == 0 {
                return err("E0208", "specification file has no profile", spec.pos);
            }
            for (c, pos) in spec.clauses.iter().zip(&spec.clause_pos) {
                match c {
                    Clause::Profile(_) if profiles > 1 => {
                        return err("E0102", "more than one profile", *pos)
                    }
                    Clause::Profile(p) if p == "embedded" => {
                        return unsupported("embedded profile", *pos)
                    }
                    Clause::Profile(_) => {}
                    Clause::Requires(p) if p.parts == ["disk", "control"] => {
                        return unsupported("encrypted disks are planned (DK20)", *pos)
                    }
                    Clause::Requires(p) => self.add_permission(p, *pos)?,
                    Clause::Use { .. } if self.many() => {}
                    Clause::Use { name, .. } => {
                        return if cfg!(feature = "test-signing") {
                            unsupported(&format!("dependencies without --policy, --root-key and --library for {name}"), *pos)
                        } else {
                            unsupported("dependencies need a test build of seglc, because release signatures do not exist", *pos)
                        }
                    }
                }
            }
        }

        // Names in each file.
        let mut spec_names: BTreeMap<&str, &Decl> = BTreeMap::new();
        let mut body_names: BTreeMap<&str, &Decl> = BTreeMap::new();
        for (decls, path, is_spec) in [
            (spec_decls, &src.spec_path, true),
            (body_decls, &src.body_path, false),
        ] {
            *at = path.clone();
            for d in decls {
                gate(d)?;
                if let Some((what, pos)) = shared_decl(d) {
                    if is_spec {
                        return unsupported(&format!("{what} in a specification file"), pos);
                    }
                    if matches!(src.kind, Kind::Library | Kind::Service) {
                        return unsupported(&format!("{what} in a library or service"), pos);
                    }
                }
                if let Some((n, pos)) = decl_name(d) {
                    check_name(n, pos)?;
                    let map = if is_spec {
                        &mut spec_names
                    } else {
                        &mut body_names
                    };
                    if map.insert(n, d).is_some() {
                        if n == "main"
                            && !is_spec
                            && matches!(src.kind, Kind::Program | Kind::Service)
                        {
                            return err("E0902", "more than one main", pos);
                        }
                        return err("E0102", format!("{n} is declared twice"), pos);
                    }
                }
                match d {
                    Decl::Fn(f) if is_spec && f.body.is_some() => {
                        return unsupported("function body in a specification file", f.sig.pos)
                    }
                    Decl::Test(t) if is_spec => {
                        return unsupported("test in a specification file", t.pos)
                    }
                    Decl::Trait(t) if !is_spec && spec_names.contains_key(t.name.as_str()) => {
                        return err("E0102", format!("{} is declared twice", t.name), t.pos)
                    }
                    _ => {}
                }
            }
        }

        // Completion (T11, T16, C5).
        if let (Some(spec), Some(body)) = (&src.spec, &src.body) {
            if spec.name != body.name {
                differ!(
                    spec.pos,
                    body.pos,
                    "body name does not match the specification"
                );
            }
        }
        for d in spec_decls {
            *at = src.spec_path.clone();
            let Some((n, pos)) = decl_name(d) else {
                continue;
            };
            let other = body_names.get(n).copied();
            match (d, other) {
                (Decl::Type(t), None) if t.def == TypeDef::Private => {
                    return err("E0402", "private type is not completed in the body", pos)
                }
                (Decl::Type(t), Some(Decl::Type(b))) => {
                    if shape(&t.generics) != shape(&b.generics)
                        || t.def != TypeDef::Private && shape(&t.def) != shape(&b.def)
                    {
                        differ!(
                            pos,
                            b.pos,
                            "type in the body does not match the specification"
                        );
                    }
                }
                (Decl::Type(_), None) | (Decl::Trait(_), _) => {}
                (Decl::Const(_), None) => {
                    return err(
                        "E0402",
                        "specification constant is missing from the body",
                        pos,
                    )
                }
                (Decl::Const(c), Some(Decl::Const(b))) => {
                    if shape(&(&c.ty, &c.value)) != shape(&(&b.ty, &b.value)) {
                        differ!(
                            pos,
                            b.pos,
                            "constant in the body does not match the specification"
                        );
                    }
                }
                (Decl::Fn(_), None) => {
                    return err(
                        "E0402",
                        "specification function is missing from the body",
                        pos,
                    )
                }
                (Decl::Fn(f), Some(Decl::Fn(b))) => {
                    if let Err((s, bp, m)) = compare_sigs(&f.sig, &b.sig) {
                        differ!(s, bp, m);
                    }
                }
                (_, Some(o)) => {
                    let bp = decl_name(o).map(|x| x.1).unwrap_or_default();
                    differ!(
                        pos,
                        bp,
                        "declaration in the body does not match the specification"
                    );
                }
                (_, None) => {}
            }
        }

        // Merged declarations: (decl, path, public).
        let mut all: Vec<(&Decl, &String)> = Vec::new();
        for d in spec_decls {
            match d {
                Decl::Type(t) if !body_names.contains_key(t.name.as_str()) => {
                    all.push((d, &src.spec_path))
                }
                Decl::Trait(_) => all.push((d, &src.spec_path)),
                _ => {}
            }
        }
        for d in body_decls {
            all.push((d, &src.body_path));
        }
        let public = |n: &str| !has_spec || spec_names.contains_key(n);

        for (d, path) in &all {
            *at = (*path).clone();
            match d {
                Decl::Type(t) if !t.generics.is_empty() => {
                    if let TypeDef::Enum(vs) = &t.def {
                        for (i, v) in vs.iter().enumerate() {
                            let key = self.variant_key(&t.name, &v.name);
                            self.gen
                                .variants
                                .entry(key)
                                .or_default()
                                .push((t.name.clone(), i));
                        }
                    }
                    self.gen.types.insert(t.name.clone(), t.clone());
                }
                Decl::Trait(t) => {
                    self.gen.traits.insert(t.name.clone(), t.clone());
                }
                Decl::Type(t) => {
                    let id = self.prog.defs.len();
                    self.types.insert(t.name.clone(), id);
                    self.pending.insert(id, t.clone());
                    self.prog.defs.push(Def {
                        name: t.name.clone(),
                        kind: DefKind::Record {
                            fields: vec![],
                            invariant: None,
                        },
                        copy: false,
                        pos: t.pos,
                    });
                }
                Decl::Const(c) => {
                    self.const_decls.insert(c.name.clone(), c.clone());
                }
                _ => {}
            }
        }
        let path_of = |n: &str| -> String {
            if body_names.contains_key(n) {
                src.body_path.clone()
            } else {
                src.spec_path.clone()
            }
        };
        for (d, path) in &all {
            *at = (*path).clone();
            match d {
                Decl::Type(t) => self.check_generics(&t.generics, t.pos)?,
                Decl::Fn(f) if !f.sig.generics.is_empty() => {
                    self.check_generics(&f.sig.generics, f.sig.pos)?;
                    self.gen
                        .fns
                        .insert(f.sig.name.clone(), (f.clone(), public(&f.sig.name)));
                }
                _ => {}
            }
        }
        if !self.gen.types.is_empty() {
            self.gen.later = Some(vec![]);
        }
        for id in 0..self.prog.defs.len() {
            *at = path_of(&self.prog.defs[id].name);
            self.gen.def_paths.insert(id, at.clone());
            self.resolve_def(id)?;
        }
        for id in 0..self.prog.defs.len() {
            *at = path_of(&self.prog.defs[id].name);
            let pos = self.prog.defs[id].pos;
            let mut depth = 0;
            self.layout_check(&Ty::Def(id), &mut vec![], &mut depth, pos)?;
        }
        for (d, path) in &all {
            *at = (*path).clone();
            if let Decl::Const(c) = d {
                self.const_named(&c.name, c.pos)?;
            }
        }

        // Traits and impls.
        let mut traits: BTreeMap<String, TraitDecl> = BTreeMap::new();
        for (d, path) in &all {
            *at = (*path).clone();
            if let Decl::Trait(t) = d {
                let mut seen = BTreeSet::new();
                for f in &t.fns {
                    check_name(&f.sig.name, f.sig.pos)?;
                    if !seen.insert(f.sig.name.clone()) {
                        return err("E0102", "method is declared twice", f.sig.pos);
                    }
                    if f.body.is_some() {
                        return unsupported("default trait methods", f.sig.pos);
                    }
                    if !f.sig.generics.is_empty() {
                        return unsupported("generics", f.sig.pos);
                    }
                    if !f.sig.contracts.is_empty() {
                        return unsupported("contracts on trait methods", f.sig.pos);
                    }
                }
                traits.insert(t.name.clone(), t.clone());
            }
        }
        let impl_key = |i: &ImplDecl| shape(&(&i.generics, &i.trait_ty, &i.ty));
        for d in spec_decls {
            let Decl::Impl(i) = d else { continue };
            *at = src.spec_path.clone();
            if let Some(tr) = &i.trait_ty {
                match simple(tr) {
                    Some("Copy") => {}
                    Some(n) if traits.contains_key(n) => {}
                    _ => return err("E0101", "unknown trait", tr.pos),
                }
            }
            let found = body_decls.iter().find_map(|b| match b {
                Decl::Impl(b) if impl_key(b) == impl_key(i) => Some(b),
                _ => None,
            });
            let Some(b) = found else {
                return err(
                    "E0402",
                    "impl is missing from the body",
                    i.fns.first().map(|f| f.sig.pos).unwrap_or(i.pos),
                );
            };
            for f in &i.fns {
                *at = src.spec_path.clone();
                if f.body.is_some() {
                    return unsupported("function body in a specification file", f.sig.pos);
                }
                let Some(bf) = b.fns.iter().find(|x| x.sig.name == f.sig.name) else {
                    return err(
                        "E0402",
                        "specification method is missing from the body",
                        f.sig.pos,
                    );
                };
                if let Err((s, bp, m)) = compare_sigs(&f.sig, &bf.sig) {
                    differ!(s, bp, m);
                }
            }
        }

        *at = if src.body.is_some() {
            src.body_path.clone()
        } else {
            src.spec_path.clone()
        };
        let mut copies = Vec::new();
        let mut impls = BTreeSet::new();
        for (d, _) in &all {
            if let Decl::Channel(c) = d {
                self.conc.channels.insert(c.name.clone(), 0);
            }
        }
        for d in body_decls {
            if let Decl::Protected(p) = d {
                self.conc.objects.insert(p.name.clone(), 0);
            }
        }
        for d in body_decls {
            match d {
                Decl::Protected(p) => self.add_object(p)?,
                Decl::Channel(c) => self.add_channel(c)?,
                Decl::Task(t) => self.add_task(t)?,
                Decl::Fn(f) if !f.sig.generics.is_empty() => {}
                Decl::Fn(f) => {
                    let sig = self.signature(f, None, public(&f.sig.name))?;
                    self.fns.insert(f.sig.name.clone(), self.sigs.len());
                    self.sigs.push(sig);
                }
                Decl::Impl(i) => {
                    let tr = match &i.trait_ty {
                        None => None,
                        Some(t) => match simple(t) {
                            Some(n) if n == "Copy" || traits.contains_key(n) => Some(n.to_string()),
                            _ => return err("E0101", "unknown trait", t.pos),
                        },
                    };
                    if !i.generics.is_empty() {
                        let spec_impl = spec_decls.iter().find_map(|s| match s {
                            Decl::Impl(s) if impl_key(s) == impl_key(i) => Some(s),
                            _ => None,
                        });
                        let all_public = !has_spec
                            || tr
                                .as_ref()
                                .is_some_and(|t| spec_names.contains_key(t.as_str()));
                        let public: Vec<bool> = i
                            .fns
                            .iter()
                            .map(|f| {
                                all_public
                                    || spec_impl.is_some_and(|s| {
                                        s.fns.iter().any(|x| x.sig.name == f.sig.name)
                                    })
                            })
                            .collect();
                        self.add_impl(i, tr, public)?;
                        continue;
                    }
                    let Ty::Def(id) = self.resolve(&i.ty)? else {
                        return err(
                            "E0201",
                            "impl needs a type declared in this container",
                            i.pos,
                        );
                    };
                    if self.conc.error == Some(id)
                        || self.conc.io_error == Some(id)
                        || self.conc.crypto_error == Some(id)
                        || self.prog.secret(&Ty::Def(id)).is_some()
                    {
                        return err(
                            "E0201",
                            "impl needs a type declared in this container",
                            i.pos,
                        );
                    }
                    if self.gen.of.contains_key(&id) {
                        return unsupported("impl for a generic type", i.pos);
                    }
                    if let Some(t) = &tr {
                        self.gen.impls.insert((id, t.clone()));
                    }
                    if tr.is_some() && !impls.insert((id, tr.clone())) {
                        return err("E0102", "trait is implemented twice", i.pos);
                    }
                    if tr.as_deref() == Some("Copy") {
                        if !i.fns.is_empty() {
                            return err("E0201", "impl Copy must have no functions", i.pos);
                        }
                        if matches!(
                            self.prog.defs[id].kind,
                            DefKind::Range { .. } | DefKind::New { .. }
                        ) {
                            return err("E0201", "impl Copy is for records and enums", i.pos);
                        }
                        self.prog.defs[id].copy = true;
                        copies.push((id, i.pos));
                        continue;
                    }
                    let spec_impl = spec_decls.iter().find_map(|s| match s {
                        Decl::Impl(s) if impl_key(s) == impl_key(i) => Some(s),
                        _ => None,
                    });
                    if let Some(t) = &tr {
                        let td = &traits[t];
                        for tf in &td.fns {
                            let Some(f) = i.fns.iter().find(|f| f.sig.name == tf.sig.name) else {
                                return err(
                                    "E0402",
                                    format!("method {} of {t} is missing", tf.sig.name),
                                    i.pos,
                                );
                            };
                            if !same_shape(&tf.sig, &f.sig) {
                                return err(
                                    "E0402",
                                    format!("method does not match trait {t}"),
                                    f.sig.pos,
                                );
                            }
                        }
                        for f in &i.fns {
                            if !td.fns.iter().any(|tf| tf.sig.name == f.sig.name) {
                                return err(
                                    "E0402",
                                    format!("method is not part of trait {t}"),
                                    f.sig.pos,
                                );
                            }
                        }
                    }
                    for f in &i.fns {
                        if !f.sig.generics.is_empty() {
                            return unsupported("generics", f.sig.pos);
                        }
                        check_name(&f.sig.name, f.sig.pos)?;
                        let key = (id, f.sig.name.clone());
                        if self.methods.contains_key(&key) {
                            return err("E0102", "method is declared twice", f.sig.pos);
                        }
                        if matches!(f.sig.name.as_str(), "from" | "try_from") {
                            return err("E0102", "from and try_from are built-in names", f.sig.pos);
                        }
                        let p = !has_spec
                            || spec_impl
                                .is_some_and(|s| s.fns.iter().any(|x| x.sig.name == f.sig.name))
                            || tr
                                .as_ref()
                                .is_some_and(|t| spec_names.contains_key(t.as_str()));
                        let mut sig = self.signature(f, Some(Ty::Def(id)), p)?;
                        sig.name = format!("{}.{}", self.prog.defs[id].name, f.sig.name);
                        sig.owner = Some(self.prog.defs[id].name.clone());
                        self.methods.insert(key, self.sigs.len());
                        self.sigs.push(sig);
                    }
                }
                _ => {}
            }
        }
        for (id, pos) in copies {
            let t = Ty::Def(id);
            let mut fs = self.prog.fields(&t).unwrap_or_default();
            for v in self.prog.variants(&t).unwrap_or_default() {
                fs.extend(v.1);
            }
            if fs.iter().any(|f| !self.prog.is_copy(f)) {
                return err("E0201", "every field of a Copy type must be Copy", pos);
            }
        }

        self.bind_later()?;

        // main (W1 to W3).
        if src.kind != Kind::TestFile {
            let m = self.fns.get("main").copied();
            match (src.kind, m) {
                (Kind::Library, Some(i)) => {
                    return err("E0904", "a library has no main", self.sigs[i].decl.sig.pos)
                }
                (Kind::Library, None) => {}
                (_, None) => {
                    let pos = src.body.as_ref().map(|b| b.pos).unwrap_or_default();
                    return err("E0901", "missing main", pos);
                }
                (_, Some(i)) => {
                    let s = &self.sigs[i];
                    let ok = match &s.ret {
                        Ty::Unit => s.decl.sig.ret.is_none(),
                        Ty::Result(a, _) => **a == Ty::Unit,
                        _ => false,
                    };
                    if !s.params.is_empty() || !ok {
                        return err(
                            "E0903",
                            "main takes no parameters and returns nothing or Result<(), E>",
                            s.decl.sig.pos,
                        );
                    }
                    self.prog.main = Some(i);
                }
            }
        }

        // Invariant functions, then bodies.
        let mut tests: Vec<&TestDecl> = Vec::new();
        for d in body_decls {
            if let Decl::Test(t) = d {
                if tests.iter().any(|o| o.name == t.name) {
                    return err("E0102", "test name is used twice", t.pos);
                }
                tests.push(t);
            }
        }
        self.keep_tests(tests);
        Ok(())
    }

    fn bodies(&mut self, at: &str, errs: &mut Vec<Error>) -> R<()> {
        let (tests, lib_tests) = self.kept_tests();
        let mut push =
            |e: E, path: &str| errs.push(Error::new(e.code, e.msg, path, e.pos.line, e.pos.column));
        let n = self.sigs.len();
        let mut funcs: Vec<Option<Function>> = vec![None; n + tests.len()];
        self.prog.functions = vec![];
        self.inv_base = n + tests.len();
        self.plan_objects();
        for (i, slot) in funcs[..n].iter_mut().enumerate() {
            match lower::function(self, i) {
                Ok(f) => *slot = Some(f),
                Err(e) => push(e, at),
            }
        }
        for (i, t) in tests.iter().enumerate() {
            match lower::test(self, t) {
                Ok(f) => funcs[n + i] = Some(f),
                Err(e) => push(e, at),
            }
        }
        // Tests of a used library are checked but not run (`D19`).
        for t in &lib_tests {
            if let Err(e) = lower::test(self, t) {
                push(e, at);
            }
        }
        // Check every invariant even when no function uses it.
        for (id, _) in self.invs.clone() {
            self.invariant_fn(&Ty::Def(id));
        }
        let mut extra = Vec::new();
        for (k, r) in self.lower_extra(0).into_iter().enumerate() {
            match r {
                Ok(f) => extra.push(f),
                Err(e) => {
                    let p = match &self.gen.extra[k] {
                        Extra::Inv(Ty::Def(d)) if !self.gen.of.contains_key(d) && !self.many() => {
                            self.gen
                                .def_paths
                                .get(d)
                                .cloned()
                                .unwrap_or_else(|| at.to_owned())
                        }
                        _ => at.to_owned(),
                    };
                    push(e, &p)
                }
            }
        }
        let whole = funcs.iter().all(|f| f.is_some()) && extra.len() == self.gen.extra.len();
        self.prog.functions = funcs.into_iter().flatten().chain(extra).collect();
        if whole {
            for e in self.check_effects() {
                push(e, at);
            }
        }
        if whole && !(self.gen.types.is_empty() && self.gen.fns.is_empty()) {
            for e in self.check_alone() {
                push(e, at);
            }
        }
        Ok(())
    }

    /// The type `Secret<t>`, defined once for each `t` (`M35`).
    pub fn secret_of(&mut self, t: Ty, pos: Pos) -> R<Ty> {
        let opaque = |x: &Ty| matches!(x, Ty::Def(d) if self.is_opaque(*d));
        let hidden = opaque(&t) || self.prog.elem(&t).is_some_and(|e| opaque(&e));
        if hidden || !self.prog.secret_ok(&t) {
            return err(
                "E0201",
                format!("Secret cannot hold {}", self.prog.ty_name(&t)),
                pos,
            );
        }
        let found = (0..self.prog.defs.len())
            .map(Ty::Def)
            .find(|d| self.prog.secret(d) == Some(&t) && self.prog.key(d).is_none());
        if let Some(d) = found {
            return Ok(d);
        }
        self.prog.defs.push(Def {
            name: format!("Secret<{}>", self.prog.ty_name(&t)),
            kind: DefKind::Record {
                fields: vec![(SECRET.into(), t)],
                invariant: None,
            },
            copy: false,
            pos,
        });
        Ok(Ty::Def(self.prog.defs.len() - 1))
    }

    pub fn has_invariant(&self, t: &Ty) -> bool {
        match t {
            Ty::Def(d) => match &self.prog.defs[*d].kind {
                DefKind::Record { fields, .. } => {
                    self.invs.iter().any(|i| i.0 == *d)
                        || fields.iter().any(|f| self.has_invariant(&f.1))
                }
                DefKind::Enum { variants } => variants
                    .iter()
                    .any(|v| v.1.iter().any(|f| self.has_invariant(f))),
                _ => false,
            },
            Ty::Vec(e) => self.has_invariant(e),
            _ => t.parts().iter().any(|p| self.has_invariant(p)),
        }
    }

    /// Whether a value of this type lets its holder change a record with an invariant.
    pub fn mut_invariant(&self, t: &Ty) -> bool {
        match t {
            Ty::Ref(true, i) | Ty::SliceMut(i) => self.has_invariant(i),
            _ => t.parts().iter().any(|p| self.mut_invariant(p)),
        }
    }

    pub fn invariant_fn(&mut self, t: &Ty) -> usize {
        if let Some((_, i)) = self.inv_fns.iter().find(|(x, _)| x == t) {
            return *i;
        }
        let i = self.inv_base + self.gen.extra.len();
        self.gen.extra.push(Extra::Inv(t.clone()));
        self.inv_fns.push((t.clone(), i));
        if let Ty::Def(d) = t {
            if let DefKind::Record { invariant, .. } = &mut self.prog.defs[*d].kind {
                *invariant = Some(i);
            }
        }
        i
    }

    fn signature(&mut self, f: &FnDecl, self_ty: Option<Ty>, public: bool) -> R<Sig> {
        let s = &f.sig;
        let mut params: Vec<(String, Ty)> = Vec::new();
        let mut has_self = false;
        for (i, p) in s.params.iter().enumerate() {
            match p {
                Param::SelfParam { mutable, by_ref } => {
                    let Some(t) = &self_ty else {
                        return err("E0201", "self is only allowed in an impl", s.pos);
                    };
                    if i != 0 {
                        return err("E0201", "self must be the first parameter", s.pos);
                    }
                    has_self = true;
                    let t = if *by_ref {
                        Ty::reference(*mutable, t.clone())
                    } else {
                        t.clone()
                    };
                    params.push(("self".into(), t));
                }
                Param::Named { name, ty } => {
                    check_name(name, s.pos)?;
                    if params.iter().any(|p| p.0 == *name) {
                        return err(
                            "E0102",
                            format!("parameter {name} is declared twice"),
                            s.pos,
                        );
                    }
                    let t = self.resolve(ty)?;
                    params.push((name.clone(), t));
                }
            }
        }
        let ret = match &s.ret {
            Some(t) => self.resolve(t)?,
            None => Ty::Unit,
        };
        let refs: Vec<usize> = (0..params.len())
            .filter(|i| params[*i].1.tracks())
            .collect();
        let ret_from = if has_self {
            // A `self` taken by value lends nothing (M34).
            params[0].1.tracks().then_some(0)
        } else if refs.len() == 1 {
            Some(refs[0])
        } else {
            None
        };
        Ok(Sig {
            name: s.name.clone(),
            params,
            has_self,
            ret,
            ret_from,
            public,
            owner: None,
            decl: f.clone(),
        })
    }

    fn resolve_def(&mut self, id: usize) -> R<()> {
        let Some(t) = self.pending.get(&id).cloned() else {
            return Ok(());
        };
        if !self.resolving.insert(id) {
            return err("E0201", "type refers to itself", t.pos);
        }
        let kind = match &t.def {
            TypeDef::Private => return err("E0402", "private type has no definition", t.pos),
            TypeDef::Range(a, b) => {
                let (lo, hi) = (self.const_int(a)?, self.const_int(b)?);
                if lo > hi {
                    return err("E0201", "low bound is greater than high bound", t.pos);
                }
                let base = if IntK::I32.fits(lo) && IntK::I32.fits(hi) {
                    IntK::I32
                } else if IntK::I64.fits(lo) && IntK::I64.fits(hi) {
                    IntK::I64
                } else {
                    IntK::I128
                };
                self.prog.defs[id].copy = true;
                DefKind::Range { base, lo, hi }
            }
            TypeDef::New { base, range } => {
                let Some(k) = Some(self.resolve(base)?).and_then(|t| self.prog.number(&t)) else {
                    return unsupported("new type whose base is not an integer", base.pos);
                };
                let (lo, hi) = match range {
                    Some((a, b)) if k == IntK::U128 => (self.const_u128(a)?, self.const_u128(b)?),
                    Some((a, b)) => (self.const_int(a)?, self.const_int(b)?),
                    None => (k.min(), k.max()),
                };
                if lo > hi {
                    return err("E0201", "low bound is greater than high bound", t.pos);
                }
                if !k.fits(lo) || !k.fits(hi) {
                    return err("E0202", "range does not fit the base type", t.pos);
                }
                self.prog.defs[id].copy = true;
                DefKind::New { base: k, lo, hi }
            }
            TypeDef::Delta { delta, .. } => {
                if !delta_ok(delta) {
                    return err(
                        "E0207",
                        "delta is not a power of two or a power of ten",
                        delta.pos,
                    );
                }
                return unsupported("fixed-point types", t.pos);
            }
            TypeDef::Enum(vs) => {
                if vs.is_empty() {
                    return err("E0201", "enum has no variants", t.pos);
                }
                let mut out: Vec<(String, Vec<Ty>)> = Vec::new();
                for v in vs {
                    check_name(&v.name, t.pos)?;
                    if out.iter().any(|o| o.0 == v.name) || self.const_decls.contains_key(&v.name) {
                        return err(
                            "E0102",
                            format!("variant {} is declared twice", v.name),
                            t.pos,
                        );
                    }
                    let mut fs = Vec::new();
                    for (_, ty) in &v.fields {
                        fs.push(self.member(ty)?);
                    }
                    if !self.gen.of.contains_key(&id) {
                        let key = self.variant_key(&t.name, &v.name);
                        self.variants.entry(key).or_default().push((id, out.len()));
                    }
                    out.push((v.name.clone(), fs));
                }
                DefKind::Enum { variants: out }
            }
            TypeDef::Record {
                layout: Some(l),
                fields,
                ..
            } => {
                self.layout(l, fields, t.pos)?;
                return unsupported("record layout", t.pos);
            }
            TypeDef::Record {
                fields, invariants, ..
            } => {
                let mut out: Vec<(String, Ty)> = Vec::new();
                for f in fields {
                    if f.bits.is_some() {
                        return err("E0205", "bit position outside a record layout", f.pos);
                    }
                    if out.iter().any(|o| o.0 == f.name) {
                        return err(
                            "E0102",
                            format!("field {} is declared twice", f.name),
                            f.pos,
                        );
                    }
                    let ty = self.member(&f.ty)?;
                    out.push((f.name.clone(), ty));
                }
                if !invariants.is_empty() {
                    self.invs.push((id, invariants.clone()));
                }
                DefKind::Record {
                    fields: out,
                    invariant: None,
                }
            }
        };
        self.prog.defs[id].kind = kind;
        self.pending.remove(&id);
        self.resolving.remove(&id);
        Ok(())
    }

    fn member(&mut self, ty: &Type) -> R<Ty> {
        let t = self.resolve(ty).map_err(|mut e| {
            if e.msg.contains("must not contain a reference") {
                e.pos = ty.pos;
            }
            e
        })?;
        no_ref_in(&t, "a record or enum", ty.pos)?;
        Ok(t)
    }

    fn layout(&mut self, l: &Type, fields: &[Field], pos: Pos) -> R<()> {
        let width = match simple(l).and_then(IntK::parse) {
            Some(k) if !k.signed() && k != IntK::Usize && !k.wide() => k.bits() as i128,
            _ => return err("E0205", "layout type must be u8, u16, u32 or u64", l.pos),
        };
        let mut used = vec![false; width as usize];
        for f in fields {
            let Some((a, b)) = &f.bits else {
                return err("E0205", "layout field has no bit position", f.pos);
            };
            let (a, b) = (int_lit(a).unwrap_or(999), int_lit(b).unwrap_or(999));
            if a > b || b >= width {
                return err("E0205", "bit position is outside the layout", f.pos);
            }
            match simple(&f.ty).and_then(IntK::parse) {
                Some(k) if !k.signed() && (k.bits() as i128) > b - a => {}
                _ => return err("E0205", "layout field does not fit its type", f.pos),
            }
            for i in a..=b {
                if used[i as usize] {
                    return err("E0205", "layout fields overlap", f.pos);
                }
                used[i as usize] = true;
            }
        }
        if used.contains(&false) {
            return err("E0205", "unused layout bits need a named field", pos);
        }
        Ok(())
    }

    /// Refuses types that contain themselves and values that are too large.
    fn layout_check(&self, t: &Ty, stack: &mut Vec<usize>, depth: &mut u32, pos: Pos) -> R<u64> {
        const LIMIT: u64 = 1 << 20;
        *depth += 1;
        if *depth > 64 {
            return err("E1004", "type is nested too deeply", pos);
        }
        let mut size: u64 = if self.prog.is_wide(t) { 16 } else { 8 };
        let add = |s: &mut u64, x: u64| *s = s.saturating_add(x);
        match t {
            Ty::Def(d) => {
                if stack.contains(d) {
                    return err("E0201", "type contains itself", pos);
                }
                stack.push(*d);
                let mut fs = self.prog.fields(t).unwrap_or_default();
                for v in self.prog.variants(t).unwrap_or_default() {
                    fs.extend(v.1);
                }
                for f in fs {
                    let x = self.layout_check(&f, stack, depth, pos)?;
                    add(&mut size, x);
                }
                stack.pop();
            }
            Ty::Array(e, n) => {
                let x = self.layout_check(e, stack, depth, pos)?;
                size = x.saturating_mul(*n).max(8);
            }
            Ty::Vec(e) | Ty::Ref(_, e) | Ty::Slice(e) | Ty::SliceMut(e) => {
                if let Err(x) = self.layout_check(e, stack, depth, pos) {
                    if x.msg == "type contains itself" {
                        return unsupported("recursive types", pos);
                    }
                    return Err(x);
                }
            }
            _ => {
                for p in t.parts() {
                    let x = self.layout_check(p, stack, depth, pos)?;
                    add(&mut size, x);
                }
            }
        }
        *depth -= 1;
        if size > LIMIT {
            return err("E1003", "value is larger than 1 MiB", pos);
        }
        Ok(size)
    }

    pub fn resolve(&mut self, ty: &Type) -> R<Ty> {
        let t = self.resolve_inner(ty)?;
        if self.resolving.is_empty() {
            self.layout_check(&t, &mut vec![], &mut 0, ty.pos)?;
        }
        Ok(t)
    }

    fn resolve_inner(&mut self, ty: &Type) -> R<Ty> {
        match &ty.kind {
            TypeKind::Bool => Ok(Ty::Bool),
            TypeKind::Ref { mutable, inner } => {
                if let TypeKind::Array {
                    inner: el,
                    len: None,
                } = &inner.kind
                {
                    let t = self.resolve_inner(el)?;
                    no_ref_in(&t, "a slice", el.pos)?;
                    return Ok(Ty::reference(*mutable, Ty::Slice(Box::new(t))));
                }
                let t = self.resolve_inner(inner)?;
                if t.tracks() {
                    return err(
                        "E0201",
                        "a reference to a value that holds references is not allowed",
                        ty.pos,
                    );
                }
                Ok(Ty::Ref(*mutable, Box::new(t)))
            }
            TypeKind::Tuple(ts) => {
                if ts.is_empty() {
                    return Ok(Ty::Unit);
                }
                let mut out = Vec::new();
                for t in ts {
                    let x = self.resolve_inner(t)?;
                    no_ref_in(&x, "a tuple", t.pos)?;
                    out.push(x);
                }
                Ok(Ty::Tuple(out))
            }
            TypeKind::Array { inner, len } => {
                let Some(l) = len else {
                    return err("E0201", "[T] can only be used behind a reference", ty.pos);
                };
                let t = self.resolve_inner(inner)?;
                no_ref_in(&t, "an array", inner.pos)?;
                let n = self.const_int(l)?;
                if n < 0 {
                    return err("E0201", "array length is negative", l.pos);
                }
                if n > 1 << 20 {
                    return err("E1003", "value is larger than 1 MiB", l.pos);
                }
                Ok(Ty::Array(Box::new(t), n as u64))
            }
            TypeKind::Name { parts, args } => {
                if parts.len() != 1 {
                    return err("E0101", format!("unknown type {}", parts.join(".")), ty.pos);
                }
                self.named(&parts[0], args, ty.pos)
            }
        }
    }

    pub fn named(&mut self, n: &str, args: &[Type], pos: Pos) -> R<Ty> {
        if let Some(t) = self.gen.env.get(n) {
            if !args.is_empty() {
                return err("E0201", format!("{n} takes 0 type arguments"), pos);
            }
            return Ok(t.clone());
        }
        if let Some(g) = self.gen.types.get(n) {
            if g.generics.len() != args.len() {
                return err(
                    "E0201",
                    format!("{n} takes {} type arguments", g.generics.len()),
                    pos,
                );
            }
            let mut a = Vec::new();
            for x in args {
                a.push(self.resolve_inner(x)?);
            }
            return Ok(Ty::Def(self.type_copy(n, a, pos)?));
        }
        let want = match n {
            "Option" | "Vec" | "Secret" => 1,
            "Result" => 2,
            _ => 0,
        };
        let known = is_builtin(n) || self.types.contains_key(n);
        if known && args.len() != want {
            return err("E0201", format!("{n} takes {want} type arguments"), pos);
        }
        if let Some(k) = IntK::parse(n) {
            return Ok(Ty::Int(k));
        }
        let mut a = Vec::new();
        for x in args {
            if n == "Vec"
                && simple(x)
                    .and_then(|s| self.types.get(s))
                    .is_some_and(|id| self.resolving.contains(id))
            {
                return unsupported("recursive types", pos);
            }
            a.push(Box::new(self.resolve_inner(x)?));
        }
        Ok(match n {
            "f32" => Ty::Float(FloatK::F32),
            "f64" => Ty::Float(FloatK::F64),
            "Duration" => Ty::Int(IntK::Dur),
            "Instant" => Ty::Int(IntK::Inst),
            "Secret" => self.secret_of(*a.remove(0), pos)?,
            "Channel_Error" => Ty::Def(self.channel_error(pos)),
            "Io_Error" => Ty::Def(self.io_error(pos)),
            "Seal_Key" | "Password_Key" if CRYPTO => {
                self.shape(Shape::Key(n == "Password_Key"), pos)?
            }
            "Crypto_Error" if CRYPTO => Ty::Def(self.crypto_error(pos)),
            "Crypto" if CRYPTO => return err("E0201", "Crypto is a module and not a type", pos),
            "Console" | "Storage" => {
                return err("E0201", format!("{n} is a module and not a type"), pos)
            }
            "str" => Ty::Str,
            "String" => Ty::String,
            "Range_Error" => Ty::RangeError,
            "Option" => Ty::Option(a.remove(0)),
            "Result" => {
                let x = a.remove(0);
                Ty::Result(x, a.remove(0))
            }
            "Vec" => {
                let x = a.remove(0);
                vec_elem_ok(&x, pos)?;
                Ty::Vec(x)
            }
            _ => {
                if self.conc.channels.contains_key(n) {
                    return err("E0201", format!("{n} is a channel and not a type"), pos);
                }
                if self.conc.objects.contains_key(n) {
                    return err(
                        "E0201",
                        format!("{n} is a protected object and not a type"),
                        pos,
                    );
                }
                let Some(&id) = self.types.get(n) else {
                    return err("E0101", format!("unknown type {n}"), pos);
                };
                if let Some(p) = self.pending.get(&id) {
                    if !matches!(p.def, TypeDef::Record { .. } | TypeDef::Enum(_))
                        || self.resolving.contains(&id)
                    {
                        self.resolve_def(id)?;
                    }
                }
                Ty::Def(id)
            }
        })
    }

    pub fn const_named(&mut self, n: &str, pos: Pos) -> R<(Const, Ty)> {
        if let Some(c) = self.consts.get(n) {
            return Ok(c.clone());
        }
        let Some(c) = self.const_decls.remove(n) else {
            return err("E0201", "constant refers to itself", pos);
        };
        let t = self.resolve(&c.ty)?;
        if t == Ty::Int(IntK::Inst) {
            return err("E0201", "a constant cannot be an Instant", c.value.pos);
        }
        if self.prog.int_kind(&t).is_none()
            && t != Ty::Bool
            && t != Ty::Str
            && !matches!(t, Ty::Float(_))
        {
            return unsupported("constants of this type", c.ty.pos);
        }
        let v = self.const_eval(&c.value, Some(&t))?;
        let v = self.const_fit(v, &t, c.value.pos)?;
        self.consts.insert(n.to_string(), (v.clone(), t.clone()));
        Ok((v, t))
    }

    fn const_fit(&self, v: Const, t: &Ty, pos: Pos) -> R<Const> {
        let v = match v {
            Const::Int(v, vt) => {
                let (lo, hi) = self.prog.bounds(t).unwrap_or((0, 0));
                if vt == Ty::Unknown && matches!(t, Ty::Int(IntK::Dur | IntK::Inst)) {
                    return err("E0201", "constant type mismatch", pos);
                }
                if vt != *t && vt != Ty::Unknown && !self.storable(&vt, t) {
                    return err("E0201", "constant type mismatch", pos);
                }
                let v = if vt == Ty::Unknown && self.prog.int_kind(t) == Some(IntK::U128) {
                    IntK::U128
                        .make(v < 0, v.unsigned_abs())
                        .unwrap_or(i128::MIN)
                } else {
                    v
                };
                if v < lo || v > hi {
                    return err("E0202", "constant outside its range", pos);
                }
                Const::Int(v, t.clone())
            }
            Const::Float(v, k) if *t == Ty::Float(k) => Const::Float(v, k),
            Const::Bool(b) if *t == Ty::Bool => Const::Bool(b),
            Const::Str(s) if *t == Ty::Str => Const::Str(s),
            _ => return err("E0201", "constant type mismatch", pos),
        };
        Ok(v)
    }

    pub fn is_const(&self, n: &str) -> bool {
        self.consts.contains_key(n) || self.const_decls.contains_key(n)
    }

    /// A base integer may be stored in a range type with a check (T2, T3).
    pub fn storable(&self, from: &Ty, to: &Ty) -> bool {
        match (from, to) {
            (Ty::Int(k), Ty::Def(d)) => {
                matches!(self.prog.defs[*d].kind, DefKind::Range { base, .. } if base == *k)
            }
            _ => false,
        }
    }

    fn const_u128(&mut self, e: &Expr) -> R<i128> {
        let t = Ty::Int(IntK::U128);
        match self.const_eval(e, Some(&t))? {
            Const::Int(v, vt) if vt == t => Ok(v),
            Const::Int(v, vt) => {
                let k = self.prog.int_kind(&vt).unwrap_or(IntK::I128);
                let (n, m) = k.parts(v);
                IntK::U128.make(n, m).map_or_else(
                    || err("E0202", "range does not fit the base type", e.pos),
                    Ok,
                )
            }
            _ => err("E0201", "expected an integer constant", e.pos),
        }
    }

    fn const_int(&mut self, e: &Expr) -> R<i128> {
        match self.const_eval(e, None)? {
            Const::Int(v, vt) if self.prog.int_kind(&vt) == Some(IntK::U128) => {
                i128::try_from(IntK::U128.raw(v))
                    .or_else(|_| err("E0202", "constant outside its range", e.pos))
            }
            Const::Int(_, Ty::Int(IntK::Dur)) => {
                err("E0201", "expected an integer constant", e.pos)
            }
            Const::Int(v, _) => Ok(v),
            _ => err("E0201", "expected an integer constant", e.pos),
        }
    }

    /// `Ty::Unknown` marks an untyped literal here.
    fn const_eval(&mut self, e: &Expr, want: Option<&Ty>) -> R<Const> {
        if float_lit(e).is_some() {
            let k = match want {
                Some(Ty::Float(k)) => *k,
                _ => FloatK::F64,
            };
            return float_value(e, k);
        }
        if matches!(want, Some(Ty::Float(_))) && matches!(e.kind, ExprKind::Binary { .. }) {
            return unsupported("floating-point arithmetic in a constant", e.pos);
        }
        if let Some((neg, m)) = lit_parts(e) {
            if let Some(w) = want.filter(|w| self.prog.int_kind(w) == Some(IntK::U128)) {
                return Ok(Const::Int(wide_lit(e, IntK::U128)?, w.clone()));
            }
            let Some(v) = m.and_then(|m| IntK::I128.make(neg, m)) else {
                return err("E0202", "constant outside its range", e.pos);
            };
            return Ok(Const::Int(v, Ty::Unknown));
        }
        match &e.kind {
            ExprKind::Literal(Literal::True) => Ok(Const::Bool(true)),
            ExprKind::Literal(Literal::False) => Ok(Const::Bool(false)),
            ExprKind::Literal(Literal::String(s)) => Ok(Const::Str(s.clone())),

            ExprKind::Literal(Literal::Duration(s)) => duration(s, e.pos),
            ExprKind::Name(p) if self.is_const(&p[0]) => Ok(self.const_named(&p[0], e.pos)?.0),
            ExprKind::Name(p) => err("E0101", format!("unknown constant {}", p[0]), e.pos),
            ExprKind::Binary { op, left, right } => {
                let a = match op {
                    BinOp::Add => Arith::Add,
                    BinOp::Sub => Arith::Sub,
                    BinOp::Mul => Arith::Mul,
                    BinOp::Div => Arith::Div,
                    BinOp::Rem => Arith::Rem,
                    _ => return unsupported("this operator in a constant", e.pos),
                };
                let (cx, cy) = (self.const_eval(left, want)?, self.const_eval(right, want)?);
                if matches!(cx, Const::Float(..)) || matches!(cy, Const::Float(..)) {
                    return unsupported("floating-point arithmetic in a constant", e.pos);
                }
                let (Const::Int(x, tx), Const::Int(y, ty)) = (cx, cy) else {
                    return err("E0201", "constant arithmetic needs integers", e.pos);
                };
                let t = match (&tx, &ty) {
                    (Ty::Unknown, t) | (t, Ty::Unknown) => t.clone(),
                    (a, b) if a == b => a.clone(),
                    _ => return err("E0201", "constant type mismatch", e.pos),
                };
                let t = if t == Ty::Unknown {
                    want.cloned().unwrap_or(Ty::Unknown)
                } else {
                    t
                };
                let dur = Ty::Int(IntK::Dur);
                if (t == dur || tx == dur || ty == dur)
                    && (tx != dur || ty != dur || !matches!(a, Arith::Add | Arith::Sub))
                {
                    return err(
                        "E0201",
                        "Duration allows only + and - on two durations",
                        e.pos,
                    );
                }
                let k = match &t {
                    Ty::Int(k) => *k,
                    Ty::Unknown => IntK::I64,
                    _ => return unsupported("arithmetic on this type in a constant", e.pos),
                };
                if !k.fits(x) || !k.fits(y) {
                    return err("E0202", "constant outside its range", e.pos);
                }
                if a.divides() && y == 0 {
                    return err("E0201", "division by zero in a constant", e.pos);
                }
                let (v, o) = arith(a, k, x, y);
                if o {
                    return err("E0202", "constant arithmetic overflows", e.pos);
                }
                Ok(Const::Int(v, t))
            }
            _ => err("E0201", "expected a constant", e.pos),
        }
    }
}

pub fn vec_elem_ok(t: &Ty, pos: Pos) -> R<()> {
    no_ref_in(t, "a Vec", pos)
}

/// Only `Option` and `Result` may hold a reference (`M30`).
pub fn no_ref_in(t: &Ty, what: &str, pos: Pos) -> R<()> {
    if t.tracks() {
        return err(
            "E0201",
            format!("{what} must not contain a reference or str"),
            pos,
        );
    }
    Ok(())
}

/// Functions of a specification file, keyed by owner and name.
fn public_fns(f: &File) -> Vec<(String, &Signature)> {
    let mut out = Vec::new();
    for d in &f.decls {
        let (owner, fs): (String, Vec<&Signature>) = match d {
            Decl::Fn(f) => (String::new(), vec![&f.sig]),
            Decl::Impl(i) => (
                shape(&(&i.trait_ty, &i.ty)),
                i.fns.iter().map(|f| &f.sig).collect(),
            ),
            Decl::Trait(t) => (
                format!("trait {}", t.name),
                t.fns.iter().map(|f| &f.sig).collect(),
            ),
            Decl::Protected(p) => (
                format!("protected {}", p.name),
                p.fns.iter().map(|f| &f.sig).collect(),
            ),
            Decl::Bridge(b) => (format!("bridge {}", b.name), b.fns.iter().collect()),
            _ => continue,
        };
        for s in fs {
            out.push((format!("{owner}.{}", s.name), s));
        }
    }
    out
}

/// `C6`: compares the contracts of a container with an earlier specification file.
pub fn check_previous(path: &Path, previous: &Path) -> Result<(), Vec<Error>> {
    let src = load(path)?;
    let old = crate::project::parse(previous)?;
    let old_path = previous.display().to_string();
    let fail = |m: &str, p: &str, pos: Pos| vec![Error::new("", m, p, pos.line, pos.column)];
    let start = Pos { line: 1, column: 1 };
    let Some(new) = &src.spec else {
        return Err(fail(
            "--previous needs a specification file to compare",
            &src.body_path,
            start,
        ));
    };
    if old.kind != FileKind::Spec {
        return Err(fail(
            "--previous needs a specification file",
            &old_path,
            old.pos,
        ));
    }
    if old.name != new.name {
        return Err(fail(
            "the previous file is for another container",
            &old_path,
            old.pos,
        ));
    }
    let major = |f: &File, p: &str| -> Result<u64, Vec<Error>> {
        let v = f.version.as_deref().unwrap_or("");
        let m = v.split('.').next().unwrap_or("");
        match m.parse::<u64>() {
            Ok(n) if m.bytes().all(|b| b.is_ascii_digit()) => Ok(n),
            _ => Err(fail("cannot compare this major version", p, f.pos)),
        }
    };
    let (a, b) = (major(&old, &old_path)?, major(new, &src.spec_path)?);
    let mut before: BTreeMap<String, &Signature> = BTreeMap::new();
    for (k, s) in public_fns(&old) {
        if before.insert(k, s).is_some() {
            return Err(vec![Error::new(
                "E0102",
                format!("{} is declared twice", s.name),
                old_path,
                s.pos.line,
                s.pos.column,
            )]);
        }
    }
    if b > a {
        return Ok(());
    }
    let of = |s: &Signature, k: ContractKind| -> Vec<(String, Pos)> {
        s.contracts
            .iter()
            .filter(|c| c.kind == k)
            .map(|c| (shape(&c.expr), c.expr.pos))
            .collect()
    };
    // The first contract of `x` that has no equal one left in `y`.
    let extra = |x: Vec<(String, Pos)>, mut y: Vec<(String, Pos)>| {
        x.into_iter()
            .find(|(t, _)| match y.iter().position(|o| o.0 == *t) {
                Some(i) => {
                    y.swap_remove(i);
                    false
                }
                None => true,
            })
    };
    let mut errs = Vec::new();
    for (k, s) in public_fns(new) {
        let Some(o) = before.get(&k) else { continue };
        let mut push = |m: &str, p: Pos| {
            errs.push(Error::new(
                "E0404",
                format!("{m} of {} needs a higher major version", s.name),
                src.spec_path.clone(),
                p.line,
                p.column,
            ))
        };
        if let Some((_, p)) = extra(of(s, ContractKind::Pre), of(o, ContractKind::Pre)) {
            push("an added or changed pre", p);
        }
        if extra(of(o, ContractKind::Post), of(s, ContractKind::Post)).is_some() {
            let p =
                extra(of(s, ContractKind::Post), of(o, ContractKind::Post)).map_or(s.pos, |x| x.1);
            push("a removed or changed post", p);
        }
    }
    if errs.is_empty() {
        Ok(())
    } else {
        Err(errs)
    }
}

fn same_shape(a: &Signature, b: &Signature) -> bool {
    let s = |s: &Signature| {
        let ps: Vec<String> = s
            .params
            .iter()
            .map(|p| match p {
                Param::Named { ty, .. } => shape(ty),
                o => shape(o),
            })
            .collect();
        (ps, shape(&s.ret))
    };
    s(a) == s(b)
}

fn compare_sigs(s: &Signature, b: &Signature) -> Result<(), (Pos, Pos, &'static str)> {
    if shape(&(&s.generics, &s.params, &s.ret)) != shape(&(&b.generics, &b.params, &b.ret)) {
        return Err((
            s.pos,
            b.pos,
            "signature in the body does not match the specification",
        ));
    }
    if shape(&s.contracts) != shape(&b.contracts) {
        let f = |x: &Signature| x.contracts.first().map(|c| c.expr.pos).unwrap_or(x.pos);
        return Err((
            f(s),
            f(b),
            "contract in the body does not match the specification",
        ));
    }
    Ok(())
}
