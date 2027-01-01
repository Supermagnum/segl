use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

use crate::ast::*;
use crate::error::Error;
use crate::parse_bytes;

#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub enum IntK {
    I8,
    I16,
    I32,
    I64,
    I128,
    U8,
    U16,
    U32,
    U64,
    U128,
    Usize,
}

impl IntK {
    pub(crate) fn name(self) -> &'static str {
        match self {
            Self::I8 => "i8",
            Self::I16 => "i16",
            Self::I32 => "i32",
            Self::I64 => "i64",
            Self::I128 => "i128",
            Self::U8 => "u8",
            Self::U16 => "u16",
            Self::U32 => "u32",
            Self::U64 => "u64",
            Self::U128 => "u128",
            Self::Usize => "usize",
        }
    }

    pub(crate) fn signed(self) -> bool {
        matches!(self, Self::I8 | Self::I16 | Self::I32 | Self::I64 | Self::I128)
    }

    fn bits(self) -> u32 {
        match self {
            Self::I8 | Self::U8 => 8,
            Self::I16 | Self::U16 => 16,
            Self::I32 | Self::U32 => 32,
            Self::I64 | Self::U64 | Self::Usize => 64,
            Self::I128 | Self::U128 => 128,
        }
    }

    pub(crate) fn min_val(self) -> i128 {
        if self.signed() {
            -(1i128 << (self.bits() - 1))
        } else {
            0
        }
    }

    pub(crate) fn max_val(self) -> i128 {
        if self == Self::U128 {
            i128::MAX
        } else if self.signed() {
            (1i128 << (self.bits() - 1)) - 1
        } else if self.bits() == 128 {
            i128::MAX
        } else {
            (1i128 << self.bits()) - 1
        }
    }

    fn parse(name: &str) -> Option<Self> {
        Some(match name {
            "i8" => Self::I8,
            "i16" => Self::I16,
            "i32" => Self::I32,
            "i64" => Self::I64,
            "i128" => Self::I128,
            "u8" => Self::U8,
            "u16" => Self::U16,
            "u32" => Self::U32,
            "u64" => Self::U64,
            "u128" => Self::U128,
            "usize" => Self::Usize,
            _ => return None,
        })
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Ty {
    Unit,
    Bool,
    Int(IntK),
    F32,
    F64,
    Str,
    String,
    Duration,
    Instant,
    Range {
        name: String,
        lo: i128,
        hi: i128,
        base: IntK,
    },
    New {
        name: String,
        base: Box<Ty>,
        lo: Option<i128>,
        hi: Option<i128>,
    },
    Enum {
        name: String,
    },
    Record {
        name: String,
    },
    Array(Box<Ty>, u64),
    Slice(Box<Ty>),
    Tuple(Vec<Ty>),
    Option(Box<Ty>),
    Result(Box<Ty>, Box<Ty>),
    Ref {
        mutable: bool,
        inner: Box<Ty>,
    },
    Vec(Box<Ty>),
    InferVec,
    RangeError,
    ChannelError,
}

impl Ty {
    fn deref(&self) -> &Ty {
        match self {
            Self::Ref { inner, .. } => inner.deref(),
            other => other,
        }
    }

    fn is_intish(&self) -> bool {
        matches!(
            self.deref(),
            Self::Int(_) | Self::Range { .. } | Self::New { .. }
        )
    }
}

#[derive(Clone, Debug)]
pub struct Checked {
    pub spec: Option<File>,
    pub body: Option<File>,
    pub path: String,
}

#[derive(Clone, Debug)]
struct TypeInfo {
    def: TypeDefKind,
}

#[derive(Clone, Debug)]
enum TypeDefKind {
    Range { lo: i128, hi: i128, base: IntK },
    New {
        base: Ty,
        lo: Option<i128>,
        hi: Option<i128>,
    },
    Enum {
        variants: Vec<Variant>,
    },
    Record {
        fields: Vec<(String, Ty)>,
    },
    Private,
}

#[derive(Clone, Debug)]
struct FnInfo {
    params: Vec<(String, Ty)>,
    ret: Ty,
    has_self: Option<bool>,
}

#[derive(Clone, Debug)]
struct ConstInfo {
    ty: Ty,
    value: Option<i128>,
}

struct Checker {
    path: String,
    errors: Vec<Error>,
    types: BTreeMap<String, TypeInfo>,
    fns: BTreeMap<String, FnInfo>,
    consts: BTreeMap<String, ConstInfo>,
    traits: BTreeSet<String>,
    copy_types: BTreeSet<String>,
    impl_methods: BTreeMap<(String, String), FnInfo>,
    trait_methods: BTreeMap<(String, String), FnInfo>,
    type_traits: BTreeMap<String, BTreeSet<String>>,
    locals: Vec<BTreeMap<String, Ty>>,
    ret: Ty,
    in_post: bool,
    in_contract: bool,
}

const BUILTIN_TYPES: &[&str] = &[
    "i8", "i16", "i32", "i64", "i128", "u8", "u16", "u32", "u64", "u128", "usize", "f32", "f64",
    "bool", "str", "String", "Option", "Result", "Vec", "Secret", "Duration", "Instant", "Sender",
    "Receiver", "Range_Error", "Channel_Error",
];

pub fn check_path(path: &Path) -> Result<Checked, Vec<Error>> {
    let path_s = path.display().to_string();
    let bytes = fs::read(path).map_err(|e| {
        vec![Error::new("", e.to_string(), path_s.clone(), 1, 1)]
    })?;
    let parsed = parse_bytes(&path_s, &bytes)?;
    let (spec_path, body_path) = companion_paths(path, &parsed.file);
    let mut spec = None;
    let mut body = None;
    match parsed.file.kind {
        FileKind::Spec => spec = Some(parsed.file),
        FileKind::Body => body = Some(parsed.file),
    }
    if spec.is_none() {
        if let Some(p) = spec_path {
            if p.exists() {
                let b = fs::read(&p).map_err(|e| {
                    vec![Error::new("", e.to_string(), p.display().to_string(), 1, 1)]
                })?;
                spec = Some(parse_bytes(&p.display().to_string(), &b)?.file);
            }
        }
    }
    if body.is_none() {
        if let Some(p) = body_path {
            if p.exists() {
                let b = fs::read(&p).map_err(|e| {
                    vec![Error::new("", e.to_string(), p.display().to_string(), 1, 1)]
                })?;
                body = Some(parse_bytes(&p.display().to_string(), &b)?.file);
            }
        }
    }
    check_files(spec, body, path_s)
}

fn companion_paths(path: &Path, file: &File) -> (Option<PathBuf>, Option<PathBuf>) {
    let dir = path.parent().unwrap_or_else(|| Path::new("."));
    let name = path.file_name().and_then(|s| s.to_str()).unwrap_or("");
    if name.ends_with(".spec.segl") {
        let stem = name.trim_end_matches(".spec.segl");
        let body = dir.join(format!("{stem}.segl"));
        (Some(path.to_path_buf()), Some(body))
    } else if name.ends_with(".segl") {
        let stem = name.trim_end_matches(".segl");
        let spec_named = dir.join(format!("{stem}.spec.segl"));
        let spec_from_container = dir.join(format!(
            "{}.spec.segl",
            file.name.to_ascii_lowercase()
        ));
        let spec = if spec_named.exists() {
            spec_named
        } else {
            spec_from_container
        };
        (Some(spec), Some(path.to_path_buf()))
    } else {
        (None, None)
    }
}

pub fn check_files(
    spec: Option<File>,
    body: Option<File>,
    path: String,
) -> Result<Checked, Vec<Error>> {
    let mut c = Checker {
        path: path.clone(),
        errors: Vec::new(),
        types: BTreeMap::new(),
        fns: BTreeMap::new(),
        consts: BTreeMap::new(),
        traits: BTreeSet::new(),
        copy_types: BTreeSet::new(),
        impl_methods: BTreeMap::new(),
        trait_methods: BTreeMap::new(),
        type_traits: BTreeMap::new(),
        locals: vec![BTreeMap::new()],
        ret: Ty::Unit,
        in_post: false,
        in_contract: false,
    };
    c.check(spec.as_ref(), body.as_ref());
    if c.errors.is_empty() {
        Ok(Checked { spec, body, path })
    } else {
        Err(c.errors)
    }
}

impl Checker {
    fn err(&mut self, code: &'static str, msg: impl Into<String>, pos: &Pos) {
        self.errors.push(Error::new(
            code,
            msg,
            self.path.clone(),
            pos.line,
            pos.column,
        ));
    }

    fn unsupported(&mut self, what: &str, pos: &Pos) {
        self.errors.push(Error::new(
            "",
            format!("not supported yet: {what}"),
            self.path.clone(),
            pos.line,
            pos.column,
        ));
    }

    fn check(&mut self, spec: Option<&File>, body: Option<&File>) {
        if let Some(spec) = spec {
            let has_profile = spec
                .clauses
                .iter()
                .any(|c| matches!(c, Clause::Profile(_)));
            if !has_profile {
                self.err("E0208", "specification file has no profile", &spec.pos);
            }
            for clause in &spec.clauses {
                match clause {
                    Clause::Profile(p) if p == "embedded" => {
                        self.unsupported("embedded profile", &spec.pos);
                    }
                    Clause::Profile(_) => {}
                    Clause::Requires(_) => self.unsupported("permissions", &spec.pos),
                    Clause::Use { .. } => self.unsupported("dependencies", &spec.pos),
                }
            }
        }
        if let Some(body) = body {
            if spec.is_none() {
                // Single-file tests omit profile and use server (T22).
            }
            let _ = body;
        }

        if let Some(spec) = spec {
            self.collect_decls(spec, true);
        }
        if let Some(body) = body {
            self.collect_decls(body, false);
        }
        if let (Some(spec), Some(body)) = (spec, body) {
            self.check_completion(spec, body);
        } else if let Some(spec) = spec {
            if body.is_none() {
                for d in &spec.decls {
                    match d {
                        Decl::Type(t) if matches!(t.def, TypeDef::Private) => {
                            self.err("E0402", "private type is not completed in the body", &t.pos);
                        }
                        Decl::Fn(f) if f.body.is_none() => {
                            self.err(
                                "E0402",
                                "specification function is missing from the body",
                                &f.sig.pos,
                            );
                        }
                        _ => {}
                    }
                }
            }
        }

        self.resolve_type_defs(spec, body);
        self.resolve_fns(spec, body);
        self.resolve_consts(spec, body);
        self.check_copy_impls(spec, body);

        if let Some(spec) = spec {
            self.check_file_bodies(spec, true);
        }
        if let Some(body) = body {
            self.check_file_bodies(body, false);
        }
    }

    fn collect_decls(&mut self, file: &File, from_spec: bool) {
        for d in &file.decls {
            match d {
                Decl::Type(t) => {
                    if self.types.contains_key(&t.name) && !from_spec {
                        if let Some(info) = self.types.get(&t.name) {
                            if matches!(info.def, TypeDefKind::Private) {
                                continue;
                            }
                        }
                    }
                    if BUILTIN_TYPES.contains(&t.name.as_str()) || t.name == "Copy" {
                        self.err("E0102", "duplicate declaration", &t.pos);
                    }
                    if let Some(old) = self.types.get(&t.name) {
                        if from_spec || !matches!(old.def, TypeDefKind::Private) {
                            if !(matches!(old.def, TypeDefKind::Private)
                                && !matches!(t.def, TypeDef::Private))
                            {
                                if from_spec {
                                    self.err("E0102", "duplicate declaration", &t.pos);
                                } else if self.types.contains_key(&t.name)
                                    && !matches!(
                                        self.types.get(&t.name).map(|i| &i.def),
                                        Some(TypeDefKind::Private)
                                    )
                                {
                                    self.err("E0102", "duplicate declaration", &t.pos);
                                }
                            }
                        }
                    }
                    if !from_spec {
                        if let Some(old) = self.types.get(&t.name) {
                            if matches!(old.def, TypeDefKind::Private) {
                                self.types.insert(
                                    t.name.clone(),
                                    TypeInfo {
                                        def: TypeDefKind::Private,
                                    },
                                );
                                continue;
                            }
                        }
                    }
                    self.types.insert(
                        t.name.clone(),
                        TypeInfo {
                            def: TypeDefKind::Private,
                        },
                    );
                }
                Decl::Const(c) => {
                    if self.consts.contains_key(&c.name) {
                        self.err("E0102", "duplicate declaration", &c.pos);
                    }
                    if c.name == "result" || c.name == "old" {
                        self.err("E0102", "declaration must not use result or old", &c.pos);
                    }
                    self.consts.insert(
                        c.name.clone(),
                        ConstInfo {
                            ty: Ty::Unit,
                            value: None,
                        },
                    );
                }
                Decl::Fn(f) => {
                    if f.sig.name == "result" || f.sig.name == "old" {
                        self.err(
                            "E0102",
                            "declaration must not use result or old",
                            &f.sig.pos,
                        );
                    }
                    if from_spec {
                        if self.fns.contains_key(&f.sig.name) {
                            self.err("E0102", "duplicate declaration", &f.sig.pos);
                        }
                        self.fns.insert(
                            f.sig.name.clone(),
                            FnInfo {
                                params: Vec::new(),
                                ret: Ty::Unit,
                                has_self: None,
                            },
                        );
                    } else if let Some(existing) = self.fns.get(&f.sig.name) {
                        let _ = existing;
                    } else {
                        self.fns.insert(
                            f.sig.name.clone(),
                            FnInfo {
                                params: Vec::new(),
                                ret: Ty::Unit,
                                has_self: None,
                            },
                        );
                    }
                    if !from_spec && spec_has_fn_dup(self, &f.sig.name, &f.sig.pos) {
                        // body may complete a spec function
                    }
                    if !from_spec {
                        // duplicate body functions
                    }
                }
                Decl::Trait(t) => {
                    if self.traits.contains(&t.name) {
                        self.err("E0102", "duplicate declaration", &t.pos);
                    }
                    self.traits.insert(t.name.clone());
                }
                Decl::Impl(_) => {}
                Decl::Protected(p) => self.unsupported("protected objects", &p.pos),
                Decl::Task(t) => self.unsupported("tasks", &t.pos),
                Decl::Bridge(b) => self.unsupported("bridges", &b.pos),
                Decl::Test(_) => {}
            }
        }
        if !from_spec {
            let mut seen = BTreeSet::new();
            for d in &file.decls {
                if let Decl::Fn(f) = d {
                    if !seen.insert(f.sig.name.clone()) {
                        self.err("E0102", "duplicate declaration", &f.sig.pos);
                    }
                }
            }
        }
    }

    fn check_completion(&mut self, spec: &File, body: &File) {
        for d in &spec.decls {
            match d {
                Decl::Type(t) => {
                    let found = body.decls.iter().any(|b| match b {
                        Decl::Type(bt) => bt.name == t.name,
                        _ => false,
                    });
                    if matches!(t.def, TypeDef::Private) && !found {
                        self.err("E0402", "private type is not completed in the body", &t.pos);
                    }
                    if !found
                        && !matches!(
                            t.def,
                            TypeDef::Private
                        )
                    {
                        // public types may be declared only in the spec
                    }
                    let _ = found;
                }
                Decl::Fn(f) => {
                    let found = body.decls.iter().any(|b| match b {
                        Decl::Fn(bf) => bf.sig.name == f.sig.name && bf.body.is_some(),
                        _ => false,
                    });
                    if !found {
                        self.err(
                            "E0402",
                            "specification function is missing from the body",
                            &f.sig.pos,
                        );
                    } else if let Some(bf) = body.decls.iter().find_map(|b| match b {
                        Decl::Fn(bf) if bf.sig.name == f.sig.name => Some(bf),
                        _ => None,
                    }) {
                        if !contracts_match(&f.sig.contracts, &bf.sig.contracts) {
                            let pos = if self.path.ends_with(".spec.segl") {
                                f.sig
                                    .contracts
                                    .first()
                                    .map(|c| c.expr.pos.clone())
                                    .unwrap_or_else(|| f.sig.pos.clone())
                            } else {
                                bf.sig
                                    .contracts
                                    .first()
                                    .map(|c| c.expr.pos.clone())
                                    .unwrap_or_else(|| bf.sig.pos.clone())
                            };
                            self.err("E0402", "body contract does not match the specification", &pos);
                        }
                    }
                }
                Decl::Const(c) => {
                    let found = body.decls.iter().any(|b| match b {
                        Decl::Const(bc) => bc.name == c.name,
                        _ => false,
                    });
                    if !found {
                        self.err("E0402", "specification constant is missing from the body", &c.pos);
                    }
                }
                _ => {}
            }
        }
        if spec.name != body.name {
            self.err("E0402", "body name does not match the specification", &body.pos);
        }
    }

    fn resolve_type_defs(&mut self, spec: Option<&File>, body: Option<&File>) {
        let mut decls: Vec<&TypeDecl> = Vec::new();
        if let Some(spec) = spec {
            for d in &spec.decls {
                if let Decl::Type(t) = d {
                    decls.push(t);
                }
            }
        }
        if let Some(body) = body {
            for d in &body.decls {
                if let Decl::Type(t) = d {
                    decls.push(t);
                }
            }
        }
        // First pass: register names so later types can refer to earlier ones and to themselves in fields after definition.
        for t in &decls {
            if matches!(t.def, TypeDef::Private) {
                continue;
            }
            self.types.entry(t.name.clone()).or_insert(TypeInfo {
                def: TypeDefKind::Private,
            });
        }
        for t in decls {
            if matches!(t.def, TypeDef::Private) {
                let completed = self.types.get(&t.name).map(|i| !matches!(i.def, TypeDefKind::Private)).unwrap_or(false);
                if completed {
                    continue;
                }
            }
            match &t.def {
                TypeDef::Private => {}
                TypeDef::Range(a, b) => {
                    let lo = self.const_int(a);
                    let hi = self.const_int(b);
                    match (lo, hi) {
                        (Some(lo), Some(hi)) => {
                            if lo > hi {
                                self.err("E0201", "range low bound is greater than high bound", &t.pos);
                            }
                            let base = range_base(lo, hi);
                            self.types.insert(
                                t.name.clone(),
                                TypeInfo {
                                    def: TypeDefKind::Range { lo, hi, base },
                                        },
                            );
                        }
                        _ => self.err("E0201", "range bounds must be integer constants", &t.pos),
                    }
                }
                TypeDef::New { base, range } => {
                    let base_ty = self.resolve_type(base);
                    let (lo, hi) = if let Some((a, b)) = range {
                        (self.const_int(a), self.const_int(b))
                    } else {
                        (None, None)
                    };
                    self.types.insert(
                        t.name.clone(),
                        TypeInfo {
                            def: TypeDefKind::New {
                                base: base_ty,
                                lo,
                                hi,
                            },
                        },
                    );
                }
                TypeDef::Delta { delta, range } => {
                    match self.delta_ok(delta) {
                        Some(true) => {
                            self.unsupported("fixed-point types", &t.pos);
                        }
                        Some(false) => {
                            self.err("E0207", "delta is not a power of two or a power of ten", &delta.pos);
                        }
                        None => {
                            self.err("E0207", "delta is not a power of two or a power of ten", &delta.pos);
                        }
                    }
                    let _ = range;
                }
                TypeDef::Enum(variants) => {
                    let mut names = BTreeSet::new();
                    for v in variants {
                        if !names.insert(v.name.clone()) {
                            self.err("E0102", "duplicate variant", &t.pos);
                        }
                        for (_, ty) in &v.fields {
                            let resolved = self.resolve_type(ty);
                            if matches!(resolved, Ty::Ref { .. }) {
                                self.err("E0201", "enum must not contain a reference", &ty.pos);
                            }
                        }
                    }
                    self.types.insert(
                        t.name.clone(),
                        TypeInfo {
                            def: TypeDefKind::Enum {
                                variants: variants.clone(),
                            },
                        },
                    );
                }
                TypeDef::Record {
                    layout,
                    fields,
                    invariants,
                } => {
                    if layout.is_some() {
                        self.check_layout(t, layout.as_ref().unwrap(), fields);
                    }
                    let mut fs = Vec::new();
                    let mut names = BTreeSet::new();
                    for f in fields {
                        if !names.insert(f.name.clone()) {
                            self.err("E0102", "duplicate field", &f.pos);
                        }
                        let ty = self.resolve_type(&f.ty);
                        if matches!(ty, Ty::Ref { .. }) {
                            self.err("E0201", "record must not contain a reference", &f.ty.pos);
                        }
                        fs.push((f.name.clone(), ty));
                    }
                    for inv in invariants {
                        let _ = inv;
                    }
                    self.types.insert(
                        t.name.clone(),
                        TypeInfo {
                            def: TypeDefKind::Record {
                                fields: fs,
                            },
                        },
                    );
                    if layout.is_some() {
                        self.unsupported("record layout", &t.pos);
                    }
                }
            }
        }
    }

    fn check_layout(&mut self, t: &TypeDecl, layout: &Type, fields: &[Field]) {
        let layout_ty = self.resolve_type(layout);
        let width = match layout_ty {
            Ty::Int(k) if !k.signed() => k.bits(),
            _ => {
                self.err("E0205", "layout type must be an unsigned integer", &layout.pos);
                return;
            }
        };
        let mut used = vec![false; width as usize];
        for f in fields {
            let Some((a, b)) = &f.bits else {
                self.err("E0205", "layout field has no bit position", &f.pos);
                continue;
            };
            let Some(lo) = parse_int_lit(a) else {
                self.err("E0205", "invalid layout bit position", &f.pos);
                continue;
            };
            let Some(hi) = parse_int_lit(b) else {
                self.err("E0205", "invalid layout bit position", &f.pos);
                continue;
            };
            if lo > hi || hi >= width as u128 {
                self.err("E0205", "layout field is too wide or outside the layout", &f.pos);
                continue;
            }
            let field_ty = self.resolve_type(&f.ty);
            let bits = (hi - lo + 1) as u32;
            if let Ty::Int(k) = field_ty {
                if k.signed() || k.bits() < bits {
                    self.err("E0205", "layout field type is too narrow", &f.ty.pos);
                }
            } else {
                self.err("E0205", "layout field must be an unsigned integer", &f.ty.pos);
            }
            for bit in lo..=hi {
                let i = bit as usize;
                if used[i] {
                    self.err("E0205", "layout fields overlap", &f.pos);
                    break;
                }
                used[i] = true;
            }
        }
        if used.iter().any(|u| !*u) {
            self.err("E0205", "unused layout bits need a named field", &t.pos);
        }
    }

    fn delta_ok(&self, e: &Expr) -> Option<bool> {
        match &e.kind {
            ExprKind::Literal(Literal::Int(s)) => {
                let v = parse_int_lit(s)? as i128;
                Some(is_pow2_or_10(v))
            }
            ExprKind::Literal(Literal::Decimal(s)) => Some(decimal_pow2_or_10(s)),
            ExprKind::Unary {
                op: UnaryOp::Neg,
                expr,
            } => {
                let _ = expr;
                Some(false)
            }
            _ => None,
        }
    }

    fn resolve_fns(&mut self, spec: Option<&File>, body: Option<&File>) {
        let mut list: Vec<&FnDecl> = Vec::new();
        if let Some(spec) = spec {
            for d in &spec.decls {
                if let Decl::Fn(f) = d {
                    list.push(f);
                }
            }
        }
        if let Some(body) = body {
            for d in &body.decls {
                if let Decl::Fn(f) = d {
                    list.push(f);
                }
            }
        }
        for f in list {
            let info = self.fn_info(&f.sig);
            if let Some(old) = self.fns.get(&f.sig.name) {
                if !old.params.is_empty() || old.ret != Ty::Unit || old.has_self.is_some() {
                    if old.params != info.params || old.ret != info.ret {
                        self.err("E0402", "body function does not match the specification", &f.sig.pos);
                    }
                }
            }
            self.fns.insert(f.sig.name.clone(), info);
        }
        let mut impls: Vec<&ImplDecl> = Vec::new();
        if let Some(spec) = spec {
            for d in &spec.decls {
                if let Decl::Impl(i) = d {
                    impls.push(i);
                }
            }
        }
        if let Some(body) = body {
            for d in &body.decls {
                if let Decl::Impl(i) = d {
                    impls.push(i);
                }
            }
        }
        for i in impls {
            if let Some(tr) = &i.trait_ty {
                if let TypeKind::Name { parts, .. } = &tr.kind {
                    let name = parts.last().cloned().unwrap_or_default();
                    if name == "Display" || name == "Debug" {
                        self.err("E0101", "unknown name", &tr.pos);
                    } else if name != "Copy" && !self.traits.contains(&name) {
                        self.err("E0101", "unknown name", &tr.pos);
                    }
                }
            }
            let ty = self.resolve_type(&i.ty);
            let tname = type_name(&ty);
            if let Some(tr) = &i.trait_ty {
                if let TypeKind::Name { parts, .. } = &tr.kind {
                    if parts.last().map(|s| s.as_str()) == Some("Copy") {
                        self.copy_types.insert(tname.clone());
                    } else if let Some(tn) = parts.last() {
                        self.type_traits
                            .entry(tname.clone())
                            .or_default()
                            .insert(tn.clone());
                    }
                }
            }
            for f in &i.fns {
                let info = self.fn_info(&f.sig);
                self.impl_methods
                    .insert((tname.clone(), f.sig.name.clone()), info);
            }
        }
        let mut traits: Vec<&TraitDecl> = Vec::new();
        if let Some(spec) = spec {
            for d in &spec.decls {
                if let Decl::Trait(t) = d {
                    traits.push(t);
                }
            }
        }
        for t in traits {
            for f in &t.fns {
                let info = self.fn_info(&f.sig);
                self.trait_methods
                    .insert((t.name.clone(), f.sig.name.clone()), info);
            }
        }
    }

    fn fn_info(&mut self, sig: &Signature) -> FnInfo {
        let mut params = Vec::new();
        let mut has_self = None;
        for p in &sig.params {
            match p {
                Param::SelfParam { mutable } => has_self = Some(*mutable),
                Param::Named { name, ty } => params.push((name.clone(), self.resolve_type(ty))),
            }
        }
        let ret = sig
            .ret
            .as_ref()
            .map(|t| self.resolve_type(t))
            .unwrap_or(Ty::Unit);
        FnInfo {
            params,
            ret,
            has_self,
        }
    }

    fn resolve_consts(&mut self, spec: Option<&File>, body: Option<&File>) {
        let mut list: Vec<&ConstDecl> = Vec::new();
        if let Some(spec) = spec {
            for d in &spec.decls {
                if let Decl::Const(c) = d {
                    list.push(c);
                }
            }
        }
        if let Some(body) = body {
            for d in &body.decls {
                if let Decl::Const(c) = d {
                    list.push(c);
                }
            }
        }
        for c in list {
            let ty = self.resolve_type(&c.ty);
            self.in_contract = false;
            let vt = self.check_expr(&c.value, Some(&ty));
            if vt != ty && !self.assignable(&vt, &ty, &c.value) {
                self.err("E0201", "constant type mismatch", &c.value.pos);
            }
            let value = self.const_int(&c.value);
            self.consts.insert(c.name.clone(), ConstInfo { ty, value });
        }
    }

    fn check_copy_impls(&mut self, spec: Option<&File>, body: Option<&File>) {
        let mut impls: Vec<&ImplDecl> = Vec::new();
        if let Some(spec) = spec {
            for d in &spec.decls {
                if let Decl::Impl(i) = d {
                    impls.push(i);
                }
            }
        }
        if let Some(body) = body {
            for d in &body.decls {
                if let Decl::Impl(i) = d {
                    impls.push(i);
                }
            }
        }
        for i in impls {
            let is_copy = i.trait_ty.as_ref().is_some_and(|t| match &t.kind {
                TypeKind::Name { parts, .. } => parts.last().map(|s| s.as_str()) == Some("Copy"),
                _ => false,
            });
            if !is_copy {
                continue;
            }
            if !i.fns.is_empty() {
                self.err("E0201", "Copy impl must have no functions", &i.pos);
            }
            let ty = self.resolve_type(&i.ty);
            if !self.is_copy(&ty) {
                self.err("E0201", "Copy field is not Copy", &i.pos);
            }
        }
    }

    fn check_file_bodies(&mut self, file: &File, spec_file: bool) {
        for d in &file.decls {
            match d {
                Decl::Fn(f) => {
                    if let Some(body) = &f.body {
                        self.check_fn(f, body);
                    } else if !spec_file {
                        self.err("E0402", "function has no body", &f.sig.pos);
                    }
                    self.check_contracts(&f.sig);
                }
                Decl::Impl(i) => {
                    for f in &i.fns {
                        if let Some(body) = &f.body {
                            let ty = self.resolve_type(&i.ty);
                            self.check_method(f, body, &ty);
                        }
                        self.check_contracts(&f.sig);
                    }
                }
                Decl::Test(t) => {
                    self.ret = Ty::Unit;
                    self.locals = vec![BTreeMap::new()];
                    self.check_block(&t.body);
                }
                Decl::Type(t) => {
                    if let TypeDef::Record { fields, invariants, .. } = &t.def {
                        self.locals = vec![BTreeMap::new()];
                        for f in fields {
                            let ty = self.resolve_type(&f.ty);
                            self.locals[0].insert(f.name.clone(), ty);
                        }
                        for inv in invariants {
                            self.in_contract = true;
                            self.contract_effects(inv);
                            let ty = self.check_expr(inv, Some(&Ty::Bool));
                            self.in_contract = false;
                            if ty != Ty::Bool {
                                self.err("E0201", "invariant must be bool", &inv.pos);
                            }
                        }
                    }
                }
                _ => {}
            }
        }
    }

    fn contract_effects(&mut self, e: &Expr) {
        match &e.kind {
            ExprKind::Literal(_) | ExprKind::SelfKw | ExprKind::Name(_) => {}
            ExprKind::Record { fields, .. } => {
                for (_, v) in fields {
                    self.contract_effects(v);
                }
            }
            ExprKind::Tuple(es) | ExprKind::Array(es) => {
                for x in es {
                    self.contract_effects(x);
                }
            }
            ExprKind::Unary { op, expr } => {
                if matches!(op, UnaryOp::RefMut) {
                    self.err("E0401", "contract has side effects", &e.pos);
                }
                self.contract_effects(expr);
            }
            ExprKind::Binary { left, right, .. } => {
                self.contract_effects(left);
                self.contract_effects(right);
            }
            ExprKind::Field { base, .. } | ExprKind::TupleField { base, .. } => {
                self.contract_effects(base);
            }
            ExprKind::Index { base, index } => {
                self.contract_effects(base);
                match index {
                    Index::Expr(x) => self.contract_effects(x),
                    Index::Range(a, b) => {
                        self.contract_effects(a);
                        self.contract_effects(b);
                    }
                }
            }
            ExprKind::Call { callee, args } => {
                if self.call_has_side_effect(callee) {
                    self.err("E0401", "contract has side effects", &e.pos);
                }
                self.contract_effects(callee);
                for a in args {
                    self.contract_effects(&a.value);
                }
            }
            ExprKind::Try(inner) => {
                self.err("E0401", "contract has side effects", &e.pos);
                self.contract_effects(inner);
            }
            ExprKind::Range { start, end } => {
                self.contract_effects(start);
                if let Some(end) = end {
                    self.contract_effects(end);
                }
            }
        }
    }

    fn call_has_side_effect(&self, callee: &Expr) -> bool {
        match &callee.kind {
            ExprKind::Name(parts) if parts.len() == 1 => {
                let n = &parts[0];
                if matches!(
                    n.as_str(),
                    "Some" | "Ok" | "Err" | "assert" | "old" | "wrapping_add" | "wrapping_sub"
                        | "wrapping_mul" | "wrapping_div" | "checked_add" | "checked_sub"
                        | "checked_mul" | "checked_div"
                ) {
                    return false;
                }
                if let Some(info) = self.fns.get(n) {
                    return fn_has_mut(info);
                }
                false
            }
            ExprKind::Field { name, .. } => {
                if matches!(
                    name.as_str(),
                    "push" | "pop" | "clear" | "push_str"
                ) {
                    return true;
                }
                if matches!(
                    name.as_str(),
                    "is_ok" | "is_err" | "len" | "get" | "as_str" | "new" | "from" | "try_from"
                ) {
                    return false;
                }
                for ((_, m), info) in &self.impl_methods {
                    if m == name && fn_has_mut(info) {
                        return true;
                    }
                }
                false
            }
            _ => false,
        }
    }

    fn check_contracts(&mut self, sig: &Signature) {
        let saved_ret = self.ret.clone();
        self.ret = sig
            .ret
            .as_ref()
            .map(|t| self.resolve_type(t))
            .unwrap_or(Ty::Unit);
        self.locals = vec![BTreeMap::new()];
        for p in &sig.params {
            if let Param::Named { name, ty } = p {
                let t = self.resolve_type(ty);
                self.locals[0].insert(name.clone(), t);
            }
        }
        for c in &sig.contracts {
            self.in_contract = true;
            self.in_post = matches!(c.kind, ContractKind::Post);
            self.contract_effects(&c.expr);
            let ty = self.check_expr(&c.expr, Some(&Ty::Bool));
            if ty != Ty::Bool {
                self.err("E0201", "contract must be bool", &c.expr.pos);
            }
            self.in_post = false;
            self.in_contract = false;
        }
        self.ret = saved_ret;
    }

    fn check_fn(&mut self, f: &FnDecl, body: &[Stmt]) {
        self.ret = f
            .sig
            .ret
            .as_ref()
            .map(|t| self.resolve_type(t))
            .unwrap_or(Ty::Unit);
        self.locals = vec![BTreeMap::new()];
        for p in &f.sig.params {
            if let Param::Named { name, ty } = p {
                if name == "result" || name == "old" {
                    self.err("E0102", "declaration must not use result or old", &f.sig.pos);
                }
                let t = self.resolve_type(ty);
                self.locals.last_mut().unwrap().insert(name.clone(), t);
            }
        }
        self.check_block(body);
    }

    fn check_method(&mut self, f: &FnDecl, body: &[Stmt], self_ty: &Ty) {
        self.ret = f
            .sig
            .ret
            .as_ref()
            .map(|t| self.resolve_type(t))
            .unwrap_or(Ty::Unit);
        self.locals = vec![BTreeMap::new()];
        for p in &f.sig.params {
            match p {
                Param::SelfParam { mutable } => {
                    self.locals.last_mut().unwrap().insert(
                        "self".into(),
                        Ty::Ref {
                            mutable: *mutable,
                            inner: Box::new(self_ty.clone()),
                        },
                    );
                }
                Param::Named { name, ty } => {
                    let t = self.resolve_type(ty);
                    self.locals.last_mut().unwrap().insert(name.clone(), t);
                }
            }
        }
        self.check_block(body);
    }

    fn check_block(&mut self, stmts: &[Stmt]) {
        self.locals.push(BTreeMap::new());
        for s in stmts {
            self.check_stmt(s);
        }
        self.locals.pop();
    }

    fn check_stmt(&mut self, s: &Stmt) {
        match s {
            Stmt::Let {
                pattern,
                ty,
                value,
                ..
            } => {
                let expected = ty.as_ref().map(|t| self.resolve_type(t));
                let vt = self.check_expr(value, expected.as_ref());
                if let Some(exp) = &expected {
                    if !self.assignable(&vt, exp, value) {
                        if self.const_out_of_range(value, exp) {
                            self.err("E0202", "constant outside its range", &value.pos);
                        } else {
                            self.err("E0201", "type mismatch", &value.pos);
                        }
                    }
                }
                let bind_ty = expected.unwrap_or(vt);
                self.bind_pattern(pattern, &bind_ty, &value.pos);
            }
            Stmt::Return(v) => {
                if let Some(e) = v {
                    let vt = self.check_expr(e, Some(&self.ret.clone()));
                    let ret = self.ret.clone();
                    if !self.assignable(&vt, &ret, e) {
                        if self.const_out_of_range(e, &ret) {
                            self.err("E0202", "constant outside its range", &e.pos);
                        } else {
                            self.err("E0201", "return type mismatch", &e.pos);
                        }
                    }
                } else if self.ret != Ty::Unit {
                    self.err("E0201", "return type mismatch", &Pos { line: 1, column: 1 });
                }
            }
            Stmt::Break | Stmt::Continue => {}
            Stmt::If { arms, otherwise } => {
                for (cond, body) in arms {
                    let t = self.check_expr(cond, Some(&Ty::Bool));
                    if t != Ty::Bool {
                        self.err("E0201", "condition must be bool", &cond.pos);
                    }
                    self.check_block(body);
                }
                if let Some(body) = otherwise {
                    self.check_block(body);
                }
            }
            Stmt::Match { value, arms, pos } => {
                let vt = self.check_expr(value, None);
                self.check_match(&vt, arms, pos);
            }
            Stmt::Loop { every, body } => {
                if every.is_some() {
                    self.unsupported("loop every", &Pos { line: 1, column: 1 });
                }
                self.check_block(body);
            }
            Stmt::While { cond, body } => {
                let t = self.check_expr(cond, Some(&Ty::Bool));
                if t != Ty::Bool {
                    self.err("E0201", "condition must be bool", &cond.pos);
                }
                self.check_block(body);
            }
            Stmt::For {
                pattern,
                range,
                body,
            } => {
                self.check_for(pattern, range, body);
            }
            Stmt::Select { .. } => {
                self.unsupported("select", &Pos { line: 1, column: 1 });
            }
            Stmt::Expr { expr, assign } => {
                if let Some((op, rhs)) = assign {
                    let lt = self.check_place(expr);
                    let expected = lt.clone();
                    let rt = self.check_expr(rhs, Some(&expected));
                    match op {
                        AssignOp::Set => {
                            if !self.assignable(&rt, &lt, rhs) {
                                if self.const_out_of_range(rhs, &lt) {
                                    self.err("E0202", "constant outside its range", &rhs.pos);
                                } else {
                                    self.err("E0201", "assignment type mismatch", &rhs.pos);
                                }
                            }
                        }
                        _ => {
                            let r = self.arith_ty(&lt, &rt, expr);
                            if !self.assignable(&r, &lt, rhs) && r != lt {
                                // storing arithmetic result into a range is allowed; run-time check later
                                if !(matches!(lt, Ty::Range { .. } | Ty::New { .. })
                                    && self.base_ty(&r) == self.base_ty(&lt))
                                {
                                    self.err("E0201", "assignment type mismatch", &rhs.pos);
                                }
                            }
                        }
                    }
                } else {
                    let t = self.check_expr(expr, None);
                    if matches!(t, Ty::Result(_, _)) {
                        self.err("E0204", "unused Result", &expr.pos);
                    }
                }
            }
        }
    }

    fn check_for(&mut self, pattern: &Pattern, range: &Expr, body: &[Stmt]) {
        match &range.kind {
            ExprKind::Range { start, end: Some(end) } => {
                let (lt, rt) = self.for_bound_types(start, end);
                if lt != rt {
                    self.err("E0201", "for bounds have different types", &end.pos);
                }
                self.locals.push(BTreeMap::new());
                self.bind_pattern(pattern, &lt, &start.pos);
                self.check_block_inner(body);
                self.locals.pop();
            }
            _ => {
                let t = self.check_expr(range, None);
                let elem = match t.deref() {
                    Ty::Array(inner, _) | Ty::Slice(inner) | Ty::Vec(inner) => Ty::Ref {
                        mutable: false,
                        inner: inner.clone(),
                    },
                    _ => {
                        self.err("E0201", "for collection must be an array, slice or Vec", &range.pos);
                        Ty::Unit
                    }
                };
                self.locals.push(BTreeMap::new());
                self.bind_pattern(pattern, &elem, &range.pos);
                self.check_block_inner(body);
                self.locals.pop();
            }
        }
    }

    fn check_block_inner(&mut self, stmts: &[Stmt]) {
        for s in stmts {
            self.check_stmt(s);
        }
    }

    fn for_bound_types(&mut self, start: &Expr, end: &Expr) -> (Ty, Ty) {
        let s_lit = is_int_literal(start);
        let e_lit = is_int_literal(end);
        if s_lit && e_lit {
            let _ = self.check_expr(start, Some(&Ty::Int(IntK::I32)));
            let _ = self.check_expr(end, Some(&Ty::Int(IntK::I32)));
            return (Ty::Int(IntK::I32), Ty::Int(IntK::I32));
        }
        if s_lit {
            let rt = self.check_expr(end, None);
            let _ = self.check_expr(start, Some(&rt));
            return (rt.clone(), rt);
        }
        if e_lit {
            let lt = self.check_expr(start, None);
            let _ = self.check_expr(end, Some(&lt));
            return (lt.clone(), lt);
        }
        let lt = self.check_expr(start, None);
        let rt = self.check_expr(end, None);
        (lt, rt)
    }

    fn check_match(&mut self, vt: &Ty, arms: &[MatchArm], pos: &Pos) {
        let mut covered_wild = false;
        let mut variants = BTreeSet::new();
        let mut bools = BTreeSet::new();
        for arm in arms {
            self.locals.push(BTreeMap::new());
            self.check_pattern_match(&arm.pattern, vt, pos);
            self.collect_coverage(&arm.pattern, vt, &mut variants, &mut bools, &mut covered_wild);
            if let Some(g) = &arm.guard {
                let t = self.check_expr(g, Some(&Ty::Bool));
                if t != Ty::Bool {
                    self.err("E0201", "match guard must be bool", &g.pos);
                }
                covered_wild = false;
            }
            self.check_block_inner(&arm.body);
            self.locals.pop();
        }
        if covered_wild {
            return;
        }
        match vt.deref() {
            Ty::Enum { name } => {
                if let Some(info) = self.types.get(name) {
                    if let TypeDefKind::Enum { variants: vs } = &info.def {
                        for v in vs {
                            if !variants.contains(&v.name) {
                                self.err("E0203", "match does not cover every case", pos);
                                break;
                            }
                        }
                    }
                }
            }
            Ty::Bool => {
                if !(bools.contains("true") && bools.contains("false")) {
                    self.err("E0203", "match does not cover every case", pos);
                }
            }
            Ty::Option(_) => {
                if !(variants.contains("Some") && variants.contains("None")) {
                    self.err("E0203", "match does not cover every case", pos);
                }
            }
            Ty::Result(_, _) => {
                if !(variants.contains("Ok") && variants.contains("Err")) {
                    self.err("E0203", "match does not cover every case", pos);
                }
            }
            _ => {
                self.err("E0203", "match does not cover every case", pos);
            }
        }
    }

    fn collect_coverage(
        &self,
        p: &Pattern,
        vt: &Ty,
        variants: &mut BTreeSet<String>,
        bools: &mut BTreeSet<String>,
        wild: &mut bool,
    ) {
        match p {
            Pattern::Wild => *wild = true,
            Pattern::Literal(Literal::True) => {
                bools.insert("true".into());
            }
            Pattern::Literal(Literal::False) => {
                bools.insert("false".into());
            }
            Pattern::Name { parts, args } => {
                let name = parts.last().cloned().unwrap_or_default();
                if self.is_variant(vt, &name) || matches!(name.as_str(), "Some" | "None" | "Ok" | "Err")
                {
                    variants.insert(name);
                    if args.is_none()
                        && matches!(
                            parts.last().map(|s| s.as_str()),
                            Some("None")
                        )
                    {
                        variants.insert("None".into());
                    }
                } else if args.is_none() {
                    *wild = true;
                }
            }
            _ => {}
        }
    }

    fn is_variant(&self, vt: &Ty, name: &str) -> bool {
        match vt.deref() {
            Ty::Enum { name: en } => self.types.get(en).is_some_and(|i| match &i.def {
                TypeDefKind::Enum { variants } => variants.iter().any(|v| v.name == name),
                _ => false,
            }),
            Ty::Option(_) => name == "Some" || name == "None",
            Ty::Result(_, _) => name == "Ok" || name == "Err",
            _ => false,
        }
    }

    fn check_pattern_match(&mut self, p: &Pattern, vt: &Ty, pos: &Pos) {
        match p {
            Pattern::Wild => {}
            Pattern::Literal(lit) => {
                let _ = lit;
                let _ = vt;
            }
            Pattern::Tuple(ps) => {
                if let Ty::Tuple(ts) = vt.deref() {
                    if ps.len() != ts.len() {
                        self.err("E0201", "tuple pattern length mismatch", pos);
                    }
                    for (p, t) in ps.iter().zip(ts.iter()) {
                        self.check_pattern_match(p, t, pos);
                    }
                } else {
                    self.err("E0201", "tuple pattern on non-tuple", pos);
                }
            }
            Pattern::Name { parts, args } => {
                let name = parts.last().cloned().unwrap_or_default();
                if self.is_variant(vt, &name) {
                    let fields = self.variant_fields(vt, &name);
                    match (args, fields) {
                        (Some(ps), fs) => {
                            if ps.len() != fs.len() {
                                self.err("E0201", "variant pattern field count mismatch", pos);
                            }
                            for (p, t) in ps.iter().zip(fs.iter()) {
                                self.check_pattern_match(p, t, pos);
                            }
                        }
                        (None, fs) if fs.is_empty() => {}
                        (None, _) => self.err("E0201", "variant pattern needs fields", pos),
                    }
                } else {
                    self.locals
                        .last_mut()
                        .unwrap()
                        .insert(name, vt.clone());
                }
            }
        }
    }

    fn variant_fields(&mut self, vt: &Ty, name: &str) -> Vec<Ty> {
        match vt.deref() {
            Ty::Option(inner) if name == "Some" => vec![inner.as_ref().clone()],
            Ty::Option(_) => Vec::new(),
            Ty::Result(ok, _) if name == "Ok" => vec![ok.as_ref().clone()],
            Ty::Result(_, err) if name == "Err" => vec![err.as_ref().clone()],
            Ty::Enum { name: en } => {
                let fields = self.types.get(en).and_then(|info| match &info.def {
                    TypeDefKind::Enum { variants } => variants
                        .iter()
                        .find(|v| v.name == name)
                        .map(|v| v.fields.clone()),
                    _ => None,
                });
                if let Some(fields) = fields {
                    return fields
                        .iter()
                        .map(|(_, t)| self.resolve_type(t))
                        .collect();
                }
                Vec::new()
            }
            _ => Vec::new(),
        }
    }

    fn bind_pattern(&mut self, p: &Pattern, ty: &Ty, pos: &Pos) {
        match p {
            Pattern::Wild => {}
            Pattern::Name { parts, args } if args.is_none() && parts.len() == 1 => {
                let name = &parts[0];
                if name == "result" || name == "old" {
                    self.err("E0102", "declaration must not use result or old", pos);
                }
                self.locals
                    .last_mut()
                    .unwrap()
                    .insert(name.clone(), ty.clone());
            }
            _ => self.check_pattern_match(p, ty, pos),
        }
    }

    fn check_place(&mut self, e: &Expr) -> Ty {
        self.check_expr(e, None)
    }

    fn check_expr(&mut self, e: &Expr, expected: Option<&Ty>) -> Ty {
        self.check_mixed_bits(e);
        match &e.kind {
            ExprKind::Literal(lit) => self.literal_ty(lit, expected, e),
            ExprKind::SelfKw => self.lookup("self").unwrap_or_else(|| {
                self.err("E0101", "unknown name", &e.pos);
                Ty::Unit
            }),
            ExprKind::Name(parts) => self.name_ty(parts, expected, e),
            ExprKind::Record { name, fields } => self.record_ty(name, fields, e),
            ExprKind::Tuple(es) => {
                if es.is_empty() {
                    Ty::Unit
                } else {
                    let mut ts = Vec::new();
                    if let Some(Ty::Tuple(exp)) = expected {
                        for (x, t) in es.iter().zip(exp.iter()) {
                            ts.push(self.check_expr(x, Some(t)));
                        }
                    } else {
                        for x in es {
                            ts.push(self.check_expr(x, None));
                        }
                    }
                    Ty::Tuple(ts)
                }
            }
            ExprKind::Array(es) => {
                let mut inner = None;
                if let Some(Ty::Array(t, _)) = expected {
                    inner = Some(t.as_ref().clone());
                }
                let mut et = inner.clone().unwrap_or(Ty::Unit);
                for (i, x) in es.iter().enumerate() {
                    let t = self.check_expr(x, inner.as_ref());
                    if i == 0 && inner.is_none() {
                        et = t;
                    }
                }
                Ty::Array(Box::new(et), es.len() as u64)
            }
            ExprKind::Unary { op, expr } => self.unary_ty(*op, expr, expected, e),
            ExprKind::Binary { op, left, right } => self.binary_ty(*op, left, right, e),
            ExprKind::Field { base, name } => self.field_ty(base, name, expected, e),
            ExprKind::TupleField { base, index } => {
                let t = self.check_expr(base, None);
                if let Ty::Tuple(ts) = t.deref() {
                    if let Ok(i) = index.parse::<usize>() {
                        if i < ts.len() {
                            return ts[i].clone();
                        }
                    }
                }
                self.err("E0201", "invalid tuple field", &e.pos);
                Ty::Unit
            }
            ExprKind::Index { base, index } => self.index_ty(base, index, e),
            ExprKind::Call { callee, args } => self.call_ty(callee, args, expected, e),
            ExprKind::Try(inner) => self.try_ty(inner, e),
            ExprKind::Range { start, end } => {
                let st = self.check_expr(start, expected);
                if let Some(end) = end {
                    let et = self.check_expr(end, Some(&st));
                    if st != et {
                        self.err("E0201", "range bounds have different types", &end.pos);
                    }
                }
                st
            }
        }
    }

    fn check_mixed_bits(&mut self, e: &Expr) {
        if let ExprKind::Binary { op, left, right } = &e.kind {
            if is_bit_op(*op) {
                if is_mixed_bit(left, *op) || is_mixed_bit(right, *op) {
                    self.err(
                        "E0206",
                        "mixed |, ^ and & without parentheses",
                        &e.pos,
                    );
                }
            }
        }
    }

    fn literal_ty(&mut self, lit: &Literal, expected: Option<&Ty>, e: &Expr) -> Ty {
        match lit {
            Literal::True | Literal::False => Ty::Bool,
            Literal::String(_) => Ty::Str,
            Literal::Duration(_) => Ty::Duration,
            Literal::Decimal(_) => {
                if matches!(expected, Some(Ty::F32)) {
                    Ty::F32
                } else {
                    Ty::F64
                }
            }
            Literal::Int(s) => {
                let Some(v) = parse_int_value(s) else {
                    self.err("E0202", "integer literal is too large", &e.pos);
                    return Ty::Int(IntK::I32);
                };
                if let Some(exp) = expected {
                    if self.literal_fits(v, exp) {
                        return exp.clone();
                    }
                    if matches!(
                        exp,
                        Ty::Int(_) | Ty::Range { .. } | Ty::New { .. }
                    ) {
                        self.err("E0202", "constant outside its range", &e.pos);
                        return exp.clone();
                    }
                }
                if v >= IntK::I32.min_val() && v <= IntK::I32.max_val() {
                    Ty::Int(IntK::I32)
                } else {
                    self.err("E0202", "constant outside its range", &e.pos);
                    Ty::Int(IntK::I32)
                }
            }
        }
    }

    fn literal_fits(&self, v: i128, ty: &Ty) -> bool {
        match ty {
            Ty::Int(k) => v >= k.min_val() && v <= k.max_val() || (*k == IntK::U128 && v >= 0),
            Ty::Range { lo, hi, .. } => v >= *lo && v <= *hi,
            Ty::New { base, lo, hi, .. } => {
                if let (Some(lo), Some(hi)) = (lo, hi) {
                    v >= *lo && v <= *hi
                } else {
                    self.literal_fits(v, base)
                }
            }
            Ty::Ref { inner, .. } => self.literal_fits(v, inner),
            _ => false,
        }
    }

    fn name_ty(&mut self, parts: &[String], expected: Option<&Ty>, e: &Expr) -> Ty {
        if parts.len() == 1 {
            let n = &parts[0];
            if n == "result" {
                if self.in_post {
                    return self.ret.clone();
                }
                self.err("E0101", "unknown name", &e.pos);
                return Ty::Unit;
            }
            if n == "None" {
                if let Some(Ty::Option(t)) = expected {
                    return Ty::Option(t.clone());
                }
                self.err("E0201", "None needs an expected Option type", &e.pos);
                return Ty::Option(Box::new(Ty::Unit));
            }
            if let Some(t) = self.lookup(n) {
                return t;
            }
            if let Some(c) = self.consts.get(n) {
                return c.ty.clone();
            }
            if n == "true" || n == "false" {
                return Ty::Bool;
            }
            // enum variant in scope
            if let Some(t) = self.variant_value(n, expected) {
                return t;
            }
            self.err("E0101", "unknown name", &e.pos);
            return Ty::Unit;
        }
        self.err("E0101", "unknown name", &e.pos);
        Ty::Unit
    }

    fn variant_value(&self, name: &str, expected: Option<&Ty>) -> Option<Ty> {
        if let Some(Ty::Enum { name: en }) = expected.map(|t| t.deref()) {
            if self.is_variant(&Ty::Enum { name: en.clone() }, name) {
                return Some(Ty::Enum { name: en.clone() });
            }
        }
        if let Some(exp) = expected {
            if self.is_variant(exp, name) {
                return Some(exp.deref().clone());
            }
        }
        for (n, info) in &self.types {
            if let TypeDefKind::Enum { variants } = &info.def {
                if variants.iter().any(|v| v.name == name && v.fields.is_empty()) {
                    return Some(Ty::Enum { name: n.clone() });
                }
            }
        }
        None
    }

    fn record_ty(&mut self, name: &str, fields: &[(String, Expr)], e: &Expr) -> Ty {
        let Some(info) = self.types.get(name).cloned() else {
            self.err("E0101", "unknown name", &e.pos);
            return Ty::Unit;
        };
        let TypeDefKind::Record { fields: fs, .. } = info.def else {
            self.err("E0201", "record literal for a type that is not a record", &e.pos);
            return Ty::Unit;
        };
        for (n, ex) in fields {
            if let Some((_, ft)) = fs.iter().find(|(fnm, _)| fnm == n) {
                let vt = self.check_expr(ex, Some(ft));
                if !self.assignable(&vt, ft, ex) {
                    if self.const_out_of_range(ex, ft) {
                        self.err("E0202", "constant outside its range", &ex.pos);
                    } else {
                        self.err("E0201", "field type mismatch", &ex.pos);
                    }
                }
            } else {
                self.err("E0101", "unknown field", &ex.pos);
            }
        }
        for (n, _) in &fs {
            if !fields.iter().any(|(fnm, _)| fnm == n) {
                self.err("E0201", "missing record field", &e.pos);
            }
        }
        Ty::Record {
            name: name.to_string(),
        }
    }

    fn unary_ty(&mut self, op: UnaryOp, expr: &Expr, expected: Option<&Ty>, e: &Expr) -> Ty {
        match op {
            UnaryOp::Not => {
                let t = self.check_expr(expr, Some(&Ty::Bool));
                if t != Ty::Bool {
                    self.err("E0201", "not needs bool", &e.pos);
                }
                Ty::Bool
            }
            UnaryOp::Neg => {
                let exp = expected.cloned().or_else(|| Some(Ty::Int(IntK::I32)));
                if let ExprKind::Literal(Literal::Int(s)) = &expr.kind {
                    if let Some(v) = parse_int_value(s) {
                        let nv = -v;
                        if let Some(exp) = &exp {
                            if self.literal_fits(nv, exp) {
                                return exp.clone();
                            }
                            self.err("E0202", "constant outside its range", &e.pos);
                            return exp.clone();
                        }
                    }
                }
                let t = self.check_expr(expr, exp.as_ref());
                t
            }
            UnaryOp::BitNot => {
                let t = self.check_expr(expr, expected);
                if !matches!(t.deref(), Ty::Int(_)) {
                    self.err("E0201", "~ needs an integer", &e.pos);
                }
                t
            }
            UnaryOp::Deref => {
                let t = self.check_expr(expr, None);
                match t {
                    Ty::Ref { inner, .. } => *inner,
                    _ => {
                        self.err("E0201", "* needs a reference", &e.pos);
                        t
                    }
                }
            }
            UnaryOp::Ref => {
                let t = self.check_expr(expr, expected.and_then(|t| match t {
                    Ty::Ref { inner, .. } => Some(inner.as_ref()),
                    _ => None,
                }));
                Ty::Ref {
                    mutable: false,
                    inner: Box::new(t),
                }
            }
            UnaryOp::RefMut => {
                let t = self.check_expr(expr, None);
                Ty::Ref {
                    mutable: true,
                    inner: Box::new(t),
                }
            }
        }
    }

    fn binary_ty(&mut self, op: BinOp, left: &Expr, right: &Expr, e: &Expr) -> Ty {
        match op {
            BinOp::Or | BinOp::And => {
                let lt = self.check_expr(left, Some(&Ty::Bool));
                let rt = self.check_expr(right, Some(&Ty::Bool));
                if lt != Ty::Bool || rt != Ty::Bool {
                    self.err("E0201", "and/or need bool", &e.pos);
                }
                Ty::Bool
            }
            BinOp::Eq | BinOp::Ne | BinOp::Lt | BinOp::Le | BinOp::Gt | BinOp::Ge => {
                let l_lit = is_int_literal(left);
                let r_lit = is_int_literal(right);
                let (lt, rt) = if l_lit && !r_lit {
                    let rt = self.check_expr(right, None);
                    let lt = self.check_expr(left, Some(&rt));
                    (lt, rt)
                } else if r_lit && !l_lit {
                    let lt = self.check_expr(left, None);
                    let rt = self.check_expr(right, Some(&lt));
                    (lt, rt)
                } else {
                    (self.check_expr(left, None), self.check_expr(right, None))
                };
                if !self.comparable(&lt, &rt) {
                    self.err("E0201", "values cannot be compared", &e.pos);
                }
                Ty::Bool
            }
            BinOp::BitOr | BinOp::BitXor | BinOp::BitAnd | BinOp::Shl | BinOp::Shr => {
                let lt = self.check_expr(left, None);
                let rt = self.check_expr(right, Some(&lt));
                if self.base_ty(&lt) != self.base_ty(&rt) || !matches!(self.base_ty(&lt), Ty::Int(_))
                {
                    self.err("E0201", "bitwise operands must be the same integer type", &e.pos);
                }
                self.base_ty(&lt)
            }
            BinOp::Add | BinOp::Sub | BinOp::Mul | BinOp::Div | BinOp::Rem => {
                let l_lit = is_int_literal(left) || is_neg_literal(left);
                let r_lit = is_int_literal(right) || is_neg_literal(right);
                let (lt, rt) = if l_lit && !r_lit {
                    let rt = self.check_expr(right, None);
                    let lt = self.check_expr(left, Some(&self.arith_expect(&rt)));
                    (lt, rt)
                } else if r_lit && !l_lit {
                    let lt = self.check_expr(left, None);
                    let rt = self.check_expr(right, Some(&self.arith_expect(&lt)));
                    (lt, rt)
                } else if l_lit && r_lit {
                    (
                        self.check_expr(left, None),
                        self.check_expr(right, None),
                    )
                } else {
                    (
                        self.check_expr(left, None),
                        self.check_expr(right, None),
                    )
                };
                self.arith_ty(&lt, &rt, e)
            }
        }
    }

    fn arith_expect(&self, t: &Ty) -> Ty {
        match t {
            Ty::Range { base, .. } => Ty::Int(*base),
            Ty::New { base, .. } => *base.clone(),
            other => other.clone(),
        }
    }

    fn arith_ty(&mut self, lt: &Ty, rt: &Ty, e: &Expr) -> Ty {
        let l = lt.deref();
        let r = rt.deref();
        match (l, r) {
            (Ty::Int(a), Ty::Int(b)) if a == b => Ty::Int(*a),
            (Ty::F32, Ty::F32) => Ty::F32,
            (Ty::F64, Ty::F64) => Ty::F64,
            (Ty::Range { name: n1, base: b1, .. }, Ty::Range { name: n2, base: b2, .. }) => {
                if n1 == n2 {
                    Ty::Int(*b1)
                } else if b1 == b2 {
                    Ty::Int(*b1)
                } else {
                    self.err("E0201", "range base types differ", &e.pos);
                    Ty::Int(*b1)
                }
            }
            (Ty::Range { base, .. }, Ty::Int(k)) | (Ty::Int(k), Ty::Range { base, .. })
                if base == k =>
            {
                Ty::Int(*base)
            }
            (Ty::New { name: n1, base: b1, .. }, Ty::New { name: n2, .. }) => {
                if n1 != n2 {
                    self.err("E0201", "new types do not mix", &e.pos);
                }
                *b1.clone()
            }
            (Ty::New { base, .. }, other) | (other, Ty::New { base, .. })
                if base.as_ref() == other =>
            {
                self.err("E0201", "new types do not mix", &e.pos);
                *base.clone()
            }
            _ => {
                self.err("E0201", "arithmetic type mismatch", &e.pos);
                lt.clone()
            }
        }
    }

    fn field_ty(&mut self, base: &Expr, name: &str, expected: Option<&Ty>, e: &Expr) -> Ty {
        // Type.from / Type.try_from / String.new / Vec.new / Type.wrapping?
        if let ExprKind::Name(parts) = &base.kind {
            if parts.len() == 1 {
                let tn = &parts[0];
                if name == "new" && (tn == "String" || tn == "Vec" || tn == "Secret") {
                    if tn == "Secret" {
                        self.unsupported("Secret", &e.pos);
                    }
                    return Ty::Unit; // filled in call
                }
                if name == "from" || name == "try_from" {
                    return Ty::Unit;
                }
                if let Some(info) = self.types.get(tn) {
                    if let TypeDefKind::Enum { variants } = &info.def {
                        if let Some(v) = variants.iter().find(|v| v.name == name) {
                            if v.fields.is_empty() {
                                return Ty::Enum { name: tn.clone() };
                            }
                        }
                    }
                }
            }
        }
        let bt = self.check_expr(base, None);
        let core = bt.deref().clone();
        match &core {
            Ty::Record { name: rn } => {
                if let Some(info) = self.types.get(rn) {
                    if let TypeDefKind::Record { fields, .. } = &info.def {
                        if let Some((_, t)) = fields.iter().find(|(n, _)| n == name) {
                            return t.clone();
                        }
                    }
                }
                self.err("E0101", "unknown field", &e.pos);
                Ty::Unit
            }
            _ => {
                let _ = expected;
                // method names resolved at call
                Ty::Unit
            }
        }
    }

    fn index_ty(&mut self, base: &Expr, index: &Index, e: &Expr) -> Ty {
        let bt = self.check_expr(base, None);
        match index {
            Index::Expr(ix) => {
                let it = self.check_expr(ix, None);
                if !it.is_intish() {
                    self.err("E0201", "index must be an integer or range type", &ix.pos);
                }
                match bt.deref() {
                    Ty::Array(inner, _) | Ty::Slice(inner) => *inner.clone(),
                    Ty::Vec(_) => {
                        self.err("E0201", "Vec is not indexed with []", &e.pos);
                        Ty::Unit
                    }
                    _ => {
                        self.err("E0201", "index needs an array or slice", &e.pos);
                        Ty::Unit
                    }
                }
            }
            Index::Range(a, b) => {
                let _ = self.check_expr(a, None);
                let _ = self.check_expr(b, None);
                match bt.deref() {
                    Ty::Array(inner, _) | Ty::Slice(inner) => Ty::Slice(inner.clone()),
                    _ => {
                        self.err("E0201", "slice needs an array or slice", &e.pos);
                        Ty::Unit
                    }
                }
            }
        }
    }

    fn call_ty(&mut self, callee: &Expr, args: &[Arg], expected: Option<&Ty>, e: &Expr) -> Ty {
        // constructors and builtins
        if let ExprKind::Name(parts) = &callee.kind {
            if parts.len() == 1 {
                match parts[0].as_str() {
                    "Some" => {
                        let inner_exp = expected.and_then(|t| match t {
                            Ty::Option(i) => Some(i.as_ref().clone()),
                            _ => None,
                        });
                        if args.len() != 1 {
                            self.err("E0201", "Some needs one argument", &e.pos);
                            return Ty::Option(Box::new(Ty::Unit));
                        }
                        let t = self.check_expr(&args[0].value, inner_exp.as_ref());
                        return Ty::Option(Box::new(t));
                    }
                    "Ok" => {
                        let (ok_e, err_e) = match expected {
                            Some(Ty::Result(o, er)) => (Some(o.as_ref().clone()), Some(er.as_ref().clone())),
                            _ => (None, None),
                        };
                        if err_e.is_none() {
                            self.err("E0201", "Ok needs an expected Result type", &e.pos);
                        }
                        if args.len() == 1 {
                            if matches!(&args[0].value.kind, ExprKind::Tuple(es) if es.is_empty())
                                && matches!(ok_e, Some(Ty::Unit) | None)
                            {
                                return Ty::Result(
                                    Box::new(Ty::Unit),
                                    Box::new(err_e.unwrap_or(Ty::Unit)),
                                );
                            }
                            let t = self.check_expr(&args[0].value, ok_e.as_ref());
                            return Ty::Result(
                                Box::new(t),
                                Box::new(err_e.unwrap_or(Ty::Unit)),
                            );
                        }
                        self.err("E0201", "Ok needs one argument", &e.pos);
                        return Ty::Result(Box::new(Ty::Unit), Box::new(Ty::Unit));
                    }
                    "Err" => {
                        let (ok_e, err_e) = match expected {
                            Some(Ty::Result(o, er)) => (Some(o.as_ref().clone()), Some(er.as_ref().clone())),
                            _ => (None, None),
                        };
                        if ok_e.is_none() {
                            self.err("E0201", "Err needs an expected Result type", &e.pos);
                        }
                        if args.len() == 1 {
                            let t = self.check_expr(&args[0].value, err_e.as_ref());
                            return Ty::Result(
                                Box::new(ok_e.unwrap_or(Ty::Unit)),
                                Box::new(t),
                            );
                        }
                        self.err("E0201", "Err needs one argument", &e.pos);
                        return Ty::Result(Box::new(Ty::Unit), Box::new(Ty::Unit));
                    }
                    "assert" => {
                        if args.len() != 1 {
                            self.err("E0201", "assert needs one argument", &e.pos);
                        } else {
                            let t = self.check_expr(&args[0].value, Some(&Ty::Bool));
                            if t != Ty::Bool {
                                self.err("E0201", "assert needs bool", &args[0].value.pos);
                            }
                        }
                        return Ty::Unit;
                    }
                    "wrapping_add" | "wrapping_sub" | "wrapping_mul" | "wrapping_div"
                    | "checked_add" | "checked_sub" | "checked_mul" | "checked_div" => {
                        return self.checked_wrap(parts[0].as_str(), args, e);
                    }
                    "old" => {
                        if !self.in_post {
                            self.err("E0101", "unknown name", &callee.pos);
                        }
                        if args.len() == 1 {
                            let t = self.check_expr(&args[0].value, None);
                            if !self.is_copy(&t) {
                                self.err("E0403", "old(x) where x is not Copy", &callee.pos);
                            }
                            return t;
                        }
                        self.err("E0201", "old needs one argument", &e.pos);
                        return Ty::Unit;
                    }
                    "channel" => {
                        self.unsupported("channels", &e.pos);
                        return Ty::Unit;
                    }
                    other => {
                        if let Some(info) = self.fns.get(other).cloned() {
                            return self.call_fn(&info, args, e, None);
                        }
                        if let Some(t) = self.variant_call(other, args, expected, e) {
                            return t;
                        }
                        self.err("E0101", "unknown name", &callee.pos);
                        for a in args {
                            let _ = self.check_expr(&a.value, None);
                        }
                        return Ty::Unit;
                    }
                }
            }
        }
        if let ExprKind::Field { base, name } = &callee.kind {
            if let ExprKind::Name(parts) = &base.kind {
                if parts.len() == 1 {
                    let tn = &parts[0];
                    if name == "new" && tn == "String" {
                        return Ty::String;
                    }
                    if name == "new" && tn == "Vec" {
                        if let Some(Ty::Vec(inner)) = expected {
                            return Ty::Vec(inner.clone());
                        }
                        // T12 infers let types. A later push in the same block can fix the element type.
                        return Ty::InferVec;
                    }
                    if name == "new" && tn == "Secret" {
                        self.unsupported("Secret", &e.pos);
                        return Ty::Unit;
                    }
                    if name == "from" || name == "try_from" {
                        return self.conv_call(tn, name, args, e);
                    }
                }
            }
            // method call
            let recv = self.check_expr(base, None);
            return self.method_call(&recv, name, args, expected, e, Some(base));
        }
        let ct = self.check_expr(callee, None);
        let _ = ct;
        self.err("E0201", "expression is not callable", &e.pos);
        Ty::Unit
    }

    fn variant_call(
        &mut self,
        name: &str,
        args: &[Arg],
        expected: Option<&Ty>,
        e: &Expr,
    ) -> Option<Ty> {
        let mut found: Option<(String, Vec<(String, Type)>)> = None;
        if let Some(Ty::Enum { name: en }) = expected.map(|t| t.deref()) {
            if let Some(info) = self.types.get(en) {
                if let TypeDefKind::Enum { variants } = &info.def {
                    if let Some(v) = variants.iter().find(|v| v.name == name) {
                        found = Some((en.clone(), v.fields.clone()));
                    }
                }
            }
        }
        if found.is_none() {
            for (n, info) in &self.types {
                if let TypeDefKind::Enum { variants } = &info.def {
                    if let Some(v) = variants.iter().find(|v| v.name == name) {
                        found = Some((n.clone(), v.fields.clone()));
                        break;
                    }
                }
            }
        }
        let (en, fields) = found?;
        if args.len() != fields.len() {
            self.err("E0201", "variant argument count mismatch", &e.pos);
        }
        for (a, (_, ty)) in args.iter().zip(fields.iter()) {
            let exp = self.resolve_type(ty);
            let vt = self.check_expr(&a.value, Some(&exp));
            if !self.assignable(&vt, &exp, &a.value) {
                self.err("E0201", "variant argument type mismatch", &a.value.pos);
            }
        }
        Some(Ty::Enum { name: en })
    }

    fn call_fn(&mut self, info: &FnInfo, args: &[Arg], e: &Expr, recv: Option<&Ty>) -> Ty {
        let mut params = info.params.clone();
        if info.has_self.is_some() {
            // self already bound
        }
        let _ = recv;
        if args.len() != params.len() {
            self.err("E0201", "wrong number of arguments", &e.pos);
        }
        for (a, (_, pty)) in args.iter().zip(params.iter()) {
            let vt = self.check_expr(&a.value, Some(pty));
            if !self.assignable(&vt, pty, &a.value) {
                if self.const_out_of_range(&a.value, pty) {
                    self.err("E0202", "constant outside its range", &a.value.pos);
                } else if !self.ref_compat(&vt, pty) {
                    self.err("E0201", "argument type mismatch", &a.value.pos);
                }
            }
        }
        for a in args.iter().skip(params.len()) {
            let _ = self.check_expr(&a.value, None);
        }
        let _ = &mut params;
        info.ret.clone()
    }

    fn fix_infer_vec(&mut self, name: Option<String>, inner: Ty) {
        let Some(name) = name else {
            return;
        };
        for scope in self.locals.iter_mut().rev() {
            if let Some(t) = scope.get_mut(&name) {
                if matches!(t, Ty::InferVec) {
                    *t = Ty::Vec(Box::new(inner));
                }
                return;
            }
        }
    }

    fn method_call(
        &mut self,
        recv: &Ty,
        name: &str,
        args: &[Arg],
        expected: Option<&Ty>,
        e: &Expr,
        recv_expr: Option<&Expr>,
    ) -> Ty {
        let core = recv.deref().clone();
        match (core.clone(), name) {
            (Ty::Result(_, _), "is_ok") | (Ty::Result(_, _), "is_err") => {
                return Ty::Bool;
            }
            (Ty::Array(_, _) | Ty::Slice(_) | Ty::Vec(_) | Ty::String, "len") => {
                return Ty::Int(IntK::Usize);
            }
            (Ty::InferVec, "push") => {
                if args.len() == 1 {
                    let vt = self.check_expr(&args[0].value, None);
                    self.fix_infer_vec(recv_expr.and_then(name_of), vt);
                }
                return Ty::Unit;
            }
            (Ty::Vec(inner), "push") => {
                if args.len() == 1 {
                    let vt = self.check_expr(&args[0].value, Some(&inner));
                    if !self.assignable(&vt, &inner, &args[0].value) {
                        self.err("E0201", "push type mismatch", &args[0].value.pos);
                    }
                }
                return Ty::Unit;
            }
            (Ty::Vec(inner), "pop") => {
                return Ty::Option(inner);
            }
            (Ty::Vec(inner), "get") => {
                if args.len() == 1 {
                    let it = self.check_expr(&args[0].value, None);
                    if !it.is_intish() {
                        self.err("E0201", "index must be an integer or range type", &args[0].value.pos);
                    }
                }
                return Ty::Option(Box::new(Ty::Ref {
                    mutable: false,
                    inner,
                }));
            }
            (Ty::Vec(_) | Ty::String, "clear") => return Ty::Unit,
            (Ty::String, "push_str") => {
                if args.len() == 1 {
                    let t = self.check_expr(&args[0].value, Some(&Ty::Str));
                    if t != Ty::Str {
                        self.err("E0201", "push_str needs str", &args[0].value.pos);
                    }
                }
                return Ty::Unit;
            }
            (Ty::String, "as_str") => {
                return Ty::Ref {
                    mutable: false,
                    inner: Box::new(Ty::Str),
                };
            }
            _ => {}
        }
        let tname = type_name(&core);
        if let Some(info) = self.impl_methods.get(&(tname.clone(), name.to_string())).cloned() {
            return self.call_fn(&info, args, e, Some(recv));
        }
        if let Some(traits) = self.type_traits.get(&tname).cloned() {
            for tr in traits {
                if let Some(info) = self.trait_methods.get(&(tr, name.to_string())).cloned() {
                    return self.call_fn(&info, args, e, Some(recv));
                }
            }
        }
        let _ = expected;
        self.err("E0101", "unknown name", &e.pos);
        for a in args {
            let _ = self.check_expr(&a.value, None);
        }
        Ty::Unit
    }

    fn conv_call(&mut self, tn: &str, name: &str, args: &[Arg], e: &Expr) -> Ty {
        let dest = self.resolve_name_type(tn, &[], &e.pos);
        if args.len() != 1 {
            self.err("E0201", "conversion needs one argument", &e.pos);
            return dest;
        }
        let src = self.check_expr(&args[0].value, None);
        if name == "from" {
            if !self.lossless(&src, &dest) {
                self.err("E0201", "conversion can lose information", &e.pos);
            }
            dest
        } else {
            Ty::Result(Box::new(dest), Box::new(Ty::RangeError))
        }
    }

    fn lossless(&self, src: &Ty, dest: &Ty) -> bool {
        match (src.deref(), dest) {
            (Ty::Int(a), Ty::Int(b)) => {
                if a == b {
                    true
                } else if a.signed() == b.signed() {
                    a.bits() < b.bits()
                } else if !a.signed() && b.signed() {
                    a.bits() < b.bits()
                } else {
                    false
                }
            }
            (Ty::Range { base, .. }, Ty::Int(k)) => base == k || {
                IntK::parse(k.name()).is_some() && range_fits_in(*base, *k)
            },
            (Ty::Range { lo, hi, .. }, Ty::Range { lo: dlo, hi: dhi, .. }) => lo >= dlo && hi <= dhi,
            (Ty::Int(k), Ty::Range { lo, hi, base, .. }) => {
                k == base && *lo <= k.min_val() && *hi >= k.max_val()
            }
            (a, b) if a == b => true,
            _ => false,
        }
    }

    fn checked_wrap(&mut self, name: &str, args: &[Arg], e: &Expr) -> Ty {
        if args.len() != 2 {
            self.err("E0201", "wrong number of arguments", &e.pos);
            return Ty::Unit;
        }
        let a = self.check_expr(&args[0].value, None);
        let b = self.check_expr(&args[1].value, Some(&a));
        if !matches!(a.deref(), Ty::Int(_)) || a.deref() != b.deref() {
            self.err("E0201", "wrapping/checked needs two integers of the same type", &e.pos);
        }
        if name.starts_with("checked") {
            Ty::Option(Box::new(a.deref().clone()))
        } else {
            a.deref().clone()
        }
    }

    fn try_ty(&mut self, inner: &Expr, e: &Expr) -> Ty {
        // The inner value of `?` is a Result or Option of the function return kind (G12).
        let expected = match &self.ret {
            Ty::Result(_, _) | Ty::Option(_) => Some(self.ret.clone()),
            _ => None,
        };
        let t = self.check_expr(inner, expected.as_ref());
        match (t, self.ret.clone()) {
            (Ty::Result(ok, err), Ty::Result(_, rerr)) if err == rerr => *ok,
            (Ty::Option(inner), Ty::Option(_)) => *inner,
            _ => {
                self.err("E0201", "? is not allowed here", &e.pos);
                Ty::Unit
            }
        }
    }

    fn lookup(&self, name: &str) -> Option<Ty> {
        for scope in self.locals.iter().rev() {
            if let Some(t) = scope.get(name) {
                return Some(t.clone());
            }
        }
        None
    }

    fn resolve_type(&mut self, ty: &Type) -> Ty {
        match &ty.kind {
            TypeKind::Bool => Ty::Bool,
            TypeKind::Ref { mutable, inner } => Ty::Ref {
                mutable: *mutable,
                inner: Box::new(self.resolve_type(inner)),
            },
            TypeKind::Tuple(ts) => {
                if ts.is_empty() {
                    Ty::Unit
                } else {
                    Ty::Tuple(ts.iter().map(|t| self.resolve_type(t)).collect())
                }
            }
            TypeKind::Array { inner, len } => {
                let inner = self.resolve_type(inner);
                if let Some(len) = len {
                    match self.const_int(len) {
                        Some(n) if n >= 0 => Ty::Array(Box::new(inner), n as u64),
                        _ => {
                            self.err("E0201", "array length must be a constant", &len.pos);
                            Ty::Array(Box::new(inner), 0)
                        }
                    }
                } else {
                    Ty::Slice(Box::new(inner))
                }
            }
            TypeKind::Name { parts, args } => {
                let name = parts.last().cloned().unwrap_or_default();
                if name == "Secret" {
                    self.unsupported("Secret", &ty.pos);
                }
                if name == "Sender" || name == "Receiver" {
                    self.unsupported("channels", &ty.pos);
                }
                if name == "Map" || name == "HashMap" {
                    self.err("E0101", "unknown name", &ty.pos);
                    return Ty::Unit;
                }
                self.resolve_name_type(&name, args, &ty.pos)
            }
        }
    }

    fn resolve_name_type(&mut self, name: &str, args: &[Type], pos: &Pos) -> Ty {
        if let Some(k) = IntK::parse(name) {
            return Ty::Int(k);
        }
        match name {
            "f32" => return Ty::F32,
            "f64" => return Ty::F64,
            "bool" => return Ty::Bool,
            "str" => return Ty::Str,
            "String" => return Ty::String,
            "Duration" => return Ty::Duration,
            "Instant" => return Ty::Instant,
            "Range_Error" => return Ty::RangeError,
            "Channel_Error" => return Ty::ChannelError,
            "Option" => {
                if args.len() != 1 {
                    self.err("E0201", "Option needs one type argument", pos);
                    return Ty::Option(Box::new(Ty::Unit));
                }
                return Ty::Option(Box::new(self.resolve_type(&args[0])));
            }
            "Result" => {
                if args.len() != 2 {
                    self.err("E0201", "Result needs two type arguments", pos);
                    return Ty::Result(Box::new(Ty::Unit), Box::new(Ty::Unit));
                }
                return Ty::Result(
                    Box::new(self.resolve_type(&args[0])),
                    Box::new(self.resolve_type(&args[1])),
                );
            }
            "Vec" => {
                if args.len() != 1 {
                    self.err("E0201", "Vec needs one type argument", pos);
                    return Ty::Vec(Box::new(Ty::Unit));
                }
                return Ty::Vec(Box::new(self.resolve_type(&args[0])));
            }
            _ => {}
        }
        if let Some(info) = self.types.get(name).cloned() {
            return match info.def {
                TypeDefKind::Range { lo, hi, base } => Ty::Range {
                    name: name.to_string(),
                    lo,
                    hi,
                    base,
                },
                TypeDefKind::New { base, lo, hi } => Ty::New {
                    name: name.to_string(),
                    base: Box::new(base),
                    lo,
                    hi,
                },
                TypeDefKind::Enum { .. } => Ty::Enum {
                    name: name.to_string(),
                },
                TypeDefKind::Record { .. } => Ty::Record {
                    name: name.to_string(),
                },
                TypeDefKind::Private => {
                    self.err("E0101", "unknown name", pos);
                    Ty::Unit
                }
            };
        }
        self.err("E0101", "unknown name", pos);
        Ty::Unit
    }

    fn assignable(&self, from: &Ty, to: &Ty, expr: &Expr) -> bool {
        if from == to {
            return true;
        }
        if self.ref_compat(from, to) {
            return true;
        }
        if is_int_literal(expr) || is_neg_literal(expr) {
            if let Some(v) = literal_signed(expr) {
                return self.literal_fits(v, to);
            }
        }
        match (from, to) {
            (Ty::Int(a), Ty::Range { base, lo, hi, .. }) if a == base => {
                if let Some(v) = literal_signed(expr) {
                    v >= *lo && v <= *hi
                } else {
                    true
                }
            }
            (Ty::Range { name: a, .. }, Ty::Range { name: b, .. }) => a == b,
            _ => false,
        }
    }

    fn ref_compat(&self, from: &Ty, to: &Ty) -> bool {
        match (from, to) {
            (
                Ty::Ref {
                    mutable: true,
                    inner: a,
                },
                Ty::Ref {
                    mutable: false,
                    inner: b,
                },
            ) => a == b,
            (Ty::Ref { inner: a, .. }, b) if a.as_ref() == b => true,
            _ => false,
        }
    }

    fn const_out_of_range(&self, expr: &Expr, ty: &Ty) -> bool {
        if let Some(v) = literal_signed(expr) {
            matches!(ty, Ty::Range { .. } | Ty::New { .. } | Ty::Int(_))
                && !self.literal_fits(v, ty)
        } else {
            false
        }
    }

    fn comparable(&self, a: &Ty, b: &Ty) -> bool {
        let a = a.deref();
        let b = b.deref();
        if a == b {
            return self.can_eq(a);
        }
        match (a, b) {
            (Ty::Range { base: x, .. }, Ty::Range { base: y, .. }) => x == y,
            (Ty::Range { base, .. }, Ty::Int(k)) | (Ty::Int(k), Ty::Range { base, .. }) => base == k,
            _ => false,
        }
    }

    fn can_eq(&self, t: &Ty) -> bool {
        match t {
            Ty::Int(_)
            | Ty::F32
            | Ty::F64
            | Ty::Bool
            | Ty::Range { .. }
            | Ty::New { .. }
            | Ty::Duration
            | Ty::Instant
            | Ty::Str
            | Ty::String
            | Ty::Unit => true,
            Ty::Record { name } | Ty::Enum { name } => {
                if let Some(info) = self.types.get(name) {
                    match &info.def {
                        TypeDefKind::Record { fields, .. } => {
                            fields.iter().all(|(_, ft)| self.can_eq(ft))
                        }
                        TypeDefKind::Enum { variants } => variants.iter().all(|v| {
                            v.fields.iter().all(|(_, ft)| {
                                // types not resolved here; allow enum compare if no String issues later
                                let _ = ft;
                                true
                            })
                        }),
                        _ => false,
                    }
                } else {
                    false
                }
            }
            Ty::Option(i) => self.can_eq(i),
            Ty::Result(a, b) => self.can_eq(a) && self.can_eq(b),
            Ty::Tuple(ts) => ts.iter().all(|t| self.can_eq(t)),
            Ty::Array(i, _) | Ty::Slice(i) => self.can_eq(i),
            Ty::Ref { inner, .. } => self.can_eq(inner),
            _ => false,
        }
    }

    fn is_copy(&self, t: &Ty) -> bool {
        match t {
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
            Ty::Tuple(ts) => ts.iter().all(|x| self.is_copy(x)),
            Ty::Array(i, _) => self.is_copy(i),
            Ty::Record { name } | Ty::Enum { name } => {
                if !self.copy_types.contains(name) {
                    return false;
                }
                if let Some(info) = self.types.get(name) {
                    match &info.def {
                        TypeDefKind::Record { fields, .. } => {
                            fields.iter().all(|(_, ft)| self.is_copy(ft))
                        }
                        TypeDefKind::Enum { .. } => true,
                        _ => false,
                    }
                } else {
                    false
                }
            }
            Ty::Option(i) => self.copy_types.contains("Option") && self.is_copy(i) || self.is_copy(i),
            _ => false,
        }
    }

    fn base_ty(&self, t: &Ty) -> Ty {
        match t.deref() {
            Ty::Range { base, .. } => Ty::Int(*base),
            Ty::New { base, .. } => *base.clone(),
            other => other.clone(),
        }
    }

    fn const_int(&mut self, e: &Expr) -> Option<i128> {
        match &e.kind {
            ExprKind::Literal(Literal::Int(s)) => parse_int_value(s),
            ExprKind::Unary {
                op: UnaryOp::Neg,
                expr,
            } => self.const_int(expr).map(|v| -v),
            ExprKind::Name(parts) if parts.len() == 1 => {
                self.consts.get(&parts[0]).and_then(|c| c.value)
            }
            _ => None,
        }
    }
}

fn spec_has_fn_dup(_c: &Checker, _name: &str, _pos: &Pos) -> bool {
    false
}

fn type_name(t: &Ty) -> String {
    match t {
        Ty::Record { name } | Ty::Enum { name } | Ty::Range { name, .. } | Ty::New { name, .. } => {
            name.clone()
        }
        Ty::Int(k) => k.name().to_string(),
        Ty::Bool => "bool".into(),
        Ty::String => "String".into(),
        other => format!("{other:?}"),
    }
}

fn range_base(lo: i128, hi: i128) -> IntK {
    if lo >= IntK::I32.min_val() && hi <= IntK::I32.max_val() {
        IntK::I32
    } else if lo >= IntK::I64.min_val() && hi <= IntK::I64.max_val() {
        IntK::I64
    } else {
        IntK::I128
    }
}

fn range_fits_in(base: IntK, dest: IntK) -> bool {
    dest.signed() == base.signed() && dest.bits() >= base.bits()
        || (!base.signed() && dest.signed() && dest.bits() > base.bits())
}

fn parse_int_lit(s: &str) -> Option<u128> {
    parse_int_value(s).and_then(|v| if v >= 0 { Some(v as u128) } else { None })
}

fn parse_int_value(s: &str) -> Option<i128> {
    let t: String = s.chars().filter(|c| *c != '_').collect();
    if let Some(h) = t.strip_prefix("0x") {
        u128::from_str_radix(h, 16).ok().map(|v| v as i128)
    } else if let Some(b) = t.strip_prefix("0b") {
        u128::from_str_radix(b, 2).ok().map(|v| v as i128)
    } else {
        t.parse::<i128>().ok().or_else(|| t.parse::<u128>().ok().map(|v| v as i128))
    }
}

fn is_pow2_or_10(v: i128) -> bool {
    if v <= 0 {
        return false;
    }
    if v & (v - 1) == 0 {
        return true;
    }
    let mut n = v;
    while n % 10 == 0 {
        n /= 10;
    }
    n == 1
}

fn decimal_pow2_or_10(s: &str) -> bool {
    // 0.5 = 1/2, 0.25, 0.1, 0.01, ...
    let Some((a, b)) = s.split_once('.') else {
        return false;
    };
    if a != "0" && a != "1" && !(a == "0") {
        // allow 1.0? not a typical delta
    }
    if b.chars().all(|c| c == '0') {
        return is_pow2_or_10(a.parse().unwrap_or(0));
    }
    if a != "0" {
        return false;
    }
    // 0. followed by 5 and zeros => 1/2; 25 and zeros => 1/4; 125 => 1/8; 1 and zeros => 1/10
    let frac = b.trim_end_matches('0');
    matches!(frac, "5" | "25" | "125" | "0625" | "1")
}

fn is_int_literal(e: &Expr) -> bool {
    matches!(e.kind, ExprKind::Literal(Literal::Int(_)))
}

fn is_neg_literal(e: &Expr) -> bool {
    matches!(
        &e.kind,
        ExprKind::Unary {
            op: UnaryOp::Neg,
            expr
        } if is_int_literal(expr)
    )
}

fn literal_signed(e: &Expr) -> Option<i128> {
    match &e.kind {
        ExprKind::Literal(Literal::Int(s)) => parse_int_value(s),
        ExprKind::Unary {
            op: UnaryOp::Neg,
            expr,
        } => {
            if let ExprKind::Literal(Literal::Int(s)) = &expr.kind {
                parse_int_value(s).map(|v| -v)
            } else {
                None
            }
        }
        _ => None,
    }
}

fn is_bit_op(op: BinOp) -> bool {
    matches!(op, BinOp::BitOr | BinOp::BitXor | BinOp::BitAnd)
}

fn name_of(e: &Expr) -> Option<String> {
    match &e.kind {
        ExprKind::Name(parts) if parts.len() == 1 => Some(parts[0].clone()),
        _ => None,
    }
}

fn fn_has_mut(info: &FnInfo) -> bool {
    if info.has_self == Some(true) {
        return true;
    }
    info.params.iter().any(|(_, t)| matches!(t, Ty::Ref { mutable: true, .. }))
}

fn contracts_match(a: &[Contract], b: &[Contract]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    a.iter().zip(b.iter()).all(|(x, y)| {
        std::mem::discriminant(&x.kind) == std::mem::discriminant(&y.kind) && expr_same(&x.expr, &y.expr)
    })
}

fn expr_same(a: &Expr, b: &Expr) -> bool {
    if a.paren != b.paren {
        return false;
    }
    match (&a.kind, &b.kind) {
        (ExprKind::Literal(x), ExprKind::Literal(y)) => x == y,
        (ExprKind::SelfKw, ExprKind::SelfKw) => true,
        (ExprKind::Name(x), ExprKind::Name(y)) => x == y,
        (
            ExprKind::Record { name: n1, fields: f1 },
            ExprKind::Record { name: n2, fields: f2 },
        ) => {
            n1 == n2
                && f1.len() == f2.len()
                && f1.iter().zip(f2.iter()).all(|((a, x), (b, y))| a == b && expr_same(x, y))
        }
        (ExprKind::Tuple(x), ExprKind::Tuple(y)) | (ExprKind::Array(x), ExprKind::Array(y)) => {
            x.len() == y.len() && x.iter().zip(y.iter()).all(|(p, q)| expr_same(p, q))
        }
        (
            ExprKind::Unary { op: o1, expr: e1 },
            ExprKind::Unary { op: o2, expr: e2 },
        ) => o1 == o2 && expr_same(e1, e2),
        (
            ExprKind::Binary {
                op: o1,
                left: l1,
                right: r1,
            },
            ExprKind::Binary {
                op: o2,
                left: l2,
                right: r2,
            },
        ) => o1 == o2 && expr_same(l1, l2) && expr_same(r1, r2),
        (
            ExprKind::Field { base: b1, name: n1 },
            ExprKind::Field { base: b2, name: n2 },
        )
        | (
            ExprKind::TupleField { base: b1, index: n1 },
            ExprKind::TupleField { base: b2, index: n2 },
        ) => n1 == n2 && expr_same(b1, b2),
        (
            ExprKind::Index { base: b1, index: i1 },
            ExprKind::Index { base: b2, index: i2 },
        ) => {
            expr_same(b1, b2)
                && match (i1, i2) {
                    (Index::Expr(x), Index::Expr(y)) => expr_same(x, y),
                    (Index::Range(a, b), Index::Range(c, d)) => expr_same(a, c) && expr_same(b, d),
                    _ => false,
                }
        }
        (
            ExprKind::Call { callee: c1, args: a1 },
            ExprKind::Call { callee: c2, args: a2 },
        ) => {
            expr_same(c1, c2)
                && a1.len() == a2.len()
                && a1.iter().zip(a2.iter()).all(|(x, y)| x.name == y.name && expr_same(&x.value, &y.value))
        }
        (ExprKind::Try(x), ExprKind::Try(y)) => expr_same(x, y),
        (
            ExprKind::Range { start: s1, end: e1 },
            ExprKind::Range { start: s2, end: e2 },
        ) => {
            expr_same(s1, s2)
                && match (e1, e2) {
                    (None, None) => true,
                    (Some(x), Some(y)) => expr_same(x, y),
                    _ => false,
                }
        }
        _ => false,
    }
}

fn is_mixed_bit(e: &Expr, op: BinOp) -> bool {
    if e.paren {
        return false;
    }
    match &e.kind {
        ExprKind::Binary { op: inner, .. } if is_bit_op(*inner) && *inner != op => true,
        _ => false,
    }
}
