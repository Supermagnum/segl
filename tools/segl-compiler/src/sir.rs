//! SIR, the Segl intermediate representation (section 14.2).

use std::fmt::Write;

pub use crate::ast::Pos;

#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub enum IntK {
    I8,
    I16,
    I32,
    I64,
    U8,
    U16,
    U32,
    U64,
    Usize,
    I128,
    /// Stored in an `i128` with the top bit flipped, so that the order holds.
    U128,
    /// `Duration` in nanoseconds, stored as a `u64`.
    Dur,
    /// `Instant` in nanoseconds, stored as a `u64`.
    Inst,
}

const TOP: u128 = 1 << 127;

impl IntK {
    pub const ALL: [IntK; 11] = [
        IntK::I8,
        IntK::I16,
        IntK::I32,
        IntK::I64,
        IntK::U8,
        IntK::U16,
        IntK::U32,
        IntK::U64,
        IntK::Usize,
        IntK::I128,
        IntK::U128,
    ];
    pub fn name(self) -> &'static str {
        [
            "i8", "i16", "i32", "i64", "u8", "u16", "u32", "u64", "usize", "i128", "u128",
            "Duration", "Instant",
        ][self as usize]
    }
    pub fn parse(s: &str) -> Option<IntK> {
        IntK::ALL.into_iter().find(|k| k.name() == s)
    }
    pub fn time(self) -> bool {
        matches!(self, IntK::Dur | IntK::Inst)
    }
    pub fn signed(self) -> bool {
        (self as usize) < 4 || self == IntK::I128
    }
    pub fn bits(self) -> u32 {
        [8, 16, 32, 64, 8, 16, 32, 64, 64, 128, 128, 64, 64][self as usize]
    }
    pub fn wide(self) -> bool {
        self.bits() == 128
    }
    pub fn min(self) -> i128 {
        if self.wide() {
            i128::MIN
        } else if self.signed() {
            -(1i128 << (self.bits() - 1))
        } else {
            0
        }
    }
    pub fn max(self) -> i128 {
        if self.wide() {
            i128::MAX
        } else if self.signed() {
            (1i128 << (self.bits() - 1)) - 1
        } else {
            (1i128 << self.bits()) - 1
        }
    }
    pub fn fits(self, v: i128) -> bool {
        v >= self.min() && v <= self.max()
    }
    pub fn wrap(self, v: i128) -> i128 {
        if self.wide() {
            return v;
        }
        let m = 1i128 << self.bits();
        let x = v.rem_euclid(m);
        if x > self.max() {
            x - m
        } else {
            x
        }
    }
    /// The stored form of a non-negative or signed value that fits.
    pub fn enc(self, v: i128) -> i128 {
        if self == IntK::U128 {
            ((v as u128) ^ TOP) as i128
        } else {
            v
        }
    }
    /// The machine bits of a stored value.
    pub fn raw(self, v: i128) -> u128 {
        self.enc(v) as u128
    }
    pub fn unraw(self, v: u128) -> i128 {
        self.enc(v as i128)
    }
    /// The value as a sign and a magnitude.
    pub fn parts(self, v: i128) -> (bool, u128) {
        if self.signed() {
            (v < 0, v.unsigned_abs())
        } else {
            (false, self.raw(v))
        }
    }
    pub fn make(self, neg: bool, mag: u128) -> Option<i128> {
        if self == IntK::U128 {
            return (!neg || mag == 0).then(|| self.unraw(mag));
        }
        let v = if neg {
            0i128.checked_sub_unsigned(mag)?
        } else {
            i128::try_from(mag).ok()?
        };
        self.fits(v).then_some(v)
    }
    pub fn text(self, v: i128) -> String {
        let (n, m) = self.parts(v);
        format!("{}{m}", if n { "-" } else { "" })
    }
    /// Order-preserving key across all integer types.
    pub fn key(self, v: i128) -> (i8, u128) {
        let (n, m) = self.parts(v);
        if n {
            (-1, u128::MAX - m)
        } else {
            (0, m)
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub enum FloatK {
    F32,
    F64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum FloatOp {
    Add,
    Sub,
    Mul,
    Div,
    /// Uses only the first operand.
    Neg,
    /// The bit pattern as an `i64`. Only tests use it.
    Bits,
}

impl FloatK {
    pub fn name(self) -> &'static str {
        match self {
            FloatK::F32 => "f32",
            FloatK::F64 => "f64",
        }
    }
    pub fn parse(s: &str) -> Option<FloatK> {
        [FloatK::F32, FloatK::F64]
            .into_iter()
            .find(|k| k.name() == s)
    }
    /// The one NaN pattern (`T30`).
    pub fn nan(self) -> u64 {
        match self {
            FloatK::F32 => 0x7fc0_0000,
            FloatK::F64 => 0x7ff8_0000_0000_0000,
        }
    }
    pub fn sign(self) -> u64 {
        match self {
            FloatK::F32 => 1 << 31,
            FloatK::F64 => 1 << 63,
        }
    }
    pub fn get(self, bits: u64) -> f64 {
        match self {
            FloatK::F32 => f32::from_bits(bits as u32) as f64,
            FloatK::F64 => f64::from_bits(bits),
        }
    }
    /// Rounds to this type.
    pub fn put(self, v: f64) -> u64 {
        if v.is_nan() {
            return self.nan();
        }
        match self {
            FloatK::F32 => (v as f32).to_bits() as u64,
            FloatK::F64 => v.to_bits(),
        }
    }
    pub fn from_int(self, v: i128) -> u64 {
        match self {
            FloatK::F32 => (v as f32).to_bits() as u64,
            FloatK::F64 => (v as f64).to_bits(),
        }
    }
    /// Largest `n` such that every integer in `-n ..= n` is exact.
    pub fn exact(self) -> i128 {
        match self {
            FloatK::F32 => 1 << 24,
            FloatK::F64 => 1 << 53,
        }
    }
    pub fn arith(self, op: FloatOp, a: u64, b: u64) -> u64 {
        match (self, op) {
            (_, FloatOp::Bits) => a,
            (_, FloatOp::Neg) if self.get(a).is_nan() => self.nan(),
            (_, FloatOp::Neg) => a ^ self.sign(),
            (FloatK::F32, _) => {
                let (x, y) = (f32::from_bits(a as u32), f32::from_bits(b as u32));
                self.put(match op {
                    FloatOp::Add => x + y,
                    FloatOp::Sub => x - y,
                    FloatOp::Mul => x * y,
                    _ => x / y,
                } as f64)
            }
            (FloatK::F64, _) => {
                let (x, y) = (self.get(a), self.get(b));
                self.put(match op {
                    FloatOp::Add => x + y,
                    FloatOp::Sub => x - y,
                    FloatOp::Mul => x * y,
                    _ => x / y,
                })
            }
        }
    }
}

/// The integer that equals `v`, when it lies in `lo ..= hi`.
pub fn float_to_int(v: f64, lo: i128, hi: i128) -> Option<i128> {
    if v.is_nan() || v.fract() != 0.0 || v.abs() >= 1e38 {
        return None;
    }
    let i = v as i128;
    (i >= lo && i <= hi).then_some(i)
}

#[derive(Clone, Debug, Eq, PartialEq, Hash)]
pub enum Ty {
    Unit,
    Bool,
    Int(IntK),
    Float(FloatK),
    /// Index into `Program::defs`.
    Def(usize),
    Tuple(Vec<Ty>),
    Array(Box<Ty>, u64),
    /// Shared slice `&[T]`.
    Slice(Box<Ty>),
    /// `&mut [T]`.
    SliceMut(Box<Ty>),
    Option(Box<Ty>),
    Result(Box<Ty>, Box<Ty>),
    Ref(bool, Box<Ty>),
    Vec(Box<Ty>),
    Str,
    String,
    RangeError,
    /// Only used while inferring the element type of `Vec.new()`.
    Unknown,
}

impl Ty {
    pub fn has_ref(&self) -> bool {
        match self {
            Ty::Ref(..) | Ty::Slice(_) | Ty::SliceMut(_) => true,
            _ => self.parts().iter().any(|t| t.has_ref()),
        }
    }
    pub fn has_mut_ref(&self) -> bool {
        match self {
            Ty::Ref(m, _) => *m,
            Ty::SliceMut(_) => true,
            _ => self.parts().iter().any(|t| t.has_mut_ref()),
        }
    }
    /// True when the value may borrow from something, `str` included.
    pub fn tracks(&self) -> bool {
        match self {
            Ty::Ref(..) | Ty::Slice(_) | Ty::SliceMut(_) | Ty::Str => true,
            _ => self.parts().iter().any(|t| t.tracks()),
        }
    }
    pub fn parts(&self) -> Vec<&Ty> {
        match self {
            Ty::Tuple(ts) => ts.iter().collect(),
            Ty::Array(t, _) | Ty::Option(t) => vec![t],
            Ty::Result(a, b) => vec![a, b],
            _ => vec![],
        }
    }
    pub fn has_unknown(&self) -> bool {
        match self {
            Ty::Unknown => true,
            Ty::Vec(t) | Ty::Ref(_, t) | Ty::Slice(t) | Ty::SliceMut(t) => t.has_unknown(),
            _ => self.parts().iter().any(|t| t.has_unknown()),
        }
    }
    pub fn is_slice(&self) -> bool {
        matches!(self, Ty::Slice(_) | Ty::SliceMut(_))
    }
    pub fn reference(m: bool, t: Ty) -> Ty {
        match t {
            Ty::Slice(i) | Ty::SliceMut(i) => {
                if m {
                    Ty::SliceMut(i)
                } else {
                    Ty::Slice(i)
                }
            }
            t => Ty::Ref(m, Box::new(t)),
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum DefKind {
    Range {
        base: IntK,
        lo: i128,
        hi: i128,
    },
    New {
        base: IntK,
        lo: i128,
        hi: i128,
    },
    Record {
        fields: Vec<(String, Ty)>,
        invariant: Option<usize>,
    },
    Enum {
        variants: Vec<(String, Vec<Ty>)>,
    },
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Def {
    pub name: String,
    pub kind: DefKind,
    pub copy: bool,
    pub pos: Pos,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Kind {
    Program,
    Service,
    Library,
    /// A single test file without `segl.toml` (`W8`).
    TestFile,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Program {
    pub name: String,
    pub version: String,
    /// File name used in fault reports.
    pub file: String,
    /// Path used in compile errors.
    pub path: String,
    pub kind: Kind,
    pub defs: Vec<Def>,
    pub functions: Vec<Function>,
    pub main: Option<usize>,
    pub shared: Shared,
}

/// What the tasks of a program share.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct Shared {
    pub objects: Vec<Object>,
    pub tasks: Vec<Task>,
    pub channels: Vec<Channel>,
    /// The `requires` clauses of the container (`A8`, `A9`).
    pub permissions: Vec<Grant>,
    /// Empty when the program has no libraries.
    pub border: Border,
}

/// Which container each function and type comes from (`J63`).
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct Border {
    /// The container being built comes first.
    pub units: Vec<Unit>,
    pub fns: Vec<Origin>,
    pub defs: Vec<DefOrigin>,
}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct Unit {
    pub name: String,
    pub version: String,
    pub file: String,
    /// Paths of the specification and body files, for compile errors.
    pub spec_path: String,
    pub body_path: String,
    /// SHA3-512 of the manifest and the key identifier, for the build record.
    pub hash: String,
    pub signer: String,
    pub uses: Vec<usize>,
    pub permissions: Vec<Grant>,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct Origin {
    pub unit: usize,
    pub public: bool,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct DefOrigin {
    pub unit: usize,
    /// The content is closed outside `unit`.
    pub closed: bool,
}

/// Bits of `Pos::line` above this name the container and file of a library.
pub const LINE_BITS: u32 = 22;

/// The container a position belongs to.
pub fn unit_of(p: Pos) -> usize {
    (p.line >> (LINE_BITS + 1)) as usize
}

pub fn line_of(p: Pos) -> u32 {
    p.line & ((1 << LINE_BITS) - 1)
}

pub fn unit_pos(p: Pos, unit: usize, spec: bool) -> Pos {
    if unit == 0 {
        return p;
    }
    Pos {
        line: p.line | ((unit as u32) << (LINE_BITS + 1)) | ((spec as u32) << LINE_BITS),
        column: p.column,
    }
}

impl Program {
    /// Path and line of a position for a compile error.
    pub fn place_of(&self, p: Pos) -> (String, u32) {
        match self.shared.border.units.get(unit_of(p)) {
            Some(u) if unit_of(p) > 0 => {
                let spec = p.line & (1 << LINE_BITS) != 0;
                (
                    if spec {
                        u.spec_path.clone()
                    } else {
                        u.body_path.clone()
                    },
                    line_of(p),
                )
            }
            _ => (self.path.clone(), line_of(p)),
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub struct Grant {
    pub id: String,
    pub area: Option<String>,
}

pub const MAX_AREAS: usize = 16;

/// `A9`.
pub fn area_ok(n: &str) -> bool {
    n.len() <= 64
        && n.starts_with(|c: char| c.is_ascii_lowercase())
        && n.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
}

/// Whether a list of permissions follows `A8` to `A10`.
pub fn permissions_ok(ps: &[Grant]) -> bool {
    let mut areas: Vec<&str> = ps.iter().filter_map(|p| p.area.as_deref()).collect();
    areas.sort();
    areas.dedup();
    areas.len() <= MAX_AREAS
        && ps.iter().enumerate().all(|(i, p)| {
            !ps[..i].contains(p)
                && match (p.id.as_str(), &p.area) {
                    ("console.write" | "console.read", None) => true,
                    ("crypto.use", None) => CRYPTO,
                    ("storage.read" | "storage.write", Some(a)) => area_ok(a),
                    _ => false,
                }
        })
}

/// Variants of `Io_Error`. The status of `J43` is the index plus one.
pub const IO_ERRORS: [&str; 13] = [
    "Denied",
    "Timeout",
    "Too_Large",
    "Invalid_Text",
    "Invalid_Name",
    "Not_Found",
    "Exists",
    "Not_A_File",
    "No_Space",
    "Limit",
    "End_Of_Input",
    "Unavailable",
    "Failed",
];

/// A call of `Console` or `Storage`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum IoOp {
    Write,
    ReadLine,
    Read,
    Create,
    Replace,
    TestInput,
    TestOutput,
    TestFile,
    ReadSecret,
    ReadBytes,
    CreateBytes,
    ReplaceBytes,
    Crypto(Crypt),
}

/// Whether this build knows `Crypto` (`T52`).
pub const CRYPTO: bool = cfg!(feature = "test-signing");

/// Variants of `Crypto_Error`. The status of `J76` is the index plus one.
pub const CRYPTO_ERRORS: [&str; 6] = [
    "Refused",
    "Invalid_Input",
    "Too_Large",
    "Limit",
    "Unavailable",
    "Failed",
];

/// The kind of content in sealed data (`K32`).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Content {
    Text,
    Bytes,
    Secret,
    Key,
}

/// A call of `Crypto`. `true` means that the key is a `Password_Key`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Crypt {
    NewKey,
    FromPassword,
    Random,
    SaltOf,
    Seal(bool, Content),
    Open(bool, Content),
}

/// What an argument or the result of a `Crypto` call is.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Shape {
    Text,
    Count,
    Bytes,
    BytesRef,
    Secret,
    SecretRef,
    Key(bool),
    KeyRef(bool),
}

pub fn bytes_ty() -> Ty {
    Ty::Vec(Box::new(Ty::Int(IntK::U8)))
}

impl Content {
    fn shape(self) -> Shape {
        match self {
            Content::Text => Shape::Text,
            Content::Bytes => Shape::Bytes,
            Content::Secret => Shape::Secret,
            Content::Key => Shape::Key(false),
        }
    }
}

impl Crypt {
    pub fn name(self) -> &'static str {
        match self {
            Crypt::NewKey => "new_key",
            Crypt::FromPassword => "key_from_password",
            Crypt::Random => "random_bytes",
            Crypt::SaltOf => "salt_of",
            Crypt::Seal(_, Content::Text | Content::Bytes) => "seal",
            Crypt::Seal(_, Content::Secret) => "seal_secret",
            Crypt::Seal(_, Content::Key) => "seal_key",
            Crypt::Open(_, Content::Text) => "open",
            Crypt::Open(_, Content::Bytes) => "open_bytes",
            Crypt::Open(_, Content::Secret) => "open_secret",
            Crypt::Open(_, Content::Key) => "open_key",
        }
    }
    /// Operation, kind of key and kind of content for the runtime.
    pub fn code(self) -> usize {
        let (op, k, w) = match self {
            Crypt::NewKey => (1, 0, 0),
            Crypt::FromPassword => (2, 0, 0),
            Crypt::Random => (3, 0, 0),
            Crypt::Seal(k, w) => (4, 1 + k as usize, 1 + w as usize),
            Crypt::Open(k, w) => (5, 1 + k as usize, 1 + w as usize),
            Crypt::SaltOf => (6, 0, 0),
        };
        op | k << 4 | w << 8
    }
    pub fn params(self) -> Vec<Shape> {
        use Shape::*;
        match self {
            Crypt::NewKey => vec![],
            Crypt::FromPassword => vec![SecretRef, BytesRef],
            Crypt::Random => vec![Count],
            Crypt::SaltOf => vec![BytesRef],
            Crypt::Seal(k, w) => {
                let x = match w {
                    Content::Text => Text,
                    Content::Bytes => BytesRef,
                    Content::Secret => SecretRef,
                    Content::Key => KeyRef(false),
                };
                vec![KeyRef(k), x, Text]
            }
            Crypt::Open(k, _) => vec![KeyRef(k), BytesRef, Text],
        }
    }
    pub fn result(self) -> Shape {
        match self {
            Crypt::NewKey => Shape::Key(false),
            Crypt::FromPassword => Shape::Key(true),
            // `Shape::Text` as a result is a `String`.
            Crypt::Open(_, w) => w.shape(),
            _ => Shape::Bytes,
        }
    }
}

pub fn key_name(password: bool) -> &'static str {
    if password {
        "Password_Key"
    } else {
        "Seal_Key"
    }
}

impl IoOp {
    pub const ALL: [IoOp; 12] = [
        IoOp::Write,
        IoOp::ReadLine,
        IoOp::Read,
        IoOp::Create,
        IoOp::Replace,
        IoOp::TestInput,
        IoOp::TestOutput,
        IoOp::TestFile,
        IoOp::ReadSecret,
        IoOp::ReadBytes,
        IoOp::CreateBytes,
        IoOp::ReplaceBytes,
    ];
    /// Module and function.
    pub fn name(self) -> (&'static str, &'static str) {
        let i = match self {
            IoOp::Crypto(c) => return ("Crypto", c.name()),
            IoOp::ReadBytes => return ("Storage", "read_bytes"),
            IoOp::CreateBytes => return ("Storage", "create_bytes"),
            IoOp::ReplaceBytes => return ("Storage", "replace_bytes"),
            o => o.index(),
        };
        [
            ("Console", "write"),
            ("Console", "read_line"),
            ("Storage", "read"),
            ("Storage", "create"),
            ("Storage", "replace"),
            ("Console", "test_input"),
            ("Console", "test_output"),
            ("Storage", "test_file"),
            ("Console", "read_secret"),
        ][i]
    }
    fn index(self) -> usize {
        IoOp::ALL.iter().position(|o| *o == self).unwrap_or(0)
    }
    /// Whether the call needs the runtime of `J79`.
    pub fn extended(self) -> bool {
        matches!(
            self,
            IoOp::ReadBytes | IoOp::CreateBytes | IoOp::ReplaceBytes | IoOp::Crypto(_)
        )
    }
    /// The operation number of `J42`. Test calls follow after 6.
    pub fn code(self) -> u8 {
        match self {
            IoOp::ReadSecret => 6,
            IoOp::TestInput | IoOp::TestOutput | IoOp::TestFile => self.index() as u8 + 2,
            IoOp::ReadBytes => 16,
            IoOp::CreateBytes => 17,
            IoOp::ReplaceBytes => 18,
            _ => self.index() as u8 + 1,
        }
    }
    /// The permission needed, or `None` for a test call.
    pub fn permission(self) -> Option<&'static str> {
        match self {
            IoOp::Write => Some("console.write"),
            IoOp::ReadLine | IoOp::ReadSecret => Some("console.read"),
            IoOp::Read | IoOp::ReadBytes => Some("storage.read"),
            IoOp::Create | IoOp::Replace | IoOp::CreateBytes | IoOp::ReplaceBytes => {
                Some("storage.write")
            }
            IoOp::Crypto(_) => Some("crypto.use"),
            _ => None,
        }
    }
    pub fn has_area(self) -> bool {
        self.name().0 == "Storage"
    }
    /// Argument types in SIR. The area is part of the call itself.
    pub fn params(self) -> Vec<Ty> {
        let (t, n, d) = (Ty::Str, Ty::Int(IntK::Usize), Ty::Int(IntK::Dur));
        match self {
            IoOp::Write => vec![t, d],
            IoOp::ReadLine | IoOp::ReadSecret => vec![n, d],
            IoOp::Read | IoOp::ReadBytes => vec![t, n, d],
            IoOp::CreateBytes | IoOp::ReplaceBytes => {
                vec![t, Ty::Ref(false, Box::new(bytes_ty())), d]
            }
            // `Program::io_params` knows the types of keys.
            IoOp::Crypto(_) => vec![],
            IoOp::Create | IoOp::Replace => vec![t.clone(), t, d],
            IoOp::TestInput => vec![t],
            IoOp::TestOutput => vec![],
            IoOp::TestFile => vec![t.clone(), t],
        }
    }
    pub fn gives_text(self) -> bool {
        matches!(
            self,
            IoOp::ReadLine | IoOp::ReadSecret | IoOp::Read | IoOp::TestOutput
        )
    }
    /// The result as the runtime gives it. `Program::io_result` wraps a secret.
    pub fn result(self) -> Ty {
        if self == IoOp::ReadBytes {
            bytes_ty()
        } else if self.gives_text() {
            Ty::String
        } else {
            Ty::Unit
        }
    }
}

/// Name of the one field of a `Secret<T>` in SIR. Source code cannot write it.
pub const SECRET: &str = "<secret>";

impl Program {
    /// The content type when `t` is a `Secret<T>`.
    pub fn secret(&self, t: &Ty) -> Option<&Ty> {
        let Ty::Def(d) = t else { return None };
        let d = self.defs.get(*d)?;
        match &d.kind {
            DefKind::Record { fields, .. }
                if fields.len() == 1
                    && fields[0].0 == SECRET
                    && (d.name.starts_with("Secret<")
                        || d.name == key_name(false)
                        || d.name == key_name(true)) =>
            {
                Some(&fields[0].1)
            }
            _ => None,
        }
    }
    /// Whether `t` is a key type, and then whether it is a `Password_Key` (`T53`).
    pub fn key(&self, t: &Ty) -> Option<bool> {
        self.secret(t)?;
        let Ty::Def(d) = t else { return None };
        [false, true]
            .into_iter()
            .find(|&k| self.defs[*d].name == key_name(k))
    }
    fn plain_secret(&self, t: &Ty) -> bool {
        self.secret(t) == Some(&Ty::String) && self.key(t).is_none()
    }
    fn fits(&self, s: Shape, t: &Ty) -> bool {
        match (s, t) {
            (Shape::Text, Ty::Str) | (Shape::Count, Ty::Int(IntK::Usize)) => true,
            (Shape::Bytes, t) => *t == bytes_ty(),
            (Shape::BytesRef, Ty::Ref(false, x)) => **x == bytes_ty(),
            (Shape::Secret, t) => self.plain_secret(t),
            (Shape::SecretRef, Ty::Ref(false, x)) => self.plain_secret(x),
            (Shape::Key(k), t) => self.key(t) == Some(k),
            (Shape::KeyRef(k), Ty::Ref(false, x)) => self.key(x) == Some(k),
            _ => false,
        }
    }
    /// Whether `ts` are the right arguments for `op`.
    pub fn io_params(&self, op: IoOp, ts: &[Ty]) -> bool {
        match op {
            IoOp::Crypto(c) => {
                let ps = c.params();
                ps.len() == ts.len() && ps.iter().zip(ts).all(|(s, t)| self.fits(*s, t))
            }
            _ => ts == op.params(),
        }
    }
    pub fn io_error_fits(&self, op: IoOp, t: &Ty) -> bool {
        if !matches!(op, IoOp::Crypto(_)) {
            return self.is_io_error(t);
        }
        matches!(t, Ty::Def(d) if self.defs.get(*d).is_some_and(|d| d.name == "Crypto_Error" && d.copy))
            && self.variants(t).is_some_and(|v| {
                v.len() == CRYPTO_ERRORS.len()
                    && v.iter()
                        .zip(CRYPTO_ERRORS)
                        .all(|(v, n)| v.0 == n && v.1.is_empty())
            })
    }
    /// Whether the program needs the runtime of `J79`.
    pub fn needs_crypt(&self) -> bool {
        self.calls(|c| matches!(c, Callee::Sys(Sys::Io(op, _)) if op.extended()))
    }
    /// Whether a value of this type is, holds or points to a secret.
    pub fn holds_secret(&self, t: &Ty) -> bool {
        match t {
            Ty::Def(d) => {
                self.secret(t).is_some()
                    || match self.defs.get(*d).map(|d| &d.kind) {
                        Some(DefKind::Record { fields, .. }) => {
                            fields.iter().any(|f| self.holds_secret(&f.1))
                        }
                        Some(DefKind::Enum { variants }) => variants
                            .iter()
                            .any(|v| v.1.iter().any(|f| self.holds_secret(f))),
                        _ => false,
                    }
            }
            Ty::Vec(e) | Ty::Ref(_, e) | Ty::Slice(e) | Ty::SliceMut(e) => self.holds_secret(e),
            _ => t.parts().iter().any(|p| self.holds_secret(p)),
        }
    }
    /// Whether `t` may be the content of a secret (`M35`).
    pub fn secret_ok(&self, t: &Ty) -> bool {
        let plain = |t: &Ty| *t == Ty::Bool || self.number(t).is_some();
        match t {
            Ty::String => true,
            Ty::Array(e, _) | Ty::Vec(e) => plain(e),
            _ => plain(t),
        }
    }
    /// Whether the definition follows `M16` and `M35`.
    pub fn secrets_ok(&self) -> Option<Pos> {
        (0..self.defs.len()).find_map(|i| {
            let d = &self.defs[i];
            let t = Ty::Def(i);
            let bad = match self.secret(&t) {
                Some(x) => {
                    d.copy
                        || !self.secret_ok(x)
                        || self.key(&t).is_some() && (!CRYPTO || *x != Ty::String)
                        || matches!(
                            d.kind,
                            DefKind::Record {
                                invariant: Some(_),
                                ..
                            }
                        )
                }
                None => d.copy && self.holds_secret(&t),
            };
            bad.then_some(d.pos)
        })
    }
    /// Whether the place reaches into a secret.
    pub fn opens_secret(&self, f: &Function, p: &Place) -> bool {
        (0..p.proj.len()).any(|i| {
            let q = Place {
                slot: p.slot,
                proj: p.proj[..i].to_vec(),
            };
            self.place_ty(f, &q)
                .is_some_and(|t| self.secret(&t).is_some())
        })
    }
    pub fn needs_secret(&self) -> bool {
        (0..self.defs.len()).any(|i| self.secret(&Ty::Def(i)).is_some())
    }
    /// Whether `t` is the right result for `op`.
    pub fn io_result(&self, op: IoOp, t: &Ty) -> bool {
        if op == IoOp::ReadSecret {
            self.plain_secret(t)
        } else if let IoOp::Crypto(c) = op {
            match c.result() {
                Shape::Text => *t == Ty::String,
                s => self.fits(s, t),
            }
        } else {
            *t == op.result()
        }
    }
    /// Whether `Io_Error` is this type.
    pub fn is_io_error(&self, t: &Ty) -> bool {
        matches!(t, Ty::Def(d) if self.defs.get(*d).is_some_and(|d| d.name == "Io_Error" && d.copy))
            && self.variants(t).is_some_and(|v| {
                v.len() == IO_ERRORS.len()
                    && v.iter()
                        .zip(IO_ERRORS)
                        .all(|(v, n)| v.0 == n && v.1.is_empty())
            })
    }
    /// Whether a call may stand in a function of this kind.
    pub fn io_allowed(&self, op: IoOp, area: &str, kind: FnKind) -> bool {
        if !matches!(self.kind, Kind::Program | Kind::Library) || area_ok(area) != op.has_area() {
            return false;
        }
        if !op.has_area() && !area.is_empty() || op.extended() && !CRYPTO {
            return false;
        }
        match op.permission() {
            None => kind == FnKind::Test,
            Some(id) => self
                .shared
                .permissions
                .iter()
                .any(|p| p.id == id && p.area.as_deref().unwrap_or("") == area),
        }
    }
    fn calls(&self, want: impl Fn(&Callee) -> bool) -> bool {
        self.functions
            .iter()
            .flat_map(|f| &f.blocks)
            .flat_map(|b| &b.insts)
            .any(|i| matches!(&i.kind, InstKind::Call { callee, .. } if want(callee)))
    }
    /// Whether `k` keeps to the rules for secrets (`M16`, `M20`, `M21`, `M37`).
    pub fn keeps_secrets(&self, f: &Function, k: &InstKind) -> Result<(), &'static str> {
        let ty = |o: &Op| o.place().and_then(|p| self.place_ty(f, p));
        let places = k.ops().into_iter().filter_map(|o| o.place());
        if places
            .chain(k.dst())
            .chain(k.inspected())
            .any(|p| self.opens_secret(f, p))
        {
            return Err("access to the content of a secret");
        }
        let taken: Vec<&Op> = match k {
            InstKind::Assign { src, .. } | InstKind::Return(src) => vec![src],
            InstKind::Make { fields, .. } => fields.iter().collect(),
            InstKind::Call { args, .. } => args.iter().collect(),
            InstKind::Cmp { .. } => vec![],
            _ => {
                if k.ops()
                    .into_iter()
                    .any(|o| ty(o).is_some_and(|t| self.owns_secret(&t)))
                {
                    return Err("bad use of a secret");
                }
                vec![]
            }
        };
        if taken
            .iter()
            .any(|o| matches!(o, Op::Load(_)) && ty(o).is_some_and(|t| self.owns_secret(&t)))
        {
            return Err("copy of a secret");
        }
        match k {
            InstKind::Make { dst, fields, .. } => {
                if self
                    .place_ty(f, dst)
                    .is_some_and(|t| self.key(&t).is_some())
                {
                    return Err("a key made by hand");
                }
                if let Some(x) = self.place_ty(f, dst).as_ref().and_then(|t| self.secret(t)) {
                    let named = |o: &Op| o.place().is_some_and(|p| !f.slots[p.slot].temp);
                    if self.is_copy(x) && fields.iter().any(named) {
                        return Err("secret made from a named Copy variable");
                    }
                }
            }
            InstKind::Cmp { op, a, b, .. } => {
                let (x, y) = (ty(a), ty(b));
                let any = [&x, &y]
                    .iter()
                    .any(|t| t.as_ref().is_some_and(|t| self.holds_secret(t)));
                let ok = x == y
                    && x.as_ref()
                        .is_some_and(|t| self.secret(t).is_some() && self.key(t).is_none())
                    && matches!(op, Cmp::Eq | Cmp::Ne);
                if any && !ok {
                    return Err("bad comparison of a secret");
                }
            }
            InstKind::Call { dst, callee, args } => {
                let shown = match callee {
                    Callee::Sys(Sys::Io(op @ IoOp::Crypto(_), _)) => {
                        let ts: Vec<Ty> = args
                            .iter()
                            .map(|o| match o {
                                Op::Const(Const::Str(_)) => Ty::Str,
                                Op::Const(Const::Int(_, t)) => t.clone(),
                                o => ty(o).unwrap_or(Ty::Unknown),
                            })
                            .collect();
                        if !self.io_params(*op, &ts) {
                            return Err("bad argument of a crypto call");
                        }
                        &[][..]
                    }
                    Callee::Sys(Sys::Io(..)) => &args[..],
                    Callee::Builtin(Builtin::StrPush | Builtin::StrPushInt | Builtin::StrByte) => {
                        &args[..]
                    }
                    _ => &[][..],
                };
                if shown
                    .iter()
                    .any(|o| ty(o).is_some_and(|t| self.holds_secret(&t)))
                {
                    return Err("secret passed to output");
                }
                if let Callee::Sys(Sys::Io(op, _)) = callee {
                    let ok = matches!(self.place_ty(f, dst), Some(Ty::Result(a, _)) if self.io_result(*op, &a));
                    if !ok {
                        return Err("bad result of an io call");
                    }
                }
            }
            InstKind::Convert { a, .. } if ty(a).is_some_and(|t| self.holds_secret(&t)) => {
                return Err("conversion of a secret");
            }
            _ => {}
        }
        Ok(())
    }
    /// Whether a value of this type owns a secret.
    pub fn owns_secret(&self, t: &Ty) -> bool {
        !matches!(t, Ty::Ref(..) | Ty::Slice(_) | Ty::SliceMut(_)) && self.holds_secret(t)
    }
    /// Whether the program uses `Console` or `Storage`.
    pub fn needs_io(&self) -> bool {
        self.calls(|c| matches!(c, Callee::Sys(Sys::Io(..))))
    }
    /// Whether the program turns integers into text.
    pub fn needs_text(&self) -> bool {
        self.calls(|c| matches!(c, Callee::Builtin(Builtin::StrPushInt)))
    }
}

/// A channel inside the container (`P4`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Channel {
    pub name: String,
    pub ty: Ty,
    pub capacity: u64,
    /// `Channel_Error`, whose first variant is `Timeout`.
    pub error: Ty,
    pub pos: Pos,
}

pub const MAX_CAPACITY: u64 = 65536;
pub const MAX_CHANNEL_BYTES: u64 = 16 << 20;
pub const CHANNEL_ERRORS: [&str; 1] = ["Timeout"];

/// A task, started before `main`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Task {
    pub name: String,
    pub f: usize,
    pub stack: u64,
    pub priority: u8,
    pub pos: Pos,
}

pub const MAX_TASKS: usize = 64;
pub const MAX_STACKS: u64 = 1 << 30;

/// Operations of the runtime for tasks and time.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Sys {
    /// Reads the monotonic clock.
    Now,
    /// Waits for the next planned start after the first argument, in steps of the second.
    Tick,
    /// Moves the first argument into a channel, waiting at most the second.
    Send(usize),
    /// Takes a value out of a channel, waiting at most the argument.
    Receive(usize),
    /// Index of the first channel that holds a value, or the number of channels
    /// when none does within the second argument after the first.
    Select(Vec<usize>),
    /// One call of `Console` or `Storage`, with the area or an empty text.
    Io(IoOp, String),
}

impl Sys {
    pub fn text(&self) -> String {
        match self {
            Sys::Now => "now".into(),
            Sys::Io(op, area) => {
                let (m, f) = op.name();
                if area.is_empty() {
                    format!("io {m}.{f}")
                } else {
                    format!("io {m}.{f} {area:?}")
                }
            }
            Sys::Tick => "tick".into(),
            Sys::Send(c) => format!("send #{c}"),
            Sys::Receive(c) => format!("receive #{c}"),
            Sys::Select(cs) => {
                let cs: Vec<String> = cs.iter().map(|c| format!("#{c}")).collect();
                format!("select [{}]", cs.join(", "))
            }
        }
    }
}

/// The next planned start of `loop every` after `planned` (`P8`), and the number missed.
pub fn next_start(planned: u64, d: u64, now: u64) -> (u64, u64) {
    if d == 0 {
        return (now, 0);
    }
    let next = planned.saturating_add(d);
    if next >= now {
        return (next, 0);
    }
    let missed = (now - next).div_ceil(d);
    (next.saturating_add(missed.saturating_mul(d)), missed)
}

impl Program {
    /// Whether the program needs the runtime with tasks and a clock.
    pub fn needs_tasks(&self) -> bool {
        !self.shared.tasks.is_empty()
            || !self.shared.channels.is_empty()
            || self.calls(|c| matches!(c, Callee::Sys(s) if !matches!(s, Sys::Io(..))))
    }
}

/// A protected object.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Object {
    pub name: String,
    pub ty: Ty,
    /// Function without parameters that builds the start value.
    pub init: usize,
    /// Functions that may be called with `Callee::Locked`.
    pub fns: Vec<usize>,
    pub pos: Pos,
}

impl Callee {
    /// The function that runs, if any.
    pub fn target(&self) -> Option<usize> {
        match self {
            Callee::Fn(n) | Callee::Locked(_, n) => Some(*n),
            Callee::Builtin(_) | Callee::Sys(_) => None,
        }
    }
    /// Whether the call may wait or touch shared data (`P3`, `C3`).
    pub fn blocks(&self) -> bool {
        match self {
            Callee::Locked(..)
            | Callee::Sys(
                Sys::Tick | Sys::Send(_) | Sys::Receive(_) | Sys::Select(_) | Sys::Io(..),
            ) => true,
            Callee::Fn(_) | Callee::Builtin(_) | Callee::Sys(Sys::Now) => false,
        }
    }
    /// Whether a contract may not make the call (`C3`, `T39`).
    pub fn impure(&self) -> bool {
        self.blocks() || matches!(self, Callee::Sys(Sys::Now))
    }
}

impl Program {
    pub fn int_kind(&self, t: &Ty) -> Option<IntK> {
        match t {
            Ty::Int(k) => Some(*k),
            Ty::Def(d) => match self.defs.get(*d)?.kind {
                DefKind::Range { base, .. } | DefKind::New { base, .. } => Some(base),
                _ => None,
            },
            _ => None,
        }
    }
    pub fn bounds(&self, t: &Ty) -> Option<(i128, i128)> {
        match t {
            Ty::Int(k) => Some((k.min(), k.max())),
            Ty::Def(d) => match self.defs.get(*d)?.kind {
                DefKind::Range { lo, hi, .. } | DefKind::New { lo, hi, .. } => Some((lo, hi)),
                _ => None,
            },
            _ => None,
        }
    }
    pub fn is_copy(&self, t: &Ty) -> bool {
        match t {
            Ty::Bool
            | Ty::Unit
            | Ty::Str
            | Ty::Int(_)
            | Ty::Float(_)
            | Ty::Ref(false, _)
            | Ty::Slice(_) => true,
            Ty::Def(d) => self.defs.get(*d).is_some_and(|d| d.copy) && self.secret(t).is_none(),
            _ => false,
        }
    }
    pub fn needs_drop(&self, t: &Ty) -> bool {
        match t {
            Ty::Vec(_) | Ty::String => true,
            Ty::Def(_) if self.secret(t).is_some() => true,
            Ty::Def(d) => match self.defs.get(*d).map(|d| &d.kind) {
                Some(DefKind::Record { fields, .. }) => {
                    fields.iter().any(|f| self.needs_drop(&f.1))
                }
                Some(DefKind::Enum { variants }) => variants
                    .iter()
                    .any(|v| v.1.iter().any(|f| self.needs_drop(f))),
                _ => false,
            },
            _ => t.parts().iter().any(|t| self.needs_drop(t)),
        }
    }
    /// Whether `from` exists for a conversion that involves a float (`T31`).
    pub fn float_lossless(&self, from: &Ty, to: &Ty) -> bool {
        match (from, to) {
            (Ty::Float(a), Ty::Float(b)) => a == b || *b == FloatK::F64,
            (_, Ty::Float(b)) if !self.is_wide(from) && self.number(from).is_some() => self
                .bounds(from)
                .is_some_and(|(lo, hi)| lo >= -b.exact() && hi <= b.exact()),
            _ => false,
        }
    }
    /// The integer type, leaving out `Duration`.
    pub fn number(&self, t: &Ty) -> Option<IntK> {
        self.int_kind(t).filter(|k| !k.time())
    }
    pub fn is_wide(&self, t: &Ty) -> bool {
        self.int_kind(t).is_some_and(|k| k.wide())
    }
    /// Whether every value of `from` fits in `to`.
    pub fn covers(&self, from: &Ty, to: &Ty) -> bool {
        match (
            self.int_kind(from),
            self.bounds(from),
            self.int_kind(to),
            self.bounds(to),
        ) {
            (Some(a), Some((fl, fh)), Some(b), Some((l, h))) => {
                a.key(fl) >= b.key(l) && a.key(fh) <= b.key(h)
            }
            _ => false,
        }
    }
    /// Converts a stored integer. `None` when it is outside `to`.
    pub fn convert(&self, v: i128, from: &Ty, to: &Ty) -> Option<i128> {
        let (a, b) = (self.int_kind(from)?, self.int_kind(to)?);
        let (lo, hi) = self.bounds(to)?;
        let (n, m) = a.parts(v);
        b.make(n, m).filter(|x| *x >= lo && *x <= hi)
    }
    /// Variants of an enum-like type. `Some` and `Ok` are variant 0.
    pub fn variants(&self, t: &Ty) -> Option<Vec<(String, Vec<Ty>)>> {
        match t {
            Ty::Option(i) => Some(vec![
                ("Some".into(), vec![(**i).clone()]),
                ("None".into(), vec![]),
            ]),
            Ty::Result(a, b) => Some(vec![
                ("Ok".into(), vec![(**a).clone()]),
                ("Err".into(), vec![(**b).clone()]),
            ]),
            Ty::Def(d) => match &self.defs.get(*d)?.kind {
                DefKind::Enum { variants } => Some(variants.clone()),
                _ => None,
            },
            _ => None,
        }
    }
    pub fn fields(&self, t: &Ty) -> Option<Vec<Ty>> {
        match t {
            Ty::Tuple(ts) => Some(ts.clone()),
            Ty::Def(d) => match &self.defs.get(*d)?.kind {
                DefKind::Record { fields, .. } => {
                    Some(fields.iter().map(|f| f.1.clone()).collect())
                }
                _ => None,
            },
            _ => None,
        }
    }
    pub fn elem(&self, t: &Ty) -> Option<Ty> {
        match t {
            Ty::Array(e, _) | Ty::Slice(e) | Ty::SliceMut(e) | Ty::Vec(e) => Some((**e).clone()),
            _ => None,
        }
    }
    pub fn place_ty(&self, f: &Function, p: &Place) -> Option<Ty> {
        let mut t = f.slots.get(p.slot)?.ty.clone();
        for pr in &p.proj {
            t = match pr {
                Proj::Deref => match t {
                    Ty::Ref(_, i) => *i,
                    _ => return None,
                },
                Proj::Field(i) => self.fields(&t)?.get(*i)?.clone(),
                Proj::Variant(v, i) => self.variants(&t)?.get(*v)?.1.get(*i)?.clone(),
                Proj::Index(s) => {
                    if !matches!(f.slots.get(*s)?.ty, Ty::Int(_)) {
                        return None;
                    }
                    self.elem(&t)?
                }
            };
        }
        Some(t)
    }
    pub fn fault_text(&self, code: Fault, pos: Pos) -> String {
        if let Some(u) = self
            .shared
            .border
            .units
            .get(unit_of(pos))
            .filter(|_| unit_of(pos) > 0)
        {
            return format!(
                "{} {} {} {}:{}:{}",
                code.name(),
                u.name,
                u.version,
                u.file,
                line_of(pos),
                pos.column
            );
        }
        format!(
            "{} {} {} {}:{}:{}",
            code.name(),
            self.name,
            self.version,
            self.file,
            pos.line,
            pos.column
        )
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum FnKind {
    User,
    Test,
    /// Checks the invariants of one type, reached through `&T`.
    Invariant,
    /// Builds the start value of a protected object.
    Init,
    Task,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Function {
    pub name: String,
    pub kind: FnKind,
    pub params: usize,
    pub ret: Ty,
    /// Parameter that a returned reference comes from (`M4`).
    pub ret_from: Option<usize>,
    pub slots: Vec<Slot>,
    pub blocks: Vec<Block>,
    pub pos: Pos,
    /// Where unreachable code follows. Only the ownership checker reads this.
    pub dead: Vec<Dead>,
}

/// The unreachable block `to` follows the code before instruction `at` of block `from`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Dead {
    pub from: usize,
    pub at: usize,
    pub to: usize,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Slot {
    pub name: String,
    pub ty: Ty,
    pub mutable: bool,
    pub temp: bool,
    pub pos: Pos,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Block {
    pub insts: Vec<Inst>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Inst {
    pub kind: InstKind,
    pub pos: Pos,
}

#[derive(Clone, Debug, Eq, PartialEq, Hash)]
pub struct Place {
    pub slot: usize,
    pub proj: Vec<Proj>,
}

impl Place {
    pub fn new(slot: usize) -> Place {
        Place { slot, proj: vec![] }
    }
    pub fn with(&self, p: Proj) -> Place {
        let mut q = self.clone();
        q.proj.push(p);
        q
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub enum Proj {
    Deref,
    Field(usize),
    Variant(usize, usize),
    Index(usize),
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Op {
    Const(Const),
    Load(Place),
    Move(Place),
}

impl Op {
    pub fn place(&self) -> Option<&Place> {
        match self {
            Op::Load(p) | Op::Move(p) => Some(p),
            Op::Const(_) => None,
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Const {
    Unit,
    Bool(bool),
    Int(i128, Ty),
    Float(u64, FloatK),
    Str(String),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Arith {
    Add,
    Sub,
    Mul,
    Div,
    Rem,
    Shl,
    Shr,
    And,
    Or,
    Xor,
}

impl Arith {
    pub fn can_overflow(self) -> bool {
        !matches!(self, Arith::And | Arith::Or | Arith::Xor)
    }
    pub fn divides(self) -> bool {
        matches!(self, Arith::Div | Arith::Rem)
    }
    pub fn name(self) -> &'static str {
        [
            "add", "sub", "mul", "div", "rem", "shl", "shr", "and", "or", "xor",
        ][self as usize]
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Mode {
    /// The result wraps. A `check_overflow` must come before it.
    Trap,
    Wrap,
    /// The result is an `Option`.
    Checked,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Cmp {
    Eq,
    Ne,
    Lt,
    Le,
    Gt,
    Ge,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Fault {
    Range,
    Overflow,
    DivZero,
    Bounds,
    Pre,
    Post,
    Invariant,
    Assert,
    Pool,
}

impl Fault {
    pub const ALL: [Fault; 9] = [
        Fault::Range,
        Fault::Overflow,
        Fault::DivZero,
        Fault::Bounds,
        Fault::Pre,
        Fault::Post,
        Fault::Invariant,
        Fault::Assert,
        Fault::Pool,
    ];
    pub fn name(self) -> &'static str {
        [
            "F-RANGE",
            "F-OVERFLOW",
            "F-DIVZERO",
            "F-BOUNDS",
            "F-PRE",
            "F-POST",
            "F-INVARIANT",
            "F-ASSERT",
            "F-POOL",
        ][self as usize]
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Builtin {
    VecNew,
    VecPush,
    VecPop,
    VecGet,
    VecClear,
    StrNew,
    StrPush,
    StrAsStr,
    StrClear,
    /// Adds an integer in decimal (`T40`).
    StrPushInt,
    /// One byte of a `str` (`T41`).
    StrByte,
}

impl Builtin {
    pub fn name(self) -> &'static str {
        [
            "Vec.new",
            "Vec.push",
            "Vec.pop",
            "Vec.get",
            "Vec.clear",
            "String.new",
            "String.push_str",
            "String.as_str",
            "String.clear",
            "String.push",
            "str.byte",
        ][self as usize]
    }
    pub fn returns_ref(self) -> bool {
        match self {
            Builtin::VecGet | Builtin::StrAsStr => true,
            Builtin::VecNew
            | Builtin::VecPush
            | Builtin::VecPop
            | Builtin::VecClear
            | Builtin::StrNew
            | Builtin::StrPush
            | Builtin::StrClear
            | Builtin::StrPushInt
            | Builtin::StrByte => false,
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Callee {
    Fn(usize),
    Builtin(Builtin),
    /// Calls a function of a protected object under its lock. The object is the first argument.
    Locked(usize, usize),
    Sys(Sys),
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum InstKind {
    /// `const`, `load`, `move` or `store`, depending on the operands.
    /// A store into a part of a value drops what that part held.
    Assign {
        dst: Place,
        src: Op,
    },
    /// Builds a record, tuple, array or enum variant.
    Make {
        dst: Place,
        variant: Option<usize>,
        fields: Vec<Op>,
    },
    Borrow {
        dst: Place,
        place: Place,
        mutable: bool,
    },
    Slice {
        dst: Place,
        place: Place,
        lo: Op,
        hi: Op,
    },
    Len {
        dst: Place,
        place: Place,
    },
    IsVariant {
        dst: Place,
        place: Place,
        variant: usize,
    },
    Arith {
        dst: Place,
        op: Arith,
        mode: Mode,
        kind: IntK,
        a: Op,
        b: Op,
    },
    /// Floating-point arithmetic. A NaN result has the fixed pattern.
    Float {
        dst: Place,
        op: FloatOp,
        kind: FloatK,
        a: Op,
        b: Op,
    },
    Not {
        dst: Place,
        a: Op,
    },
    Cmp {
        dst: Place,
        op: Cmp,
        a: Op,
        b: Op,
    },
    /// Changes the integer type. `checked` gives a `Result`.
    Convert {
        dst: Place,
        a: Op,
        checked: bool,
    },
    Call {
        dst: Place,
        callee: Callee,
        args: Vec<Op>,
    },
    Drop {
        slot: usize,
    },
    /// Ends the life of a slot that owns no heap memory.
    End {
        slot: usize,
    },
    CheckRange {
        val: Op,
        lo: i128,
        hi: i128,
    },
    CheckOverflow {
        op: Arith,
        kind: IntK,
        a: Op,
        b: Op,
    },
    CheckDivZero {
        val: Op,
    },
    CheckBounds {
        idx: Op,
        place: Place,
    },
    Check {
        fault: Fault,
        val: Op,
    },
    Jump(usize),
    Branch {
        cond: Op,
        yes: usize,
        no: usize,
    },
    Return(Op),
    Fault(Fault),
}

impl InstKind {
    pub fn dst(&self) -> Option<&Place> {
        use InstKind::*;
        match self {
            Assign { dst, .. }
            | Make { dst, .. }
            | Borrow { dst, .. }
            | Slice { dst, .. }
            | Len { dst, .. }
            | IsVariant { dst, .. }
            | Arith { dst, .. }
            | Float { dst, .. }
            | Not { dst, .. }
            | Cmp { dst, .. }
            | Convert { dst, .. }
            | Call { dst, .. } => Some(dst),
            Drop { .. }
            | End { .. }
            | CheckRange { .. }
            | CheckOverflow { .. }
            | CheckDivZero { .. }
            | CheckBounds { .. }
            | Check { .. }
            | Jump(_)
            | Branch { .. }
            | Return(_)
            | Fault(_) => None,
        }
    }
    pub fn ops(&self) -> Vec<&Op> {
        use InstKind::*;
        match self {
            Assign { src, .. } => vec![src],
            Make { fields, .. } => fields.iter().collect(),
            Call { args, .. } => args.iter().collect(),
            Slice { lo, hi, .. } => vec![lo, hi],
            Arith { a, b, .. }
            | Float { a, b, .. }
            | Cmp { a, b, .. }
            | CheckOverflow { a, b, .. } => vec![a, b],
            Not { a, .. } | Convert { a, .. } => vec![a],
            CheckRange { val, .. } | CheckDivZero { val } | Check { val, .. } => vec![val],
            CheckBounds { idx, .. } => vec![idx],
            Branch { cond, .. } => vec![cond],
            Return(o) => vec![o],
            Borrow { .. }
            | Len { .. }
            | IsVariant { .. }
            | Drop { .. }
            | End { .. }
            | Jump(_)
            | Fault(_) => vec![],
        }
    }
    pub fn inspected(&self) -> Option<&Place> {
        use InstKind::*;
        match self {
            Borrow { place, .. }
            | Slice { place, .. }
            | Len { place, .. }
            | IsVariant { place, .. }
            | CheckBounds { place, .. } => Some(place),
            Assign { .. }
            | Make { .. }
            | Arith { .. }
            | Float { .. }
            | Not { .. }
            | Cmp { .. }
            | Convert { .. }
            | Call { .. }
            | Drop { .. }
            | End { .. }
            | CheckRange { .. }
            | CheckOverflow { .. }
            | CheckDivZero { .. }
            | Check { .. }
            | Jump(_)
            | Branch { .. }
            | Return(_)
            | Fault(_) => None,
        }
    }
    pub fn succ(&self) -> Vec<usize> {
        use InstKind::*;
        match self {
            Jump(b) => vec![*b],
            Branch { yes, no, .. } => vec![*yes, *no],
            Assign { .. }
            | Make { .. }
            | Borrow { .. }
            | Slice { .. }
            | Len { .. }
            | IsVariant { .. }
            | Arith { .. }
            | Float { .. }
            | Not { .. }
            | Cmp { .. }
            | Convert { .. }
            | Call { .. }
            | Drop { .. }
            | End { .. }
            | CheckRange { .. }
            | CheckOverflow { .. }
            | CheckDivZero { .. }
            | CheckBounds { .. }
            | Check { .. }
            | Return(_)
            | Fault(_) => vec![],
        }
    }
    pub fn is_term(&self) -> bool {
        use InstKind::*;
        match self {
            Jump(_) | Branch { .. } | Return(_) | Fault(_) => true,
            Assign { .. }
            | Make { .. }
            | Borrow { .. }
            | Slice { .. }
            | Len { .. }
            | IsVariant { .. }
            | Arith { .. }
            | Float { .. }
            | Not { .. }
            | Cmp { .. }
            | Convert { .. }
            | Call { .. }
            | Drop { .. }
            | End { .. }
            | CheckRange { .. }
            | CheckOverflow { .. }
            | CheckDivZero { .. }
            | CheckBounds { .. }
            | Check { .. } => false,
        }
    }
}

impl Program {
    pub fn ty_name(&self, t: &Ty) -> String {
        let list = |ts: &[Ty]| {
            ts.iter()
                .map(|t| self.ty_name(t))
                .collect::<Vec<_>>()
                .join(", ")
        };
        match t {
            Ty::Unit => "()".into(),
            Ty::Bool => "bool".into(),
            Ty::Int(k) => k.name().into(),
            Ty::Float(k) => k.name().into(),
            Ty::Def(d) => self
                .defs
                .get(*d)
                .map(|d| d.name.clone())
                .unwrap_or_default(),
            Ty::Tuple(ts) => format!("({})", list(ts)),
            Ty::Array(e, n) => format!("[{}; {n}]", self.ty_name(e)),
            Ty::Slice(e) => format!("&[{}]", self.ty_name(e)),
            Ty::SliceMut(e) => format!("&mut [{}]", self.ty_name(e)),
            Ty::Option(e) => format!("Option<{}>", self.ty_name(e)),
            Ty::Result(a, b) => format!("Result<{}, {}>", self.ty_name(a), self.ty_name(b)),
            Ty::Ref(m, e) => format!("&{}{}", if *m { "mut " } else { "" }, self.ty_name(e)),
            Ty::Vec(e) => format!("Vec<{}>", self.ty_name(e)),
            Ty::Str => "str".into(),
            Ty::String => "String".into(),
            Ty::RangeError => "Range_Error".into(),
            Ty::Unknown => "_".into(),
        }
    }

    pub fn display(&self) -> String {
        let mut o = String::new();
        let _ = writeln!(o, "container {} {}", self.name, self.version);
        let b = &self.shared.border;
        for (i, u) in b.units.iter().enumerate() {
            let _ = writeln!(
                o,
                "unit #{i} {} {} uses {:?} {} {}",
                u.name, u.version, u.uses, u.hash, u.signer
            );
            if i > 0 {
                for x in &u.permissions {
                    let _ = writeln!(
                        o,
                        "unit #{i} permission {} {}",
                        x.id,
                        x.area.as_deref().unwrap_or("")
                    );
                }
            }
        }
        for (d, x) in self.defs.iter().zip(&b.defs) {
            let _ = writeln!(
                o,
                "unit #{} type {}{}",
                x.unit,
                d.name,
                if x.closed { " closed" } else { "" }
            );
        }
        for d in &self.defs {
            let body = match &d.kind {
                DefKind::Range { base, lo, hi } => format!(
                    "range {} .. {} in {}",
                    base.text(*lo),
                    base.text(*hi),
                    base.name()
                ),
                DefKind::New { base, lo, hi } => format!(
                    "new {} range {} .. {}",
                    base.name(),
                    base.text(*lo),
                    base.text(*hi)
                ),
                DefKind::Record { fields, .. } => fields
                    .iter()
                    .map(|f| format!("{}: {}", f.0, self.ty_name(&f.1)))
                    .collect::<Vec<_>>()
                    .join(", "),
                DefKind::Enum { variants } => variants
                    .iter()
                    .map(|v| {
                        let fs: Vec<String> = v.1.iter().map(|t| self.ty_name(t)).collect();
                        format!("{}({})", v.0, fs.join(", "))
                    })
                    .collect::<Vec<_>>()
                    .join(" | "),
            };
            let _ = writeln!(
                o,
                "type {} = {body}  -- {}:{}",
                d.name,
                line_of(d.pos),
                d.pos.column
            );
        }
        for (i, x) in self.shared.objects.iter().enumerate() {
            let _ = writeln!(
                o,
                "protected #{i} {} = {} init @{}  -- {}:{}",
                x.name,
                self.ty_name(&x.ty),
                x.init,
                x.pos.line,
                x.pos.column
            );
        }
        for x in &self.shared.tasks {
            let _ = writeln!(
                o,
                "task {} @{} stack {} priority {}  -- {}:{}",
                x.name, x.f, x.stack, x.priority, x.pos.line, x.pos.column
            );
        }
        for (i, x) in self.shared.channels.iter().enumerate() {
            let _ = writeln!(
                o,
                "channel #{i} {}: {} capacity {}  -- {}:{}",
                x.name,
                self.ty_name(&x.ty),
                x.capacity,
                x.pos.line,
                x.pos.column
            );
        }
        for x in &self.shared.permissions {
            match &x.area {
                Some(a) => {
                    let _ = writeln!(o, "permission {}(area => {a:?})", x.id);
                }
                None => {
                    let _ = writeln!(o, "permission {}", x.id);
                }
            }
        }
        for (i, f) in self.functions.iter().enumerate() {
            let ps: Vec<String> = f.slots[..f.params]
                .iter()
                .enumerate()
                .map(|(n, s)| format!("_{n}: {}", self.ty_name(&s.ty)))
                .collect();
            if let Some(x) = b.fns.get(i) {
                let _ = write!(
                    o,
                    "\nunit #{} {} @{i}",
                    x.unit,
                    if x.public { "public" } else { "private" }
                );
            }
            let _ = writeln!(
                o,
                "\nfn @{i} {:?}({}) -> {}  -- {}:{}:{}",
                f.name,
                ps.join(", "),
                self.ty_name(&f.ret),
                b.units.get(unit_of(f.pos)).map_or(&self.file, |u| &u.file),
                line_of(f.pos),
                f.pos.column
            );
            for (n, s) in f.slots.iter().enumerate().skip(f.params) {
                let _ = writeln!(
                    o,
                    "  _{n}: {}  -- {} {}:{}",
                    self.ty_name(&s.ty),
                    s.name,
                    line_of(s.pos),
                    s.pos.column
                );
            }
            for (b, blk) in f.blocks.iter().enumerate() {
                let _ = writeln!(o, " b{b}:");
                for ins in &blk.insts {
                    let _ = writeln!(
                        o,
                        "    {}  -- {}:{}",
                        self.inst_text(ins),
                        line_of(ins.pos),
                        ins.pos.column
                    );
                }
            }
        }
        o
    }

    fn inst_text(&self, i: &Inst) -> String {
        use InstKind::*;
        let ops = |v: &[Op]| {
            v.iter()
                .map(|o| self.op_text(o))
                .collect::<Vec<_>>()
                .join(", ")
        };
        let op = |o: &Op| self.op_text(o);
        let pl = place_text;
        match &i.kind {
            Assign { dst, src } => {
                let name = if !dst.proj.is_empty() {
                    "store"
                } else {
                    match src {
                        Op::Const(_) => "const",
                        Op::Load(_) => "load",
                        Op::Move(_) => "move",
                    }
                };
                format!("{name} {} = {}", pl(dst), op(src))
            }
            Make {
                dst,
                variant,
                fields,
            } => match variant {
                Some(v) => format!("make {} = variant {v}({})", pl(dst), ops(fields)),
                None => format!("make {} = ({})", pl(dst), ops(fields)),
            },
            Borrow {
                dst,
                place,
                mutable,
            } => {
                format!(
                    "{} {} = {}",
                    if *mutable { "borrow_mut" } else { "borrow" },
                    pl(dst),
                    pl(place)
                )
            }
            Slice { dst, place, lo, hi } => format!(
                "slice {} = {}[{} .. {}]",
                pl(dst),
                pl(place),
                op(lo),
                op(hi)
            ),
            Len { dst, place } => format!("len {} = {}", pl(dst), pl(place)),
            IsVariant {
                dst,
                place,
                variant,
            } => format!("is_variant {} = {} {variant}", pl(dst), pl(place)),
            Arith {
                dst,
                op: a_op,
                mode,
                a,
                b,
                ..
            } => {
                let m = match mode {
                    Mode::Trap => "",
                    Mode::Wrap => "wrapping_",
                    Mode::Checked => "checked_",
                };
                format!("{m}{} {} = {}, {}", a_op.name(), pl(dst), op(a), op(b))
            }
            Float {
                dst, op: o, a, b, ..
            } => format!(
                "f{} {} = {}, {}",
                format!("{o:?}").to_lowercase(),
                pl(dst),
                op(a),
                op(b)
            ),
            Not { dst, a } => format!("not {} = {}", pl(dst), op(a)),
            Cmp { dst, op: c, a, b } => format!("cmp.{c:?} {} = {}, {}", pl(dst), op(a), op(b))
                .replacen(&format!("{c:?}"), &format!("{c:?}").to_lowercase(), 1),
            Convert { dst, a, checked } => {
                format!(
                    "{} {} = {}",
                    if *checked { "try_convert" } else { "convert" },
                    pl(dst),
                    op(a)
                )
            }
            Call { dst, callee, args } => {
                let c = match callee {
                    Callee::Fn(n) => format!("@{n}"),
                    Callee::Locked(o, n) => {
                        return format!("locked {} = #{o} @{n}({})", pl(dst), ops(args))
                    }
                    Callee::Sys(s) => return format!("{} {} = ({})", s.text(), pl(dst), ops(args)),
                    Callee::Builtin(b) => b.name().to_string(),
                };
                format!("call {} = {c}({})", pl(dst), ops(args))
            }
            Drop { slot } => format!("drop _{slot}"),
            End { slot } => format!("end _{slot}"),
            CheckRange { val, lo, hi } => format!("check_range {} in {lo} .. {hi}", op(val)),
            CheckOverflow { op: a_op, a, b, .. } => {
                format!("check_overflow {} {}, {}", a_op.name(), op(a), op(b))
            }
            CheckDivZero { val } => format!("check_divzero {}", op(val)),
            CheckBounds { idx, place } => format!("check_bounds {} in {}", op(idx), pl(place)),
            Check { fault, val } => {
                format!("check_{} {}", fault.name()[2..].to_lowercase(), op(val))
            }
            Jump(b) => format!("jump b{b}"),
            Branch { cond, yes, no } => format!("branch {} b{yes} b{no}", op(cond)),
            Return(o) => format!("return {}", op(o)),
            Fault(f) => format!("fault {}", f.name()),
        }
    }

    fn op_text(&self, o: &Op) -> String {
        match o {
            Op::Const(Const::Unit) => "()".into(),
            Op::Const(Const::Bool(b)) => b.to_string(),
            Op::Const(Const::Int(v, t)) => format!(
                "{}:{}",
                self.int_kind(t).unwrap_or(IntK::I128).text(*v),
                self.ty_name(t)
            ),
            Op::Const(Const::Float(v, k)) => format!("{:?}:{}", k.get(*v), k.name()),
            Op::Const(Const::Str(s)) => format!("{s:?}"),
            Op::Load(p) => place_text(p),
            Op::Move(p) => format!("move {}", place_text(p)),
        }
    }
}

fn place_text(p: &Place) -> String {
    let mut s = format!("_{}", p.slot);
    for pr in &p.proj {
        match pr {
            Proj::Deref => s = format!("(*{s})"),
            Proj::Field(i) => s += &format!(".{i}"),
            Proj::Variant(v, i) => s += &format!(".{v}:{i}"),
            Proj::Index(i) => s += &format!("[_{i}]"),
        }
    }
    s
}

/// Computes an integer operation. Returns the wrapped result and whether it overflowed.
/// The divisor must not be zero.
pub fn arith(op: Arith, k: IntK, a: i128, b: i128) -> (i128, bool) {
    if k.wide() {
        return wide_arith(op, k == IntK::I128, a, b);
    }
    let bits = k.bits() as i128;
    let exact = match op {
        Arith::Add => a + b,
        Arith::Sub => a - b,
        Arith::Mul => match a.checked_mul(b) {
            Some(v) => v,
            None => return (k.wrap(a.wrapping_mul(b)), true),
        },
        Arith::Div | Arith::Rem => {
            if b == 0 {
                return (0, true);
            }
            if k.signed() && a == k.min() && b == -1 {
                return (if op == Arith::Div { a } else { 0 }, true);
            }
            if op == Arith::Div {
                a / b
            } else {
                a % b
            }
        }
        Arith::Shl => {
            if b < 0 || b >= bits {
                return (0, true);
            }
            a << b
        }
        Arith::Shr => {
            if b < 0 || b >= bits {
                return (0, true);
            }
            a >> b
        }
        Arith::And => a & b,
        Arith::Or => a | b,
        Arith::Xor => a ^ b,
    };
    (k.wrap(exact), !k.fits(exact))
}

fn wide_arith(op: Arith, signed: bool, a: i128, b: i128) -> (i128, bool) {
    let k = if signed { IntK::I128 } else { IntK::U128 };
    let (x, y) = (k.raw(a), k.raw(b));
    let (v, o) = match op {
        Arith::And => (x & y, false),
        Arith::Or => (x | y, false),
        Arith::Xor => (x ^ y, false),
        Arith::Add | Arith::Sub | Arith::Mul if signed => {
            let (v, o) = match op {
                Arith::Add => a.overflowing_add(b),
                Arith::Sub => a.overflowing_sub(b),
                _ => a.overflowing_mul(b),
            };
            (v as u128, o)
        }
        Arith::Add => x.overflowing_add(y),
        Arith::Sub => x.overflowing_sub(y),
        Arith::Mul => x.overflowing_mul(y),
        Arith::Div | Arith::Rem => {
            if y == 0 {
                return (k.unraw(0), true);
            }
            if signed {
                if a == i128::MIN && b == -1 {
                    return (if op == Arith::Div { a } else { 0 }, true);
                }
                return (if op == Arith::Div { a / b } else { a % b }, false);
            }
            (if op == Arith::Div { x / y } else { x % y }, false)
        }
        Arith::Shl | Arith::Shr => {
            if y >= 128 {
                return (k.unraw(0), true);
            }
            let n = y as u32;
            match (op, signed) {
                (Arith::Shr, true) => ((a >> n) as u128, false),
                (Arith::Shr, false) => (x >> n, false),
                (_, true) => ((a << n) as u128, (a << n) >> n != a),
                _ => (x << n, (x << n) >> n != x),
            }
        }
    };
    (k.unraw(v), o)
}

impl InstKind {
    /// The function that this instruction calls, if any.
    pub fn target(&self) -> Option<usize> {
        match self {
            InstKind::Call { callee, .. } => callee.target(),
            _ => None,
        }
    }
}
