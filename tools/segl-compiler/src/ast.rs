#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub struct Pos {
    pub line: u32,
    pub column: u32,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct File {
    pub kind: FileKind,
    pub name: String,
    pub version: Option<String>,
    pub clauses: Vec<Clause>,
    pub clause_pos: Vec<Pos>,
    pub decls: Vec<Decl>,
    pub pos: Pos,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum FileKind {
    Spec,
    Body,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Clause {
    Profile(String),
    Requires(Permission),
    Use {
        name: String,
        minver: String,
        signer: String,
    },
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Permission {
    pub parts: Vec<String>,
    pub args: Vec<(String, Expr)>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Decl {
    Type(TypeDecl),
    Const(ConstDecl),
    Fn(FnDecl),
    Trait(TraitDecl),
    Impl(ImplDecl),
    Protected(ProtectedDecl),
    Channel(ChannelDecl),
    Task(TaskDecl),
    Bridge(BridgeDecl),
    Test(TestDecl),
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TypeDecl {
    pub name: String,
    pub generics: Vec<Generic>,
    pub def: TypeDef,
    pub pos: Pos,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Generic {
    pub name: String,
    pub bound: Option<String>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum TypeDef {
    Private,
    New {
        base: Type,
        range: Option<(Expr, Expr)>,
    },
    Range(Expr, Expr),
    Delta {
        delta: Expr,
        range: (Expr, Expr),
    },
    Enum(Vec<Variant>),
    Record {
        layout: Option<Type>,
        fields: Vec<Field>,
        invariants: Vec<Expr>,
    },
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Variant {
    pub name: String,
    pub fields: Vec<(String, Type)>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Field {
    pub name: String,
    pub ty: Type,
    pub bits: Option<(String, String)>,
    pub pos: Pos,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ConstDecl {
    pub name: String,
    pub ty: Type,
    pub value: Expr,
    pub pos: Pos,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct FnDecl {
    pub sig: Signature,
    pub body: Option<Vec<Stmt>>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Signature {
    pub name: String,
    pub generics: Vec<Generic>,
    pub params: Vec<Param>,
    pub ret: Option<Type>,
    pub contracts: Vec<Contract>,
    pub pos: Pos,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Param {
    SelfParam { mutable: bool, by_ref: bool },
    Named { name: String, ty: Type },
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Contract {
    pub kind: ContractKind,
    pub expr: Expr,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ContractKind {
    Pre,
    Post,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TraitDecl {
    pub name: String,
    pub generics: Vec<Generic>,
    pub fns: Vec<FnDecl>,
    pub pos: Pos,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ImplDecl {
    pub generics: Vec<Generic>,
    pub trait_ty: Option<Type>,
    pub ty: Type,
    pub fns: Vec<FnDecl>,
    pub pos: Pos,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ProtectedDecl {
    pub name: String,
    pub fields: Vec<ConstDecl>,
    pub fns: Vec<FnDecl>,
    pub pos: Pos,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ChannelDecl {
    pub name: String,
    pub ty: Type,
    pub capacity: Expr,
    pub pos: Pos,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TaskDecl {
    pub name: String,
    pub stack: Option<String>,
    pub priority: Option<String>,
    pub body: Vec<Stmt>,
    pub pos: Pos,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct BridgeDecl {
    pub name: String,
    pub requires: Vec<Permission>,
    pub fns: Vec<Signature>,
    pub pos: Pos,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TestDecl {
    pub name: String,
    pub body: Vec<Stmt>,
    pub pos: Pos,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Type {
    pub pos: Pos,
    pub kind: TypeKind,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum TypeKind {
    Ref { mutable: bool, inner: Box<Type> },
    Array { inner: Box<Type>, len: Option<Expr> },
    Tuple(Vec<Type>),
    Bool,
    Name { parts: Vec<String>, args: Vec<Type> },
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Stmt {
    Let {
        pos: Pos,
        mutable: bool,
        pattern: Pattern,
        ty: Option<Type>,
        value: Expr,
    },
    Return {
        pos: Pos,
        value: Option<Expr>,
    },
    Break {
        pos: Pos,
    },
    Continue {
        pos: Pos,
    },
    If {
        pos: Pos,
        arms: Vec<(Expr, Vec<Stmt>)>,
        otherwise: Option<Vec<Stmt>>,
    },
    Match {
        pos: Pos,
        value: Expr,
        arms: Vec<MatchArm>,
    },
    Loop {
        pos: Pos,
        every: Option<Expr>,
        body: Vec<Stmt>,
    },
    While {
        pos: Pos,
        cond: Expr,
        body: Vec<Stmt>,
    },
    For {
        pos: Pos,
        pattern: Pattern,
        range: Expr,
        body: Vec<Stmt>,
    },
    Select {
        pos: Pos,
        arms: Vec<SelectArm>,
        within: (Expr, Vec<Stmt>),
    },
    Expr {
        pos: Pos,
        expr: Expr,
        assign: Option<(AssignOp, Expr)>,
    },
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct MatchArm {
    pub pos: Pos,
    pub pattern: Pattern,
    pub guard: Option<Expr>,
    pub body: Vec<Stmt>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SelectArm {
    pub pattern: Option<Pattern>,
    pub value: Expr,
    pub body: Vec<Stmt>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AssignOp {
    Set,
    Add,
    Sub,
    Mul,
    Div,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Pattern {
    Wild,
    Literal(Literal),
    Tuple(Vec<Pattern>),
    Name {
        parts: Vec<String>,
        args: Option<Vec<Pattern>>,
    },
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Expr {
    pub pos: Pos,
    pub paren: bool,
    pub kind: ExprKind,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ExprKind {
    Literal(Literal),
    SelfKw,
    Name(Vec<String>),
    Record {
        name: String,
        fields: Vec<(String, Expr, Pos)>,
    },
    Tuple(Vec<Expr>),
    Array(Vec<Expr>),
    Unary {
        op: UnaryOp,
        expr: Box<Expr>,
    },
    Binary {
        op: BinOp,
        left: Box<Expr>,
        right: Box<Expr>,
    },
    Field {
        base: Box<Expr>,
        name: String,
    },
    TupleField {
        base: Box<Expr>,
        index: String,
    },
    Index {
        base: Box<Expr>,
        index: Index,
    },
    Call {
        callee: Box<Expr>,
        args: Vec<Arg>,
    },
    Try(Box<Expr>),
    Range {
        start: Box<Expr>,
        end: Option<Box<Expr>>,
    },
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Index {
    Expr(Box<Expr>),
    Range(Box<Expr>, Box<Expr>),
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Arg {
    pub name: Option<String>,
    pub value: Expr,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Literal {
    Int(String),
    Decimal(String),
    Duration(String),
    String(String),
    True,
    False,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum UnaryOp {
    Neg,
    BitNot,
    Deref,
    Ref,
    RefMut,
    Not,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum BinOp {
    Or,
    And,
    Eq,
    Ne,
    Lt,
    Le,
    Gt,
    Ge,
    BitOr,
    BitXor,
    BitAnd,
    Shl,
    Shr,
    Add,
    Sub,
    Mul,
    Div,
    Rem,
}
