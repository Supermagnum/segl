use crate::ast::*;
use crate::error::Error;
use crate::lex::{lex, Kind, Token};
use crate::MAX_NESTING;

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ParseOk {
    pub file: File,
}

pub fn parse_bytes(path: &str, bytes: &[u8]) -> Result<ParseOk, Vec<Error>> {
    let path = path.to_string();
    let bytes = bytes.to_vec();
    match std::thread::Builder::new()
        .stack_size(16 * 1024 * 1024)
        .spawn(move || parse_bytes_inner(&path, &bytes))
    {
        Ok(handle) => handle
            .join()
            .unwrap_or_else(|_| Err(vec![Error::new("", "parser stopped", "", 1, 1)])),
        Err(_) => Err(vec![Error::new("", "parser stopped", "", 1, 1)]),
    }
}

fn parse_bytes_inner(path: &str, bytes: &[u8]) -> Result<ParseOk, Vec<Error>> {
    let tokens = lex(path, bytes)?;
    let mut p = Parser {
        path: path.to_string(),
        tokens,
        i: 0,
        nest: 0,
        peak: 0,
        in_expr: false,
    };
    match p.parse_file() {
        Ok(file) => Ok(ParseOk { file }),
        Err(e) => Err(vec![e]),
    }
}

struct Parser {
    path: String,
    tokens: Vec<Token>,
    i: usize,
    nest: usize,
    peak: usize,
    in_expr: bool,
}

impl Parser {
    fn err(&self, message: impl Into<String>) -> Error {
        let (line, column) = self.pos();
        Error::new("E0001", message, self.path.clone(), line, column)
    }

    fn pos(&self) -> (u32, u32) {
        self.tokens
            .get(self.i)
            .map(|t| (t.line, t.column))
            .or_else(|| self.tokens.last().map(|t| (t.line, t.column)))
            .unwrap_or((1, 1))
    }

    fn here(&self) -> Pos {
        let (line, column) = self.pos();
        Pos { line, column }
    }

    fn expr(&self, pos: Pos, kind: ExprKind) -> Expr {
        Expr {
            pos,
            paren: false,
            kind,
        }
    }

    fn ty(&self, pos: Pos, kind: TypeKind) -> Type {
        Type { pos, kind }
    }

    fn peek(&self) -> Option<&Token> {
        self.tokens.get(self.i)
    }

    fn kind(&self) -> Option<&Kind> {
        self.peek().map(|t| &t.kind)
    }

    fn at_end(&self) -> bool {
        self.i >= self.tokens.len()
    }

    fn bump(&mut self) -> Option<Token> {
        if self.at_end() {
            None
        } else {
            let t = self.tokens[self.i].clone();
            self.i += 1;
            Some(t)
        }
    }

    fn skip_nl(&mut self) {
        while matches!(self.kind(), Some(Kind::Nl)) {
            self.bump();
        }
    }

    fn eat_nl(&mut self) -> Result<(), Error> {
        if matches!(self.kind(), Some(Kind::Nl)) {
            self.bump();
            self.skip_nl();
            Ok(())
        } else if self.at_end() {
            Ok(())
        } else {
            Err(self.err("expected end of line"))
        }
    }

    fn enter(&mut self) -> Result<(), Error> {
        self.nest += 1;
        if self.nest > MAX_NESTING {
            let (line, column) = self.pos();
            return Err(Error::new(
                "E1002",
                "nesting is deeper than 256",
                self.path.clone(),
                line,
                column,
            ));
        }
        Ok(())
    }

    fn leave(&mut self) {
        self.nest = self.nest.saturating_sub(1);
    }

    fn eat_kw(&mut self, kw: &str) -> Result<(), Error> {
        match self.kind() {
            Some(Kind::Keyword(k)) if *k == kw => {
                self.bump();
                Ok(())
            }
            _ => Err(self.err(format!("expected {kw}"))),
        }
    }

    fn at_gt(&self) -> bool {
        self.check_sym(">") || self.check_sym(">>")
    }

    fn eat_gt(&mut self) -> Result<(), Error> {
        if self.check_sym(">") {
            self.bump();
            return Ok(());
        }
        if self.check_sym(">>") {
            if let Some(tok) = self.tokens.get_mut(self.i) {
                tok.kind = Kind::Symbol(">");
                tok.column += 1;
            }
            return Ok(());
        }
        Err(self.err("expected >"))
    }

    fn eat_sym(&mut self, s: &str) -> Result<(), Error> {
        match self.kind() {
            Some(Kind::Symbol(k)) if *k == s => {
                self.bump();
                Ok(())
            }
            _ => Err(self.err(format!("expected {s}"))),
        }
    }

    fn eat_name(&mut self) -> Result<String, Error> {
        match self.kind() {
            Some(Kind::Name(n)) => {
                let n = n.clone();
                self.bump();
                Ok(n)
            }
            Some(Kind::Keyword(k)) if *k == "bool" => {
                self.bump();
                Ok("bool".to_string())
            }
            _ => Err(self.err("expected a name")),
        }
    }

    fn eat_name_or_keyword(&mut self) -> Result<String, Error> {
        match self.kind() {
            Some(Kind::Name(n)) => {
                let n = n.clone();
                self.bump();
                Ok(n)
            }
            Some(Kind::Keyword(k)) => {
                let k = (*k).to_string();
                self.bump();
                Ok(k)
            }
            _ => Err(self.err("expected a name")),
        }
    }

    fn check_kw(&self, kw: &str) -> bool {
        matches!(self.kind(), Some(Kind::Keyword(k)) if *k == kw)
    }

    fn check_sym(&self, s: &str) -> bool {
        matches!(self.kind(), Some(Kind::Symbol(k)) if *k == s)
    }

    fn parse_file(&mut self) -> Result<File, Error> {
        self.skip_nl();
        let pos = self.here();
        self.eat_kw("container")?;
        let kind = if self.check_kw("body") {
            self.bump();
            FileKind::Body
        } else {
            FileKind::Spec
        };
        let name = self.eat_name()?;
        let mut version = None;
        if kind == FileKind::Spec {
            self.eat_kw("version")?;
            version = Some(self.parse_semver()?);
        }
        self.eat_nl()?;
        let mut clauses = Vec::new();
        let mut clause_pos = Vec::new();
        if kind == FileKind::Spec {
            loop {
                self.skip_nl();
                if self.check_kw("profile") || self.check_kw("requires") || self.check_kw("use") {
                    clause_pos.push(self.here());
                    clauses.push(self.parse_clause()?);
                    self.eat_nl()?;
                } else {
                    break;
                }
            }
        }
        let mut decls = Vec::new();
        loop {
            self.skip_nl();
            if self.check_kw("end") || self.at_end() {
                break;
            }
            decls.push(self.parse_decl(kind == FileKind::Body)?);
            self.eat_nl()?;
        }
        self.eat_kw("end")?;
        self.skip_nl();
        if !self.at_end() {
            return Err(self.err("unexpected input after end"));
        }
        Ok(File {
            kind,
            name,
            version,
            clauses,
            clause_pos,
            decls,
            pos,
        })
    }

    fn parse_semver(&mut self) -> Result<String, Error> {
        if let Some(Kind::Decimal(s)) = self.kind() {
            let s = s.clone();
            self.bump();
            self.eat_sym(".")?;
            let c = self.eat_int()?;
            return Ok(format!("{s}.{c}"));
        }
        let a = self.eat_int()?;
        self.eat_sym(".")?;
        let b = self.eat_int()?;
        self.eat_sym(".")?;
        let c = self.eat_int()?;
        Ok(format!("{a}.{b}.{c}"))
    }

    fn parse_minver(&mut self) -> Result<String, Error> {
        match self.kind() {
            Some(Kind::Decimal(s)) => {
                let s = s.clone();
                self.bump();
                Ok(s)
            }
            Some(Kind::Int(_)) => {
                let a = self.eat_int()?;
                self.eat_sym(".")?;
                let b = self.eat_int()?;
                Ok(format!("{a}.{b}"))
            }
            _ => Err(self.err("expected a version")),
        }
    }

    fn eat_int(&mut self) -> Result<String, Error> {
        match self.kind() {
            Some(Kind::Int(s)) => {
                let s = s.clone();
                self.bump();
                Ok(s)
            }
            _ => Err(self.err("expected an integer")),
        }
    }

    fn parse_clause(&mut self) -> Result<Clause, Error> {
        if self.check_kw("profile") {
            self.bump();
            let name = self.eat_name()?;
            if name != "embedded" && name != "server" {
                return Err(self.err("profile must be embedded or server"));
            }
            return Ok(Clause::Profile(name));
        }
        if self.check_kw("requires") {
            self.bump();
            return Ok(Clause::Requires(self.parse_permission()?));
        }
        self.eat_kw("use")?;
        let name = self.eat_name()?;
        let minver = self.parse_minver()?;
        self.eat_kw("signed_by")?;
        let signer = match self.kind() {
            Some(Kind::String(s)) => {
                let s = s.clone();
                self.bump();
                s
            }
            _ => return Err(self.err("expected a string")),
        };
        Ok(Clause::Use {
            name,
            minver,
            signer,
        })
    }

    fn parse_permission(&mut self) -> Result<Permission, Error> {
        let mut parts = vec![self.eat_name()?];
        while self.check_sym(".") {
            self.bump();
            // X9: `crypto.use`.
            if cfg!(feature = "test-signing") && parts == ["crypto"] && self.check_kw("use") {
                parts.push(self.eat_name_or_keyword()?);
                continue;
            }
            parts.push(self.eat_name()?);
        }
        let mut args = Vec::new();
        if self.check_sym("(") {
            self.bump();
            if !self.check_sym(")") {
                loop {
                    let n = self.eat_name()?;
                    self.eat_sym("=>")?;
                    let e = self.parse_expr()?;
                    args.push((n, e));
                    if self.check_sym(",") {
                        self.bump();
                    } else {
                        break;
                    }
                }
            }
            self.eat_sym(")")?;
        }
        Ok(Permission { parts, args })
    }

    fn parse_decl(&mut self, body_file: bool) -> Result<Decl, Error> {
        if self.check_kw("type") {
            return Ok(Decl::Type(self.parse_type_decl()?));
        }
        if self.check_kw("const") {
            return Ok(Decl::Const(self.parse_const()?));
        }
        if self.check_kw("fn") {
            return Ok(Decl::Fn(self.parse_fn(body_file)?));
        }
        if self.check_kw("trait") {
            return Ok(Decl::Trait(self.parse_trait()?));
        }
        if self.check_kw("impl") {
            return Ok(Decl::Impl(self.parse_impl(body_file)?));
        }
        if self.check_kw("protected") {
            return Ok(Decl::Protected(self.parse_protected()?));
        }
        if self.check_kw("task") {
            return Ok(Decl::Task(self.parse_task()?));
        }
        if self.check_kw("bridge") {
            return Ok(Decl::Bridge(self.parse_bridge()?));
        }
        if self.check_kw("test") {
            return Ok(Decl::Test(self.parse_test()?));
        }
        if matches!(self.kind(), Some(Kind::Name(n)) if n == "channel") {
            return Ok(Decl::Channel(self.parse_channel()?));
        }
        Err(self.err("expected a declaration"))
    }

    fn parse_generics(&mut self) -> Result<Vec<Generic>, Error> {
        if !self.check_sym("<") {
            return Ok(Vec::new());
        }
        self.bump();
        self.skip_nl();
        let mut gs = Vec::new();
        loop {
            let name = self.eat_name()?;
            let mut bound = None;
            if self.check_sym(":") {
                self.bump();
                let mut b = self.eat_name()?;
                while self.check_sym("+") {
                    self.bump();
                    b.push('+');
                    b.push_str(&self.eat_name()?);
                }
                bound = Some(b);
            }
            gs.push(Generic { name, bound });
            if self.check_sym(",") {
                self.bump();
                self.skip_nl();
            } else {
                break;
            }
        }
        self.skip_nl();
        self.eat_gt()?;
        Ok(gs)
    }

    fn parse_type_decl(&mut self) -> Result<TypeDecl, Error> {
        let (line, column) = self.pos();
        self.eat_kw("type")?;
        let name = self.eat_name()?;
        let generics = self.parse_generics()?;
        self.eat_kw("is")?;
        let def = self.parse_type_def()?;
        Ok(TypeDecl {
            name,
            generics,
            def,
            pos: Pos { line, column },
        })
    }

    fn parse_type_def(&mut self) -> Result<TypeDef, Error> {
        if self.check_kw("private") {
            self.bump();
            return Ok(TypeDef::Private);
        }
        if self.check_kw("new") {
            self.bump();
            let base = self.parse_type()?;
            let range = if self.check_kw("range") {
                self.bump();
                Some(self.parse_bounds()?)
            } else {
                None
            };
            return Ok(TypeDef::New { base, range });
        }
        if self.check_kw("range") {
            self.bump();
            let (a, b) = self.parse_bounds()?;
            return Ok(TypeDef::Range(a, b));
        }
        if self.check_kw("delta") {
            self.bump();
            let delta = self.parse_expr()?;
            self.eat_kw("range")?;
            let range = self.parse_bounds()?;
            return Ok(TypeDef::Delta { delta, range });
        }
        if self.check_kw("enum") {
            self.bump();
            self.eat_nl()?;
            let mut variants = Vec::new();
            loop {
                self.skip_nl();
                if self.check_kw("end") {
                    break;
                }
                variants.push(self.parse_variant()?);
                self.eat_nl()?;
            }
            self.eat_kw("end")?;
            return Ok(TypeDef::Enum(variants));
        }
        if self.check_kw("record") {
            self.bump();
            let layout = if self.check_kw("layout") {
                self.bump();
                Some(self.parse_type()?)
            } else {
                None
            };
            self.eat_nl()?;
            let mut fields = Vec::new();
            let mut invariants = Vec::new();
            loop {
                self.skip_nl();
                if self.check_kw("end") {
                    break;
                }
                if self.check_kw("invariant") {
                    self.bump();
                    invariants.push(self.parse_expr()?);
                    self.eat_nl()?;
                    continue;
                }
                fields.push(self.parse_field()?);
                self.eat_nl()?;
            }
            self.eat_kw("end")?;
            return Ok(TypeDef::Record {
                layout,
                fields,
                invariants,
            });
        }
        Err(self.err("expected a type definition"))
    }

    fn parse_bounds(&mut self) -> Result<(Expr, Expr), Error> {
        let a = self.parse_expr()?;
        self.eat_sym("..")?;
        let b = self.parse_expr()?;
        Ok((a, b))
    }

    fn parse_variant(&mut self) -> Result<Variant, Error> {
        let name = self.eat_name()?;
        let mut fields = Vec::new();
        if self.check_sym("(") {
            self.bump();
            if !self.check_sym(")") {
                loop {
                    let n = self.eat_name()?;
                    self.eat_sym(":")?;
                    let t = self.parse_type()?;
                    fields.push((n, t));
                    if self.check_sym(",") {
                        self.bump();
                    } else {
                        break;
                    }
                }
            }
            self.eat_sym(")")?;
        }
        Ok(Variant { name, fields })
    }

    fn parse_field(&mut self) -> Result<Field, Error> {
        let pos = self.here();
        let name = self.eat_name()?;
        self.eat_sym(":")?;
        let ty = self.parse_type()?;
        let bits = if self.check_kw("at") {
            self.bump();
            let a = self.eat_int()?;
            self.eat_sym("..")?;
            let b = self.eat_int()?;
            Some((a, b))
        } else {
            None
        };
        Ok(Field {
            name,
            ty,
            bits,
            pos,
        })
    }

    fn parse_const(&mut self) -> Result<ConstDecl, Error> {
        let (line, column) = self.pos();
        self.eat_kw("const")?;
        let name = self.eat_name()?;
        self.eat_sym(":")?;
        let ty = self.parse_type()?;
        self.eat_sym(":=")?;
        let value = self.parse_expr()?;
        Ok(ConstDecl {
            name,
            ty,
            value,
            pos: Pos { line, column },
        })
    }

    fn parse_fn(&mut self, need_body: bool) -> Result<FnDecl, Error> {
        let sig = self.parse_signature()?;
        let save = self.i;
        self.skip_nl();
        let body = if self.check_kw("is") {
            self.bump();
            self.eat_nl()?;
            Some(self.parse_block(&["end"])?)
        } else if need_body {
            return Err(self.err("expected is"));
        } else {
            self.i = save;
            None
        };
        if body.is_some() {
            self.eat_kw("end")?;
        }
        Ok(FnDecl { sig, body })
    }

    fn parse_signature(&mut self) -> Result<Signature, Error> {
        let (line, column) = self.pos();
        self.eat_kw("fn")?;
        let name = self.eat_name()?;
        let generics = self.parse_generics()?;
        self.eat_sym("(")?;
        let mut params = Vec::new();
        if !self.check_sym(")") {
            loop {
                params.push(self.parse_param()?);
                if self.check_sym(",") {
                    self.bump();
                } else {
                    break;
                }
            }
        }
        self.eat_sym(")")?;
        let ret = if self.check_sym("->") {
            self.bump();
            Some(self.parse_type()?)
        } else {
            None
        };
        let mut contracts = Vec::new();
        loop {
            let save = self.i;
            self.skip_nl();
            if self.check_kw("pre") {
                self.bump();
                contracts.push(Contract {
                    kind: ContractKind::Pre,
                    expr: self.parse_expr()?,
                });
            } else if self.check_kw("post") {
                self.bump();
                contracts.push(Contract {
                    kind: ContractKind::Post,
                    expr: self.parse_expr()?,
                });
            } else {
                self.i = save;
                break;
            }
        }
        Ok(Signature {
            name,
            generics,
            params,
            ret,
            contracts,
            pos: Pos { line, column },
        })
    }

    fn parse_param(&mut self) -> Result<Param, Error> {
        if self.check_sym("&") {
            self.bump();
            let mutable = if self.check_kw("mut") {
                self.bump();
                true
            } else {
                false
            };
            self.eat_kw("self")?;
            return Ok(Param::SelfParam {
                mutable,
                by_ref: true,
            });
        }
        if self.check_kw("self") {
            self.bump();
            return Ok(Param::SelfParam {
                mutable: false,
                by_ref: false,
            });
        }
        let name = self.eat_name()?;
        self.eat_sym(":")?;
        let ty = self.parse_type()?;
        Ok(Param::Named { name, ty })
    }

    fn parse_trait(&mut self) -> Result<TraitDecl, Error> {
        let pos = self.here();
        self.eat_kw("trait")?;
        let name = self.eat_name()?;
        let generics = self.parse_generics()?;
        self.eat_nl()?;
        let mut fns = Vec::new();
        loop {
            self.skip_nl();
            if self.check_kw("end") {
                break;
            }
            fns.push(self.parse_fn(false)?);
            self.eat_nl()?;
        }
        self.eat_kw("end")?;
        Ok(TraitDecl {
            name,
            generics,
            fns,
            pos,
        })
    }

    fn parse_impl(&mut self, body_file: bool) -> Result<ImplDecl, Error> {
        let pos = self.here();
        self.eat_kw("impl")?;
        let generics = self.parse_generics()?;
        let first = self.parse_type()?;
        let (trait_ty, ty) = if self.check_kw("for") {
            self.bump();
            (Some(first), self.parse_type()?)
        } else {
            (None, first)
        };
        self.eat_nl()?;
        let mut fns = Vec::new();
        loop {
            self.skip_nl();
            if self.check_kw("end") {
                break;
            }
            fns.push(self.parse_fn(body_file)?);
            self.eat_nl()?;
        }
        self.eat_kw("end")?;
        Ok(ImplDecl {
            generics,
            trait_ty,
            ty,
            fns,
            pos,
        })
    }

    fn parse_protected(&mut self) -> Result<ProtectedDecl, Error> {
        let pos = self.here();
        self.eat_kw("protected")?;
        let name = self.eat_name()?;
        self.eat_kw("is")?;
        self.eat_nl()?;
        let mut fields = Vec::new();
        let mut fns = Vec::new();
        loop {
            self.skip_nl();
            if self.check_kw("end") {
                break;
            }
            if self.check_kw("fn") {
                fns.push(self.parse_fn(true)?);
                self.eat_nl()?;
            } else {
                let (line, column) = self.pos();
                let fname = self.eat_name()?;
                self.eat_sym(":")?;
                let ty = self.parse_type()?;
                self.eat_sym(":=")?;
                let value = self.parse_expr()?;
                fields.push(ConstDecl {
                    name: fname,
                    ty,
                    value,
                    pos: Pos { line, column },
                });
                self.eat_nl()?;
            }
        }
        self.eat_kw("end")?;
        Ok(ProtectedDecl {
            name,
            fields,
            fns,
            pos,
        })
    }

    fn parse_channel(&mut self) -> Result<ChannelDecl, Error> {
        let pos = self.here();
        self.bump();
        let name = self.eat_name()?;
        self.eat_sym(":")?;
        let ty = self.parse_type()?;
        if !matches!(self.kind(), Some(Kind::Name(n)) if n == "capacity") {
            return Err(self.err("expected capacity"));
        }
        self.bump();
        let capacity = self.parse_expr()?;
        Ok(ChannelDecl {
            name,
            ty,
            capacity,
            pos,
        })
    }

    fn parse_task(&mut self) -> Result<TaskDecl, Error> {
        let pos = self.here();
        self.eat_kw("task")?;
        let name = self.eat_name()?;
        let stack = if self.check_kw("stack") {
            self.bump();
            Some(self.eat_int()?)
        } else {
            None
        };
        let priority = if self.check_kw("priority") {
            self.bump();
            Some(self.eat_int()?)
        } else {
            None
        };
        self.eat_kw("is")?;
        self.eat_nl()?;
        let body = self.parse_block(&["end"])?;
        self.eat_kw("end")?;
        Ok(TaskDecl {
            name,
            stack,
            priority,
            body,
            pos,
        })
    }

    fn parse_bridge(&mut self) -> Result<BridgeDecl, Error> {
        let pos = self.here();
        self.eat_kw("bridge")?;
        let name = self.eat_name()?;
        self.eat_nl()?;
        let mut requires = Vec::new();
        loop {
            self.skip_nl();
            if self.check_kw("requires") {
                self.bump();
                requires.push(self.parse_permission()?);
                self.eat_nl()?;
            } else {
                break;
            }
        }
        let mut fns = Vec::new();
        loop {
            self.skip_nl();
            if self.check_kw("end") {
                break;
            }
            fns.push(self.parse_signature()?);
            self.eat_nl()?;
        }
        self.eat_kw("end")?;
        Ok(BridgeDecl {
            name,
            requires,
            fns,
            pos,
        })
    }

    fn parse_test(&mut self) -> Result<TestDecl, Error> {
        let pos = self.here();
        self.eat_kw("test")?;
        let name = match self.kind() {
            Some(Kind::String(s)) => {
                let s = s.clone();
                self.bump();
                s
            }
            _ => return Err(self.err("expected a test name")),
        };
        self.eat_kw("is")?;
        self.eat_nl()?;
        let body = self.parse_block(&["end"])?;
        self.eat_kw("end")?;
        Ok(TestDecl { name, body, pos })
    }

    fn parse_type(&mut self) -> Result<Type, Error> {
        self.parse_type_inner()
    }

    fn parse_type_inner(&mut self) -> Result<Type, Error> {
        let pos = self.here();
        if self.check_sym("&") {
            self.bump();
            let mutable = if self.check_kw("mut") {
                self.bump();
                true
            } else {
                false
            };
            self.enter()?;
            let inner = self.parse_type()?;
            self.leave();
            return Ok(self.ty(
                pos,
                TypeKind::Ref {
                    mutable,
                    inner: Box::new(inner),
                },
            ));
        }
        if self.check_sym("[") {
            self.enter()?;
            self.bump();
            let inner = self.parse_type()?;
            let len = if self.check_sym(";") {
                self.bump();
                Some(self.parse_expr()?)
            } else {
                None
            };
            self.eat_sym("]")?;
            self.leave();
            return Ok(self.ty(
                pos,
                TypeKind::Array {
                    inner: Box::new(inner),
                    len,
                },
            ));
        }
        if self.check_sym("(") {
            self.enter()?;
            self.bump();
            let mut ts = Vec::new();
            if !self.check_sym(")") {
                loop {
                    ts.push(self.parse_type()?);
                    if self.check_sym(",") {
                        self.bump();
                    } else {
                        break;
                    }
                }
            }
            self.eat_sym(")")?;
            self.leave();
            return Ok(self.ty(pos, TypeKind::Tuple(ts)));
        }
        if self.check_kw("bool") {
            self.bump();
            return Ok(self.ty(pos, TypeKind::Bool));
        }
        let mut parts = vec![self.eat_name()?];
        while self.check_sym(".") {
            self.bump();
            parts.push(self.eat_name()?);
        }
        let mut args = Vec::new();
        if self.check_sym("<") {
            self.enter()?;
            self.bump();
            self.skip_nl();
            if !self.at_gt() {
                loop {
                    args.push(self.parse_type()?);
                    if self.check_sym(",") {
                        self.bump();
                        self.skip_nl();
                    } else {
                        break;
                    }
                }
            }
            self.skip_nl();
            self.eat_gt()?;
            self.leave();
        }
        Ok(self.ty(pos, TypeKind::Name { parts, args }))
    }

    fn nested(&mut self, stops: &[&str]) -> Result<Vec<Stmt>, Error> {
        self.enter()?;
        let b = self.parse_block(stops)?;
        self.leave();
        Ok(b)
    }

    fn parse_block(&mut self, stops: &[&str]) -> Result<Vec<Stmt>, Error> {
        let mut stmts = Vec::new();
        loop {
            self.skip_nl();
            if self.at_end() {
                return Err(self.err("expected end"));
            }
            if stops.iter().any(|s| self.check_kw(s)) {
                break;
            }
            stmts.push(self.parse_stmt()?);
            if stops.iter().any(|s| self.check_kw(s)) {
                break;
            }
            self.eat_nl()?;
        }
        Ok(stmts)
    }

    fn parse_stmt(&mut self) -> Result<Stmt, Error> {
        let pos = self.here();
        if self.check_kw("let") {
            self.bump();
            let mutable = if self.check_kw("mut") {
                self.bump();
                true
            } else {
                false
            };
            let pattern = self.parse_pattern()?;
            let ty = if self.check_sym(":") {
                self.bump();
                Some(self.parse_type()?)
            } else {
                None
            };
            self.eat_sym(":=")?;
            let value = self.parse_expr()?;
            return Ok(Stmt::Let {
                pos,
                mutable,
                pattern,
                ty,
                value,
            });
        }
        if self.check_kw("return") {
            self.bump();
            if matches!(self.kind(), Some(Kind::Nl) | None) || self.check_kw("end") {
                return Ok(Stmt::Return { pos, value: None });
            }
            return Ok(Stmt::Return {
                pos,
                value: Some(self.parse_expr()?),
            });
        }
        if self.check_kw("break") {
            self.bump();
            return Ok(Stmt::Break { pos });
        }
        if self.check_kw("continue") {
            self.bump();
            return Ok(Stmt::Continue { pos });
        }
        if self.check_kw("if") {
            return self.parse_if();
        }
        if self.check_kw("match") {
            return self.parse_match();
        }
        if self.check_kw("loop") {
            self.bump();
            let every = if self.check_kw("every") {
                self.bump();
                Some(self.parse_expr()?)
            } else {
                None
            };
            self.eat_nl()?;
            let body = self.nested(&["end"])?;
            self.eat_kw("end")?;
            return Ok(Stmt::Loop { pos, every, body });
        }
        if self.check_kw("while") {
            self.bump();
            let cond = self.parse_expr()?;
            self.eat_kw("loop")?;
            self.eat_nl()?;
            let body = self.nested(&["end"])?;
            self.eat_kw("end")?;
            return Ok(Stmt::While { pos, cond, body });
        }
        if self.check_kw("for") {
            self.bump();
            let pattern = self.parse_pattern()?;
            self.eat_kw("in")?;
            let range = self.parse_range_expr()?;
            self.eat_kw("loop")?;
            self.eat_nl()?;
            let body = self.nested(&["end"])?;
            self.eat_kw("end")?;
            return Ok(Stmt::For {
                pos,
                pattern,
                range,
                body,
            });
        }
        if self.check_kw("select") {
            return self.parse_select();
        }
        let expr = self.parse_expr()?;
        let assign = if let Some(op) = self.assign_op() {
            self.bump();
            Some((op, self.parse_expr()?))
        } else {
            None
        };
        Ok(Stmt::Expr { pos, expr, assign })
    }

    fn assign_op(&self) -> Option<AssignOp> {
        match self.kind() {
            Some(Kind::Symbol(":=")) => Some(AssignOp::Set),
            Some(Kind::Symbol("+=")) => Some(AssignOp::Add),
            Some(Kind::Symbol("-=")) => Some(AssignOp::Sub),
            Some(Kind::Symbol("*=")) => Some(AssignOp::Mul),
            Some(Kind::Symbol("/=")) => Some(AssignOp::Div),
            _ => None,
        }
    }

    fn parse_if(&mut self) -> Result<Stmt, Error> {
        let pos = self.here();
        self.eat_kw("if")?;
        let mut arms = Vec::new();
        let cond = self.parse_expr()?;
        self.eat_kw("then")?;
        self.eat_nl()?;
        let body = self.nested(&["elsif", "else", "end"])?;
        arms.push((cond, body));
        while self.check_kw("elsif") {
            self.bump();
            let cond = self.parse_expr()?;
            self.eat_kw("then")?;
            self.eat_nl()?;
            let body = self.nested(&["elsif", "else", "end"])?;
            arms.push((cond, body));
        }
        let otherwise = if self.check_kw("else") {
            self.bump();
            self.eat_nl()?;
            Some(self.nested(&["end"])?)
        } else {
            None
        };
        self.eat_kw("end")?;
        Ok(Stmt::If {
            pos,
            arms,
            otherwise,
        })
    }

    fn parse_match(&mut self) -> Result<Stmt, Error> {
        let pos = self.here();
        self.eat_kw("match")?;
        let value = self.parse_expr()?;
        self.eat_kw("is")?;
        self.eat_nl()?;
        let mut arms = Vec::new();
        loop {
            self.skip_nl();
            if self.check_kw("end") {
                break;
            }
            self.eat_kw("when")?;
            let pos = self.here();
            let pattern = self.parse_pattern()?;
            let guard = if self.check_kw("if") {
                self.bump();
                Some(self.parse_expr()?)
            } else {
                None
            };
            self.eat_sym("=>")?;
            if matches!(self.kind(), Some(Kind::Nl)) {
                self.bump();
            }
            let body = self.nested(&["when", "end"])?;
            arms.push(MatchArm {
                pos,
                pattern,
                guard,
                body,
            });
        }
        self.eat_kw("end")?;
        Ok(Stmt::Match { pos, value, arms })
    }

    fn parse_select(&mut self) -> Result<Stmt, Error> {
        let pos = self.here();
        self.eat_kw("select")?;
        self.eat_nl()?;
        let mut arms = Vec::new();
        loop {
            self.skip_nl();
            if self.check_kw("within") {
                break;
            }
            self.eat_kw("when")?;
            let mut pattern = None;
            let save = self.i;
            if let Ok(p) = self.parse_pattern() {
                if self.check_sym(":=") {
                    self.bump();
                    pattern = Some(p);
                } else {
                    self.i = save;
                }
            } else {
                self.i = save;
            }
            let value = self.parse_expr()?;
            self.eat_sym("=>")?;
            if matches!(self.kind(), Some(Kind::Nl)) {
                self.bump();
            }
            let body = self.nested(&["when", "within"])?;
            arms.push(SelectArm {
                pattern,
                value,
                body,
            });
        }
        self.eat_kw("within")?;
        let wexpr = self.parse_expr()?;
        self.eat_sym("=>")?;
        if matches!(self.kind(), Some(Kind::Nl)) {
            self.bump();
        }
        let wbody = self.nested(&["end"])?;
        self.eat_kw("end")?;
        Ok(Stmt::Select {
            pos,
            arms,
            within: (wexpr, wbody),
        })
    }

    fn parse_pattern(&mut self) -> Result<Pattern, Error> {
        if self.check_sym("_") {
            self.bump();
            return Ok(Pattern::Wild);
        }
        if let Some(lit) = self.literal() {
            self.bump();
            return Ok(Pattern::Literal(lit));
        }
        if self.check_sym("(") {
            self.enter()?;
            self.bump();
            let mut ps = Vec::new();
            if !self.check_sym(")") {
                loop {
                    ps.push(self.parse_pattern()?);
                    if self.check_sym(",") {
                        self.bump();
                    } else {
                        break;
                    }
                }
            }
            self.eat_sym(")")?;
            self.leave();
            return Ok(Pattern::Tuple(ps));
        }
        let mut parts = vec![self.eat_name()?];
        while self.check_sym(".") {
            self.bump();
            parts.push(self.eat_name()?);
        }
        let args = if self.check_sym("(") {
            self.enter()?;
            self.bump();
            let mut ps = Vec::new();
            if !self.check_sym(")") {
                loop {
                    ps.push(self.parse_pattern()?);
                    if self.check_sym(",") {
                        self.bump();
                    } else {
                        break;
                    }
                }
            }
            self.eat_sym(")")?;
            self.leave();
            Some(ps)
        } else {
            None
        };
        Ok(Pattern::Name { parts, args })
    }

    fn literal(&self) -> Option<Literal> {
        match self.kind() {
            Some(Kind::Int(s)) => Some(Literal::Int(s.clone())),
            Some(Kind::Decimal(s)) => Some(Literal::Decimal(s.clone())),
            Some(Kind::Duration(s)) => Some(Literal::Duration(s.clone())),
            Some(Kind::String(s)) => Some(Literal::String(s.clone())),
            Some(Kind::Keyword("true")) => Some(Literal::True),
            Some(Kind::Keyword("false")) => Some(Literal::False),
            _ => None,
        }
    }

    fn parse_range_expr(&mut self) -> Result<Expr, Error> {
        let start = self.parse_expr()?;
        if self.check_sym("..") {
            let pos = start.pos.clone();
            self.bump();
            let end = self.parse_expr()?;
            return Ok(self.expr(
                pos,
                ExprKind::Range {
                    start: Box::new(start),
                    end: Some(Box::new(end)),
                },
            ));
        }
        Ok(start)
    }

    fn parse_expr(&mut self) -> Result<Expr, Error> {
        if self.in_expr {
            // Siblings do not add up, but the deepest one counts for the outer expression.
            let saved = self.nest;
            let e = self.parse_or()?;
            self.peak = self.peak.max(self.nest - saved);
            self.nest = saved;
            return Ok(e);
        }
        let saved = self.nest;
        self.in_expr = true;
        self.peak = 0;
        let e = self.parse_or()?;
        self.in_expr = false;
        self.nest = saved;
        Ok(e)
    }

    fn parse_or(&mut self) -> Result<Expr, Error> {
        let mut left = self.parse_and()?;
        while self.check_kw("or") {
            let pos = self.here();
            self.bump();
            self.enter()?;
            let right = self.parse_and()?;
            left = self.expr(
                pos,
                ExprKind::Binary {
                    op: BinOp::Or,
                    left: Box::new(left),
                    right: Box::new(right),
                },
            );
        }
        Ok(left)
    }

    fn parse_and(&mut self) -> Result<Expr, Error> {
        let mut left = self.parse_not()?;
        while self.check_kw("and") {
            let pos = self.here();
            self.bump();
            self.enter()?;
            let right = self.parse_not()?;
            left = self.expr(
                pos,
                ExprKind::Binary {
                    op: BinOp::And,
                    left: Box::new(left),
                    right: Box::new(right),
                },
            );
        }
        Ok(left)
    }

    fn parse_not(&mut self) -> Result<Expr, Error> {
        if self.check_kw("not") {
            let pos = self.here();
            self.bump();
            let expr = self.parse_cmp()?;
            return Ok(Expr {
                pos,
                paren: false,
                kind: ExprKind::Unary {
                    op: UnaryOp::Not,
                    expr: Box::new(expr),
                },
            });
        }
        self.parse_cmp()
    }

    fn parse_cmp(&mut self) -> Result<Expr, Error> {
        let left = self.parse_bit()?;
        let op = match self.kind() {
            Some(Kind::Symbol("==")) => Some(BinOp::Eq),
            Some(Kind::Symbol("!=")) => Some(BinOp::Ne),
            Some(Kind::Symbol("<")) => Some(BinOp::Lt),
            Some(Kind::Symbol("<=")) => Some(BinOp::Le),
            Some(Kind::Symbol(">")) => Some(BinOp::Gt),
            Some(Kind::Symbol(">=")) => Some(BinOp::Ge),
            _ => None,
        };
        if let Some(op) = op {
            let pos = self.here();
            self.bump();
            self.skip_nl();
            let right = self.parse_bit()?;
            if matches!(
                self.kind(),
                Some(Kind::Symbol("==" | "!=" | "<" | "<=" | ">" | ">="))
            ) {
                let (line, column) = self.pos();
                return Err(Error::new(
                    "E0001",
                    "comparisons do not chain",
                    self.path.clone(),
                    line,
                    column,
                ));
            }
            return Ok(self.expr(
                pos,
                ExprKind::Binary {
                    op,
                    left: Box::new(left),
                    right: Box::new(right),
                },
            ));
        }
        Ok(left)
    }

    fn parse_bit(&mut self) -> Result<Expr, Error> {
        let mut left = self.parse_shift()?;
        loop {
            let op = match self.kind() {
                Some(Kind::Symbol("|")) => BinOp::BitOr,
                Some(Kind::Symbol("^")) => BinOp::BitXor,
                Some(Kind::Symbol("&")) => BinOp::BitAnd,
                _ => break,
            };
            let pos = self.here();
            self.bump();
            self.enter()?;
            let right = self.parse_shift()?;
            left = self.expr(
                pos,
                ExprKind::Binary {
                    op,
                    left: Box::new(left),
                    right: Box::new(right),
                },
            );
        }
        Ok(left)
    }

    fn parse_shift(&mut self) -> Result<Expr, Error> {
        let mut left = self.parse_sum()?;
        loop {
            let op = match self.kind() {
                Some(Kind::Symbol("<<")) => BinOp::Shl,
                Some(Kind::Symbol(">>")) => BinOp::Shr,
                _ => break,
            };
            let pos = self.here();
            self.bump();
            self.enter()?;
            let right = self.parse_sum()?;
            left = self.expr(
                pos,
                ExprKind::Binary {
                    op,
                    left: Box::new(left),
                    right: Box::new(right),
                },
            );
        }
        Ok(left)
    }

    fn parse_sum(&mut self) -> Result<Expr, Error> {
        let mut left = self.parse_product()?;
        loop {
            let op = match self.kind() {
                Some(Kind::Symbol("+")) => BinOp::Add,
                Some(Kind::Symbol("-")) => BinOp::Sub,
                _ => break,
            };
            let pos = self.here();
            self.bump();
            self.enter()?;
            let right = self.parse_product()?;
            left = self.expr(
                pos,
                ExprKind::Binary {
                    op,
                    left: Box::new(left),
                    right: Box::new(right),
                },
            );
        }
        Ok(left)
    }

    fn parse_product(&mut self) -> Result<Expr, Error> {
        let mut left = self.parse_unary()?;
        loop {
            let op = match self.kind() {
                Some(Kind::Symbol("*")) => BinOp::Mul,
                Some(Kind::Symbol("/")) => BinOp::Div,
                Some(Kind::Symbol("%")) => BinOp::Rem,
                _ => break,
            };
            let pos = self.here();
            self.bump();
            self.enter()?;
            let right = self.parse_unary()?;
            left = self.expr(
                pos,
                ExprKind::Binary {
                    op,
                    left: Box::new(left),
                    right: Box::new(right),
                },
            );
        }
        Ok(left)
    }

    fn parse_unary(&mut self) -> Result<Expr, Error> {
        if matches!(self.kind(), Some(Kind::Symbol("-" | "~" | "*" | "&"))) {
            self.enter()?;
            let e = self.parse_unary_inner()?;
            self.leave();
            return Ok(e);
        }
        self.parse_unary_inner()
    }

    fn parse_unary_inner(&mut self) -> Result<Expr, Error> {
        if self.check_sym("-") {
            let pos = self.here();
            self.bump();
            let expr = self.parse_unary()?;
            return Ok(Expr {
                pos,
                paren: false,
                kind: ExprKind::Unary {
                    op: UnaryOp::Neg,
                    expr: Box::new(expr),
                },
            });
        }
        if self.check_sym("~") {
            let pos = self.here();
            self.bump();
            let expr = self.parse_unary()?;
            return Ok(Expr {
                pos,
                paren: false,
                kind: ExprKind::Unary {
                    op: UnaryOp::BitNot,
                    expr: Box::new(expr),
                },
            });
        }
        if self.check_sym("*") {
            let pos = self.here();
            self.bump();
            let expr = self.parse_unary()?;
            return Ok(Expr {
                pos,
                paren: false,
                kind: ExprKind::Unary {
                    op: UnaryOp::Deref,
                    expr: Box::new(expr),
                },
            });
        }
        if self.check_sym("&") {
            let pos = self.here();
            self.bump();
            let mutable = if self.check_kw("mut") {
                self.bump();
                true
            } else {
                false
            };
            let expr = self.parse_unary()?;
            return Ok(Expr {
                pos,
                paren: false,
                kind: ExprKind::Unary {
                    op: if mutable {
                        UnaryOp::RefMut
                    } else {
                        UnaryOp::Ref
                    },
                    expr: Box::new(expr),
                },
            });
        }
        self.parse_postfix()
    }

    fn parse_postfix(&mut self) -> Result<Expr, Error> {
        let outer = std::mem::take(&mut self.peak);
        let mut e = self.parse_primary()?;
        // Operators inside brackets still count toward the depth of the whole expression.
        self.nest += self.peak;
        self.peak = outer;
        loop {
            if matches!(self.kind(), Some(Kind::Symbol("." | "[" | "(" | "?"))) {
                self.enter()?;
            }
            if self.check_sym(".") {
                if matches!(e.kind, ExprKind::Literal(Literal::Decimal(_))) {
                    return Err(self.err("1.2.3 is a syntax error here"));
                }
                let pos = self.here();
                self.bump();
                if let Some(Kind::Int(n)) = self.kind() {
                    let n = n.clone();
                    self.bump();
                    e = self.expr(
                        pos,
                        ExprKind::TupleField {
                            base: Box::new(e),
                            index: n,
                        },
                    );
                    continue;
                }
                let name = if self.check_kw("new") {
                    // X9: only the built-in constructors use this name.
                    let builtin = !e.paren
                        && matches!(&e.kind, ExprKind::Name(p) if p.len() == 1 && matches!(p[0].as_str(), "Vec" | "String" | "Secret"));
                    if !builtin {
                        return Err(self.err("new is only allowed after . for built-in functions"));
                    }
                    self.eat_name_or_keyword()?
                } else {
                    self.eat_name()?
                };
                e = self.expr(
                    pos,
                    ExprKind::Field {
                        base: Box::new(e),
                        name,
                    },
                );
                continue;
            }
            if self.check_sym("[") {
                let pos = self.here();
                self.bump();
                let first = self.parse_expr()?;
                let index = if self.check_sym("..") {
                    self.bump();
                    let second = self.parse_expr()?;
                    Index::Range(Box::new(first), Box::new(second))
                } else {
                    Index::Expr(Box::new(first))
                };
                self.eat_sym("]")?;
                e = self.expr(
                    pos,
                    ExprKind::Index {
                        base: Box::new(e),
                        index,
                    },
                );
                continue;
            }
            if self.check_sym("(") {
                let pos = e.pos.clone();
                self.bump();
                let mut args = Vec::new();
                if !self.check_sym(")") {
                    loop {
                        args.push(self.parse_arg()?);
                        if self.check_sym(",") {
                            self.bump();
                        } else {
                            break;
                        }
                    }
                }
                self.eat_sym(")")?;
                e = self.expr(
                    pos,
                    ExprKind::Call {
                        callee: Box::new(e),
                        args,
                    },
                );
                continue;
            }
            if self.check_sym("?") {
                let pos = self.here();
                self.bump();
                e = self.expr(pos, ExprKind::Try(Box::new(e)));
                continue;
            }
            break;
        }
        Ok(e)
    }

    fn parse_arg(&mut self) -> Result<Arg, Error> {
        let save = self.i;
        if let Ok(name) = self.eat_name() {
            if self.check_sym(":") {
                self.bump();
                let value = self.parse_expr()?;
                return Ok(Arg {
                    name: Some(name),
                    value,
                });
            }
        }
        self.i = save;
        Ok(Arg {
            name: None,
            value: self.parse_expr()?,
        })
    }

    fn parse_primary(&mut self) -> Result<Expr, Error> {
        let pos = self.here();
        if let Some(lit) = self.literal() {
            self.bump();
            return Ok(self.expr(pos, ExprKind::Literal(lit)));
        }
        if self.check_kw("self") {
            self.bump();
            return Ok(self.expr(pos, ExprKind::SelfKw));
        }
        if self.check_sym("(") {
            self.enter()?;
            self.bump();
            if self.check_sym(")") {
                self.bump();
                self.leave();
                return Ok(self.expr(pos, ExprKind::Tuple(Vec::new())));
            }
            let first = self.parse_expr()?;
            if self.check_sym(",") {
                let mut es = vec![first];
                while self.check_sym(",") {
                    self.bump();
                    es.push(self.parse_expr()?);
                }
                self.eat_sym(")")?;
                self.leave();
                return Ok(self.expr(pos, ExprKind::Tuple(es)));
            }
            self.eat_sym(")")?;
            self.leave();
            let mut first = first;
            first.paren = true;
            return Ok(first);
        }
        if self.check_sym("[") {
            self.enter()?;
            self.bump();
            let mut es = Vec::new();
            if !self.check_sym("]") {
                loop {
                    es.push(self.parse_expr()?);
                    if self.check_sym(",") {
                        self.bump();
                    } else {
                        break;
                    }
                }
            }
            self.eat_sym("]")?;
            self.leave();
            return Ok(self.expr(pos, ExprKind::Array(es)));
        }
        if matches!(self.kind(), Some(Kind::Name(_))) {
            let mut name = self.eat_name()?;
            if self.check_sym(".") {
                // A record of a library (`D15`).
                let save = self.i;
                self.bump();
                match self.eat_name() {
                    Ok(n) if self.check_sym("{") => name = format!("{name}.{n}"),
                    _ => self.i = save,
                }
            }
            if self.check_sym("{") {
                self.enter()?;
                self.bump();
                let mut fields = Vec::new();
                if !self.check_sym("}") {
                    loop {
                        let at = self.here();
                        let n = self.eat_name()?;
                        self.eat_sym(":")?;
                        let v = self.parse_expr()?;
                        fields.push((n, v, at));
                        if self.check_sym(",") {
                            self.bump();
                        } else {
                            break;
                        }
                    }
                }
                self.eat_sym("}")?;
                self.leave();
                return Ok(self.expr(pos, ExprKind::Record { name, fields }));
            }
            let mut parts = vec![name];
            // Names with dots are parsed as postfix fields, so a bare name is enough.
            let _ = &mut parts;
            return Ok(self.expr(pos, ExprKind::Name(parts)));
        }
        Err(self.err("expected an expression"))
    }
}
