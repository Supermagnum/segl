use crate::error::Error;
use crate::MAX_SOURCE_BYTES;

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Kind {
    Nl,
    Name(String),
    Keyword(&'static str),
    Int(String),
    Decimal(String),
    Duration(String),
    String(String),
    Symbol(&'static str),
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Token {
    pub kind: Kind,
    pub line: u32,
    pub column: u32,
}

const KEYWORDS: &[&str] = &[
    "all",
    "and",
    "any",
    "at",
    "body",
    "bool",
    "break",
    "bridge",
    "const",
    "container",
    "continue",
    "delta",
    "elsif",
    "else",
    "end",
    "enum",
    "every",
    "false",
    "fn",
    "for",
    "if",
    "impl",
    "in",
    "invariant",
    "is",
    "layout",
    "let",
    "loop",
    "match",
    "mut",
    "new",
    "not",
    "or",
    "post",
    "pre",
    "priority",
    "private",
    "profile",
    "protected",
    "range",
    "record",
    "requires",
    "return",
    "select",
    "self",
    "signed_by",
    "stack",
    "task",
    "test",
    "then",
    "trait",
    "true",
    "type",
    "use",
    "version",
    "when",
    "while",
    "within",
];

fn is_bidi(c: char) -> bool {
    matches!(
        c,
        '\u{061C}'
            | '\u{200E}'
            | '\u{200F}'
            | '\u{202A}'..='\u{202E}'
            | '\u{2066}'..='\u{2069}'
    )
}

pub fn lex(path: &str, bytes: &[u8]) -> Result<Vec<Token>, Vec<Error>> {
    if bytes.len() > MAX_SOURCE_BYTES {
        return Err(vec![Error::new(
            "E1001",
            "source file is larger than 1 MiB",
            path,
            1,
            1,
        )]);
    }
    if bytes.starts_with(&[0xEF, 0xBB, 0xBF]) {
        return Err(vec![Error::new(
            "E0002",
            "byte order mark is not allowed",
            path,
            1,
            1,
        )]);
    }
    let text = match std::str::from_utf8(bytes) {
        Ok(t) => t,
        Err(e) => {
            let (line, column) = utf8_pos(bytes, e.valid_up_to());
            return Err(vec![Error::new(
                "E0002",
                "source is not valid UTF-8",
                path,
                line,
                column,
            )]);
        }
    };
    Lexer {
        path: path.to_string(),
        chars: text.chars().collect(),
        i: 0,
        line: 1,
        column: 1,
    }
    .run()
}

fn utf8_pos(bytes: &[u8], up_to: usize) -> (u32, u32) {
    let mut line = 1;
    let mut column = 1;
    let mut i = 0;
    while i < up_to && i < bytes.len() {
        if bytes[i] == b'\n' {
            line += 1;
            column = 1;
            i += 1;
        } else if bytes[i] == b'\r' && i + 1 < bytes.len() && bytes[i + 1] == b'\n' {
            line += 1;
            column = 1;
            i += 2;
        } else {
            column += 1;
            i += 1;
        }
    }
    (line, column)
}

struct Lexer {
    path: String,
    chars: Vec<char>,
    i: usize,
    line: u32,
    column: u32,
}

impl Lexer {
    fn err(&self, code: &'static str, message: impl Into<String>) -> Vec<Error> {
        vec![Error::new(
            code,
            message,
            self.path.clone(),
            self.line,
            self.column,
        )]
    }

    fn peek(&self) -> Option<char> {
        self.chars.get(self.i).copied()
    }

    fn peek2(&self) -> Option<char> {
        self.chars.get(self.i + 1).copied()
    }

    fn bump(&mut self) -> Option<char> {
        let c = self.peek()?;
        self.i += 1;
        if c == '\n' {
            self.line += 1;
            self.column = 1;
        } else {
            self.column += 1;
        }
        Some(c)
    }

    fn run(mut self) -> Result<Vec<Token>, Vec<Error>> {
        let mut tokens = Vec::new();
        loop {
            self.skip_space_tab();
            let line = self.line;
            let column = self.column;
            let Some(c) = self.peek() else {
                break;
            };
            if is_bidi(c) {
                return Err(self.err("E0002", "bidirectional control character"));
            }
            if c == '\r' {
                if self.peek2() == Some('\n') {
                    self.bump();
                    self.bump();
                    tokens.push(Token {
                        kind: Kind::Nl,
                        line,
                        column,
                    });
                    continue;
                }
                return Err(self.err("E0002", "lone CR is not allowed"));
            }
            if c == '\n' {
                self.bump();
                tokens.push(Token {
                    kind: Kind::Nl,
                    line,
                    column,
                });
                continue;
            }
            if c == '-' && self.peek2() == Some('-') {
                self.skip_comment()?;
                continue;
            }
            if c == '"' {
                tokens.push(self.string()?);
                continue;
            }
            if c.is_ascii_digit() {
                tokens.push(self.number()?);
                continue;
            }
            if c.is_ascii_alphabetic() {
                tokens.push(self.name_or_keyword());
                continue;
            }
            if !c.is_ascii() {
                return Err(self.err("E0002", "non-ASCII character outside a string"));
            }
            tokens.push(self.symbol()?);
        }
        self.filter_nl(tokens)
    }

    fn skip_space_tab(&mut self) {
        while matches!(self.peek(), Some(' ' | '\t')) {
            self.bump();
        }
    }

    fn skip_comment(&mut self) -> Result<(), Vec<Error>> {
        self.bump();
        self.bump();
        while let Some(c) = self.peek() {
            if is_bidi(c) {
                return Err(self.err("E0002", "bidirectional control character"));
            }
            if c == '\n' || c == '\r' {
                break;
            }
            self.bump();
        }
        Ok(())
    }

    fn name_or_keyword(&mut self) -> Token {
        let line = self.line;
        let column = self.column;
        let mut s = String::new();
        while let Some(c) = self.peek() {
            if c.is_ascii_alphanumeric() || c == '_' {
                s.push(c);
                self.bump();
            } else {
                break;
            }
        }
        if let Some(k) = KEYWORDS.iter().copied().find(|k| *k == s) {
            Token {
                kind: Kind::Keyword(k),
                line,
                column,
            }
        } else {
            Token {
                kind: Kind::Name(s),
                line,
                column,
            }
        }
    }

    fn number(&mut self) -> Result<Token, Vec<Error>> {
        let line = self.line;
        let column = self.column;
        if self.peek() == Some('0') && self.peek2() == Some('x') {
            self.bump();
            self.bump();
            let mut s = String::from("0x");
            let mut digits = 0;
            let mut last_us = false;
            while let Some(c) = self.peek() {
                if c.is_ascii_hexdigit() {
                    s.push(c);
                    self.bump();
                    digits += 1;
                    last_us = false;
                } else if c == '_' {
                    if digits == 0 || last_us {
                        return Err(self.err("E0001", "invalid underscore in integer"));
                    }
                    self.bump();
                    last_us = true;
                } else {
                    break;
                }
            }
            if digits == 0 || last_us {
                return Err(self.err("E0001", "invalid hexadecimal integer"));
            }
            return self.maybe_duration(Kind::Int(s), line, column);
        }
        if self.peek() == Some('0') && self.peek2() == Some('b') {
            self.bump();
            self.bump();
            let mut s = String::from("0b");
            let mut digits = 0;
            let mut last_us = false;
            while let Some(c) = self.peek() {
                if c == '0' || c == '1' {
                    s.push(c);
                    self.bump();
                    digits += 1;
                    last_us = false;
                } else if c == '_' {
                    if digits == 0 || last_us {
                        return Err(self.err("E0001", "invalid underscore in integer"));
                    }
                    self.bump();
                    last_us = true;
                } else {
                    break;
                }
            }
            if digits == 0 || last_us {
                return Err(self.err("E0001", "invalid binary integer"));
            }
            return self.maybe_duration(Kind::Int(s), line, column);
        }
        let mut s = String::new();
        let mut last_us = false;
        while let Some(c) = self.peek() {
            if c.is_ascii_digit() {
                s.push(c);
                self.bump();
                last_us = false;
            } else if c == '_' {
                if s.is_empty() || last_us {
                    return Err(self.err("E0001", "invalid underscore in integer"));
                }
                self.bump();
                last_us = true;
            } else {
                break;
            }
        }
        if last_us {
            return Err(self.err("E0001", "invalid underscore in integer"));
        }
        if self.peek() == Some('.') && self.peek2().is_some_and(|c| c.is_ascii_digit()) {
            s.push('.');
            self.bump();
            while let Some(c) = self.peek() {
                if c.is_ascii_digit() {
                    s.push(c);
                    self.bump();
                } else {
                    break;
                }
            }
            return Ok(Token {
                kind: Kind::Decimal(s),
                line,
                column,
            });
        }
        self.maybe_duration(Kind::Int(s), line, column)
    }

    fn maybe_duration(&mut self, kind: Kind, line: u32, column: u32) -> Result<Token, Vec<Error>> {
        let save_i = self.i;
        let save_line = self.line;
        let save_col = self.column;
        if self.peek() == Some(' ') {
            self.bump();
        }
        let unit = self.take_unit();
        if let Some(unit) = unit {
            let mut text = match kind {
                Kind::Int(s) => s,
                _ => unreachable!(),
            };
            if save_i != self.i && self.chars.get(save_i) == Some(&' ') {
                text.push(' ');
            }
            text.push_str(unit);
            return Ok(Token {
                kind: Kind::Duration(text),
                line,
                column,
            });
        }
        self.i = save_i;
        self.line = save_line;
        self.column = save_col;
        Ok(Token { kind, line, column })
    }

    fn take_unit(&mut self) -> Option<&'static str> {
        for unit in ["ns", "us", "ms", "s"] {
            let chars: Vec<char> = unit.chars().collect();
            if self.chars[self.i..].starts_with(&chars) {
                let after = self.chars.get(self.i + chars.len()).copied();
                if after.is_some_and(|c| c.is_ascii_alphanumeric() || c == '_') {
                    continue;
                }
                for _ in 0..chars.len() {
                    self.bump();
                }
                return Some(unit);
            }
        }
        None
    }

    fn string(&mut self) -> Result<Token, Vec<Error>> {
        let line = self.line;
        let column = self.column;
        self.bump();
        let mut s = String::new();
        loop {
            let Some(c) = self.peek() else {
                return Err(self.err("E0001", "unterminated string"));
            };
            if is_bidi(c) {
                return Err(self.err("E0002", "bidirectional control character"));
            }
            if c == '\n' || c == '\r' {
                return Err(self.err("E0001", "unterminated string"));
            }
            if c == '"' {
                self.bump();
                break;
            }
            if c == '\\' {
                self.bump();
                let Some(e) = self.peek() else {
                    return Err(self.err("E0001", "unterminated string"));
                };
                match e {
                    'n' => s.push('\n'),
                    't' => s.push('\t'),
                    '\\' => s.push('\\'),
                    '"' => s.push('"'),
                    '0' => s.push('\0'),
                    'x' => {
                        self.bump();
                        let h1 = self.peek();
                        self.bump();
                        let h2 = self.peek();
                        match (h1, h2) {
                            (Some(a), Some(b))
                                if a.is_ascii_hexdigit() && b.is_ascii_hexdigit() =>
                            {
                                self.bump();
                                let v = u8::from_str_radix(&format!("{a}{b}"), 16).unwrap();
                                if v > 0x7f {
                                    return Err(
                                        self.err("", "not supported yet: \\x escape above 7f")
                                    );
                                }
                                s.push(v as char);
                            }
                            _ => return Err(self.err("E0001", "invalid hex escape")),
                        }
                        continue;
                    }
                    _ => return Err(self.err("E0001", "invalid string escape")),
                }
                self.bump();
                continue;
            }
            s.push(c);
            self.bump();
        }
        Ok(Token {
            kind: Kind::String(s),
            line,
            column,
        })
    }

    fn symbol(&mut self) -> Result<Token, Vec<Error>> {
        let line = self.line;
        let column = self.column;
        let c = self.bump().unwrap();
        let two = self.peek();
        let kind = match (c, two) {
            (':', Some('=')) => {
                self.bump();
                Kind::Symbol(":=")
            }
            ('-', Some('>')) => {
                self.bump();
                Kind::Symbol("->")
            }
            ('=', Some('>')) => {
                self.bump();
                Kind::Symbol("=>")
            }
            ('=', Some('=')) => {
                self.bump();
                Kind::Symbol("==")
            }
            ('!', Some('=')) => {
                self.bump();
                Kind::Symbol("!=")
            }
            ('<', Some('=')) => {
                self.bump();
                Kind::Symbol("<=")
            }
            ('>', Some('=')) => {
                self.bump();
                Kind::Symbol(">=")
            }
            ('<', Some('<')) => {
                self.bump();
                Kind::Symbol("<<")
            }
            ('>', Some('>')) => {
                self.bump();
                Kind::Symbol(">>")
            }
            ('.', Some('.')) => {
                self.bump();
                Kind::Symbol("..")
            }
            ('+', Some('=')) => {
                self.bump();
                Kind::Symbol("+=")
            }
            ('-', Some('=')) => {
                self.bump();
                Kind::Symbol("-=")
            }
            ('*', Some('=')) => {
                self.bump();
                Kind::Symbol("*=")
            }
            ('/', Some('=')) => {
                self.bump();
                Kind::Symbol("/=")
            }
            ('(', _) => Kind::Symbol("("),
            (')', _) => Kind::Symbol(")"),
            ('[', _) => Kind::Symbol("["),
            (']', _) => Kind::Symbol("]"),
            ('{', _) => Kind::Symbol("{"),
            ('}', _) => Kind::Symbol("}"),
            (',', _) => Kind::Symbol(","),
            ('.', _) => Kind::Symbol("."),
            (':', _) => Kind::Symbol(":"),
            (';', _) => Kind::Symbol(";"),
            ('+', _) => Kind::Symbol("+"),
            ('-', _) => Kind::Symbol("-"),
            ('*', _) => Kind::Symbol("*"),
            ('/', _) => Kind::Symbol("/"),
            ('%', _) => Kind::Symbol("%"),
            ('<', _) => Kind::Symbol("<"),
            ('>', _) => Kind::Symbol(">"),
            ('|', _) => Kind::Symbol("|"),
            ('^', _) => Kind::Symbol("^"),
            ('&', _) => Kind::Symbol("&"),
            ('~', _) => Kind::Symbol("~"),
            ('_', _) => Kind::Symbol("_"),
            ('?', _) => Kind::Symbol("?"),
            _ => {
                return Err(vec![Error::new(
                    "E0001",
                    format!("unexpected character {c:?}"),
                    self.path.clone(),
                    line,
                    column,
                )])
            }
        };
        Ok(Token { kind, line, column })
    }

    fn filter_nl(&self, tokens: Vec<Token>) -> Result<Vec<Token>, Vec<Error>> {
        let mut out = Vec::new();
        let mut depth: i32 = 0;
        let mut prev: Option<Kind> = None;
        for (idx, tok) in tokens.iter().cloned().enumerate() {
            if tok.kind == Kind::Nl {
                if depth > 0 {
                    continue;
                }
                if prev.as_ref().is_some_and(ignored_after) {
                    let next = tokens.get(idx + 1).map(|t| &t.kind);
                    if continues_expression(next) {
                        continue;
                    }
                }
                if prev.is_none() || prev == Some(Kind::Nl) {
                    continue;
                }
                prev = Some(Kind::Nl);
                out.push(tok);
                continue;
            }
            if let Kind::Symbol(s) = tok.kind {
                match s {
                    "(" | "[" | "{" => depth += 1,
                    ")" | "]" | "}" => {
                        depth -= 1;
                        if depth < 0 {
                            return Err(vec![Error::new(
                                "E0001",
                                "unmatched closing delimiter",
                                self.path.clone(),
                                tok.line,
                                tok.column,
                            )]);
                        }
                    }
                    _ => {}
                }
            }
            prev = Some(tok.kind.clone());
            out.push(tok);
        }
        Ok(out)
    }
}

fn continues_expression(kind: Option<&Kind>) -> bool {
    match kind {
        Some(Kind::Name(_))
        | Some(Kind::Int(_))
        | Some(Kind::Decimal(_))
        | Some(Kind::Duration(_))
        | Some(Kind::String(_))
        | Some(Kind::Keyword("true" | "false" | "self" | "not" | "mut")) => true,
        Some(Kind::Symbol("-" | "~" | "*" | "&" | "(" | "[" | "{")) => true,
        _ => false,
    }
}

fn ignored_after(kind: &Kind) -> bool {
    match kind {
        Kind::Symbol(s) => matches!(
            *s,
            "," | ":="
                | "->"
                | "+"
                | "-"
                | "*"
                | "/"
                | "%"
                | "=="
                | "!="
                | "<="
                | ">="
                | "|"
                | "^"
                | "&"
                | "<<"
                | ">>"
                | ".."
                | "+="
                | "-="
                | "*="
                | "/="
        ),
        Kind::Keyword("and" | "or") => true,
        _ => false,
    }
}
