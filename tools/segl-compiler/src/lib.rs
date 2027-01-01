#![forbid(unsafe_code)]

mod ast;
mod check;
mod error;
mod lex;
mod parse;

pub use ast::File;
pub use check::{check_path, Checked};
pub use error::Error;
pub use parse::{parse_bytes, ParseOk};

pub const VERSION: &str = "0.7.0";
pub const MAX_SOURCE_BYTES: usize = 1_048_576;
pub const MAX_NESTING: usize = 256;
