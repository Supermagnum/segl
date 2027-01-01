#![forbid(unsafe_code)]

mod ast;
mod check;
mod error;
mod interp;
mod lex;
mod lower;
mod own;
mod parse;
mod sir;
mod sircheck;

pub use ast::File;
pub use check::{check_path, Checked};
pub use error::Error;
pub use interp::{run_one, run_sir, TestResult};
pub use lower::{lower_checked, lower_path};
pub use own::{check_own, check_own_path};
pub use parse::{parse_bytes, ParseOk};
pub use sir::{Function, InstKind, Program};
pub use sircheck::check_sir;

pub const VERSION: &str = "0.7.0";
pub const MAX_SOURCE_BYTES: usize = 1_048_576;
pub const MAX_NESTING: usize = 256;
