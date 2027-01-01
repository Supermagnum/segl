#![forbid(unsafe_code)]

use std::path::Path;

mod ast;
mod check;
mod codegen;
mod error;
mod interp;
mod lex;
mod lower;
pub mod native;
mod own;
mod parse;
mod project;
pub mod sir;
mod sircheck;

pub use ast::File;
pub use check::{check_path, Checked};
pub use error::Error;
pub use interp::{run_main, run_one, run_sir, End, TestResult};
pub use own::check_own;
pub use parse::{parse_bytes, ParseOk};
pub use sir::{Function, InstKind, Program};
pub use sircheck::{check_sir, INTERNAL};

pub const VERSION: &str = "0.7.0";
pub const MAX_SOURCE_BYTES: usize = 1_048_576;
pub const MAX_NESTING: usize = 256;
/// Deeper calls end the program with `F-POOL`.
pub const MAX_CALL_DEPTH: usize = 10_000;

/// Runs work on a stack large enough for the deepest accepted input.
pub fn on_big_stack<T: Send>(
    f: impl FnOnce() -> Result<T, Vec<Error>> + Send,
) -> Result<T, Vec<Error>> {
    let fail = || {
        vec![Error::new(
            INTERNAL,
            "the compiler stopped unexpectedly",
            "",
            1,
            1,
        )]
    };
    std::thread::scope(|s| {
        match std::thread::Builder::new()
            .stack_size(512 << 20)
            .spawn_scoped(s, f)
        {
            Ok(h) => h.join().unwrap_or_else(|_| Err(fail())),
            Err(_) => Err(fail()),
        }
    })
}

/// Checks types, lowers to SIR, checks the SIR and checks ownership.
pub fn compile(path: &Path) -> Result<Checked, Vec<Error>> {
    let c = check_path(path)?;
    check_sir(&c.program)?;
    on_big_stack(|| check_own(&c.program))?;
    Ok(c)
}

pub fn lower_path(path: &Path) -> Result<Program, Vec<Error>> {
    Ok(compile(path)?.program)
}

/// Refuses programs whose SIR uses features that cannot run yet.
pub fn runnable(prog: &Program) -> Result<(), Vec<Error>> {
    match prog.heap_use {
        Some(p) => Err(vec![Error::new(
            "",
            "not supported yet: Vec and String",
            prog.path.clone(),
            p.line,
            p.column,
        )]),
        None => Ok(()),
    }
}
