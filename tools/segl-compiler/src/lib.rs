#![forbid(unsafe_code)]

use std::path::Path;

mod ast;
#[path = "../../build_record.rs"]
mod build_record;
mod check;
mod codegen;
#[cfg(feature = "test-signing")]
pub mod deps;
mod error;
mod interp;
#[path = "../../segl-rt/src/io.rs"]
#[allow(unexpected_cfgs)]
mod io;
#[path = "../../segl-rt/src/crypt.rs"]
#[allow(unexpected_cfgs)]
mod crypt;

/// Used by `io`, which is shared with the runtime.
fn compare(a: &[u8], b: &[u8]) -> i64 {
    a.cmp(b) as i64
}
mod lex;
mod lower;
pub mod native;
mod own;
mod parse;
mod project;
#[cfg(feature = "test-signing")]
pub mod rebuild;
mod recheck;
pub mod sir;
mod sircheck;

pub use ast::File;
pub use check::{check_path, check_previous, Checked};
pub use error::Error;
pub use interp::{run_in_order, run_main, run_one, run_sir, trace, End, Order, TestResult, Trace};
pub use own::check_own;
pub use parse::{parse_bytes, ParseOk};
pub use project::new_project;
pub use recheck::recheck;
pub use sir::{Function, InstKind, Program};
pub use sircheck::{check_sir, INTERNAL};

include!("../../version.rs");
pub const MAX_SOURCE_BYTES: usize = 1_048_576;
pub const MAX_NESTING: usize = 256;
/// Deeper calls end the program with `F-POOL`.
pub const MAX_CALL_DEPTH: usize = 10_000;
/// More elements in one `Vec` or bytes in one `String` is `F-POOL`.
pub const MAX_ITEMS: usize = 1 << 26;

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
    finish(check_path(path)?)
}

fn finish(c: Checked) -> Result<Checked, Vec<Error>> {
    check_sir(&c.program)?;
    on_big_stack(|| check_own(&c.program))?;
    on_big_stack(|| recheck(&c.program))?;
    Ok(c)
}

pub fn lower_path(path: &Path) -> Result<Program, Vec<Error>> {
    Ok(compile(path)?.program)
}
