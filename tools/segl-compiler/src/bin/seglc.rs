#![forbid(unsafe_code)]

use std::env;
use std::fs;
use std::process::ExitCode;

use segl_compiler::parse_bytes;

fn main() -> ExitCode {
    let mut args = env::args().skip(1);
    let Some(cmd) = args.next() else {
        eprintln!("usage: seglc check|emit-sir|test|build <file.segl>");
        return ExitCode::from(2);
    };
    if !matches!(cmd.as_str(), "check" | "emit-sir" | "test" | "build") {
        eprintln!("unknown command");
        return ExitCode::from(2);
    }
    let Some(path) = args.next() else {
        eprintln!("missing source file");
        return ExitCode::from(2);
    };
    if args.next().is_some() {
        eprintln!("unexpected argument");
        return ExitCode::from(2);
    }
    let bytes = match fs::read(&path) {
        Ok(b) => b,
        Err(e) => {
            eprintln!("{path}: {e}");
            return ExitCode::from(2);
        }
    };
    match parse_bytes(&path, &bytes) {
        Ok(_) => {
            eprintln!("{path}:1:1: not supported yet: names, types and later stages");
            ExitCode::from(1)
        }
        Err(errs) => {
            for e in errs {
                eprintln!("{}", e.display_line());
            }
            ExitCode::from(1)
        }
    }
}
