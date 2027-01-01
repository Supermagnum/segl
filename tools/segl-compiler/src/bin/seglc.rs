#![forbid(unsafe_code)]

use std::env;
use std::fs;
use std::path::Path;
use std::process::{Command, ExitCode};

use segl_compiler::{check_own, check_path, check_sir, lower_path, parse_bytes, run_one};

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
    match cmd.as_str() {
        "check" => cmd_check(&path),
        "emit-sir" => cmd_emit_sir(&path),
        "test" => cmd_test(&path),
        "build" => cmd_later(&path, "build"),
        _ => ExitCode::from(2),
    }
}

fn cmd_check(path: &str) -> ExitCode {
    match check_path(Path::new(path)) {
        Ok(checked) => match lower_path(Path::new(path)) {
            Ok(prog) => {
                if let Err(errs) = check_sir(&prog) {
                    return print_errs(&errs);
                }
                if let Err(errs) = check_own(&checked.spec, &checked.body, &prog) {
                    return print_errs(&errs);
                }
                eprintln!("{path}:1:1: not supported yet: contracts and later stages");
                ExitCode::from(1)
            }
            Err(errs) => print_errs(&errs),
        },
        Err(errs) => print_errs(&errs),
    }
}

fn cmd_emit_sir(path: &str) -> ExitCode {
    match checked_sir(path) {
        Ok(prog) => {
            print!("{}", prog.display());
            ExitCode::from(0)
        }
        Err(code) => code,
    }
}

fn cmd_test(path: &str) -> ExitCode {
    if let Ok(name) = env::var("SEGLC_TEST") {
        return run_named_test(path, &name);
    }
    let prog = match checked_sir(path) {
        Ok(p) => p,
        Err(code) => return code,
    };
    let tests: Vec<String> = prog
        .functions
        .iter()
        .filter(|f| f.is_test)
        .map(|f| f.name.clone())
        .collect();
    if tests.is_empty() {
        eprintln!("{path}:1:1: no test blocks");
        return ExitCode::from(1);
    }
    let exe = match env::current_exe() {
        Ok(p) => p,
        Err(e) => {
            eprintln!("{e}");
            return ExitCode::from(2);
        }
    };
    let mut failed = false;
    for name in tests {
        let out = Command::new(&exe)
            .args(["test", path])
            .env("SEGLC_TEST", &name)
            .output();
        match out {
            Ok(o) => {
                let err = String::from_utf8_lossy(&o.stderr);
                if !err.is_empty() {
                    eprint!("{err}");
                }
                if o.status.code() != Some(0) {
                    failed = true;
                }
            }
            Err(e) => {
                eprintln!("{e}");
                return ExitCode::from(2);
            }
        }
    }
    if failed {
        ExitCode::from(1)
    } else {
        ExitCode::from(0)
    }
}

fn run_named_test(path: &str, name: &str) -> ExitCode {
    let prog = match checked_sir(path) {
        Ok(p) => p,
        Err(code) => return code,
    };
    match run_one(&prog, name) {
        Ok(r) if r.ok => ExitCode::from(0),
        Ok(r) => {
            if let Some(f) = r.fault {
                eprintln!("{f}");
            }
            ExitCode::from(1)
        }
        Err(errs) => print_errs(&errs),
    }
}

fn cmd_later(path: &str, cmd: &str) -> ExitCode {
    let bytes = match fs::read(path) {
        Ok(b) => b,
        Err(e) => {
            eprintln!("{path}: {e}");
            return ExitCode::from(2);
        }
    };
    match parse_bytes(path, &bytes) {
        Ok(_) => {
            eprintln!("{path}:1:1: not supported yet: {cmd}");
            ExitCode::from(1)
        }
        Err(errs) => print_errs(&errs),
    }
}

fn checked_sir(path: &str) -> Result<segl_compiler::Program, ExitCode> {
    let checked = match check_path(Path::new(path)) {
        Ok(c) => c,
        Err(errs) => return Err(print_errs(&errs)),
    };
    let prog = match lower_path(Path::new(path)) {
        Ok(p) => p,
        Err(errs) => return Err(print_errs(&errs)),
    };
    if let Err(errs) = check_sir(&prog) {
        return Err(print_errs(&errs));
    }
    if let Err(errs) = check_own(&checked.spec, &checked.body, &prog) {
        return Err(print_errs(&errs));
    }
    Ok(prog)
}

fn print_errs(errs: &[segl_compiler::Error]) -> ExitCode {
    for e in errs {
        eprintln!("{}", e.display_line());
    }
    ExitCode::from(1)
}
