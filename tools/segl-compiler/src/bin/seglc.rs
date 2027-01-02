#![forbid(unsafe_code)]

use std::env;
use std::path::Path;
use std::process::{Command, ExitCode};

use segl_compiler::sir::FnKind;
use segl_compiler::{check_previous, compile, run_one, Error, Program, INTERNAL};

fn usage(m: &str) -> ExitCode {
    eprintln!("{m}");
    eprintln!("usage: seglc check|emit-sir|test|build <folder or file>");
    eprintln!("       seglc new <name>");
    eprintln!("       seglc check --previous <specification file> <folder or file>");
    ExitCode::from(2)
}

fn main() -> ExitCode {
    let args: Vec<String> = match env::args_os().skip(1).map(|a| a.into_string()).collect() {
        Ok(a) => a,
        Err(_) => return usage("argument is not UTF-8"),
    };
    // Commands and options from section 14.5 that seglc does not have yet.
    let later = match args.iter().map(String::as_str).collect::<Vec<_>>()[..] {
        ["pack", p] => Some((p, "packing programs")),
        ["build", p, "--accel", "gpu"] => Some((p, "GPU support")),
        ["build", p, "--target", _] => Some((p, "--target")),
        _ => None,
    };
    if let Some((p, what)) = later {
        if !Path::new(p).exists() {
            eprintln!("{p}: no such file or folder");
            return ExitCode::from(2);
        }
        eprintln!("{p}:1:1: not supported yet: {what}");
        return ExitCode::from(1);
    }
    let (cmd, path, previous) = match args.as_slice() {
        [cmd, path] => (cmd, path, None),
        [cmd, o, old, path] | [cmd, path, o, old] if cmd == "check" && o == "--previous" => {
            (cmd, path, Some(old))
        }
        _ => return usage("expected a command and a path"),
    };
    if cmd == "new" {
        return match segl_compiler::new_project(path) {
            Ok(d) => {
                println!("created {}", d.display());
                ExitCode::SUCCESS
            }
            Err(e) => print_errs(&e),
        };
    }
    if !matches!(cmd.as_str(), "check" | "emit-sir" | "test" | "build") {
        return usage("unknown command");
    }
    for p in [Some(path), previous].into_iter().flatten() {
        if !Path::new(p).exists() {
            eprintln!("{p}: no such file or folder");
            return ExitCode::from(2);
        }
    }
    let checked = match compile(Path::new(path)) {
        Ok(c) => c,
        Err(e) => return print_errs(&e),
    };
    if cmd == "build" {
        return match segl_compiler::native::build(&checked) {
            Ok(out) => {
                println!("built {}", out.display());
                eprintln!("warning: this program is unsigned and not sandboxed");
                ExitCode::SUCCESS
            }
            Err(e) => print_errs(&e),
        };
    }
    let prog = checked.program;
    if cmd == "check" {
        match previous {
            Some(old) => {
                if let Err(e) = check_previous(Path::new(path), Path::new(old)) {
                    return print_errs(&e);
                }
            }
            None => eprintln!("note: C6 was not checked; use --previous <specification file>"),
        }
        return ExitCode::SUCCESS;
    }
    if cmd == "emit-sir" {
        print!("{}", prog.display());
        return ExitCode::SUCCESS;
    }
    cmd_test(path, &prog)
}

fn cmd_test(path: &str, prog: &Program) -> ExitCode {
    if let Ok(name) = env::var("SEGLC_TEST") {
        return match run_one(prog, &name) {
            Ok(r) if r.ok => ExitCode::SUCCESS,
            Ok(r) => {
                eprintln!("{}", r.fault.unwrap_or_default());
                ExitCode::from(1)
            }
            Err(e) => print_errs(&e),
        };
    }
    let tests: Vec<&str> = prog
        .functions
        .iter()
        .filter(|f| f.kind == FnKind::Test)
        .map(|f| f.name.as_str())
        .collect();
    if tests.is_empty() {
        eprintln!("{path}:1:1: no test blocks");
        return ExitCode::from(1);
    }
    let exe = match env::current_exe() {
        Ok(p) => p,
        Err(e) => {
            eprintln!("{e}");
            return ExitCode::from(5);
        }
    };
    let mut code = 0;
    for name in tests {
        match Command::new(&exe)
            .args(["test", path])
            .env("SEGLC_TEST", name)
            .output()
        {
            Ok(o) => {
                eprint!("{}", String::from_utf8_lossy(&o.stderr));
                match o.status.code() {
                    Some(0) => println!("ok: {name}"),
                    Some(1) => {
                        println!("failed: {name}");
                        code = code.max(1);
                    }
                    _ => {
                        eprintln!("internal error while running test {name}");
                        code = 5;
                    }
                }
            }
            Err(e) => {
                eprintln!("{e}");
                return ExitCode::from(5);
            }
        }
    }
    ExitCode::from(code)
}

fn print_errs(errs: &[Error]) -> ExitCode {
    let mut code = 1;
    for e in errs {
        if e.code == INTERNAL {
            code = 5;
            eprintln!(
                "{}:{}:{}: internal error: {}",
                e.path, e.line, e.column, e.message
            );
        } else {
            eprintln!("{}", e.display_line());
        }
    }
    ExitCode::from(code)
}
