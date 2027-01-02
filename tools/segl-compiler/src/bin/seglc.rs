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
    if cfg!(feature = "test-signing") {
        eprintln!("       seglc check|emit-sir|test|build|lock <folder> --policy <p> --root-key <k> --library <file>...");
        eprintln!("       seglc rebuild <folder> --container <file> --policy <p> --root-key <k> [--library <file>]...");
        eprintln!(
            "       seglc lock also takes --allow-new-signer <name> and --allow-downgrade <name>"
        );
    }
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
    if let [cmd, rest @ ..] = args.as_slice() {
        if cmd == "rebuild" {
            return rebuild(rest);
        }
    }
    if let [cmd, path, rest @ ..] = args.as_slice() {
        let libs = rest
            .first()
            .is_some_and(|o| matches!(o.as_str(), "--policy" | "--root-key" | "--library"));
        if cmd == "lock" || libs {
            return with_libraries(cmd, path, rest);
        }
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
    match compile(Path::new(path)) {
        Ok(c) => run(cmd, path, previous, c, &[]),
        Err(e) => print_errs(&e),
    }
}

#[cfg(not(feature = "test-signing"))]
fn rebuild(_: &[String]) -> ExitCode {
    eprintln!("not supported yet: rebuild needs a test build of seglc, because release signatures do not exist");
    ExitCode::from(1)
}

#[cfg(feature = "test-signing")]
fn rebuild(args: &[String]) -> ExitCode {
    let [path, rest @ ..] = args else {
        return usage("expected a folder");
    };
    let (mut file, mut policy, mut root) = (None, None, None);
    let mut libs = Vec::new();
    for pair in rest.chunks(2) {
        let [o, v] = pair else {
            return usage("an option has no value");
        };
        match o.as_str() {
            "--container" if file.is_none() => file = Some(v),
            "--policy" if policy.is_none() => policy = Some(v),
            "--root-key" if root.is_none() => root = Some(v),
            "--library" => libs.push(v.into()),
            _ => return usage("unknown or repeated option"),
        }
    }
    let (Some(file), Some(policy), Some(root)) = (file, policy, root) else {
        return usage("--container, --policy and --root-key are required");
    };
    eprintln!("TEST BUILD - NOT FOR RELEASE");
    let r = match segl_compiler::deps::Given::read(policy, root, libs) {
        Ok(g) => segl_compiler::rebuild::rebuild(Path::new(path), Path::new(file), &g),
        Err(e) => segl_compiler::rebuild::Report::cannot(&e[0].message),
    };
    print!("{}", r.text);
    ExitCode::from(r.verdict.exit_code())
}

#[cfg(not(feature = "test-signing"))]
fn with_libraries(_: &str, path: &str, _: &[String]) -> ExitCode {
    eprintln!("{path}:1:1: not supported yet: dependencies need a test build of seglc, because release signatures do not exist");
    ExitCode::from(1)
}

#[cfg(feature = "test-signing")]
fn with_libraries(cmd: &str, path: &str, rest: &[String]) -> ExitCode {
    use segl_compiler::deps::{self, Given, Relock};
    if !matches!(cmd, "check" | "emit-sir" | "test" | "build" | "lock") {
        return usage("unknown command");
    }
    let (mut policy, mut root) = (None, None);
    let mut libs = Vec::new();
    let mut allow = Relock::default();
    for pair in rest.chunks(2) {
        let [o, v] = pair else {
            return usage("an option has no value");
        };
        match o.as_str() {
            "--policy" if policy.is_none() => policy = Some(v),
            "--root-key" if root.is_none() => root = Some(v),
            "--library" => libs.push(v.into()),
            "--allow-new-signer" if cmd == "lock" => allow.new_signer.push(v.clone()),
            "--allow-downgrade" if cmd == "lock" => allow.downgrade.push(v.clone()),
            _ => return usage("unknown or repeated option"),
        }
    }
    let (Some(policy), Some(root)) = (policy, root) else {
        return usage("--policy and --root-key are required");
    };
    if !Path::new(path).exists() {
        eprintln!("{path}: no such file or folder");
        return ExitCode::from(2);
    }
    let given = match Given::read(policy, root, libs) {
        Ok(g) => g,
        Err(e) => return print_errs(&e),
    };
    if cmd == "lock" {
        return match deps::lock_showing(Path::new(path), &given, &allow) {
            Ok((f, shown)) => {
                println!("wrote {}", f.display());
                print!("{shown}");
                ExitCode::SUCCESS
            }
            Err(e) => print_errs(&e),
        };
    }
    match deps::compile(Path::new(path), &given) {
        Ok(_) if cmd == "check" => {
            eprintln!("note: C6 was not checked; --previous cannot be used with libraries");
            ExitCode::SUCCESS
        }
        Ok(c) => run(cmd, path, None, c, rest),
        Err(e) => print_errs(&e),
    }
}

fn run(
    cmd: &str,
    path: &str,
    previous: Option<&String>,
    checked: segl_compiler::Checked,
    rest: &[String],
) -> ExitCode {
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
    cmd_test(path, &prog, rest)
}

fn cmd_test(path: &str, prog: &Program, rest: &[String]) -> ExitCode {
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
            .args(rest)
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
