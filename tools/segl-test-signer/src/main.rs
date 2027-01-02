#![forbid(unsafe_code)]

use segl_test_signer::format::*;
use segl_test_signer::Signer;
use segl_test_signer::State;
use std::io::{Read, Write};
use std::path::PathBuf;

const USAGE: &str = "usage: segl-test-signer init <key id> [--state <folder>]\n       segl-test-signer sign <key id> container|policy <lowest number> [--state <folder>]";
const MAX_BODY: u64 = 64 + 262_144;

fn default_dir() -> Option<PathBuf> {
    let abs = |v: &str| {
        std::env::var_os(v)
            .map(PathBuf::from)
            .filter(|p| p.is_absolute())
    };
    abs("XDG_STATE_HOME")
        .or_else(|| abs("HOME").map(|h| h.join(".local/state")))
        .map(|p| p.join("segl-test"))
}

fn run(args: &[&str]) -> Result<(), (i32, String)> {
    let usage = || (2, USAGE.to_string());
    let no = |e: String| (3, e);
    let (args, dir) = match args {
        [rest @ .., "--state", d] => (rest, PathBuf::from(d)),
        _ => (args, default_dir().ok_or_else(usage)?),
    };
    match args {
        ["init", id] => {
            let s = Signer::find(id).map_err(no)?;
            State::create(&dir, &s.key.id, &s.pair.id, s.key.first_number).map_err(no)
        }
        ["sign", id, what, floor] => {
            let (a, b) = match *what {
                "container" => (CONTAINER_ECDSA, CONTAINER_XMSS),
                "policy" => (POLICY_ECDSA, POLICY_XMSS),
                _ => return Err(usage()),
            };
            let floor: u32 = floor.parse().map_err(|_| usage())?;
            let s = Signer::find(id).map_err(no)?;
            let mut body = Vec::new();
            std::io::stdin()
                .take(MAX_BODY + 1)
                .read_to_end(&mut body)
                .map_err(|e| (5, e.to_string()))?;
            if body.len() as u64 > MAX_BODY {
                return Err((3, "input is too long".into()));
            }
            let e = s
                .sign(
                    &dir,
                    floor,
                    &signed_bytes(a, &body),
                    &signed_bytes(b, &body),
                )
                .map_err(no)?;
            std::io::stdout()
                .write_all(&e.encode())
                .map_err(|e| (5, e.to_string()))
        }
        _ => Err(usage()),
    }
}

fn main() {
    eprintln!("TEST BUILD - NOT FOR RELEASE");
    let args: Vec<String> = std::env::args().skip(1).collect();
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    if let Err((code, m)) = run(&args) {
        eprintln!("{m}");
        std::process::exit(code);
    }
}
