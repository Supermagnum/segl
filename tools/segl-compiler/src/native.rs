//! Machine code generation and linking. Generators sit behind `Backend`.

use std::fs;
use std::io::{Read, Write};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicUsize, Ordering};

use crate::build_record;
use crate::check::Checked;
use crate::error::Error;
use crate::sir::{Kind, Program};
use crate::sircheck::INTERNAL;

/// A function without parameters that a built program can start.
#[derive(Clone, Copy, Debug)]
pub struct Entry(pub usize);

/// A machine code generator. `object` returns one relocatable object file
/// that defines `segl_start(entry) -> exit code`.
pub trait Backend: Send + Sync {
    /// Name and version, as `toolchain.backend` records it.
    fn name(&self) -> &'static str;
    fn target(&self) -> &'static str;
    fn object(&self, prog: &Program, entries: &[Entry]) -> Result<Vec<u8>, String>;
}

pub fn backend(target: &str) -> Option<Box<dyn Backend>> {
    match target {
        "linux-x86_64" => Some(Box::new(crate::codegen::Cranelift)),
        _ => None,
    }
}

// Limits far below the sizes in GHSA-grwg-pjfq-cww7 (2^24 spill slots)
// and GHSA-wpp4-fx5c-2pjv (about 2 GiB of code).
/// Largest stack frame of one function, in bytes.
pub const MAX_FRAME: u64 = 16 << 20;
/// Most instructions in one function, in SIR and in the generator.
pub const MAX_INSTS: usize = 200_000;
/// Most machine code for one function, in bytes.
pub const MAX_CODE: usize = 8 << 20;
/// Most machine code for one program, in bytes.
pub const MAX_TOTAL: usize = 256 << 20;
pub(crate) const TOO_LARGE: &str = "too large:";

fn limit_error(prog: &Program, m: &str) -> Option<Vec<Error>> {
    let rest = m.strip_prefix(TOO_LARGE)?;
    let mut it = rest.splitn(3, ':');
    if let (Some(l), Some(c), Some(text)) = (it.next(), it.next(), it.next()) {
        if let (Ok(l), Ok(c)) = (l.parse(), c.parse()) {
            return Some(vec![Error::new("E1006", text, prog.path.clone(), l, c)]);
        }
    }
    Some(one(
        prog,
        "E1006",
        format!("generated code is too large: {rest}"),
    ))
}

macro_rules! rt {
    ($n:literal) => {
        include_bytes!(concat!(env!("OUT_DIR"), "/segl_rt", $n, ".o")) as &[u8]
    };
}
static RUNTIME: &[u8] = rt!("");
static COUNTING: &[u8] = rt!("_count");

/// The runtime for what the program uses (`J53`). The counting runtimes
/// answer `Console` and `Storage` from an imitation in memory (`T48`).
fn runtime_for(prog: &Program, count: bool) -> &'static [u8] {
    #[cfg(feature = "test-signing")]
    if prog.needs_crypt() {
        let pair = if prog.needs_tasks() {
            [rt!("_crypt_tasks"), rt!("_crypt_tasks_count")]
        } else {
            [rt!("_crypt"), rt!("_crypt_count")]
        };
        return pair[count as usize];
    }
    let pair = match (prog.needs_tasks(), prog.needs_io(), prog.needs_text()) {
        (true, ..) if prog.needs_secret() => [rt!("_secret_io"), rt!("_secret_io_count")],
        (false, true, _) if prog.needs_secret() => {
            [rt!("_secret_broker"), rt!("_secret_broker_count")]
        }
        _ if prog.needs_secret() => [rt!("_secret"), rt!("_secret_count")],
        (false, false, false) => [RUNTIME, COUNTING],
        (false, false, true) => [rt!("_text"), rt!("_text_count")],
        (false, true, _) => [rt!("_broker"), rt!("_broker_count")],
        (true, false, false) => [rt!("_tasks"), rt!("_tasks_count")],
        (true, false, true) => [rt!("_tasks_text"), rt!("_tasks_text_count")],
        (true, true, _) => [rt!("_io"), rt!("_io_count")],
    };
    pair[count as usize]
}

fn one(prog: &Program, code: &'static str, m: impl Into<String>) -> Vec<Error> {
    vec![Error::new(code, m, prog.path.clone(), 1, 1)]
}

struct Scratch(PathBuf);
impl Scratch {
    fn new() -> std::io::Result<Scratch> {
        static N: AtomicUsize = AtomicUsize::new(0);
        loop {
            let d = std::env::temp_dir().join(format!(
                "seglc-{}-{}",
                std::process::id(),
                N.fetch_add(1, Ordering::SeqCst)
            ));
            match fs::DirBuilder::new().mode(0o700).create(&d) {
                Ok(()) => return Ok(Scratch(d)),
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(e) => return Err(e),
            }
        }
    }
}
impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn link(prog: &Program, entries: &[Entry], runtime: &[u8]) -> Result<Vec<u8>, Vec<Error>> {
    let b = backend("linux-x86_64").ok_or_else(|| one(prog, INTERNAL, "no backend"))?;
    link_with(&*b, prog, entries, runtime, Path::new("ld"))
}

/// The linker found through `PATH` (`J16`).
pub(crate) struct Linker {
    path: PathBuf,
    pub version: String,
    pub hash: [u8; 64],
}

impl Linker {
    pub fn find() -> Result<Linker, String> {
        use std::os::unix::fs::PermissionsExt;
        let paths = std::env::var_os("PATH").unwrap_or_default();
        let found = std::env::split_paths(&paths)
            .map(|d| d.join("ld"))
            .find(|f| {
                fs::metadata(f).is_ok_and(|m| m.is_file() && m.permissions().mode() & 0o111 != 0)
            })
            .ok_or("cannot start the linker ld: not found")?;
        let path = std::path::absolute(&found).map_err(|e| e.to_string())?;
        let hash = build_record::sha3_512(
            &fs::read(&path).map_err(|e| format!("cannot read the linker ld: {e}"))?,
        );
        let o = Command::new(&path)
            .arg("--version")
            .env_clear()
            .env("PATH", &paths)
            .output()
            .map_err(|e| format!("cannot start the linker ld: {e}"))?;
        let text = String::from_utf8_lossy(&o.stdout);
        let version = text.lines().next().unwrap_or("").trim().to_string();
        if !o.status.success() || !build_record::ld_ok(&version) {
            return Err("ld --version gave no usable version".into());
        }
        Ok(Linker {
            path,
            version,
            hash,
        })
    }
    fn unchanged(&self) -> bool {
        fs::read(&self.path).is_ok_and(|b| build_record::sha3_512(&b) == self.hash)
    }
}

fn link_with(
    b: &dyn Backend,
    prog: &Program,
    entries: &[Entry],
    runtime: &[u8],
    ld: &Path,
) -> Result<Vec<u8>, Vec<Error>> {
    crate::check_sir(prog)?;
    let internal = |m: String| one(prog, INTERNAL, m);
    let obj = crate::on_big_stack(|| {
        b.object(prog, entries).map_err(|m| {
            if let Some(e) = limit_error(prog, &m) {
                e
            } else if m.starts_with("not supported yet") {
                one(prog, "", m)
            } else {
                internal(m)
            }
        })
    })?;
    let io = |e: std::io::Error| internal(e.to_string());
    let s = Scratch::new().map_err(io)?;
    fs::write(s.0.join("prog.o"), obj).map_err(io)?;
    let runtime = runtime_for(prog, std::ptr::eq(runtime, COUNTING));
    fs::write(s.0.join("rt.o"), runtime).map_err(io)?;
    let o = Command::new(ld)
        .current_dir(&s.0)
        .env_clear()
        .env("PATH", std::env::var_os("PATH").unwrap_or_default())
        .args([
            "-pie",
            "--no-dynamic-linker",
            "-static",
            "--build-id=none",
            "-z",
            "noexecstack",
            "-z",
            "relro",
            "-z",
            "now",
            "-z",
            "text",
            "-s",
            "-e",
            "_start",
            "-o",
            "out",
            "rt.o",
            "prog.o",
        ])
        .output()
        .map_err(|e| one(prog, "", format!("cannot start the linker ld: {e}")))?;
    if !o.status.success() {
        return Err(internal(format!(
            "ld failed: {}",
            String::from_utf8_lossy(&o.stderr)
        )));
    }
    fs::read(s.0.join("out")).map_err(io)
}

/// Links a program whose first argument selects one of `entries`.
/// Its runtime counts allocations and fails when any are left at the end.
pub fn link_tests(prog: &Program, entries: &[Entry], out: &Path) -> Result<(), Vec<Error>> {
    write_test(prog, &link(prog, entries, COUNTING)?, out)
}

/// Like `link_tests`, and writes the name of each dropped variable to standard error.
pub fn link_traced(prog: &Program, entries: &[Entry], out: &Path) -> Result<(), Vec<Error>> {
    let bytes = link_with(
        &crate::codegen::Traced,
        prog,
        entries,
        COUNTING,
        Path::new("ld"),
    )?;
    write_test(prog, &bytes, out)
}

fn write_test(prog: &Program, bytes: &[u8], out: &Path) -> Result<(), Vec<Error>> {
    let mut f = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o700)
        .open(out)
        .map_err(|e| one(prog, INTERNAL, e.to_string()))?;
    f.write_all(bytes)
        .map_err(|e| one(prog, INTERNAL, e.to_string()))
}

/// Builds the program of a checked folder and returns the path of the result.
pub fn build(c: &Checked) -> Result<PathBuf, Vec<Error>> {
    let prog = &c.program;
    entry(c)?;
    let stem = prog.name.to_ascii_lowercase();
    let out = c.dir.join(&stem);
    let rec_path = c.dir.join(format!("{stem}.build"));
    // The record must describe the bytes that were compiled.
    let tree = build_record::tree(&c.dir, &stem).map_err(|m| one(prog, "", m))?;
    for (n, h) in &c.read {
        if tree.get(n).map(|b| build_record::sha3_512(b)) != Some(*h) {
            return Err(one(prog, "", format!("{n} changed during the build")));
        }
    }
    let (bytes, rec) = build_from(c, &tree)?;
    let text = rec.text().map_err(|m| one(prog, "", m))?;
    replaceable(&out, b"\x7fELF")?;
    let magic = format!("format = \"{}\"\n", build_record::FORMAT);
    // A record of a withdrawn format may also be replaced.
    if replaceable(&rec_path, b"format = \"segl-build-1\"\n").is_err()
        && replaceable(&rec_path, b"format = \"segl-build-2\"\n").is_err()
    {
        replaceable(&rec_path, magic.as_bytes())?;
    }
    put(&c.dir, &out, &bytes, 0o755)?;
    put(&c.dir, &rec_path, text.as_bytes(), 0o644)?;
    Ok(out)
}

fn entry(c: &Checked) -> Result<usize, Vec<Error>> {
    let prog = &c.program;
    if c.targets.is_empty() {
        return Err(one(prog, "", "build needs a folder with segl.toml"));
    }
    for t in &c.targets {
        if backend(t).is_none() {
            return Err(one(prog, "", format!("not supported yet: target {t}")));
        }
    }
    match (prog.kind, prog.main) {
        (Kind::Program | Kind::Service, Some(m)) => Ok(m),
        _ => Err(one(
            prog,
            "",
            "a library has no main and cannot be built as a program",
        )),
    }
}

/// Builds in memory. Only the linker uses a private temporary folder.
pub(crate) fn build_from(
    c: &Checked,
    tree: &build_record::Tree,
) -> Result<(Vec<u8>, build_record::Record), Vec<Error>> {
    let prog = &c.program;
    let main = entry(c)?;
    let b = backend("linux-x86_64").ok_or_else(|| one(prog, INTERNAL, "no backend"))?;
    let ld = Linker::find().map_err(|m| one(prog, "", m))?;
    let mut rec = build_record::Record {
        name: prog.name.clone(),
        version: prog.version.clone(),
        target: b.target().into(),
        source_hash: build_record::hex(&build_record::tree_hash(tree)),
        program_sha3_512: "0".repeat(128),
        seglc: crate::VERSION.into(),
        cranelift: b.name().rsplit(' ').next().unwrap_or("").into(),
        runtime_sha3_512: build_record::hex(&build_record::sha3_512(runtime_for(prog, false))),
        ld: ld.version.clone(),
        ld_sha3_512: build_record::hex(&ld.hash),
        deps: {
            let mut ds: Vec<build_record::Dep> = prog
                .shared
                .border
                .units
                .iter()
                .skip(1)
                .map(|u| build_record::Dep {
                    name: u.name.clone(),
                    version: u.version.clone(),
                    hash: u.hash.clone(),
                    signer: u.signer.clone(),
                })
                .collect();
            ds.sort_by(|a, b| a.name.cmp(&b.name));
            ds
        },
    };
    rec.text().map_err(|m| one(prog, "", m))?;
    crate::check_sir(prog)?;
    crate::on_big_stack(|| crate::recheck(prog))?;
    let bytes = link_with(&*b, prog, &[Entry(main)], RUNTIME, &ld.path)?;
    if !ld.unchanged() {
        return Err(one(prog, "", "the linker ld changed during the build"));
    }
    rec.program_sha3_512 = build_record::hex(&build_record::sha3_512(&bytes));
    Ok((bytes, rec))
}

fn fail_at(out: &Path, m: String) -> Vec<Error> {
    vec![Error::new("", m, out.display().to_string(), 1, 1)]
}

/// Only an earlier build output may be replaced.
fn replaceable(out: &Path, start: &[u8]) -> Result<(), Vec<Error>> {
    match fs::symlink_metadata(out) {
        Ok(meta) => {
            let mut magic = vec![0u8; start.len()];
            let ours = meta.is_file()
                && fs::File::open(out)
                    .and_then(|mut f| f.read_exact(&mut magic))
                    .is_ok()
                && magic == start;
            if ours {
                Ok(())
            } else {
                Err(fail_at(
                    out,
                    "this path exists and is not an earlier build".into(),
                ))
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(fail_at(out, e.to_string())),
    }
}

pub(crate) fn put(dir: &Path, out: &Path, bytes: &[u8], mode: u32) -> Result<(), Vec<Error>> {
    let tmp = dir.join(format!(".seglc-build-{}", std::process::id()));
    let mut f = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(mode)
        .open(&tmp)
        .map_err(|e| fail_at(out, e.to_string()))?;
    let r = f.write_all(bytes).and_then(|_| fs::rename(&tmp, out));
    if let Err(e) = r {
        let _ = fs::remove_file(&tmp);
        return Err(fail_at(out, e.to_string()));
    }
    Ok(())
}
