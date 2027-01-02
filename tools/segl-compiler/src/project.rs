//! Finds the source files of a container and reads `segl.toml` (`N8`, section 8.5).

use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};

use crate::ast::{File, FileKind};
use crate::error::Error;
use crate::parse::parse_bytes;
use crate::sir::Kind;
use crate::MAX_SOURCE_BYTES;

pub struct Source {
    pub spec: Option<File>,
    pub body: Option<File>,
    pub spec_path: String,
    pub body_path: String,
    pub from_spec: bool,
    pub kind: Kind,
    pub targets: Vec<String>,
    pub dir: PathBuf,
    /// SHA-256 of each file that was read.
    pub read: Vec<(String, [u8; 64])>,
}

fn one(code: &'static str, msg: impl Into<String>, path: &Path) -> Vec<Error> {
    vec![Error::new(code, msg, path.display().to_string(), 1, 1)]
}

fn read(path: &Path) -> Result<Vec<u8>, Vec<Error>> {
    let f = fs::File::open(path).map_err(|e| one("", e.to_string(), path))?;
    let mut b = Vec::new();
    f.take(MAX_SOURCE_BYTES as u64 + 1)
        .read_to_end(&mut b)
        .map_err(|e| one("", e.to_string(), path))?;
    Ok(b)
}

pub fn parse(path: &Path) -> Result<File, Vec<Error>> {
    Ok(parse_bytes(&path.display().to_string(), &read(path)?)?.file)
}

fn parse_kept(path: &Path, kept: &mut Vec<(String, [u8; 64])>) -> Result<File, Vec<Error>> {
    let b = read(path)?;
    let n = path
        .file_name()
        .unwrap_or_default()
        .to_string_lossy()
        .to_string();
    kept.push((n, crate::build_record::sha3_512(&b)));
    Ok(parse_bytes(&path.display().to_string(), &b)?.file)
}

pub fn load(path: &Path) -> Result<Source, Vec<Error>> {
    if path.is_dir() {
        return load_dir(path, false);
    }
    let dir = match path.parent() {
        Some(d) if !d.as_os_str().is_empty() => d.to_path_buf(),
        _ => PathBuf::from("."),
    };
    let name = path.file_name().and_then(|s| s.to_str()).unwrap_or("");
    let is_spec = name.ends_with(".spec.segl");
    if path.is_file() && dir.join("segl.toml").is_file() {
        return load_dir(&dir, is_spec);
    }
    let file = parse(path)?;
    let mut src = Source {
        spec: None,
        body: None,
        spec_path: String::new(),
        body_path: String::new(),
        from_spec: file.kind == FileKind::Spec,
        kind: Kind::TestFile,
        targets: vec![],
        dir: dir.clone(),
        read: vec![],
    };
    let here = path.display().to_string();
    match file.kind {
        FileKind::Spec => {
            src.spec = Some(file);
            src.spec_path = here;
            if let Some(stem) = name.strip_suffix(".spec.segl") {
                let other = path.with_file_name(format!("{stem}.segl"));
                if other.is_file() {
                    let f = parse(&other)?;
                    if f.kind != FileKind::Body {
                        return Err(one("E0402", "expected a body file", &other));
                    }
                    src.body = Some(f);
                    src.body_path = other.display().to_string();
                }
            }
        }
        FileKind::Body => {
            src.body = Some(file);
            src.body_path = here;
            if let Some(stem) = name.strip_suffix(".segl") {
                let other = path.with_file_name(format!("{stem}.spec.segl"));
                if other.is_file() {
                    let f = parse(&other)?;
                    if f.kind != FileKind::Spec {
                        return Err(one("E0402", "expected a specification file", &other));
                    }
                    src.spec = Some(f);
                    src.spec_path = other.display().to_string();
                }
            }
        }
    }
    Ok(src)
}

fn load_dir(dir: &Path, from_spec: bool) -> Result<Source, Vec<Error>> {
    let mut names = Vec::new();
    for e in fs::read_dir(dir).map_err(|e| one("", e.to_string(), dir))? {
        let e = e.map_err(|e| one("", e.to_string(), dir))?;
        let n = e.file_name().to_string_lossy().to_string();
        if n.to_ascii_lowercase().ends_with(".segl") {
            names.push(n);
        }
    }
    names.sort();
    let Some(spec_name) = names.iter().find(|n| n.ends_with(".spec.segl")).cloned() else {
        return Err(one("E0405", "the folder has no specification file", dir));
    };
    let spec_path = dir.join(&spec_name);
    let mut kept = Vec::new();
    let spec = parse_kept(&spec_path, &mut kept)?;
    if spec.kind != FileKind::Spec {
        return Err(one("E0405", "expected a specification file", &spec_path));
    }
    let stem = spec.name.to_ascii_lowercase();
    let want_spec = format!("{stem}.spec.segl");
    let want_body = format!("{stem}.segl");
    let mut errs = Vec::new();
    for n in &names {
        if *n != want_spec && *n != want_body {
            errs.extend(one(
                "E0405",
                format!("extra or wrongly named source file; expected {want_spec} and {want_body}"),
                &dir.join(n),
            ));
        }
    }
    if !errs.is_empty() {
        return Err(errs);
    }
    let body_path = dir.join(&want_body);
    if !body_path.is_file() {
        return Err(one("E0405", "the folder has no body file", &body_path));
    }
    let body = parse_kept(&body_path, &mut kept)?;
    if body.kind != FileKind::Body {
        return Err(one("E0405", "expected a body file", &body_path));
    }
    let (kind, targets) = read_toml(&dir.join("segl.toml"), &mut kept)?;
    Ok(Source {
        spec: Some(spec),
        body: Some(body),
        spec_path: spec_path.display().to_string(),
        body_path: body_path.display().to_string(),
        from_spec,
        kind,
        targets,
        dir: dir.to_path_buf(),
        read: kept,
    })
}

fn read_toml(
    path: &Path,
    kept: &mut Vec<(String, [u8; 64])>,
) -> Result<(Kind, Vec<String>), Vec<Error>> {
    let bytes = read(path)?;
    kept.push(("segl.toml".into(), crate::build_record::sha3_512(&bytes)));
    parse_toml(path, bytes)
}

/// The source of a library, taken from memory (`D9`).
#[cfg(feature = "test-signing")]
pub fn from_tree(
    t: &crate::build_record::Tree,
    stem: &str,
    file: &Path,
) -> Result<Source, Vec<Error>> {
    let get = |n: &str, kind: FileKind| -> Result<(File, String), Vec<Error>> {
        let p = file.join(n);
        let shown = p.display().to_string();
        let f = parse_bytes(&shown, &t[n])?.file;
        if f.kind != kind {
            return Err(one("E0405", "wrong kind of source file", &p));
        }
        Ok((f, shown))
    };
    let (spec, spec_path) = get(&format!("{stem}.spec.segl"), FileKind::Spec)?;
    let (body, body_path) = get(&format!("{stem}.segl"), FileKind::Body)?;
    let (kind, targets) = parse_toml(&file.join("segl.toml"), t["segl.toml"].clone())?;
    Ok(Source {
        spec: Some(spec),
        body: Some(body),
        spec_path,
        body_path,
        from_spec: false,
        kind,
        targets,
        dir: file.to_path_buf(),
        read: vec![],
    })
}

fn parse_toml(path: &Path, bytes: Vec<u8>) -> Result<(Kind, Vec<String>), Vec<Error>> {
    let text = String::from_utf8(bytes).map_err(|_| one("", "segl.toml is not UTF-8", path))?;
    if text.contains('\r') {
        return Err(one("", "segl.toml must use LF line endings", path));
    }
    let bad = |n: usize, m: &str| {
        vec![Error::new(
            "",
            m,
            path.display().to_string(),
            n as u32 + 1,
            1,
        )]
    };
    let mut kind = None;
    let mut targets: Option<Vec<String>> = None;
    let mut section = String::new();
    let mut seen: Vec<String> = Vec::new();
    for (n, raw) in text.lines().enumerate() {
        let line = raw.split('#').next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        if let Some(s) = line.strip_prefix('[').and_then(|l| l.strip_suffix(']')) {
            let s = s.trim();
            if !matches!(s, "embedded" | "supervisor") || seen.iter().any(|x| x == s) {
                return Err(bad(n, "unknown or repeated section in segl.toml"));
            }
            seen.push(s.to_string());
            section = s.to_string();
            continue;
        }
        let Some((k, v)) = line.split_once('=') else {
            return Err(bad(n, "expected key = value in segl.toml"));
        };
        let (k, v) = (k.trim(), v.trim());
        let full = format!("{section}.{k}");
        if seen.contains(&full) {
            return Err(bad(n, "repeated key in segl.toml"));
        }
        seen.push(full.clone());
        let quoted = |v: &str| -> Option<String> {
            let v = v.trim();
            let inner = v.strip_prefix('"')?.strip_suffix('"')?;
            (!inner.contains('"') && !inner.contains('\\')).then(|| inner.to_string())
        };
        match full.as_str() {
            ".kind" => {
                kind = Some(match quoted(v).as_deref() {
                    Some("program") => Kind::Program,
                    Some("service") => Kind::Service,
                    Some("library") => Kind::Library,
                    _ => return Err(bad(n, "kind must be program, service or library")),
                })
            }
            ".targets" => {
                let Some(inner) = v.strip_prefix('[').and_then(|v| v.strip_suffix(']')) else {
                    return Err(bad(n, "targets must be an array on one line"));
                };
                let mut ts = Vec::new();
                for part in inner.split(',') {
                    match quoted(part).as_deref() {
                        Some(t @ ("xous-rv32" | "linux-x86_64" | "linux-arm64" | "linux-rv64")) => {
                            ts.push(t.to_string())
                        }
                        _ => return Err(bad(n, "unknown target in segl.toml")),
                    }
                }
                targets = Some(ts);
            }
            "embedded.pool_bytes" => {
                if !v.bytes().all(|b| b.is_ascii_digit()) || v.parse::<u64>().unwrap_or(0) == 0 {
                    return Err(bad(n, "pool_bytes must be a positive integer"));
                }
            }
            "supervisor.on_fault" => {
                if !matches!(quoted(v).as_deref(), Some("restart" | "stop" | "reboot")) {
                    return Err(bad(n, "on_fault must be restart, stop or reboot"));
                }
            }
            _ => return Err(bad(n, "unknown key in segl.toml")),
        }
    }
    match (kind, targets) {
        (Some(k), Some(t)) => Ok((k, t)),
        _ => Err(one("", "segl.toml needs kind and targets", path)),
    }
}

/// `seglc new` (`J1`). Creates a program project and never overwrites anything.
pub fn new_project(name: &str) -> Result<PathBuf, Vec<Error>> {
    let dir = PathBuf::from(name.to_ascii_lowercase());
    let ok = name.len() <= 64
        && name.starts_with(|c: char| c.is_ascii_alphabetic())
        && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_');
    if !ok {
        return Err(one(
            "",
            "a container name starts with a letter and has at most 64 letters, digits and _",
            Path::new(name),
        ));
    }
    let stem = name.to_ascii_lowercase();
    let spec = format!("container {name} version 0.1.0\n   profile server\nend\n");
    let body = format!("container body {name}\n\n   fn main() is\n   end\nend\n");
    parse_bytes(&format!("{stem}.spec.segl"), spec.as_bytes())?;
    let io = |e: std::io::Error| one("", e.to_string(), &dir);
    fs::create_dir(&dir).map_err(io)?;
    fs::create_dir(dir.join("tests")).map_err(io)?;
    fs::create_dir(dir.join("assets")).map_err(io)?;
    let toml = "kind = \"program\"\ntargets = [\"linux-x86_64\"]\n".to_string();
    for (n, text) in [
        ("segl.toml".to_string(), toml),
        (format!("{stem}.spec.segl"), spec),
        (format!("{stem}.segl"), body),
    ] {
        use std::io::Write;
        let mut f = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(dir.join(n))
            .map_err(io)?;
        f.write_all(text.as_bytes()).map_err(io)?;
    }
    Ok(dir)
}
