// The build record (section 14.6) and the source tree hash (N6, N8).
// `seglc` and the container tool both include this file.

use sha3::{Digest, Sha3_512};
use std::collections::BTreeMap;
use std::fs;
use std::io::Read;
use std::path::Path;

pub const FORMAT: &str = "segl-build-3";
pub const MAX_RECORD: u64 = 16384;
const MAX_PLAIN: usize = 4096;
/// `D13` and `N17`.
#[allow(dead_code)]
pub const MAX_DEPS: usize = 16;
#[allow(dead_code)]
pub const MAX_LOCK: u64 = 16384;
const KEYS: [&str; 11] = [
    "format",
    "name",
    "version",
    "target",
    "source_hash",
    "program_sha3_512",
    "seglc",
    "cranelift",
    "runtime_sha3_512",
    "ld",
    "ld_sha3_512",
];

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Record {
    pub name: String,
    pub version: String,
    pub target: String,
    pub source_hash: String,
    pub program_sha3_512: String,
    pub seglc: String,
    pub cranelift: String,
    pub runtime_sha3_512: String,
    pub ld: String,
    pub ld_sha3_512: String,
    pub deps: Vec<Dep>,
}

pub fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

pub fn sha3_512(b: &[u8]) -> [u8; 64] {
    let mut out = [0u8; 64];
    out.copy_from_slice(&Sha3_512::digest(b));
    out
}

pub fn semver(v: &str) -> bool {
    let parts: Vec<&str> = v.split('.').collect();
    parts.len() == 3
        && parts.iter().all(|p| {
            !p.is_empty()
                && p.bytes().all(|b| b.is_ascii_digit())
                && (*p == "0" || !p.starts_with('0'))
                && p.parse::<u64>().is_ok()
        })
}

/// `N18`.
pub fn ld_ok(v: &str) -> bool {
    (1..=200).contains(&v.len())
        && v.bytes()
            .all(|b| (0x20..0x7f).contains(&b) && b != b'"' && b != b'\\')
}

fn digest(v: &str) -> bool {
    v.len() == 128 && v.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

impl Record {
    fn values(&self) -> [&str; 11] {
        [
            FORMAT,
            &self.name,
            &self.version,
            &self.target,
            &self.source_hash,
            &self.program_sha3_512,
            &self.seglc,
            &self.cranelift,
            &self.runtime_sha3_512,
            &self.ld,
            &self.ld_sha3_512,
        ]
    }

    fn check(&self) -> Result<(), String> {
        let name = self.name.len() <= 64
            && self.name.starts_with(|c: char| c.is_ascii_alphabetic())
            && self
                .name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'_');
        let ok = [
            true,
            name,
            semver(&self.version),
            matches!(
                self.target.as_str(),
                "linux-x86_64" | "linux-arm64" | "linux-rv64"
            ),
            digest(&self.source_hash),
            digest(&self.program_sha3_512),
            semver(&self.seglc),
            semver(&self.cranelift),
            digest(&self.runtime_sha3_512),
            ld_ok(&self.ld),
            digest(&self.ld_sha3_512),
        ];
        match ok.iter().position(|x| !x) {
            Some(i) => Err(format!("build record has a bad {}", KEYS[i])),
            None => {
                deps_ok(&self.deps).map_err(|m| format!("build record has a bad dependency: {m}"))
            }
        }
    }

    #[allow(dead_code)]
    pub fn text(&self) -> Result<String, String> {
        self.check()?;
        let mut t: String = KEYS
            .iter()
            .zip(self.values())
            .map(|(k, v)| format!("{k} = \"{v}\"\n"))
            .collect();
        for d in &self.deps {
            t += &format!(
                "dependency = \"{} {} {} {}\"\n",
                d.name, d.version, d.hash, d.signer
            );
        }
        Ok(t)
    }

    #[allow(dead_code)]
    pub fn parse(bytes: &[u8]) -> Result<Record, String> {
        let bad = |m: &str| format!("build record is malformed: {m}");
        if bytes.len() as u64 > MAX_RECORD {
            return Err(bad("too long"));
        }
        let text = std::str::from_utf8(bytes).map_err(|_| bad("not UTF-8"))?;
        let body = text
            .strip_suffix('\n')
            .ok_or_else(|| bad("no final line feed"))?;
        let lines: Vec<&str> = body.split('\n').collect();
        if lines.len() < KEYS.len() {
            return Err(bad("wrong number of lines"));
        }
        if lines.len() == KEYS.len() && bytes.len() > MAX_PLAIN {
            return Err(bad("too long"));
        }
        let mut deps = Vec::new();
        for l in &lines[KEYS.len()..] {
            let x = value(l, "dependency").ok_or_else(|| bad("wrong number of lines"))?;
            let p: Vec<&str> = x.split(' ').collect();
            let [name, version, hash, signer] = p[..] else {
                return Err(bad("bad dependency"));
            };
            deps.push(Dep {
                name: name.into(),
                version: version.into(),
                hash: hash.into(),
                signer: signer.into(),
            });
        }
        let mut v = Vec::new();
        for (k, l) in KEYS.iter().zip(lines) {
            let x = l
                .strip_prefix(k)
                .and_then(|r| r.strip_prefix(" = \""))
                .and_then(|r| r.strip_suffix('"'))
                .ok_or_else(|| bad(&format!("expected {k}")))?;
            v.push(x.to_string());
        }
        if v[0] != FORMAT {
            return Err("build record has a bad format".into());
        }
        let r = Record {
            name: v[1].clone(),
            version: v[2].clone(),
            target: v[3].clone(),
            source_hash: v[4].clone(),
            program_sha3_512: v[5].clone(),
            seglc: v[6].clone(),
            cranelift: v[7].clone(),
            runtime_sha3_512: v[8].clone(),
            ld: v[9].clone(),
            ld_sha3_512: v[10].clone(),
            deps,
        };
        r.check()?;
        Ok(r)
    }
}

/// Reads a regular file that is not a symbolic link.
pub fn read_plain(path: &Path, limit: u64) -> Result<Vec<u8>, String> {
    let fail = |m: String| format!("{}: {m}", path.display());
    let meta = fs::symlink_metadata(path).map_err(|e| fail(e.to_string()))?;
    if !meta.is_file() {
        return Err(fail("not a regular file".into()));
    }
    let mut b = Vec::new();
    fs::File::open(path)
        .and_then(|f| f.take(limit.saturating_add(1)).read_to_end(&mut b))
        .map_err(|e| fail(e.to_string()))?;
    if b.len() as u64 > limit {
        return Err(fail("file is too large".into()));
    }
    Ok(b)
}

pub type Tree = BTreeMap<String, Vec<u8>>;

fn walk(path: &Path, rel: &str, tree: &mut Tree) -> Result<(), String> {
    if rel.len() > 255 || !rel.is_ascii() || rel.contains('\\') {
        return Err(format!("bad path in the source tree: {rel}"));
    }
    let fail = |e: std::io::Error| format!("{rel}: {e}");
    let meta = fs::symlink_metadata(path).map_err(fail)?;
    if meta.is_dir() {
        for e in fs::read_dir(path).map_err(fail)? {
            let e = e.map_err(fail)?;
            let n = e.file_name();
            let n = n.to_str().ok_or_else(|| format!("bad path under {rel}"))?;
            walk(&e.path(), &format!("{rel}/{n}"), tree)?;
        }
    } else {
        tree.insert(rel.to_string(), read_plain(path, u64::MAX)?);
    }
    Ok(())
}

/// The source tree of `N8`.
pub fn tree(dir: &Path, stem: &str) -> Result<Tree, String> {
    let mut t = Tree::new();
    let exists = |n: &str| fs::symlink_metadata(dir.join(n)).is_ok();
    let mut names = vec![
        "segl.toml".to_string(),
        format!("{stem}.spec.segl"),
        format!("{stem}.segl"),
    ];
    if exists("segl.lock") {
        names.push("segl.lock".into());
    }
    for n in names {
        let b = read_plain(&dir.join(&n), u64::MAX)?;
        t.insert(n, b);
    }
    for n in ["tests", "assets", "bridges"] {
        if exists(n) {
            let m = fs::symlink_metadata(dir.join(n)).map_err(|e| e.to_string())?;
            if !m.is_dir() {
                return Err(format!("{n} is not a folder"));
            }
            walk(&dir.join(n), n, &mut t)?;
        }
    }
    let mut folded = std::collections::BTreeSet::new();
    for p in t.keys() {
        if !folded.insert(p.to_ascii_lowercase()) {
            return Err(format!("paths in the source tree differ only in case: {p}"));
        }
    }
    Ok(t)
}

fn head(out: &mut Vec<u8>, major: u8, n: u64) {
    let m = major << 5;
    match n {
        0..=23 => out.push(m | n as u8),
        24..=0xff => out.extend([m | 24, n as u8]),
        0x100..=0xffff => {
            out.push(m | 25);
            out.extend((n as u16).to_be_bytes());
        }
        0x1_0000..=0xffff_ffff => {
            out.push(m | 26);
            out.extend((n as u32).to_be_bytes());
        }
        _ => {
            out.push(m | 27);
            out.extend(n.to_be_bytes());
        }
    }
}

/// `source_hash` as `N6` defines it. `BTreeMap` keeps the byte order of the paths.
pub fn tree_hash(t: &Tree) -> [u8; 64] {
    let mut out = Vec::new();
    head(&mut out, 4, t.len() as u64);
    for (p, b) in t {
        head(&mut out, 4, 2);
        head(&mut out, 3, p.len() as u64);
        out.extend(p.as_bytes());
        head(&mut out, 2, 64);
        out.extend(sha3_512(b));
    }
    sha3_512(&out)
}

/// One library in `segl.lock` (`D5`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Dep {
    pub name: String,
    pub version: String,
    pub hash: String,
    pub signer: String,
}

#[allow(dead_code)]
impl Dep {
    pub fn numbers(&self) -> [u64; 3] {
        numbers(&self.version)
    }
}

#[allow(dead_code)]
pub fn numbers(v: &str) -> [u64; 3] {
    let mut out = [0; 3];
    for (o, p) in out.iter_mut().zip(v.split('.')) {
        *o = p.parse().unwrap_or(0);
    }
    out
}

#[allow(dead_code)]
pub fn version_text(v: [u64; 3]) -> String {
    format!("{}.{}.{}", v[0], v[1], v[2])
}

#[allow(dead_code)]
pub fn unhex(s: &str) -> [u8; 64] {
    let mut out = [0; 64];
    for (i, o) in out.iter_mut().enumerate() {
        *o = s
            .get(2 * i..2 * i + 2)
            .and_then(|x| u8::from_str_radix(x, 16).ok())
            .unwrap_or(0);
    }
    out
}

pub fn name_ok(n: &str) -> bool {
    n.len() <= 64
        && n.starts_with(|c: char| c.is_ascii_alphabetic())
        && n.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
}

/// `L12`.
pub fn key_ok(v: &str) -> bool {
    v.len() == 128 && v.bytes().all(|b| matches!(b, b'0'..=b'9' | b'A'..=b'F'))
}

/// Whether version `v` fits the minimum `min` of a `use` clause (`D1`).
#[allow(dead_code)]
pub fn fits(min: &str, v: [u64; 3]) -> bool {
    semver(&format!("{min}.0")) && {
        let m = numbers(min);
        v[0] == m[0] && v[1] >= m[1]
    }
}

fn value<'a>(l: &'a str, k: &str) -> Option<&'a str> {
    l.strip_prefix(k)?.strip_prefix(" = \"")?.strip_suffix('"')
}

fn deps_ok(ds: &[Dep]) -> Result<(), String> {
    if ds.len() > MAX_DEPS {
        return Err(format!("more than {MAX_DEPS} dependencies"));
    }
    for (i, d) in ds.iter().enumerate() {
        if !name_ok(&d.name) {
            return Err("bad name".into());
        }
        let what = if !semver(&d.version) {
            "version"
        } else if !digest(&d.hash) {
            "manifest_sha3_512"
        } else if !key_ok(&d.signer) {
            "signer"
        } else if i > 0 && ds[i - 1].name >= d.name {
            "order or a duplicate name"
        } else {
            continue;
        };
        return Err(format!("{} has a bad {what}", d.name));
    }
    Ok(())
}

const LOCK_KEYS: [&str; 4] = ["name", "version", "manifest_sha3_512", "signer"];

/// `D14`.
#[allow(dead_code)]
pub fn lock_text(ds: &[Dep]) -> Result<String, String> {
    deps_ok(ds)?;
    let parts: Vec<String> = ds
        .iter()
        .map(|d| {
            let mut t = String::from("[[dependency]]\n");
            for (k, v) in LOCK_KEYS
                .iter()
                .zip([&d.name, &d.version, &d.hash, &d.signer])
            {
                t += &format!("{k} = \"{v}\"\n");
            }
            t
        })
        .collect();
    Ok(parts.join("\n"))
}

#[allow(dead_code)]
pub fn parse_lock(bytes: &[u8]) -> Result<Vec<Dep>, String> {
    let bad = |m: &str| format!("segl.lock is damaged: {m}");
    if bytes.len() as u64 > MAX_LOCK {
        return Err(bad("too long"));
    }
    let text = std::str::from_utf8(bytes).map_err(|_| bad("not UTF-8"))?;
    let body = text
        .strip_suffix('\n')
        .ok_or_else(|| bad("no entries or no final line feed"))?;
    let lines: Vec<&str> = body.split('\n').collect();
    let mut out = Vec::new();
    for (n, part) in lines.chunks(6).enumerate() {
        let at = n * 6 + 1;
        if part[0] != "[[dependency]]" {
            return Err(bad(&format!("line {at} is not [[dependency]]")));
        }
        let mut v = Vec::new();
        for (i, k) in LOCK_KEYS.iter().enumerate() {
            let x = part.get(i + 1).and_then(|l| value(l, k));
            v.push(
                x.ok_or_else(|| bad(&format!("line {} is not {k}", at + i + 1)))?
                    .to_string(),
            );
        }
        if part.len() == 6 && (!part[5].is_empty() || lines.len() == n * 6 + 6) {
            return Err(bad(&format!("line {} is unexpected", at + 5)));
        }
        let mut v = v.into_iter();
        let mut next = || v.next().unwrap_or_default();
        out.push(Dep {
            name: next(),
            version: next(),
            hash: next(),
            signer: next(),
        });
    }
    deps_ok(&out).map_err(|m| bad(&m))?;
    Ok(out)
}
