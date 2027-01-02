// The build record (section 14.6) and the source tree hash (N6, N8).
// `seglc` and the container tool both include this file.

use sha3::{Digest, Sha3_512};
use std::collections::BTreeMap;
use std::fs;
use std::io::Read;
use std::path::Path;

pub const FORMAT: &str = "segl-build-2";
pub const MAX_RECORD: u64 = 4096;
const KEYS: [&str; 8] = [
    "format",
    "name",
    "version",
    "target",
    "source_hash",
    "program_sha3_512",
    "seglc",
    "cranelift",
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
}

pub fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

pub fn sha3_512(b: &[u8]) -> [u8; 64] {
    let mut out = [0u8; 64];
    out.copy_from_slice(&Sha3_512::digest(b));
    out
}

fn semver(v: &str) -> bool {
    let parts: Vec<&str> = v.split('.').collect();
    parts.len() == 3
        && parts.iter().all(|p| {
            !p.is_empty()
                && p.bytes().all(|b| b.is_ascii_digit())
                && (*p == "0" || !p.starts_with('0'))
                && p.parse::<u64>().is_ok()
        })
}

fn digest(v: &str) -> bool {
    v.len() == 128 && v.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

impl Record {
    fn values(&self) -> [&str; 8] {
        [
            FORMAT,
            &self.name,
            &self.version,
            &self.target,
            &self.source_hash,
            &self.program_sha3_512,
            &self.seglc,
            &self.cranelift,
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
        ];
        match ok.iter().position(|x| !x) {
            Some(i) => Err(format!("build record has a bad {}", KEYS[i])),
            None => Ok(()),
        }
    }

    #[allow(dead_code)]
    pub fn text(&self) -> Result<String, String> {
        self.check()?;
        Ok(KEYS
            .iter()
            .zip(self.values())
            .map(|(k, v)| format!("{k} = \"{v}\"\n"))
            .collect())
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
        if lines.len() != KEYS.len() {
            return Err(bad("wrong number of lines"));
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
