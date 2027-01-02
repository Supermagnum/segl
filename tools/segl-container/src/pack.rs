use crate::sha3_512;
use std::fs;
use std::path::{Path, PathBuf};

use crate::cbor::{encode_array_header, encode_bytes, encode_text};
use crate::container::assemble;
use crate::error::{Error, Result};
use crate::manifest::{FileEntry, Manifest};
use crate::registry::BuildKind;

pub fn pack_project(dir: &Path, kind: BuildKind) -> Result<PathBuf> {
    let toml = fs::read_to_string(dir.join("segl.toml"))
        .map_err(|_| Error::Usage("missing segl.toml".into()))?;
    let container_kind = read_toml_string(&toml, "kind").unwrap_or_else(|| "library".to_string());
    let spec = find_spec(dir)?;
    let spec_text =
        fs::read_to_string(&spec).map_err(|_| Error::Usage("missing specification".into()))?;
    let (name, version, profile) = parse_spec_header(&spec_text)?;
    refuse_extra_segl(dir, &t17_stem(&name))?;
    let purpose = match kind {
        BuildKind::Test => "test",
        BuildKind::Release => "release",
    };

    if container_kind == "program" && kind == BuildKind::Test {
        return pack_program(dir, &t17_stem(&name));
    }
    if kind == BuildKind::Test
        && (container_kind == "library" || read_toml_string(&toml, "kind").is_none())
    {
        return pack_library(dir, &t17_stem(&name));
    }
    if container_kind == "service" {
        return Err(refusal("E1104", "packing a service is not supported yet"));
    }
    if container_kind == "library" && names_io_permission(&spec_text) {
        return Err(refusal(
            "E1104",
            "a library cannot use console or storage permissions",
        ));
    }
    let mut files = collect_files(dir, &container_kind)?;
    files.sort_by(|a, b| a.0.as_bytes().cmp(b.0.as_bytes()));
    if files.is_empty() {
        return Err(Error::Usage("no files to pack".into()));
    }

    let (payload, entries) = lay_out(&files);

    let source_hash = source_tree_hash(&files);
    let manifest = Manifest {
        purpose: purpose.to_string(),
        name: name.clone(),
        version,
        kind: container_kind.clone(),
        profile,
        builds: Vec::new(),
        files: entries,
        unsafe_bridges: Vec::new(),
        source_hash,
    };
    if container_kind != "library" {
        return Err(refusal(
            "E1104",
            "this tool packs libraries only in the current draft",
        ));
    }
    let manifest_bytes =
        crate::manifest::encode_manifest_for(&manifest, true, source_hash, crate::VERSION, "none");
    write_container(dir, &manifest_bytes, &payload)
}

fn lay_out(files: &[(String, Vec<u8>)]) -> (Vec<u8>, Vec<FileEntry>) {
    let mut payload = Vec::new();
    let mut entries = Vec::new();
    for (path, data) in files {
        let offset = payload.len() as u64;
        let sha3_512 = sha3_512(data);
        entries.push(FileEntry {
            path: path.clone(),
            offset,
            size: data.len() as u64,
            sha3_512,
        });
        payload.extend_from_slice(data);
        let pad = (4096 - (payload.len() % 4096)) % 4096;
        payload.extend(std::iter::repeat_n(0, pad));
    }
    if let Some(last) = entries.last() {
        let end = last.offset + last.size;
        payload.truncate(end as usize);
    }

    (payload, entries)
}

fn write_container(dir: &Path, manifest_bytes: &[u8], payload: &[u8]) -> Result<PathBuf> {
    // Unsigned pack uses count 0. Verify refuses it.
    let out = assemble(manifest_bytes, &[], payload)?;

    let folder = dir
        .file_name()
        .and_then(|s| s.to_str())
        .ok_or_else(|| Error::Usage("bad project folder".into()))?;
    let out_path = dir.join(format!("{folder}.sbx"));
    fs::write(&out_path, out)?;
    Ok(out_path)
}

fn source_tree_hash(files: &[(String, Vec<u8>)]) -> [u8; 64] {
    let mut encoded = Vec::new();
    encode_array_header(&mut encoded, files.len() as u64);
    for (path, data) in files {
        encode_array_header(&mut encoded, 2);
        encode_text(&mut encoded, path);
        let digest = sha3_512(data);
        encode_bytes(&mut encoded, &digest);
    }
    sha3_512(&encoded)
}

fn collect_files(dir: &Path, kind: &str) -> Result<Vec<(String, Vec<u8>)>> {
    let mut files = Vec::new();
    push_file(dir, "segl.toml", &mut files)?;
    if dir.join("segl.lock").is_file() {
        push_file(dir, "segl.lock", &mut files)?;
    }
    let spec = find_spec(dir)?;
    let spec_text =
        fs::read_to_string(&spec).map_err(|_| Error::Usage("missing specification".into()))?;
    let (name, _, _) = parse_spec_header(&spec_text)?;
    let stem = t17_stem(&name);
    let spec_name = format!("{stem}.spec.segl");
    let body = format!("{stem}.segl");
    if spec.file_name().and_then(|s| s.to_str()) != Some(spec_name.as_str()) {
        return Err(Error::Usage(
            "specification file name does not match N8".into(),
        ));
    }
    push_file(dir, &spec_name, &mut files)?;
    if dir.join(&body).is_file() {
        push_file(dir, &body, &mut files)?;
    }
    for folder in ["tests", "assets", "bridges"] {
        collect_folder(dir, folder, &mut files)?;
    }
    if kind != "library" {
        collect_folder(dir, "assets", &mut files)?;
    }
    Ok(files)
}

fn collect_folder(dir: &Path, folder: &str, files: &mut Vec<(String, Vec<u8>)>) -> Result<()> {
    let path = dir.join(folder);
    if !path.is_dir() {
        return Ok(());
    }
    collect_folder_inner(dir, &path, files)
}

fn collect_folder_inner(
    root: &Path,
    path: &Path,
    files: &mut Vec<(String, Vec<u8>)>,
) -> Result<()> {
    let entries = fs::read_dir(path).map_err(|_| Error::Usage("cannot read folder".into()))?;
    for entry in entries {
        let entry = entry.map_err(|_| Error::Usage("cannot read folder".into()))?;
        let p = entry.path();
        if p.is_dir() {
            collect_folder_inner(root, &p, files)?;
        } else if p.is_file() {
            let rel = p.strip_prefix(root).map_err(|_| Error::Manifest)?;
            let rel = rel.to_string_lossy().replace('\\', "/");
            push_file(root, &rel, files)?;
        }
    }
    Ok(())
}

fn push_file(dir: &Path, rel: &str, files: &mut Vec<(String, Vec<u8>)>) -> Result<()> {
    if files.iter().any(|(p, _)| p == rel) {
        return Ok(());
    }
    let data = fs::read(dir.join(rel)).map_err(|_| Error::Usage(format!("missing {rel}")))?;
    files.push((rel.to_string(), data));
    Ok(())
}

fn t17_stem(name: &str) -> String {
    name.chars()
        .map(|c| {
            if c.is_ascii_alphabetic() {
                c.to_ascii_lowercase()
            } else {
                c
            }
        })
        .collect()
}

fn refuse_extra_segl(dir: &Path, stem: &str) -> Result<()> {
    let spec = format!("{stem}.spec.segl");
    let body = format!("{stem}.segl");
    let entries = fs::read_dir(dir).map_err(|_| Error::Usage("cannot read project".into()))?;
    for entry in entries {
        let entry = entry.map_err(|_| Error::Usage("cannot read project".into()))?;
        let name = entry.file_name();
        let name = name.to_string_lossy();
        if name.ends_with(".segl") && name != spec && name != body {
            return Err(Error::Usage(format!("extra source file: {name}")));
        }
    }
    Ok(())
}

fn find_spec(dir: &Path) -> Result<PathBuf> {
    let entries = fs::read_dir(dir).map_err(|_| Error::Usage("cannot read project".into()))?;
    let mut found = None;
    for entry in entries {
        let entry = entry.map_err(|_| Error::Usage("cannot read project".into()))?;
        let name = entry.file_name();
        let name = name.to_string_lossy();
        if name.ends_with(".spec.segl") {
            if found.is_some() {
                return Err(Error::Usage("more than one specification file".into()));
            }
            found = Some(entry.path());
        }
    }
    found.ok_or_else(|| Error::Usage("missing specification file".into()))
}

fn parse_spec_header(text: &str) -> Result<(String, [u64; 3], String)> {
    let mut name = None;
    let mut version = None;
    let mut profile = None;
    for line in text.lines() {
        let line = line.trim();
        if let Some(rest) = line.strip_prefix("container ") {
            let mut parts = rest.split_whitespace();
            name = parts.next().map(|s| s.to_string());
            if parts.next() != Some("version") {
                return Err(Error::Usage("bad specification header".into()));
            }
            let ver = parts
                .next()
                .ok_or_else(|| Error::Usage("missing version".into()))?;
            let nums: Vec<u64> = ver
                .split('.')
                .map(|p| p.parse().unwrap_or(u64::MAX))
                .collect();
            if nums.len() != 3 || nums.contains(&u64::MAX) {
                return Err(Error::Usage("bad version".into()));
            }
            version = Some([nums[0], nums[1], nums[2]]);
        }
        if let Some(rest) = line.strip_prefix("profile ") {
            profile = Some(rest.trim().to_string());
        }
    }
    Ok((
        name.ok_or_else(|| Error::Usage("missing container name".into()))?,
        version.ok_or_else(|| Error::Usage("missing version".into()))?,
        profile.ok_or_else(|| Error::Usage("missing profile".into()))?,
    ))
}

fn read_toml_string(text: &str, key: &str) -> Option<String> {
    for line in text.lines() {
        let line = line.trim();
        if let Some(rest) = line.strip_prefix(&format!("{key} = ")) {
            let rest = rest.trim().trim_matches('"');
            return Some(rest.to_string());
        }
    }
    None
}

pub fn manifest_bytes(container: &[u8]) -> Result<&[u8]> {
    let header = crate::container::parse_header(container)?;
    let start = header.manifest_off as usize;
    let end = start + header.manifest_len as usize;
    container.get(start..end).ok_or(Error::Header)
}

fn refusal(code: &str, m: impl Into<String>) -> Error {
    Error::Usage(format!("{code}: packing refused: {}", m.into()))
}

fn refuse<T>(m: impl Into<String>) -> Result<T> {
    Err(refusal("E1105", m))
}

/// Reads `kind` and `targets` of a program's `segl.toml` strictly.
fn program_targets(toml: &str, want: &str) -> Result<Vec<String>> {
    let mut kind = None;
    let mut targets = None;
    let mut section = String::new();
    let mut seen: Vec<String> = Vec::new();
    let quoted = |v: &str| -> Option<String> {
        let inner = v.trim().strip_prefix('"')?.strip_suffix('"')?;
        (!inner.contains('"') && !inner.contains('\\')).then(|| inner.to_string())
    };
    if toml.contains('\r') {
        return refuse("segl.toml must use LF line endings");
    }
    for raw in toml.lines() {
        let line = raw.split('#').next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        if let Some(s) = line.strip_prefix('[').and_then(|l| l.strip_suffix(']')) {
            section = s.trim().to_string();
            if !matches!(section.as_str(), "embedded" | "supervisor") || seen.contains(&section) {
                return refuse("unknown or repeated section in segl.toml");
            }
            seen.push(section.clone());
            continue;
        }
        let Some((k, v)) = line.split_once('=') else {
            return refuse("bad segl.toml");
        };
        let full = format!("{section}.{}", k.trim());
        if seen.contains(&full) {
            return refuse("repeated key in segl.toml");
        }
        seen.push(full);
        let v = v.trim();
        match (section.as_str(), k.trim()) {
            ("", "kind") if kind.is_none() => kind = Some(quoted(v)),
            ("", "targets") if targets.is_none() => {
                let Some(inner) = v.trim().strip_prefix('[').and_then(|v| v.strip_suffix(']'))
                else {
                    return refuse("bad targets in segl.toml");
                };
                let list: Option<Vec<String>> = inner.split(',').map(quoted).collect();
                let Some(list) = list else {
                    return refuse("bad targets in segl.toml");
                };
                targets = Some(list);
            }
            ("embedded", "pool_bytes")
                if v.bytes().all(|b| b.is_ascii_digit()) && v.parse::<u64>().unwrap_or(0) > 0 => {}
            ("supervisor", "on_fault")
                if matches!(quoted(v).as_deref(), Some("restart" | "stop" | "reboot")) => {}
            _ => return refuse("unknown or repeated key in segl.toml"),
        }
    }
    match (kind, targets) {
        (Some(Some(k)), Some(t)) if k == want => Ok(t),
        _ => refuse(format!("segl.toml does not describe a {want}")),
    }
}

/// A 64-bit little-endian position-independent ELF file for the target, with no interpreter.
fn elf_matches(b: &[u8], target: &str) -> bool {
    let machine = match target {
        "linux-x86_64" => 62,
        "linux-arm64" => 183,
        "linux-rv64" => 243,
        _ => return false,
    };
    if b.len() < 64 || &b[..7] != b"\x7fELF\x02\x01\x01" {
        return false;
    }
    let u16_at = |i: usize| u16::from_le_bytes([b[i], b[i + 1]]);
    let u64_at = |i: usize| u64::from_le_bytes(b[i..i + 8].try_into().unwrap());
    if u16_at(16) != 3 || u16_at(18) != machine || u16_at(54) != 56 {
        return false;
    }
    let (off, n) = (u64_at(32), u16_at(56) as u64);
    let Some(end) = off.checked_add(n * 56) else {
        return false;
    };
    if n == 0 || end > b.len() as u64 {
        return false;
    }
    // PT_INTERP marks a dynamically linked program.
    b[off as usize..end as usize]
        .chunks(56)
        .all(|h| u32::from_le_bytes([h[0], h[1], h[2], h[3]]) != 3)
}

/// Cuts a comment off a line. `--` inside a string does not start one.
fn without_comment(line: &str) -> &str {
    let b = line.as_bytes();
    let (mut i, mut quoted) = (0, false);
    while i < b.len() {
        match b[i] {
            b'\\' if quoted => i += 1,
            b'"' => quoted = !quoted,
            b'-' if !quoted && b.get(i + 1) == Some(&b'-') => return &line[..i],
            _ => {}
        }
        i += 1;
    }
    line
}

/// Whether a `requires` clause for `console` or `storage` appears anywhere (`J53`).
fn names_io_permission(spec: &str) -> bool {
    let text: Vec<&str> = spec.lines().map(without_comment).collect();
    let text = text.join("\n");
    let words: Vec<&str> = text
        .split(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
        .filter(|w| !w.is_empty())
        .collect();
    words
        .windows(2)
        .any(|w| w[0] == "requires" && matches!(w[1], "console" | "storage" | "crypto"))
}

fn area_ok(n: &str) -> bool {
    n.len() <= 64
        && n.starts_with(|c: char| c.is_ascii_lowercase())
        && n.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
}

/// The one form of a `requires` clause that `J19` accepts.
fn permission_line(line: &str) -> Option<crate::manifest::PermissionEntry> {
    let rest = line.strip_prefix("requires ")?;
    let (id, area) = match rest {
        "console.write" | "console.read" | "crypto.use" => (rest, None),
        _ => {
            let (id, arg) = rest.split_once("(area => \"")?;
            let area = arg.strip_suffix("\")")?;
            if !matches!(id, "storage.read" | "storage.write") || !area_ok(area) {
                return None;
            }
            (id, Some(area.to_string()))
        }
    };
    Some(crate::manifest::PermissionEntry {
        id: id.into(),
        area,
    })
}

fn permissions(spec: &str, mentioned: usize) -> Result<Vec<crate::manifest::PermissionEntry>> {
    let no = || {
        refusal(
            "E1104",
            "this permission, or the form it is written in, is not supported",
        )
    };
    let mut out = Vec::new();
    for line in spec.lines().map(|l| without_comment(l).trim()) {
        if line.starts_with("requires") {
            out.push(permission_line(line).ok_or_else(no)?);
        }
    }
    out.sort();
    let mut areas: Vec<&String> = out.iter().filter_map(|p| p.area.as_ref()).collect();
    areas.sort();
    areas.dedup();
    if out.len() != mentioned || areas.len() > 16 || out.windows(2).any(|w| w[0] == w[1]) {
        return Err(no());
    }
    Ok(out)
}

/// `segl.lock` checked against the `use` clauses (`J59`).
fn locked(
    spec: &str,
    mentioned: usize,
    lock: Option<&Vec<u8>>,
) -> Result<Vec<crate::build_record::Dep>> {
    use crate::build_record as br;
    let deps = match lock {
        None if mentioned == 0 => return Ok(Vec::new()),
        None => return refuse("a use clause needs segl.lock"),
        Some(_) if mentioned == 0 => return refuse("segl.lock without a use clause"),
        Some(b) => br::parse_lock(b).map_err(|m| refusal("E1105", m))?,
    };
    let mut seen: Vec<&str> = Vec::new();
    for line in spec.lines().map(|l| without_comment(l).trim()) {
        if !line.starts_with("use ") {
            continue;
        }
        let p: Vec<&str> = line.split(' ').collect();
        let ["use", name, min, "signed_by", key] = p[..] else {
            return refuse("a use clause must stand alone on one line");
        };
        let key = key
            .strip_prefix('"')
            .and_then(|k| k.strip_suffix('"'))
            .unwrap_or("");
        let fits = deps
            .iter()
            .any(|d| d.name == name && d.signer == key && br::fits(min, d.numbers()));
        if !fits || seen.contains(&name) {
            return refuse(format!("the use clause for {name} does not fit segl.lock"));
        }
        seen.push(name);
    }
    if seen.len() != mentioned {
        return refuse("a use clause must stand alone on one line");
    }
    Ok(deps)
}

fn words(text: &str) -> Vec<&str> {
    text.lines()
        .flat_map(|l| without_comment(l).split(|c: char| !(c.is_ascii_alphanumeric() || c == '_')))
        .collect()
}

struct Source {
    tree: crate::build_record::Tree,
    targets: Vec<String>,
    name: String,
    version: [u64; 3],
    profile: String,
    granted: Vec<crate::manifest::PermissionEntry>,
    deps: Vec<crate::build_record::Dep>,
}

fn dep_entries(deps: &[crate::build_record::Dep]) -> Vec<crate::manifest::DepEntry> {
    use crate::build_record::unhex;
    deps.iter()
        .map(|d| crate::manifest::DepEntry {
            name: d.name.clone(),
            version: d.numbers(),
            hash: unhex(&d.hash),
            signer: unhex(&d.signer),
        })
        .collect()
}

/// Reads a source tree strictly.
fn source(dir: &Path, stem: &str, kind: &str) -> Result<Source> {
    let no = |m: String| refusal("E1105", m);
    let tree = crate::build_record::tree(dir, stem).map_err(no)?;
    source_of(tree, stem, kind)
}

fn source_of(tree: crate::build_record::Tree, stem: &str, kind: &str) -> Result<Source> {
    let no = |m: String| refusal("E1105", m);
    for n in [
        "segl.toml".to_string(),
        format!("{stem}.spec.segl"),
        format!("{stem}.segl"),
    ] {
        if !tree.contains_key(&n) {
            return refuse(format!("missing {n}"));
        }
    }
    let text = |n: &str| -> Result<&str> {
        std::str::from_utf8(&tree[n]).map_err(|_| no(format!("{n} is not UTF-8")))
    };
    let targets = program_targets(text("segl.toml")?, kind)?;
    let spec = text(&format!("{stem}.spec.segl"))?;
    let (name, version, profile) = parse_spec_header(spec)?;
    if t17_stem(&name) != stem {
        return refuse("the source changed while packing");
    }
    let w = words(spec);
    let count = |x: &str| w.iter().filter(|y| **y == x).count();
    if count("container") != 1 || count("profile") != 1 || profile != "server" {
        return refuse("the specification needs one header and profile server");
    }
    let in_body = kind == "library" && words(text(&format!("{stem}.segl"))?).contains(&"bridge");
    if count("bridge") > 0 || in_body || tree.keys().any(|k| k.starts_with("bridges/")) {
        return Err(refusal("E1104", "bridges are not supported yet"));
    }
    let granted = permissions(spec, count("requires"))?;
    // Each accepted `crypto.use` holds one `use` that is no clause.
    let uses = count("use").saturating_sub(granted.iter().filter(|g| g.id == "crypto.use").count());
    let deps = locked(spec, uses, tree.get("segl.lock"))?;
    Ok(Source {
        tree,
        targets,
        name,
        version,
        profile,
        granted,
        deps,
    })
}

fn finish(dir: &Path, bytes: &[u8], payload: &[u8]) -> Result<PathBuf> {
    if bytes.len() > crate::MAX_MANIFEST {
        return refuse("the manifest is too large");
    }
    crate::manifest::parse_manifest(bytes, BuildKind::Test)
        .map_err(|_| refusal("E1105", "the manifest would be invalid"))?;
    if let Some(folder) = dir.file_name().and_then(|s| s.to_str()) {
        let out = dir.join(format!("{folder}.sbx"));
        if fs::symlink_metadata(&out).is_ok_and(|m| !m.is_file()) {
            return refuse("the output path is not a regular file");
        }
    }
    write_container(dir, bytes, payload)
}

/// Packs a library strictly (`J58`).
fn pack_library(dir: &Path, stem: &str) -> Result<PathBuf> {
    let s = source(dir, stem, "library")?;
    let source_hash = crate::build_record::tree_hash(&s.tree);
    let files: Vec<(String, Vec<u8>)> = s.tree.into_iter().collect();
    let (payload, files) = lay_out(&files);
    let manifest = Manifest {
        purpose: "test".into(),
        name: s.name,
        version: s.version,
        kind: "library".into(),
        profile: s.profile,
        builds: Vec::new(),
        files,
        unsafe_bridges: Vec::new(),
        source_hash,
    };
    let bytes = crate::manifest::encode_manifest_deps(
        &manifest,
        &s.granted,
        &dep_entries(&s.deps),
        source_hash,
        crate::VERSION,
        "none",
    );
    finish(dir, &bytes, &payload)
}

/// Packs a program with its build record (section 14.6).
fn pack_program(dir: &Path, stem: &str) -> Result<PathBuf> {
    use crate::build_record as br;
    let bad = |m: String| refusal("E1101", m);
    let s = source(dir, stem, "program")?;
    let rec_bytes = br::read_plain(&dir.join(format!("{stem}.build")), br::MAX_RECORD)
        .map_err(|m| bad(format!("cannot read the build record: {m}")))?;
    let rec = br::Record::parse(&rec_bytes).map_err(bad)?;
    let program = br::read_plain(&dir.join(stem), crate::MAX_CONTAINER).map_err(bad)?;
    let (bytes, payload) = program_parts(s, stem, rec, program)?;
    finish(dir, &bytes, &payload)
}

/// The manifest and payload that packing this program would give (`J65`).
pub fn program_in_memory(
    tree: crate::build_record::Tree,
    name: &str,
    record: &[u8],
    program: Vec<u8>,
) -> Result<(Vec<u8>, Vec<u8>)> {
    let stem = t17_stem(name);
    let s = source_of(tree, &stem, "program")?;
    let rec = crate::build_record::Record::parse(record).map_err(|m| refusal("E1101", m))?;
    program_parts(s, &stem, rec, program)
}

fn program_parts(
    s: Source,
    stem: &str,
    rec: crate::build_record::Record,
    program: Vec<u8>,
) -> Result<(Vec<u8>, Vec<u8>)> {
    use crate::build_record as br;
    use crate::manifest::{Toolchain, Tools};
    let other = |m: &str| Err(refusal("E1102", m));
    let Source {
        tree,
        targets,
        name,
        version,
        profile,
        granted,
        deps,
    } = s;
    let source_hash = br::tree_hash(&tree);
    let want_version = format!("{}.{}.{}", version[0], version[1], version[2]);
    if rec.name != name {
        return other("name in the build record does not match");
    }
    if rec.version != want_version {
        return other("version in the build record does not match");
    }
    if targets != [rec.target.clone()] {
        return other("target in the build record does not match segl.toml");
    }
    if rec.deps != deps {
        return other("dependencies in the build record do not match segl.lock");
    }
    if rec.source_hash != br::hex(&source_hash) {
        return other("source_hash in the build record does not match");
    }
    if rec.program_sha3_512 != br::hex(&br::sha3_512(&program)) {
        return other("program_sha3_512 in the build record does not match");
    }
    if !elf_matches(&program, &rec.target) {
        return Err(refusal(
            "E1103",
            "the program is not a static ELF file for this target",
        ));
    }

    let path = format!("builds/{}/{stem}", rec.target);
    let mut files: Vec<(String, Vec<u8>)> = tree
        .into_iter()
        .filter(|(k, _)| k.starts_with("assets/"))
        .collect();
    files.push((path.clone(), program));
    files.sort_by(|a, b| a.0.as_bytes().cmp(b.0.as_bytes()));
    let (payload, entries) = lay_out(&files);
    let manifest = Manifest {
        purpose: "test".into(),
        name,
        version,
        kind: "program".into(),
        profile,
        builds: vec![crate::manifest::BuildEntry {
            target: rec.target,
            path,
        }],
        files: entries,
        unsafe_bridges: Vec::new(),
        source_hash,
    };
    let tc = Toolchain {
        segl: rec.seglc,
        backend: format!("cranelift {}", rec.cranelift),
        tools: Some(Tools {
            runtime: br::unhex(&rec.runtime_sha3_512),
            ld: rec.ld,
            ld_hash: br::unhex(&rec.ld_sha3_512),
        }),
    };
    let bytes = crate::manifest::encode_manifest_tools(
        &manifest,
        &granted,
        &dep_entries(&deps),
        source_hash,
        &tc,
    );
    Ok((bytes, payload))
}
