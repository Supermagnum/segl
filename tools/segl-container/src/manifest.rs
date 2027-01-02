use crate::cbor::{
    encode_array_header, encode_bytes, encode_map_header, encode_text, encode_uint, map_get,
    require_keys, Decoder,
};
use crate::error::{Error, Result};
use crate::registry::BuildKind;

#[derive(Clone, Debug)]
pub struct FileEntry {
    pub path: String,
    pub offset: u64,
    pub size: u64,
    pub sha3_512: [u8; 64],
}

#[derive(Clone, Debug)]
pub struct BuildEntry {
    pub target: String,
    pub path: String,
}

#[derive(Clone, Debug)]
pub struct Manifest {
    pub purpose: String,
    pub name: String,
    pub version: [u64; 3],
    pub kind: String,
    pub profile: String,
    pub builds: Vec<BuildEntry>,
    pub files: Vec<FileEntry>,
    pub unsafe_bridges: Vec<String>,
    pub source_hash: [u8; 64],
}

pub fn encode_manifest(m: &Manifest, permissions_empty: bool) -> Vec<u8> {
    encode_manifest_for(m, permissions_empty, [0u8; 64], crate::VERSION, "none")
}

pub fn encode_manifest_for(
    m: &Manifest,
    permissions_empty: bool,
    hash: [u8; 64],
    segl: &str,
    backend: &str,
) -> Vec<u8> {
    let _ = permissions_empty;
    encode_manifest_with(m, &[], hash, segl, backend)
}

/// A permission as this tool writes it.
#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub struct PermissionEntry {
    pub id: String,
    pub area: Option<String>,
}

pub fn encode_manifest_with(
    m: &Manifest,
    permissions: &[PermissionEntry],
    hash: [u8; 64],
    segl: &str,
    backend: &str,
) -> Vec<u8> {
    encode_manifest_deps(m, permissions, &[], hash, segl, backend)
}

/// One entry of `dependencies` (`N17`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DepEntry {
    pub name: String,
    pub version: [u64; 3],
    pub hash: [u8; 64],
    pub signer: [u8; 64],
}

pub fn encode_manifest_deps(
    m: &Manifest,
    permissions: &[PermissionEntry],
    deps: &[DepEntry],
    hash: [u8; 64],
    segl: &str,
    backend: &str,
) -> Vec<u8> {
    encode_manifest_tools(
        m,
        permissions,
        deps,
        hash,
        &Toolchain {
            segl: segl.into(),
            backend: backend.into(),
            tools: None,
        },
    )
}

/// `toolchain` of a manifest (`N15`, `N18`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Toolchain {
    pub segl: String,
    pub backend: String,
    pub tools: Option<Tools>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Tools {
    pub runtime: [u8; 64],
    pub ld: String,
    pub ld_hash: [u8; 64],
}

pub fn encode_manifest_tools(
    m: &Manifest,
    permissions: &[PermissionEntry],
    deps: &[DepEntry],
    hash: [u8; 64],
    tc: &Toolchain,
) -> Vec<u8> {
    let mut pairs: Vec<(Vec<u8>, Vec<u8>)> = Vec::new();
    pairs.push(text_pair("format", "segl-manifest-2"));
    pairs.push(text_pair("purpose", &m.purpose));
    pairs.push(text_pair("name", &m.name));
    pairs.push((text_key("version"), {
        let mut v = Vec::new();
        encode_array_header(&mut v, 3);
        for n in m.version {
            encode_uint(&mut v, n);
        }
        v
    }));
    pairs.push(text_pair("kind", &m.kind));
    pairs.push(text_pair("profile", &m.profile));
    pairs.push((text_key("permissions"), {
        let mut v = Vec::new();
        encode_array_header(&mut v, permissions.len() as u64);
        for p in permissions {
            encode_map_header(&mut v, 2);
            encode_text(&mut v, "id");
            encode_text(&mut v, &p.id);
            encode_text(&mut v, "args");
            match &p.area {
                Some(a) => {
                    encode_map_header(&mut v, 1);
                    encode_text(&mut v, "area");
                    encode_text(&mut v, a);
                }
                None => encode_map_header(&mut v, 0),
            }
        }
        v
    }));
    pairs.push((text_key("dependencies"), {
        let mut v = Vec::new();
        encode_array_header(&mut v, deps.len() as u64);
        for d in deps {
            // Canonical order of the keys.
            encode_map_header(&mut v, 4);
            encode_text(&mut v, "name");
            encode_text(&mut v, &d.name);
            encode_text(&mut v, "signer");
            encode_bytes(&mut v, &d.signer);
            encode_text(&mut v, "version");
            encode_array_header(&mut v, 3);
            for n in d.version {
                encode_uint(&mut v, n);
            }
            encode_text(&mut v, "manifest_sha3_512");
            encode_bytes(&mut v, &d.hash);
        }
        v
    }));
    pairs.push((text_key("builds"), {
        let mut v = Vec::new();
        encode_array_header(&mut v, m.builds.len() as u64);
        for b in &m.builds {
            let mut inner = Vec::new();
            let mut bp = vec![text_pair("path", &b.path), text_pair("target", &b.target)];
            bp.sort_by(|a, b| a.0.cmp(&b.0));
            encode_map_header(&mut inner, bp.len() as u64);
            for (k, val) in bp {
                inner.extend_from_slice(&k);
                inner.extend_from_slice(&val);
            }
            v.extend_from_slice(&inner);
        }
        v
    }));
    pairs.push((text_key("files"), {
        let mut v = Vec::new();
        encode_array_header(&mut v, m.files.len() as u64);
        for f in &m.files {
            let mut fp = vec![
                (text_key("offset"), {
                    let mut x = Vec::new();
                    encode_uint(&mut x, f.offset);
                    x
                }),
                (text_key("path"), {
                    let mut x = Vec::new();
                    encode_text(&mut x, &f.path);
                    x
                }),
                (text_key("sha3_512"), {
                    let mut x = Vec::new();
                    encode_bytes(&mut x, &f.sha3_512);
                    x
                }),
                (text_key("size"), {
                    let mut x = Vec::new();
                    encode_uint(&mut x, f.size);
                    x
                }),
            ];
            fp.sort_by(|a, b| a.0.cmp(&b.0));
            let mut inner = Vec::new();
            encode_map_header(&mut inner, fp.len() as u64);
            for (k, val) in fp {
                inner.extend_from_slice(&k);
                inner.extend_from_slice(&val);
            }
            v.extend_from_slice(&inner);
        }
        v
    }));
    pairs.push((text_key("unsafe_bridges"), {
        let mut v = Vec::new();
        encode_array_header(&mut v, m.unsafe_bridges.len() as u64);
        for name in &m.unsafe_bridges {
            encode_text(&mut v, name);
        }
        v
    }));
    pairs.push((text_key("hardening_off"), {
        let mut v = Vec::new();
        encode_array_header(&mut v, 0);
        v
    }));
    pairs.push((text_key("source_hash"), {
        let mut v = Vec::new();
        encode_bytes(&mut v, &hash);
        v
    }));
    pairs.push((text_key("toolchain"), {
        let mut tp = vec![
            text_pair("backend", &tc.backend),
            text_pair("segl", &tc.segl),
        ];
        if let Some(t) = &tc.tools {
            let digest = |k: &str, d: &[u8; 64]| {
                let mut v = Vec::new();
                encode_bytes(&mut v, d);
                (text_key(k), v)
            };
            tp.push(digest("runtime_sha3_512", &t.runtime));
            tp.push(text_pair("ld", &t.ld));
            tp.push(digest("ld_sha3_512", &t.ld_hash));
        }
        tp.sort_by(|a, b| a.0.cmp(&b.0));
        let mut inner = Vec::new();
        encode_map_header(&mut inner, tp.len() as u64);
        for (k, val) in tp {
            inner.extend_from_slice(&k);
            inner.extend_from_slice(&val);
        }
        inner
    }));
    pairs.sort_by(|a, b| a.0.cmp(&b.0));
    let mut out = Vec::new();
    encode_map_header(&mut out, pairs.len() as u64);
    for (k, v) in pairs {
        out.extend_from_slice(&k);
        out.extend_from_slice(&v);
    }
    out
}

fn text_key(name: &str) -> Vec<u8> {
    let mut k = Vec::new();
    encode_text(&mut k, name);
    k
}

fn text_pair(name: &str, value: &str) -> (Vec<u8>, Vec<u8>) {
    let mut v = Vec::new();
    encode_text(&mut v, value);
    (text_key(name), v)
}

pub fn parse_manifest(bytes: &[u8], kind: BuildKind) -> Result<Manifest> {
    let mut dec = Decoder::new(bytes);
    let keys = dec.map_start().map_err(|_| Error::Manifest)?;
    if !dec.finished() {
        return Err(Error::Manifest);
    }
    require_keys(
        &keys,
        &[
            "format",
            "purpose",
            "name",
            "version",
            "kind",
            "profile",
            "permissions",
            "dependencies",
            "builds",
            "files",
            "unsafe_bridges",
            "hardening_off",
            "source_hash",
            "toolchain",
        ],
        &[],
    )?;

    let format = read_text(bytes, &keys, "format")?;
    if format != "segl-manifest-2" {
        return Err(Error::Manifest);
    }
    let purpose = read_text(bytes, &keys, "purpose")?;
    if purpose != "release" && purpose != "test" {
        return Err(Error::Manifest);
    }
    let name = read_text(bytes, &keys, "name")?;
    if !valid_name(&name) {
        return Err(Error::Manifest);
    }
    let version = read_version(bytes, &keys)?;
    let kind_name = read_text(bytes, &keys, "kind")?;
    if !matches!(kind_name.as_str(), "program" | "service" | "library") {
        return Err(Error::Manifest);
    }
    let profile = read_text(bytes, &keys, "profile")?;
    if profile != "embedded" && profile != "server" {
        return Err(Error::Manifest);
    }

    skip_array_maps(bytes, &keys, "permissions")?;
    read_deps(bytes, &keys).map_err(|_| Error::Manifest)?;
    let builds = read_builds(bytes, &keys)?;
    let files = read_files(bytes, &keys)?;
    let unsafe_bridges = read_text_array(bytes, &keys, "unsafe_bridges")?;
    let _ = read_text_array(bytes, &keys, "hardening_off")?;
    let source_hash_bytes = read_digest(bytes, &keys, "source_hash")?;
    if source_hash_bytes.len() != 64 {
        return Err(Error::Manifest);
    }
    let mut source_hash = [0u8; 64];
    source_hash.copy_from_slice(source_hash_bytes);
    if check_toolchain(bytes, &keys)? && kind_name != "program" {
        return Err(Error::Manifest);
    }

    if kind_name == "library" && !builds.is_empty() {
        return Err(Error::Manifest);
    }
    if kind_name != "library" && builds.is_empty() {
        return Err(Error::Manifest);
    }
    if files.is_empty() {
        return Err(Error::Manifest);
    }
    check_files(&files)?;

    // N13. Purpose is checked after rules N1 to N11.
    match kind {
        BuildKind::Test if purpose != "test" => return Err(Error::Purpose),
        BuildKind::Release if purpose != "release" => return Err(Error::Purpose),
        _ => {}
    }

    Ok(Manifest {
        purpose,
        name,
        version,
        kind: kind_name,
        profile,
        builds,
        files,
        unsafe_bridges,
        source_hash,
    })
}

fn valid_name(name: &str) -> bool {
    let mut chars = name.chars();
    match chars.next() {
        Some(c) if c.is_ascii_alphabetic() => {}
        _ => return false,
    }
    name.len() <= 64 && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
}

fn read_text(bytes: &[u8], keys: &[(String, usize)], name: &str) -> Result<String> {
    let pos = map_get(keys, name).ok_or(Error::Manifest)?;
    let mut dec = Decoder::new(bytes);
    dec.seek(pos)?;
    Ok(dec.text()?.to_string())
}

fn read_version(bytes: &[u8], keys: &[(String, usize)]) -> Result<[u64; 3]> {
    let pos = map_get(keys, "version").ok_or(Error::Manifest)?;
    let mut dec = Decoder::new(bytes);
    dec.seek(pos)?;
    if dec.array_len()? != 3 {
        return Err(Error::Manifest);
    }
    Ok([dec.uint()?, dec.uint()?, dec.uint()?])
}

fn read_digest<'a>(bytes: &'a [u8], keys: &[(String, usize)], name: &str) -> Result<&'a [u8]> {
    let pos = map_get(keys, name).ok_or(Error::Manifest)?;
    let mut dec = Decoder::new(bytes);
    dec.seek(pos)?;
    dec.bytes()
}

fn skip_array_maps(bytes: &[u8], keys: &[(String, usize)], name: &str) -> Result<()> {
    let pos = map_get(keys, name).ok_or(Error::Manifest)?;
    let mut dec = Decoder::new(bytes);
    dec.seek(pos)?;
    let len = dec.array_len()?;
    for _ in 0..len {
        let _ = dec.map_start()?;
    }
    Ok(())
}

fn read_builds(bytes: &[u8], keys: &[(String, usize)]) -> Result<Vec<BuildEntry>> {
    let pos = map_get(keys, "builds").ok_or(Error::Manifest)?;
    let mut dec = Decoder::new(bytes);
    dec.seek(pos)?;
    let len = dec.array_len()? as usize;
    let mut out = Vec::new();
    for _ in 0..len {
        let start = dec.remaining();
        let _ = start;
        let map_pos = bytes.len() - dec.remaining();
        let inner = dec.map_start()?;
        require_keys(&inner, &["target", "path"], &[])?;
        out.push(BuildEntry {
            target: read_text_at(bytes, map_get(&inner, "target").ok_or(Error::Manifest)?)?,
            path: read_text_at(bytes, map_get(&inner, "path").ok_or(Error::Manifest)?)?,
        });
        let _ = map_pos;
    }
    Ok(out)
}

fn read_files(bytes: &[u8], keys: &[(String, usize)]) -> Result<Vec<FileEntry>> {
    let pos = map_get(keys, "files").ok_or(Error::Manifest)?;
    let mut dec = Decoder::new(bytes);
    dec.seek(pos)?;
    let len = dec.array_len()? as usize;
    if len == 0 {
        return Err(Error::Manifest);
    }
    let mut out = Vec::new();
    for _ in 0..len {
        let inner = dec.map_start()?;
        require_keys(&inner, &["path", "offset", "size", "sha3_512"], &[])?;
        let path = read_text_at(bytes, map_get(&inner, "path").ok_or(Error::Manifest)?)?;
        let offset = read_uint_at(bytes, map_get(&inner, "offset").ok_or(Error::Manifest)?)?;
        let size = read_uint_at(bytes, map_get(&inner, "size").ok_or(Error::Manifest)?)?;
        let digest = read_bytes_at(bytes, map_get(&inner, "sha3_512").ok_or(Error::Manifest)?)?;
        if digest.len() != 64 {
            return Err(Error::Manifest);
        }
        let mut sha3_512 = [0u8; 64];
        sha3_512.copy_from_slice(digest);
        out.push(FileEntry {
            path,
            offset,
            size,
            sha3_512,
        });
    }
    Ok(out)
}

fn read_text_array(bytes: &[u8], keys: &[(String, usize)], name: &str) -> Result<Vec<String>> {
    let pos = map_get(keys, name).ok_or(Error::Manifest)?;
    let mut dec = Decoder::new(bytes);
    dec.seek(pos)?;
    let len = dec.array_len()? as usize;
    let mut out = Vec::new();
    for _ in 0..len {
        out.push(dec.text()?.to_string());
    }
    Ok(out)
}

fn toolchain_keys(bytes: &[u8], keys: &[(String, usize)]) -> Result<Vec<(String, usize)>> {
    let pos = map_get(keys, "toolchain").ok_or(Error::Manifest)?;
    let mut dec = Decoder::new(bytes);
    dec.seek(pos)?;
    let inner = dec.map_start()?;
    require_keys(
        &inner,
        &["segl", "backend"],
        &["runtime_sha3_512", "ld", "ld_sha3_512"],
    )?;
    Ok(inner)
}

/// Whether the keys of `N18` are present.
fn check_toolchain(bytes: &[u8], keys: &[(String, usize)]) -> Result<bool> {
    Ok(read_tools(bytes, &toolchain_keys(bytes, keys)?)?.is_some())
}

fn read_tools(bytes: &[u8], inner: &[(String, usize)]) -> Result<Option<Tools>> {
    if inner.len() == 2 {
        return Ok(None);
    }
    let digest = |k: &str| -> Result<[u8; 64]> {
        read_digest(bytes, inner, k)?
            .try_into()
            .map_err(|_| Error::Manifest)
    };
    let ld = read_text(bytes, inner, "ld")?;
    if !crate::build_record::ld_ok(&ld) {
        return Err(Error::Manifest);
    }
    Ok(Some(Tools {
        runtime: digest("runtime_sha3_512")?,
        ld,
        ld_hash: digest("ld_sha3_512")?,
    }))
}

pub fn toolchain(bytes: &[u8]) -> Result<Toolchain> {
    let keys = Decoder::new(bytes)
        .map_start()
        .map_err(|_| Error::Manifest)?;
    let inner = toolchain_keys(bytes, &keys)?;
    Ok(Toolchain {
        segl: read_text(bytes, &inner, "segl")?,
        backend: read_text(bytes, &inner, "backend")?,
        tools: read_tools(bytes, &inner)?,
    })
}

fn read_text_at(bytes: &[u8], pos: usize) -> Result<String> {
    let mut dec = Decoder::new(bytes);
    dec.seek(pos)?;
    Ok(dec.text()?.to_string())
}

fn read_uint_at(bytes: &[u8], pos: usize) -> Result<u64> {
    let mut dec = Decoder::new(bytes);
    dec.seek(pos)?;
    dec.uint()
}

fn read_bytes_at(bytes: &[u8], pos: usize) -> Result<&[u8]> {
    let mut dec = Decoder::new(bytes);
    dec.seek(pos)?;
    dec.bytes()
}

fn check_files(files: &[FileEntry]) -> Result<()> {
    let mut prev: Option<&str> = None;
    let mut lower = Vec::new();
    for file in files {
        if !valid_path(&file.path) {
            return Err(Error::Manifest);
        }
        if let Some(p) = prev {
            if file.path.as_bytes() <= p.as_bytes() {
                return Err(Error::Manifest);
            }
        }
        let folded = file.path.to_ascii_lowercase();
        if lower.iter().any(|p| p == &folded) {
            return Err(Error::Manifest);
        }
        lower.push(folded);
        prev = Some(&file.path);
    }
    Ok(())
}

fn valid_path(path: &str) -> bool {
    if path.is_empty() || path.len() > 255 || !path.is_ascii() {
        return false;
    }
    if path.starts_with('/') || path.contains('\\') {
        return false;
    }
    for part in path.split('/') {
        if part.is_empty() || part == "." || part == ".." {
            return false;
        }
    }
    true
}

pub fn set_source_hash(manifest_bytes: &mut Vec<u8>, hash: [u8; 64]) -> Result<()> {
    // Re-encode is simpler than patching. Caller rebuilds the manifest.
    let _ = (manifest_bytes, hash);
    Ok(())
}

fn read_deps(bytes: &[u8], keys: &[(String, usize)]) -> Result<Vec<DepEntry>> {
    let mut dec = Decoder::new(bytes);
    dec.seek(map_get(keys, "dependencies").ok_or(Error::Manifest)?)?;
    let n = dec.array_len()?;
    if n > crate::build_record::MAX_DEPS as u64 {
        return Err(Error::Manifest);
    }
    let mut out: Vec<DepEntry> = Vec::new();
    for _ in 0..n {
        let inner = dec.map_start()?;
        require_keys(
            &inner,
            &["name", "version", "manifest_sha3_512", "signer"],
            &[],
        )?;
        let name = read_text(bytes, &inner, "name")?;
        if !valid_name(&name) || out.last().is_some_and(|p| p.name >= name) {
            return Err(Error::Manifest);
        }
        let digest = |k: &str| -> Result<[u8; 64]> {
            read_digest(bytes, &inner, k)?
                .try_into()
                .map_err(|_| Error::Manifest)
        };
        out.push(DepEntry {
            name,
            version: read_version(bytes, &inner)?,
            hash: digest("manifest_sha3_512")?,
            signer: digest("signer")?,
        });
    }
    Ok(out)
}

/// The dependencies of a manifest (`N17`).
pub fn dependencies(bytes: &[u8]) -> Result<Vec<DepEntry>> {
    let keys = Decoder::new(bytes)
        .map_start()
        .map_err(|_| Error::Manifest)?;
    read_deps(bytes, &keys).map_err(|_| Error::Manifest)
}

/// `hardening_off` of a manifest.
pub fn hardening_off(bytes: &[u8]) -> Result<Vec<String>> {
    let keys = Decoder::new(bytes).map_start()?;
    read_text_array(bytes, &keys, "hardening_off")
}

/// The permissions of a manifest, when each has the form this tool writes.
pub fn permissions(bytes: &[u8]) -> Result<Vec<PermissionEntry>> {
    let keys = Decoder::new(bytes).map_start()?;
    let at = |k: &[(String, usize)], n: &str| -> Result<Decoder<'_>> {
        let mut d = Decoder::new(bytes);
        d.seek(map_get(k, n).ok_or(Error::Manifest)?)?;
        Ok(d)
    };
    let mut d = at(&keys, "permissions")?;
    let mut out = Vec::new();
    for _ in 0..d.array_len()? {
        let inner = d.map_start()?;
        require_keys(&inner, &["id", "args"], &[])?;
        let id = read_text(bytes, &inner, "id")?;
        let args = at(&inner, "args")?.map_start()?;
        require_keys(&args, &[], &["area"])?;
        let area = match args.first() {
            Some((_, pos)) => Some(read_text_at(bytes, *pos)?),
            None => None,
        };
        out.push(PermissionEntry { id, area });
    }
    Ok(out)
}

/// The lines that `verify` and `segl-test run` show (`J60`, `J61`).
pub fn describe_deps(deps: &[DepEntry], unknown: &[crate::format::Id]) -> String {
    let mut out = String::new();
    for d in deps {
        out += &format!(
            "dependency: {} {} manifest_sha3_512 {} signer {}\n",
            d.name,
            crate::build_record::version_text(d.version),
            crate::build_record::hex(&d.hash),
            crate::format::upper(&d.signer)
        );
        if unknown.contains(&d.signer) {
            out += &format!(
                "warning: library {} is signed by key {}, which is not in the trust policy\n",
                d.name,
                crate::format::upper(&d.signer)
            );
        }
    }
    if !deps.is_empty() {
        out += "this check cannot prove that the program was built from these libraries\n";
    }
    out
}
