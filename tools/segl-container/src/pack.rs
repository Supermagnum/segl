use sha2::{Digest, Sha256};
use std::fs;
use std::path::{Path, PathBuf};

use crate::cbor::{encode_array_header, encode_bytes, encode_text};
use crate::container::{align4096, encode_signatures, write_header};
use crate::error::{Error, Result};
use crate::manifest::{encode_manifest, FileEntry, Manifest};
use crate::registry::BuildKind;

pub fn pack_project(dir: &Path, kind: BuildKind) -> Result<PathBuf> {
    let toml = fs::read_to_string(dir.join("segl.toml")).map_err(|_| Error::Usage("missing segl.toml".into()))?;
    let container_kind = read_toml_string(&toml, "kind").unwrap_or_else(|| "library".to_string());
    let spec = find_spec(dir)?;
    let spec_text = fs::read_to_string(&spec).map_err(|_| Error::Usage("missing specification".into()))?;
    let (name, version, profile) = parse_spec_header(&spec_text)?;
    refuse_extra_segl(dir, &t17_stem(&name))?;
    let purpose = match kind {
        BuildKind::Test => "test",
        BuildKind::Release => "release",
    };

    let mut files = collect_files(dir, &container_kind)?;
    files.sort_by(|a, b| a.0.as_bytes().cmp(b.0.as_bytes()));
    if files.is_empty() {
        return Err(Error::Usage("no files to pack".into()));
    }

    let mut payload = Vec::new();
    let mut entries = Vec::new();
    for (path, data) in &files {
        let offset = payload.len() as u64;
        let hash = Sha256::digest(data);
        let mut sha256 = [0u8; 32];
        sha256.copy_from_slice(&hash);
        entries.push(FileEntry {
            path: path.clone(),
            offset,
            size: data.len() as u64,
            sha256,
        });
        payload.extend_from_slice(data);
        let pad = (4096 - (payload.len() % 4096)) % 4096;
        payload.extend(std::iter::repeat(0).take(pad));
    }
    if let Some(last) = entries.last() {
        let end = last.offset + last.size;
        payload.truncate(end as usize);
    }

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
        return Err(Error::Usage(
            "this tool packs libraries only in the current draft".into(),
        ));
    }
    let manifest_bytes = encode_manifest_with_hash(&manifest, source_hash);

    let sigs = encode_signatures(&[]);
    // Unsigned pack uses count 0. Verify refuses it.
    let header = write_header(
        manifest_bytes.len() as u64,
        sigs.len() as u64,
        payload.len() as u64,
    )?;
    let payload_off = align4096(64 + manifest_bytes.len() as u64 + sigs.len() as u64)
        .ok_or(Error::Header)?;
    let mut out = header;
    out.extend_from_slice(&manifest_bytes);
    out.extend_from_slice(&sigs);
    out.resize(payload_off as usize, 0);
    out.extend_from_slice(&payload);

    let folder = dir
        .file_name()
        .and_then(|s| s.to_str())
        .ok_or_else(|| Error::Usage("bad project folder".into()))?;
    let out_path = dir.join(format!("{folder}.sbx"));
    fs::write(&out_path, out)?;
    Ok(out_path)
}

fn encode_manifest_with_hash(manifest: &Manifest, hash: [u8; 32]) -> Vec<u8> {
    let mut bytes = encode_manifest(manifest, true);
    // encode_manifest writes 32 zero bytes for source_hash. Replace the last digest occurrence.
    if let Some(pos) = find_zero_digest(&bytes) {
        bytes[pos..pos + 32].copy_from_slice(&hash);
    }
    bytes
}

fn find_zero_digest(bytes: &[u8]) -> Option<usize> {
    bytes.windows(32).rposition(|w| w.iter().all(|b| *b == 0))
}

fn source_tree_hash(files: &[(String, Vec<u8>)]) -> [u8; 32] {
    let mut encoded = Vec::new();
    encode_array_header(&mut encoded, files.len() as u64);
    for (path, data) in files {
        encode_array_header(&mut encoded, 2);
        encode_text(&mut encoded, path);
        let digest = Sha256::digest(data);
        encode_bytes(&mut encoded, &digest);
    }
    let hash = Sha256::digest(&encoded);
    let mut out = [0u8; 32];
    out.copy_from_slice(&hash);
    out
}

fn collect_files(dir: &Path, kind: &str) -> Result<Vec<(String, Vec<u8>)>> {
    let mut files = Vec::new();
    push_file(dir, "segl.toml", &mut files)?;
    if dir.join("segl.lock").is_file() {
        push_file(dir, "segl.lock", &mut files)?;
    }
    let spec = find_spec(dir)?;
    let spec_text = fs::read_to_string(&spec).map_err(|_| Error::Usage("missing specification".into()))?;
    let (name, _, _) = parse_spec_header(&spec_text)?;
    let stem = t17_stem(&name);
    let spec_name = format!("{stem}.spec.segl");
    let body = format!("{stem}.segl");
    if spec.file_name().and_then(|s| s.to_str()) != Some(spec_name.as_str()) {
        return Err(Error::Usage("specification file name does not match N8".into()));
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

fn collect_folder_inner(root: &Path, path: &Path, files: &mut Vec<(String, Vec<u8>)>) -> Result<()> {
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
            let ver = parts.next().ok_or_else(|| Error::Usage("missing version".into()))?;
            let nums: Vec<u64> = ver.split('.').map(|p| p.parse().unwrap_or(u64::MAX)).collect();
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
