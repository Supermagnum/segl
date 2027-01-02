use crate::sha3_512;
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

use crate::cbor::{encode_array_header, encode_bytes, encode_text};
use crate::container::parse_header;
use crate::error::{Error, Result};
use crate::manifest::{parse_manifest, Manifest};
use crate::registry::BuildKind;
use crate::verify::{verify_library, VerifyInput, DEPS_CHECKED};

pub struct SourceInput<'a> {
    pub folder: &'a Path,
    pub container: &'a [u8],
    pub policy: &'a [u8],
    pub policy_sig: &'a [u8],
    pub root_key: &'a [u8],
    pub kind: BuildKind,
    pub registry: &'a crate::registry::Registry,
}

pub fn verify_source(input: SourceInput<'_>) -> Result<String> {
    let deps = verify_library(VerifyInput {
        container: input.container,
        policy: input.policy,
        policy_sig: input.policy_sig,
        root_key: input.root_key,
        target: None,
        kind: input.kind,
        registry: input.registry,
    })?
    .deps_text();

    let header = parse_header(input.container)?;
    let start = header.manifest_off as usize;
    let end = start + header.manifest_len as usize;
    let manifest_bytes = input.container.get(start..end).ok_or(Error::Header)?;
    let manifest = parse_manifest(manifest_bytes, input.kind)?;

    let stem = t17_stem(&manifest.name);
    check_n8_names(input.folder, &stem)?;

    let mut source = BTreeMap::new();
    let mut unchecked = Vec::new();
    collect_tree(
        input.folder,
        input.folder,
        &stem,
        &mut source,
        &mut unchecked,
    )?;

    let files: Vec<(String, Vec<u8>)> = source.into_iter().collect();
    let hash = source_tree_hash(&files);
    let mut detail = String::new();

    if manifest.kind == "library" {
        let listed = library_diffs(&manifest, &files);
        if !listed.is_empty() {
            detail.push_str(&listed);
        }
    }

    if hash != manifest.source_hash {
        if manifest.kind != "library" {
            detail.push_str("source tree differs\n");
            detail.push_str(
                "a program or service manifest holds one hash for the whole source tree\n",
            );
        } else if detail.is_empty() {
            detail.push_str("source tree differs\n");
        }
        return Err(Error::Source { detail });
    }

    let mut out = String::from(
        "accepted\ncontainer rollback check not done\npolicy rollback check not done\n",
    );
    out.push_str(DEPS_CHECKED);
    out.push_str(&deps);
    out.push_str("the result is true only for the moment of the check\n");
    out.push_str("the files match what the publisher signed\n");
    out.push_str("this does not show that the code is good\n");
    unchecked.sort();
    for path in unchecked {
        out.push_str(&format!("not checked: {path}\n"));
    }
    Ok(out)
}

/// Reads the source tree as `verify_source` does, without comparing the hash (`J65`).
pub fn read_tree(folder: &Path, name: &str) -> Result<BTreeMap<String, Vec<u8>>> {
    let stem = t17_stem(name);
    check_n8_names(folder, &stem)?;
    let mut source = BTreeMap::new();
    collect_tree(folder, folder, &stem, &mut source, &mut Vec::new())?;
    Ok(source)
}

fn library_diffs(manifest: &Manifest, files: &[(String, Vec<u8>)]) -> String {
    let mut expected = BTreeMap::new();
    for file in &manifest.files {
        expected.insert(file.path.clone(), file.sha3_512);
    }
    let mut found = BTreeMap::new();
    for (path, data) in files {
        let digest = sha3_512(data);
        found.insert(path.clone(), digest);
    }
    let mut names = BTreeSet::new();
    names.extend(expected.keys().cloned());
    names.extend(found.keys().cloned());
    let mut lines = Vec::new();
    for name in names {
        match (expected.get(&name), found.get(&name)) {
            (Some(a), Some(b)) if a != b => lines.push(format!("changed: {name}")),
            (Some(_), None) => lines.push(format!("removed: {name}")),
            (None, Some(_)) => lines.push(format!("added: {name}")),
            _ => {}
        }
    }
    if lines.is_empty() {
        String::new()
    } else {
        let mut text = lines.join("\n");
        text.push('\n');
        text
    }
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

fn check_n8_names(folder: &Path, stem: &str) -> Result<()> {
    let spec = format!("{stem}.spec.segl");
    let body = format!("{stem}.segl");
    if !folder.join(&spec).is_file() {
        return Err(Error::Source {
            detail: format!("missing: {spec}\n"),
        });
    }
    if !folder.join(&body).is_file() {
        return Err(Error::Source {
            detail: format!("missing: {body}\n"),
        });
    }
    let entries = fs::read_dir(folder).map_err(|_| Error::Source {
        detail: "cannot read source tree\n".into(),
    })?;
    for entry in entries {
        let entry = entry.map_err(|_| Error::Source {
            detail: "cannot read source tree\n".into(),
        })?;
        let name = entry.file_name();
        let name = name.to_string_lossy();
        if name.ends_with(".segl") && name != spec && name != body {
            return Err(Error::Source {
                detail: format!("extra source file: {name}\n"),
            });
        }
    }
    Ok(())
}

fn collect_tree(
    root: &Path,
    path: &Path,
    stem: &str,
    source: &mut BTreeMap<String, Vec<u8>>,
    unchecked: &mut Vec<String>,
) -> Result<()> {
    let meta = fs::symlink_metadata(path).map_err(|_| Error::Source {
        detail: "cannot read source tree\n".into(),
    })?;
    if meta.file_type().is_symlink() {
        return Err(Error::Source {
            detail: format!("symbolic link: {}\n", rel_name(root, path)),
        });
    }
    if meta.is_dir() {
        let entries = fs::read_dir(path).map_err(|_| Error::Source {
            detail: "cannot read source tree\n".into(),
        })?;
        for entry in entries {
            let entry = entry.map_err(|_| Error::Source {
                detail: "cannot read source tree\n".into(),
            })?;
            collect_tree(root, &entry.path(), stem, source, unchecked)?;
        }
        return Ok(());
    }
    if !meta.is_file() {
        return Err(Error::Source {
            detail: format!("not a regular file: {}\n", rel_name(root, path)),
        });
    }
    if path == root {
        return Ok(());
    }
    let rel = rel_name(root, path);
    if in_source_tree(&rel, stem) {
        if !valid_n4(&rel) {
            return Err(Error::Source {
                detail: format!("bad path: {rel}\n"),
            });
        }
        let data = fs::read(path).map_err(|_| Error::Source {
            detail: format!("cannot read {rel}\n"),
        })?;
        source.insert(rel, data);
    } else {
        unchecked.push(rel);
    }
    Ok(())
}

fn in_source_tree(rel: &str, stem: &str) -> bool {
    let spec = format!("{stem}.spec.segl");
    let body = format!("{stem}.segl");
    rel == "segl.toml"
        || rel == "segl.lock"
        || rel == spec
        || rel == body
        || rel.starts_with("tests/")
        || rel.starts_with("assets/")
        || rel.starts_with("bridges/")
}

fn valid_n4(path: &str) -> bool {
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

fn rel_name(root: &Path, path: &Path) -> String {
    path.strip_prefix(root)
        .unwrap_or(path)
        .to_string_lossy()
        .replace('\\', "/")
}

#[allow(dead_code)]
fn _keep_pathbuf(p: PathBuf) -> PathBuf {
    p
}
