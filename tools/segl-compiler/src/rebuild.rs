//! `seglc rebuild` (section 14.11). Builds a program again and compares it
//! with a container. Nothing built or read here is ever started.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use segl_container::manifest::{self, Manifest, Toolchain};
use segl_container::verify::{read_file, verify_program, VerifyInput};
use segl_container::{BuildKind, Registry};

use crate::build_record::{self as br, Dep};
use crate::deps::{self, Given, Stop};
use crate::error::Error;
use crate::native;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Verdict {
    Identical,
    Different,
    CannotCompare,
}

impl Verdict {
    /// `J66`.
    pub fn exit_code(self) -> u8 {
        match self {
            Verdict::Identical => 0,
            Verdict::Different => 6,
            Verdict::CannotCompare => 7,
        }
    }
}

#[derive(Clone, Debug)]
pub struct Report {
    pub verdict: Verdict,
    pub text: String,
}

/// Keeps text from a manifest or a folder on one harmless line.
fn clean(s: &str) -> String {
    s.chars()
        .map(|c| if (' '..='~').contains(&c) { c } else { '?' })
        .collect()
}

fn report(verdict: Verdict, lines: &[String]) -> Report {
    let mut text = String::from(match verdict {
        Verdict::Identical => "identical\n",
        Verdict::Different => "different\n",
        Verdict::CannotCompare => "can't be compared\n",
    });
    for l in lines {
        text += &clean(l);
        text.push('\n');
    }
    Report { verdict, text }
}

fn cannot(why: impl Into<String>) -> Report {
    report(Verdict::CannotCompare, &[why.into()])
}

impl Report {
    pub fn cannot(why: &str) -> Report {
        cannot(why)
    }
}

fn errors(e: &[Error]) -> Vec<String> {
    e.iter()
        .take(20)
        .map(|e| format!("build failed: {}", e.display_line()))
        .collect()
}

pub fn rebuild(folder: &Path, container: &Path, g: &Given) -> Report {
    rebuild_between(folder, container, g, &|| ())
}

/// `between` runs after the source was read and before the build.
pub fn rebuild_between(folder: &Path, container: &Path, g: &Given, between: &dyn Fn()) -> Report {
    let bytes = match read_file(container) {
        Ok(b) => b,
        Err(e) => return cannot(format!("container refused: {e}")),
    };
    let reg = match Registry::embedded() {
        Ok(r) => r,
        Err(e) => return cannot(e.to_string()),
    };
    let v = match verify_program(VerifyInput {
        container: &bytes,
        policy: &g.policy,
        policy_sig: &g.policy_sig,
        root_key: &g.root_key,
        target: Some("linux-x86_64"),
        kind: BuildKind::Test,
        registry: &reg,
    }) {
        Ok(v) => v,
        Err(e) => {
            let why = segl_container::openpgp::explain(&e, &bytes, &g.policy_sig)
                .map(|w| format!(" ({w})"))
                .unwrap_or_default();
            return cannot(format!("container refused: {e}{why}"));
        }
    };
    let m = &v.manifest;
    if m.kind != "program" || m.builds.len() != 1 {
        return cannot("the container must hold a program with exactly one build");
    }
    let read = || segl_container::source::read_tree(folder, &m.name);
    let tree = match read() {
        Ok(t) => t,
        Err(e) => {
            return cannot(format!(
                "cannot read the source: {}",
                e.to_string().trim().replace('\n', ": ")
            ))
        }
    };
    let stem = m.name.to_ascii_lowercase();
    for n in [
        "segl.toml".to_string(),
        format!("{stem}.spec.segl"),
        format!("{stem}.segl"),
    ] {
        if !tree.contains_key(&n) {
            return cannot(format!("cannot read the source: {n} is missing"));
        }
    }
    between();
    let theirs: Vec<Dep> = v.deps.iter().map(deps::dep).collect();
    let mut r = compare(&v, &tree, &stem, &theirs, g);
    if read().ok().as_ref() != Some(&tree) {
        return cannot("the source folder changed during the check");
    }
    for l in v.deps_text().lines().filter(|l| l.starts_with("warning:")) {
        r.text += &format!("{}\n", clean(l));
    }
    r
}

fn tool_lines(
    theirs: Option<&Toolchain>,
    segl: &str,
    backend: &str,
    ours: Option<&manifest::Tools>,
) -> Vec<String> {
    let Some(t) = theirs else {
        return vec!["tools differ: the recorded toolchain cannot be read".into()];
    };
    let mut out = vec![];
    if t.segl != segl {
        out.push(format!(
            "tools differ: seglc {} recorded, {segl} here",
            t.segl
        ));
    }
    if t.backend != backend {
        out.push(format!(
            "tools differ: backend {} recorded, {backend} here",
            t.backend
        ));
    }
    match (&t.tools, ours) {
        (None, _) => out.push("tools differ: runtime and ld not recorded".into()),
        (Some(a), Some(b)) => {
            if a.runtime != b.runtime {
                out.push("tools differ: another runtime recorded".into());
            }
            if a.ld != b.ld || a.ld_hash != b.ld_hash {
                out.push(format!(
                    "tools differ: ld {} recorded, {} here (or another file with that version)",
                    a.ld, b.ld
                ));
            }
        }
        (Some(_), None) => {}
    }
    out
}

fn lib_lines(theirs: &[Dep], ours: &[Dep]) -> Vec<String> {
    let names: BTreeSet<&String> = theirs.iter().chain(ours).map(|d| &d.name).collect();
    let mut out = vec![];
    for n in names {
        match (
            theirs.iter().find(|d| d.name == *n),
            ours.iter().find(|d| d.name == *n),
        ) {
            (Some(a), Some(b)) if a != b => {
                out.push(format!("differs: library {n}: {}", deps::differ(b, a)))
            }
            (Some(_), None) => out.push(format!("differs: library {n}: only in the container")),
            (None, Some(_)) => out.push(format!("differs: library {n}: only in the source")),
            _ => {}
        }
    }
    out
}

fn compare(
    v: &segl_container::verify::Verified<'_>,
    tree: &br::Tree,
    stem: &str,
    theirs: &[Dep],
    g: &Given,
) -> Report {
    let m = &v.manifest;
    let recorded = manifest::toolchain(v.manifest_bytes).ok();
    let mut diff: Vec<String> = vec![];
    if br::tree_hash(tree) != m.source_hash {
        diff.push("differs: source (source_hash)".into());
    }
    // Parts that need no build.
    let mut early = diff.clone();
    let locked = match tree.get("segl.lock") {
        Some(b) => br::parse_lock(b).ok(),
        None => Some(vec![]),
    };
    if let Some(l) = &locked {
        early.extend(lib_lines(theirs, l));
    }
    let built = &m.builds[0].path;
    let held: BTreeMap<&str, &[u8]> = v
        .files
        .iter()
        .filter(|f| f.0 != *built)
        .map(|f| (f.0.as_str(), f.1))
        .collect();
    let given: BTreeMap<&str, &[u8]> = tree
        .iter()
        .filter(|f| f.0.starts_with("assets/"))
        .map(|f| (f.0.as_str(), &f.1[..]))
        .collect();
    let mut assets = vec![];
    for n in held.keys().chain(given.keys()).collect::<BTreeSet<_>>() {
        let what = if n.starts_with("assets/") {
            "asset"
        } else {
            "file"
        };
        match (held.get(n), given.get(n)) {
            (Some(a), Some(b)) if a != b => assets.push(format!("differs: {what} {n}")),
            (Some(_), None) => assets.push(format!("differs: {what} {n}: only in the container")),
            (None, Some(_)) => assets.push(format!("differs: {what} {n}: only in the source")),
            _ => {}
        }
    }
    early.extend(assets.iter().cloned());

    let failed = |mut why: Vec<String>| {
        let backend = native::backend("linux-x86_64")
            .map(|b| b.name())
            .unwrap_or("");
        let here = native::Linker::find().ok().map(|l| manifest::Tools {
            runtime: recorded
                .as_ref()
                .and_then(|t| t.tools.as_ref())
                .map_or([0; 64], |t| t.runtime),
            ld: l.version,
            ld_hash: l.hash,
        });
        let tools = tool_lines(recorded.as_ref(), crate::VERSION, backend, here.as_ref());
        let mut lines = early.clone();
        let verdict = if lines.is_empty() {
            Verdict::CannotCompare
        } else {
            Verdict::Different
        };
        lines.extend(tools);
        lines.append(&mut why);
        report(verdict, &lines)
    };

    let c = match deps::compile_tree(tree, stem, g) {
        Ok(c) => c,
        Err(Stop::Libraries(odd)) => {
            let mut lines = early.clone();
            lines.extend(odd.into_iter().map(|o| format!("differs: {o}")));
            return report(Verdict::Different, &lines);
        }
        Err(Stop::Other(e)) => return failed(errors(&e)),
    };
    let (program, rec) = match native::build_from(&c, tree) {
        Ok(x) => x,
        Err(e) => return failed(errors(&e)),
    };
    let made = rec.text().map_err(|e| vec![e]).and_then(|t| {
        segl_container::pack::program_in_memory(
            tree.clone(),
            &m.name,
            t.as_bytes(),
            program.clone(),
        )
        .map_err(|e| vec![format!("build failed: {e}")])
    });
    let (mine, _) = match made {
        Ok(x) => x,
        Err(e) => return failed(e),
    };
    let (Ok(n), Ok(tc)) = (
        manifest::parse_manifest(&mine, BuildKind::Test),
        manifest::toolchain(&mine),
    ) else {
        return cannot("the new manifest cannot be read");
    };
    diff.extend(lib_lines(theirs, &rec.deps));
    match (
        manifest::permissions(v.manifest_bytes),
        manifest::permissions(&mine),
    ) {
        (Ok(a), Ok(b)) if a == b => {}
        _ => diff.push("differs: permissions".into()),
    }
    diff.extend(assets);
    diff.extend(other_fields(m, v.manifest_bytes, &n));
    let tools = tool_lines(recorded.as_ref(), &tc.segl, &tc.backend, tc.tools.as_ref());
    let same = v.files.iter().any(|f| f.0 == *built && f.1 == &program[..]);
    let hash = format!("program sha3_512: {}", rec.program_sha3_512);

    if diff.is_empty() && same {
        if tools.is_empty() && mine != v.manifest_bytes {
            return report(
                Verdict::Different,
                &["differs: another part of the manifest".into(), hash],
            );
        }
        let mut lines = tools;
        lines.push(hash);
        lines.push("these tools make exactly this content from this source".into());
        lines.push(
            "this does not show that the source is harmless or that the tools are unchanged".into(),
        );
        return report(Verdict::Identical, &lines);
    }
    let verdict = if diff.is_empty() && !tools.is_empty() {
        Verdict::CannotCompare
    } else {
        Verdict::Different
    };
    let mut lines = diff;
    if !same {
        lines.push(if tools.is_empty() {
            "differs: program".into()
        } else {
            "the program differs, which the other tools may explain".into()
        });
    }
    lines.extend(tools);
    lines.push(hash);
    report(verdict, &lines)
}

fn other_fields(a: &Manifest, raw: &[u8], b: &Manifest) -> Vec<String> {
    let mut out = vec![];
    let mut see = |odd: bool, what: &str| {
        if odd {
            out.push(format!("differs: {what}"));
        }
    };
    see(a.version != b.version, "version");
    see(a.profile != b.profile, "profile");
    see(a.builds[0].path != b.builds[0].path, "path of the program");
    see(!a.unsafe_bridges.is_empty(), "unsafe_bridges");
    see(
        !manifest::hardening_off(raw).is_ok_and(|h| h.is_empty()),
        "hardening_off",
    );
    out
}
