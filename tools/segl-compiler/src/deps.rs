//! Finds, verifies and locks signed libraries (`D10` to `D14`, `J56`, `J57`).
//! Only a test build has this module.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

use segl_container::format::{upper, MAX_ENTRY, PAIR_FILE};
use segl_container::manifest::{self, DepEntry};
use segl_container::verify::{read_file_during, read_limited, verify_library, VerifyInput};
use segl_container::{BuildKind, Registry};

use crate::ast::*;
use crate::build_record::{self as br, Dep};
use crate::check::{check_units, uses_of, Checked};
use crate::error::Error;
use crate::project::{from_tree, load, Source};
use crate::sir::{Kind, Unit};

const MAX_DEPTH: usize = 8;

/// The trust policy and the library files given on the command line.
#[derive(Clone, Debug, Default)]
pub struct Given {
    pub policy: Vec<u8>,
    pub policy_sig: Vec<u8>,
    pub root_key: Vec<u8>,
    pub libraries: Vec<PathBuf>,
}

/// Changes to `segl.lock` that the person allowed (`J57`).
#[derive(Clone, Debug, Default)]
pub struct Relock {
    pub new_signer: Vec<String>,
    pub downgrade: Vec<String>,
}

type R<T> = Result<T, Vec<Error>>;

fn fail<T>(code: &'static str, m: impl Into<String>, path: &str) -> R<T> {
    Err(vec![Error::new(code, m, path, 1, 1)])
}
fn no<T>(m: impl Into<String>, path: &str) -> R<T> {
    fail("E0701", m, path)
}
fn at<T>(code: &'static str, m: impl Into<String>, path: &str, p: Pos) -> R<T> {
    Err(vec![Error::new(code, m, path, p.line, p.column)])
}

impl Given {
    /// Reads the policy, its signature in `<policy>.sig` and the root key.
    pub fn read(policy: &str, root_key: &str, libraries: Vec<PathBuf>) -> R<Given> {
        let get = |p: &str, max| read_limited(Path::new(p), max).or_else(|e| no(e.to_string(), p));
        Ok(Given {
            policy: get(policy, segl_container::MAX_POLICY)?,
            policy_sig: get(&format!("{policy}.sig"), MAX_ENTRY)?,
            root_key: get(root_key, PAIR_FILE)?,
            libraries,
        })
    }
}

pub(crate) fn dep(d: &DepEntry) -> Dep {
    Dep {
        name: d.name.clone(),
        version: br::version_text(d.version),
        hash: br::hex(&d.hash),
        signer: upper(&d.signer),
    }
}

struct Lib {
    src: Option<Source>,
    uses: Vec<(String, String, String, Pos)>,
    path: String,
    version: String,
    hash: String,
    signers: Vec<String>,
    deps: Vec<Dep>,
}

fn clauses(src: &Source) -> R<Vec<(String, String, String, Pos)>> {
    let us = uses_of(src);
    let mut seen = BTreeSet::new();
    for (n, min, key, p) in &us {
        if !seen.insert(n) {
            return at(
                "E0102",
                format!("{n} is named in two use clauses"),
                &src.spec_path,
                *p,
            );
        }
        if !br::key_ok(key) {
            return at(
                "E0701",
                format!("the key identifier for {n} must be 128 uppercase hex digits"),
                &src.spec_path,
                *p,
            );
        }
        if !br::semver(&format!("{min}.0")) {
            return at("E0701", format!("bad version for {n}"), &src.spec_path, *p);
        }
    }
    Ok(us)
}

/// Verifies the bytes of one library and reads its source from them.
fn open(file: &Path, bytes: &[u8], g: &Given, reg: &Registry) -> R<(String, Lib)> {
    let path = file.display().to_string();
    let v = match verify_library(VerifyInput {
        container: bytes,
        policy: &g.policy,
        policy_sig: &g.policy_sig,
        root_key: &g.root_key,
        target: None,
        kind: BuildKind::Test,
        registry: reg,
    }) {
        Ok(v) => v,
        Err(e) => {
            let why = segl_container::openpgp::explain(&e, bytes, &g.policy_sig)
                .map(|w| format!(" ({w})"))
                .unwrap_or_default();
            return no(format!("the library was refused: {e}{why}"), &path);
        }
    };
    let m = &v.manifest;
    let name = m.name.clone();
    let bad = |why: &str| {
        vec![Error::new(
            "E0701",
            format!("library {name}: {why}"),
            &path,
            1,
            1,
        )]
    };
    if m.kind != "library" || m.profile != "server" {
        return Err(bad("expected a library with profile server"));
    }
    let hard =
        manifest::hardening_off(v.manifest_bytes).map_err(|_| bad("malformed hardening_off"))?;
    if !hard.is_empty() {
        return Err(bad("hardening is turned off"));
    }
    if !m.unsafe_bridges.is_empty() {
        return Err(bad("bridges are refused"));
    }
    let stem = name.to_ascii_lowercase();
    let (spec, body) = (format!("{stem}.spec.segl"), format!("{stem}.segl"));
    let mut tree = br::Tree::new();
    for (p, b) in &v.files {
        if p.starts_with("bridges/") {
            return Err(bad("bridges are refused"));
        }
        let known = p == "segl.toml"
            || p == "segl.lock"
            || *p == spec
            || *p == body
            || p.starts_with("tests/")
            || p.starts_with("assets/");
        if !known {
            return Err(bad("the payload holds a file outside the source tree"));
        }
        tree.insert(p.clone(), b.to_vec());
    }
    if br::tree_hash(&tree) != m.source_hash {
        return Err(bad("source_hash does not match the payload"));
    }
    if !["segl.toml", &spec, &body]
        .iter()
        .all(|n| tree.contains_key(*n))
    {
        return Err(bad("a source file is missing"));
    }
    let src = from_tree(&tree, &stem, file)?;
    let (Some(s), Some(b)) = (&src.spec, &src.body) else {
        return Err(bad("a source file is missing"));
    };
    let version = br::version_text(m.version);
    let profiles: Vec<&str> = s
        .clauses
        .iter()
        .filter_map(|c| {
            if let Clause::Profile(p) = c {
                Some(p.as_str())
            } else {
                None
            }
        })
        .collect();
    if src.kind != Kind::Library
        || s.name != name
        || b.name != name
        || s.version.as_deref() != Some(&version)
        || profiles != ["server"]
    {
        return Err(bad("the source does not match the manifest"));
    }
    if s.decls
        .iter()
        .chain(&b.decls)
        .any(|d| matches!(d, Decl::Bridge(_)))
    {
        return Err(bad("bridges are refused"));
    }
    let mut listed = manifest::permissions(v.manifest_bytes)
        .map_err(|_| bad("unsupported permission in the manifest"))?;
    let mut wanted = Vec::new();
    for c in &s.clauses {
        if let Clause::Requires(r) = c {
            let area = match &r.args[..] {
                [] => None,
                [(
                    k,
                    Expr {
                        kind: ExprKind::Literal(Literal::String(a)),
                        ..
                    },
                )] if k == "area" => Some(a.clone()),
                _ => return Err(bad("unsupported permission")),
            };
            wanted.push(manifest::PermissionEntry {
                id: r.parts.join("."),
                area,
            });
        }
    }
    listed.sort();
    wanted.sort();
    if listed != wanted {
        return Err(bad("permissions in the manifest differ from the source"));
    }
    let deps: Vec<Dep> = v.deps.iter().map(dep).collect();
    let locked = match tree.get("segl.lock") {
        Some(l) => br::parse_lock(l).map_err(|e| bad(&e))?,
        None => vec![],
    };
    if locked != deps {
        return Err(bad("dependencies in the manifest differ from segl.lock"));
    }
    let uses = clauses(&src)?;
    let lib = Lib {
        path: src.spec_path.clone(),
        src: Some(src),
        uses,
        version,
        hash: br::hex(&br::sha3_512(v.manifest_bytes)),
        signers: v.signers.iter().map(|s| upper(s)).collect(),
        deps,
    };
    Ok((name, lib))
}

struct Graph {
    libs: BTreeMap<String, Lib>,
    /// Libraries in the order found, each after those it uses.
    order: Vec<Dep>,
    below: BTreeMap<String, BTreeSet<String>>,
    height: BTreeMap<String, usize>,
}

fn too_many<T>(path: &str) -> R<T> {
    fail(
        "E1003",
        format!("a build can use at most {} libraries", br::MAX_DEPS),
        path,
    )
}
fn too_deep<T>(path: &str) -> R<T> {
    fail(
        "E1003",
        format!("a chain of libraries is longer than {MAX_DEPTH}"),
        path,
    )
}

/// `D4`: looks for a cycle by name before any hash is compared.
fn cycle(
    libs: &BTreeMap<String, Lib>,
    n: &str,
    stack: &mut Vec<String>,
    done: &mut BTreeSet<String>,
) -> R<()> {
    if done.contains(n) {
        return Ok(());
    }
    let Some(l) = libs.get(n) else { return Ok(()) };
    stack.push(n.into());
    for (next, _, _, p) in &l.uses {
        if let Some(i) = stack.iter().position(|s| s == next) {
            let mut way = stack[i..].to_vec();
            way.push(next.clone());
            return at(
                "E0702",
                format!("cyclic dependency: {}", way.join(" -> ")),
                &l.path,
                *p,
            );
        }
        cycle(libs, next, stack, done)?;
    }
    stack.pop();
    done.insert(n.into());
    Ok(())
}

pub(crate) fn differ(a: &Dep, b: &Dep) -> String {
    if a.version != b.version {
        format!("{} has version {} and not {}", a.name, a.version, b.version)
    } else if a.signer != b.signer {
        format!("{} is signed by another key than recorded", a.name)
    } else {
        format!(
            "the manifest hash of {} differs from the recorded one",
            a.name
        )
    }
}

impl Graph {
    fn find(&self, n: &str) -> Option<&Dep> {
        self.order.iter().find(|d| d.name == n)
    }

    fn visit(&mut self, u: &(String, String, String, Pos), path: &str, depth: usize) -> R<()> {
        let (n, min, key, p) = u;
        let Some(l) = self.libs.get(n) else {
            return at(
                "E0701",
                format!("no file was given for library {n}"),
                path,
                *p,
            );
        };
        if !l.signers.contains(key) {
            return at(
                "E0701",
                format!("library {n} is not signed by the key in this use clause"),
                path,
                *p,
            );
        }
        if !br::fits(min, br::numbers(&l.version)) {
            return at(
                "E0701",
                format!(
                    "library {n} has version {}, which does not fit {min}",
                    l.version
                ),
                path,
                *p,
            );
        }
        let me = Dep {
            name: n.clone(),
            version: l.version.clone(),
            hash: l.hash.clone(),
            signer: key.clone(),
        };
        if depth > MAX_DEPTH {
            return too_deep(path);
        }
        if let Some(old) = self.find(n) {
            if *old != me {
                return at(
                    "E0701",
                    format!("two different libraries named {n}: {}", differ(&me, old)),
                    path,
                    *p,
                );
            }
            if depth + self.height[n] - 1 > MAX_DEPTH {
                return too_deep(path);
            }
            return Ok(());
        }
        let (uses, inner, listed) = (l.uses.clone(), l.path.clone(), l.deps.clone());
        let mut below = BTreeSet::new();
        let mut height = 1;
        for x in &uses {
            self.visit(x, &inner, depth + 1)?;
            below.insert(x.0.clone());
            below.extend(self.below[&x.0].iter().cloned());
            height = height.max(self.height[&x.0] + 1);
        }
        let found: Vec<Dep> = below.iter().filter_map(|b| self.find(b).cloned()).collect();
        if found != listed {
            for (a, b) in found.iter().zip(&listed) {
                if a.name == b.name && a != b {
                    return no(
                        format!(
                            "library {n} was locked with another library: {}",
                            differ(a, b)
                        ),
                        &inner,
                    );
                }
            }
            return no(
                format!("the dependencies of library {n} differ from those found"),
                &inner,
            );
        }
        self.below.insert(n.clone(), below);
        self.height.insert(n.clone(), height);
        self.order.push(me);
        if self.order.len() > br::MAX_DEPS {
            return too_many(path);
        }
        Ok(())
    }
}

fn read_lock(dir: &Path) -> R<Option<(Vec<u8>, Vec<Dep>)>> {
    let f = dir.join("segl.lock");
    let path = f.display().to_string();
    if matches!(fs::symlink_metadata(&f), Err(e) if e.kind() == std::io::ErrorKind::NotFound) {
        return Ok(None);
    }
    let b = br::read_plain(&f, br::MAX_LOCK).or_else(|e| no(e, &path))?;
    let ds = br::parse_lock(&b).or_else(|e| no(e, &path))?;
    Ok(Some((b, ds)))
}

/// Verifies every library and puts them in order.
fn resolve(src: &Source, g: &Given, during: Option<&dyn Fn()>, between: &dyn Fn()) -> R<Graph> {
    let bytes = read_all(src, g, during)?;
    between();
    resolve_bytes(src, g, &bytes)
}

fn read_all(src: &Source, g: &Given, during: Option<&dyn Fn()>) -> R<Vec<Vec<u8>>> {
    let uses = clauses(src)?;
    let here = src.spec_path.as_str();
    if uses.is_empty() {
        return no(
            "this container has no use clause, so it needs no libraries",
            here,
        );
    }
    if !matches!(src.kind, Kind::Program | Kind::Library) {
        return fail(
            "",
            "not supported yet: dependencies outside a program or library folder",
            here,
        );
    }
    if g.libraries.len() > br::MAX_DEPS {
        return too_many(here);
    }
    // Each file is read once. Everything after this uses these bytes.
    let mut bytes = Vec::new();
    for f in &g.libraries {
        bytes.push(read_file_during(f, during).or_else(|e| {
            no(
                format!("cannot read the library: {e}"),
                &f.display().to_string(),
            )
        })?);
    }
    Ok(bytes)
}

fn resolve_bytes(src: &Source, g: &Given, bytes: &[Vec<u8>]) -> R<Graph> {
    let uses = clauses(src)?;
    let here = src.spec_path.as_str();
    let reg = Registry::embedded().or_else(|e| no(e.to_string(), here))?;
    let mut libs = BTreeMap::new();
    for (f, b) in g.libraries.iter().zip(bytes) {
        let (n, l) = open(f, b, g, &reg)?;
        if libs.contains_key(&n) {
            return no(
                format!("two files were given for library {n}"),
                &f.display().to_string(),
            );
        }
        libs.insert(n, l);
    }
    let mut done = BTreeSet::new();
    for u in &uses {
        cycle(&libs, &u.0, &mut vec![], &mut done)?;
    }
    let mut graph = Graph {
        libs,
        order: vec![],
        below: BTreeMap::new(),
        height: BTreeMap::new(),
    };
    for u in &uses {
        graph.visit(u, here, 1)?;
    }
    if let Some(n) = graph.libs.keys().find(|n| graph.find(n).is_none()) {
        return no(format!("no use clause needs library {n}"), here);
    }
    Ok(graph)
}

fn sorted(g: &Graph) -> Vec<Dep> {
    let mut ds = g.order.clone();
    ds.sort_by(|a, b| a.name.cmp(&b.name));
    ds
}

fn build(src: Source, mut g: Graph) -> R<Checked> {
    let mut libs = Vec::new();
    for d in &g.order {
        let s = g
            .libs
            .get_mut(&d.name)
            .and_then(|l| l.src.take())
            .expect("each library once");
        let unit = Unit {
            name: d.name.clone(),
            version: d.version.clone(),
            file: format!("{}.segl", d.name.to_ascii_lowercase()),
            spec_path: s.spec_path.clone(),
            body_path: s.body_path.clone(),
            hash: d.hash.clone(),
            signer: d.signer.clone(),
            ..Unit::default()
        };
        libs.push((s, unit));
    }
    let c = crate::on_big_stack(move || check_units(src, libs))?;
    crate::finish(c)
}

pub fn compile(path: &Path, g: &Given) -> R<Checked> {
    compile_between(path, g, &|| ())
}

/// `between` runs after the library files were read.
pub fn compile_between(path: &Path, g: &Given, between: &dyn Fn()) -> R<Checked> {
    compile_hooked(path, g, None, between)
}

/// `during` runs in the middle of reading each library file.
pub fn compile_during(path: &Path, g: &Given, during: &dyn Fn()) -> R<Checked> {
    compile_hooked(path, g, Some(during), &|| ())
}

fn compile_hooked(
    path: &Path,
    g: &Given,
    during: Option<&dyn Fn()>,
    between: &dyn Fn(),
) -> R<Checked> {
    let src = load(path)?;
    let graph = resolve(&src, g, during, between)?;
    let file = src.dir.join("segl.lock").display().to_string();
    let lock = read_lock(&src.dir)?;
    locked_build(src, graph, lock, &file)
}

fn locked_build(
    mut src: Source,
    graph: Graph,
    lock: Option<(Vec<u8>, Vec<Dep>)>,
    file: &str,
) -> R<Checked> {
    let file = file.to_string();
    let Some((bytes, locked)) = lock else {
        return no("segl.lock is missing; run seglc lock", &file);
    };
    let found = sorted(&graph);
    for d in &found {
        match locked.iter().find(|l| l.name == d.name) {
            None => return no(format!("segl.lock has no entry for {}", d.name), &file),
            Some(l) if l != d => {
                return no(format!("segl.lock does not match: {}", differ(d, l)), &file)
            }
            _ => {}
        }
    }
    if let Some(l) = locked.iter().find(|l| !found.contains(l)) {
        return no(
            format!("segl.lock has an extra entry for {}", l.name),
            &file,
        );
    }
    src.read.push(("segl.lock".into(), br::sha3_512(&bytes)));
    build(src, graph)
}

/// `seglc lock` (`J57`).
pub fn lock(path: &Path, g: &Given, allow: &Relock) -> R<PathBuf> {
    lock_showing(path, g, allow).map(|x| x.0)
}

/// Like `lock`. Also returns one line for each library added for the first time.
pub fn lock_showing(path: &Path, g: &Given, allow: &Relock) -> R<(PathBuf, String)> {
    let src = load(path)?;
    let dir = src.dir.clone();
    let out = dir.join("segl.lock");
    let file = out.display().to_string();
    let old = read_lock(&dir)?.map(|x| x.1).unwrap_or_default();
    let graph = resolve(&src, g, None, &|| ())?;
    let new = sorted(&graph);
    for n in allow.new_signer.iter().chain(&allow.downgrade) {
        if !new.iter().any(|d| d.name == *n) {
            return no(format!("no library named {n}"), &file);
        }
    }
    for d in &new {
        let Some(o) = old.iter().find(|o| o.name == d.name) else {
            continue;
        };
        let n = &d.name;
        if o.signer != d.signer && !allow.new_signer.contains(n) {
            return no(
                format!("the signer of {n} changed; give --allow-new-signer {n} to accept it"),
                &file,
            );
        }
        if d.numbers() < o.numbers() && !allow.downgrade.contains(n) {
            return no(
                format!(
                    "{n} would go down from {} to {}; give --allow-downgrade {n} to accept it",
                    o.version, d.version
                ),
                &file,
            );
        }
        if o.version == d.version && o.hash != d.hash {
            return no(
                format!("{n} {} has another manifest hash than before", d.version),
                &file,
            );
        }
    }
    let mut shown = String::new();
    for d in new.iter().filter(|d| !old.iter().any(|o| o.name == d.name)) {
        shown += &format!(
            "new library: {} {} signer {}\n",
            d.name, d.version, d.signer
        );
    }
    let text = br::lock_text(&new).or_else(|e| no(e, &file))?;
    build(src, graph)?;
    crate::native::put(&dir, &out, text.as_bytes(), 0o644)?;
    Ok((out, shown))
}

/// Why a source tree in memory gave no program.
pub(crate) enum Stop {
    /// Verified libraries that do not fit (`J68`).
    Libraries(Vec<String>),
    Other(Vec<Error>),
}
impl From<Vec<Error>> for Stop {
    fn from(e: Vec<Error>) -> Stop {
        Stop::Other(e)
    }
}

/// Compiles a source tree held in memory (`J65`).
pub(crate) fn compile_tree(tree: &br::Tree, stem: &str, g: &Given) -> Result<Checked, Stop> {
    let src = from_tree(tree, stem, Path::new(""))?;
    let uses = clauses(&src)?;
    if uses.is_empty() && g.libraries.is_empty() {
        let c = crate::on_big_stack(move || crate::check::check_source(src))?;
        return Ok(crate::finish(c)?);
    }
    let bytes = read_all(&src, g, None)?;
    let lock = match tree.get("segl.lock") {
        Some(b) => Some((
            b.clone(),
            br::parse_lock(b).or_else(|e| no(e, "segl.lock"))?,
        )),
        None => None,
    };
    if let Some((_, locked)) = &lock {
        let reg = Registry::embedded().or_else(|e| no(e.to_string(), stem))?;
        let mut odd = Vec::new();
        for (f, b) in g.libraries.iter().zip(&bytes) {
            let (n, l) = open(f, b, g, &reg)?;
            match locked.iter().find(|d| d.name == n) {
                Some(d) => {
                    let signer = if l.signers.contains(&d.signer) {
                        d.signer.clone()
                    } else {
                        l.signers.first().cloned().unwrap_or_default()
                    };
                    let now = Dep {
                        name: n.clone(),
                        version: l.version,
                        hash: l.hash,
                        signer,
                    };
                    if now != *d {
                        odd.push(format!("library {n}: {}", differ(&now, d)));
                    }
                }
                None => odd.push(format!("library {n}: not in segl.lock")),
            }
        }
        if !odd.is_empty() {
            return Err(Stop::Libraries(odd));
        }
    }
    let graph = resolve_bytes(&src, g, &bytes)?;
    Ok(locked_build(src, graph, lock, "segl.lock")?)
}
