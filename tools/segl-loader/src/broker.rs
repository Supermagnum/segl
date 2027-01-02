//! The broker that serves the permitted requests of one program (section 14.9).

use std::collections::BTreeMap;
use std::ffi::CString;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::{Duration, Instant};

use crate::sys;
use crate::Refusal;

pub const OK: u32 = 0;
pub const DENIED: u32 = 1;
pub const TIMEOUT: u32 = 2;
pub const TOO_LARGE: u32 = 3;
pub const INVALID_TEXT: u32 = 4;
pub const INVALID_NAME: u32 = 5;
pub const NOT_FOUND: u32 = 6;
pub const EXISTS: u32 = 7;
pub const NOT_A_FILE: u32 = 8;
pub const NO_SPACE: u32 = 9;
pub const LIMIT: u32 = 10;
pub const END_OF_INPUT: u32 = 11;
pub const FAILED: u32 = 13;

pub const MAX_FILE: usize = 1 << 20;
pub const MAX_LINE: usize = 1 << 16;
pub const MAX_NAME: usize = 1024;
pub const MAX_AREAS: usize = 16;
pub const MAX_TOTAL: u64 = 256 << 20;
pub const MAX_REQUESTS: u64 = 1_000_000;
pub const MAX_WRITES: u64 = 1000;
const TEMP: &str = ".segl-";

const SHOW: u8 = 1;
const LINE: u8 = 2;
const READ: u8 = 3;
const CREATE: u8 = 4;
const REPLACE: u8 = 5;
const SECRET: u8 = 6;
/// Operations 16 to 18 are 3 to 5 for bytes.
const BYTES: u8 = 13;

/// One permission of a verified manifest. An argument that is not text is `None`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Grant {
    pub id: String,
    pub args: Vec<(String, Option<String>)>,
}

/// `A9`.
pub fn area_ok(n: &str) -> bool {
    n.len() <= 64
        && n.starts_with(|c: char| c.is_ascii_lowercase())
        && n.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
}

#[derive(Default, Debug)]
pub struct Rights {
    pub show: bool,
    pub line: bool,
    pub crypto: bool,
    /// Area to (read, write).
    pub areas: BTreeMap<String, (bool, bool)>,
}

/// `J38`. `None` when any entry is not accepted.
pub fn rights(g: &[Grant]) -> Option<Rights> {
    let mut r = Rights::default();
    for x in g {
        let slot = match (x.id.as_str(), &x.args[..]) {
            ("console.write", []) => &mut r.show,
            ("console.read", []) => &mut r.line,
            ("crypto.use", []) => &mut r.crypto,
            ("storage.read" | "storage.write", [(k, Some(a))]) if k == "area" && area_ok(a) => {
                let e = r.areas.entry(a.clone()).or_default();
                if x.id == "storage.read" {
                    &mut e.0
                } else {
                    &mut e.1
                }
            }
            _ => return None,
        };
        if std::mem::replace(slot, true) {
            return None;
        }
    }
    (r.areas.len() <= MAX_AREAS).then_some(r)
}

pub struct Area {
    pub name: String,
    pub dir: sys::Fd,
    pub read: bool,
    pub write: bool,
}

pub struct Plan {
    pub show: bool,
    pub line: bool,
    /// The checked bytes of the crypto broker (`J74`).
    pub crypto: Option<Vec<u8>>,
    pub areas: Vec<Area>,
}

/// `J39`. `None` for a program without permissions.
pub fn connect(g: &[Grant], given: &[(String, PathBuf)]) -> Result<Option<Plan>, Refusal> {
    let r = rights(g).ok_or(Refusal::Unsupported("programs with permissions".into()))?;
    let no = |m: String| Err(Refusal::Sandbox(m));
    for (i, (n, _)) in given.iter().enumerate() {
        if !r.areas.contains_key(n) {
            return no(format!("the manifest lists no area {}", n.escape_default()));
        }
        if given[..i].iter().any(|o| o.0 == *n) {
            return no(format!("area {n} is given twice"));
        }
    }
    if g.is_empty() {
        return Ok(None);
    }
    let mut areas = Vec::new();
    for (name, (read, write)) in r.areas {
        let Some((_, path)) = given.iter().find(|o| o.0 == name) else {
            return no(format!("area {name} needs --area {name}=<folder>"));
        };
        let Some(dir) = sys::open_area(path) else {
            return no(format!("the folder for area {name} cannot be opened"));
        };
        areas.push(Area {
            name,
            dir,
            read,
            write,
        });
    }
    Ok(Some(Plan {
        show: r.show,
        line: r.line,
        crypto: r.crypto.then(Vec::new),
        areas,
    }))
}

#[derive(Clone, Copy, Debug)]
pub struct Head {
    op: u8,
    bytes: bool,
    area: usize,
    name: usize,
    data: usize,
    limit: usize,
    timeout: u64,
}

impl Head {
    /// `J42` to `J44`.
    pub fn parse(b: &[u8; 32]) -> Option<Head> {
        let u16_at = |i: usize| u16::from_le_bytes([b[i], b[i + 1]]) as usize;
        let u32_at = |i: usize| u32::from_le_bytes([b[i], b[i + 1], b[i + 2], b[i + 3]]) as usize;
        let mut t = [0u8; 8];
        t.copy_from_slice(&b[24..32]);
        let h = Head {
            op: if (16..=18).contains(&b[4]) {
                b[4] - BYTES
            } else {
                b[4]
            },
            bytes: (16..=18).contains(&b[4]),
            area: u16_at(8),
            name: u16_at(10),
            data: u32_at(12),
            limit: u32_at(16),
            timeout: u64::from_le_bytes(t),
        };
        let named = h.area != 0 || h.name != 0;
        let ok = &b[..4] == b"SGB1"
            && b[5..8] == [0; 3]
            && b[20..24] == [0; 4]
            && h.area <= 64
            && h.name <= MAX_NAME
            && match h.op {
                SHOW => !named && h.data <= MAX_LINE && h.limit == 0,
                LINE | SECRET => !named && h.data == 0 && h.limit <= MAX_LINE,
                READ => h.data == 0 && h.limit <= MAX_FILE,
                CREATE | REPLACE => h.data <= MAX_FILE && h.limit == 0,
                _ => false,
            };
        ok.then_some(h)
    }
    pub fn len(&self) -> usize {
        self.area + self.name + self.data
    }
}

/// `J47`.
pub fn name_ok(n: &[u8]) -> bool {
    let Ok(s) = std::str::from_utf8(n) else {
        return false;
    };
    (1..=MAX_NAME).contains(&n.len())
        && !s.chars().any(char::is_control)
        && s.split('/')
            .all(|p| (1..=255).contains(&p.len()) && p != "." && p != "..")
        && !s.rsplit('/').next().unwrap_or("").starts_with(TEMP)
}

/// `J50`.
pub fn clean(b: &[u8]) -> Vec<u8> {
    let s = String::from_utf8_lossy(b);
    let mut out = String::with_capacity(s.len() + 8);
    let mut start = true;
    for c in s.chars() {
        if start {
            out.push_str("| ");
        }
        start = c == '\n';
        let hidden = matches!(c, '\u{61c}' | '\u{200e}' | '\u{200f}' | '\u{2028}'..='\u{202e}' | '\u{2066}'..='\u{2069}');
        if hidden || (c.is_control() && c != '\n' && c != '\t') {
            out.push('\u{fffd}');
        } else {
            out.push(c);
        }
    }
    if !start {
        out.push('\n');
    }
    out.into_bytes()
}

fn status(e: i32) -> u32 {
    match e {
        2 => NOT_FOUND,
        17 => EXISTS,
        28 | 122 => NO_SPACE,
        // ENXIO, ENOTDIR, EISDIR, ELOOP, EXDEV
        6 | 18 | 20 | 21 | 40 => NOT_A_FILE,
        _ => FAILED,
    }
}

fn cstr(s: &str) -> CString {
    CString::new(s).unwrap_or_default()
}

#[derive(Default)]
pub struct Used {
    pub data: u64,
    pub requests: u64,
    pub writes: u64,
}

pub struct Broker {
    plan: Plan,
    input: sys::Fd,
    output: sys::Fd,
    /// A view of this process's descriptors, to open a file that was looked at.
    pub own: Option<sys::Fd>,
    pub used: Used,
    pending: Vec<u8>,
    skipping: bool,
    ended: bool,
    serial: u64,
    /// The modes of the input terminal, and a flag that the loader sees.
    tty: Option<(sys::Terminal, &'static AtomicU32)>,
    #[cfg(test)]
    pub between: Option<Box<dyn FnMut()>>,
}

type Answer = Result<Vec<u8>, u32>;

fn deadline(ns: u64) -> Instant {
    Instant::now() + Duration::from_nanos(ns.min(1 << 60))
}

impl Broker {
    pub fn new(plan: Plan, input: sys::Fd, output: sys::Fd) -> Broker {
        static ALONE: AtomicU32 = AtomicU32::new(0);
        let tty = if plan.line {
            sys::terminal(input.as_raw_fd())
        } else {
            None
        };
        Broker {
            tty: tty.map(|t| (t, &ALONE)),
            plan,
            input,
            output,
            own: sys::own_descriptors(),
            used: Used::default(),
            pending: Vec::new(),
            skipping: false,
            ended: false,
            serial: 0,
            #[cfg(test)]
            between: None,
        }
    }

    /// Uses the modes that the loader saw, and tells it about changes.
    pub fn share(&mut self, t: sys::Terminal, flag: &'static AtomicU32) {
        self.tty = Some((t, flag));
    }

    /// Turns echo off (`J55`).
    pub fn hide(&self) -> bool {
        let Some((t, flag)) = &self.tty else {
            return true;
        };
        flag.store(1, Ordering::SeqCst);
        sys::set_terminal(self.input.as_raw_fd(), &t.hidden())
    }

    fn reveal(&self) {
        if let Some((t, flag)) = &self.tty {
            if sys::set_terminal(self.input.as_raw_fd(), t) {
                flag.store(0, Ordering::SeqCst);
            }
        }
    }

    #[cfg(test)]
    pub fn kept(&self) -> &[u8] {
        &self.pending
    }

    fn charge(&mut self, n: usize) -> Result<(), u32> {
        let t = self.used.data + n as u64;
        if t > MAX_TOTAL {
            return Err(LIMIT);
        }
        self.used.data = t;
        Ok(())
    }

    pub fn answer(&mut self, h: &Head, body: &[u8]) -> (u32, Vec<u8>) {
        match self.serve(h, body) {
            Ok(v) => (OK, v),
            Err(e) => (e, vec![]),
        }
    }

    fn serve(&mut self, h: &Head, body: &[u8]) -> Answer {
        if body.len() != h.len() {
            return Err(FAILED);
        }
        let (area, rest) = body.split_at(h.area);
        let (name, data) = rest.split_at(h.name);
        let at = self
            .plan
            .areas
            .iter()
            .position(|a| a.name.as_bytes() == area);
        let allowed = match h.op {
            SHOW => self.plan.show,
            LINE | SECRET => self.plan.line,
            READ => at.is_some_and(|i| self.plan.areas[i].read),
            _ => at.is_some_and(|i| self.plan.areas[i].write),
        };
        if self.used.requests >= MAX_REQUESTS {
            return Err(LIMIT);
        }
        self.used.requests += 1;
        if !allowed {
            return Err(DENIED);
        }
        let writes = matches!(h.op, CREATE | REPLACE);
        if writes && self.used.writes >= MAX_WRITES {
            return Err(LIMIT);
        }
        self.charge(data.len())?;
        if matches!(h.op, READ | CREATE | REPLACE) && !name_ok(name) {
            return Err(INVALID_NAME);
        }
        if !h.bytes && std::str::from_utf8(data).is_err() {
            return Err(INVALID_TEXT);
        }
        let name = std::str::from_utf8(name).unwrap_or("");
        let dir = at.map_or(-1, |i| self.plan.areas[i].dir.as_raw_fd());
        match h.op {
            SHOW => self.show(data, deadline(h.timeout)),
            LINE => self.line(h.limit, deadline(h.timeout)),
            SECRET => self.secret(h.limit, deadline(h.timeout)),
            READ => self.read(dir, name, h.limit, h.bytes),
            _ => {
                self.used.writes += 1;
                self.write(dir, name, data, h.op == REPLACE)
            }
        }
    }

    fn show(&mut self, data: &[u8], end: Instant) -> Answer {
        let out = clean(data);
        let mut rest = &out[..];
        while !rest.is_empty() {
            let fd = self.output.as_raw_fd();
            if !sys::ready(fd, true, end) {
                return Err(TIMEOUT);
            }
            let n = sys::write_some(fd, &rest[..rest.len().min(4096)]).map_err(|_| FAILED)?;
            rest = &rest[n..];
        }
        Ok(vec![])
    }

    fn line(&mut self, limit: usize, end: Instant) -> Answer {
        loop {
            if let Some(i) = self.pending.iter().position(|&b| b == b'\n') {
                let mut l: Vec<u8> = self.pending.drain(..=i).collect();
                l.pop();
                return self.finish(l, limit);
            }
            if self.ended {
                if self.pending.is_empty() && !self.skipping {
                    return Err(END_OF_INPUT);
                }
                let l = std::mem::take(&mut self.pending);
                return self.finish(l, limit);
            }
            if self.pending.len() > limit + 1 {
                self.skipping = true;
                self.pending.clear();
            }
            let fd = self.input.as_raw_fd();
            if !sys::ready(fd, false, end) {
                return Err(TIMEOUT);
            }
            let mut b = [0u8; 4096];
            let n = sys::read_some(fd, &mut b).map_err(|_| FAILED)?;
            self.ended = n == 0;
            self.pending.extend_from_slice(&b[..n]);
        }
    }

    fn secret(&mut self, limit: usize, end: Instant) -> Answer {
        if !self.hide() {
            self.reveal();
            return Err(FAILED);
        }
        // Room for one byte more than the limit and a carriage return, so it never grows.
        let mut l = Vec::with_capacity(limit + 2);
        let r = self.secret_line(&mut l, limit, end);
        self.reveal();
        let r = r.and_then(|()| {
            if std::mem::take(&mut self.skipping) {
                return Err(TOO_LARGE);
            }
            if l.last() == Some(&b'\r') {
                let n = l.len();
                sys::wipe(&mut l[n - 1..]);
                l.pop();
            }
            if l.len() > limit {
                return Err(TOO_LARGE);
            }
            self.charge(l.len())?;
            if std::str::from_utf8(&l).is_err() {
                return Err(INVALID_TEXT);
            }
            Ok(())
        });
        match r {
            Ok(()) => Ok(l),
            Err(e) => {
                sys::wipe(&mut l);
                Err(e)
            }
        }
    }

    /// Reads one byte at a time, so that nothing after the line is taken.
    fn secret_line(&mut self, l: &mut Vec<u8>, limit: usize, end: Instant) -> Result<(), u32> {
        let fd = self.input.as_raw_fd();
        loop {
            let mut one = [0u8; 1];
            if !self.pending.is_empty() {
                one[0] = self.pending[0];
                self.pending.copy_within(1.., 0);
                let n = self.pending.len();
                sys::wipe(&mut self.pending[n - 1..]);
                self.pending.pop();
            } else {
                if !self.ended {
                    if !sys::ready(fd, false, end) {
                        self.skipping = false;
                        return Err(TIMEOUT);
                    }
                    self.ended = sys::read_some(fd, &mut one).map_err(|_| FAILED)? == 0;
                }
                if self.ended {
                    let empty = l.is_empty() && !self.skipping;
                    return if empty { Err(END_OF_INPUT) } else { Ok(()) };
                }
            }
            if one[0] == b'\n' {
                return Ok(());
            }
            if !self.skipping {
                l.push(one[0]);
                if l.len() > limit + 1 {
                    self.skipping = true;
                    sys::wipe(l);
                    l.clear();
                }
            }
            sys::wipe(&mut one);
        }
    }

    fn finish(&mut self, mut l: Vec<u8>, limit: usize) -> Answer {
        if std::mem::take(&mut self.skipping) {
            return Err(TOO_LARGE);
        }
        if l.last() == Some(&b'\r') {
            l.pop();
        }
        self.text(l, limit)
    }

    fn text(&mut self, v: Vec<u8>, limit: usize) -> Answer {
        if v.len() > limit {
            return Err(TOO_LARGE);
        }
        self.charge(v.len())?;
        if std::str::from_utf8(&v).is_err() {
            return Err(INVALID_TEXT);
        }
        Ok(v)
    }

    /// Looks at an entry without opening it for reading or writing.
    fn look(dir: i32, name: &str) -> Result<(sys::Fd, sys::Stat), u32> {
        let fd = sys::open_below(dir, &cstr(name), sys::LOOK, 0).map_err(status)?;
        let st = sys::stat(fd.as_raw_fd()).map_err(status)?;
        if !st.plain() {
            return Err(NOT_A_FILE);
        }
        Ok((fd, st))
    }

    fn read(&mut self, dir: i32, name: &str, limit: usize, bytes: bool) -> Answer {
        let (seen, st) = Self::look(dir, name)?;
        if st.size > limit as u64 {
            return Err(TOO_LARGE);
        }
        #[cfg(test)]
        if let Some(f) = &mut self.between {
            f();
        }
        let own = self.own.as_ref().ok_or(FAILED)?;
        let f = sys::reopen(own.as_raw_fd(), seen.as_raw_fd()).map_err(status)?;
        drop(seen);
        let now = sys::stat(f.as_raw_fd()).map_err(status)?;
        if !now.plain() || now.id != st.id {
            return Err(NOT_A_FILE);
        }
        let mut v = Vec::new();
        let mut b = vec![0u8; 16384];
        loop {
            let n = sys::read_some(f.as_raw_fd(), &mut b).map_err(status)?;
            if n == 0 {
                break;
            }
            v.extend_from_slice(&b[..n]);
            if v.len() > limit {
                return Err(TOO_LARGE);
            }
        }
        if bytes {
            self.charge(v.len())?;
            return Ok(v);
        }
        self.text(v, limit)
    }

    fn write(&mut self, dir: i32, name: &str, data: &[u8], replace: bool) -> Answer {
        let (parent, last) = match name.rsplit_once('/') {
            Some((p, l)) => (
                Some(sys::open_below(dir, &cstr(p), sys::FOLDER, 0).map_err(status)?),
                l,
            ),
            None => (None, name),
        };
        let dir = parent.as_ref().map_or(dir, |p| p.as_raw_fd());
        let mode = match Self::look(dir, last) {
            Ok(_) if !replace => return Err(EXISTS),
            Ok((_, st)) => Some(st.access()),
            Err(NOT_FOUND) => None,
            Err(e) => return Err(e),
        };
        let mut tries = 0;
        let (f, temp) = loop {
            self.serial += 1;
            let t = cstr(&format!("{TEMP}{}-{}", sys::seed(), self.serial));
            match sys::open_below(dir, &t, sys::NEW, 0o600) {
                Ok(f) => break (f, t),
                Err(17) if tries < 8 => tries += 1,
                Err(e) => return Err(status(e)),
            }
        };
        let done = (|| {
            let mut rest = data;
            while !rest.is_empty() {
                let n = sys::write_some(f.as_raw_fd(), rest)?;
                rest = &rest[n..];
            }
            if let Some(m) = mode {
                sys::set_mode(f.as_raw_fd(), m)?;
            }
            sys::flush(f.as_raw_fd())?;
            sys::rename(dir, &temp, &cstr(last), !replace)
        })();
        drop(f);
        if let Err(e) = done {
            sys::remove(dir, &temp);
            return Err(status(e));
        }
        Ok(vec![])
    }
}

fn fill(fd: i32, mut b: &mut [u8]) -> Result<usize, ()> {
    let mut got = 0;
    while !b.is_empty() {
        let n = sys::read_some(fd, b).map_err(|_| ())?;
        if n == 0 {
            break;
        }
        got += n;
        b = &mut b[n..];
    }
    Ok(got)
}

/// Serves requests until the connection closes. `false` after a damaged request.
pub fn serve(b: &mut Broker, fd: i32) -> bool {
    loop {
        let mut h = [0u8; 32];
        match fill(fd, &mut h) {
            Ok(32) => {}
            Ok(0) | Err(()) => return true,
            Ok(_) => return false,
        }
        let Some(h) = Head::parse(&h) else {
            return false;
        };
        let mut body = vec![0u8; h.len()];
        match fill(fd, &mut body) {
            Ok(n) if n == body.len() => {}
            Ok(_) => return false,
            Err(()) => return true,
        }
        let (s, mut v) = b.answer(&h, &body);
        let mut out = Vec::with_capacity(12 + v.len());
        out.extend(b"SGR1");
        out.extend(s.to_le_bytes());
        out.extend((v.len() as u32).to_le_bytes());
        out.extend(&v);
        let mut rest = &out[..];
        let mut sent = true;
        while !rest.is_empty() {
            match sys::write_some(fd, rest) {
                Ok(n) => rest = &rest[n..],
                Err(_) => {
                    sent = false;
                    break;
                }
            }
        }
        if h.op == SECRET {
            sys::wipe(&mut v);
            sys::wipe(&mut out);
        }
        if !sent {
            return true;
        }
    }
}
