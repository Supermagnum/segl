//! Runs tasks one at a time in a fixed order. The clock moves only when every task waits.

use std::collections::VecDeque;

use super::*;

/// Which ready task runs next.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum Order {
    /// In turn, starting with the first task.
    #[default]
    Forward,
    /// In turn backwards, starting with `main`.
    Backward,
    /// Always the earliest ready task.
    First,
    /// Always the latest ready task.
    Last,
    /// Chosen by a fixed sequence of numbers.
    Mixed(u64),
}

impl Order {
    pub const ALL: [Order; 6] = [
        Order::Forward,
        Order::Backward,
        Order::First,
        Order::Last,
        Order::Mixed(1),
        Order::Mixed(7),
    ];
}

/// Why `exec` came back.
pub enum Out {
    Done(Val),
    Yield,
}

#[derive(Default)]
pub struct Sched {
    order: Order,
    seed: u64,
    now: u64,
    /// Whether other tasks exist.
    pub many: bool,
    /// Instructions left in this turn.
    pub left: u32,
    /// Depth of the frame that holds a lock.
    pub locked: Option<usize>,
    /// The running task sleeps until then.
    sleep: Option<u64>,
    queues: Vec<VecDeque<Val>>,
    /// What the other tasks held when one faulted.
    left_over: Vec<Val>,
    /// Arguments of a channel call that waits.
    pub held: Option<Vec<Val>>,
    /// When the waiting call gives up.
    deadline: Option<u64>,
    waiting: Option<Sys>,
    /// The imitation of the broker (`T48`), made at the first call.
    io: Option<Box<(crate::io::Imitation, Vec<u8>)>>,
    /// The stand-in for `Crypto` (`T56`).
    fake: Option<Box<(crate::crypt::Fake, Vec<u8>)>>,
}

fn text(v: &Val) -> R<&[u8]> {
    match v {
        Val::Str(s) => Ok(s),
        _ => bug("expected text"),
    }
}

struct Parked {
    frames: Vec<Frame>,
    until: u64,
    waiting: Option<(Sys, Vec<Val>)>,
}

fn timeout() -> Val {
    Val::Enum(1, vec![Val::Enum(0, vec![])])
}

impl Sched {
    pub fn new(order: Order) -> Sched {
        let seed = match order {
            Order::Mixed(s) => s.wrapping_mul(0x9e37_79b9_7f4a_7c15) | 1,
            _ => 0,
        };
        Sched {
            order,
            seed,
            ..Sched::default()
        }
    }

    fn room(&self, prog: &Program, s: &Sys) -> bool {
        match s {
            Sys::Send(c) => (self.queues[*c].len() as u64) < prog.shared.channels[*c].capacity,
            Sys::Receive(c) => !self.queues[*c].is_empty(),
            Sys::Select(cs) => cs.iter().any(|&c| !self.queues[c].is_empty()),
            Sys::Now | Sys::Tick | Sys::Io(..) => true,
        }
    }

    /// Every value that the scheduler still holds.
    pub fn rest(&mut self) -> Vec<Val> {
        let mut all = std::mem::take(&mut self.left_over);
        all.extend(self.held.take().unwrap_or_default());
        all.extend(self.queues.drain(..).flatten());
        all
    }
    pub fn sleeps(&self) -> bool {
        self.sleep.is_some()
    }

    fn pick(&mut self, ready: &[usize], last: usize, n: usize) -> usize {
        match self.order {
            Order::Forward => (1..=n)
                .map(|k| (last + k) % n)
                .find(|i| ready.contains(i))
                .unwrap(),
            Order::Backward => (1..=n)
                .map(|k| (last + n - k) % n)
                .find(|i| ready.contains(i))
                .unwrap(),
            Order::First => ready[0],
            Order::Last => ready[ready.len() - 1],
            Order::Mixed(_) => {
                self.seed ^= self.seed << 13;
                self.seed ^= self.seed >> 7;
                self.seed ^= self.seed << 17;
                ready[(self.seed % ready.len() as u64) as usize]
            }
        }
    }
}

impl M<'_> {
    pub fn schedule(&mut self, main: usize) -> R<Val> {
        let prog = self.prog;
        self.sched.queues = vec![VecDeque::new(); prog.shared.channels.len()];
        let n = prog.shared.tasks.len() + 1;
        let mut all = Vec::new();
        for f in prog.shared.tasks.iter().map(|t| t.f).chain([main]) {
            self.push(f, vec![], None);
            all.push(Parked {
                frames: std::mem::take(&mut self.frames),
                until: 0,
                waiting: None,
            });
        }
        self.sched.many = n > 1;
        let mut last = if self.sched.order == Order::Backward {
            0
        } else {
            n - 1
        };
        loop {
            let live: Vec<usize> = (0..n).filter(|&i| !all[i].frames.is_empty()).collect();
            let woken =
                |s: &Sched, p: &Parked| p.waiting.as_ref().is_some_and(|w| s.room(prog, &w.0));
            let next = live
                .iter()
                .map(|&i| {
                    if woken(&self.sched, &all[i]) {
                        0
                    } else {
                        all[i].until
                    }
                })
                .min()
                .unwrap_or(0);
            self.sched.now = self.sched.now.max(next);
            let now = self.sched.now;
            let ready: Vec<usize> = live
                .into_iter()
                .filter(|&i| all[i].until <= now || woken(&self.sched, &all[i]))
                .collect();
            let i = self.sched.pick(&ready, last, n);
            last = i;
            self.frames = std::mem::take(&mut all[i].frames);
            if let Some((_, vs)) = all[i].waiting.take() {
                self.sched.held = Some(vs);
                self.sched.deadline = Some(all[i].until);
            }
            self.sched.left = match self.sched.order {
                Order::Mixed(_) => 50 + (self.sched.seed % 400) as u32,
                _ => 200,
            };
            let out = self.exec();
            if out.is_err() {
                for p in std::mem::take(&mut all) {
                    self.sched
                        .left_over
                        .extend(p.waiting.map(|w| w.1).unwrap_or_default());
                    self.sched
                        .left_over
                        .extend(p.frames.into_iter().flat_map(|f| f.slots));
                }
            }
            match out? {
                Out::Done(v) if i == n - 1 => {
                    // The other tasks are stopped here (`W5`).
                    for mut q in std::mem::take(&mut self.sched.queues) {
                        for x in &mut q {
                            self.free(x)?;
                        }
                    }
                    for p in &mut all {
                        if let Some((_, vs)) = &mut p.waiting {
                            for x in vs {
                                self.free(x)?;
                            }
                        }
                        for f in &mut p.frames {
                            for x in &mut f.slots {
                                self.free(x)?;
                            }
                        }
                    }
                    return Ok(v);
                }
                Out::Done(_) => {}
                Out::Yield => {
                    all[i].frames = std::mem::take(&mut self.frames);
                    all[i].until = self.sched.sleep.take().unwrap_or(0);
                    if let (Some(s), Some(vs)) = (self.sched.waiting.take(), self.sched.held.take())
                    {
                        all[i].waiting = Some((s, vs));
                        all[i].until = self.sched.deadline.take().unwrap_or(0);
                    }
                }
            }
        }
    }

    /// The bytes behind a reference or inside a text.
    fn octets(&self, v: &Val) -> R<Vec<u8>> {
        match v {
            Val::Ref(a) => self.octets(self.get(a)?),
            Val::Secret(x) => self.octets(x),
            Val::Str(s) => Ok(s.to_vec()),
            Val::List(l) => l.iter().map(|x| int(x).map(|i| i as u8)).collect(),
            _ => bug("expected bytes"),
        }
    }

    fn list(&mut self, b: Vec<u8>) -> Val {
        let id = if b.is_empty() { 0 } else { self.alloc() };
        Val::List(Buf {
            items: b.into_iter().map(|x| Val::Int(x as i128)).collect(),
            id,
        })
    }

    fn crypto(&mut self, c: Crypt, vs: &[Val]) -> R<Val> {
        use crate::crypt as k;
        let (op, kind, what) = k::Call::decode(c.code());
        let mut parts: [Vec<u8>; 3] = Default::default();
        let mut count = 0;
        match c {
            Crypt::NewKey => {}
            Crypt::Random => count = int(&vs[0])? as u64,
            Crypt::SaltOf => parts[2] = self.octets(&vs[0])?,
            Crypt::FromPassword => {
                parts[0] = self.octets(&vs[0])?;
                parts[2] = self.octets(&vs[1])?;
            }
            Crypt::Seal(..) | Crypt::Open(..) => {
                parts = [
                    self.octets(&vs[0])?,
                    self.octets(&vs[2])?,
                    self.octets(&vs[1])?,
                ];
            }
        }
        let call = k::Call {
            op,
            kind,
            what,
            key: &parts[0],
            ctx: &parts[1],
            data: &parts[2],
            count,
        };
        let st = self
            .sched
            .fake
            .get_or_insert_with(|| Box::new((k::Fake::new(), vec![0; k::MEMORY])));
        let mut got = Vec::new();
        let status = st.0.serve(&mut st.1, &call, &mut |x| got = x.to_vec());
        for p in &mut parts {
            p.fill(0);
            std::hint::black_box(p);
        }
        if status != 0 {
            return Ok(Val::Enum(1, vec![Val::Enum(status as usize - 1, vec![])]));
        }
        let v = match c.result() {
            Shape::Bytes => self.list(got),
            s => {
                let id = if got.is_empty() { 0 } else { self.alloc() };
                let v = Val::Str(Buf { items: got, id });
                if s == Shape::Text {
                    v
                } else {
                    Val::Secret(Box::new(v))
                }
            }
        };
        Ok(Val::Enum(0, vec![v]))
    }

    fn io(&mut self, op: IoOp, area: &str, vs: &[Val]) -> R<Val> {
        if let IoOp::Crypto(c) = op {
            return self.crypto(c, vs);
        }
        let raw = if matches!(op, IoOp::CreateBytes | IoOp::ReplaceBytes) {
            self.octets(&vs[1])?
        } else {
            vec![]
        };
        let mut r = crate::io::Request {
            op: op.code(),
            area: area.as_bytes(),
            name: &[],
            data: &[],
            limit: 0,
            timeout: 0,
        };
        match op {
            IoOp::Write | IoOp::TestInput => r.data = text(&vs[0])?,
            IoOp::ReadLine | IoOp::ReadSecret => r.limit = int(&vs[0])? as u64,
            IoOp::CreateBytes | IoOp::ReplaceBytes => {
                r.name = text(&vs[0])?;
                r.data = &raw;
            }
            IoOp::Read | IoOp::ReadBytes => {
                r.name = text(&vs[0])?;
                r.limit = int(&vs[1])? as u64;
            }
            IoOp::Create | IoOp::Replace | IoOp::TestFile => {
                r.name = text(&vs[0])?;
                r.data = text(&vs[1])?;
            }
            IoOp::TestOutput | IoOp::Crypto(_) => {}
        }
        let st = self.sched.io.get_or_insert_with(|| {
            Box::new((crate::io::Imitation::new(), vec![0; crate::io::MEMORY]))
        });
        let mut got = Vec::new();
        let status = st.0.serve(&mut st.1, &r, &mut |x| got = x.to_vec());
        if status != 0 {
            return Ok(Val::Enum(1, vec![Val::Enum(status as usize - 1, vec![])]));
        }
        let v = if op == IoOp::ReadBytes {
            self.list(got)
        } else if op.gives_text() {
            let id = if got.is_empty() { 0 } else { self.alloc() };
            let s = Val::Str(Buf { items: got, id });
            if op == IoOp::ReadSecret {
                Val::Secret(Box::new(s))
            } else {
                s
            }
        } else {
            Val::Unit
        };
        Ok(Val::Enum(0, vec![v]))
    }

    /// `None` when the call has to wait.
    pub fn sys(&mut self, s: &Sys, mut vs: Vec<Val>) -> R<Option<Val>> {
        let now = self.sched.now;
        let v = match s {
            Sys::Now => Val::Int(now as i128),
            Sys::Io(op, area) => {
                self.sched.left = 0;
                self.io(*op, area, &vs)?
            }
            Sys::Tick => {
                let (next, missed) = next_start(int(&vs[0])? as u64, int(&vs[1])? as u64, now);
                self.trace.missed += missed;
                self.sched.sleep = Some(next);
                self.sched.left = 0;
                Val::Int(next as i128)
            }
            Sys::Send(_) | Sys::Receive(_) | Sys::Select(_) => {
                let last = int(&vs[vs.len() - 1])? as u64;
                let end = match (self.sched.deadline.take(), s) {
                    (Some(d), _) => d,
                    (None, Sys::Select(_)) => (int(&vs[0])? as u64).saturating_add(last),
                    (None, _) => now.saturating_add(last),
                };
                let can = self.sched.room(self.prog, s);
                if !can && now < end {
                    self.sched.held = Some(vs);
                    self.sched.deadline = Some(end);
                    self.sched.waiting = Some(s.clone());
                    return Ok(None);
                }
                self.sched.left = 0;
                match s {
                    Sys::Send(c) if can => {
                        self.sched.queues[*c].push_back(vs.swap_remove(0));
                        Val::Enum(0, vec![Val::Unit])
                    }
                    Sys::Send(_) => {
                        self.free(&mut vs[0])?;
                        timeout()
                    }
                    Sys::Receive(c) => match self.sched.queues[*c].pop_front() {
                        Some(v) => Val::Enum(0, vec![v]),
                        None => timeout(),
                    },
                    Sys::Select(cs) => Val::Int(
                        cs.iter()
                            .position(|&c| !self.sched.queues[c].is_empty())
                            .unwrap_or(cs.len()) as i128,
                    ),
                    Sys::Now | Sys::Tick | Sys::Io(..) => return bug("bad runtime call"),
                }
            }
        };
        Ok(Some(v))
    }
}
