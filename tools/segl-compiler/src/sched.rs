//! Runs tasks one at a time in a fixed order. The clock moves only when every task waits.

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
}

struct Parked {
    frames: Vec<Frame>,
    until: u64,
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
        let n = prog.shared.tasks.len() + 1;
        let mut all = Vec::new();
        for f in prog.shared.tasks.iter().map(|t| t.f).chain([main]) {
            self.push(f, vec![], None);
            all.push(Parked {
                frames: std::mem::take(&mut self.frames),
                until: 0,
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
            let next = live.iter().map(|&i| all[i].until).min().unwrap_or(0);
            self.sched.now = self.sched.now.max(next);
            let now = self.sched.now;
            let ready: Vec<usize> = live.into_iter().filter(|&i| all[i].until <= now).collect();
            let i = self.sched.pick(&ready, last, n);
            last = i;
            self.frames = std::mem::take(&mut all[i].frames);
            self.sched.left = match self.sched.order {
                Order::Mixed(_) => 50 + (self.sched.seed % 400) as u32,
                _ => 200,
            };
            match self.exec()? {
                Out::Done(v) if i == n - 1 => {
                    // The other tasks are stopped here (`W5`).
                    for p in &all {
                        for f in &p.frames {
                            for x in &f.slots {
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
                }
            }
        }
    }

    pub fn sys(&mut self, s: &Sys, vs: Vec<Val>) -> R<Val> {
        let now = self.sched.now;
        match s {
            Sys::Now => Ok(Val::Int(now as i128)),
            Sys::Tick => {
                let (next, missed) = next_start(int(&vs[0])? as u64, int(&vs[1])? as u64, now);
                self.trace.missed += missed;
                self.sched.sleep = Some(next);
                self.sched.left = 0;
                Ok(Val::Int(next as i128))
            }
        }
    }
}
