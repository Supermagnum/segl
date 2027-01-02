//! Locks and timing for programs with tasks. Only that runtime holds this file.
//!
//! Every lock takes with `Acquire` and gives back with `Release`. `Release`
//! makes the writes of the holder visible to the next holder, whose `Acquire`
//! keeps its own reads and writes after the lock was taken. Loads that only
//! look at the state before trying are `Relaxed`, because nothing is read
//! through the lock until the `Acquire` succeeds.

use core::sync::atomic::Ordering::{Acquire, Relaxed, Release};
use core::sync::atomic::{AtomicBool, AtomicU32, AtomicUsize};

use crate::sys;

/// 0 free, 1 held, 2 held and someone may wait.
pub struct Mutex(AtomicU32);

impl Mutex {
    pub const fn new() -> Mutex {
        Mutex(AtomicU32::new(0))
    }
    #[cfg(secret)]
    pub fn try_lock(&self) -> bool {
        self.0.compare_exchange(0, 1, Acquire, Relaxed).is_ok()
    }
    pub fn lock(&self) {
        if self.0.compare_exchange(0, 1, Acquire, Relaxed).is_ok() {
            return;
        }
        while self.0.swap(2, Acquire) != 0 {
            sys::wait(&self.0, 2, None);
        }
    }
    pub fn unlock(&self) {
        if self.0.swap(0, Release) == 2 {
            sys::wake(&self.0, 1);
        }
    }
}

const WRITER: u32 = 1 << 31;

/// Many readers or one writer (`P2`). Zero is the free state.
#[repr(C)]
pub struct RwLock {
    /// `WRITER`, or the number of readers.
    state: AtomicU32,
}

impl RwLock {
    pub fn lock(&self, write: bool) {
        loop {
            let s = self.state.load(Relaxed);
            let next = if s == 0 {
                Some(if write { WRITER } else { 1 })
            } else if !write && s < WRITER - 1 {
                Some(s + 1)
            } else {
                None
            };
            if let Some(n) = next {
                if self.state.compare_exchange(s, n, Acquire, Relaxed).is_ok() {
                    return;
                }
                continue;
            }
            // The kernel sleeps only while `state` still equals `s`.
            sys::wait(&self.state, s, None);
        }
    }
    pub fn unlock(&self, write: bool) {
        let free = if write {
            self.state.store(0, Release);
            true
        } else {
            // The last reader passes on what every reader did.
            self.state.fetch_sub(1, Release) == 1
        };
        if free {
            sys::wake(&self.state, i32::MAX as u32);
        }
    }
}

pub static HEAP: Mutex = Mutex::new();

static FAULTING: AtomicBool = AtomicBool::new(false);

/// Lets one fault report through. A second faulting thread waits for the end.
pub fn first_fault() {
    // Only one thread may pass. No other data goes with this flag, so `Relaxed` is enough.
    if FAULTING.swap(true, Relaxed) {
        static NEVER: AtomicU32 = AtomicU32::new(0);
        loop {
            sys::wait(&NEVER, 0, None);
        }
    }
}

/// The next planned start of `loop every` after `planned` (`P8`), and the number missed.
pub fn next_start(planned: u64, d: u64, now: u64) -> (u64, u64) {
    if d == 0 {
        return (now, 0);
    }
    let next = planned.saturating_add(d);
    if next >= now {
        return (next, 0);
    }
    let missed = (now - next).div_ceil(d);
    (next.saturating_add(missed.saturating_mul(d)), missed)
}

// ----- channels -----
//
// One lock guards every channel, so `select` sees all of them at one moment.
// The `Release` of the sender's unlock and the `Acquire` of the receiver's
// lock carry the message across. `head`, `len`, `cap`, `size` and `CHANGES`
// are touched only under that lock, so `Relaxed` is enough for them.

static CHANNELS: Mutex = Mutex::new();
/// Counts every send and receive. A waiter sleeps while it is unchanged.
static CHANGES: AtomicU32 = AtomicU32::new(0);
static WAITERS: AtomicUsize = AtomicUsize::new(0);

/// The head of a ring of `cap` messages. Generated code puts the messages after it.
#[repr(C)]
pub struct Ring {
    head: AtomicUsize,
    len: AtomicUsize,
    cap: AtomicUsize,
    size: AtomicUsize,
}

impl Ring {
    pub fn init(&self, cap: usize, size: usize) {
        self.cap.store(cap, Relaxed);
        self.size.store(size, Relaxed);
    }
    pub fn size(&self) -> usize {
        self.size.load(Relaxed)
    }
}

fn changed() {
    CHANGES.fetch_add(1, Relaxed);
    if WAITERS.load(Relaxed) != 0 {
        sys::wake(&CHANGES, i32::MAX as u32);
    }
}

/// Runs `attempt` under the lock until it gives a value or the clock reaches `end`.
fn until<T>(end: u64, mut attempt: impl FnMut() -> Option<T>) -> Option<T> {
    loop {
        CHANNELS.lock();
        if let Some(v) = attempt() {
            CHANNELS.unlock();
            return Some(v);
        }
        if sys::now() >= end {
            CHANNELS.unlock();
            return None;
        }
        let seen = CHANGES.load(Relaxed);
        WAITERS.fetch_add(1, Relaxed);
        CHANNELS.unlock();
        // The kernel sleeps only while `CHANGES` still equals `seen`, so a
        // change made after the unlock is not missed.
        sys::wait(&CHANGES, seen, Some(end));
        WAITERS.fetch_sub(1, Relaxed);
    }
}

/// Finds room for one message and lets `put` fill the offset. False after `end`.
pub fn send(r: &Ring, end: u64, put: impl Fn(usize)) -> bool {
    until(end, || {
        let (len, cap) = (r.len.load(Relaxed), r.cap.load(Relaxed));
        if len >= cap {
            return None;
        }
        let mut at = r.head.load(Relaxed) + len;
        if at >= cap {
            at -= cap;
        }
        put(at * r.size());
        r.len.store(len + 1, Relaxed);
        changed();
        Some(())
    })
    .is_some()
}

/// Finds the oldest message and lets `take` empty the offset. False after `end`.
pub fn receive(r: &Ring, end: u64, take: impl Fn(usize)) -> bool {
    until(end, || {
        let len = r.len.load(Relaxed);
        if len == 0 {
            return None;
        }
        let at = r.head.load(Relaxed);
        take(at * r.size());
        let next = if at + 1 >= r.cap.load(Relaxed) {
            0
        } else {
            at + 1
        };
        r.head.store(next, Relaxed);
        r.len.store(len - 1, Relaxed);
        changed();
        Some(())
    })
    .is_some()
}

/// Index of the first of `n` rings that holds a message, or `n` after `end`.
pub fn select<'a>(n: usize, end: u64, ring: impl Fn(usize) -> &'a Ring) -> usize {
    until(end, || (0..n).find(|&i| ring(i).len.load(Relaxed) != 0)).unwrap_or(n)
}
