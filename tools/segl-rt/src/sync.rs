//! Locks and timing for programs with tasks. Only that runtime holds this file.
//!
//! Every lock takes with `Acquire` and gives back with `Release`. `Release`
//! makes the writes of the holder visible to the next holder, whose `Acquire`
//! keeps its own reads and writes after the lock was taken. Loads that only
//! look at the state before trying are `Relaxed`, because nothing is read
//! through the lock until the `Acquire` succeeds.

use core::sync::atomic::Ordering::{Acquire, Relaxed, Release};
use core::sync::atomic::{AtomicBool, AtomicU32};

use crate::sys;

/// 0 free, 1 held, 2 held and someone may wait.
pub struct Mutex(AtomicU32);

impl Mutex {
    pub const fn new() -> Mutex {
        Mutex(AtomicU32::new(0))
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
