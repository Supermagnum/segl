//! Runtime for Segl programs on `linux-x86_64`. It uses no C library.
//!
//! `tools/segl-compiler/build.rs` compiles this file into one object and
//! stores that object inside `seglc`.
#![no_std]
#![deny(unsafe_op_in_unsafe_fn)]

#[cfg(not(all(target_os = "linux", target_arch = "x86_64")))]
compile_error!("segl-rt supports only linux-x86_64");

#[cfg(crypt)]
mod crypt;
#[cfg(io)]
mod io;
#[cfg(tasks)]
mod sync;
mod sys;

/// Exit code after a fault (`W10`).
const FAULT_EXIT: usize = 1;

/// Writes all bytes to standard error. Gives up when the write fails.
pub fn report(mut bytes: &[u8]) {
    while !bytes.is_empty() {
        let n = sys::write_stderr(bytes);
        if n == 0 {
            return;
        }
        bytes = bytes.get(n..).unwrap_or(&[]);
    }
}

/// Reads the decimal number that selects a test.
pub fn entry_number(bytes: &[u8]) -> usize {
    let mut n: usize = 0;
    for &b in bytes {
        if !b.is_ascii_digit() {
            return usize::MAX;
        }
        n = n.saturating_mul(10).saturating_add((b - b'0') as usize);
    }
    n
}

/// Compares two byte strings. Returns -1, 0 or 1.
pub fn compare(a: &[u8], b: &[u8]) -> i64 {
    let mut i = 0;
    while i < a.len() && i < b.len() {
        if a[i] != b[i] {
            return if a[i] < b[i] { -1 } else { 1 };
        }
        i += 1;
    }
    if a.len() < b.len() {
        -1
    } else if a.len() > b.len() {
        1
    } else {
        0
    }
}

pub fn fault(text: &[u8]) -> ! {
    #[cfg(tasks)]
    sync::first_fault();
    report(text);
    sys::exit(FAULT_EXIT)
}

#[panic_handler]
fn panic(_: &core::panic::PanicInfo) -> ! {
    report(b"internal error in the Segl runtime\n");
    sys::exit(5)
}

/// Most elements in one `Vec` or bytes in one `String`. The interpreter uses the same limit.
const MAX_ITEMS: usize = 1 << 26;

/// Capacity for a buffer that must hold `need` items, or 0 when that is too many.
pub fn grown(cap: usize, need: usize) -> usize {
    if need > MAX_ITEMS {
        return 0;
    }
    let mut c = if cap < 4 { 4 } else { cap };
    while c < need {
        c *= 2;
    }
    c
}

/// Division without the compiler's 128-bit helpers. `d` is not zero.
fn udivmod(n: u128, d: u128) -> (u128, u128) {
    if n <= u64::MAX as u128 && d <= u64::MAX as u128 {
        let (n, d) = (n as u64, d as u64);
        return ((n / d) as u128, (n % d) as u128);
    }
    let (mut q, mut r) = (0u128, 0u128);
    let mut i = 128;
    while i > 0 {
        i -= 1;
        let carry = r >> 127 != 0;
        r = (r << 1) | ((n >> i) & 1);
        if carry || r >= d {
            r = r.wrapping_sub(d);
            q |= 1 << i;
        }
    }
    (q, r)
}

fn umul(a: u128, b: u128) -> (u128, bool) {
    let (al, ah, bl, bh) = (a as u64 as u128, a >> 64, b as u64 as u128, b >> 64);
    let low = al * bl;
    let m1 = al * bh;
    let m2 = ah * bl;
    let (mid, o1) = m1.overflowing_add(m2);
    let (v, o2) = low.overflowing_add(mid << 64);
    (v, o1 || o2 || mid >> 64 != 0 || (ah != 0 && bh != 0))
}

/// 128-bit arithmetic. `op` counts in the order of the compiler's operations.
pub fn wide(op: u64, signed: bool, a: u128, b: u128) -> (u128, bool) {
    let (x, y) = (a as i128, b as i128);
    match op {
        0 if signed => {
            let (v, o) = x.overflowing_add(y);
            (v as u128, o)
        }
        0 => a.overflowing_add(b),
        1 if signed => {
            let (v, o) = x.overflowing_sub(y);
            (v as u128, o)
        }
        1 => a.overflowing_sub(b),
        2 if signed => {
            let (m, o) = umul(x.unsigned_abs(), y.unsigned_abs());
            let neg = (x < 0) != (y < 0);
            let limit = if neg { 1u128 << 127 } else { i128::MAX as u128 };
            (if neg { m.wrapping_neg() } else { m }, o || m > limit)
        }
        2 => umul(a, b),
        3 | 4 => {
            if b == 0 {
                return (0, true);
            }
            if !signed {
                let (q, r) = udivmod(a, b);
                return (if op == 3 { q } else { r }, false);
            }
            if x == i128::MIN && y == -1 {
                return (if op == 3 { a } else { 0 }, true);
            }
            let (q, r) = udivmod(x.unsigned_abs(), y.unsigned_abs());
            if op == 3 {
                (
                    if (x < 0) != (y < 0) {
                        q.wrapping_neg()
                    } else {
                        q
                    },
                    false,
                )
            } else {
                (if x < 0 { r.wrapping_neg() } else { r }, false)
            }
        }
        5 | 6 => {
            if b >= 128 {
                return (0, true);
            }
            let n = b as u32;
            match (op, signed) {
                (6, true) => ((x >> n) as u128, false),
                (6, false) => (a >> n, false),
                (_, true) => ((x << n) as u128, (x << n) >> n != x),
                _ => (a << n, (a << n) >> n != a),
            }
        }
        7 => (a & b, false),
        8 => (a | b, false),
        _ => (a ^ b, false),
    }
}

/// One part of a 128-bit result: low half, high half or the overflow flag.
#[no_mangle]
extern "C" fn segl_rt_wide(code: u64, al: u64, ah: u64, bl: u64, bh: u64) -> u64 {
    let a = ((ah as u128) << 64) | al as u128;
    let b = ((bh as u128) << 64) | bl as u128;
    let (v, o) = wide(code & 0xff, code & 0x100 != 0, a, b);
    match code >> 16 {
        0 => v as u64,
        1 => (v >> 64) as u64,
        _ => o as u64,
    }
}
