//! Runtime for Segl programs on `linux-x86_64`. It uses no C library.
//!
//! `tools/segl-compiler/build.rs` compiles this file into one object and
//! stores that object inside `seglc`.
#![no_std]
#![deny(unsafe_op_in_unsafe_fn)]

#[cfg(not(all(target_os = "linux", target_arch = "x86_64")))]
compile_error!("segl-rt supports only linux-x86_64");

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
