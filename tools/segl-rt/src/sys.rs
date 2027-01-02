//! System calls, start-up and raw memory. This is the only file with `unsafe`.

use core::arch::{asm, global_asm};
use core::sync::atomic::{AtomicUsize, Ordering};

/// Address space reserved for the stack. The system gives memory only when it is touched.
const STACK_BYTES: usize = 1 << 30;
/// Room kept below the limit for the runtime itself.
const STACK_RESERVE: usize = 1 << 20;

static STACK_LIMIT: AtomicUsize = AtomicUsize::new(0);

extern "C" {
    fn segl_start(entry: usize) -> usize;
}

// SAFETY: `_start` is the ELF entry. The kernel passes the argument count at
// the stack pointer. `segl_boot` never returns.
global_asm!(
    ".globl _start",
    ".type _start,@function",
    ".hidden _DYNAMIC",
    ".hidden __ehdr_start",
    "_start:",
    "xor ebp, ebp",
    "mov rdi, rsp",
    "lea rsi, [rip + __ehdr_start]",
    "lea rdx, [rip + _DYNAMIC]",
    "and rsp, -16",
    "call {boot}",
    "ud2",
    boot = sym segl_boot,
);

/// # Safety
/// `n` and the arguments must form a valid Linux system call.
unsafe fn syscall(n: usize, a: usize, b: usize, c: usize, d: usize, e: usize, f: usize) -> usize {
    let r: usize;
    // SAFETY: the caller vouches for the call. `syscall` changes only rax, rcx and r11.
    unsafe {
        asm!("syscall", inlateout("rax") n => r, in("rdi") a, in("rsi") b, in("rdx") c,
             in("r10") d, in("r8") e, in("r9") f, lateout("rcx") _, lateout("r11") _,
             options(nostack));
    }
    r
}

pub fn write_stderr(b: &[u8]) -> usize {
    // SAFETY: `b` is valid for `b.len()` bytes during the call.
    let r = unsafe { syscall(1, 2, b.as_ptr() as usize, b.len(), 0, 0, 0) } as isize;
    if r > 0 {
        r as usize
    } else {
        0
    }
}

pub fn exit(code: usize) -> ! {
    #[cfg(secret)]
    secret::wipe_all(code);
    #[cfg(not(secret))]
    loop {
        // SAFETY: exit_group takes no pointers.
        unsafe { syscall(231, code, 0, 0, 0, 0, 0) };
    }
}

/// Maps zeroed, readable and writable memory. Returns 0 on failure.
fn map(len: usize) -> usize {
    const RW: usize = 3;
    const PRIVATE_ANON_NORESERVE: usize = 0x02 | 0x20 | 0x4000;
    // SAFETY: a fresh anonymous mapping touches no existing memory.
    let r = unsafe { syscall(9, 0, len, RW, PRIVATE_ANON_NORESERVE, usize::MAX, 0) };
    if r > usize::MAX - 4096 {
        0
    } else {
        r
    }
}

/// # Safety
/// `p` must point to `len` readable bytes, or `len` must be 0.
unsafe fn bytes<'a>(p: *const u8, len: usize) -> &'a [u8] {
    if len == 0 {
        return &[];
    }
    // SAFETY: the caller vouches for the range.
    unsafe { core::slice::from_raw_parts(p, len) }
}

/// Applies the relative relocations of this static position-independent file.
///
/// # Safety
/// `base` must be the load address and `dynamic` the ELF dynamic table.
unsafe fn relocate(base: usize, mut dynamic: *const usize) {
    let (mut table, mut size) = (0, 0);
    // SAFETY: the linker writes a table of pairs that ends with tag 0, and
    // each relocation names a writable word inside this program.
    unsafe {
        loop {
            let (tag, val) = (*dynamic, *dynamic.add(1));
            match tag {
                0 => break,
                7 => table = val,
                8 => size = val,
                _ => {}
            }
            dynamic = dynamic.add(2);
        }
        let mut r = (base + table) as *const usize;
        let end = (base + table + size) as *const usize;
        while r < end {
            if *r.add(1) as u32 != 8 {
                exit(5);
            }
            *((base + *r) as *mut usize) = base + *r.add(2);
            r = r.add(3);
        }
    }
}

/// # Safety
/// Called once by `_start` with the initial stack pointer and the ELF tables.
unsafe extern "C" fn segl_boot(sp: *const usize, image: usize, dynamic: *const usize) -> ! {
    // SAFETY: `_start` passes the right addresses.
    unsafe { relocate(image, dynamic) };
    let mut entry = 0;
    // SAFETY: the kernel lays out argc, then argc pointers, at `sp`. Each points to a C string.
    #[cfg(all(io, not(count)))]
    unsafe {
        if *sp > 0 {
            let arg = *sp.add(1) as *const u8;
            let mut n = 0;
            while n < 12 && arg.add(n).read_volatile() != 0 {
                n += 1;
            }
            if crate::compare(bytes(arg, n), b"segl-broker") == 0 {
                link::OPEN.store(1, Ordering::Relaxed);
            }
            #[cfg(crypt)]
            if crate::compare(bytes(arg, n), b"segl-crypto") == 0 {
                link::OPEN.store(1, Ordering::Relaxed);
                crypt::OPEN.store(1, Ordering::Relaxed);
            }
        }
    }
    // SAFETY: as above.
    unsafe {
        if *sp > 1 {
            let arg = *sp.add(2) as *const u8;
            let mut n = 0;
            while arg.add(n).read_volatile() != 0 {
                n += 1;
            }
            entry = crate::entry_number(bytes(arg, n));
        }
    }
    let base = map(STACK_BYTES);
    if base == 0 {
        crate::fault(b"F-POOL\n");
    }
    // SAFETY: the first page of the new mapping becomes a guard page.
    unsafe { syscall(10, base, 4096, 0, 0, 0, 0) };
    STACK_LIMIT.store(base + STACK_RESERVE, Ordering::Relaxed);
    #[cfg(secret)]
    secret::MAIN_TOP.store(base + STACK_BYTES, Ordering::Relaxed);
    let code: usize;
    // SAFETY: the stack is a fresh mapping of STACK_BYTES and its top is aligned.
    // `segl_start` is generated by the compiler with this signature.
    unsafe {
        asm!("mov rsp, {top}", "call {start}", top = in(reg) base + STACK_BYTES,
             start = sym segl_start, in("rdi") entry, lateout("rax") code, clobber_abi("C"));
    }
    // Tasks that were stopped may still hold memory.
    #[cfg(tasks)]
    if threads::COUNT.load(Ordering::Relaxed) != 0 {
        exit(code)
    }
    check_freed();
    exit(code)
}

/// True when a frame of `size` bytes still fits on the stack.
#[no_mangle]
extern "C" fn segl_rt_stack_ok(size: usize) -> usize {
    let here: usize;
    // SAFETY: reads the stack pointer only.
    unsafe { asm!("mov {}, rsp", out(reg) here, options(nomem, nostack, preserves_flags)) };
    #[cfg(secret)]
    secret::deeper(here, here.saturating_sub(size));
    #[cfg(tasks)]
    if let Some(t) = threads::find(here) {
        return (here.saturating_sub(size) > t.base + threads::RESERVE) as usize;
    }
    (here.saturating_sub(size) > STACK_LIMIT.load(Ordering::Relaxed)) as usize
}

/// # Safety
/// `p` must point to `len` bytes of constant text.
#[no_mangle]
unsafe extern "C" fn segl_rt_fault(p: *const u8, len: usize) -> ! {
    // SAFETY: generated code passes constant text.
    crate::fault(unsafe { bytes(p, len) })
}

/// Writes the name of a dropped variable. Only the test runtime has this.
///
/// # Safety
/// `p` must point to `len` bytes of constant text.
#[cfg(count)]
#[no_mangle]
unsafe extern "C" fn segl_rt_trace(p: *const u8, len: usize) {
    // SAFETY: generated code passes constant text.
    crate::report(unsafe { bytes(p, len) })
}

/// # Safety
/// Both ranges must be readable.
#[no_mangle]
unsafe extern "C" fn segl_rt_compare(a: *const u8, an: usize, b: *const u8, bn: usize) -> i64 {
    // SAFETY: generated code passes valid strings.
    unsafe { crate::compare(bytes(a, an), bytes(b, bn)) }
}

/// # Safety
/// Same contract as C `memmove`.
#[no_mangle]
unsafe extern "C" fn segl_rt_move(d: *mut u8, s: *const u8, n: usize) {
    if n == 0 || core::ptr::eq(d, s) {
        return;
    }
    if (d as usize) < (s as usize) || (d as usize) >= (s as usize) + n {
        // SAFETY: the caller vouches for both ranges. Copying forward is right here.
        unsafe {
            asm!("rep movsb", inout("rcx") n => _, inout("rdi") d => _, inout("rsi") s => _,
                 options(nostack, preserves_flags));
        }
    } else {
        let mut i = n;
        while i > 0 {
            i -= 1;
            // SAFETY: `i` is inside both ranges.
            unsafe { d.add(i).write_volatile(s.add(i).read_volatile()) };
        }
    }
}

use core::ffi::c_void;

/// # Safety
/// Same contract as C `memcpy`.
#[no_mangle]
unsafe extern "C" fn memcpy(d: *mut c_void, s: *const c_void, n: usize) -> *mut c_void {
    // SAFETY: same contract.
    unsafe { segl_rt_move(d.cast(), s.cast(), n) };
    d
}

/// # Safety
/// Same contract as C `memmove`.
#[no_mangle]
unsafe extern "C" fn memmove(d: *mut c_void, s: *const c_void, n: usize) -> *mut c_void {
    // SAFETY: same contract.
    unsafe { segl_rt_move(d.cast(), s.cast(), n) };
    d
}

/// # Safety
/// Same contract as C `memset`.
#[no_mangle]
unsafe extern "C" fn memset(d: *mut c_void, c: i32, n: usize) -> *mut c_void {
    // SAFETY: the caller vouches for the range.
    unsafe {
        asm!("rep stosb", inout("rcx") n => _, inout("rdi") d => _, in("al") c as u8,
             options(nostack, preserves_flags));
    }
    d
}

// ----- heap -----

/// A `Vec` or `String`: address, length and capacity.
#[repr(C)]
struct Buf {
    ptr: usize,
    len: usize,
    cap: usize,
}

const CHUNK: usize = 1 << 20;
const CLASSES: usize = 14; // 16 bytes to 128 KiB

static FREE: [AtomicUsize; CLASSES] = [const { AtomicUsize::new(0) }; CLASSES];
static NEXT: AtomicUsize = AtomicUsize::new(0);
static END: AtomicUsize = AtomicUsize::new(0);

#[cfg(count)]
static LIVE: AtomicUsize = AtomicUsize::new(0);

fn counted(_more: bool) {
    #[cfg(count)]
    if _more {
        LIVE.fetch_add(1, Ordering::Relaxed);
    } else if LIVE.fetch_sub(1, Ordering::Relaxed) == 0 {
        crate::report(b"memory freed twice\n");
        exit(5);
    }
}

/// The test runtime refuses to end normally while memory is still allocated.
fn check_freed() {
    #[cfg(count)]
    if LIVE.load(Ordering::Relaxed) != 0 {
        crate::report(b"memory was not freed\n");
        exit(5);
    }
}

fn class(bytes: usize) -> usize {
    (bytes.max(16).next_power_of_two().trailing_zeros() - 4) as usize
}

/// Returns `bytes` of memory aligned to 16, or 0.
#[cfg(tasks)]
fn alloc(bytes: usize) -> usize {
    crate::sync::HEAP.lock();
    let p = alloc_alone(bytes);
    crate::sync::HEAP.unlock();
    p
}

/// # Safety
/// `p` must come from `alloc(bytes)` and must not be used again.
#[cfg(tasks)]
unsafe fn free(p: usize, bytes: usize) {
    crate::sync::HEAP.lock();
    // SAFETY: same contract. The heap lock keeps other threads out.
    unsafe { free_alone(p, bytes) };
    crate::sync::HEAP.unlock();
}

#[cfg(not(tasks))]
use {alloc_alone as alloc, free_alone as free};

fn alloc_alone(bytes: usize) -> usize {
    let c = class(bytes);
    let p = if c >= CLASSES {
        #[cfg(secret)]
        return secret::large(bytes);
        #[cfg(not(secret))]
        map(bytes)
    } else {
        let head = FREE[c].load(Ordering::Relaxed);
        if head != 0 {
            // SAFETY: a free block holds the address of the next free block.
            FREE[c].store(unsafe { *(head as *const usize) }, Ordering::Relaxed);
            head
        } else {
            let size = 16 << c;
            let mut at = NEXT.load(Ordering::Relaxed);
            if at == 0 || at + size > END.load(Ordering::Relaxed) {
                at = map(CHUNK);
                if at == 0 {
                    return 0;
                }
                END.store(at + CHUNK, Ordering::Relaxed);
                #[cfg(secret)]
                {
                    secret::note(at, CHUNK);
                    at += 16;
                }
            }
            NEXT.store(at + size, Ordering::Relaxed);
            at
        }
    };
    if p != 0 {
        counted(true);
    }
    p
}

/// # Safety
/// `p` must come from `alloc(bytes)` and must not be used again.
unsafe fn free_alone(p: usize, bytes: usize) {
    counted(false);
    let c = class(bytes);
    // SAFETY: the caller gives up the block. Small blocks are at least 16 bytes.
    unsafe {
        #[cfg(secret)]
        secret::segl_rt_wipe(p as *mut u8, if c >= CLASSES { bytes } else { 16 << c });
        if c >= CLASSES {
            #[cfg(secret)]
            secret::release(p, bytes);
            #[cfg(not(secret))]
            syscall(11, p, bytes, 0, 0, 0, 0);
        } else {
            *(p as *mut usize) = FREE[c].load(Ordering::Relaxed);
            FREE[c].store(p, Ordering::Relaxed);
        }
    }
}

/// Makes room for `more` items of `size` bytes. Returns 0 when there is no memory.
///
/// # Safety
/// `b` must point to a valid buffer whose items have `size` bytes.
#[no_mangle]
unsafe extern "C" fn segl_rt_reserve(b: *mut Buf, more: usize, size: usize) -> usize {
    // SAFETY: generated code passes a valid buffer.
    let b = unsafe { &mut *b };
    let Some(need) = b.len.checked_add(more) else {
        return 0;
    };
    if need <= b.cap {
        return 1;
    }
    let cap = crate::grown(b.cap, need);
    let Some(bytes) = cap.checked_mul(size) else {
        return 0;
    };
    if cap == 0 || bytes > isize::MAX as usize {
        return 0;
    }
    let p = alloc(bytes);
    if p == 0 {
        return 0;
    }
    if b.cap != 0 {
        // SAFETY: both blocks hold at least `len` items and do not overlap.
        unsafe {
            segl_rt_move(p as *mut u8, b.ptr as *const u8, b.len * size);
            free(b.ptr, b.cap * size);
        }
    }
    b.ptr = p;
    b.cap = cap;
    1
}

/// # Safety
/// `b` must point to a valid buffer whose items have `size` bytes.
#[no_mangle]
unsafe extern "C" fn segl_rt_free(b: *mut Buf, size: usize) {
    // SAFETY: generated code passes a valid buffer. Clearing it prevents a second free.
    unsafe {
        let b = &mut *b;
        if b.cap != 0 {
            free(b.ptr, b.cap * size);
        }
        *b = Buf {
            ptr: 0,
            len: 0,
            cap: 0,
        };
    }
}

/// # Safety
/// `p` must point to `n` writable bytes.
#[no_mangle]
unsafe extern "C" fn segl_rt_zero(p: *mut u8, n: usize) {
    // SAFETY: same contract.
    unsafe { memset(p.cast(), 0, n) };
}

/// Overwriting and comparison for programs with secrets (`M37`, `M38`, `F5`).
#[cfg(secret)]
mod secret {
    use super::*;
    use Ordering::Relaxed;

    /// Overwrites `n` bytes with zeros. The assembly block has no `nomem` or
    /// `pure` option, so the compiler may neither remove nor move it.
    ///
    /// # Safety
    /// `p` must point to `n` writable bytes, or `n` must be 0.
    #[no_mangle]
    pub unsafe extern "C" fn segl_rt_wipe(p: *mut u8, n: usize) {
        // SAFETY: the caller vouches for the range.
        unsafe {
            asm!("rep stosb", inout("rcx") n => _, inout("rdi") p => _, in("al") 0u8,
                 options(nostack, preserves_flags));
        }
    }

    /// 1 when both ranges hold the same bytes. The loop has no branch that
    /// depends on the content.
    ///
    /// # Safety
    /// Both ranges must be readable.
    #[no_mangle]
    unsafe extern "C" fn segl_rt_same(a: *const u8, an: usize, b: *const u8, bn: usize) -> usize {
        if an != bn {
            return 0;
        }
        let r: usize;
        // SAFETY: the caller vouches for both ranges. Only `rcx` decides when the loop ends.
        unsafe {
            asm!(
                "xor eax, eax",
                "test rcx, rcx",
                "jz 3f",
                "2:",
                "mov dl, [rdi]",
                "xor dl, [rsi]",
                "or al, dl",
                "inc rdi",
                "inc rsi",
                "dec rcx",
                "jnz 2b",
                "3:",
                "test al, al",
                "sete al",
                "xor edx, edx",
                inout("rcx") an => _,
                inout("rdi") a => _,
                inout("rsi") b => _,
                out("rax") r,
                out("rdx") _,
                options(nostack, readonly),
            );
        }
        r
    }

    // Every mapping of the heap starts with the address of the next one and
    // its own length. The heap lock guards the list.
    static HEAP: AtomicUsize = AtomicUsize::new(0);
    static SHARED: AtomicUsize = AtomicUsize::new(0);
    pub static MAIN_TOP: AtomicUsize = AtomicUsize::new(0);
    static MAIN_LOW: AtomicUsize = AtomicUsize::new(usize::MAX);

    pub fn note(at: usize, len: usize) {
        let w = at as *mut usize;
        // SAFETY: `at` is a fresh mapping whose first 16 bytes are kept for this.
        unsafe {
            *w = HEAP.load(Relaxed);
            *w.add(1) = len;
        }
        HEAP.store(at, Relaxed);
    }

    pub fn large(bytes: usize) -> usize {
        let Some(len) = bytes.checked_add(16) else {
            return 0;
        };
        let at = map(len);
        if at == 0 {
            return 0;
        }
        note(at, len);
        counted(true);
        at + 16
    }

    pub fn release(p: usize, bytes: usize) {
        let at = p - 16;
        let mut prev = HEAP.as_ptr();
        // SAFETY: the list holds live mappings, `at` is one of them, and
        // the heap lock or the single thread keeps others out.
        unsafe {
            while *prev != at && *prev != 0 {
                prev = *prev as *mut usize;
            }
            if *prev == at {
                *prev = *(at as *const usize);
            }
            syscall(11, at, bytes + 16, 0, 0, 0, 0);
        }
    }

    /// Remembers a protected object or a channel. The 16 bytes before it are
    /// kept for the list. Only the main thread calls this, before any task starts.
    ///
    /// # Safety
    /// `p` must point to 16 writable bytes followed by `n` more that live forever.
    #[no_mangle]
    unsafe extern "C" fn segl_rt_keep(p: *mut usize, n: usize) {
        // SAFETY: the caller vouches for the range.
        unsafe {
            *p = SHARED.load(Relaxed);
            *p.add(1) = n + 16;
        }
        SHARED.store(p as usize, Relaxed);
    }

    pub fn deeper(here: usize, low: usize) {
        #[cfg(tasks)]
        if let Some(l) = threads::low(here) {
            l.fetch_min(low, Relaxed);
            return;
        }
        let _ = here;
        MAIN_LOW.fetch_min(low, Relaxed);
    }

    /// Overwrites a stack from its lowest used address up to `top`.
    pub fn stack(low: usize, bottom: usize, top: usize) {
        let from = low.max(bottom);
        if from < top {
            // SAFETY: the range lies inside a stack mapping. The process is ending.
            unsafe { segl_rt_wipe(from as *mut u8, top - from) };
        }
    }

    fn list(mut at: usize, keep: usize) {
        while at != 0 {
            let w = at as *const usize;
            // SAFETY: every entry of a list starts with these two words and has that length.
            unsafe {
                let (next, len) = (*w, *w.add(1));
                segl_rt_wipe((at + keep) as *mut u8, len - keep);
                at = next;
            }
        }
    }

    /// Overwrites everything that may hold a secret, then ends the process.
    /// Runs on its own stack, so that every other stack can be overwritten whole.
    #[inline(never)]
    extern "C" fn last(code: usize) -> ! {
        list(SHARED.load(Relaxed), 16);
        #[cfg(tasks)]
        {
            // Another task may hold the lock. The list is still whole enough to walk.
            let mut tries = 0;
            while !crate::sync::HEAP.try_lock() && tries < 100_000 {
                core::hint::spin_loop();
                tries += 1;
            }
        }
        list(HEAP.load(Relaxed), 16);
        let top = MAIN_TOP.load(Relaxed);
        if top != 0 {
            stack(MAIN_LOW.load(Relaxed), top - STACK_BYTES + 4096, top);
        }
        #[cfg(tasks)]
        threads::wipe_stacks();
        loop {
            // SAFETY: exit_group takes no pointers.
            unsafe { syscall(231, code, 0, 0, 0, 0, 0) };
        }
    }

    #[repr(align(16))]
    struct Spare([u8; 8192]);
    static mut SPARE: Spare = Spare([0; 8192]);
    static ONCE: AtomicUsize = AtomicUsize::new(0);

    pub fn wipe_all(code: usize) -> ! {
        if ONCE.swap(1, Ordering::Acquire) != 0 {
            // Another thread is overwriting and will end the process.
            loop {
                core::hint::spin_loop();
            }
        }
        let top = (&raw mut SPARE) as usize + 8192;
        // SAFETY: only one thread gets here and `SPARE` is used for nothing else.
        // `last` never returns.
        unsafe {
            asm!("mov rsp, {top}", "call {last}", "ud2", top = in(reg) top,
                 last = sym last, in("rdi") code, options(noreturn));
        }
    }
}

#[cfg(tasks)]
pub use threads::{now, wait, wake};

/// Threads, clock and waiting. Only the runtime for programs with tasks holds this.
#[cfg(tasks)]
mod threads {
    use super::*;
    use crate::sync::{self, next_start, Ring, RwLock};
    use core::sync::atomic::AtomicU32;

    /// Room below the limit for the runtime itself.
    pub const RESERVE: usize = 16 << 10;
    const MAX: usize = 64;
    const SEC: u64 = 1_000_000_000;
    /// VM, FS, FILES, SIGHAND, THREAD and SYSVSEM: a thread and nothing else.
    const THREAD: usize = 0x50f00;

    // SAFETY: an ELF note that tells the loader this program needs the calls for tasks (`J30`).
    global_asm!(
        ".pushsection .note.segl,\"a\",@note",
        ".balign 4",
        ".long 5, 0, 1",
        ".asciz \"Segl\"",
        ".balign 4",
        ".popsection",
    );

    pub struct Thread {
        pub base: usize,
    }

    // The table is written before the thread starts. `clone` orders those
    // writes before the new thread runs, and only the main thread writes it.
    static BASE: [AtomicUsize; MAX] = [const { AtomicUsize::new(0) }; MAX];
    static TOP: [AtomicUsize; MAX] = [const { AtomicUsize::new(0) }; MAX];
    static DEPTH: [AtomicUsize; MAX] = [const { AtomicUsize::new(1) }; MAX];
    pub static COUNT: AtomicUsize = AtomicUsize::new(0);
    static MISSED: AtomicUsize = AtomicUsize::new(0);

    fn index(here: usize) -> Option<usize> {
        let n = COUNT.load(Ordering::Acquire);
        BASE.iter().zip(&TOP).take(n).position(|(b, t)| {
            here >= b.load(Ordering::Relaxed) && here < t.load(Ordering::Relaxed)
        })
    }
    pub fn find(here: usize) -> Option<Thread> {
        BASE.get(index(here)?).map(|b| Thread {
            base: b.load(Ordering::Relaxed),
        })
    }
    #[cfg(secret)]
    static LOW: [AtomicUsize; MAX] = [const { AtomicUsize::new(usize::MAX) }; MAX];
    #[cfg(secret)]
    pub fn low(here: usize) -> Option<&'static AtomicUsize> {
        LOW.get(index(here)?)
    }
    #[cfg(secret)]
    pub fn wipe_stacks() {
        let n = COUNT.load(Ordering::Acquire);
        for ((b, t), l) in BASE.iter().zip(&TOP).zip(&LOW).take(n) {
            let (b, t) = (b.load(Ordering::Relaxed), t.load(Ordering::Relaxed));
            // A thread that never asked for stack used only the top.
            let l = l.load(Ordering::Relaxed).min(t - 4096);
            secret::stack(l, b + 4096, t);
        }
    }

    fn here() -> usize {
        let here: usize;
        // SAFETY: reads the stack pointer only.
        unsafe { asm!("mov {}, rsp", out(reg) here, options(nomem, nostack, preserves_flags)) };
        here
    }

    fn spec(ns: u64) -> [u64; 2] {
        [ns / SEC, ns % SEC]
    }

    /// Sleeps while `w` equals `v`, at most until the clock reaches `until`.
    pub fn wait(w: &AtomicU32, v: u32, until: Option<u64>) {
        const WAIT_BITSET_PRIVATE: usize = 9 | 128;
        let t = spec(until.unwrap_or(0));
        let tp = if until.is_some() {
            t.as_ptr() as usize
        } else {
            0
        };
        // SAFETY: `w` and `t` live through the call. The mask selects every bit.
        unsafe {
            syscall(
                202,
                w.as_ptr() as usize,
                WAIT_BITSET_PRIVATE,
                v as usize,
                tp,
                0,
                0xffff_ffff,
            )
        };
    }
    pub fn wake(w: &AtomicU32, n: u32) {
        const WAKE_PRIVATE: usize = 1 | 128;
        // SAFETY: waking touches no memory of this program.
        unsafe { syscall(202, w.as_ptr() as usize, WAKE_PRIVATE, n as usize, 0, 0, 0) };
    }

    #[no_mangle]
    extern "C" fn segl_rt_now() -> u64 {
        let mut t = [0u64; 2];
        // SAFETY: `t` has room for a `timespec`. 1 is the monotonic clock.
        if unsafe { syscall(228, 1, t.as_mut_ptr() as usize, 0, 0, 0, 0) } != 0 {
            crate::fault(b"internal error in the Segl runtime\n");
        }
        t[0].saturating_mul(SEC).saturating_add(t[1])
    }

    pub fn now() -> u64 {
        segl_rt_now()
    }

    /// Messages start after the four words of a `Ring`.
    const RING: usize = 32;

    /// # Safety
    /// `r` must be a zeroed channel with room for `cap` messages of `size` bytes.
    #[no_mangle]
    unsafe extern "C" fn segl_rt_channel(r: *const Ring, cap: usize, size: usize) {
        // SAFETY: generated code passes a channel, which lives forever.
        unsafe { &*r }.init(cap, size)
    }

    /// # Safety
    /// `r` must have passed `segl_rt_channel` and `v` must hold one message.
    #[no_mangle]
    unsafe extern "C" fn segl_rt_send(r: *const Ring, v: *const u8, timeout: u64) -> usize {
        // SAFETY: generated code passes a prepared channel.
        let ring = unsafe { &*r };
        let end = segl_rt_now().saturating_add(timeout);
        // SAFETY: `send` gives an offset inside the ring while it holds the lock.
        sync::send(ring, end, |o| unsafe {
            segl_rt_move((r as usize + RING + o) as *mut u8, v, ring.size())
        }) as usize
    }

    /// # Safety
    /// `r` must have passed `segl_rt_channel` and `v` must have room for one message.
    #[no_mangle]
    unsafe extern "C" fn segl_rt_receive(r: *const Ring, v: *mut u8, timeout: u64) -> usize {
        // SAFETY: generated code passes a prepared channel.
        let ring = unsafe { &*r };
        let end = segl_rt_now().saturating_add(timeout);
        // SAFETY: `receive` gives an offset inside the ring while it holds the lock.
        sync::receive(ring, end, |o| unsafe {
            segl_rt_move(v, (r as usize + RING + o) as *const u8, ring.size());
            #[cfg(secret)]
            secret::segl_rt_wipe((r as usize + RING + o) as *mut u8, ring.size());
        }) as usize
    }

    /// # Safety
    /// `list` must hold the addresses of `n` prepared channels.
    #[no_mangle]
    unsafe extern "C" fn segl_rt_select(
        list: *const usize,
        n: usize,
        from: u64,
        timeout: u64,
    ) -> usize {
        // SAFETY: generated code passes `n` addresses of channels, and `select` asks only below `n`.
        sync::select(n, from.saturating_add(timeout), |i| unsafe {
            &*(*list.add(i) as *const Ring)
        })
    }

    fn sleep_until(at: u64) {
        let t = spec(at);
        // SAFETY: `t` is a valid `timespec`. 1 is the monotonic clock and absolute time.
        while unsafe { syscall(230, 1, 1, t.as_ptr() as usize, 0, 0, 0) } as isize == -4 {}
    }

    #[no_mangle]
    extern "C" fn segl_rt_tick(planned: u64, d: u64) -> u64 {
        let (next, missed) = next_start(planned, d, segl_rt_now());
        // A counter that orders nothing else.
        MISSED.fetch_add(missed as usize, Ordering::Relaxed);
        if d != 0 {
            sleep_until(next);
        }
        next
    }

    /// Address of the call depth of this thread.
    #[no_mangle]
    extern "C" fn segl_rt_depth() -> usize {
        static MAIN: AtomicUsize = AtomicUsize::new(1);
        let d = index(here()).and_then(|i| DEPTH.get(i)).unwrap_or(&MAIN);
        d.as_ptr() as usize
    }

    /// # Safety
    /// `l` must point to the zeroed lock words of a protected object.
    #[no_mangle]
    unsafe extern "C" fn segl_rt_lock(l: *const RwLock, write: usize) {
        // SAFETY: generated code passes the lock of an object, which lives forever.
        unsafe { &*l }.lock(write != 0)
    }
    /// # Safety
    /// As for `segl_rt_lock`, and this thread holds the lock.
    #[no_mangle]
    unsafe extern "C" fn segl_rt_unlock(l: *const RwLock, write: usize) {
        // SAFETY: as above.
        unsafe { &*l }.unlock(write != 0)
    }

    extern "C" fn thread_main(f: usize) -> ! {
        let (mut out, mut none) = (0u64, 0u64);
        // SAFETY: `f` is a generated function without parameters. It writes
        // at most 8 bytes for its empty result.
        unsafe {
            let f: extern "C" fn(*mut u64, *mut u64) = core::mem::transmute(f);
            f(&mut out, &mut none);
        }
        loop {
            // SAFETY: `exit` ends only this thread and takes no pointers.
            unsafe { syscall(60, 0, 0, 0, 0, 0, 0) };
        }
    }

    /// Starts generated function `f` on a new stack of `size` bytes.
    #[no_mangle]
    extern "C" fn segl_rt_spawn(f: usize, size: usize) {
        let i = COUNT.load(Ordering::Relaxed);
        let (Some(b), Some(t)) = (BASE.get(i), TOP.get(i)) else {
            crate::fault(b"F-POOL\n");
        };
        let len = (size + 4095) / 4096 * 4096 + RESERVE + 4096;
        let base = map(len);
        if base == 0 {
            crate::fault(b"F-POOL\n");
        }
        // SAFETY: the first page of the new mapping becomes a guard page.
        if unsafe { syscall(10, base, 4096, 0, 0, 0, 0) } != 0 {
            crate::fault(b"F-POOL\n");
        }
        let top = base + len;
        b.store(base, Ordering::Relaxed);
        t.store(top, Ordering::Relaxed);
        COUNT.store(i + 1, Ordering::Release);
        let r: isize;
        // SAFETY: the new thread starts on its own fresh, aligned stack with
        // `f` in a register that `clone` keeps. It never returns.
        unsafe {
            asm!(
                "syscall",
                "test rax, rax",
                "jnz 2f",
                "xor ebp, ebp",
                "mov rdi, r12",
                "call {main}",
                "ud2",
                "2:",
                main = sym thread_main,
                inlateout("rax") 56isize => r,
                in("rdi") THREAD,
                in("rsi") top,
                in("rdx") 0,
                in("r10") 0,
                in("r8") 0,
                in("r12") f,
                lateout("rcx") _,
                lateout("r11") _,
            );
        }
        if r < 0 {
            crate::fault(b"F-POOL\n");
        }
    }

    #[repr(C)]
    struct Insn(u16, u8, u8, u32);
    #[repr(C)]
    struct Prog(u16, *const Insn);

    /// Forbids new threads and further filters in every thread (`J30`).
    #[no_mangle]
    extern "C" fn segl_rt_seal() {
        const KILL: u32 = 0x8000_0000;
        let f = [
            Insn(0x20, 0, 0, 4),
            Insn(0x15, 1, 0, 0xc000_003e),
            Insn(0x06, 0, 0, KILL),
            Insn(0x20, 0, 0, 0),
            Insn(0x35, 3, 0, 0x4000_0000), // x32 calls
            Insn(0x15, 2, 0, 56),
            Insn(0x15, 1, 0, 317),
            Insn(0x06, 0, 0, 0x7fff_0000),
            Insn(0x06, 0, 0, KILL),
        ];
        let p = Prog(f.len() as u16, f.as_ptr());
        let at = &p as *const Prog as usize;
        // SAFETY: `p` describes a live array. Flag 1 applies the filter to
        // every thread. Inside the sandbox `no_new_privs` is already set.
        // Outside it the first try fails with EACCES and that is set here.
        let ok = unsafe {
            let mut r = syscall(317, 1, 1, at, 0, 0, 0) as isize;
            if r == -13 && syscall(157, 38, 1, 0, 0, 0, 0) == 0 {
                r = syscall(317, 1, 1, at, 0, 0, 0) as isize;
            }
            r == 0
        };
        if !ok {
            crate::sync::first_fault();
            crate::report(b"cannot forbid further threads\n");
            exit(5);
        }
    }
}

/// Adds an integer in decimal to a `String` (`T40`). Returns 0 when there is no memory.
///
/// # Safety
/// `b` must point to a valid `String`.
#[cfg(any(io, text))]
#[no_mangle]
unsafe extern "C" fn segl_rt_push_int(b: *mut Buf, lo: u64, hi: u64, signed: usize) -> usize {
    let v = ((hi as u128) << 64) | lo as u128;
    let neg = signed != 0 && (v as i128) < 0;
    let mut m = if neg { (v as i128).unsigned_abs() } else { v };
    let mut text = [b'-'; 40];
    let mut i = 0;
    for d in text.iter_mut().rev() {
        let (q, r) = crate::udivmod(m, 10);
        *d = b'0' + r as u8;
        i += 1;
        m = q;
        if m == 0 {
            break;
        }
    }
    let x = text.get(40 - i - neg as usize..).unwrap_or(&[]);
    // SAFETY: generated code passes a valid `String`.
    let ok = unsafe { append(b, x) as usize };
    #[cfg(secret)]
    // SAFETY: `text` is a live array of 40 bytes.
    unsafe {
        secret::segl_rt_wipe(text.as_mut_ptr(), 40)
    };
    ok
}

/// # Safety
/// `b` must point to a valid `String` that `x` does not borrow from.
#[cfg(any(io, text))]
unsafe fn append(b: *mut Buf, x: &[u8]) -> bool {
    // SAFETY: `segl_rt_reserve` makes room for `x` after the `len` bytes.
    unsafe {
        if segl_rt_reserve(b, x.len(), 1) == 0 {
            return false;
        }
        segl_rt_move(((*b).ptr + (*b).len) as *mut u8, x.as_ptr(), x.len());
        (*b).len += x.len();
    }
    true
}

/// The connection to the broker, or in the test runtime its imitation.
#[cfg(io)]
mod link {
    use super::*;
    use crate::io::{self, Request};

    /// The arguments as generated code lays them out.
    #[repr(C)]
    struct Args {
        area: usize,
        area_len: usize,
        name: usize,
        name_len: usize,
        data: usize,
        data_len: usize,
        limit: u64,
        timeout: u64,
    }

    /// # Safety
    /// `a` must describe valid strings and `out` must be an empty `String`.
    #[no_mangle]
    unsafe extern "C" fn segl_rt_io(op: usize, a: *const Args, out: *mut Buf) -> usize {
        // SAFETY: generated code passes valid strings.
        let r = unsafe {
            let a = &*a;
            Request {
                op: op as u8,
                area: bytes(a.area as *const u8, a.area_len),
                name: bytes(a.name as *const u8, a.name_len),
                data: bytes(a.data as *const u8, a.data_len),
                limit: a.limit,
                timeout: a.timeout,
            }
        };
        #[cfg(crypt)]
        if io::is_bytes(r.op) {
            // SAFETY: generated code passes a `Vec<u8>` here.
            return unsafe { super::crypt::storage(r, out) };
        }
        let bad = r.check();
        if bad != 0 {
            return bad as usize;
        }
        let mut give = |x: &[u8]| {
            // SAFETY: `out` is a valid `String` that `x` does not come from.
            if !unsafe { append(out, x) } {
                crate::fault(b"F-POOL\n");
            }
        };
        serve(&r, &mut give) as usize
    }

    #[cfg(count)]
    pub fn serve(r: &Request, give: &mut dyn FnMut(&[u8])) -> u32 {
        #[cfg(tasks)]
        static LOCK: crate::sync::Mutex = crate::sync::Mutex::new();
        static STATE: AtomicUsize = AtomicUsize::new(0);
        const HEAD: usize = (size_of::<io::Imitation>() + 4095) / 4096 * 4096;
        #[cfg(tasks)]
        LOCK.lock();
        let mut at = STATE.load(Ordering::Relaxed);
        if at == 0 {
            at = map(HEAD + io::MEMORY);
            if at == 0 {
                crate::fault(b"F-POOL\n");
            }
            STATE.store(at, Ordering::Relaxed);
        }
        // SAFETY: the mapping lives until the end and only the holder of
        // `LOCK` uses it. Without tasks there is one thread. Zero bytes are a valid, empty `Imitation`.
        let s = unsafe {
            let state = &mut *(at as *mut io::Imitation);
            let mem = core::slice::from_raw_parts_mut((at + HEAD) as *mut u8, io::MEMORY);
            state.serve(mem, r, give)
        };
        #[cfg(tasks)]
        LOCK.unlock();
        s
    }

    #[cfg(not(count))]
    pub static OPEN: AtomicUsize = AtomicUsize::new(0);

    #[cfg(not(count))]
    const FD: usize = 4;

    /// Sends or receives all of `n` bytes at `p`.
    #[cfg(not(count))]
    fn all(call: usize, mut p: usize, mut n: usize) -> bool {
        while n > 0 {
            // SAFETY: the callers pass a live range of `n` bytes for this direction.
            let r = unsafe { syscall(call, FD, p, n, 0, 0, 0) } as isize;
            if r == -4 {
                continue;
            }
            if r <= 0 {
                return false;
            }
            p += r as usize;
            n -= r as usize;
        }
        true
    }

    #[cfg(not(count))]
    fn exchange(r: &Request, timeout: u64, give: &mut dyn FnMut(&[u8])) -> Option<u32> {
        let head = r.head(timeout);
        for part in [&head[..], r.area, r.name, r.data] {
            if !all(1, part.as_ptr() as usize, part.len()) {
                return None;
            }
        }
        let mut h = [0u8; 12];
        if !all(0, h.as_mut_ptr() as usize, 12) {
            return None;
        }
        let (status, len) = r.answer(&h)?;
        if len == 0 {
            return Some(status);
        }
        let p = alloc(len);
        if p == 0 {
            crate::fault(b"F-POOL\n");
        }
        // SAFETY: `p` holds `len` bytes that only this function uses, and it is freed once.
        unsafe {
            let ok = all(0, p, len)
                && (cfg!(crypt) && io::is_bytes(r.op) || io::utf8(bytes(p as *const u8, len)));
            if ok {
                give(bytes(p as *const u8, len));
            }
            free(p, len);
            ok.then_some(status)
        }
    }

    /// Without tasks nothing waits for a turn, and the broker keeps the time (`J53`).
    #[cfg(not(any(count, tasks)))]
    pub fn serve(r: &Request, give: &mut dyn FnMut(&[u8])) -> u32 {
        if r.op > io::SECRET && !(cfg!(crypt) && io::is_bytes(r.op))
            || OPEN.load(Ordering::Relaxed) == 0
        {
            return io::UNAVAILABLE;
        }
        exchange(r, r.timeout, give).unwrap_or_else(|| {
            OPEN.store(0, Ordering::Relaxed);
            io::UNAVAILABLE
        })
    }

    #[cfg(all(tasks, not(count)))]
    pub fn serve(r: &Request, give: &mut dyn FnMut(&[u8])) -> u32 {
        use core::sync::atomic::AtomicU32;
        static BUSY: AtomicU32 = AtomicU32::new(0);
        if r.op > io::SECRET && !(cfg!(crypt) && io::is_bytes(r.op))
            || OPEN.load(Ordering::Relaxed) == 0
        {
            return io::UNAVAILABLE;
        }
        let end = now().saturating_add(r.timeout);
        while BUSY
            .compare_exchange(0, 1, Ordering::Acquire, Ordering::Relaxed)
            .is_err()
        {
            if now() >= end {
                return io::TIMEOUT;
            }
            wait(&BUSY, 1, Some(end));
        }
        let s = if OPEN.load(Ordering::Relaxed) == 0 {
            io::UNAVAILABLE
        } else {
            exchange(r, end.saturating_sub(now()), give).unwrap_or_else(|| {
                // The stream cannot be trusted any more.
                OPEN.store(0, Ordering::Relaxed);
                io::UNAVAILABLE
            })
        };
        BUSY.store(0, Ordering::Release);
        wake(&BUSY, 1);
        s
    }
}

/// `Crypto` and bytes in `Storage` (`J75` to `J79`).
#[cfg(crypt)]
mod crypt {
    use super::*;
    use crate::crypt::{self as c, Call};
    use crate::io::{self, Request};

    /// Three byte strings and a count, as generated code lays them out.
    #[repr(C)]
    struct Args {
        s: [[usize; 2]; 3],
        count: u64,
    }

    fn room(n: usize) -> usize {
        let p = alloc(n.max(1));
        if p == 0 {
            crate::fault(b"F-POOL\n");
        }
        p
    }

    /// # Safety
    /// `p` must hold `n` elements of a `Vec<u8>`, each stored in 8 bytes.
    unsafe fn pack(p: usize, n: usize) -> usize {
        let q = room(n);
        for i in 0..n {
            // SAFETY: the caller vouches for `p` and `q` holds `n` bytes.
            unsafe { *((q + i) as *mut u8) = *((p + 8 * i) as *const u64) as u8 };
        }
        q
    }

    /// # Safety
    /// `out` must be an empty `Vec<u8>`.
    unsafe fn unpack(out: *mut Buf, x: &[u8]) {
        if x.is_empty() {
            return;
        }
        // SAFETY: `segl_rt_reserve` makes room for every element.
        unsafe {
            if segl_rt_reserve(out, x.len(), 8) == 0 {
                crate::fault(b"F-POOL\n");
            }
            let w = (*out).ptr as *mut u64;
            for (i, &b) in x.iter().enumerate() {
                *w.add(i) = b as u64;
            }
            (*out).len = x.len();
        }
    }

    /// # Safety
    /// As for `segl_rt_io`, with `Vec<u8>` for the content.
    pub unsafe fn storage(mut r: Request, out: *mut Buf) -> usize {
        let bad = r.check();
        if bad != 0 {
            return bad as usize;
        }
        // SAFETY: the caller vouches for both.
        unsafe {
            let mut give = |x: &[u8]| unpack(out, x);
            if r.op == io::READ_BYTES {
                return link::serve(&r, &mut give) as usize;
            }
            let n = r.data.len();
            let q = pack(r.data.as_ptr() as usize, n);
            r.data = bytes(q as *const u8, n);
            let s = link::serve(&r, &mut give);
            free(q, n.max(1));
            s as usize
        }
    }

    /// # Safety
    /// `a` must describe valid strings or `Vec<u8>` as `code` says, and `out`
    /// must be an empty `String` or `Vec<u8>`.
    #[no_mangle]
    unsafe extern "C" fn segl_rt_crypt(code: usize, a: *const Args, out: *mut Buf) -> usize {
        let (op, kind, what) = Call::decode(code);
        let wide_in = matches!(op, c::PASSWORD | c::OPEN | c::SALT) || op == c::SEAL && what == 2;
        let wide_out = matches!(op, c::RANDOM | c::SEAL | c::SALT) || op == c::OPEN && what == 2;
        // SAFETY: generated code passes valid arguments.
        unsafe {
            let a = &*a;
            let s = |i: usize| bytes(a.s[i][0] as *const u8, a.s[i][1]);
            let mut call = Call {
                op,
                kind,
                what,
                key: s(0),
                ctx: s(1),
                data: s(2),
                count: a.count,
            };
            let bad = call.check();
            if bad != 0 {
                return bad as usize;
            }
            let n = call.data.len();
            let q = if wide_in { pack(a.s[2][0], n) } else { 0 };
            if wide_in {
                call.data = bytes(q as *const u8, n);
            }
            let mut give = |x: &[u8]| {
                if wide_out {
                    unpack(out, x);
                } else if !append(out, x) {
                    crate::fault(b"F-POOL\n");
                }
            };
            let st = serve(&call, &mut give);
            if wide_in {
                free(q, n.max(1));
            }
            st as usize
        }
    }

    fn serve(call: &Call, give: &mut dyn FnMut(&[u8])) -> u32 {
        #[cfg(tasks)]
        static LOCK: crate::sync::Mutex = crate::sync::Mutex::new();
        #[cfg(tasks)]
        LOCK.lock();
        let s = alone(call, give);
        #[cfg(tasks)]
        LOCK.unlock();
        s
    }

    #[cfg(count)]
    fn alone(call: &Call, give: &mut dyn FnMut(&[u8])) -> u32 {
        static STATE: AtomicUsize = AtomicUsize::new(0);
        const HEAD: usize = (size_of::<c::Fake>() + 4095) / 4096 * 4096;
        let mut at = STATE.load(Ordering::Relaxed);
        if at == 0 {
            at = map(HEAD + c::MEMORY);
            if at == 0 {
                crate::fault(b"F-POOL\n");
            }
            STATE.store(at, Ordering::Relaxed);
        }
        // SAFETY: only one thread is here at a time. Zero bytes are a valid `Fake`.
        unsafe {
            let state = &mut *(at as *mut c::Fake);
            let mem = core::slice::from_raw_parts_mut((at + HEAD) as *mut u8, c::MEMORY);
            state.serve(mem, call, give)
        }
    }

    #[cfg(not(count))]
    pub static OPEN: AtomicUsize = AtomicUsize::new(0);

    #[cfg(not(count))]
    fn all(call: usize, mut p: usize, mut n: usize) -> bool {
        while n > 0 {
            // SAFETY: the callers pass a live range of `n` bytes for this direction.
            let r = unsafe { syscall(call, 5, p, n, 0, 0, 0) } as isize;
            if r == -4 {
                continue;
            }
            if r <= 0 {
                return false;
            }
            p += r as usize;
            n -= r as usize;
        }
        true
    }

    #[cfg(not(count))]
    fn exchange(call: &Call, give: &mut dyn FnMut(&[u8])) -> Option<u32> {
        let head = call.head();
        for part in [&head[..], call.key, call.ctx, call.data] {
            if !all(1, part.as_ptr() as usize, part.len()) {
                return None;
            }
        }
        let mut h = [0u8; 12];
        if !all(0, h.as_mut_ptr() as usize, 12) {
            return None;
        }
        let (status, len) = call.answer(&h)?;
        if len == 0 {
            return Some(status);
        }
        let p = room(len);
        // SAFETY: `p` holds `len` bytes that only this function uses. `free` overwrites them.
        unsafe {
            let ok = all(0, p, len) && call.content_ok(bytes(p as *const u8, len));
            if ok {
                give(bytes(p as *const u8, len));
            }
            free(p, len);
            ok.then_some(status)
        }
    }

    #[cfg(not(count))]
    fn alone(call: &Call, give: &mut dyn FnMut(&[u8])) -> u32 {
        if OPEN.load(Ordering::Relaxed) == 0 {
            return c::UNAVAILABLE;
        }
        exchange(call, give).unwrap_or_else(|| {
            OPEN.store(0, Ordering::Relaxed);
            c::UNAVAILABLE
        })
    }
}
