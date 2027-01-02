# AI documentation for safety testing

This page tells AI tools such as Cursor and Claude how to plan, write and judge leak tests, tests of illegal operations, and fuzzing. It is text only. It is not a fuzzer.

`seglc` exists in part. Tests that need services or other unsupported features cannot run yet. The container tool can be tested today.

## 1. Status and permission

No fuzzer exists in this repository. This document describes how to make one when a person asks for it.

An AI tool must not create or run a fuzzer, or start a long test, unless the person asks for it in that session.

Test only code and containers that belong to the project, on a local machine or the project's own test system. Never test other people's systems.

| Part | Can it be tested today? |
|---|---|
| Container pack, sign, attach, verify and verify-source | Yes. Use `tools/segl-container` and the published test keys. |
| Segl lexer, parser, type checker, SIR and machine code | Yes, with `tools/segl-compiler`. Machine code exists for `linux-x86_64` only. |
| Segl programs, tasks, channels and `Secret<T>` | Only for features `seglc` supports. Tasks and channels inside one program and `Secret<T>` are supported. Service calls are not. |
| Test loader and sandbox | Yes, for test programs with no permissions or with console, storage and `crypto.use` permissions on `linux-x86_64`. Use `tools/segl-loader` and `segl-test run`. |
| Simulated key holder | Yes, with `cargo test --features simulated` in `tools/segl-keyholder`. |
| Fixed cipher set, XMSS state, real key holder | No. Those parts are not built. |
| Sealed containers, release loaders and bridges | No. Those parts are not built. |

Claim that a Segl test compiled or ran only when you ran it. Do not use real keys, PINs, recovery keys or the normal GnuPG folder.

## 2. Memory leaks

Ownership frees memory when the owner ends (`M5`). That does not make leaks impossible. Remaining causes include:

- a `Vec` or `String` that only grows
- channels that fill up
- tasks that never end
- bridges that keep memory or handles

Measuring is done by the test system from outside. Do not add a language function for it. `Console.write` needs a permission and is not meant for measuring (`T24`).

### Tests for Segl programs

The `M18` files in `tests/run` cover the first five rows in short form, and `VEC-12` covers `clear`. `clear` keeps its buffer until the `Vec` is dropped. The test runtime and the interpreter count allocations and fail when any are left. `drops_run_in_reverse_order` in `tools/segl-compiler/tests/recheck.rs` records the order of drops. `values_left_in_channels_are_freed` in `tools/segl-compiler/tests/tasks.rs` covers channels. The native test runtime does not count leaks in programs with tasks, so use the interpreter for those. The other rows are plans.

| Test | Steps | Expected result |
|---|---|---|
| Create and drop | Create a value, leave its block, repeat many times | Memory use returns to the starting level, or stays below a stated limit |
| Early `return` | Enter a block, `return` before the end | Dropped values are gone. Memory returns or stays below the limit |
| Early `break` | Enter a loop body, `break` | Same as early `return` |
| Early `?` | Use `?` on `Err` or `None` | Same as early `return` |
| Drop after move | Move a value, then leave the new owner's block | The value is dropped once (`M18`). Memory returns or stays below the limit |
| Fill and clear a `Vec` | `push` many times, then `clear` | After `clear`, memory returns or stays below the limit |
| Full channel | Fill a channel, send once more and end with messages left | The refused value is dropped (`P20`). Waiting messages are released at the end |
| End a task | Start a task that finishes, and one that still waits when `main` returns | The interpreter finds no leaked memory. The native runtime keeps the stack of a finished task until the process ends |
| Bridge error | Call a bridge that returns an error | Handles and buffers from that call are released |

In the `embedded` profile, the free pool must be the same before and after each test (`M11`).

`Secret<T>` must be wiped when it is dropped (`M8`). A test can check this without printing the secret:

1. Place a known byte pattern in a `Secret<T>`.
2. Drop the value.
3. Search process memory, from outside, for that pattern.
4. The pattern must be gone. The test must not print the secret (`H6`).

`tools/segl-compiler/tests/secret.rs` and `tests/crypto.rs` do this with a running program.

### Tools for the Rust container tool

Check the official documentation before a run. Do not add these tools to the repository unless a person asks.

| Tool | What it finds | Limits | Nightly Rust? |
|---|---|---|---|
| Miri | Undefined behaviour in unsafe Rust, some leaks, and aliasing errors in the code Miri can run | Cannot run every system call. Slow. Does not replace a real run. | Yes. Miri is a nightly component. See the [Miri repository](https://github.com/rust-lang/miri). |
| LeakSanitizer | Heap leaks at process end | Finds leaks, not every memory error. Linux is the usual host. | Yes for Rust. `-Zsanitizer=leak` is unstable. See the [Rust sanitizer docs](https://doc.rust-lang.org/nightly/unstable-book/compiler-flags/sanitizer.html) and [LeakSanitizer](https://github.com/google/sanitizers/wiki/AddressSanitizerLeakSanitizer). |
| AddressSanitizer | Out-of-bounds access, use after free, double free, and leaks when leak detection is on | Needs instrumented builds. Can miss bugs in uninstrumented code. | Yes for Rust. `-Zsanitizer=address` is unstable. Same sanitizer docs. |
| Valgrind Memcheck | Invalid reads and writes, uninitialised values, illegal frees, and leaks | Slow. Best on Linux. See [Memcheck](https://valgrind.org/docs/manual/mc-manual.html). | No |

The container tool uses `#![forbid(unsafe_code)]`. These tools still help if a dependency or a later bridge uses `unsafe`.

## 3. Illegal operations

### Refused when compiling

Link to section 16. Do not repeat or renumber those tests.

| Operation | Error | Existing tests |
|---|---|---|
| Use after move | `E0301` | `M1-1` |
| Conflicting borrows | `E0302` | `M2-1` |
| Reference that outlives its value | `E0303` | `M3-1`, `VEC-4` |
| Wrong types | `E0201` | `T5-1`, `G12-1`, `G15-3`, `T26-2` |
| Missing `match` case | `E0203` | `T7-1` |
| Unused `Result` | `E0204` | `T13-1` |
| Wait inside a protected object | `E0503` | `P3-1`, `P3-2` |
| Reference in a channel | `E0201` | `P16-1` |
| Use without permission | `E0601` | `A3-1` |

### Stops the process

Test the last valid value and the first invalid value.

| Operation | Fault | Existing tests |
|---|---|---|
| Range | `F-RANGE` | `T2-2` |
| Overflow | `F-OVERFLOW` | `T4-1` |
| Division by zero | `F-DIVZERO` | `T10-1` |
| Bounds | `F-BOUNDS` | `M7-1`, `G14-2`, `G14-3` |
| Broken `pre` or `post` | `F-PRE`, `F-POST` | `C1-1`, `C1-2` |
| Failed `assert` | `F-ASSERT` | `Y1-2` |
| Fault in a task | `F-ASSERT` | `P26-2` |
| Exhausted pool | `F-POOL` | `VEC-40` |

### Operations Segl source cannot express

Segl source has no `unsafe` (`M6`). There is no null (`T1`). A local needs a value. So Segl source cannot free twice, read uninitialised memory, or follow a null reference. A test that tries to write those operations must see a compile error, not a run.

Bridges, the compiler runtime and the test loader may use `unsafe` (`R4`). Those crates still need tests for double free, uninitialised reads and null pointers.

### After a fault

Check that:

- the process has ended (`F2`)
- the report has the right fault code and source position
- the report contains no variable values (`F3`)
- the report contains no secrets (`H6`)

### Stopped by the sandbox

`tools/segl-loader/src/tests.rs` runs small hand-written helper programs inside the sandbox of `segl-test run`. Segl source cannot express these calls.

| Test | Expected result |
|---|---|
| Open a file, create a socket, create a process, start another program, use `ptrace` | The sandbox ends the process. `segl-test run` reports a sandbox violation and exits with 5 |
| Map or change memory to be writable and executable | Same |
| Write to an inherited descriptor | Same |
| Call `execveat` again on the descriptor that held the program | The call fails, because that descriptor is closed |
| Look for environment variables and arguments | There are none |
| Create a process in a program with tasks, or a thread in a program without them | The sandbox ends the process (`RUN-12`) |
| Leave out one sandbox layer | `L-SANDBOX`, exit code 3 |

A sandbox violation is not a Segl fault. Do not change system settings to make these tests run. When the computer does not allow the sandbox, report them as not run.

### Tasks

`tools/segl-compiler/tests/tasks.rs` holds the tests for tasks and channels.

- Run each test in the interpreter in all orders of `Order::ALL` with `run_in_order`. The same order gives the same result.
- Compare the interpreter with native code only where the specification gives one possible result. Otherwise check a rule that holds in every order, such as a correct total.
- Run native tests a fixed number of times with a time limit. The stored tests use five runs and 10 seconds.
- The interpreter's clock moves only when every task waits. Wait with `loop every`, a channel or `select`, and not with a busy loop on `Instant.now()`.
- Passing tests do not prove that there are no race conditions.

### Key holder and encrypted disks

`tools/segl-keyholder/tests/sim.rs` holds the tests for the simulation.

- Use only the keys in `tests/keys/keyholder`. Run GnuPG with `--homedir` in a new temporary folder.
- Run `cryptsetup` only on an image file in a temporary folder. Never name a device path, never use root, and never run `luksSuspend`.
- Check that every refusal has the same reply and carries no key data.
- After each erasing event, check that decryption fails until the key is loaded again.
- Test the loss reaction as a state machine.
- When `gpg` or `cryptsetup` is missing, report the test as not run.
- When XMSS signing exists, test that a crash between storing the number and releasing the signature never repeats a number (`K20`).

## 4. Fuzzing

Fuzzing feeds many inputs to a program and watches for a defect. The inputs include valid files, near-valid files and random bytes.

This repository has no fuzzer. Do not write, generate, install or run one unless a person asks in that session.

### Targets

| Target | Input | What must always hold | When it can start |
|---|---|---|---|
| Header | Container bytes | Refuse bad headers with `L-HEADER`. Never crash or hang. | Today |
| Signature section | Signature bytes | Refuse bad signatures with `L-SIG`. Never crash or hang. | Today |
| Manifest | Manifest bytes | Refuse bad manifests with `L-MANIFEST` or `L-PURPOSE`. Never crash or hang. | Today |
| Policy | Policy bytes | Refuse bad policy with `L-POLICY`. Never crash or hang. | Today |
| Test container verify | Whole container | Accept only a valid test container. Refuse every changed file. | Today |
| Key holder frames | Bytes inside the protected connection | Refuse or close. Never crash, hang or return key data. | Today, in the simulation |
| XMSS signature | Signature bytes | Refuse a bad signature. Never crash or hang. | After XMSS is built |
| verify-source paths | Folder tree | Refuse a symbolic link, a device or a bad `N4` path with `L-SOURCE`. Never change the folder. | Today |
| `segl.toml` | Build-file text | Refuse an unknown key or a missing required key. | Now, with `seglc` |
| Lexer | Segl source | Never crash or hang. Report `E0001` or `E0002` for bad input. | Now, with `seglc` |
| Parser | Segl source | Never crash or hang. Report a syntax error. | Now, with `seglc` |
| Type checker | Parsed source | Never crash or hang. Report the listed error code. | Now, with `seglc` |
| SIR and machine code | Checked Segl | Segl source has no `unsafe` (`M6`). The same input gives the same SIR and the same machine code (`V6`). | Now, with `seglc` |
| Service messages | CBOR bytes | Refuse a bad message. Do not fault the process for a decode error (`P13`). | After services are supported |
| Sealed container header | Sealed bytes | Refuse a bad header with `L-SEAL`. Never crash or hang. | After sealing is built |
| CPU compared with GPU output | Same compiler input | CPU and GPU give identical files and errors (`GA2`). | After GPU compiling exists |

Each container parser may use at most 16 MiB of memory in fuzz tests (`P4` in `docs/decisions.md`, section 16.4).

### What counts as a defect

- a crash
- a hang
- a Rust panic
- more memory than the limit in the specification
- an accepted container that should be refused
- a different result for the same input
- a secret in the output

A fault in a Segl program is a controlled stop, not memory corruption. It is still a defect if untrusted input can trigger it, because an attacker could stop the program that way.

### Starting inputs

- small valid files
- each test file from section 16
- files with one change

Never use real keys, private data or containers from other people. Use only the published test keys.

### Why a signature check blocks most random inputs

`verify` checks the signature before it trusts the manifest. Almost every random file fails `L-SIG` or `L-HEADER`. That is correct. It does not test the later parsers well.

A target can call the header, CBOR or OpenPGP parser directly. That does not weaken `segl verify`. The real command still checks the signature. The direct parser target is a separate test program. It must not become a verify option.

### How to handle a finding

1. Make the input smaller.
2. Confirm the defect again.
3. Add the input as a normal regression test.
4. Fix the cause.
5. Report a security defect privately (`Z5`).

Never hide the input. Never catch the error just to silence it. Never change an expected result to make a test pass.

### Limits the person must choose before a run

- time
- memory
- processor use
- disk space

### Suitable tools for Rust

Do not add these tools to the project unless a person asks.

| Tool | Role | Requirements | Documentation |
|---|---|---|---|
| cargo-fuzz | Invokes libFuzzer for a Rust target | Nightly Rust, a C++ compiler, and a supported host such as x86-64 Linux | [cargo-fuzz](https://rust-fuzz.github.io/book/cargo-fuzz.html), [setup](https://rust-fuzz.github.io/book/cargo-fuzz/setup.html) |

## 5. Ready-made prompts

### Plan leak tests

```text
Read SPECIFICATION.md, AGENTS.md and docs/ai-testing.md.
Plan leak tests for the container tool or for Segl programs.
Do not add a language function for measuring memory.
Do not create or run a fuzzer, and do not start a long test, unless I ask in this session.
Test only this project's code, on this machine.
Say which tests can run today and which need features `seglc` lacks.
```

### Write tests for illegal operations

```text
Read SPECIFICATION.md section 16 and docs/ai-testing.md.
Write tests for illegal operations. Use the existing error and fault codes.
Do not renumber tests. Do not change an expected result to make a test pass.
Do not create or run a fuzzer, and do not start a long test, unless I ask in this session.
Test only this project's code, on this machine.
If `seglc` lacks the feature, write the plan and say that the tests were not run.
```

### Design a fuzz target without running it

```text
Read SPECIFICATION.md section 16.4 and docs/ai-testing.md.
Design one fuzz target. Name the input, what must always hold, and the starting files.
Do not write, generate, install or run a fuzzer unless I ask in this session.
Do not add a verify option that skips the signature check.
Do not create or run a fuzzer, and do not start a long test, unless I ask in this session.
Test only this project's code, on this machine.
```

### Investigate a crash

```text
Read AGENTS.md, SPECIFICATION.md and docs/ai-testing.md.
Investigate this crash in this project's code only.
Make the input smaller, confirm it again, and propose a regression test.
Do not hide the input. Do not catch the error just to silence it.
Report a security defect privately, as Z5 describes.
Do not create or run a fuzzer, and do not start a long test, unless I ask in this session.
Do not use real keys or the normal GnuPG folder.
```

## 6. Reporting

The AI tool must state:

- what ran
- for how long
- with which limits
- with which versions
- what was found
- what was not tested

"No defects found" must never be written as "no defects exist".
