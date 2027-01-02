# Compiler test results

Results for `seglc` and specification 0.16.0 (draft), recorded on 2 January 2027. An AI tool ran these tests.

## Versions

| Part | Version |
|---|---|
| `seglc` | 0.16.0 |
| `rustc` and `cargo` | 1.101.0, pinned in `rust-toolchain.toml` |
| Machine-code generator | Cranelift 0.139.1 |
| Linker for Segl programs | GNU ld 2.42, found as `ld` in `PATH` |
| Target | `linux-x86_64` |

Every crate and its licence is listed in `docs/decisions.md`.

## How to run

```sh
cd tools/segl-compiler
cargo test --locked
cargo test --locked --features test-signing --test libraries --test crypto
```

The tests need `ld` and Clippy. Clippy checks that every `unsafe` block in `tools/segl-rt` and `tools/segl-loader` has a `// SAFETY:` comment (`R4`).

## Summary

| Tests | Count | Passed |
|---|---|---|
| `tests/compile-pass` files | 131 | 131 |
| `tests/compile-fail` files | 586 | 586 |
| `tests/run` files, 167 of them expecting a fault | 300 | 300 |
| `tests/projects` folders, with 78 `.segl` files | 34 | 34 |
| `tools/segl-compiler/tests/check.rs` | 6 | 6 |
| `tools/segl-compiler/tests/contract.rs` | 3 | 3 |
| `tools/segl-compiler/tests/io.rs` | 17 | 17 |
| `tools/segl-compiler/tests/loader.rs` | 9 | 9 |
| `tools/segl-compiler/tests/native.rs` | 16 | 16 |
| `tools/segl-compiler/tests/own.rs` | 3 | 3 |
| `tools/segl-compiler/tests/pack.rs` | 14 | 14 |
| `tools/segl-compiler/tests/parse.rs` | 17 | 17 |
| `tools/segl-compiler/tests/recheck.rs` | 9 | 9 |
| `tools/segl-compiler/tests/run.rs` | 8 | 8 |
| `tools/segl-compiler/tests/secret.rs` | 14 | 14 |
| `tools/segl-compiler/tests/suite.rs` | 19 | 19 |
| `tools/segl-compiler/tests/tasks.rs` | 11 | 11 |
| `tools/segl-compiler/tests/crypto.rs` | 13 | 13 |
| `tools/segl-compiler/tests/libraries.rs` | 28 | 28 |

All 187 Rust tests passed. None was ignored. One test each in `io.rs`, `secret.rs` and `crypto.rs` only serves as a child process for the others.

- Every test in `tests/run`, `tests/projects` and `examples` ran in the interpreter and as a native program. Both gave the same result, including the fault code and position.
- The native test runtime and the interpreter count allocations. Each test that ended normally had freed all of them, except native programs with tasks (see Other limits). A test with its `drop` removed is caught.
- `seglc build` works with a `PATH` that holds only `ld`, so `rustc` and `cargo` are absent.
- The same input gives the same SIR and the same program file twice.
- Input nested deeper than 256 levels is refused for blocks, expressions, patterns and types.

## Examples

| Example | Expected | Actual |
|---|---|---|
| `examples/first_program` | 2 passed | 2 passed |
| `examples/locked_notes` | 2 passed | 2 passed |
| `examples/notes` | 2 passed | 2 passed |
| `examples/step_counter` | 3 passed | 3 passed |
| `examples/text_tools` | 2 passed | 2 passed |
| `examples/two_tasks` | 2 passed | 2 passed |
| `examples/porting/c/sum_list` | 1 passed | 1 passed |
| `examples/porting/cmake/clamp` | 1 passed | 1 passed |
| `examples/porting/cpp/level_box` | 2 passed | 2 passed |
| `examples/porting/csharp/ticket` | 2 passed | 2 passed |
| `examples/porting/cuda/vector_add` | 1 passed | 1 passed |
| `examples/porting/java/counter` | 1 passed | 1 passed |
| `examples/porting/lua/score` | 1 passed | 1 passed |
| `examples/porting/objective-c/meter` | 2 passed | 2 passed |
| `examples/porting/objective-cpp/mixer` | 2 passed | 2 passed |
| `examples/porting/opencv/grey_image` | 1 passed | 1 passed |
| `examples/porting/python/clamp` | 1 passed | 1 passed |

No example needs an unsupported feature. `examples/notes` needs the test build of `seglc` and the signed `Text_Tools` library, so `tests/libraries.rs` runs it. `examples/locked_notes` needs the test build, so `tests/crypto.rs` runs it. `examples/first_program`, `examples/locked_notes`, `examples/notes` and `examples/two_tasks` are programs. The others are libraries, so `seglc build` does not build them. The compiler tests link their `test` blocks as native code.

## Programs in test containers

`tools/segl-compiler/tests/pack.rs` covers section 16.8. It calls the container tool as a library. `PB-10` uses the release rules inside that library. These tests, `tests/loader.rs` and `tests/io.rs` use format 2 and reuse stored signatures from `tests/containers/`. Signing live through `segl-test sign` is tested in `tools/segl-container/tests/gpg.rs`.

| ID | Case | Expected | Actual |
|---|---|---|---|
| PB-1 | Build, pack, sign with a test key, verify | Accepted | Accepted |
| PB-2 | One byte of the program changed after signing | `L-HASH` | `L-HASH` |
| PB-3 | Program changed after the build, before packing | Packing refused, `E1102`, exit code 2 | Packing refused, `E1102`, exit code 2 |
| PB-4 | Source changed after the build, before packing | Packing refused, `E1102`, exit code 2 | Packing refused, `E1102`, exit code 2 |
| PB-5 | Build record for another target | Packing refused, `E1102`, exit code 2 | Packing refused, `E1102`, exit code 2 |
| PB-6 | Container without a build for this computer | `L-TARGET` | `L-TARGET` |
| PB-7 | `verify-source` with the right source | Accepted | Accepted |
| PB-8 | `verify-source` with changed source | `L-SOURCE` | `L-SOURCE` |
| PB-9 | The same source built and packed twice | Identical files | Identical files |
| PB-10 | The container in the release program | `L-SIG` | `L-SIG` |

## Starting test programs

`tools/segl-compiler/tests/loader.rs` and `tools/segl-loader/src/tests.rs` cover section 16.9. Run the second set with `cargo test --locked` in `tools/segl-loader`. Its 39 tests, including those for the broker, passed on Linux 7.0, where unprivileged user namespaces, Landlock and seccomp are available. `RUN-4` is also checked for every refusal in `tools/segl-container/tests/container.rs` and `signing.rs`. `RUN-10` is also in `tools/segl-container/tests/release.rs`.

| ID | Case | Expected | Actual |
|---|---|---|---|
| RUN-1 | `examples/first_program` | Exit code 0, rollback protection reported unavailable | Exit code 0, rollback protection reported unavailable |
| RUN-2 | `main` returns `Err` | Exit code 1 | Exit code 1 |
| RUN-3 | `main` faults | Exit code 1 and the fault report | Exit code 1 and the fault report |
| RUN-4 | Any container that `verify` refuses | Same code, nothing started | Same code, nothing started |
| RUN-5 | Container with a permission that `J38` does not accept, hardening turned off or a bridge, or a service or library | Exit code 2, nothing started | Exit code 2, nothing started |
| RUN-6 | Program opens a file, creates a socket or process, starts another program, uses `ptrace`, maps writable and executable memory, or writes to an inherited descriptor | Ended by the sandbox, exit code 5 | Ended by the sandbox, exit code 5 |
| RUN-7 | Program looks at its environment and arguments | None | None |
| RUN-8 | One sandbox layer missing | `L-SANDBOX`, exit code 3 | `L-SANDBOX`, exit code 3 |
| RUN-9 | Container file changed after it was read | The verified program runs | The verified program runs |
| RUN-10 | `segl run` in the release program | Exit code 2 | Exit code 2 |
| RUN-11 | Program with tasks and `loop every` | Exit code 0 | Exit code 0 |
| RUN-12 | Program with the task note creates a process, or a program without the note creates a thread | Ended by the sandbox | Ended by the sandbox |
| RUN-13 | Tasks exchange messages through a channel and `select` | Exit code 0 | Exit code 0 |
| RUN-14 | `examples/two_tasks` with the stored test policy | Exit code 0 | Exit code 0 |
| RUN-15 | Exact allowlist of each runtime of `J53` | Only the listed calls and arguments | Only the listed calls and arguments |
| RUN-16 | Program of the basic or broker runtime creates a thread | Ended by the sandbox | Ended by the sandbox |
| RUN-17 | Program without permissions writes control characters, or faults | Cleaned text with `| `. The fault report is shown | Cleaned text with `| `. The fault report is shown |

On a computer that does not allow the sandbox, these tests check only the refusal and print `NOT RUN`. The refusal on such a computer was not observed here. `RUN-8` imitates a missing layer in test code.

## Broker, console and storage

`tools/segl-loader/src/broker_tests.rs` covers section 16.10.

| ID | Case | Expected | Actual |
|---|---|---|---|
| BR-1 | Each operation without its permission, sent by a hand-made program | `Denied` | `Denied` |
| BR-2 | `..`, absolute path, empty part, zero byte, part over 255 bytes | `Invalid_Name` | `Invalid_Name` |
| BR-3 | Symbolic link, device, pipe or socket | `Not_A_File` | `Not_A_File` |
| BR-4 | A file is exchanged with a symbolic link while it is read | Content outside the area is never returned | Content outside the area is never returned |
| BR-5 | Full disk | `No_Space`, old file unchanged | `No_Space`, old file unchanged |
| BR-6 | File over the limit, text that is not UTF-8 | `Too_Large`, `Invalid_Text` | `Too_Large`, `Invalid_Text` |
| BR-7 | Terminal escape sequences | Replaced, each line starts with `| ` | Replaced, each line starts with ` |
| BR-8 | Damaged or too large request | Program ended, exit code 5 | Program ended, exit code 5 |
| BR-9 | Broker stops during a request | End of input or an error on the connection | End of input or an error on the connection |
| BR-10 | Missing area, unlisted area | `L-SANDBOX`, nothing started | `L-SANDBOX`, nothing started |
| BR-11 | Program without permissions uses descriptor 4 | Ended by the sandbox | Ended by the sandbox |
| BR-12 | One layer of the broker sandbox missing | `L-SANDBOX` | `L-SANDBOX` |
| BR-13 | `storage.write` only, then a read | `Denied` | `Denied` |
| BR-14 | Limits of `J45` passed | `Limit` | `Limit` |
| BR-15 | Replace a file with mode `07755` | Mode `0755`. A new file gets `0600` | Mode `0755`. A new file gets `0600` |
| BR-16 | Refused requests | Counted. Beyond the limit `Limit` | Counted. Beyond the limit `Limit` |
| BR-17 | Operation 6 on a terminal | No echo while reading. Settings restored afterwards | No echo while reading. Settings restored afterwards |
| BR-18 | Operation 6 with a timeout, a stopped program or a stopped broker | Settings restored | Settings restored |
| BR-19 | `ioctl` other than `TCGETS` and `TCSETS` in the broker | Ended by the sandbox | Ended by the sandbox |
| BR-20 | A built program calls `Console.read_secret` on a pseudo terminal: normal input, timeout, a crashed program, a stopped broker | Settings restored. The text was never shown | Settings restored. The text was never shown |

`BR-5` used a 64 KiB `tmpfs` in a private user and mount namespace in place of a full disk. A quota was not tested. `BR-20` is in `tools/segl-compiler/tests/secret.rs`. The crash is imitated with `SIGKILL`, because the kernel drops most other signals sent to the first process of a namespace.

`tools/segl-compiler/tests/io.rs` covers `A12`, `T40` to `T49`, `J19`, `J53` and `J54` with programs built by `seglc`:

- Each call without its permission is `E0601`. A permission left out of the signed manifest gives `Denied` (`T43-2`).
- Bad names, a symbolic link, a file over the limit, invalid UTF-8 and an escape sequence behave as in the broker tests.
- Four tasks use the broker at the same time (`T46-1`).
- Without a broker, and when a stand-in broker stops or answers wrongly, calls give `Unavailable`.
- The same tests pass in the interpreter and as native code (`T48-1`).

## Secrets

`tools/segl-compiler/tests/secret.rs` covers `M8`, `M16`, `M20`, `M21`, `M35` to `M40`, `F5` and `T50`.

- Misuse is refused by the checker, and faulty SIR by `sircheck.rs`, `own.rs` and `recheck.rs`.
- The same tests pass in the interpreter and as native code. The interpreter counts the secrets it overwrites, also after a fault.
- A stand-in broker gives a pattern to a running native program and searches its writable memory. One copy is found while the secret is held and none after it was dropped. The same search finds a plain line in freed memory. Moved numbers and a growing `Vec` of secrets leave no further copies.
- `F5-1`: the last system call of a built program is replaced so that it waits. After a fault no copy of the secret is found in heap or stacks.
- `M37-3` measured 400 comparisons of 60000 bytes, ten runs each. Least, median and most time in microseconds: 12032, 12420 and 15827 with a difference in the first byte, 12031, 12488 and 13417 with a difference in the last. This short measurement on one computer is not proof of constant time.
- Fault messages, compiler errors, the build record and test output do not hold the value.

`seglc` keeps the overwriting in the program by calling the runtime, which is compiled separately. Cranelift cannot remove that call. The runtime overwrites with the assembly instruction `rep stosb`, which the Rust compiler must keep.

## Signed libraries

`tools/segl-compiler/tests/libraries.rs` covers section 16.11, `A4-1`, `D4-1` and `D-1`. It needs `--features test-signing`. `LIB-17` is in `tests/suite.rs` and runs only without that feature.

| ID | Case | Expected | Actual |
|---|---|---|---|
| LIB-1 | One byte of a library changed | `E0701` | `E0701` |
| LIB-2 | Library signed by another allowed key, by an unknown key, or with purpose `release` | `E0701` | `E0701` |
| LIB-3 | Library file replaced after `seglc` read it | The verified bytes are compiled | The verified bytes are compiled |
| LIB-4 | Older version, wrong hash, missing, extra or damaged line in `segl.lock` | `E0701` | `E0701` |
| LIB-5 | `seglc lock` with another signer or a lower version | Refused without the extra option | Refused without the extra option |
| LIB-6 | Library calls `Console` without its own permission, directly or through a second library | `E0601` | `E0601` |
| LIB-7 | Permission of an indirect library missing | `E0603` naming the library | `E0603` naming the library |
| LIB-8 | Use of a private item or the content of a `private` type | `E0101` | `E0101` |
| LIB-9 | Declaration or variable named like a used library | `E0102` | `E0102` |
| LIB-10 | Too many libraries, too deep a chain, two versions of one library | `E1003`, `E1003`, `E0701` | `E1003`, `E1003`, `E0701` |
| LIB-11 | Revoked library key at build time and at start | `E0701`, `L-POLICY` | `E0701`, `L-POLICY` |
| LIB-12 | Values moved, borrowed and dropped across the border | Same result in the interpreter and native code, no leaks | Same result in the interpreter and native code, no leaks |
| LIB-13 | Contracts, ranges, invariants and generics across the border | Same result in the interpreter and native code | Same result in the interpreter and native code |
| LIB-14 | Build record and manifest list every library. `verify` shows them | Lists agree. A changed record is `E1102` | Lists agree. A changed record is `E1102` |
| LIB-15 | Library with a bridge or hardening turned off | `E0701` | `E0701` |
| LIB-16 | SIR that crosses the border wrongly | Refused by both ownership checks | Refused by both ownership checks |
| LIB-17 | `use` in a normal build of `seglc` | Refused with a message about release signatures | Refused with a message about release signatures |
| LIB-18 | Library file changed while `seglc` reads it | `E0701` when the bytes read are mixed | `E0701` when the bytes read are mixed |
| LIB-19 | Listed library signed by a key outside the policy | Accepted with a warning. A revoked key is still `L-POLICY` | Accepted with a warning. A revoked key is still `L-POLICY` |
| LIB-20 | `seglc lock` adds a library for the first time | Version and key identifier are shown once | Version and key identifier are shown once |
| LIB-21 | `verify` report on dependencies | States what was and was not checked | States what was and was not checked |

`LIB-3` replaces the file after `seglc` has read it and before it verifies the bytes. `LIB-18` changes the file in the middle of the read through a hook in the test code. `LIB-2` uses a container with purpose `release` that carries a test signature, because release signatures do not exist.

The same file packs `examples/text_tools`, signs it with `test-b`, builds `examples/notes` with the stored `segl.lock` and test policy, and starts the result.

## Rebuild check

`tools/segl-compiler/tests/libraries.rs` covers section 16.12.

| ID | Case | Expected | Actual |
|---|---|---|---|
| RB-1 | Same source and libraries | `identical`, exit code 0 | `identical`, exit code 0 |
| RB-2 | One character of the source changed | `different`, exit code 6, naming source and program | `different`, exit code 6, naming source and program |
| RB-3 | Another library given | `different`, naming the library | `different`, naming the library |
| RB-4 | One asset changed | `different`, naming the asset | `different`, naming the asset |
| RB-5 | Program replaced before signing | `different`, naming the program | `different`, naming the program |
| RB-6 | Another `seglc` version recorded | `can't be compared`, exit code 7, or `identical` when the program is identical | `can't be compared`, exit code 7, or `identical` when the program is identical |
| RB-7 | Another `ld` recorded or used | `can't be compared`, or `identical` when the program is identical | `can't be compared`, or `identical` when the program is identical |
| RB-8 | Source folder changed during the build | `can't be compared` | `can't be compared` |
| RB-9 | Two folders with other user, time and language settings | Same program, record and result | Same program, record and result |
| RB-10 | Permission added to the manifest, or a refused container | `different`, `can't be compared` | `different`, `can't be compared` |
| RB-11 | Only some of the `N18` keys, or the keys in a library | `L-MANIFEST` | `L-MANIFEST` |

`RB-6` changes the recorded version. `RB-7` also uses a shell script that wraps the real `ld`. `RB-8` changes a file through a hook in the test code. `RB-9` varies environment variables and file times. It does not use another real user or change the system clock. The check was not run on a second computer.

## Crypto module

`tools/segl-crypto-helper/tests/broker.rs`, the unit tests in `tools/segl-crypto-helper/src/crypto.rs`, `tools/segl-compiler/tests/crypto.rs` and `tools/segl-loader/src/broker_tests.rs` cover section 16.13. The format needs review by a cryptographer.

| ID | Case | Expected | Actual |
|---|---|---|---|
| CR-1 | RFC 8439 section 2.8.2 and RFC 9106 section 5.3 | Same output | Same output |
| CR-2 | HKDF-SHA3-512 and Argon2id compared with a second library | Same output | Same output |
| CR-3 | Every bit changed, every shorter length, wrong key, password or context, swapped data | `Refused` | `Refused` |
| CR-4 | The same text sealed twice | Different output | Different output |
| CR-5 | Weak or very large Argon2id parameters | `Refused` | `Refused` |
| CR-6 | A call without `crypto.use`, mixed key types, a key made or compared by hand | `E0601`, `E0201` | `E0601`, `E0201` |
| CR-7 | Damaged requests from a hand-made program | Program ended, exit code 5 | Program ended, exit code 5 |
| CR-8 | Broker stopped during a request, or too slow | `Unavailable` | `Unavailable` |
| CR-9 | Search for secrets in messages, memory and files | Not found | Not found |
| CR-10 | Stand-in in the interpreter and as native code | Same results | Same results |
| CR-11 | Stand-in output given to the broker, and a built program searched for the stand-in | `Refused`, not found | `Refused`, not found |
| CR-12 | Random source fails | `Failed` | `Failed` |
| CR-13 | Bytes written and read through `Storage` | Same bytes, same limits as text | Same bytes, same limits as text |
| CR-14 | A changed check value, or the check value of another key, with ciphertext made to fit | `Refused` | `Refused` |
| CR-15 | Data in the earlier format `SEGLCRY1`, or that mark on current data | `Refused` | `Refused` |

- `CR-1` runs in `segl-crypto-vectors`, which is built from the broker's code and accepts a chosen nonce (`J80`). Only a full `cargo test` builds it, so `cargo test --test broker` alone needs `cargo build --example segl-crypto-vectors` first. Botan's C interface has no secret or associated data input for Argon2, so the RFC 9106 vector calls Botan's C++ code directly.
- `CR-2`: RFC 5869 has no vectors for HKDF with SHA3-512 and no other official vector was found. The result is compared with the RustCrypto `hkdf` crate. Agreement between two libraries is weaker evidence than an official vector. Argon2id through the broker's own path is compared with the `argon2` crate, and the RustCrypto crates open data sealed by the broker.
- `CR-8` uses a stand-in broker that closes the connection, a real broker that is paused and then killed while a request waits, and a one-second limit in `segl-crypto-vectors`. The full limit was measured once with an unfinished request to the real broker, which ended after 20.0 seconds. That test is marked `#[ignore]` and runs with `cargo test --test broker -- --ignored`.
- `CR-9` searches messages, files and the memory of the program. For core dumps it checks that the limit is set. The memory of the broker was not searched.
- `CR-12` and the limits on requests and Argon2id calls are unit tests.
- `tests/secret.rs` checks that a normal build of `seglc` does not know `Crypto`. Clippy checks the `unsafe` blocks of the `Crypto` runtimes and the broker.

## Supported

Integers up to 128 bits, `f32`, `f64`, `Duration`, `Instant`, `bool`, `()`, range and `new` types, records, enums, tuples, arrays, slices, `Option`, `Result`, `?`, `str`, `String`, `Vec`, functions, methods (also with `self` by value), traits, generic functions, records, enums and `impl` blocks with trait bounds, constants, `if`, `match`, loops, ownership and borrowing, `pre`, `post`, `old`, `result`, `invariant`, protected objects, tasks and channels in programs, `loop every`, `select`, `Console` and `Storage` with their permissions in programs, `String.from`, `push` and `byte` for text, `Secret<T>` and `Console.read_secret`, signed libraries, `Crypto` and bytes in `Storage` in a test build of `seglc`, `test` blocks and `main`.

## Not supported yet

These give `not supported yet` with a position and exit code 1.

- Service calls
- Protected objects, tasks and channels in a specification file, a library or a service
- Bridges, dependencies in a normal build of `seglc` or in a service, permissions other than console and storage (and `crypto.use` in a test build), and any permission in a service
- A `private` type of a used library that is not a record or enum
- Encrypted disks and `disk.control` (`DK20`)
- The `embedded` profile
- Fixed-point types and record layout
- Generic traits, methods with their own type parameters, `impl` for one fixed copy of a generic type and `impl Copy` for a generic type
- Generics on private, `new`, range and fixed-point types, and invariants written on a generic record
- Conversion between 128-bit integers and floats
- Named arguments, tuple patterns in `for`
- Default trait methods and contracts on trait methods
- Recursive types, and `new` types whose base is not an integer
- `\x` escapes above `7f`
- Constants other than integers, floats, `Duration`, `bool` and `str`, floating-point arithmetic in constants, operators in constants other than `+ - * / %`, arithmetic on range and `new` types in constants, and constants in patterns
- Function bodies and tests in a specification file
- Invariant checks for a type the checker cannot walk
- Targets `xous-rv32`, `linux-arm64` and `linux-rv64`
- `seglc pack`, `seglc build --accel gpu` and `seglc build --target`

## Other limits

- `C6` (`E0404`) is checked only with `seglc check --previous`. It compares `pre` and `post` only.
- Built programs are unsigned and not sandboxed when started directly. Only `segl-test` packs them. A build record is not signed (`J20`). The only sandbox is the one `segl-test run` applies to test programs without bridges, with no permissions or only console, storage and `crypto.use` permissions. It has had no independent review and stores no version counter. There is no release loader or supervisor, so `on_fault` in `segl.toml` is read and has no effect.
- `seglc` has no `--json` and does not run files in a project's `tests/` folder.
- `seglc test` uses the interpreter. There, and in native test runs, `Console` and `Storage` use an imitation in memory without folders (`T48`).
- `Console` handles only text. `Storage` handles bytes only in a test build. A program started directly gets `Unavailable`. Only programs with tasks, channels or a clock get the runtime with the note for tasks (`J53`).
- `seglc build` refuses a function with a stack frame over 16 MiB, more than 200000 instructions or more than 8 MiB of machine code, and a program with more than 256 MiB of machine code (`V101`). The tests reach only the frame and instruction limits.
- Built programs are position-independent and have no segment that is both writable and executable. They have no stack canaries and no CET. The runtime does not make the relocated table read-only.
- A second, separate check in `src/recheck.rs` runs after the ownership checker and stops with an internal error. The ownership checker also checks unreachable code. The interpreter counts allocations.
- The ownership checker has only been tested with the stored tests. It has had no independent review. `docs/ownership-review.md` lists where each rule is enforced and the known weaknesses.
- `seglc` refuses more than 1000 copies of generics, copies nested more than 32 deep and a copied type with more than 10000 parts (`V128`).
- `tools/segl-compiler/tests/tasks.rs` runs each stored test and example with tasks, channels or a clock in six fixed orders in the interpreter and five times as machine code, with a limit of 10 seconds per run. This does not prove that there are no race conditions.
- In native programs with tasks, memory held by stopped tasks is left to the operating system and leaks are not counted. The interpreter counts them.
- `priority` is checked and otherwise ignored. The interpreter's clock moves only when every task waits, so a busy loop on `Instant.now()` never ends there. The interpreter does not apply the `stack` size.
- `seglc` accepts at most 64 tasks, 1 GiB of task stacks, a channel capacity of 65536 and 16 MiB for all channels. In native code all channels share one lock.

- A secret can only be moved, held and compared for equality. The time of a comparison shows whether the lengths are equal and, when they are, how long the content is (`M37`). The timing was not measured.
- Overwriting secrets has limits (`M41`). Copies can remain in processor registers, on the stack, in the kernel, in swap space and in memory after a sudden power loss. The interpreter overwrites only as far as safe Rust allows. `emit-sir` and the program file hold literals from the source. The overwriting at the end of the process (`F5`) was run but its result was not inspected.
- `Console.read_secret` was tested in the broker and in built programs with a stand-in broker. No test sends it from a built program through the real broker.
- Signed libraries work only in a test build of `seglc` with test containers. `C6` cannot be checked together with libraries. Traits and protected objects do not cross the border (`D20`).
- `verify` cannot prove that a program was built from the libraries it lists (`J60`). `J62` describes a repeated build. No tool does this in one step.

## Not run

Section 16.3 tests that are not stored:

- `X1-1`, `X3-1`: kept inside `tools/segl-compiler/tests/parse.rs`, so that no file in the repository holds a byte order mark or a bidirectional control character.
- `T43-2`: kept inside `tools/segl-compiler/tests/io.rs`, which also covers the other calls of `T43-1`.
- `M38-2`, `M40-1`: kept inside `tools/segl-compiler/tests/secret.rs`.
- `M9-1`: needs the embedded profile. `T23-1`: needs record layout.
- `P13-1`, `P14-1`, `P15-1`, `P34-2`: need services.
- `A4-1`, `D4-1`, `D-1`, `LIB-1` to `LIB-16`: kept inside `tools/segl-compiler/tests/libraries.rs`. `LIB-17` is in `tests/suite.rs`.
- `A2-1`, `A3-1`: need other permissions or bridges.

Also not run: fuzzing, long leak tests, Miri and sanitizers, and builds on other machines or with other linkers.

## Compile-pass tests

| Test | Expected | Actual |
|---|---|---|
| C1-41 | compile-pass | compile-pass |
| C3-2 | compile-pass | compile-pass |
| G15-1 | compile-pass | compile-pass |
| G15-2 | compile-pass | compile-pass |
| M1-32 | compile-pass | compile-pass |
| M1-33 | compile-pass | compile-pass |
| M1-34 | compile-pass | compile-pass |
| M1-35 | compile-pass | compile-pass |
| M1-36 | compile-pass | compile-pass |
| M1-37 | compile-pass | compile-pass |
| M1-38 | compile-pass | compile-pass |
| M1-39 | compile-pass | compile-pass |
| M1-40 | compile-pass | compile-pass |
| M1-41 | compile-pass | compile-pass |
| M1-44 | compile-pass | compile-pass |
| M1-47 | compile-pass | compile-pass |
| M1-48 | compile-pass | compile-pass |
| M1-49 | compile-pass | compile-pass |
| M1-50 | compile-pass | compile-pass |
| M1-51 | compile-pass | compile-pass |
| M2-15 | compile-pass | compile-pass |
| M2-16 | compile-pass | compile-pass |
| M2-17 | compile-pass | compile-pass |
| M2-38 | compile-pass | compile-pass |
| M2-39 | compile-pass | compile-pass |
| M4-10 | compile-pass | compile-pass |
| M4-98 | compile-pass | compile-pass |
| M5-10 | compile-pass | compile-pass |
| M5-11 | compile-pass | compile-pass |
| M5-12 | compile-pass | compile-pass |
| M5-13 | compile-pass | compile-pass |
| M5-14 | compile-pass | compile-pass |
| M5-15 | compile-pass | compile-pass |
| M5-16 | compile-pass | compile-pass |
| M12-1 | compile-pass | compile-pass |
| M12-40 | compile-pass | compile-pass |
| M12-41 | compile-pass | compile-pass |
| M22-1 | compile-pass | compile-pass |
| M22-10 | compile-pass | compile-pass |
| M22-11 | compile-pass | compile-pass |
| M22-12 | compile-pass | compile-pass |
| M22-13 | compile-pass | compile-pass |
| M23-16 | compile-pass | compile-pass |
| M23-17 | compile-pass | compile-pass |
| M23-18 | compile-pass | compile-pass |
| M23-19 | compile-pass | compile-pass |
| M23-20 | compile-pass | compile-pass |
| M23-21 | compile-pass | compile-pass |
| M23-22 | compile-pass | compile-pass |
| M24-1 | compile-pass | compile-pass |
| M24-10 | compile-pass | compile-pass |
| M24-11 | compile-pass | compile-pass |
| M24-12 | compile-pass | compile-pass |
| M24-13 | compile-pass | compile-pass |
| M24-14 | compile-pass | compile-pass |
| M24-15 | compile-pass | compile-pass |
| M24-16 | compile-pass | compile-pass |
| M24-17 | compile-pass | compile-pass |
| M24-18 | compile-pass | compile-pass |
| M24-19 | compile-pass | compile-pass |
| M24-90 | compile-pass | compile-pass |
| M24-91 | compile-pass | compile-pass |
| M25-28 | compile-pass | compile-pass |
| M25-29 | compile-pass | compile-pass |
| M25-30 | compile-pass | compile-pass |
| M25-31 | compile-pass | compile-pass |
| M25-32 | compile-pass | compile-pass |
| M25-33 | compile-pass | compile-pass |
| M26-19 | compile-pass | compile-pass |
| M26-20 | compile-pass | compile-pass |
| M28-2 | compile-pass | compile-pass |
| M28-27 | compile-pass | compile-pass |
| M28-28 | compile-pass | compile-pass |
| M28-29 | compile-pass | compile-pass |
| M28-30 | compile-pass | compile-pass |
| M28-31 | compile-pass | compile-pass |
| M28-32 | compile-pass | compile-pass |
| M28-33 | compile-pass | compile-pass |
| M28-34 | compile-pass | compile-pass |
| M29-27 | compile-pass | compile-pass |
| M29-28 | compile-pass | compile-pass |
| M29-29 | compile-pass | compile-pass |
| M29-30 | compile-pass | compile-pass |
| M29-31 | compile-pass | compile-pass |
| M29-32 | compile-pass | compile-pass |
| M29-33 | compile-pass | compile-pass |
| M29-34 | compile-pass | compile-pass |
| M29-35 | compile-pass | compile-pass |
| M29-36 | compile-pass | compile-pass |
| M29-37 | compile-pass | compile-pass |
| M29-38 | compile-pass | compile-pass |
| M30-22 | compile-pass | compile-pass |
| M30-105 | compile-pass | compile-pass |
| M31-1 | compile-pass | compile-pass |
| M31-12 | compile-pass | compile-pass |
| M31-13 | compile-pass | compile-pass |
| M31-14 | compile-pass | compile-pass |
| M31-15 | compile-pass | compile-pass |
| M31-16 | compile-pass | compile-pass |
| M31-17 | compile-pass | compile-pass |
| M31-18 | compile-pass | compile-pass |
| M31-19 | compile-pass | compile-pass |
| M31-20 | compile-pass | compile-pass |
| M31-21 | compile-pass | compile-pass |
| M31-22 | compile-pass | compile-pass |
| M31-43 | compile-pass | compile-pass |
| M31-44 | compile-pass | compile-pass |
| M31-45 | compile-pass | compile-pass |
| M31-46 | compile-pass | compile-pass |
| M31-47 | compile-pass | compile-pass |
| M32-29 | compile-pass | compile-pass |
| M32-30 | compile-pass | compile-pass |
| M32-45 | compile-pass | compile-pass |
| M34-15 | compile-pass | compile-pass |
| P3-10 | compile-pass | compile-pass |
| P4-2 | compile-pass | compile-pass |
| P9-1 | compile-pass | compile-pass |
| P16-2 | compile-pass | compile-pass |
| P28-5 | compile-pass | compile-pass |
| T7-20 | compile-pass | compile-pass |
| T12-35 | compile-pass | compile-pass |
| T13-11 | compile-pass | compile-pass |
| T16-16 | compile-pass | compile-pass |
| T16-16 | compile-pass | compile-pass |
| T21-1 | compile-pass | compile-pass |
| T21-2 | compile-pass | compile-pass |
| T22-2 | compile-pass | compile-pass |
| T26-1 | compile-pass | compile-pass |
| T34-10 | compile-pass | compile-pass |
| T35-10 | compile-pass | compile-pass |
| Y2-1 | compile-pass | compile-pass |

## Compile-fail tests

| Test | Expected | Actual |
|---|---|---|
| C1-34 | E0201 at 8:17 | E0201 at 8:17 |
| C1-35 | E0101 at 8:17 | E0101 at 8:17 |
| C1-42 | E0201 at 7:11 | E0201 at 7:11 |
| C3-1 | E0401 at 11:11 | E0401 at 11:11 |
| C3-10 | E0401 at 17:11 | E0401 at 17:11 |
| C3-11 | E0401 at 11:11 | E0401 at 11:11 |
| C3-12 | E0401 at 7:13 | E0401 at 7:13 |
| C3-13 | E0401 at 7:12 | E0401 at 7:12 |
| C4-1 | E0403 at 7:12 | E0403 at 7:12 |
| C4-10 | E0101 at 7:11 | E0101 at 7:11 |
| C4-11 | E0101 at 7:14 | E0101 at 7:14 |
| C4-12 | E0403 at 7:12 | E0403 at 7:12 |
| C5-1 | E0402 at 7:13 | E0402 at 7:13 |
| C5-1 | E0402 at 8:13 | E0402 at 8:13 |
| C5-10 | E0402 at 6:4 | E0402 at 6:4 |
| C5-10 | E0402 at 8:13 | E0402 at 8:13 |
| C5-11 | E0402 at 7:13 | E0402 at 7:13 |
| C5-11 | E0402 at 7:4 | E0402 at 7:4 |
| E0102-1 | E0102 at 8:4 | E0102 at 8:4 |
| G1-1 | E0001 at 7:22 | E0001 at 7:22 |
| G2-1 | E0206 at 7:22 | E0206 at 7:22 |
| G4-40 | E0302 at 37:19 | E0302 at 37:19 |
| G6-10 | E0102 at 6:4 | E0102 at 6:4 |
| G6-11 | E0102 at 6:4 | E0102 at 6:4 |
| G6-12 | E0102 at 7:21 | E0102 at 7:21 |
| G8-14 | E0201 at 7:18 | E0201 at 7:18 |
| G8-15 | E0201 at 7:16 | E0201 at 7:16 |
| G11-91 | E0302 at 7:7 | E0302 at 7:7 |
| G11-92 | E0201 at 7:7 | E0201 at 7:7 |
| G11-93 | E0302 at 10:7 | E0302 at 10:7 |
| G12-1 | E0201 at 7:21 | E0201 at 7:21 |
| G12-11 | E0201 at 11:19 | E0201 at 11:19 |
| G15-3 | E0201 at 7:21 | E0201 at 7:21 |
| G15-13 | E0201 at 7:16 | E0201 at 7:16 |
| G16-10 | E0201 at 7:16 | E0201 at 7:16 |
| LIM-3 | E1003 at 6:17 | E1003 at 6:17 |
| M1-1 | E0301 at 9:16 | E0301 at 9:16 |
| M1-10 | E0301 at 20:12 | E0301 at 20:12 |
| M1-11 | E0301 at 20:12 | E0301 at 20:12 |
| M1-12 | E0301 at 16:20 | E0301 at 16:20 |
| M1-13 | E0301 at 20:12 | E0301 at 20:12 |
| M1-14 | E0301 at 21:29 | E0301 at 21:29 |
| M1-15 | E0301 at 17:16 | E0301 at 17:16 |
| M1-16 | E0301 at 39:16 | E0301 at 39:16 |
| M1-17 | E0301 at 17:16 | E0301 at 17:16 |
| M1-18 | E0301 at 17:16 | E0301 at 17:16 |
| M1-19 | E0301 at 17:16 | E0301 at 17:16 |
| M1-20 | E0301 at 9:16 | E0301 at 9:16 |
| M1-21 | E0301 at 9:16 | E0301 at 9:16 |
| M1-22 | E0301 at 9:16 | E0301 at 9:16 |
| M1-23 | E0301 at 9:16 | E0301 at 9:16 |
| M1-24 | E0301 at 15:12 | E0301 at 15:12 |
| M1-25 | E0301 at 10:16 | E0301 at 10:16 |
| M1-26 | E0301 at 18:16 | E0301 at 18:16 |
| M1-27 | E0301 at 17:18 | E0301 at 17:18 |
| M1-28 | E0301 at 21:12 | E0301 at 21:12 |
| M1-29 | E0301 at 21:12 | E0301 at 21:12 |
| M1-30 | E0301 at 15:14 | E0301 at 15:14 |
| M1-31 | E0301 at 12:16 | E0301 at 12:16 |
| M1-42 | E0301 at 18:16 | E0301 at 18:16 |
| M1-43 | E0301 at 15:30 | E0301 at 15:30 |
| M1-45 | E0201 at 14:4 | E0201 at 14:4 |
| M1-46 | E0201 at 10:4 | E0201 at 10:4 |
| M1-52 | E0301 at 23:12 | E0301 at 23:12 |
| M1-53 | E0301 at 20:15 | E0301 at 20:15 |
| M1-54 | E0301 at 20:12 | E0301 at 20:12 |
| M1-55 | E0301 at 20:7 | E0301 at 20:7 |
| M2-1 | E0302 at 9:16 | E0302 at 9:16 |
| M2-10 | E0302 at 20:16 | E0302 at 20:16 |
| M2-11 | E0302 at 20:16 | E0302 at 20:16 |
| M2-12 | E0302 at 19:20 | E0302 at 19:20 |
| M2-13 | E0302 at 21:15 | E0302 at 21:15 |
| M2-14 | E0302 at 20:21 | E0302 at 20:21 |
| M2-18 | E0302 at 16:16 | E0302 at 16:16 |
| M2-19 | E0302 at 16:7 | E0302 at 16:7 |
| M2-20 | E0302 at 16:7 | E0302 at 16:7 |
| M2-21 | E0302 at 9:16 | E0302 at 9:16 |
| M2-22 | E0302 at 11:7 | E0302 at 11:7 |
| M2-23 | E0302 at 15:12 | E0302 at 15:12 |
| M2-24 | E0302 at 16:16 | E0302 at 16:16 |
| M2-25 | E0302 at 38:7 | E0302 at 38:7 |
| M2-26 | E0302 at 33:7 | E0302 at 33:7 |
| M2-27 | E0302 at 11:7 | E0302 at 11:7 |
| M2-28 | E0302 at 8:10 | E0302 at 8:10 |
| M2-29 | E0302 at 17:10 | E0302 at 17:10 |
| M2-30 | E0302 at 9:7 | E0302 at 9:7 |
| M2-31 | E0302 at 9:7 | E0302 at 9:7 |
| M2-32 | E0302 at 8:7 | E0302 at 8:7 |
| M2-33 | E0302 at 12:7 | E0302 at 12:7 |
| M2-34 | E0302 at 10:16 | E0302 at 10:16 |
| M2-35 | E0302 at 9:7 | E0302 at 9:7 |
| M2-36 | E0302 at 17:10 | E0302 at 17:10 |
| M2-37 | E0302 at 11:14 | E0302 at 11:14 |
| M3-1 | E0303 at 8:14 | E0303 at 8:14 |
| M3-10 | E0303 at 16:14 | E0303 at 16:14 |
| M3-11 | E0303 at 17:14 | E0303 at 17:14 |
| M3-12 | E0303 at 20:19 | E0303 at 20:19 |
| M3-13 | E0303 at 38:14 | E0303 at 38:14 |
| M3-14 | E0303 at 20:14 | E0303 at 20:14 |
| M3-15 | E0303 at 16:14 | E0303 at 16:14 |
| M3-16 | E0303 at 18:17 | E0303 at 18:17 |
| M3-17 | E0303 at 21:33 | E0303 at 21:33 |
| M3-18 | E0303 at 21:17 | E0303 at 21:17 |
| M3-19 | E0201 at 16:18 | E0201 at 16:18 |
| M3-20 | E0303 at 16:19 | E0303 at 16:19 |
| M3-21 | E0303 at 20:18 | E0303 at 20:18 |
| M3-22 | E0303 at 16:17 | E0303 at 16:17 |
| M3-23 | E0303 at 16:18 | E0303 at 16:18 |
| M3-24 | E0303 at 16:17 | E0303 at 16:17 |
| M3-25 | E0303 at 16:19 | E0303 at 16:19 |
| M3-26 | E0303 at 16:14 | E0303 at 16:14 |
| M3-27 | E0303 at 21:14 | E0303 at 21:14 |
| M3-28 | E0303 at 11:14 | E0303 at 11:14 |
| M3-29 | E0303 at 8:14 | E0303 at 8:14 |
| M3-30 | E0303 at 8:14 | E0303 at 8:14 |
| M3-31 | E0303 at 34:14 | E0303 at 34:14 |
| M3-32 | E0303 at 21:19 | E0303 at 21:19 |
| M3-33 | E0303 at 22:17 | E0303 at 22:17 |
| M3-34 | E0303 at 22:15 | E0303 at 22:15 |
| M3-35 | E0303 at 27:20 | E0303 at 27:20 |
| M3-36 | E0303 at 23:20 | E0303 at 23:20 |
| M3-37 | E0303 at 20:23 | E0303 at 20:23 |
| M3-38 | E0303 at 19:20 | E0303 at 19:20 |
| M3-39 | E0303 at 23:15 | E0303 at 23:15 |
| M3-40 | E0303 at 21:31 | E0303 at 21:31 |
| M3-41 | E0303 at 22:18 | E0303 at 22:18 |
| M3-42 | E0303 at 11:15 | E0303 at 11:15 |
| M3-43 | E0303 at 10:15 | E0303 at 10:15 |
| M3-44 | E0303 at 36:15 | E0303 at 36:15 |
| M3-45 | E0303 at 22:21 | E0303 at 22:21 |
| M3-46 | E0303 at 40:16 | E0303 at 40:16 |
| M3-47 | E0303 at 19:26 | E0303 at 19:26 |
| M4-91 | E0303 at 7:14 | E0303 at 7:14 |
| M4-92 | E0303 at 7:14 | E0303 at 7:14 |
| M4-93 | E0303 at 7:14 | E0303 at 7:14 |
| M4-94 | E0303 at 8:14 | E0303 at 8:14 |
| M4-95 | E0303 at 7:14 | E0303 at 7:14 |
| M4-96 | E0302 at 10:7 | E0302 at 10:7 |
| M4-97 | E0302 at 9:7 | E0302 at 9:7 |
| M4-99 | E0303 at 11:17 | E0303 at 11:17 |
| M8-2 | E0304 at 8:27 | E0304 at 8:27 |
| M14-1 | E0201 at 10:4 | E0201 at 10:4 |
| M15-11 | E0201 at 13:18 | E0201 at 13:18 |
| M15-12 | E0201 at 7:18 | E0201 at 7:18 |
| M15-13 | E0201 at 11:18 | E0201 at 11:18 |
| M16-1 | E0301 at 11:12 | E0301 at 11:12 |
| M17-10 | E0303 at 7:14 | E0303 at 7:14 |
| M17-11 | E0303 at 7:14 | E0303 at 7:14 |
| M17-12 | E0303 at 7:14 | E0303 at 7:14 |
| M17-13 | E0303 at 7:14 | E0303 at 7:14 |
| M17-14 | E0303 at 7:14 | E0303 at 7:14 |
| M17-15 | E0303 at 17:17 | E0303 at 17:17 |
| M17-16 | E0303 at 6:4 | E0303 at 6:4 |
| M20-1 | E0304 at 7:27 | E0304 at 7:27 |
| M21-1 | E0101 at 6:9 | E0101 at 6:9 |
| M22-14 | E0302 at 34:7 | E0302 at 34:7 |
| M22-15 | E0302 at 26:11 | E0302 at 26:11 |
| M22-16 | E0302 at 26:11 | E0302 at 26:11 |
| M23-1 | E0301 at 11:16 | E0301 at 11:16 |
| M23-10 | E0301 at 20:15 | E0301 at 20:15 |
| M23-11 | E0301 at 20:15 | E0301 at 20:15 |
| M23-12 | E0301 at 20:15 | E0301 at 20:15 |
| M23-13 | E0301 at 21:18 | E0301 at 21:18 |
| M23-14 | E0301 at 21:18 | E0301 at 21:18 |
| M23-15 | E0301 at 21:15 | E0301 at 21:15 |
| M24-20 | E0302 at 22:10 | E0302 at 22:10 |
| M24-21 | E0302 at 21:10 | E0302 at 21:10 |
| M24-22 | E0302 at 20:7 | E0302 at 20:7 |
| M24-23 | E0302 at 20:7 | E0302 at 20:7 |
| M24-24 | E0302 at 20:7 | E0302 at 20:7 |
| M24-25 | E0302 at 21:7 | E0302 at 21:7 |
| M24-26 | E0302 at 24:7 | E0302 at 24:7 |
| M24-27 | E0302 at 22:10 | E0302 at 22:10 |
| M24-28 | E0302 at 18:7 | E0302 at 18:7 |
| M24-29 | E0302 at 11:13 | E0302 at 11:13 |
| M24-92 | E0302 at 9:16 | E0302 at 9:16 |
| M25-1 | E0302 at 9:16 | E0302 at 9:16 |
| M25-10 | E0302 at 20:16 | E0302 at 20:16 |
| M25-11 | E0302 at 20:7 | E0302 at 20:7 |
| M25-12 | E0302 at 20:7 | E0302 at 20:7 |
| M25-13 | E0302 at 23:12 | E0302 at 23:12 |
| M25-14 | E0302 at 20:16 | E0302 at 20:16 |
| M25-15 | E0302 at 20:16 | E0302 at 20:16 |
| M25-16 | E0302 at 42:16 | E0302 at 42:16 |
| M25-17 | E0302 at 42:7 | E0302 at 42:7 |
| M25-18 | E0302 at 12:7 | E0302 at 12:7 |
| M25-19 | E0302 at 12:16 | E0302 at 12:16 |
| M25-20 | E0302 at 12:7 | E0302 at 12:7 |
| M25-21 | E0302 at 16:7 | E0302 at 16:7 |
| M25-22 | E0302 at 34:7 | E0302 at 34:7 |
| M25-23 | E0302 at 16:12 | E0302 at 16:12 |
| M25-24 | E0302 at 13:7 | E0302 at 13:7 |
| M25-25 | E0302 at 14:15 | E0302 at 14:15 |
| M25-26 | E0302 at 18:7 | E0302 at 18:7 |
| M25-27 | E0302 at 17:7 | E0302 at 17:7 |
| M26-1 | E0302 at 9:7 | E0302 at 9:7 |
| M26-10 | E0302 at 20:7 | E0302 at 20:7 |
| M26-11 | E0302 at 20:7 | E0302 at 20:7 |
| M26-12 | E0302 at 20:7 | E0302 at 20:7 |
| M26-13 | E0302 at 23:12 | E0302 at 23:12 |
| M26-14 | E0302 at 24:12 | E0302 at 24:12 |
| M26-15 | E0302 at 42:7 | E0302 at 42:7 |
| M26-16 | E0302 at 15:7 | E0302 at 15:7 |
| M26-17 | E0302 at 37:7 | E0302 at 37:7 |
| M26-18 | E0302 at 9:7 | E0302 at 9:7 |
| M27-1 | E0301 at 13:16 | E0301 at 13:16 |
| M27-10 | E0301 at 24:12 | E0301 at 24:12 |
| M27-11 | E0301 at 29:12 | E0301 at 29:12 |
| M27-12 | E0301 at 27:12 | E0301 at 27:12 |
| M27-13 | E0301 at 23:12 | E0301 at 23:12 |
| M27-14 | E0301 at 23:12 | E0301 at 23:12 |
| M27-15 | E0301 at 24:12 | E0301 at 24:12 |
| M28-1 | E0301 at 12:16 | E0301 at 12:16 |
| M28-10 | E0301 at 19:13 | E0301 at 19:13 |
| M28-11 | E0301 at 14:12 | E0301 at 14:12 |
| M28-12 | E0301 at 14:12 | E0301 at 14:12 |
| M28-13 | E0301 at 19:13 | E0301 at 19:13 |
| M28-14 | E0301 at 19:14 | E0301 at 19:14 |
| M28-15 | E0301 at 19:13 | E0301 at 19:13 |
| M28-16 | E0301 at 11:16 | E0301 at 11:16 |
| M28-17 | E0301 at 20:15 | E0301 at 20:15 |
| M28-18 | E0301 at 15:15 | E0301 at 15:15 |
| M28-19 | E0301 at 19:13 | E0301 at 19:13 |
| M28-20 | E0301 at 16:14 | E0301 at 16:14 |
| M28-21 | E0301 at 11:17 | E0301 at 11:17 |
| M28-22 | E0301 at 15:13 | E0301 at 15:13 |
| M28-23 | E0302 at 25:7 | E0302 at 25:7 |
| M28-24 | E0302 at 25:16 | E0302 at 25:16 |
| M28-25 | E0302 at 22:7 | E0302 at 22:7 |
| M28-26 | E0302 at 20:16 | E0302 at 20:16 |
| M29-1 | E0302 at 9:7 | E0302 at 9:7 |
| M29-10 | E0302 at 9:16 | E0302 at 9:16 |
| M29-11 | E0302 at 9:16 | E0302 at 9:16 |
| M29-12 | E0302 at 8:7 | E0302 at 8:7 |
| M29-13 | E0302 at 9:7 | E0302 at 9:7 |
| M29-14 | E0302 at 10:7 | E0302 at 10:7 |
| M29-15 | E0302 at 8:7 | E0302 at 8:7 |
| M29-16 | E0302 at 9:10 | E0302 at 9:10 |
| M29-17 | E0302 at 9:10 | E0302 at 9:10 |
| M29-18 | E0302 at 17:19 | E0302 at 17:19 |
| M29-19 | E0302 at 8:10 | E0302 at 8:10 |
| M29-20 | E0302 at 9:10 | E0302 at 9:10 |
| M29-21 | E0302 at 10:10 | E0302 at 10:10 |
| M29-22 | E0302 at 12:7 | E0302 at 12:7 |
| M29-23 | E0302 at 9:16 | E0302 at 9:16 |
| M29-24 | E0302 at 35:7 | E0302 at 35:7 |
| M29-25 | E0302 at 36:13 | E0302 at 36:13 |
| M29-26 | E0302 at 9:7 | E0302 at 9:7 |
| M30-1 | E0201 at 7:10 | E0201 at 7:10 |
| M30-10 | E0201 at 7:10 | E0201 at 7:10 |
| M30-11 | E0201 at 7:10 | E0201 at 7:10 |
| M30-12 | E0201 at 7:10 | E0201 at 7:10 |
| M30-13 | E0201 at 7:10 | E0201 at 7:10 |
| M30-14 | E0201 at 7:10 | E0201 at 7:10 |
| M30-15 | E0201 at 7:10 | E0201 at 7:10 |
| M30-16 | E0201 at 7:12 | E0201 at 7:12 |
| M30-17 | E0201 at 7:12 | E0201 at 7:12 |
| M30-18 | E0201 at 6:12 | E0201 at 6:12 |
| M30-19 | E0201 at 6:12 | E0201 at 6:12 |
| M30-20 | E0201 at 9:7 | E0201 at 9:7 |
| M30-21 | E0201 at 9:7 | E0201 at 9:7 |
| M30-90 | E0201 at 6:13 | E0201 at 6:13 |
| M30-91 | E0201 at 6:13 | E0201 at 6:13 |
| M30-92 | E0201 at 8:17 | E0201 at 8:17 |
| M30-93 | E0201 at 8:17 | E0201 at 8:17 |
| M30-94 | E0201 at 6:13 | E0201 at 6:13 |
| M30-95 | E0201 at 6:13 | E0201 at 6:13 |
| M30-96 | E0201 at 6:13 | E0201 at 6:13 |
| M30-97 | E0201 at 7:10 | E0201 at 7:10 |
| M30-98 | E0201 at 7:12 | E0201 at 7:12 |
| M30-99 | E0201 at 6:12 | E0201 at 6:12 |
| M30-100 | E0201 at 8:7 | E0201 at 8:7 |
| M30-101 | E0201 at 7:10 | E0201 at 7:10 |
| M30-102 | E0201 at 6:14 | E0201 at 6:14 |
| M30-103 | E0201 at 6:12 | E0201 at 6:12 |
| M30-104 | E0201 at 8:16 | E0201 at 8:16 |
| M31-10 | E0303 at 17:17 | E0303 at 17:17 |
| M31-11 | E0303 at 17:22 | E0303 at 17:22 |
| M31-23 | E0302 at 21:7 | E0302 at 21:7 |
| M31-24 | E0302 at 21:7 | E0302 at 21:7 |
| M31-25 | E0302 at 21:7 | E0302 at 21:7 |
| M31-26 | E0302 at 21:7 | E0302 at 21:7 |
| M31-27 | E0302 at 21:7 | E0302 at 21:7 |
| M31-28 | E0302 at 17:7 | E0302 at 17:7 |
| M31-29 | E0302 at 17:7 | E0302 at 17:7 |
| M31-30 | E0302 at 17:7 | E0302 at 17:7 |
| M31-31 | E0302 at 21:7 | E0302 at 21:7 |
| M31-32 | E0302 at 39:7 | E0302 at 39:7 |
| M31-33 | E0302 at 39:7 | E0302 at 39:7 |
| M31-34 | E0302 at 17:7 | E0302 at 17:7 |
| M31-35 | E0302 at 24:16 | E0302 at 24:16 |
| M31-36 | E0302 at 42:7 | E0302 at 42:7 |
| M31-37 | E0302 at 17:7 | E0302 at 17:7 |
| M31-38 | E0302 at 25:13 | E0302 at 25:13 |
| M31-39 | E0302 at 25:13 | E0302 at 25:13 |
| M31-40 | E0302 at 24:7 | E0302 at 24:7 |
| M31-41 | E0302 at 25:7 | E0302 at 25:7 |
| M31-42 | E0302 at 21:7 | E0302 at 21:7 |
| M32-1 | E0302 at 9:16 | E0302 at 9:16 |
| M32-10 | E0201 at 6:12 | E0201 at 6:12 |
| M32-11 | E0201 at 6:12 | E0201 at 6:12 |
| M32-12 | E0201 at 9:16 | E0201 at 9:16 |
| M32-13 | E0201 at 8:18 | E0201 at 8:18 |
| M32-20 | E0302 at 13:29 | E0302 at 13:29 |
| M32-21 | E0302 at 19:12 | E0302 at 19:12 |
| M32-22 | E0302 at 21:15 | E0302 at 21:15 |
| M32-23 | E0303 at 7:14 | E0303 at 7:14 |
| M32-24 | E0303 at 8:14 | E0303 at 8:14 |
| M32-25 | E0302 at 13:7 | E0302 at 13:7 |
| M32-26 | E0201 at 14:13 | E0201 at 14:13 |
| M32-27 | E0302 at 21:7 | E0302 at 21:7 |
| M32-28 | E0303 at 9:17 | E0303 at 9:17 |
| M32-40 | E0302 at 38:13 | E0302 at 38:13 |
| M32-41 | E0302 at 39:13 | E0302 at 39:13 |
| M32-42 | E0302 at 40:13 | E0302 at 40:13 |
| M32-43 | E0302 at 41:13 | E0302 at 41:13 |
| M32-44 | E0302 at 48:9 | E0302 at 48:9 |
| M34-4 | E0301 at 38:16 | E0301 at 38:16 |
| M34-5 | E0301 at 36:16 | E0301 at 36:16 |
| M34-6 | E0301 at 39:16 | E0301 at 39:16 |
| M34-7 | E0302 at 38:16 | E0302 at 38:16 |
| M34-8 | E0301 at 36:11 | E0301 at 36:11 |
| M34-9 | E0303 at 11:17 | E0303 at 11:17 |
| M34-10 | E0303 at 11:17 | E0303 at 11:17 |
| M34-11 | E0301 at 11:17 | E0301 at 11:17 |
| M34-12 | E0302 at 11:10 | E0302 at 11:10 |
| M34-13 | E0402 at 13:7 | E0402 at 13:7 |
| M34-14 | E0301 at 11:19 | E0301 at 11:19 |
| M35-1 | E0201 at 6:12 | E0201 at 6:12 |
| M35-2 | E0101 at 8:16 | E0101 at 8:16 |
| M36-1 | E0304 at 7:29 | E0304 at 7:29 |
| M37-2 | E0201 at 7:18 | E0201 at 7:18 |
| M39-1 | E0305 at 7:28 | E0305 at 7:28 |
| P3-1 | E0503 at 9:19 | E0503 at 9:19 |
| P3-2 | E0503 at 17:10 | E0503 at 17:10 |
| P3-3 | E0401 at 19:11 | E0401 at 19:11 |
| P3-4 | E0503 at 17:19 | E0503 at 17:19 |
| P3-5 | E0503 at 17:10 | E0503 at 17:10 |
| P3-6 | E0503 at 17:10 | E0503 at 17:10 |
| P3-7 | E0503 at 18:4 | E0503 at 18:4 |
| P3-8 | E0401 at 16:11 | E0401 at 16:11 |
| P3-9 | E0401 at 20:17 | E0401 at 20:17 |
| P4-1 | E0201 at 9:28 | E0201 at 9:28 |
| P7-1 | E0504 at 6:4 | E0504 at 6:4 |
| P10-1 | E0504 at 6:4 | E0504 at 6:4 |
| P11-1 | E0201 at 9:15 | E0201 at 9:15 |
| P12-1 | E0201 at 8:26 | E0201 at 8:26 |
| P16-1 | E0201 at 6:15 | E0201 at 6:15 |
| P16-4 | E0201 at 6:15 | E0201 at 6:15 |
| P18-4 | E0101 at 7:29 | E0101 at 7:29 |
| P20-2 | E0301 at 10:23 | E0301 at 10:23 |
| P20-3 | E0204 at 8:8 | E0204 at 8:8 |
| P21-1 | E0201 at 10:17 | E0201 at 10:17 |
| P21-2 | E0201 at 10:30 | E0201 at 10:30 |
| P21-3 | E0202 at 8:17 | E0202 at 8:17 |
| P23-1 | E0303 at 8:7 | E0303 at 8:7 |
| P23-2 | E0303 at 8:7 | E0303 at 8:7 |
| P23-3 | E0201 at 7:7 | E0201 at 7:7 |
| P23-4 | E0201 at 7:7 | E0201 at 7:7 |
| P23-5 | E0201 at 16:16 | E0201 at 16:16 |
| P23-6 | E0201 at 15:12 | E0201 at 15:12 |
| P23-7 | E0101 at 16:7 | E0101 at 16:7 |
| P23-8 | E0302 at 18:10 | E0302 at 18:10 |
| P23-9 | E0102 at 15:4 | E0102 at 15:4 |
| P23-10 | E0301 at 13:11 | E0301 at 13:11 |
| P25-4 | E0503 at 9:10 | E0503 at 9:10 |
| P25-5 | E0401 at 8:11 | E0401 at 8:11 |
| P26-4 | E0102 at 8:4 | E0102 at 8:4 |
| P26-5 | E0301 at 11:11 | E0301 at 11:11 |
| P26-6 | E0201 at 7:14 | E0201 at 7:14 |
| P27-1 | E0202 at 6:4 | E0202 at 6:4 |
| P27-2 | E1006 at 6:4 | E1006 at 6:4 |
| P28-2 | E0201 at 7:18 | E0201 at 7:18 |
| P28-3 | E0202 at 7:18 | E0202 at 7:18 |
| P28-4 | E0503 at 8:10 | E0503 at 8:10 |
| P30-2 | E0202 at 6:28 | E0202 at 6:28 |
| P30-3 | E1003 at 6:28 | E1003 at 6:28 |
| P30-4 | E0201 at 8:16 | E0201 at 8:16 |
| P30-5 | E0201 at 7:12 | E0201 at 7:12 |
| P31-2 | E0201 at 9:15 | E0201 at 9:15 |
| P31-3 | E0203 at 9:20 | E0203 at 9:20 |
| P31-4 | E0201 at 10:17 | E0201 at 10:17 |
| T2-1 | E0202 at 9:26 | E0202 at 9:26 |
| T2-22 | E0202 at 9:19 | E0202 at 9:19 |
| T2-23 | E0202 at 11:19 | E0202 at 11:19 |
| T2-24 | E0202 at 12:9 | E0202 at 12:9 |
| T2-25 | E0202 at 9:14 | E0202 at 9:14 |
| T2-26 | E0202 at 10:12 | E0202 at 10:12 |
| T2-27 | E0202 at 13:23 | E0202 at 13:23 |
| T2-28 | E0202 at 9:28 | E0202 at 9:28 |
| T2-29 | E0202 at 8:18 | E0202 at 8:18 |
| T2-30 | E0201 at 6:4 | E0201 at 6:4 |
| T5-1 | E0201 at 10:18 | E0201 at 10:18 |
| T5-12 | E0201 at 9:18 | E0201 at 9:18 |
| T6-11 | E0201 at 7:16 | E0201 at 7:16 |
| T6-12 | E0201 at 7:21 | E0201 at 7:21 |
| T6-13 | E0201 at 9:21 | E0201 at 9:21 |
| T6-14 | E0201 at 11:19 | E0201 at 11:19 |
| T6-15 | E0201 at 7:16 | E0201 at 7:16 |
| T7-1 | E0203 at 12:7 | E0203 at 12:7 |
| T7-12 | E0203 at 13:7 | E0203 at 13:7 |
| T7-13 | E0203 at 13:7 | E0203 at 13:7 |
| T7-14 | E0203 at 13:7 | E0203 at 13:7 |
| T7-15 | E0203 at 7:7 | E0203 at 7:7 |
| T7-16 | E0203 at 7:7 | E0203 at 7:7 |
| T7-17 | E0203 at 7:7 | E0203 at 7:7 |
| T7-18 | E0203 at 7:7 | E0203 at 7:7 |
| T7-19 | E0203 at 7:7 | E0203 at 7:7 |
| T7-21 | E0201 at 13:7 | E0201 at 13:7 |
| T7-22 | E0201 at 7:7 | E0201 at 7:7 |
| T7-23 | E0203 at 7:22 | E0203 at 7:22 |
| T7-24 | E0201 at 7:24 | E0201 at 7:24 |
| T8-1 | E0207 at 6:20 | E0207 at 6:20 |
| T8-10 | E0207 at 6:20 | E0207 at 6:20 |
| T9-1 | E0205 at 8:7 | E0205 at 8:7 |
| T9-10 | E0205 at 6:4 | E0205 at 6:4 |
| T11-1 | E0402 at 7:4 | E0402 at 7:4 |
| T11-1 | E0402 at 7:4 | E0402 at 7:4 |
| T12-10 | E0201 at 7:16 | E0201 at 7:16 |
| T12-11 | E0201 at 7:16 | E0201 at 7:16 |
| T12-12 | E0201 at 7:16 | E0201 at 7:16 |
| T12-13 | E0201 at 7:16 | E0201 at 7:16 |
| T12-14 | E0201 at 6:4 | E0201 at 6:4 |
| T12-15 | E0201 at 7:14 | E0201 at 7:14 |
| T12-16 | E0201 at 7:7 | E0201 at 7:7 |
| T12-17 | E0201 at 7:10 | E0201 at 7:10 |
| T12-18 | E0201 at 7:33 | E0201 at 7:33 |
| T12-19 | E0201 at 7:20 | E0201 at 7:20 |
| T12-20 | E0201 at 7:26 | E0201 at 7:26 |
| T12-21 | E0201 at 7:16 | E0201 at 7:16 |
| T12-22 | E0201 at 7:22 | E0201 at 7:22 |
| T12-23 | E0201 at 7:21 | E0201 at 7:21 |
| T12-24 | E0201 at 7:18 | E0201 at 7:18 |
| T12-25 | E0101 at 7:17 | E0101 at 7:17 |
| T12-26 | E0201 at 7:17 | E0201 at 7:17 |
| T12-27 | E0201 at 10:7 | E0201 at 10:7 |
| T12-28 | E0201 at 12:16 | E0201 at 12:16 |
| T12-29 | E0101 at 11:29 | E0101 at 11:29 |
| T12-30 | E0102 at 11:29 | E0102 at 11:29 |
| T12-31 | E0201 at 6:4 | E0201 at 6:4 |
| T12-32 | E0201 at 6:4 | E0201 at 6:4 |
| T12-33 | E0201 at 7:16 | E0201 at 7:16 |
| T12-34 | E0201 at 6:12 | E0201 at 6:12 |
| T13-1 | E0204 at 11:7 | E0204 at 11:7 |
| T13-10 | E0204 at 12:10 | E0204 at 12:10 |
| T15-90 | E0201 at 6:12 | E0201 at 6:12 |
| T15-91 | E0201 at 6:23 | E0201 at 6:23 |
| T15-92 | E0201 at 6:19 | E0201 at 6:19 |
| T16-1 | E0402 at 7:4 | E0402 at 7:4 |
| T16-1 | E0402 at 7:4 | E0402 at 7:4 |
| T16-10 | E0402 at 6:4 | E0402 at 6:4 |
| T16-10 | E0402 at 7:4 | E0402 at 7:4 |
| T16-11 | E0402 at 6:4 | E0402 at 6:4 |
| T16-11 | E0402 at 7:4 | E0402 at 7:4 |
| T16-12 | E0402 at 6:4 | E0402 at 6:4 |
| T16-12 | E0402 at 7:4 | E0402 at 7:4 |
| T16-13 | E0402 at 6:4 | E0402 at 6:4 |
| T16-13 | E0402 at 7:4 | E0402 at 7:4 |
| T16-14 | E0402 at 6:4 | E0402 at 6:4 |
| T16-14 | E0402 at 7:4 | E0402 at 7:4 |
| T16-15 | E0402 at 7:4 | E0402 at 7:4 |
| T16-15 | E0402 at 7:4 | E0402 at 7:4 |
| T16-17 | E0402 at 12:7 | E0402 at 12:7 |
| T16-17 | E0402 at 12:7 | E0402 at 12:7 |
| T16-18 | E0102 at 7:4 | E0102 at 7:4 |
| T16-19 | E0102 at 6:4 | E0102 at 6:4 |
| T16-20 | E0102 at 6:4 | E0102 at 6:4 |
| T16-21 | E0102 at 8:7 | E0102 at 8:7 |
| T16-22 | E0102 at 6:4 | E0102 at 6:4 |
| T16-23 | E0102 at 6:4 | E0102 at 6:4 |
| T16-24 | E0102 at 8:16 | E0102 at 8:16 |
| T16-25 | E0402 at 6:4 | E0402 at 6:4 |
| T16-26 | E0402 at 14:4 | E0402 at 14:4 |
| T16-27 | E0402 at 15:7 | E0402 at 15:7 |
| T16-28 | E0201 at 6:4 | E0201 at 6:4 |
| T21-3 | E0202 at 9:25 | E0202 at 9:25 |
| T21-11 | E0202 at 7:20 | E0202 at 7:20 |
| T21-12 | E0202 at 7:20 | E0202 at 7:20 |
| T21-13 | E0202 at 7:20 | E0202 at 7:20 |
| T21-14 | E0202 at 7:20 | E0202 at 7:20 |
| T21-15 | E0202 at 7:21 | E0202 at 7:21 |
| T21-16 | E0202 at 7:21 | E0202 at 7:21 |
| T21-17 | E0202 at 7:21 | E0202 at 7:21 |
| T21-18 | E0202 at 7:21 | E0202 at 7:21 |
| T21-19 | E0202 at 7:21 | E0202 at 7:21 |
| T21-20 | E0202 at 7:21 | E0202 at 7:21 |
| T21-21 | E0202 at 7:21 | E0202 at 7:21 |
| T21-22 | E0202 at 7:21 | E0202 at 7:21 |
| T21-23 | E0202 at 7:21 | E0202 at 7:21 |
| T21-24 | E0202 at 7:21 | E0202 at 7:21 |
| T21-25 | E0202 at 7:21 | E0202 at 7:21 |
| T21-26 | E0202 at 7:21 | E0202 at 7:21 |
| T21-27 | E0202 at 7:23 | E0202 at 7:23 |
| T21-28 | E0202 at 7:23 | E0202 at 7:23 |
| T22-1 | E0208 at 4:1 | E0208 at 4:1 |
| T24-1 | E0101 at 7:7 | E0101 at 7:7 |
| T25-1 | E0101 at 6:12 | E0101 at 6:12 |
| T26-2 | E0201 at 10:18 | E0201 at 10:18 |
| T26-40 | E0201 at 8:18 | E0201 at 8:18 |
| T27-1 | E0101 at 6:12 | E0101 at 6:12 |
| T28-4 | E0201 at 7:18 | E0201 at 7:18 |
| T28-5 | E0201 at 7:21 | E0201 at 7:21 |
| T28-6 | E0201 at 7:21 | E0201 at 7:21 |
| T28-7 | E0202 at 7:21 | E0202 at 7:21 |
| T28-8 | E0201 at 7:18 | E0201 at 7:18 |
| T28-9 | E0201 at 7:7 | E0201 at 7:7 |
| T28-10 | E0201 at 7:16 | E0201 at 7:16 |
| T28-11 | E0302 at 9:7 | E0302 at 9:7 |
| T28-12 | E0202 at 6:20 | E0202 at 6:20 |
| T31-2 | E0201 at 7:16 | E0201 at 7:16 |
| T31-3 | E0201 at 7:16 | E0201 at 7:16 |
| T31-4 | E0201 at 7:16 | E0201 at 7:16 |
| T31-5 | E0201 at 7:16 | E0201 at 7:16 |
| T32-14 | E0202 at 7:22 | E0202 at 7:22 |
| T32-15 | E0202 at 7:22 | E0202 at 7:22 |
| T32-16 | E0202 at 7:22 | E0202 at 7:22 |
| T32-17 | E0202 at 7:22 | E0202 at 7:22 |
| T32-18 | E0201 at 7:16 | E0201 at 7:16 |
| T32-19 | E0201 at 7:18 | E0201 at 7:18 |
| T32-20 | E0201 at 7:16 | E0201 at 7:16 |
| T32-21 | E0302 at 9:7 | E0302 at 9:7 |
| T32-22 | E0202 at 6:25 | E0202 at 6:25 |
| T33-4 | E0202 at 7:16 | E0202 at 7:16 |
| T33-5 | E0201 at 7:18 | E0201 at 7:18 |
| T33-6 | E0201 at 7:18 | E0201 at 7:18 |
| T33-7 | E0201 at 7:20 | E0201 at 7:20 |
| T33-8 | E0201 at 7:16 | E0201 at 7:16 |
| T33-9 | E0201 at 7:21 | E0201 at 7:21 |
| T33-10 | E0201 at 7:26 | E0201 at 7:26 |
| T33-11 | E0201 at 7:16 | E0201 at 7:16 |
| T33-12 | E0201 at 7:16 | E0201 at 7:16 |
| T33-13 | E0201 at 7:16 | E0201 at 7:16 |
| T33-14 | E0201 at 8:19 | E0201 at 8:19 |
| T33-15 | E0201 at 7:18 | E0201 at 7:18 |
| T33-16 | E0302 at 9:7 | E0302 at 9:7 |
| T33-17 | E0202 at 6:28 | E0202 at 6:28 |
| T33-18 | E0201 at 8:7 | E0201 at 8:7 |
| T34-3 | E0201 at 71:16 | E0201 at 71:16 |
| T34-4 | E0201 at 71:27 | E0201 at 71:27 |
| T34-5 | E0201 at 71:16 | E0201 at 71:16 |
| T34-6 | E0301 at 73:16 | E0301 at 73:16 |
| T34-7 | E0102 at 6:4 | E0102 at 6:4 |
| T34-8 | E0102 at 6:4 | E0102 at 6:4 |
| T34-9 | E0303 at 7:14 | E0303 at 7:14 |
| T35-4 | E0201 at 37:12 | E0201 at 37:12 |
| T35-5 | E0201 at 38:16 | E0201 at 38:16 |
| T35-6 | E0201 at 37:12 | E0201 at 37:12 |
| T35-7 | E0201 at 37:12 | E0201 at 37:12 |
| T35-8 | E0101 at 7:10 | E0101 at 7:10 |
| T35-9 | E0201 at 39:14 | E0201 at 39:14 |
| T36-1 | E0201 at 72:16 | E0201 at 72:16 |
| T36-2 | E0201 at 71:16 | E0201 at 71:16 |
| T36-3 | E0301 at 7:18 | E0301 at 7:18 |
| T36-4 | E0201 at 7:16 | E0201 at 7:16 |
| T36-5 | E0101 at 7:14 | E0101 at 7:14 |
| T36-6 | E0201 at 7:16 | E0201 at 7:16 |
| T36-7 | E0101 at 6:4 | E0101 at 6:4 |
| T36-8 | E0201 at 9:12 | E0201 at 9:12 |
| T36-9 | E0201 at 71:14 | E0201 at 71:14 |
| T37-1 | E0201 at 7:13 | E0201 at 7:13 |
| T38-2 | E0201 at 71:16 | E0201 at 71:16 |
| T38-3 | E0301 at 72:16 | E0301 at 72:16 |
| T38-4 | E0101 at 71:7 | E0101 at 71:7 |
| T38-5 | E0102 at 70:7 | E0102 at 70:7 |
| T38-6 | E0402 at 69:4 | E0402 at 69:4 |
| T38-7 | E0301 at 11:21 | E0301 at 11:21 |
| T38-8 | E0201 at 9:4 | E0201 at 9:4 |
| T38-9 | E0201 at 9:4 | E0201 at 9:4 |
| T38-10 | E0201 at 9:4 | E0201 at 9:4 |
| T38-11 | E0102 at 69:4 | E0102 at 69:4 |
| T38-12 | E0101 at 9:4 | E0101 at 9:4 |
| T38-13 | E0201 at 11:24 | E0201 at 11:24 |
| T38-15 | E0102 at 10:7 | E0102 at 10:7 |
| T39-2 | E0201 at 8:18 | E0201 at 8:18 |
| T39-4 | E0201 at 7:25 | E0201 at 7:25 |
| T39-5 | E0201 at 8:16 | E0201 at 8:16 |
| T39-6 | E0401 at 7:11 | E0401 at 7:11 |
| T39-7 | E0401 at 10:11 | E0401 at 10:11 |
| T39-8 | E0201 at 6:31 | E0201 at 6:31 |
| VEC-4 | E0303 at 11:15 | E0303 at 11:15 |
| X2-1 | E0002 at 7:11 | E0002 at 7:11 |
| X9-90 | E0001 at 6:7 | E0001 at 6:7 |
| X9-91 | E0001 at 10:10 | E0001 at 10:10 |
| X9-92 | E0001 at 10:18 | E0001 at 10:18 |
| X9-93 | E0001 at 8:18 | E0001 at 8:18 |
| X9-94 | E0001 at 7:20 | E0001 at 7:20 |

## Run and fault tests

| Test | Expected | Actual |
|---|---|---|
| C1-1 | fault F-PRE | fault F-PRE |
| C1-2 | fault F-POST | fault F-POST |
| C1-3 | run-pass | run-pass |
| C1-10 | fault F-INVARIANT | fault F-INVARIANT |
| C1-10 | fault F-INVARIANT | fault F-INVARIANT |
| C1-11 | fault F-INVARIANT | fault F-INVARIANT |
| C1-11 | fault F-INVARIANT | fault F-INVARIANT |
| C1-12 | fault F-INVARIANT | fault F-INVARIANT |
| C1-12 | fault F-INVARIANT | fault F-INVARIANT |
| C1-13 | fault F-INVARIANT | fault F-INVARIANT |
| C1-13 | fault F-INVARIANT | fault F-INVARIANT |
| C1-14 | fault F-INVARIANT | fault F-INVARIANT |
| C1-14 | fault F-INVARIANT | fault F-INVARIANT |
| C1-15 | fault F-INVARIANT | fault F-INVARIANT |
| C1-15 | fault F-INVARIANT | fault F-INVARIANT |
| C1-16 | fault F-INVARIANT | fault F-INVARIANT |
| C1-16 | fault F-INVARIANT | fault F-INVARIANT |
| C1-17 | fault F-INVARIANT | fault F-INVARIANT |
| C1-17 | fault F-INVARIANT | fault F-INVARIANT |
| C1-18 | fault F-INVARIANT | fault F-INVARIANT |
| C1-18 | fault F-INVARIANT | fault F-INVARIANT |
| C1-19 | fault F-INVARIANT | fault F-INVARIANT |
| C1-19 | fault F-INVARIANT | fault F-INVARIANT |
| C1-20 | fault F-INVARIANT | fault F-INVARIANT |
| C1-20 | fault F-INVARIANT | fault F-INVARIANT |
| C1-21 | fault F-INVARIANT | fault F-INVARIANT |
| C1-21 | fault F-INVARIANT | fault F-INVARIANT |
| C1-22 | fault F-INVARIANT | fault F-INVARIANT |
| C1-22 | fault F-INVARIANT | fault F-INVARIANT |
| C1-23 | fault F-INVARIANT | fault F-INVARIANT |
| C1-23 | fault F-INVARIANT | fault F-INVARIANT |
| C1-24 | fault F-INVARIANT | fault F-INVARIANT |
| C1-24 | fault F-INVARIANT | fault F-INVARIANT |
| C1-25 | fault F-INVARIANT | fault F-INVARIANT |
| C1-25 | fault F-INVARIANT | fault F-INVARIANT |
| C1-26 | fault F-INVARIANT | fault F-INVARIANT |
| C1-26 | fault F-INVARIANT | fault F-INVARIANT |
| C1-27 | fault F-INVARIANT | fault F-INVARIANT |
| C1-27 | fault F-INVARIANT | fault F-INVARIANT |
| C1-28 | fault F-INVARIANT | fault F-INVARIANT |
| C1-28 | fault F-INVARIANT | fault F-INVARIANT |
| C1-29 | run-pass | run-pass |
| C1-29 | run-pass | run-pass |
| C1-30 | run-pass | run-pass |
| C1-30 | run-pass | run-pass |
| C1-31 | fault F-INVARIANT | fault F-INVARIANT |
| C1-31 | fault F-INVARIANT | fault F-INVARIANT |
| C1-32 | run-pass | run-pass |
| C1-32 | run-pass | run-pass |
| C1-33 | fault F-INVARIANT | fault F-INVARIANT |
| C1-33 | fault F-INVARIANT | fault F-INVARIANT |
| C1-36 | run-pass | run-pass |
| C1-37 | fault F-POST | fault F-POST |
| C1-38 | fault F-POST | fault F-POST |
| C1-39 | fault F-PRE | fault F-PRE |
| C1-40 | run-pass | run-pass |
| C1-60 | fault F-INVARIANT | fault F-INVARIANT |
| G3-10 | run-pass | run-pass |
| G7-10 | run-pass | run-pass |
| G7-11 | fault F-BOUNDS | fault F-BOUNDS |
| G7-12 | fault F-BOUNDS | fault F-BOUNDS |
| G7-13 | fault F-BOUNDS | fault F-BOUNDS |
| G7-14 | fault F-BOUNDS | fault F-BOUNDS |
| G7-15 | fault F-BOUNDS | fault F-BOUNDS |
| G8-10 | run-pass | run-pass |
| G8-11 | fault F-OVERFLOW | fault F-OVERFLOW |
| G8-12 | fault F-OVERFLOW | fault F-OVERFLOW |
| G8-13 | fault F-OVERFLOW | fault F-OVERFLOW |
| G9-10 | fault F-DIVZERO | fault F-DIVZERO |
| G9-11 | run-pass | run-pass |
| G10-10 | run-pass | run-pass |
| G10-11 | fault F-OVERFLOW | fault F-OVERFLOW |
| G11-10 | run-pass | run-pass |
| G11-11 | run-pass | run-pass |
| G11-90 | run-pass | run-pass |
| G12-2 | run-pass | run-pass |
| G12-3 | run-pass | run-pass |
| G12-4 | run-pass | run-pass |
| G12-10 | run-pass | run-pass |
| G13-1 | run-pass | run-pass |
| G13-2 | fault F-BOUNDS | fault F-BOUNDS |
| G13-3 | run-pass | run-pass |
| G13-10 | run-pass | run-pass |
| G13-11 | fault F-BOUNDS | fault F-BOUNDS |
| G13-12 | fault F-BOUNDS | fault F-BOUNDS |
| G14-1 | run-pass | run-pass |
| G14-2 | fault F-BOUNDS | fault F-BOUNDS |
| G14-3 | fault F-BOUNDS | fault F-BOUNDS |
| G15-10 | run-pass | run-pass |
| G15-11 | run-pass | run-pass |
| G15-12 | run-pass | run-pass |
| G16-1 | run-pass | run-pass |
| G16-11 | run-pass | run-pass |
| INV-1 | fault F-INVARIANT | fault F-INVARIANT |
| INV-2 | run-pass | run-pass |
| LEN-1 | run-pass | run-pass |
| LEN-2 | run-pass | run-pass |
| M4-90 | run-pass | run-pass |
| M7-1 | fault F-BOUNDS | fault F-BOUNDS |
| M12-90 | run-pass | run-pass |
| M12-91 | run-pass | run-pass |
| M15-1 | run-pass | run-pass |
| M15-2 | run-pass | run-pass |
| M15-10 | run-pass | run-pass |
| M18-19 | run-pass | run-pass |
| M18-20 | run-pass | run-pass |
| M18-21 | run-pass | run-pass |
| M18-22 | run-pass | run-pass |
| M18-23 | run-pass | run-pass |
| M18-24 | run-pass | run-pass |
| M18-25 | run-pass | run-pass |
| M18-26 | run-pass | run-pass |
| M18-27 | run-pass | run-pass |
| M18-28 | run-pass | run-pass |
| M18-29 | run-pass | run-pass |
| M18-30 | run-pass | run-pass |
| M18-31 | run-pass | run-pass |
| M18-32 | run-pass | run-pass |
| M18-33 | run-pass | run-pass |
| M18-34 | run-pass | run-pass |
| M18-41 | run-pass | run-pass |
| M18-42 | run-pass | run-pass |
| M18-43 | run-pass | run-pass |
| M18-44 | run-pass | run-pass |
| M18-45 | run-pass | run-pass |
| M18-46 | run-pass | run-pass |
| M18-47 | run-pass | run-pass |
| M18-48 | run-pass | run-pass |
| M34-1 | run-pass | run-pass |
| M34-2 | run-pass | run-pass |
| M34-3 | fault F-PRE | fault F-PRE |
| M37-1 | run-pass | run-pass |
| M38-1 | run-pass | run-pass |
| P2-1 | run-pass | run-pass |
| P16-3 | run-pass | run-pass |
| P20-1 | run-pass | run-pass |
| P20-4 | run-pass | run-pass |
| P25-1 | fault F-PRE | fault F-PRE |
| P25-2 | fault F-INVARIANT | fault F-INVARIANT |
| P25-3 | fault F-INVARIANT | fault F-INVARIANT |
| P26-1 | run-pass | run-pass |
| P26-2 | fault F-ASSERT | fault F-ASSERT |
| P26-9 | run-pass | run-pass |
| P28-1 | run-pass | run-pass |
| P30-1 | run-pass | run-pass |
| P31-1 | run-pass | run-pass |
| P31-5 | run-pass | run-pass |
| P32-1 | run-pass | run-pass |
| STR-1 | run-pass | run-pass |
| STR-17 | run-pass | run-pass |
| STR-18 | run-pass | run-pass |
| STR-90 | run-pass | run-pass |
| T2-2 | fault F-RANGE | fault F-RANGE |
| T2-10 | run-pass | run-pass |
| T2-11 | fault F-RANGE | fault F-RANGE |
| T2-12 | fault F-RANGE | fault F-RANGE |
| T2-13 | fault F-RANGE | fault F-RANGE |
| T2-14 | fault F-RANGE | fault F-RANGE |
| T2-15 | fault F-RANGE | fault F-RANGE |
| T2-16 | fault F-RANGE | fault F-RANGE |
| T2-17 | fault F-RANGE | fault F-RANGE |
| T2-18 | fault F-RANGE | fault F-RANGE |
| T2-19 | fault F-RANGE | fault F-RANGE |
| T2-20 | fault F-RANGE | fault F-RANGE |
| T2-21 | fault F-RANGE | fault F-RANGE |
| T3-1 | run-pass | run-pass |
| T3-10 | run-pass | run-pass |
| T4-1 | fault F-OVERFLOW | fault F-OVERFLOW |
| T4-10 | fault F-OVERFLOW | fault F-OVERFLOW |
| T4-11 | fault F-OVERFLOW | fault F-OVERFLOW |
| T4-12 | fault F-OVERFLOW | fault F-OVERFLOW |
| T4-13 | fault F-OVERFLOW | fault F-OVERFLOW |
| T4-14 | fault F-OVERFLOW | fault F-OVERFLOW |
| T4-15 | fault F-OVERFLOW | fault F-OVERFLOW |
| T4-16 | fault F-OVERFLOW | fault F-OVERFLOW |
| T4-17 | fault F-OVERFLOW | fault F-OVERFLOW |
| T4-18 | fault F-OVERFLOW | fault F-OVERFLOW |
| T4-19 | fault F-OVERFLOW | fault F-OVERFLOW |
| T4-20 | fault F-OVERFLOW | fault F-OVERFLOW |
| T4-21 | fault F-OVERFLOW | fault F-OVERFLOW |
| T4-22 | fault F-OVERFLOW | fault F-OVERFLOW |
| T4-23 | fault F-OVERFLOW | fault F-OVERFLOW |
| T4-24 | fault F-OVERFLOW | fault F-OVERFLOW |
| T4-25 | fault F-OVERFLOW | fault F-OVERFLOW |
| T4-26 | fault F-OVERFLOW | fault F-OVERFLOW |
| T4-27 | fault F-OVERFLOW | fault F-OVERFLOW |
| T4-28 | run-pass | run-pass |
| T4-29 | run-pass | run-pass |
| T4-30 | fault F-OVERFLOW | fault F-OVERFLOW |
| T4-31 | fault F-OVERFLOW | fault F-OVERFLOW |
| T4-32 | fault F-OVERFLOW | fault F-OVERFLOW |
| T4-33 | fault F-OVERFLOW | fault F-OVERFLOW |
| T4-34 | fault F-OVERFLOW | fault F-OVERFLOW |
| T4-35 | fault F-DIVZERO | fault F-DIVZERO |
| T4-36 | fault F-DIVZERO | fault F-DIVZERO |
| T4-37 | run-pass | run-pass |
| T4-100 | run-pass | run-pass |
| T4-101 | run-pass | run-pass |
| T4-102 | run-pass | run-pass |
| T4-103 | run-pass | run-pass |
| T4-104 | run-pass | run-pass |
| T4-105 | run-pass | run-pass |
| T4-106 | run-pass | run-pass |
| T4-107 | run-pass | run-pass |
| T4-108 | run-pass | run-pass |
| T4-110 | fault F-OVERFLOW | fault F-OVERFLOW |
| T4-111 | fault F-OVERFLOW | fault F-OVERFLOW |
| T4-112 | fault F-OVERFLOW | fault F-OVERFLOW |
| T4-113 | fault F-OVERFLOW | fault F-OVERFLOW |
| T4-114 | fault F-OVERFLOW | fault F-OVERFLOW |
| T4-115 | fault F-OVERFLOW | fault F-OVERFLOW |
| T4-116 | fault F-DIVZERO | fault F-DIVZERO |
| T4-117 | fault F-OVERFLOW | fault F-OVERFLOW |
| T4-118 | fault F-OVERFLOW | fault F-OVERFLOW |
| T4-119 | fault F-OVERFLOW | fault F-OVERFLOW |
| T4-120 | fault F-OVERFLOW | fault F-OVERFLOW |
| T4-121 | fault F-OVERFLOW | fault F-OVERFLOW |
| T4-122 | fault F-OVERFLOW | fault F-OVERFLOW |
| T4-123 | fault F-OVERFLOW | fault F-OVERFLOW |
| T4-124 | fault F-OVERFLOW | fault F-OVERFLOW |
| T4-125 | fault F-OVERFLOW | fault F-OVERFLOW |
| T4-126 | fault F-OVERFLOW | fault F-OVERFLOW |
| T4-127 | fault F-DIVZERO | fault F-DIVZERO |
| T4-128 | fault F-OVERFLOW | fault F-OVERFLOW |
| T4-129 | fault F-OVERFLOW | fault F-OVERFLOW |
| T4-130 | fault F-OVERFLOW | fault F-OVERFLOW |
| T4-131 | fault F-OVERFLOW | fault F-OVERFLOW |
| T4-132 | fault F-OVERFLOW | fault F-OVERFLOW |
| T4-133 | fault F-OVERFLOW | fault F-OVERFLOW |
| T4-134 | fault F-OVERFLOW | fault F-OVERFLOW |
| T4-135 | fault F-OVERFLOW | fault F-OVERFLOW |
| T4-136 | fault F-OVERFLOW | fault F-OVERFLOW |
| T4-137 | fault F-OVERFLOW | fault F-OVERFLOW |
| T4-138 | fault F-DIVZERO | fault F-DIVZERO |
| T4-139 | fault F-OVERFLOW | fault F-OVERFLOW |
| T4-140 | fault F-OVERFLOW | fault F-OVERFLOW |
| T4-141 | fault F-OVERFLOW | fault F-OVERFLOW |
| T4-142 | fault F-OVERFLOW | fault F-OVERFLOW |
| T4-143 | fault F-OVERFLOW | fault F-OVERFLOW |
| T4-144 | fault F-OVERFLOW | fault F-OVERFLOW |
| T4-145 | fault F-DIVZERO | fault F-DIVZERO |
| T5-10 | run-pass | run-pass |
| T5-11 | fault F-RANGE | fault F-RANGE |
| T6-10 | run-pass | run-pass |
| T7-10 | run-pass | run-pass |
| T7-11 | run-pass | run-pass |
| T10-1 | fault F-DIVZERO | fault F-DIVZERO |
| T14-10 | run-pass | run-pass |
| T15-10 | run-pass | run-pass |
| T15-11 | run-pass | run-pass |
| T21-10 | run-pass | run-pass |
| T28-1 | run-pass | run-pass |
| T28-2 | run-pass | run-pass |
| T28-3 | run-pass | run-pass |
| T29-1 | fault F-DIVZERO | fault F-DIVZERO |
| T29-2 | fault F-DIVZERO | fault F-DIVZERO |
| T30-1 | run-pass | run-pass |
| T31-1 | run-pass | run-pass |
| T32-1 | run-pass | run-pass |
| T32-2 | run-pass | run-pass |
| T32-3 | fault F-OVERFLOW | fault F-OVERFLOW |
| T32-4 | fault F-OVERFLOW | fault F-OVERFLOW |
| T32-5 | fault F-OVERFLOW | fault F-OVERFLOW |
| T32-6 | fault F-OVERFLOW | fault F-OVERFLOW |
| T32-7 | fault F-OVERFLOW | fault F-OVERFLOW |
| T32-8 | fault F-OVERFLOW | fault F-OVERFLOW |
| T32-9 | fault F-OVERFLOW | fault F-OVERFLOW |
| T32-10 | fault F-DIVZERO | fault F-DIVZERO |
| T32-11 | fault F-BOUNDS | fault F-BOUNDS |
| T32-12 | fault F-BOUNDS | fault F-BOUNDS |
| T32-13 | fault F-RANGE | fault F-RANGE |
| T33-1 | run-pass | run-pass |
| T33-2 | fault F-OVERFLOW | fault F-OVERFLOW |
| T33-3 | fault F-OVERFLOW | fault F-OVERFLOW |
| T34-1 | run-pass | run-pass |
| T34-2 | fault F-PRE | fault F-PRE |
| T35-1 | run-pass | run-pass |
| T35-2 | run-pass | run-pass |
| T35-3 | fault F-INVARIANT | fault F-INVARIANT |
| T38-1 | run-pass | run-pass |
| T38-14 | fault F-PRE | fault F-PRE |
| T39-1 | run-pass | run-pass |
| T39-3 | fault F-OVERFLOW | fault F-OVERFLOW |
| T40-1 | run-pass | run-pass |
| T41-1 | run-pass | run-pass |
| VEC-1 | run-pass | run-pass |
| VEC-2 | run-pass | run-pass |
| VEC-3 | run-pass | run-pass |
| VEC-11 | run-pass | run-pass |
| VEC-12 | run-pass | run-pass |
| VEC-13 | run-pass | run-pass |
| VEC-14 | run-pass | run-pass |
| VEC-15 | run-pass | run-pass |
| VEC-16 | run-pass | run-pass |
| VEC-40 | fault F-POOL | fault F-POOL |
| W8-1 | run-pass | run-pass |
| Y1-1 | run-pass | run-pass |
| Y1-2 | fault F-ASSERT | fault F-ASSERT |
| Y1-3 | run-pass | run-pass |
| Y1-10 | run-pass | run-pass |

## Project tests

| Test | Expected | Actual |
|---|---|---|
| C6-1 | E0404 at 9:13 | E0404 at 9:13 |
| C6-10 | E0404 at 9:13 | E0404 at 9:13 |
| C6-11 | E0404 at 8:4 | E0404 at 8:4 |
| C6-12 | E0404 at 9:19 | E0404 at 9:19 |
| C6-13 | compile-pass | compile-pass |
| C6-14 | compile-pass | compile-pass |
| C6-15 | compile-pass | compile-pass |
| C6-16 | E0404 at 9:13 | E0404 at 9:13 |
| C6-17 | compile-pass | compile-pass |
| M8-1 | E0305 at 5:30 | E0305 at 5:30 |
| N8-1 | E0405 at 1:1 | E0405 at 1:1 |
| N8-10 | E0405 at 1:1 | E0405 at 1:1 |
| P2-2 | run-pass, main 0 | run-pass, main 0 |
| P26-3 | run-pass, main 0 | run-pass, main 0 |
| P26-7 | run-pass, main 1 | run-pass, main 1 |
| P26-8 | fault F-ASSERT, main F-ASSERT | fault F-ASSERT, main F-ASSERT |
| P34-1 | compile-pass | compile-pass |
| T34-11 | E0402 at 7:4 | E0402 at 7:4 |
| T43-1 | E0601 at 4:16 | E0601 at 4:16 |
| T46-1 | run-pass, main 0 | run-pass, main 0 |
| T48-1 | run-pass, main 0 | run-pass, main 0 |
| T50-1 | run-pass, main 0 | run-pass, main 0 |
| W1-1 | run-pass | run-pass |
| W2-1 | E0901 at 4:1 | E0901 at 4:1 |
| W2-2 | E0902 at 8:4 | E0902 at 8:4 |
| W2-3 | E0903 at 6:4 | E0903 at 6:4 |
| W2-10 | E0903 at 6:4 | E0903 at 6:4 |
| W2-11 | E0903 at 6:4 | E0903 at 6:4 |
| W2-12 | E0901 at 4:1 | E0901 at 4:1 |
| W3-1 | E0904 at 6:4 | E0904 at 6:4 |
| W5-1 | run-pass, main 0 | run-pass, main 0 |
| W6-1 | run-pass, main 1 | run-pass, main 1 |
| W7-10 | run-pass, main 0 | run-pass, main 0 |
| W9-10 | run-pass, main F-ASSERT | run-pass, main F-ASSERT |
