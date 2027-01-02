# Completeness report

Checked document: `SPECIFICATION.md`, specification version 0.16.0 (draft). `README.md` introduces the language and its protection against tampering.

This report keeps every finding from the first check. Each finding has a status: closed, partly closed, waiting for a decision, or open. A finding is closed only when the text answers it completely.

## Verdict

**Not complete.**

The draft now applies the owner's language, platform, sealing and test-signing decisions, the 0.6.0 porting decisions, the 0.7.0 source-check and language rules, the 0.9.0 `N8`, `T27` and own-compiler rules, the 0.10.0 rules for ownership, packing programs, floats, `Duration` and generics, the 0.11.0 rules for the test sandbox, tasks and channels, the 0.12.0 drafts for a fixed cipher set and encrypted disks, the 0.13.0 container format 2 for test builds, the 0.14.0 broker with console and storage access, the 0.15.0 rules for secrets and signed libraries, and the 0.16.0 rebuild check and draft `Crypto` module. It is still not complete. Release signing stays blocked while every needed algorithm is `proposed`. The project still has one maintainer. Test signing is accepted for test builds only. The Linux sandbox is accepted for test builds only, with no permissions or with console and storage permissions. The rest of it and the bridge interfaces are proposals only. The software-token file format, Xous build format and Xous counter storage stay open. Licences are chosen. `seglc` in `tools/segl-compiler` checks names, types, ranges, ownership, contracts, source file names (`N8`) and `main` (`W1` to `W3`). `seglc emit-sir` writes SIR. `seglc test` runs each `test` block in its own process in an interpreter. `seglc build` produces unsigned `linux-x86_64` programs with Cranelift. They are not sandboxed when started directly. `segl-test pack` can put them into a test container, and `segl-test run` starts such a container in a sandbox when the program has no bridges and no permissions other than console, storage and `crypto.use`. A separate broker process grants console and storage permissions, and another one grants `crypto.use`. `Vec` and `String` work. `Console` and `Storage` give a program text output, text input and text files. Tasks, protected objects and channels work inside one program. A test build of `seglc` (`--features test-signing`) accepts signed libraries from test containers (`D10` to `D22`), compares a container with a new build through `seglc rebuild` (`J64`) and offers the draft `Crypto` module (`T52`). `C6` (`E0404`) is checked with `seglc check --previous`. The examples in `examples/` pass `seglc check`. `examples/notes` uses a library, so it needs the test build of `seglc` and the signed library (`docs/first-program.md`). `examples/locked_notes` also needs the test build. Their tests run in the interpreter and, in the compiler tests, as machine code. A test build of `seglc` reads libraries from verified test containers (`D9` to `D22`). Programs can be packed into test containers (section 14.6). Services and release programs cannot. Only `segl-test run` starts a program from a container (section 14.7). The old design that translated Segl to Rust is replaced.

## Build steps

| Step | Can start | Can finish | What is missing |
|---|---|---|---|
| 1. Container library | Test packing, signing, verify and verify-source can start. | No | Release signing cannot. Algorithms are `proposed`. The project has one maintainer. |
| 2. Linux x86-64 loader | Only after a signed container exists. | No | `tools/segl-loader` starts test programs in a sandbox and grants console and storage permissions through a broker. No release loader, no other permissions, no version counter. TPM object names wait for the owner. |
| 3. Xous loader | Only after step 2. | No | Hosted mode is development only. Xous image format and token I/O stay open. |
| 4. Post-quantum signatures and rollback | Only after step 1. | No | Hybrid algorithms are `proposed`. Format 2 signatures work in test builds only. Release use needs `K29` and `K30`. Linux TPM records are named. Xous storage stays open. |
| 5. Sealing | Only after a loader path exists. | No | Slot message and recovery text are defined. CatKDF inputs, Argon2id parameters and real-token settings still wait. |
| 6. Lexer and parser | Yes. | Yes for parse of current examples. | A lexer and parser exist. Examples and complete specification examples parse. |
| 7. Names, types, ranges, SIR, ownership and contracts | Yes. | No | Names, types, ranges, SIR, ownership and contracts are built. Contract tests `C1-1`, `C1-2`, `C3-1`, `C4-1` and `C5-1` pass. `C6` (`E0404`) is checked with `seglc check --previous`. Run and fault tests pass in the interpreter. |
| 8. Machine code for `linux-x86_64` | Yes. | Yes for supported features | Interpreter and native results agree for every stored test. See `docs/compiler-results.md`. |
| 9. Tasks, protected objects and channels | Yes. | No | Built for one program in the `server` profile. Tests for services and the `embedded` profile are missing. |
| 10. Bridges | Only after loaders exist. | No | Bridge interfaces are a proposal only. |
| 11. GPU acceleration | Yes. | No | GPU threshold waits for the owner. |

## Findings

| Severity | Section or rule | Problem | Suggested fix | Status | Closed by |
|---|---|---|---|---|---|
| blocker | 11.2, 11.3, 14.5, build step 1 | Every algorithm starts as `proposed`. `segl` refuses any algorithm that is not `active`. | Owner decision on test signing. | partly closed | Test builds are accepted. Release signing stays blocked until algorithms are `active`. |
| blocker | 10.3, 14.5 | Policy files and `segl run` policy option. | Already defined. | closed | 10.4, 14.5 |
| blocker | 8.1, D2 | `segl.toml` and `segl.lock` formats. | Already defined. | closed | 8.5 |
| blocker | 5, 16.2, examples | Program start and end. | Already defined. | closed | 8.4 |
| blocker | 5.3, 5.4, T4, T6, F1, P4, P5, C4 | Built-in names. | Define remaining names from the decisions. | partly closed | 5.5. `Usb_Error` waits for the bridge proposal. |
| blocker | M1, C4, P1 | `Copy`, comparison, printing and channel types. | Apply decisions 5 and 6. | closed | `M12` to `M16`, `T24`, `P16` |
| blocker | 8.3, 13.2, build step 2 | Linux sandbox rules. | Owner decision on the proposal. | partly closed | Accepted and built for test programs (14.7) and for console and storage through a broker (14.9). Other permissions wait. `docs/proposals/linux-sandbox.md` |
| major | 14.7 | The test sandbox has had no independent review and has no limit on processor time. | Human review. | open | `docs/proposals/linux-sandbox.md` |
| blocker | 9.3 N6, D3, N7 | Source tree and library payload. | Already defined. | closed | `N8`, `N9` |
| blocker | D1, 9.3, 10.2, 12.1 | Fingerprint encodings. | Already defined. | closed | `L12`, `L13`, `N11` |
| blocker | 4.1, 9.3 | Missing `profile`. | Apply decision 2. | closed | `T22`, `D8` |
| blocker | 12.3, 12.4, U6 | Sealed encodings. | Apply decisions 14 and 15. | partly closed | `E10`, `E11`, `U6`. The sealed format for the fixed set waits. |
| blocker | 16.4 S-2 | Two error codes. | Already defined. | closed | `L14` |
| blocker | 13.1, build step 10 | Bridge interfaces and shared tests. | Owner decision on the proposal. | waiting for a decision | `docs/proposals/bridges.md` |
| blocker | 7, between containers | CBOR and service messages. | Channel types now match decision 6. | closed | `P13` to `P15`, `P34` |
| major | 3.1 | Character classes. | Already defined. | closed | 3.1 |
| major | 3.1, 3.3 | Lexer match rules. | Already defined. | closed | `X6` to `X8` |
| major | 4, 7, 13.1, 16 | Fragment examples. | Mark fragments and the wrap rule. | closed | 5.4, 7, 8.4, 13.1 |
| major | T2, T6, examples | Integer literals. | Apply decision 1. | closed | `T21` |
| major | T3, T4 | Range arithmetic type. | Already defined. | closed | `T14` |
| major | 4.6, M7 | `?` and slice ranges. | Apply decisions 7 and 8. | closed | `G12`, `G13` |
| major | 4.3, 5.1 | Arrays, slices, tuples, `str`. | Already defined. | closed | `T15` |
| major | T1, T7 | `Option` and `Result` constructors. | Already defined. | closed | 5.5 |
| major | T8, T9 | Fixed-point and layout operations. | Layout field access is named. Full examples are still missing. | partly closed | `T20`, `T23` |
| major | T11, T12, C1, C5 | Visibility. | Already defined. | closed | `T16` |
| major | 4.1, D1 | `use` lookup. | Already defined. | closed | `T18` |
| major | 4.2, 8.1 | File names. | Already defined. | closed | `T17`, `N8` |
| major | M4, M5, M10 | Lifetimes, drop, stack units. | Already defined. | closed | `M17` to `M19` |
| major | M9, M10, P6, P7 | Server tasks and priority. | Already defined. | closed | `P9`, `P10` |
| major | P4, P5 | Channel signatures and errors. | Apply decision 3. | closed | 5.5, `P18` |
| major | P8 | Missed-start count. | Already defined. | closed | `P8` |
| major | C3, C4 | `old` and `result`. | Already defined. | closed | `G6` |
| major | C6 | Contract version check. The source of the previous version is not defined. | Compare with `--previous`. | closed | `C6`, `B22` |
| major | F2, F4, 8.1 | Supervisor binary. | Name the binary. | waiting for a decision | `docs/decisions.md` Q28 |
| major | 8.1, M11 | `pool_bytes`. | Already defined. | closed | 8.5 |
| major | D3, D4, 9.3 | Service lookup. | Define lookup. | waiting for a decision | `docs/decisions.md` Q29 |
| major | A2, A4 | Warning and permission codes. | Already defined. | closed | `A6`, `A7` |
| major | 9.2 S2, 11.3 | Missing hash registry entries. | Apply decision 13. | closed | 9.2, 11.3, registry |
| major | 10.1, 10.2 L4, L5 | Counter store. | Apply decision 10 for Linux. Xous stays open. TPM object names wait. | partly closed | `L17`. Q26, Q33 |
| major | 10.3 steps 8 to 11 | Build file format. | Apply decision 9 for Linux. Xous stays open. | partly closed | `L16`. Q25 |
| major | 11.4, 11.2 | Hybrid mode needs `active` algorithms. | Keep the rule. | partly closed | `L15`. Activation waits for maintainers. |
| major | 12.1, 12.2 | `seal.toml` schema. | Describe every field. | closed | 12.1 |
| major | U2, U5 | Challenge and seal commands. | Write numbered rules and commands. | partly closed | `U7` to `U13`, 14.5.1. `U14` to `U17`. Real tokens can't answer yet. |
| major | 13.1 R2, R6 | Generated trait and bridge tests. | Wait for the bridge proposal. | waiting for a decision | `docs/proposals/bridges.md` |
| major | 13.2 | `usize` and later loaders. | Already defined. | closed | 13.2 |
| major | 14.3 | Missing error codes. | Add codes for new rules. | partly closed | 14.3. `E0405` names an extra or wrongly named top-level `.segl` file. `M32` refuses a program and names no new code (`V29`). Some old rules still share a general code. |
| major | 4.6 `G11` | `G11` says unary `*` reads the referenced value. The grammar allows `*r := value`. The specification does not say whether a write through `*` is allowed. | Allow it for `&mut`. | closed | `G11`, `B27` |
| major | 3.2, 4.6, 5.5 | `new` is a keyword. Section 5.5 uses `String.new`, `Vec.new` and `Secret.new`. The grammar postfix form is `.` followed by `NAME`, and `NAME` is not a keyword. | Allow `new` only for built-in functions. | closed | `X9`, `B28` |
| major | 14.5 | Command options. | Define seal and slot commands. | closed | 14.5, 14.5.1 |
| major | 16.2, 16.3 | Tests without exact results. | Add table rows. | partly closed | 16. Every test for a supported feature is stored under `tests/`, except those listed below. |
| major | 5.5, 16.3 `Y1-1` | `Y1-1` conflicts with the rule for `Ok` without context. | Write the type. | closed | `B23` |
| major | 5.5, `M30` | `Vec.get` returns `Option<&T>` and `M30` forbids references in enums. | Limit `M30` to declared types, tuples, arrays and `Vec`. | closed | `M30`, `B24` |
| major | 5.5, 16.3 `STR-1` | `STR-1` needs `len` on `str`. | Define `len` on `str`. | closed | `B25` |
| major | 6.1 `M4`, `M12` | Copying and lifetimes of `str` and slices are not defined. | Define both. | closed | `T15`, `M4`, `M12`, `M33`, `B26` |
| major | 14.2 | Checks were placed after the operation. | Place them before. | closed | `B16` |
| major | 14.1 | Choice of linker. | Owner decision. | waiting for a decision | `Q34`. `seglc` uses `ld` from `PATH`. The goal is that it writes the program itself. |
| minor | 14.5 `J2` | The output path of a build is not named. | Name the path. | open | `seglc` uses `V78`. |
| minor | 5.5 | No limit on the size of a `Vec` or `String` outside the `embedded` profile. | Name a limit or leave it to the system. | open | `seglc` uses `V86`. |
| minor | 13.3 `H3` | `seglc` output has no stack canaries and no enforced RELRO. | Add them before a release. | open | |
| major | 15 | A compiler release process. | Two builds and a signed list of hashes. | partly closed | `docs/releasing.md`. Waits for a second maintainer. |
| minor | 3.1 | It is not said whether `\x80` to `\xff` is a byte or a character. | Leave for later. | open | |
| major | 16.2 test T2-1 | Wrong column. | Already corrected. | closed | 16.2 |
| major | 16.4 | Base container and fuzz limits. | Apply the 16 MiB limit. The base container is chosen. | partly closed | 16.4. `B75` |
| major | 15 | Specification file name. | Apply decision 17. | closed | `SPECIFICATION.md` |
| major | 18 | Known open decisions. | Leave known. Licences are chosen (15.4). | waiting for a decision | Section 18 |
| major | 10.4 `L22` | Tool default target on an unknown host. | Change the tool to require `--target`. | closed | Tool now matches `L22`. |
| major | 14.5 | No command rechecked unpacked source. | Add `verify-source`. | closed | `L24`, `N14`. Tested with test keys. |
| major | 8.2 `D9` | Build from an unpacked library copy. | Compile only verified container bytes. | closed | `D10` to `D12`, `J56`, for test builds |
| minor | 3.2 | Unused `all` and `any`. | Leave for later. | open | |
| minor | 4.6 G1 | G1 repeats the grammar. | Leave for later. | open | |
| minor | 14.2 | Rust sketch uses `RangeError`. | Replace the Rust sketch. | closed | Section 14.2 now describes SIR. The old Rust sketch is gone. |
| minor | 6.3 | No fault code for `?`. | `?` returns an error value. It is not a fault. | closed | `G12` |
| minor | 12.5 | Warning line uses a symbol. | Leave for later. | open | |
| minor | 16.3, 16.4 | Test IDs look like rule IDs. | Leave for later. | open | |
| minor | 14.4 | GPU links are background. | Leave for later. | open | |
| major | 14.6 | Built programs could not be packed. | Build record and packing by `segl-test`. | partly closed | `B33`. Services, release programs and the release `segl run` wait. |
| major | 5.2 | Floats, `Duration` and generics had syntax but few rules. | Define them. | partly closed | `T28` to `T39`. Generic traits are open. |
| major | 6.1 | The ownership checker and the second SIR check have had no independent review. | Human review. | open | `docs/ownership-review.md` |
| minor | 14.3 | Compiler limits and refused packing have no error codes. | Owner decision. | closed | `E1001` to `E1105`, `B42` |
| major | `P4`, `P9` | A task could not receive a channel end. | Declare channels at container level. | closed | `P4`, `P19` to `P22`, `B46` |
| major | `P17` | No form declares a channel between containers. | Owner decision. | closed | `P33`, `B50` |
| major | 7 | The locks and channels in `tools/segl-rt` have had no independent review. Tests do not prove that there are no race conditions. | Human review. | open | `docs/ownership-review.md` |
| minor | `J30` | The loader cannot check that a program with tasks forbids further threads before `main`. | Find a way to enforce it from outside. | open | `docs/proposals/linux-sandbox.md` |
| blocker | 11.6 to 11.9 | Format 2 is built for test builds only. Section 12, 13.1 and `Z2` have not moved, and release builds have no signature helper. | Follow the migration order and meet `K30`. | open | `docs/proposals/cipher-migration.md` |
| blocker | `K4`, 11.8 | No official test vectors were run for the new signatures. Independent vectors are accepted for test builds only. Botan 3.14.1 has no audit. | Read ISO/IEC 14888-4 Annex C and meet `K30`. | open | `B69`, `K28` |
| major | `S6` | The OpenPGP parser is new and has had no review or fuzzing. | Independent review by a person (`K29`). | open | `docs/proposals/cipher-migration.md` |
| major | `K20`, `K21` | File-based XMSS state cannot detect a restored backup or a second copy. | Hardware-backed state before real use. | open | `docs/test-signing-results.md` |
| minor | `K4`, 11.2 | The registry has no fields for implementations. They are noted as comments. | Define fields. | open | `V203` |
| minor | 16.4 | `N-6` has no rule behind it, and `J25` gives another result than `L-3`. | Decided. | closed | `B79` |
| major | 11.8 | Camellia-256-XTS has no review of the combination. No review is opened. | Advice from a cryptographer and maintainer review. | open | `K27` |
| major | `K19` | ETSI TS 103 744 does not list the algorithms CatKDF would combine here. | Fix the encoding. | waiting for a decision | `Q56` |
| major | `U16` | Ordinary tokens can't compute HMAC-SHA3-512. | Choose suitable hardware. | waiting for a decision | `Q57` |
| major | 12.7 | Encrypted disks exist only as a simulation. Pairing, the real connection, firmware and the disk service are missing. | Decide with real hardware. | waiting for a decision | `Q54`, `docs/proposals/encrypted-disks.md` |
| major | 14.9 | The broker has had no independent review and exists only for test builds. | Human review. | open | `docs/proposals/linux-sandbox.md` |
| minor | `J28`, `J50` | Programs without permissions could write any bytes to their output. | Owner decision. | closed | `B82` |
| minor | `A4`, `A12` | Libraries cannot use `Console` and `Storage`. | Owner decision. | closed | `B84`, `D17` |
| minor | `T40`, `T42` | Binary files only in test builds (`T51`). No listing or deleting, no reading of part of a file, and no way to read a number from text. | Define them when needed. | open | 5.5 |
| minor | `M20`, `M37` | Without bridges a program can only compare a secret. | Owner decision. | closed | `B91` |
| minor | `M8`, `M41` | The timing of secret comparison was measured only briefly, which proves nothing, and copies can remain in registers and spill slots. | Human review. | open | `docs/ownership-review.md` |
| minor | `D20` | Protected objects and traits do not cross the border between containers. | Owner decision. | closed | `B92` |
| minor | `J60`, `J62` | Only a repeated build shows that a program holds the listed libraries. No tool does it in one step. | A command for repeated builds. | closed | `B95` |
| major | `K31` to `K37` | The `Crypto` format has had no review by a cryptographer. ChaCha20-Poly1305 does not commit to one key. | Review by a cryptographer. | waiting for a decision | `Q69`, `docs/proposals/crypto-module.md` |
| minor | `K34` | Passwords are used as given, without Unicode normalisation. | Decide with the review. | waiting for a decision | `Q70` |
| minor | `K33`, `CR-2` | No official test vector for HKDF with SHA3-512 was found. | Find one. Until then two libraries are compared. | open | `docs/compiler-results.md` |
| minor | `K34`, `CR-1` | Botan's C interface cannot take the extra inputs of the RFC 9106 vector, so that vector runs through Botan's C++ code. | A C interface with those inputs. | open | `docs/compiler-results.md` |
| minor | `J69`, `J72` | `seglc rebuild` was run on one computer only. Another `ld` build on a second computer often gives `can't be compared`. | Try it on two computers. | open | `docs/releasing.md` |

## Rules without a test

Many rules still have no stored test file. Table rows now exist for the 0.7.0 source-check and language rules. Rules that still have no test ID include X4, G3, G4, T12, M5, M6, M10, M11, C2, F2, F3, F4, P1, P6, D1, D2, D3, A1, A5, and most of sections 9 to 14. `M23` to `M32` have table rows. `K12` to `K25` and `DK1` to `DK20` have no test IDs. Extra test files under `tests/` cover some of these rules, such as `G4` and `M5`. `seglc` runs them.

Section 16.3 tests that are not stored:

- `X1-1`, `X3-1`: kept inside `tools/segl-compiler/tests/parse.rs`, so that no file in the repository holds a byte order mark or a bidirectional control character.
- `T43-2`: kept inside `tools/segl-compiler/tests/io.rs`, which also covers the other calls of `T43-1`.
- `M38-2`, `M40-1`, `M37-3`, `F5-1`, `BR-20`: kept inside `tools/segl-compiler/tests/secret.rs`.
- `M9-1`: needs the embedded profile. `T23-1`: needs record layout.
- `P13-1`, `P14-1`, `P15-1`, `P34-2`: need services.
- `A4-1`, `D4-1`, `D-1`, `LIB-1` to `LIB-16`, `LIB-18` to `LIB-21`: kept inside `tools/segl-compiler/tests/libraries.rs`. `LIB-17` is in `tests/suite.rs`.
- `RB-1` to `RB-11`: kept inside `tools/segl-compiler/tests/libraries.rs`.
- `CR-1` to `CR-13`: kept inside `tools/segl-crypto-helper`, `tools/segl-compiler/tests/crypto.rs` and `tools/segl-loader/src/broker_tests.rs`.
- `A2-1`, `A3-1`: need other permissions or bridges.

## Owner decisions

Used in this draft: language decisions 1 to 8, platform decisions 9 to 12, signing and sealing decisions 13 to 16, repository decision 17, and the CESS candidate list.

Waiting: Linux sandbox for programs with other permissions, bridge proposal, software-token parameters and file format, Linux TPM object names, Xous format, Xous storage, supervisor name, service lookup, and the section 18 items.

Used in 0.5.0: test signing for test builds only.

Used in 0.6.0: index types, `len`, `Vec` and `String` methods, no map type, `T17` port folders, and `L22` default target.

Used in 0.7.0: `verify-source`, `D9`, and the language rules `G15`, `G16`, `M15`, `M22`, `T26` and `T27`.

Used in 0.9.0: exact specification and body files in `N8`, extra top-level `.segl` files as `L-SOURCE` and `E0405`, the extra `T27` names, acceptance of `V19` to `V22`, the own-compiler design (`B12`, `B13`), and ownership checks on SIR (`M23` to `M32`), Cranelift 0.134.4 (`B17`) and `unsafe` in the runtime (`B18`).

Used in 0.10.0: `--previous` for `C6`, `len` on `str`, the rules for `str`, slices and references, assignment through `*`, `new`, removal of `V48`, acceptance of `V30` to `V90`, the `seglc` command names and one shared version (`B21` to `B31`), Rust 1.101.0 with Cranelift 0.139.1 (`B32`), programs in test containers (`B33`), `self` by value, floats, 128-bit integers, `Duration` and generics (`B34` to `B38`).

Waiting from 0.9.0: the linker (`Q34`).

Used in 0.11.0: acceptance of `V91` to `V128`, generic `impl` blocks, error codes for limits and refused packing, `seglc new`, a second SIR check, the test sandbox, declared channels, and tasks (`B40` to `B47`). `V129` to `V155` are accepted (`B49`).

Used in 0.12.0: no channels between containers, `Two_Tasks` in the test policy, XMSS, the draft cipher set and the draft for encrypted disks (`B49` to `B55`) and the licences (`B56`).

Used in 0.13.0: the answers to `Q45` to `Q53`, `Q55`, `Q58` and `Q59`, and container format 2 (`B57` to `B72`). 

Used in 0.14.0: `Q30` and `Q60` to `Q63`, the broker for console and storage in test builds, and no fuzzer (`B73` to `B81`). Waiting: `Q54`, `Q56` and `Q57`.

Used in 0.15.0: `Q9` and `Q64` to `Q66`, `Secret<T>` and signed libraries in test builds (`B82` to `B90`). Waiting: `Q67` and `Q68`.

Used in 0.16.0: `Q67`, `Q68`, the acceptance of `V229` to `V255`, `seglc rebuild` and the draft `Crypto` module (`B91` to `B97`). Waiting: `Q69` and `Q70`.

## Gaps found by the porting guides

| Gap | Where it showed | Status |
|---|---|---|
| Methods of `Vec<T>` and `String` were not defined. | C, Python | closed in 0.6.0, section 5.5 |
| No source-level map type was defined. | Python, Lua | closed in 0.6.0, `T25` |
| The specification did not say whether a range type may be used as an array index. | CUDA | closed in 0.6.0, `G14` |
| `T17` names the folder after the container. The first ports used `segl/`. | All ports | closed. Folders renamed. |
| Default `segl verify` target on an unknown host. | Tool | closed. Specification and tool match `L22`. |
| The bridge proposal is still waiting, so a CUDA kernel or a camera cannot be called from Segl. | CUDA, OpenCV | open |
| Function pointers, `volatile` and `goto` have no Segl form. | C | closed as not in version 1, `T27` |
| Closures, blocks, `async`, SIMD, reflection, metatables and a script host are not defined. | Objective-C, C#, Lua, OpenCV | closed as not in version 1. `T27` lists those names. |
| Apple platforms are not version 1 targets. Cocoa and UIKit cannot be ported. | Objective-C, Objective-C++ | open, by section 13.2 |
| `M15` does not list `str` comparison. | `String` tests | closed in 0.7.0, `M15` |
| The type of a `for` loop variable is not named. Ports write `usize` starts from `len`. | C, Lua, OpenCV | closed in 0.7.0, `G15` |
| Multiplication of two different range types is not named. `T14` covers two values of the same range type. | OpenCV | closed in 0.7.0, `T26` |
| Source files edited after unpack are not rechecked by a separate command. | README | closed. `verify-source` exists and was tested with test keys. |
| A camera permission is not in section 8.3. | OpenCV | open |
| A `&self` method called through `&mut` was not stated. | Lua | closed in 0.7.0, `M22` |
| There was no way to show text or use files. | Python | closed in 0.14.0 for text, `T24`, `T42` |
| Libraries could not use `Console` and `Storage`. | All guides | closed in 0.15.0, `A12`, `D17` |
| A secret could only be compared. | All guides | closed in 0.16.0 for encryption in test builds, `M20`, `T52` |
| Files could hold only text. | Python, OpenCV | closed in 0.16.0 for test builds, `T51` |
| Hashing, signing and public-key encryption are not available to programs. | All guides | open |

## What could not be checked

- `seglc` in `tools/segl-compiler` checks names, types, ranges, ownership, contracts, source file names (`N8`) and `main` (`W1` to `W3`). `seglc emit-sir` writes SIR. `seglc test` runs each `test` block in its own process in an interpreter. `seglc build` produces unsigned `linux-x86_64` programs with Cranelift. They are not sandboxed when started directly. `segl-test pack` can put them into a test container, and `segl-test run` starts such a container in a sandbox when the program has no bridges and no permissions other than console, storage and `crypto.use`. A separate broker process grants console and storage permissions, and another one grants `crypto.use`. `Vec` and `String` work. `Console` and `Storage` give a program text output, text input and text files. Tasks, protected objects and channels work inside one program. `C6` (`E0404`) is checked with `seglc check --previous`. The examples in `examples/` pass `seglc check`. Their tests run in the interpreter and, in the compiler tests, as machine code.
- Container tool tests were run for 0.16.0. `cargo test --features test-signing --offline` passed 107 tests and `cargo test --offline` passed 10. The helper passed 18, the signer 9, the loader 39 and the simulated key holder 14. The compiler passed 146, and 185 with `--features test-signing`. `docs/test-signing-results.md` lists what was not run.
- `seglc rebuild` was not run on a second computer. The timing of secret comparison was measured briefly once.
- Fuzz tests, sealing and rollback were not run. No fuzzer was written.
- The compiler tests check that each stored test frees its `Vec` and `String` memory, except native programs with tasks. Long leak tests were not run. Illegal operations are covered only by the stored compile-fail and fault tests.
- CESS review documents were not opened. Review claims from CESS were not copied.
- RFC 9580 packet versions were read from the published RFC text in an earlier pass.
- Presence-token settings were not confirmed on real hardware.
- The test sandbox was run on one Linux computer. The refusal on a computer without user namespaces was not observed. The full disk test of the broker used a 64 KiB `tmpfs` in a private namespace. The bridge proposal was not tested.
- Cargo registry, crates.io provenance and Cargo issue 16850 pages were read on 1 January 2027 for the README comparison.
- The OpenCV advisory GHSL-2025-057 was read on 1 January 2027.
- VS-13 was not run as a process on an unknown host. This machine is `x86_64`. The helper that chooses the default target was tested with architecture `sparc`.
- The candidate reviews for the fixed cipher set were not opened. The ANSSI notice of December 2026 was read only through reports about it.
- The key holder was tested only in simulation. `cryptsetup` was used only on image files. Opening, suspending and resuming a real disk were not run.
