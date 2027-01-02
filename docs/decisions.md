# Decisions

This file records the decisions used up to specification 0.16.0 and the questions that still wait for the owner.

Changes to sections 9 to 12 need approval from two maintainers (`Z3`).

## Owner's answers in this round

| Question | Answer | Status |
|---|---|---|
| Ban AES, SHA-2, SHA-3 and ML-KEM as CESS does | NO | Not applied. No ban report was written. Partly replaced by `B53`. |
| Test-signing proposal | ACCEPTED for test builds | Recorded below. Sections 9 to 12 stay drafts. |
| Linux sandbox | ACCEPTED, for test builds and programs without permissions only | `B45` |
| Broker for console and storage permissions | ACCEPTED, for test builds only | `B73` |
| Fuzzer | NO | `B74` |
| Licences | CHOSEN. Earlier answer was WAITING | `B56` |
| Post-quantum signature | XMSS | `B52` |
| Fixed cipher set | ACCEPTED as a draft | `B53` |

## Decisions from the 0.3.0 request

| ID | Decision | Sections | Status |
|---|---|---|---|
| 1 | Signing before approval | 11.2, 11.3, 17 | Accepted for test builds (`Q1`). The owner confirmed this again on 2 January 2027 |
| 2 | Keep two independent organizations and two maintainers | 11.1, 11.2, 11.5 | Used in the draft |
| 3 | Program start and end with `main` | 8.4, 14.5, 16.3 | Used in the draft |
| 4 | Define the built-in names already used | 5.5 | Used in the draft |
| 5 | `Copy` and comparison lists | 6.1 `M12` to `M16` | Used in the draft |

## Decisions applied in 0.4.0

| ID | Decision | Sections | Status |
|---|---|---|---|
| L1 | Integer literal takes the expected type if it fits. Otherwise `E0202`. With no expected type it is `i32`. The literal takes that type directly. `T6` still holds. | 5.2 `T21`, 16.3 | Used in the draft |
| L2 | Every container must state its profile. Missing profile is `E0208`. Single-file tests may omit it and use `server`. | 4.1, 5.2 `T22`, 8.5 `D8`, 16.2 | Used in the draft |
| L3 | `Channel_Error` is `Timeout`, `Closed`, `Too_Large`, `Invalid_Message`. Last two only between containers. | 5.5, 7 `P18` | Replaced by `B50` |
| L4 | `Secret.new(x)` takes ownership. Named `Copy` variable is `E0304`. No function returns the content. Only bridges that accept `&Secret<T>` can use it. | 5.5, 6.1 `M20` | Used in the draft |
| L5 | Version 1 has no printing and no printing trait. `M8-1` is deferred. `M8-2` tests another part of `M8`. | 5.2 `T24`, 6.1 `M21`, 16.3 | Used in the draft |
| L6 | Channel types inside a container and between containers. | 7 `P16`, `P17` | Used inside a container. `B50` replaces the rest |
| L7 | `?` on `Result` or `Option` with the same return kind. No conversion. Other use is `E0201`. | 4.6 `G12` | Used in the draft |
| L8 | Slice `a[i .. j]` includes both ends. Empty if `j < i`. Bad index is `F-BOUNDS`. | 4.6 `G13` | Used in the draft |
| P1 | Linux builds are static PIE ELF. Xous format stays open. | 10.4 `L16`, 13.2 | Used in the draft |
| P2 | Linux version records use a TPM 2.0 authenticated file and a TPM counter. No TPM means `L4`. Xous storage stays open. | 10.4 `L17` | Used in the draft |
| P3 | Xous hosted mode is development only. Isolation unavailable. Release containers do not run in it. | 13.2, 17 | Used in the draft |
| P4 | Fuzz tests: at most 16 MiB per container parser. | 16.4 | Used in the draft |
| S1 | SHA-384, SHA3-256 and SHA3-512 stay in `S2`, with own `proposed` registry entries. | 9.2, 11.3, `crypto/registry.toml` | Used in the draft. Needs `Z3` approval. |
| S2 | OpenPGP slot message format and RFC 9580 packet pairs. | 12.4 `E10`, `E11` | Used in the draft. Needs `Z3` approval. |
| S3 | Recovery key text form. | 12.5 `U6` | Used in the draft. Needs `Z3` approval. |
| S4 | Software token is for tests only, OpenPGP key in a file, Argon2id. Release loader refuses it. | 10.4 `L18`, 12.5 `U13` | Used in the draft. Needs `Z3` approval. |
| R1 | Specification moved to `SPECIFICATION.md`. `README.md` is a short introduction. | 15, repository files | Used in the draft |
| C1 | CESS candidate algorithms added as `proposed`, except Classic McEliece 6688128 as `suspended`. | 11.3.1, `crypto/registry.toml` | Used in the draft. Needs `Z3` approval. |
| C2 | Seal policy fields, presence challenge rules, and seal command tables. | 12.1, 12.3, 12.5, 14.5.1 | Used in the draft. Needs `Z3` approval. |

## Decisions applied in 0.6.0

| ID | Decision | Sections | Status |
|---|---|---|---|
| B1 | An array or slice index may be any integer type or a range type. The value is checked. A negative or too large value is `F-BOUNDS`. This is not a conversion. | 4.6 `G14`, 16.3 | Used in the draft |
| B2 | Arrays, slices, `Vec<T>` and `String` have `len(&self) -> usize`. For `String` it counts bytes. | 5.5, 16.3 | Used in the draft |
| B3 | `Vec<T>` has `new`, `push`, `pop`, `get` and `clear`. `pop` and `get` return an `Option`. `get` returns a reference and follows `M4`. `push` without free memory is `F-POOL`. | 5.5, 16.3 | Used in the draft |
| B4 | `String` has `new`, `push_str`, `as_str` and `clear`. `push_str` without free memory is `F-POOL`. | 5.5, 16.3 | Used in the draft |
| B5 | `T17` stays. Porting folders use the container name. | 5.2 `T17`, examples | Used in the draft |
| B6 | Version 1 has no map type. A lookup can search a `Vec` of records. That search is slower. | 5.2 `T25`, 16.3 | Used in the draft |
| B7 | `segl verify` takes the default target from the host. On an unknown host, `--target` is required. | 10.4 `L22`, 16.4 `L-8` | Used in the draft. The container tool now matches `L22`. |

## Decisions applied in 0.7.0

| ID | Decision | Sections | Status |
|---|---|---|---|
| A1 | `segl verify-source` checks the container, then compares an unpacked source tree with `source_hash`. A difference is `L-SOURCE`. | 8, 9 `N14`, 10.4 `L24`, 14.5, 16.4 | Used in the draft. Tested with test keys. |
| A2 | `segl build` compiles library source from the verified container, never from an unpacked copy. | 8.2 `D9` | Built for test builds (`B89`) |
| C1 | `for` bounds and the loop variable share one type. | 4.4 `G15` | Used in the draft |
| C2 | `for x in v` over an array, slice or `Vec` gives a shared reference. | 4.4 `G16` | Used in the draft |
| C3 | A `&self` method may be called through `&mut`. | 6.1 `M22` | Used in the draft |
| C4 | `str` and `String` compare by bytes. | 6.1 `M15` | Used in the draft |
| C5 | Different range types may mix in arithmetic when the base types match. | 5.2 `T26` | Used in the draft |
| C6 | Function pointers, closures, `goto`, `volatile`, `async`, SIMD and reflection are not in version 1. | 5.2 `T27` | Used in the draft |

## Decisions applied in 0.9.0

| ID | Decision | Sections | Status |
|---|---|---|---|
| B8 | A container has exactly one specification file and one body file, named as `T17` says. Any other `.segl` file in the top folder is `L-SOURCE` in `verify-source` and `E0405` in the compiler. | 5.2 `T17`, 9 `N8`, 14.3, 16.3, 16.4 | Used in the draft |
| B9 | `T27` also lists metatables, Objective-C blocks and a host for scripts. | 5.2 `T27` | Used in the draft |
| B10 | Provisional choices `V19` to `V22` are accepted. | `docs/decisions.md` | Accepted |
| B11 | Packing programs and services waits until the compiler can build them. | 8, tool | Replaced by `B33` for programs. Services still wait. |
| B12 | Segl has its own compiler. It checks Segl, lowers it to SIR, and produces machine code. It does not translate Segl to Rust and does not need `rustc` to build a Segl program. The first compiler is written in Rust. Cranelift is the first machine-code generator, behind a small interface. The first target is `linux-x86_64`. | 1, 6.1 `M6`, 9 `N15`, 13, 14, 17 | Used in the draft. The old design is replaced. |
| B13 | `toolchain.rustc` is replaced by `toolchain.backend`, which holds the name and version of the machine-code generator. A library pack writes `none`. | 9.3 `N15` | Used in the draft. Sections 9 to 12 stay drafts (`Z3`). |
| B14 | Ownership is checked on SIR along every path. The new rules `M23` to `M32` do not conflict with `M1` to `M22` or with the current examples. `M30` and `Vec.get` need a reading, see `Q37`. `M28` uses `E0301`. `M30` uses `E0201`. | 6.1 | Used in the draft |
| B15 | The compiler program is `seglc` in `tools/segl-compiler`. Section 14.5 still names `segl` for check and build. | 14.5 | Used. Corrected by `B30`. |
| B16 | Section 14.2 said that a check follows the operation it guards. A check now comes before the operation. `T2` forbids storing a value outside its range, and an access outside an array or a division by zero cannot be undone afterwards. | 14.2 | Smallest correction |
| B17 | `tools/segl-compiler` uses Cranelift 0.134.4, because newer versions need a newer `rustc` than 1.94.0. | 14.1 | Replaced by `B32` |
| B18 | `unsafe` is allowed in bridge crates and in the runtime library `tools/segl-rt`. | 13.1 `R4` | Used in the draft |
| B19 | `seglc build` links with the `ld` found in `PATH`. It was tested with GNU ld 2.42. | 14.1 | Used. `Q34` answered in `B100` |
| B20 | The specification is 0.9.0 (draft). `seglc` and `segl-rt` use the same number. The container tool keeps 0.7.0, because it did not change. | 15.2 `Z6` | Replaced for the container tool by `B31`. |

## Decisions applied in 0.10.0

| ID | Decision | Sections | Status |
|---|---|---|---|
| B21 | `seglc` keeps using `ld` from `PATH` for now. The goal is that `seglc` later writes the finished program itself. `Q34` stays open. | 14.1 | Used |
| B22 | `seglc check --previous <specification file>` checks `C6`. Without a higher major version a `pre` may only be removed and a `post` may only be added. Anything else is `E0404`. Comparison is as in `V39`. New functions are not checked. Without the option, `seglc check` says `C6` was not checked. `C6-1` is stored. Answers `Q35`. | 6.2 `C6`, 14.5, 16.3 | Used in the draft |
| B23 | `Y1-1` uses a written type. There is no default error type. Answers `Q36`. | 5.5, 16.3 | Used in the draft |
| B24 | `M30` covers declared records and enums. `Option` and `Result` may hold a reference. Tuples and arrays may not (`E0201`). Answers `Q37`. | 6.1 `M30`, 14.2 | Used in the draft |
| B25 | `len` on `str` is its number of bytes. `STR-1` is stored. Answers `Q38`. | 5.5 | Used in the draft |
| B26 | `str` and `()` are `Copy`. `[T]` is used only behind a reference, and `&[T]` is `Copy`. `str` is a shared reference in every ownership rule and is counted with references for `M4`. A string literal lives for the whole program. `str` in a declared record, enum or `Vec` is `E0201`. Answers `Q39`. | 5.2 `T15`, 6.1 `M4`, `M12`, `M30`, `M33`, 14.2 | Used in the draft |
| B27 | `*r := value` is allowed for `&mut`. The old value is dropped after the new one is calculated. `&` gives `E0302`. | 4.6 `G11` | Used in the draft |
| B28 | `new` is a name only after `.` for the built-in functions. Programs cannot declare `new`. | 3.1 `X9`, 4.6 | Used in the draft |
| B29 | `V48` is removed. An unused reference is in use only where it is created. `M2-1` uses both references. `V30` to `V90` are accepted unless an answer here changes them. | 6.1 `M24`, 16.3 | Used in the draft |
| B30 | `seglc` has `check`, `emit-sir`, `test` and `build`. `segl` and `segl-test` have the container commands. `D9`, section 14.4 and `J2` now name `seglc build`. | 8.2 `D9`, 14.4, 14.5 | Used in the draft |
| B31 | The container tool and `seglc` take the Segl version from `tools/version.rs`. | 15.1, 15.3 | Used |
| B32 | `rust-toolchain.toml` pins Rust 1.101.0 and `tools/segl-compiler` uses Cranelift 0.139.1 for the whole group. Cranelift 0.134, which belongs to Wasmtime 47, does not get the fixes from GHSA-grwg-pjfq-cww7 and GHSA-wpp4-fx5c-2pjv. Both were fixed in Wasmtime 36.0.24, 48.0.11, 50.0.4 and 51.0.1. The first lets spill slot numbers wrap in functions with more than 2^24 spill slots. The second lets jump offsets wrap when a function or a whole body of code nears 2 GiB. | 14.1, `docs/releasing.md` | Used |
| B33 | `seglc build` writes a build record. `segl-test pack` packs programs into test containers. Services wait. `segl run` stays unsupported until the sandbox is decided. | 14.6, 16.8 | Used |
| B34 | A method may take `self` by value. | `M34` | Used |
| B35 | `f32` and `f64` are defined, with one fixed NaN pattern. | `T28` to `T31` | Used |
| B36 | `i128` and `u128` are supported. | `T32` | Used |
| B37 | `Duration` is supported. Overflow is a fault. | `T33` | Used |
| B38 | Generic functions and types with trait bounds. Each use becomes its own copy, with limits. | `T34` to `T37` | Used |
| B39 | The specification is 0.10.0 (draft). `seglc` and `segl-rt` use the same number. | 15.2 `Z6` | Used |

## Decisions applied in 0.11.0

| ID | Decision | Sections | Status |
|---|---|---|---|
| B40 | `V91` to `V128` are accepted. Answers `Q40`. `Q34` is unchanged. | `docs/decisions.md` | Used |
| B41 | Generic `impl` blocks and methods for generic records and enums, with the limits of `V128`. Generic traits stay unsupported. Answers `Q41`. | `T38` | Used |
| B42 | Compiler limits have codes `E1001` to `E1006` and refused packing has `E1101` to `E1105`. Answers `Q42`. | 14.3, 14.6 | Used |
| B43 | `segl new` is now `seglc new` and is built. | 14.5 `J1` | Used |
| B44 | The ownership checker has no catch-all arms, checks unreachable code and is followed by a second, separate check on finished SIR. | `docs/ownership-review.md` | Used |
| B45 | The Linux sandbox is accepted for test builds and programs without permissions only. `segl-test run` uses `tools/segl-loader`, which is added to `R4`. Answers `Q9` in part. | 13.1, 14.5, 14.7, 16.9 | Used |
| B46 | Channels are declared at container level. `channel(n)`, `Sender<T>` and `Receiver<T>` are withdrawn. `Closed` occurs only between containers. | 4.2, 5.5, `P4`, `P18` to `P21` | Used. `B50` withdraws `Closed` |
| B47 | Protected objects, tasks, `loop every`, `Instant`, channels and `select` are built for programs. A fault in a task ends the process. Other tasks stop when `main` returns. | `T39`, `P22` to `P32`, `J30` | Used |
| B48 | The specification is 0.11.0 (draft). `seglc`, `segl-rt` and `segl-loader` use the same number. | 15.2 `Z6` | Used |

## Decisions applied in 0.12.0

| ID | Decision | Sections | Status |
|---|---|---|---|
| B49 | `V129` to `V155` are accepted. Answers `Q43`. `Q9` and `Q34` are unchanged. | `docs/decisions.md` | Used |
| B50 | Version 1 has no channels between containers. Containers communicate only through service calls. `P17`, its tests, `P18-1` to `P18-3` and three `Channel_Error` variants are withdrawn. Answers `Q44`. | 5.5, `P17`, `P18`, `P33`, 16.3 | Used |
| B51 | The stored test policy also allows `Two_Tasks`. | `RUN-14` | Used |
| B52 | XMSS is the post-quantum signature. | 11.6, 11.7 | Used |
| B53 | The fixed cipher set is accepted as a draft. | 11.6 to 11.9 | Used |
| B54 | Encrypted disks with a key holder are drafted, simulated for tests and described in a manual. | 12.7, 8.3 | Used |
| B55 | The specification is 0.12.0 (draft). `seglc`, `segl-rt`, `segl-loader` and `segl-keyholder` use the same number. | 15.2 `Z6` | Used |
| B56 | Tools are GPL-3.0-or-later. `tools/segl-rt` and `examples/` are Apache-2.0 WITH LLVM-exception. The specification and documentation are CC-BY-4.0. The OIN logo is excluded. Answers `Q24` in part. | 15.4 | Used |

## Decisions applied in 0.13.0

| ID | Decision | Sections | Status |
|---|---|---|---|
| B57 | `V156` to `V176` are accepted, except `V158`, which `B59` replaces. `Q54` stays open until there is a real board. | `docs/decisions.md` | Used |
| B58 | A service call carries the types of the old `P17` list. Answers `Q45`. | `P34`, `P34-1` | Used |
| B59 | XMSS-SHAKE256_16_256 with 65,536 signatures. Answers `Q46`. | 11.7, 11.8 | Used |
| B60 | Camellia-256-XTS stays, with advice from a cryptographer before release use. Answers `Q47`. | `K27` | Used |
| B61 | AES is allowed only inside OpenPGP encryption and key files. Answers `Q48`. | `K15` | Used |
| B62 | Keys are identified by SHA3-512 over a purpose text and both public keys. Answers `Q49`. | `K26` | Used |
| B63 | Exception for outside platforms. A FIDO2 slot can't be alone in a group. Answers `Q50`. | `K15`, `E13` | Used |
| B64 | Presence checks use HMAC-SHA3-512. Answers `Q51` and closes `Q31`. | `U14` to `U17` | Used |
| B65 | CatKDF is the combiner. Answers `Q52`. | `K19` | Used |
| B66 | Disk messages need the FrodoKEM layer before real use. Answers `Q53`. | `DK10`, `DK11` | Used |
| B67 | Orderly shutdown, forced after 30 seconds. Answers `Q55`. | `DK15` | Used |
| B68 | ECDSA's origin is listed in `K15`. | `K15` | Used |
| B69 | Independent test vectors are accepted for test builds only. Answers `Q58`. | `K28` | Used in the draft |
| B70 | The tools use Botan 3.14.1 with its current fixes. Answers `Q59`. | `J31`, 11.8 | Used |
| B71 | Container format 2 with both signatures and SHA3-512, a separate confined helper, a separate test signer with stored XMSS state, and removal of format 1, Ed25519 and `crypto`. | 9, 10, 14.8, 16.4 | Used in the draft |
| B72 | The specification and the tools are 0.13.0 (draft). | 15.2 `Z6` | Used |

## Decisions applied in 0.14.0

| ID | Decision | Sections | Status |
|---|---|---|---|
| B73 | A broker for console and storage permissions is accepted for test builds only. This answers `Q9` in part. | 8.3, 14.9 | Used in the draft |
| B74 | No fuzzer. Fixed parser tests are used. | 16.4 | Used |
| B75 | `tests/containers/base.sbx` is the base container. Answers `Q30`. | 16.4 | Used |
| B76 | The small OpenPGP parser stays. An independent review by a person is required before release use. Answers `Q60`. | `K29` | Used in the draft |
| B77 | A release helper needs official vectors, an audit, XMSS storage that can't be rolled back, a token, and a pinned hash that covers all code. Answers `Q61`. | `K30` | Used in the draft |
| B78 | The old registry entries stay until section 12 has moved. Answers `Q62`. | `K24` | Used in the draft |
| B79 | `N-6` belongs to `verify-source`. `verify` says it did not check `source_hash`. A build that is not static PIE gives `L-TARGET`. Answers `Q63`. | `L23`, `J25` | Used in the draft |
| B80 | `V187` to `V204` are accepted. `V195` is overtaken by `V210`. | `docs/decisions.md` | Used |
| B81 | The specification and the tools are 0.14.0 (draft). | 15.2 `Z6` | Used |

## Decisions applied in 0.15.0

| ID | Decision | Sections | Status |
|---|---|---|---|
| B82 | The loader cleans the direct output of every program and still shows fault reports. Answers `Q64`. | `J27`, `J50` | Used in the draft |
| B83 | `storage.write` may reveal whether a file exists. Answers `Q65`. | `A9` | Used in the draft |
| B84 | A library may use `Console` and `Storage` when the program lists the same permission. Answers `Q66`. | `A4`, `A12` | Used in the draft |
| B85 | Each kind of access gets its own broker. No further broker is built now. Answers `Q9`. | `A11` | Used in the draft |
| B86 | `J52` is accepted. `V205` to `V228` are accepted, except that `V217` and `V219` are extended by `V229` and `V230`, and `V227` is overtaken by `J53`. | `docs/decisions.md` | Used |
| B87 | Three runtimes chosen by what the program uses. A replaced file keeps its access bits. Refused requests count. | `J45`, `J46`, `J49`, `J53` | Used in the draft |
| B88 | `Secret<T>` and `Console.read_secret` are built. | `M35` to `M41`, `F5`, `T50`, `J55` | Used in the draft |
| B89 | A program can use signed libraries in a test build of `seglc`. `seglc lock` writes `segl.lock`, and the build record and manifest list every library. | `D10` to `D22`, `N17`, `L26`, `J56` to `J63` | Used in the draft |
| B90 | The specification and the tools are 0.15.0 (draft). | 15.2 `Z6` | Used |

## Decisions applied in 0.16.0

| ID | Decision | Sections | Status |
|---|---|---|---|
| B91 | The `Crypto` module uses secrets. A program still cannot read the content of a `Secret<T>`. Answers `Q67`. | `M20` | Used in the draft |
| B92 | Protected objects and traits do not cross between containers in this version. Answers `Q68`. | `D20` | Used in the draft |
| B93 | `V229` to `V255` are accepted. | `docs/decisions.md` | Used |
| B94 | `verify` says what it checked about dependencies, an unknown library signer gives a warning, and `seglc lock` shows new libraries. | `L23`, `L27`, `J57` | Used in the draft |
| B95 | `seglc rebuild` builds a program again and compares it with a container. The build record and manifest hold the version and hash of `ld`. | `N18`, `J16`, `J19`, `J64` to `J73` | Used in the draft |
| B96 | Test builds have a `Crypto` module with its own broker. The format needs review by a cryptographer. | `A13`, `T51` to `T56`, `K31` to `K37`, `J74` to `J81` | Used in the draft |
| B97 | The specification and the tools are 0.16.0 (draft). | 15.2 `Z6` | Used |

## Decisions applied in 0.17.0

| ID | Decision | Sections | Status |
|---|---|---|---|
| B98 | Each sealed file is tied to one key by a check value. The format is `SEGLCRY2` and `SEGLCRY1` is removed. Answers `Q69`. The review by a cryptographer is still needed. | `K32` to `K35`, `K38` | Used in the draft |
| B99 | Passwords are used exactly as typed. This is taken up again before a second operating system is supported. Answers `Q70`. | `K34` | Used in the draft |
| B100 | `seglc` keeps `ld` and records its version and hash. A linker of our own is postponed. Answers `Q34`. | `J16`, `N18` | Used |
| B101 | `V256` to `V291` are accepted, except that the header of `V276` changes with `B98`. | `docs/decisions.md` | Used |
| B102 | `segl-crypto-vectors` is built only for tests. | `J80` | Used in the draft |
| B103 | `README.md`, the specification and the guides state that there has been no independent review. `docs/review-guide.md` helps reviewers. | Introduction, 15.3 | Used |

## Open questions

| ID | Question | Options | Recommendation | Sections | Status |
|---|---|---|---|---|---|
| Q1 | Test signing while algorithms are `proposed` | See `docs/proposals/test-signing.md` | Accepted for test builds | 11, 17 | Accepted for test builds |
| Q6 | What is `Usb_Error`? | Leave it undefined. Or accept the bridge proposal. | Accept `docs/proposals/bridges.md` after review | 13.1 | Waiting for the owner |
| Q21 | Default trust-policy path | Require `--policy`, or a system path | Keep `--policy` required | 10.4, 14.5 | Waiting for the owner |
| Q22 | Bridge interfaces | See `docs/proposals/bridges.md` | Accept USB and token interfaces after review | 13.1, 17 | Waiting for the owner |
| Q23 | GPU threshold and suitable GPU | Byte count and device list | Leave until step 11 | 14.4 | Waiting for the owner |
| Q24 | Xous tokens, post-quantum tokens, OpenPGP library, Codeberg AI rule, final name. Licences are answered (`B56`) | See specification section 18 | Keep the recommendations | 18 | Waiting for the owner |
| Q25 | Xous build file format | A cited Xous image form | Leave open until a cited source settles it | 10.4, 13.2 | Waiting for the owner |
| Q26 | Xous version-counter storage | On-chip counters | Leave open | 10.2, 10.4 | Waiting for the owner |
| Q27 | Argon2id parameters for the software test token | Memory, time and parallelism values | Choose values before the test token is built | 12.5 `U13` | Waiting for the owner |
| Q28 | Supervisor binary name and `reboot` behaviour | Name the binary and the reboot action | Name them before step 2 | 6.3, 8.5 | Waiting for the owner |
| Q29 | How a process finds a running service | Socket path or Xous name | Define one lookup rule per target | 7, 8.2 | Waiting for the owner |
| Q32 | Software test token file format | Path, salt storage and Argon2id encoding | Name the file format together with Q27 | 12.5 `U13`, 16.5 | Waiting for the owner |
| Q33 | Linux TPM object names | NV index, key handle and counter index | Name them before the Linux loader stores a version | 10.4 `L17` | Waiting for the owner |
| Q54 | How are pairing, the protected connection and storage of the disk message done on hardware? | See `docs/proposals/encrypted-disks.md` | Leave open until there is a real board | 12.7 | Waiting for the owner |
| Q56 | How are CatKDF inputs encoded, given that ETSI TS 103 744 lists none of brainpoolP512r1, FrodoKEM and HKDF-SHA3-512? | Fix an encoding with a cryptographer, or choose another combiner | Ask a cryptographer before sealing is built | `K19` | Waiting for the owner |
| Q57 | Which token computes HMAC-SHA3-512 for presence checks? | Custom token firmware, or no presence checks on ordinary tokens | Decide with real hardware | `U16` | Waiting for the owner |

Questions answered in 0.4.0: Q2, Q3, Q4, Q5, Q7, Q8, Q10, Q11, Q12 in part, Q13, Q14 for Linux, Q15 for Linux, Q16, Q17, Q18 for the memory limit, Q19 and Q20.

Questions answered in 0.10.0: Q35 to Q39 (`B22` to `B26`).

Questions answered in 0.11.0: Q40 to Q42 (`B40` to `B42`) and Q9 in part (`B45`).

Questions answered in 0.12.0: Q43 and Q44 (`B49`, `B50`) and Q24 in part (`B56`).

Questions answered in 0.13.0: Q31 and Q45 to Q53, Q55, Q58 and Q59 (`B58` to `B70`).

Questions answered in 0.14.0: Q30 and Q60 to Q63 (`B75` to `B79`) and Q9 in part (`B73`).

Questions answered in 0.15.0: Q9 and Q64 to Q66 (`B82` to `B85`).

Questions answered in 0.16.0: Q67 and Q68 (`B91`, `B92`).

Questions answered in 0.17.0: Q34, Q69 and Q70 (`B98` to `B100`).

## Conflicts and notes

- No 0.4.0 decision had to be left out because it conflicted with a rule that had to stay unchanged.
- The CESS ban was not applied, because the owner answered NO.
- No algorithm was set to `active`.
- No review was recorded as opened or confirmed.
- Classic McEliece 6688128 is `suspended`, as the work request asked.
- `covers_parameter_set` stays `false` until a maintainer checks the document.
- Recovery keys, seal MACs and other current formats still name SHA-256, HMAC-SHA-256 or ChaCha20-Poly1305. Those algorithms stay `proposed`, so a release tool still cannot use them until they are `active`. This is the same signing blocker as before. It is not a new weakening.
- `presence_key` is replaced by a key derived at unlock (`B64`).
- The software token is named, but Argon2id parameters and the file format are still open (`Q27`, `Q32`).
- Section 12 changes in this draft still need approval from two maintainers (`Z3`).
- The container tool now requires `--target` on an unknown host, as `L22` says.
- No language gap from the last session conflicted with an existing rule.
- The Linux sandbox for permissions other than console, storage and `crypto.use`, the bridge proposal, Xous format and Xous storage stay open.
- Release signing stays blocked. The project still has one maintainer, and no algorithm is `active`.
- Programs can be packed into test containers (`B33`). Services still wait (`B11`).
- Changes to specification sections 9 to 12 stay drafts (`Z3`). `N8`, `N15`, `N17` and `N18` are in section 9 and `L23`, `L26` and `L27` are in section 10.
- The old design, which translated Segl to Rust and used `rustc` to produce native code, is replaced. The owner decided that Segl must have its own compiler. Rules `V1` to `V3` are withdrawn and must not be reused.
- `T26-2` was stored with a `new i64` type, which `T5` refuses anyway. It now uses a range type whose base is `i64`. The expected result is unchanged.
- `C6`, `Y1-1`, `M30` and `STR-1` were gaps or conflicts in the specification. `B22` to `B25` close them.
- `segl new` moved to `seglc new` (`B43`).
- The fixed cipher set (`B53`) partly replaces the earlier NO to the CESS ban. Conflicts are listed in `docs/proposals/cipher-migration.md`.
- The withdrawn `Q1` is the specification rule. Question `Q1` in this file is a different item and stays.
- The simulated key holder has no FrodoKEM layer. `DK11` allows that only for tests.
- The simulator still compares an OpenPGP fingerprint, because its test key has no FrodoKEM half for `K26`.
- `P14` also encodes `str` and slices, which `P34` does not list.
- The simulated key holder uses algorithms outside the fixed set (`V169`, `V170`). It is test-only.
- `tools/segl-keyholder` depends directly on `pgp` 0.23.1, `rand` 0.10.5, `snow` 0.10.3 and `zeroize` 1.9, all MIT or Apache-2.0.
- Dependency licences were checked from `cargo metadata`. `tools/segl-container` no longer uses `minicbor`, `pgp` or `rand`.
- The published test keys are copied by design, so `K21` and `K22` cannot hold for them. Each test process starts its own XMSS state and reuses numbers.
- The release program has no helper, so `T-4` runs inside the test build.
- The 0.15.0 request asks that growing buffers leave no old copies. Under `M20` the content of a secret cannot grow. `M38` therefore covers a `Vec` that holds secrets and every buffer that grows in a program with secrets.
- Botan's C interface has no secret or associated data input for Argon2, which RFC 9106 section 5.3 needs. Only `segl-crypto-vectors` calls the C++ code. The broker's own path is compared with the `argon2` crate.
- No official test vector for HKDF with SHA3-512 was found. It is compared with the `hkdf` crate, which is weaker evidence.
- `argon2`, `chacha20poly1305`, `hkdf` and `sha3` are used only by the tests of `tools/segl-crypto-helper`.

## Owner's answers on test signing

These answers close every open point in `docs/proposals/test-signing.md`. The proposal is marked "Accepted for test builds".

| Point | Answer |
|---|---|
| Test mark | Required manifest field `purpose`, either `release` or `test`. Header flags stay 0. A missing or other value is `L-MANIFEST`. |
| Refusal | A test build refuses every container whose purpose is not `test`. A release build refuses every container whose purpose is not `release`. |
| Feature | Cargo feature `test-signing`, off by default. No command option, setting or environment variable can enable it in a built program. |
| Error | `L-PURPOSE`, exit code 3, at the end of loading step 4, after the signature and rules N1 to N7. |
| Test keys | `tests/keys/test-keys.toml`, compiled into the test program. |
| Pack | A test build writes `test`. A release build writes `release`. No option to choose. Packing stays unsigned. |
| Programs | `segl-test` and `segl`. Only `segl-test` has `sign`. |
| Policy | Required field `purpose`. Each program accepts only its own kind. A wrong value is `L-POLICY`. |
| One maintainer | No algorithm can become `active`, and no release container can be signed, until a second maintainer exists. |

## Provisional choices

These choices were easy to change later and did not weaken a security rule. Each one is the strictest simple option used in this draft. `V33` onward come from the compiler. Where one of them is not the strictest, the row says why.

| ID | Choice | Status |
|---|---|---|
| V1 | `--root-key` is a path to a public-key file. | Provisional |
| V2 | A policy key id is any text. Tests use `k1`. | Provisional |
| V3 | `sign` writes `<file>.sig`. | Provisional |
| V4 | `keys create` is a helper that exists only in the test build. It does not overwrite existing key files. | Withdrawn in 0.13.0 |
| V5 | An unsigned packed container has signature count 0. Verify refuses it with `L-SIG`. | Provisional |
| V6 | This draft packs libraries only. | Replaced by `B33` for test programs |
| V7 | The default target is `linux-x86_64`, `linux-arm64` or `linux-rv64` from the host architecture. On any other host, `--target` is required. A missing required `--target` is exit code 2. | Provisional. Replaces the old unknown-host guess. |
| V8 | Verify reads policy keys before step 3, because a signature from a key that is not in the policy is `L-SIG`. Policy purpose, policy signature, rules, threshold and revoked keys are applied in step 5. | Replaced by `L25` |
| V9 | `sign` refuses an unlisted key with `L-SIG` and exit code 3. | Provisional |
| V10 | A missing policy signature file is `L-POLICY`. | Provisional |
| V11 | Policy `keys` values are binary OpenPGP transferable public keys. | Provisional |
| V12 | `sign --key` takes the fingerprint text from section 10.4. | Provisional |
| V13 | `Vec.get` returns `None` for a bad index. It does not raise `F-BOUNDS`. Array and slice indexing still uses `F-BOUNDS`. | Provisional |
| V14 | `Vec.pop` on an empty vector returns `None`. | Provisional |
| V15 | `String.push_str` takes `str`. `String.as_str` returns `str`. | Provisional |
| V16 | `push` and `push_str` raise `F-POOL` in every profile when there is no free memory. | Provisional |
| V17 | There is no `String` constructor from `str` besides `new` and `push_str`. Tests build a string that way. | Provisional |
| V18 | A `Vec` is not indexed with `a[i]`. Ports use `get`. | Provisional |
| V19 | `verify-source` refuses any symbolic link or device under the checked folder, including a path that `N8` would leave out. | Accepted |
| V20 | Files that `N8` does not cover, such as `notes.txt`, `policy.cbor` and the `.sbx` file, are listed as not checked. | Accepted |
| V21 | `.gitattributes` uses `-text` for Segl source, build files and test data, so Git does not change line endings. | Accepted |
| V22 | VS-13 is tested by asking for the default target of an unknown architecture. This host is `x86_64`, so the process cannot pretend to be an unknown host. | Accepted |
| V23 | `verify-source` names the specification and body files from the signed container name with `T17`. It does not require the local folder name to match. | Provisional |
| V24 | `verify-source` names an extra top-level `.segl` file as `extra source file: <name>`. | Provisional |
| V25 | `segl pack` refuses an extra top-level `.segl` file with a usage error. | Provisional |
| V26 | A library pack writes `toolchain.backend` as `none`, because a library has no machine code. | Provisional |
| V29 | If the compiler cannot prove a use is safe, it refuses with the code of the rule that would be broken: `E0301`, `E0302` or `E0303`. `M32` itself names no new code. | Provisional |
| V30 | A source file may be at most 1 MiB. Nesting may be at most 256. Blocks, brackets, patterns, types, unary operators, each operator in a chain and each postfix step count. A larger file or deeper nesting is refused. The specification names no error code for these limits. | Accepted. `B42` adds codes |
| V31 | After `.`, the keyword `new` is accepted as a name, because section 5.5 uses `String.new` and `Vec.new`. Other keywords after `.` are `E0001`. | Replaced by `B28` and `X9` |
| V32 | A column counts Unicode scalar values, starting from 1. | Accepted |
| V33 | `T25-1` and `T27-1` put the unknown type in a function parameter. `T25-1` writes `Map<str, i32>`. | Accepted |
| V34 | A file given to `seglc` that sits beside `segl.toml` loads the whole folder. Without `segl.toml`, `x.segl` and `x.spec.segl` are paired and `W1` to `W3` do not apply (`W8`). | Accepted |
| V35 | A missing path is exit code 2. Errors with no code in section 14.3, such as a bad `segl.toml`, `break` outside a loop and compiler limits, have a position and exit code 1. Faulty SIR is exit code 5. | Accepted. `B42` adds codes for limits |
| V36 | `segl.toml` is read in a small subset: one key per line, double-quoted text, and `targets` on one line. A missing specification or body file in a folder is `E0405`. | Accepted |
| V37 | Built-in type names and the names of section 5.5 that stand alone cannot be declared. Methods cannot be named `from` or `try_from`. A second `profile`, a repeated test name, and the same local name twice in one block are `E0102`. An inner block may reuse an outer name. | Accepted |
| V38 | A fully defined type or a trait in the specification needs no copy in the body. A copy must be identical. Constants and `impl` blocks must be repeated in the body. Signatures must match exactly, parameter names included. | Accepted |
| V39 | `C5` compares syntax trees and ignores positions, comments and spacing. | Accepted |
| V40 | A range whose low bound is above its high bound, an empty enum, a negative array length, and a type that contains itself are `E0201`. | Accepted |
| V41 | A `record layout` uses `u8`, `u16`, `u32` or `u64`. Each field is an unsigned integer at least as wide as its bits. Bit positions include both ends. A bit position outside a layout is `E0205`. A valid layout and a valid delta are not supported yet. | Accepted |
| V42 | Constants may be integers, `bool` or `str`, built from literals, other constants and `+ - * / %`. Overflow in a constant is `E0202` and division by zero is `E0201`. | Accepted |
| V43 | A value may be at most 1 MiB, counting 8 bytes per scalar, and a type may nest at most 64 levels. | Accepted |
| V44 | `Option` and `Result` may hold references. Tuples and arrays may not. | Replaced by `B24` |
| V45 | References in a `Vec`, slices of references, and references to a value that holds references are `E0201`. | Accepted |
| V46 | Only the types in `M12` to `M14` are `Copy`. Tuples, arrays, `Option`, `Result` and `Range_Error` are moved. | Changed by `B26` |
| V47 | A `str` is followed like a shared reference. | Replaced by `B26` |
| V48 | Removed. A named reference that is never used stayed in use until the end of its block. | Removed by `B29` |
| V49 | A reference that outlives its value is `E0303`, also when the value is dropped at the end of a block. | Accepted |
| V50 | Changing a value that is not `mut`, or using `&` as `&mut`, is `E0302`. Parameters and loop variables cannot be reassigned. | Accepted |
| V51 | A `&mut` value used where a reference type is expected is reborrowed, and may become `&`. Elsewhere it is moved. This lets one `&mut` be passed to several calls in turn. | Accepted |
| V52 | `let r := &f()` keeps the temporary value until the end of the block. Other temporaries end with their statement. | Accepted |
| V53 | Assigning to a moved variable makes it usable again. Moving a part out of a tuple, an element or a reference is `E0301`, as `M28` says for fields. A pattern may take the parts of a whole owned value. | Accepted |
| V54 | The checker reports the first ownership error in each function, preferring one that needs no second turn of a loop. After 1000 rounds it refuses with `E0302`. | Accepted |
| V55 | A reborrow may be used beside its ancestors only when they are its ancestors on every path. When a loop puts two reborrows both above and below each other, using one while the other is in use is `E0302`. | Accepted |
| V56 | A `for` loop borrows its collection for the whole loop. A `match` guard borrows the matched value. In a comparison, a left operand that is not `Copy` is borrowed while the right one runs (`G4`). | Accepted |
| V57 | `match` on a reference matches the referenced value and can bind only `Copy` parts. Arms with guards do not count for coverage. Integers and `str` need a catch-all arm. A `let` pattern that can fail is `E0203`. | Accepted |
| V58 | A function that can reach its end without a value is `E0201`. An `if` with `else` or a `match` that returns everywhere, and a `loop` without `break`, count as returning. | Accepted |
| V59 | `for i in a .. b` with `a > b` runs zero times. | Accepted |
| V60 | Integer division truncates toward zero and `%` has the sign of the left side. `%` on a range type has the base type, like `T14`. The smallest signed value divided or taken modulo `-1` is `F-OVERFLOW`. Negating an unsigned value is `E0201`. | Accepted |
| V61 | A shift by a negative count or by the width or more is `F-OVERFLOW`. So is a left shift that loses bits. A right shift keeps the sign. Bit operators take only plain integers. | Accepted |
| V62 | Arithmetic on a `new` type gives the same `new` type, and a result outside its range is `F-RANGE` at once. `T14` would give the base type, which could not be stored back under `T5`. | Accepted |
| V63 | A value of the base type may be stored in a range type with a check. A comparison needs the same type on both sides. | Accepted |
| V64 | `T.from` exists when every value of the source type fits `T`. `from` and `try_from` work between all integer, range and `new` types. A literal argument is `i32`. | Accepted |
| V65 | A literal or literal-only operand takes its type from the other operand. `None` and `[]` need an expected type. `?` passes the function return type on as context, which `G12-2` needs. | Accepted |
| V66 | `Vec.new()` without an expected type takes its element type from a later `push` or use. Otherwise it is `E0201`. `VEC-1` needs this. | Accepted |
| V67 | `&[T]` is a shared slice and `&mut [T]` is a mutable one. `&array` is accepted as `&[T]` and `&mut array` as `&mut [T]`. `a[i .. j]` is a shared slice. Indexes start at 0. | Changed by `B26` |
| V68 | `impl` is allowed only for types declared in the container. A missing, extra or different trait method is `E0402`. `self` must come first. | Accepted |
| V69 | In a file without a specification, every function counts as public for `C1`. Methods of a public trait are public. | Accepted |
| V70 | For `C1`, a function can change a record when it returns one or reaches one through `&mut`, directly or nested. Invariants are checked before `post`, inner records first. An invariant names fields directly. | Accepted |
| V71 | `&mut`, a call of a `&mut` method, and `?` in a contract are `E0401`. Moving a value in a contract is `E0301`. `old` inside `old` is `E0201`. | Accepted |
| V72 | A fault report is one line: `code container version file:line:column`. A file without a specification reports version `0.0.0`. | Accepted |
| V73 | More than 10000 nested calls is `F-POOL`. | Accepted |
| V74 | `fn main() -> ()` is `E0903`, because `W1` says `main` returns nothing. | Accepted |
| V75 | Tests that need `segl.toml` or two files live in `tests/projects/<ID>/`. The line `-- main: 0`, `1` or a fault code gives the result of `main`. | Accepted |
| V76 | `seglc test` starts one child process per test and selects it with the variable `SEGLC_TEST`. A file without tests is exit code 1. | Accepted |
| V77 | SIR adds `make`, `slice`, `len`, `is_variant`, `convert`, `end` and the bit operations. `and` and `or` become branches (`G3`). | Accepted |
| V78 | `seglc build` writes the program to `<folder>/<container name in lower case>`. It replaces an existing ELF file there and refuses any other existing path. | Accepted |
| V79 | `seglc build` refuses a single file and a library with exit code 1. It needs every target in `segl.toml` to be supported (`J2`). | Accepted |
| V80 | A built program exits with 0 after a normal end, 1 after `Err` and 1 after a fault, as `W10` says for `segl run`. The fault report goes to standard error. Command-line arguments are ignored. | Accepted |
| V81 | A missing `ld` is exit code 1. A failing `ld` is an internal error, exit code 5. | Accepted |
| V82 | Native code stores each scalar in 8 bytes. An enum starts with an 8-byte tag. Functions that cannot be reached are left out. | Accepted |
| V83 | The runtime reserves 1 GiB of address space for the stack. Running out of it is `F-POOL`. A function with more than 64 MiB of local values is not supported yet. | Accepted. `V101` replaces the 64 MiB limit |
| V84 | The runtime applies relative relocations itself at start-up. Any other relocation, or a panic in the runtime, ends the process with exit code 5. | Accepted |
| V85 | The compiler tests link each test file once with `segl_compiler::native::link_tests` and select a test by argument. `seglc test` still uses the interpreter. | Accepted |
| V86 | One `Vec` holds at most 67108864 elements and one `String` at most 67108864 bytes. More is `F-POOL` in the interpreter and in native code. Native code also raises `F-POOL` when the system refuses memory. | Accepted |
| V87 | Native `Vec` and `String` buffers start at 4 items and double. `clear` keeps the buffer. Small freed blocks are reused, and blocks over 128 KiB go back to the system. | Accepted |
| V88 | A SIR store into a field, an element or a referenced value drops the old value. A store into a whole slot needs a `drop` first. The SIR checker refuses a copy of a value that owns memory. | Accepted |
| V89 | The interpreter and the test runtime treat memory left at the end of a function or test as an internal error. A fault frees nothing (`F2`). | Accepted |
| V90 | `seglc pack`, `seglc build <path> --accel gpu` and `seglc build <path> --target T` answer `not supported yet` at line 1, column 1. Other extra arguments stay exit code 2. | Accepted |
| V91 | `--previous` may stand before or after the path. The note that `C6` was not checked goes to standard error with exit code 0. | Accepted |
| V92 | `--previous` refuses a previous file that is not a specification file, names another container, or has a major version that is not a decimal number below 2^64. It also refuses a check without a specification file. These errors have no code (`V35`). | Accepted |
| V93 | For `C6`, methods are matched by `impl` header and name. The order of contracts does not matter. A lower major version counts as not higher. `E0404` points at the added or changed contract, or at the function when a `post` was only removed. Invariants and changed signatures are not compared. | Accepted |
| V94 | A project test names its previous file with the line `-- previous: <path>`. The file sits in a subfolder, because of `N8`. | Accepted |
| V95 | `[T]` without a reference is `E0201`. `a[i .. j]` gives `&[T]`. | Accepted |
| V96 | `V45` also covers `str`: a reference to a value that holds `str` and a slice of `str` are `E0201`. `str` in a tuple or an array is `E0201` under `M30`. | Accepted |
| V97 | For `M4`, an `Option` or `Result` parameter that holds a reference or `str` counts as one reference parameter. | Accepted |
| V98 | Any use of `new` as a name other than `Vec.new`, `String.new` and `Secret.new` is `E0001`, reported by the parser. | Accepted |
| V99 | `+=`, `-=`, `*=` and `/=` also work through `*`, because `G10` applies an operator and stores the result. | Accepted |
| V100 | `tools/version.rs` is the one shared place for the Segl version. The `Cargo.toml` of the container tool keeps its own crate version 0.7.0. | Accepted |
| V101 | `seglc build` refuses a function with a stack frame over 16 MiB, more than 200000 instructions or more than 8 MiB of machine code, and a program with more than 256 MiB of machine code. The error has no code (`V35`) and names the function. The interpreter has no such limit. | Accepted. `B42` adds a code |
| V102 | The build record is `<stem>.build` with the fixed eight-line form in `J16` and a `format` key. | Accepted |
| V103 | Packing a program accepts exactly one target in `segl.toml`. A refusal has no error code and uses exit code 2. | Accepted. `B42` adds a code |
| V104 | The program is stored at `builds/<target>/<stem>`. `toolchain.backend` is `cranelift <version>`. | Accepted |
| V105 | Only `segl-test` packs programs. Programs with permissions, dependencies, bridges or the `embedded` profile are refused. | Accepted |
| V106 | `seglc build` now fails when the source tree breaks `N4` or holds a symbolic link. | Accepted |
| V107 | The tests for section 14.6 are `PB-1` to `PB-10` in `tools/segl-compiler/tests/pack.rs`. They call the container tool as a library and use the stored test policy `tests/keys/test-policy.cbor`. | Accepted |
| V108 | `self` by value is an immutable parameter. It is moved before the other arguments are evaluated. A contract that would move it is `E0301`. | Accepted |
| V109 | A method that takes `self` by value cannot return a borrowed reference or `str`, even from another parameter. | Accepted |
| V110 | A float literal without context is `f64`. An integer literal in a float context is `E0201`. | Accepted |
| V111 | `%` on floats, float `for` bounds and float literals in patterns are `E0201`. | Accepted |
| V112 | Float overflow gives infinity. Float division by zero is `F-DIVZERO`, following `T10`. | Accepted |
| V113 | NaN results use `0x7fc00000` and `0x7ff8000000000000`. | Accepted |
| V114 | `try_from` involving a float accepts only exact values. A fraction is `Err`. | Accepted |
| V115 | A SIR instruction `fbits` reads the bits of a float. Only the compiler tests use it. | Accepted |
| V116 | Float constants are literals or other constants. Float arithmetic in constants is not supported yet. | Accepted |
| V117 | A range bound outside `i128` is `E0202`. | Accepted |
| V118 | Conversion between 128-bit integers and floats is not supported yet. | Accepted |
| V119 | Machine code does 128-bit arithmetic in the runtime `tools/segl-rt`. | Accepted |
| V120 | `Duration` is an unsigned 64-bit count of nanoseconds. A result below zero is `F-OVERFLOW`. | Accepted |
| V121 | `Duration` has only `+`, `-` and comparisons. It has no conversions and cannot be a `for` bound. | Accepted |
| V122 | Type arguments are inferred from the expected result first, then from arguments, with context-dependent arguments and literals last. The first type found wins. | Accepted |
| V123 | A type argument cannot be a reference, a `str`, or hold one (`E0201`). | Accepted |
| V124 | A type parameter cannot reuse a built-in or declared type name (`E0102`). `main` cannot be generic (`E0903`). | Accepted |
| V125 | A generic body is checked once on its own. Without a bound, a type parameter has no operators, no comparison and no methods. | Accepted |
| V126 | Copies of generic types are never `Copy`. | Accepted |
| V127 | Generic traits, impls and methods, `impl` for a generic type, invariants on generic records and generics on other kinds of types are not supported yet. | Accepted. `B41` replaces it for generic `impl` blocks |
| V128 | Limits: 1000 copies, 32 levels of nesting and 10000 parts in one copied type. The error has no code. | Accepted. `B42` adds a code |
| V129 | A generic `impl` names each of its type parameters once, in order, as the arguments of the type. It repeats the bounds of the type. | Accepted |
| V130 | Two methods with the same name for one generic type are `E0102` even when their bounds differ. Calling a method whose `impl` bounds are not met is `E0201`. | Accepted |
| V131 | Methods with their own type parameters and `impl Copy` for a generic type are not supported yet. | Accepted |
| V132 | Compiler limits use `E1001` to `E1006` and refused packing uses `E1101` to `E1105`. Other errors without a code, and refusals before the tool knows it packs a program, stay without one. | Accepted |
| V133 | `seglc new` writes version `0.1.0`, `profile server`, target `linux-x86_64` and empty `tests/` and `assets/` folders. It leaves out `segl.lock`, which `J19` refuses. | Accepted |
| V134 | Unreachable code is ownership-checked from the state just before `return`, `break` or `continue`, or from the head of a `loop` without `break`. Several exits are joined. | Accepted |
| V135 | A failure of the second SIR check is an internal error with exit code 5. A repeated `drop` of an emptied slot is allowed. | Accepted |
| V136 | The interpreter counts one allocation for each `Vec` or `String` buffer from its first growth until it is freed. A leak is an internal error. | Accepted |
| V137 | `segl-test run` refuses a verified container that it cannot start with exit code 2 and no code. This includes profile `embedded`, entries in `hardening_off` and two builds for one target. | Accepted |
| V138 | A sealed container given to `segl-test run` gets the same refusal as in `verify`, which is `L-HEADER`. | Accepted |
| V139 | Sandbox limits: 4 GiB of address space, no new processes, `RLIMIT_CORE` of 1. `mmap` and `mprotect` allow only the arguments `tools/segl-rt` uses. | Accepted |
| V140 | A sandbox violation, a signal or an unexpected exit code of the program is exit code 5 in `segl-test run`. | Accepted |
| V141 | The loader rules are in section 14.7, so that sections 9 to 12 stay unchanged. `L7` logging and the secure boot report of section 10.1 are not done. | Accepted |
| V142 | `P3` also refuses a call from a protected object to itself. `P3` and `C3` follow calls through other functions. Channels, `select` and `loop every` count for `C3`. | Accepted |
| V143 | A function of a protected object needs `&self` or `&mut self` and cannot return a reference. Arguments are evaluated before the lock is taken. Invariants are checked when it returns. | Accepted |
| V144 | Start values of protected fields may also be `Vec.new()`, `String.new()` and constructors made of constants. | Accepted |
| V145 | Each `test` block starts with new protected objects and empty channels. | Accepted |
| V146 | Protected objects, tasks and channels in a specification file, a library or a service are not supported yet. | Accepted |
| V147 | `Instant.now()` reads the clock. `Instant + Duration` and `Instant - Instant` are the only arithmetic. Reading the clock in a contract is `E0401` (`T39`). | Accepted |
| V148 | A task ends with its body. Too much stack use is `F-POOL`. Default stack 8 MiB, at most 64 tasks and 1 GiB together, `stack 0` is `E0202`. `priority` is ignored on Linux (`P26`, `P27`). | Accepted |
| V149 | `loop every` evaluates `d` once and starts at once. A constant 0 is `E0202`. It is allowed outside tasks too (`P28`). | Accepted |
| V150 | Each `test` block runs with the tasks of its container (`P29`). | Accepted |
| V151 | The interpreter runs one task at a time and changes task at each protected call, wait or after a fixed number of instructions. Its clock moves only when every task waits. | Accepted |
| V152 | An ELF note selects the longer allowlist for programs with tasks. The runtime itself forbids `clone` before `main` (`J30`). | Accepted |
| V153 | Channels keep their order. A timeout of 0 tries once. Capacity below 1 is `E0202`. Above 65536, or more than 16 MiB for all channels, is `E1003` (`P30`). | Accepted |
| V154 | In `select`, `receive()` takes no arguments, the pattern binds `T`, and the first ready `when` wins (`P31`). | Accepted |
| V155 | `Channel_Error` is `Copy`. A user variant of the same name is allowed and wins when no type is expected (`P32`). | Accepted |
| V156 | `P17` and `P17-2` are withdrawn whole, although `P17-2` named a service function. `P13` to `P15` stay for service calls. A withdrawn variant is an unknown name (`E0101`). | Accepted |
| V157 | The formats in sections 9, 10 and 12 stay as they are during the transition. `Q2`, `Q3` and `Q5` are withdrawn with `Q1`. | Accepted |
| V158 | XMSS-SHAKE_16_512 is chosen for its strength and 65,536 signatures. | Replaced by `B59` |
| V159 | Signed bytes are purpose text, a zero byte, header and manifest. The policy is signed the same way, and one policy entry binds a key pair. | Accepted |
| V160 | The OpenPGP signature uses SHA-512. FrodoKEM uses the standard variant. HMAC-SHA3-512 is added for the header MAC. | Accepted |
| V161 | Registry fields `cipher_set` and `opened`. SHA-384 and SHA-512 are `openpgp-only`. Other old entries are `outside`. | Accepted |
| V162 | A second root pair on a separate device replaces a lost root XMSS key. | Accepted |
| V163 | The combiner is left open. | Accepted |
| V164 | Encrypted disk rules use the prefix `DK` in section 12.7. | Accepted |
| V165 | The key password is typed on the loading device and sent inside the protected connection. | Accepted |
| V166 | After an alarm no key is accepted until reset. Pairings survive power loss. | Accepted |
| V167 | The host checks every second and counts two missed checks as loss. The default for a system disk is `shutdown`. | Accepted |
| V168 | Names `disk.control`, `Encrypted_Disk`, `Disk_State` and `Disk_Error`. The disk name is required. | Accepted |
| V169 | The simulator uses brainpoolP384r1 as a test-only stand-in and accepts GnuPG OCB packets. | Accepted |
| V170 | The simulator connection is test-only Noise with X25519, ChaCha20-Poly1305 and BLAKE2b. | Accepted |
| V171 | Simulator protocol details: status bytes 0 and 1, 16 KiB frames, `lock` only when loaded. | Accepted |
| V172 | `tools/build_record.rs`, `tools/version.rs` and all of `tests/` are GPL-3.0-or-later. | Accepted |
| V173 | `crypto/`, `AGENTS.md`, `CLAUDE.md` and the root configuration files are CC-BY-4.0. | Accepted |
| V174 | Material from `seglc` placed in its output is available under Apache-2.0 WITH LLVM-exception. | Accepted |
| V175 | No rights are claimed in the starter text of `seglc new`, and it carries no licence. | Accepted |
| V176 | The copyright notice names "The Segl contributors". Licences are listed in section 15.4. | Accepted |
| V177 | `P34` covers parameters and results and allows `()` as a result. `seglc` does not enforce it yet. | Provisional |
| V178 | XMSS-SHAKE256_16_256 has its own row in `K15`, because NIST defined that set. | Provisional |
| V179 | Byte layout and text form of the key identifier in `K26`. Since 0.13.0 `D5`, `N11`, `L7` and `L12` use it. | Provisional |
| V180 | Registry entries `CatKDF-HKDF-SHA3-512`, `AES-OpenPGP` and `XTS-AES`. | Provisional |
| V181 | A group of only FIDO2 slots is also refused (`E13`). | Provisional |
| V182 | `U9` to `U12` and their tests are withdrawn. `presence` replaces `presence_key` and `key_id` replaces `fpr`. | Provisional |
| V183 | CatKDF takes the ECDH secret first. The encoding of its inputs stays open. | Provisional |
| V184 | A missing official test vector counts as a failed library check. | Replaced for test builds by `B69` |
| V185 | The trial uses two test programs with Botan 3.7.1 and 3.14.1, and keeps its vectors in `tools/segl-crypto-trial/tests/vectors/` under their own licences. | Provisional |
| V186 | The version stays 0.12.0 until the new signatures are built. | Replaced by `B72` |
| V187 | A small strict OpenPGP parser (`S6`) with `sha2` 0.11.3. ECDSA is verified in the Botan helper and GnuPG signs. This avoids a fork of Sequoia. | Accepted |
| V188 | `sigs_len` is fixed at 32,768. At most 8 entries, each with an OpenPGP part of at most 512 bytes (`B5`, `S7`). | Accepted |
| V189 | Names `segl-manifest-2`, `segl-policy-2`, `segl-build-2`, `sha3_512`, `manifest_sha3_512` and `program_sha3_512`. | Accepted |
| V190 | Policy entries hold raw key bytes. The root key file is `SEGLKEY2` and both keys. A shared half is refused (`L13`). | Accepted |
| V191 | The policy signature is one entry in the layout of section 9.2 (`L10`). | Accepted |
| V192 | `L15` also checks `SHA3-512` and `SHA-512` and their `cipher_set` marks. | Accepted |
| V193 | The release program has no helper and refuses every signature (`K28`). | Accepted |
| V194 | Helper messages, one request per process, a 10-second limit and remembered accepted inputs (`J32`). | Accepted |
| V195 | The helper confines itself without namespaces, because it is dynamically linked. The caller checks the filter (`J33`). | Accepted |
| V196 | The build pins the SHA3-512 of the helper and the signer. They run from a sealed `memfd` (`J34`). | Accepted |
| V197 | Commands and default state folder of `segl-test-signer`. `sign` takes `--state` and `manifest` writes the bytes for the OpenPGP part. | Accepted |
| V198 | A second state file, the witness, and the lower limits in `J37`. `first_number` is 4096. | Accepted |
| V199 | `tests/containers/` holds the base container and stored signatures. A missing ordinary signature is made live. | Accepted |
| V200 | CBOR nesting is limited to 32 levels. | Accepted |
| V201 | `Q-1` to `Q-3` are rewritten for format 2. `S-3` to `S-5` change the hash byte, because GnuPG does not make those signatures. | Accepted |
| V202 | `seglc build` may replace a build record of the first format. | Accepted |
| V203 | `K4` facts are comments in the registry. The old entries stay (`K24`). | Accepted |
| V204 | `docs/releasing.md` compares SHA3-512 hashes. | Accepted |
| V205 | The new loading step is numbered 2a, so that other steps keep their numbers. A refused algorithm or a missing helper stays `L-SIG` there. | Accepted |
| V206 | `S6` accepts only the exact form GnuPG 2.4.4 writes, and the unhashed issuer must repeat the end of the hashed fingerprint. | Accepted |
| V207 | A container is at most 256 MiB. A larger file, or one that is not a regular file, is `L-HEADER` (`B6`). | Accepted |
| V208 | `N-6` expects `L-SOURCE`, the code of `N14`. | Accepted |
| V209 | `L-3` is checked by `segl-test run`. A build with writable code keeps exit code 2. | Accepted |
| V210 | The helper is linked as static PIE with glibc and libstdc++. It forks one child into its namespaces, and the caller checks that child. | Accepted |
| V211 | The largest CBOR map must be read within 5 seconds. `PS-3` runs with 256 MiB of address space. | Accepted |
| V212 | Area names use 1 to 64 of `a-z`, `0-9` and `_`, start with a letter, and a program has at most 16. A repeated permission is refused. | Accepted |
| V213 | A missing, unlisted or unusable area is `L-SANDBOX`, the code of loading step 10. | Accepted |
| V214 | The connection is a Unix stream socket at descriptor 4. The request and answer formats and the 13 statuses are in `J42` and `J43`. | Accepted |
| V215 | Limits: 1 MiB per file, 64 KiB per console write or line, 1024 bytes per name, 256 MiB, 1,000,000 requests and 1,000 written files per run. | Accepted |
| V216 | File names also refuse `.`, control characters and the prefix `.segl-`, which the broker uses for temporary files. | Accepted |
| V217 | Files with more than one hard link and mount points inside an area are refused. New files get mode `0600`. The broker creates no folders. | Accepted |
| V218 | Console output also replaces direction marks and line separators. Each line starts with `| ` and each write ends a line. | Accepted |
| V219 | For programs with a broker, direct output on descriptors 1 and 2 is cleaned and sent to standard error, at most 1 MiB. | Accepted |
| V220 | The timeout does not interrupt a file operation. A damaged request gives exit code 5. | Accepted |
| V221 | The modules are `Console` and `Storage`, with one shared error type `Io_Error`. Every call, also a file call, takes a timeout. | Accepted |
| V222 | The area in a `Storage` call is a literal, so that the compiler can check it. | Accepted |
| V223 | `String.from` and `push` turn values into text. `byte` reads one byte, because the example needs to look inside text. | Accepted |
| V224 | New codes `E0305` and `E0604`. `seglc` has no `Secret<T>` yet, so `M21` is not tested. | Accepted |
| V225 | Tests fill and read the imitation with `test_input`, `test_output` and `test_file`. The imitation has no folders and holds 256 files and 16 MiB. | Accepted |
| V226 | `segl-test pack` reads `requires` only in one fixed one-line form and sorts the permissions. | Accepted |
| V227 | Programs that use the broker, or turn integers into text, get a runtime with the note for tasks, so that the older runtimes stay unchanged. The loader marks a program with a broker by the fixed program name `segl-broker`. Libraries and services cannot use these permissions yet. | Accepted |
| V228 | The stored test policy also allows `Notes`, and `tests/containers/base.sbx` was made again with the new version. Without an expected type, a bare `Timeout` still means `Channel_Error`. | Accepted |
| V229 | After 1 MiB of direct output the loader keeps the last 4096 bytes and shows them unless the program exits with 0. | Accepted |
| V230 | The broker sets the kept mode with `fchmod`, which its filter allows only for values up to `0777`. The limit of requests is checked before the permission. | Accepted |
| V231 | The basic and task runtimes each have a second object with the code for numbers as text, and the task runtime one with the broker code. The system calls stay the same, and older programs keep their bytes. | Accepted |
| V232 | The explanation of `S8` is added by the command line. The library returns the same codes as before. | Accepted |
| V233 | `T` in `Secret<T>` is limited to integers, range and `new` types, `bool`, `String`, and arrays or `Vec` of the simple ones. A type parameter is refused. | Accepted |
| V234 | `E0304` also covers parts of a variable and expressions that read one outside a nested call (`M36`). | Accepted |
| V235 | Secrets compare with `==` and `!=` only. Unequal lengths answer at once. Records and enums that hold a secret cannot be compared (`M37`). | Accepted |
| V236 | In a program with secrets every freed or grown heap buffer is overwritten. Each of the three runtimes has a further object for this, with the same system calls. | Accepted |
| V237 | `E0305` covers every argument of `Console` and `Storage` and `push_str` (`M39`). | Accepted |
| V238 | `Console.read_secret` has the parameters of `read_line` and is operation 6. The broker turns off the interrupt, quit and suspend keys while it reads, and drops a partial line after a timeout (`J55`). | Accepted |
| V239 | Before any end of a program with secrets the runtime overwrites the whole heap, the used stacks and all shared data (`F5`). | Accepted |
| V240 | Only a test build of `seglc`, made with `--features test-signing`, accepts `use`. It links the verification code of the container tool (`D10`, `J56`). | Accepted |
| V241 | A library must have profile `server` and hold exactly its source tree. Its manifest must agree with the source. Libraries with bridges or hardening turned off are `E0701` (`D11`, `D12`). | Accepted |
| V242 | A build has at most 16 libraries in chains of at most 8. Two containers with one name are `E0701`. Cycles are found by name (`D13`). | Accepted |
| V243 | `segl.lock` lists indirect libraries too and has one exact form. A missing, extra or different entry is `E0701` (`D14`). | Accepted |
| V244 | Names of a library are always written in full, also variants in patterns. A bare variant in a pattern is `E0201`. Types of an indirect library are closed (`D15`). | Accepted |
| V245 | Only the specification file is public. A `private` type of a library must be a record or an enum and cannot be compared from outside (`D16`, `D18`). | Accepted |
| V246 | Each container needs its own `requires` clauses for its calls and for those of the libraries it uses (`D17`). | Accepted |
| V247 | Generics cross the border. `test` blocks of a used library are checked but not run. A fault names the library (`D19`, `D22`). | Accepted |
| V248 | Libraries have no protected objects, tasks or channels. `impl` blocks and traits stay inside their container (`D20`). | Accepted |
| V249 | The name of a used library cannot be used for anything else in the using container (`D21`). | Accepted |
| V250 | `--allow-new-signer` and `--allow-downgrade` name one library each. The same version with another hash is always refused (`J57`). | Accepted |
| V251 | `segl-test pack` packs libraries strictly and does not compile them. Files outside the source tree are left out, as `N8` says (`J58`). | Accepted |
| V252 | Dependencies are sorted by name and at most 16. The build record may have 16384 bytes with them. `use` clauses stand alone on one line (`N17`, `J16`, `J59`). | Accepted |
| V253 | A revoked signer of a listed library is `L-POLICY`. `verify` and `segl-test run` list the libraries (`L26`, `J60`, `J61`). | Accepted |
| V254 | Both ownership checks also guard calls, private types and permissions across the border (`J63`). | Accepted |
| V255 | The stored test policy allows `test-b` to sign `Text_Tools`. `examples/notes/segl.lock` holds the hash of that library packed by the current tool, so it changes with the tool version. `tests/containers/base.sbx` was made again. | Accepted |
| V256 | The warning for an unknown library signer also appears in `verify-source`. Only membership in the `keys` of the policy counts, and not whether a rule allows that key for the library (`L27`). | Accepted |
| V257 | `seglc lock` prints new libraries after `wrote` on standard output. A library whose signer or version changed with an extra option is not shown again (`J57`). | Accepted |
| V258 | The command is `seglc rebuild`. `different` is exit code 6 and `can't be compared` is 7, so that they stay apart from the older codes (`J64`, `J66`). | Accepted |
| V259 | The build record is `segl-build-3`. Besides `ld` it holds the SHA3-512 of the runtime object, because the runtime has no version of its own (`J16`). | Accepted |
| V260 | The three new `toolchain` keys are optional in the format and always written for a program. A manifest without them counts as built with unknown tools (`N18`). | Accepted |
| V261 | The `ld` version is the first line of `ld --version`, limited to 200 printable ASCII characters (`N18`). | Accepted |
| V262 | A differing `source_hash` is `different`, and the check goes on to name other parts. A verified library that does not fit `segl.lock` is `different` (`J68`). | Accepted |
| V263 | Other tools excuse only a differing program or a failed build. Differences that do not depend on the tools stay `different` (`J69`). | Accepted |
| V264 | A refused container and a source tree that changed during the check are `can't be compared` (`J70`). | Accepted |
| V265 | The command prints the SHA3-512 of the program it built, so that two people can compare results (`J73`). | Accepted |
| V266 | `Seal_Key` and `Password_Key` are two different key types. Only `Crypto` makes them and they cannot be compared (`T53`). | Accepted |
| V267 | The names of the `Crypto` functions in section 5.5 (`T52`). | Accepted |
| V268 | `Crypto` calls take no timeout. A fixed limit of 20 seconds applies (`T52`, `J77`). | Accepted |
| V269 | The kind of content is stored and checked, so a sealed secret or key cannot be opened as plain text (`T54`). | Accepted |
| V270 | `Crypto.open` gives text and `Crypto.open_bytes` gives bytes (`T54`). | Accepted |
| V271 | `Crypto.seal_key` and `Crypto.open_key` store a `Seal_Key`. A `Password_Key` cannot be stored (`T54`). | Accepted |
| V272 | `Crypto.salt_of` reads the salt from sealed data (`T54`). | Accepted |
| V273 | The six variants of `Crypto_Error`, and `Refused` alone only where that type is expected (`T55`). | Accepted |
| V274 | Limits: context 1 to 256 bytes, password 1 to 1024, random bytes 1 to 1024, content 1,048,488 (`T55`). | Accepted |
| V275 | The stand-in marks its output `FAKE-NOT-ENCRYPTED`, uses a counter and remembers 256 outputs and 16 MiB (`T56`). | Accepted |
| V276 | The 72-byte header with the mark `SEGLCRY1` (`K32`). | Replaced by `V292` |
| V277 | One key for each encryption from 32 fresh random bytes, a zero nonce, and header and context in both the derivation and the additional data (`K33`). | Accepted |
| V278 | Only the exact Argon2id parameters 65,536 KiB, 3 passes and 4 lanes are accepted. The password is not normalised (`K34`). | Accepted |
| V279 | The context is not stored (`K36`). | Accepted |
| V280 | `use` may follow `crypto.` in a `requires` clause (`X9`). | Accepted |
| V281 | `segl-crypto-broker` is a separate pinned program in the crate of the helper (`J74`). | Accepted |
| V282 | The broker has 256 MiB of memory, descriptor 5 and the program name `segl-crypto`. The ordinary broker always runs beside it (`J75`). | Accepted |
| V283 | The request and answer layout of the crypto broker (`J76`). | Accepted |
| V284 | 100,000 requests, 100 Argon2id calls and 256 MiB of data in one run (`J77`). | Accepted |
| V285 | The waiting process ends a broker whose request takes more than 20 seconds (`J77`). | Accepted |
| V286 | A separate runtime for `Crypto` and bytes in `Storage` (`J79`). | Accepted |
| V287 | Test vectors run in the separate program `segl-crypto-vectors`, which calls Botan's C++ code for RFC 9106 (`J80`). | Accepted |
| V288 | `Storage.read_bytes`, `create_bytes` and `replace_bytes` with operations 16 to 18, in test builds only (`T51`, `J42`). | Accepted |
| V289 | Libraries may use `Crypto` under the same rules as `Console` (`A13`). | Accepted |
| V290 | `segl-crypto-broker` and `segl-crypto-vectors` may use `unsafe` to call Botan, because the safe wrapper keeps an unwiped copy of the password and refuses zero bytes in it (`R4`). | Accepted |
| V291 | The stored test policy allows `test-a` to sign `Locked_Notes`. `tests/containers/base.sbx` and `examples/notes/segl.lock` were made again. | Accepted |
| V292 | The header has 104 bytes with the mark `SEGLCRY2` and the check value at the end. Content is at most 1,048,456 bytes (`K32`, `T55`). | Provisional |
| V293 | The label is `segl-crypto-2 message`. The derivation covers the first 72 bytes and the context, and the additional data covers the whole header and the context (`K33`). | Provisional |
| V294 | `segl-crypto-vectors` is a Cargo example, which `cargo test` builds and `cargo build` skips (`J80`). | Provisional |
| V295 | A linker of our own is taken up again when the recorded `ld` proves too hard to match on other computers (`J16`). | Provisional |
| V296 | The test for the security status is `tools/segl-compiler/tests/status.rs`. It requires each statement and each part to review. | Provisional |
| V297 | Published test files are in `tests/published/`. `SOURCES.tsv` lists each one, and a test refuses a changed or unlisted file. | Provisional |
| V298 | The values are copied into line files (`.vec`). The large ACVP originals are not stored. Only their commit is recorded. | Provisional |
| V299 | `segl-crypto-vectors` also offers HKDF-SHA-256 for RFC 5869, HMAC-SHA3-512 and SHAKE256. The pinned broker has none of them. | Provisional |
| V300 | Cases that the interface cannot express, such as bit lengths and wrong nonce or signature lengths, are counted as not used. | Provisional |
| V301 | HMAC-SHA3-512 uses the four NIST example values. For HKDF-SHA3-512 the ACVP inputs are joined as the ACVP pattern says. | Provisional |
| V302 | FrodoKEM is tested by calling Botan directly with the first known answer, because no Segl tool uses it. | Provisional |
| V303 | Camellia is tested through the kernel with `python3`. A missing `python3` or kernel interface skips the test with `NOT RUN`. | Provisional |
| V304 | CBOR examples are judged by the decoder of manifests and trust policies. Negative integers count as accepted there. | Provisional |
| V305 | The Sequoia signature is expected to be refused under `S6`. The test checks its ECDSA value separately. | Provisional |
| V306 | The Rust borrow checker cases are adapted by hand. A refused case must give the error code chosen beforehand. | Provisional |

## Crates used by the compiler

`tools/segl-compiler/Cargo.lock` locks every version. `tools/segl-rt` uses no crates. The list includes crates that the compiler tests and a test build of `seglc` use through `tools/segl-container`. Those tests also build the helper and the signer listed in the next section.

| Crate | Version | Licence |
|---|---|---|
| `allocator-api2` | 0.2.22 | MIT OR Apache-2.0 |
| `anyhow` | 1.0.106 | MIT OR Apache-2.0 |
| `arbitrary` | 1.5.0 | MIT OR Apache-2.0 |
| `block-buffer` | 0.12.3 | MIT OR Apache-2.0 |
| `bumpalo` | 3.20.4 | MIT OR Apache-2.0 |
| `cfg-if` | 1.0.5 | MIT OR Apache-2.0 |
| `const-oid` | 0.10.3 | Apache-2.0 OR MIT |
| `cpufeatures` | 0.3.2 | MIT OR Apache-2.0 |
| `cranelift-assembler-x64-meta` | 0.139.1 | Apache-2.0 WITH LLVM-exception |
| `cranelift-assembler-x64` | 0.139.1 | Apache-2.0 WITH LLVM-exception |
| `cranelift-bforest` | 0.139.1 | Apache-2.0 WITH LLVM-exception |
| `cranelift-bitset` | 0.139.1 | Apache-2.0 WITH LLVM-exception |
| `cranelift-codegen-meta` | 0.139.1 | Apache-2.0 WITH LLVM-exception |
| `cranelift-codegen-shared` | 0.139.1 | Apache-2.0 WITH LLVM-exception |
| `cranelift-codegen` | 0.139.1 | Apache-2.0 WITH LLVM-exception |
| `cranelift-control` | 0.139.1 | Apache-2.0 WITH LLVM-exception |
| `cranelift-entity` | 0.139.1 | Apache-2.0 WITH LLVM-exception |
| `cranelift-frontend` | 0.139.1 | Apache-2.0 WITH LLVM-exception |
| `cranelift-isle` | 0.139.1 | Apache-2.0 WITH LLVM-exception |
| `cranelift-module` | 0.139.1 | Apache-2.0 WITH LLVM-exception |
| `cranelift-object` | 0.139.1 | Apache-2.0 WITH LLVM-exception |
| `cranelift-srcgen` | 0.139.1 | Apache-2.0 WITH LLVM-exception |
| `crc32fast` | 1.5.6 | MIT OR Apache-2.0 |
| `crypto-common` | 0.2.2 | MIT OR Apache-2.0 |
| `digest` | 0.11.3 | MIT OR Apache-2.0 |
| `equivalent` | 1.0.3 | Apache-2.0 OR MIT |
| `fnv` | 1.0.7 | Apache-2.0 / MIT |
| `foldhash` | 0.2.0 | Zlib |
| `gimli` | 0.33.0 | MIT OR Apache-2.0 |
| `hashbrown` | 0.16.1 | MIT OR Apache-2.0 |
| `hashbrown` | 0.17.2 | MIT OR Apache-2.0 |
| `heck` | 0.5.0 | MIT OR Apache-2.0 |
| `hybrid-array` | 0.4.16 | MIT OR Apache-2.0 |
| `indexmap` | 2.15.0 | Apache-2.0 OR MIT |
| `keccak` | 0.2.4 | Apache-2.0 OR MIT |
| `libm` | 0.2.16 | MIT |
| `log` | 0.4.35 | MIT OR Apache-2.0 |
| `memchr` | 2.8.4 | Unlicense OR MIT |
| `object` | 0.40.0 | Apache-2.0 OR MIT |
| `proc-macro2` | 1.0.113 | MIT OR Apache-2.0 |
| `quote` | 1.0.47 | MIT OR Apache-2.0 |
| `regalloc2` | 0.15.4 | Apache-2.0 WITH LLVM-exception |
| `rustc-hash` | 2.1.5 | Apache-2.0 OR MIT |
| `serde_core` | 1.0.230 | MIT OR Apache-2.0 |
| `serde_derive` | 1.0.230 | MIT OR Apache-2.0 |
| `serde` | 1.0.230 | MIT OR Apache-2.0 |
| `sha2` | 0.11.3 | MIT OR Apache-2.0 |
| `sha3` | 0.12.0 | MIT OR Apache-2.0 |
| `smallvec` | 1.16.8 | MIT OR Apache-2.0 |
| `sponge-cursor` | 0.1.0 | MIT OR Apache-2.0 |
| `stable_deref_trait` | 1.2.1 | MIT OR Apache-2.0 |
| `syn` | 3.0.15 | MIT OR Apache-2.0 |
| `target-lexicon` | 0.13.6 | Apache-2.0 WITH LLVM-exception |
| `typenum` | 1.20.1 | MIT OR Apache-2.0 |
| `unicode-ident` | 1.0.27 | (MIT OR Apache-2.0) AND Unicode-3.0 |
| `wasmtime-internal-core` | 52.0.1 | Apache-2.0 WITH LLVM-exception |

## Crates used by the container tool, helper and signer

The `Cargo.lock` files of `tools/segl-container`, `tools/segl-crypto-helper` and `tools/segl-test-signer` lock every version. The list covers `linux-x86_64` with `test-signing`. The Botan source inside `botan-src` is BSD-2-Clause. The signer also starts GnuPG, which is a separate program on the computer.

| Crate | Version | Licence |
|---|---|---|
| `aead` | 0.6.1 | MIT OR Apache-2.0 |
| `argon2` | 0.6.0 | MIT OR Apache-2.0 |
| `base64ct` | 1.8.3 | Apache-2.0 OR MIT |
| `blake2` | 0.11.0 | MIT OR Apache-2.0 |
| `block-buffer` | 0.10.4 | MIT OR Apache-2.0 |
| `block-buffer` | 0.12.3 | MIT OR Apache-2.0 |
| `botan` | 0.14.1 | MIT |
| `botan-src` | 0.31401.0 | MIT |
| `botan-sys` | 1.20261104.0 | MIT |
| `byteorder` | 1.5.1 | Unlicense OR MIT |
| `cc` | 1.17.0 | MIT OR Apache-2.0 |
| `cfg-if` | 1.0.5 | MIT OR Apache-2.0 |
| `chacha20` | 0.10.2 | MIT OR Apache-2.0 |
| `chacha20poly1305` | 0.11.0 | Apache-2.0 OR MIT |
| `cipher` | 0.5.3 | MIT OR Apache-2.0 |
| `cmov` | 0.5.4 | Apache-2.0 OR MIT |
| `const-oid` | 0.10.3 | Apache-2.0 OR MIT |
| `cpufeatures` | 0.2.17 | MIT OR Apache-2.0 |
| `cpufeatures` | 0.3.2 | MIT OR Apache-2.0 |
| `crc` | 3.4.0 | MIT OR Apache-2.0 |
| `crc-catalog` | 2.5.0 | MIT OR Apache-2.0 |
| `crypto-common` | 0.1.7 | MIT OR Apache-2.0 |
| `crypto-common` | 0.2.2 | MIT OR Apache-2.0 |
| `ctutils` | 0.4.9 | Apache-2.0 OR MIT |
| `digest` | 0.10.7 | MIT OR Apache-2.0 |
| `digest` | 0.11.3 | MIT OR Apache-2.0 |
| `filetime` | 0.2.30 | MIT/Apache-2.0 |
| `find-msvc-tools` | 0.1.19 | MIT OR Apache-2.0 |
| `generic-array` | 0.14.7 | MIT |
| `hkdf` | 0.13.0 | MIT OR Apache-2.0 |
| `hmac` | 0.13.0 | MIT OR Apache-2.0 |
| `hybrid-array` | 0.4.16 | MIT OR Apache-2.0 |
| `inout` | 0.2.6 | MIT OR Apache-2.0 |
| `keccak` | 0.2.4 | Apache-2.0 OR MIT |
| `libc` | 0.2.192 | MIT OR Apache-2.0 |
| `lzma-rs` | 0.3.0 | MIT |
| `password-hash` | 0.6.1 | MIT OR Apache-2.0 |
| `phc` | 0.6.1 | Apache-2.0 OR MIT |
| `poly1305` | 0.9.1 | Apache-2.0 OR MIT |
| `rand_core` | 0.10.1 | MIT OR Apache-2.0 |
| `sha2` | 0.10.9 | MIT OR Apache-2.0 |
| `sha2` | 0.11.3 | MIT OR Apache-2.0 |
| `sha3` | 0.12.0 | MIT OR Apache-2.0 |
| `shlex` | 2.0.1 | MIT OR Apache-2.0 |
| `sponge-cursor` | 0.1.0 | MIT OR Apache-2.0 |
| `tar` | 0.4.47 | MIT OR Apache-2.0 |
| `typenum` | 1.20.1 | MIT OR Apache-2.0 |
| `universal-hash` | 0.6.1 | MIT OR Apache-2.0 |
| `version_check` | 0.9.5 | MIT/Apache-2.0 |

## Crates used by the library trial

`tools/segl-crypto-trial/Cargo.lock` locks every version. The list covers `linux-x86_64`. The Botan source inside `botan-src` is BSD-2-Clause.

| Crate | Version | Licence |
|---|---|---|
| `aho-corasick` | 1.1.5 | Unlicense OR MIT |
| `anyhow` | 1.0.106 | MIT OR Apache-2.0 |
| `argon2` | 0.6.0 | MIT OR Apache-2.0 |
| `ascii-canvas` | 4.0.0 | Apache-2.0/MIT |
| `base64` | 0.22.1 | MIT OR Apache-2.0 |
| `base64ct` | 1.8.3 | Apache-2.0 OR MIT |
| `bit-set` | 0.11.1 | Apache-2.0 OR MIT |
| `bit-vec` | 0.10.2 | Apache-2.0 OR MIT |
| `blake2` | 0.11.0 | MIT OR Apache-2.0 |
| `block-buffer` | 0.10.4 | MIT OR Apache-2.0 |
| `block-buffer` | 0.12.3 | MIT OR Apache-2.0 |
| `botan` | 0.11.1 | MIT |
| `botan` | 0.14.1 | MIT |
| `botan-src` | 0.30701.2 | MIT |
| `botan-src` | 0.31401.0 | MIT |
| `botan-sys` | 0.11.1 | MIT |
| `botan-sys` | 1.20261104.0 | MIT |
| `buffered-reader` | 1.5.0 | LGPL-2.0-or-later |
| `byteorder` | 1.5.1 | Unlicense OR MIT |
| `cc` | 1.17.0 | MIT OR Apache-2.0 |
| `cfg-if` | 1.0.5 | MIT OR Apache-2.0 |
| `cmov` | 0.5.4 | Apache-2.0 OR MIT |
| `cpufeatures` | 0.2.17 | MIT OR Apache-2.0 |
| `cpufeatures` | 0.3.2 | MIT OR Apache-2.0 |
| `crc` | 3.4.0 | MIT OR Apache-2.0 |
| `crc-catalog` | 2.5.0 | MIT OR Apache-2.0 |
| `crypto-common` | 0.1.7 | MIT OR Apache-2.0 |
| `crypto-common` | 0.2.2 | MIT OR Apache-2.0 |
| `ctutils` | 0.4.9 | Apache-2.0 OR MIT |
| `digest` | 0.10.7 | MIT OR Apache-2.0 |
| `digest` | 0.11.3 | MIT OR Apache-2.0 |
| `displaydoc` | 0.2.7 | MIT OR Apache-2.0 |
| `dyn-clone` | 1.0.20 | MIT OR Apache-2.0 |
| `either` | 1.19.0 | MIT OR Apache-2.0 |
| `ena` | 0.14.4 | MIT OR Apache-2.0 |
| `equivalent` | 1.0.3 | Apache-2.0 OR MIT |
| `filetime` | 0.2.30 | MIT/Apache-2.0 |
| `find-msvc-tools` | 0.1.19 | MIT OR Apache-2.0 |
| `fixedbitset` | 0.5.9 | MIT OR Apache-2.0 |
| `foldhash` | 0.1.5 | Zlib |
| `generic-array` | 0.14.7 | MIT |
| `generic-array` | 1.4.5 | MIT |
| `getrandom` | 0.4.4 | MIT OR Apache-2.0 |
| `hashbrown` | 0.15.5 | MIT OR Apache-2.0 |
| `hashbrown` | 0.17.2 | MIT OR Apache-2.0 |
| `hybrid-array` | 0.4.16 | MIT OR Apache-2.0 |
| `icu_collections` | 2.4.0 | Unicode-3.0 |
| `icu_locale_core` | 2.4.0 | Unicode-3.0 |
| `icu_normalizer` | 2.4.0 | Unicode-3.0 |
| `icu_normalizer_data` | 2.4.0 | Unicode-3.0 |
| `icu_properties` | 2.4.0 | Unicode-3.0 |
| `icu_properties_data` | 2.4.0 | Unicode-3.0 |
| `icu_provider` | 2.4.0 | Unicode-3.0 |
| `idna` | 1.1.0 | MIT OR Apache-2.0 |
| `idna_adapter` | 1.2.2 | Apache-2.0 OR MIT |
| `indexmap` | 2.15.0 | Apache-2.0 OR MIT |
| `itertools` | 0.15.0 | MIT OR Apache-2.0 |
| `keccak` | 0.2.4 | Apache-2.0 OR MIT |
| `lalrpop` | 0.23.2 | Apache-2.0 OR MIT |
| `lalrpop-util` | 0.23.2 | Apache-2.0 OR MIT |
| `libc` | 0.2.192 | MIT OR Apache-2.0 |
| `litemap` | 0.8.3 | Unicode-3.0 |
| `lock_api` | 0.4.14 | MIT OR Apache-2.0 |
| `log` | 0.4.35 | MIT OR Apache-2.0 |
| `lzma-rs` | 0.3.0 | MIT |
| `memchr` | 2.8.4 | Unlicense OR MIT |
| `memsec` | 0.7.0 | MIT |
| `new_debug_unreachable` | 1.0.6 | MIT |
| `parking_lot` | 0.12.5 | MIT OR Apache-2.0 |
| `parking_lot_core` | 0.9.12 | MIT OR Apache-2.0 |
| `password-hash` | 0.6.1 | MIT OR Apache-2.0 |
| `petgraph` | 0.8.3 | MIT OR Apache-2.0 |
| `phc` | 0.6.1 | Apache-2.0 OR MIT |
| `phf_shared` | 0.14.0 | MIT |
| `potential_utf` | 0.1.6 | Unicode-3.0 |
| `precomputed-hash` | 0.1.1 | MIT |
| `proc-macro2` | 1.0.113 | MIT OR Apache-2.0 |
| `quote` | 1.0.47 | MIT OR Apache-2.0 |
| `rand_core` | 0.10.1 | MIT OR Apache-2.0 |
| `regex` | 1.13.2 | MIT OR Apache-2.0 |
| `regex-automata` | 0.4.19 | MIT OR Apache-2.0 |
| `regex-syntax` | 0.8.12 | MIT OR Apache-2.0 |
| `rustversion` | 1.0.23 | MIT OR Apache-2.0 |
| `same-file` | 1.0.6 | Unlicense/MIT |
| `scopeguard` | 1.2.0 | MIT OR Apache-2.0 |
| `sequoia-openpgp` | 2.6.0 | LGPL-2.0-or-later |
| `sha1collisiondetection` | 0.3.4 | MIT |
| `sha2` | 0.10.9 | MIT OR Apache-2.0 |
| `sha3` | 0.12.0 | MIT OR Apache-2.0 |
| `shlex` | 2.0.1 | MIT OR Apache-2.0 |
| `siphasher` | 1.0.6 | MIT OR Apache-2.0 |
| `smallvec` | 1.16.8 | MIT OR Apache-2.0 |
| `sponge-cursor` | 0.1.0 | MIT OR Apache-2.0 |
| `stable_deref_trait` | 1.2.1 | MIT OR Apache-2.0 |
| `string_cache` | 0.11.0 | MIT OR Apache-2.0 |
| `syn` | 3.0.15 | MIT OR Apache-2.0 |
| `synstructure` | 0.14.0 | MIT |
| `tar` | 0.4.47 | MIT OR Apache-2.0 |
| `term` | 1.2.1 | MIT OR Apache-2.0 |
| `thiserror` | 2.0.32 | MIT OR Apache-2.0 |
| `thiserror-impl` | 2.0.32 | MIT OR Apache-2.0 |
| `tinystr` | 0.8.5 | Unicode-3.0 |
| `typenum` | 1.20.1 | MIT OR Apache-2.0 |
| `unicode-ident` | 1.0.27 | (MIT OR Apache-2.0) AND Unicode-3.0 |
| `unicode-xid` | 0.2.6 | MIT OR Apache-2.0 |
| `utf8_iter` | 1.1.0 | Apache-2.0 OR MIT |
| `utf_types` | 1.0.0 | Apache-2.0 OR MIT |
| `version_check` | 0.9.5 | MIT/Apache-2.0 |
| `walkdir` | 2.5.1 | Unlicense/MIT |
| `writeable` | 0.6.4 | Unicode-3.0 |
| `xxhash-rust` | 0.8.21 | BSL-1.0 |
| `yoke` | 0.8.4 | Unicode-3.0 |
| `yoke-derive` | 0.8.4 | Unicode-3.0 |
| `zerofrom` | 0.1.8 | Unicode-3.0 |
| `zerofrom-derive` | 0.1.8 | Unicode-3.0 |
| `zerotrie` | 0.2.5 | Unicode-3.0 |
| `zerovec` | 0.11.9 | Unicode-3.0 |
| `zerovec-derive` | 0.11.7 | Unicode-3.0 |
