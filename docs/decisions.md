# Decisions

This file records the decisions used up to specification 0.9.0 and the questions that still wait for the owner.

Changes to sections 9 to 12 need approval from two maintainers (`Z3`).

## Owner's answers in this round

| Question | Answer | Status |
|---|---|---|
| Ban AES, SHA-2, SHA-3 and ML-KEM as CESS does | NO | Not applied. No ban report was written. |
| Test-signing proposal | ACCEPTED for test builds | Recorded below. Sections 9 to 12 stay drafts. |
| Licences | WAITING. Recommended: CC0-1.0 for text, GPL-3.0 for code | Question stays open. No licence file was added. |

## Decisions from the 0.3.0 request

| ID | Decision | Sections | Status |
|---|---|---|---|
| 1 | Signing before approval | 11.2, 11.3, 17 | Waiting for the owner |
| 2 | Keep two independent organizations and two maintainers | 11.1, 11.2, 11.5 | Used in the draft |
| 3 | Program start and end with `main` | 8.4, 14.5, 16.3 | Used in the draft |
| 4 | Define the built-in names already used | 5.5 | Used in the draft |
| 5 | `Copy` and comparison lists | 6.1 `M12` to `M16` | Used in the draft |

## Decisions applied in 0.4.0

| ID | Decision | Sections | Status |
|---|---|---|---|
| L1 | Integer literal takes the expected type if it fits. Otherwise `E0202`. With no expected type it is `i32`. The literal takes that type directly. `T6` still holds. | 5.2 `T21`, 16.3 | Used in the draft |
| L2 | Every container must state its profile. Missing profile is `E0208`. Single-file tests may omit it and use `server`. | 4.1, 5.2 `T22`, 8.5 `D8`, 16.2 | Used in the draft |
| L3 | `Channel_Error` is `Timeout`, `Closed`, `Too_Large`, `Invalid_Message`. Last two only between containers. | 5.5, 7 `P18` | Used in the draft |
| L4 | `Secret.new(x)` takes ownership. Named `Copy` variable is `E0304`. No function returns the content. Only bridges that accept `&Secret<T>` can use it. | 5.5, 6.1 `M20` | Used in the draft |
| L5 | Version 1 has no printing and no printing trait. `M8-1` is deferred. `M8-2` tests another part of `M8`. | 5.2 `T24`, 6.1 `M21`, 16.3 | Used in the draft |
| L6 | Channel types inside a container and between containers. | 7 `P16`, `P17` | Used in the draft |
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
| A2 | `segl build` compiles library source from the verified container, never from an unpacked copy. | 8.2 `D9` | Specified. `seglc` does not support dependencies. |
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
| B11 | Packing programs and services waits until the compiler can build them. | 8, tool | Waiting |
| B12 | Segl has its own compiler. It checks Segl, lowers it to SIR, and produces machine code. It does not translate Segl to Rust and does not need `rustc` to build a Segl program. The first compiler is written in Rust. Cranelift is the first machine-code generator, behind a small interface. The first target is `linux-x86_64`. | 1, 6.1 `M6`, 9 `N15`, 13, 14, 17 | Used in the draft. The old design is replaced. |
| B13 | `toolchain.rustc` is replaced by `toolchain.backend`, which holds the name and version of the machine-code generator. A library pack writes `none`. | 9.3 `N15` | Used in the draft. Sections 9 to 12 stay drafts (`Z3`). |
| B14 | Ownership is checked on SIR along every path. The new rules `M23` to `M32` do not conflict with `M1` to `M22` or with the current examples. `M30` and `Vec.get` need a reading, see `Q37`. `M28` uses `E0301`. `M30` uses `E0201`. | 6.1 | Used in the draft |
| B15 | The compiler program is `seglc` in `tools/segl-compiler`. Section 14.5 still names `segl` for check and build. | 14.5 | Used. The owner asked for `seglc`. |
| B16 | Section 14.2 said that a check follows the operation it guards. A check now comes before the operation. `T2` forbids storing a value outside its range, and an access outside an array or a division by zero cannot be undone afterwards. | 14.2 | Smallest correction |
| B17 | `tools/segl-compiler` uses Cranelift 0.134.4, because newer versions need a newer `rustc` than 1.94.0. | 14.1 | Approved by the owner |
| B18 | `unsafe` is allowed in bridge crates and in the runtime library `tools/segl-rt`. | 13.1 `R4` | Used in the draft |
| B19 | `seglc build` links with the `ld` found in `PATH`. It was tested with GNU ld 2.42. | 14.1 | Used. `Q34` stays open |
| B20 | The specification is 0.9.0 (draft). `seglc` and `segl-rt` use the same number. The container tool keeps 0.7.0, because it did not change. | 15.2 `Z6` | Used |

## Open questions

| ID | Question | Options | Recommendation | Sections | Status |
|---|---|---|---|---|---|
| Q1 | Test signing while algorithms are `proposed` | See `docs/proposals/test-signing.md` | Accepted for test builds | 11, 17 | Accepted for test builds |
| Q6 | What is `Usb_Error`? | Leave it undefined. Or accept the bridge proposal. | Accept `docs/proposals/bridges.md` after review | 13.1 | Waiting for the owner |
| Q9 | Linux sandbox allowlist | See `docs/proposals/linux-sandbox.md` | Accept only after a real-system review | 8.3, 13.2 | Waiting for the owner |
| Q21 | Default trust-policy path | Require `--policy`, or a system path | Keep `--policy` required | 10.4, 14.5 | Waiting for the owner |
| Q22 | Bridge interfaces | See `docs/proposals/bridges.md` | Accept USB and token interfaces after review | 13.1, 17 | Waiting for the owner |
| Q23 | GPU threshold and suitable GPU | Byte count and device list | Leave until step 11 | 14.4 | Waiting for the owner |
| Q24 | X25519, Xous tokens, post-quantum tokens, OpenPGP library, Codeberg AI rule, licences, final name | See specification section 18 | Keep the recommendations. Licences stay waiting | 18 | Waiting for the owner |
| Q25 | Xous build file format | A cited Xous image form | Leave open until a cited source settles it | 10.4, 13.2 | Waiting for the owner |
| Q26 | Xous version-counter storage | On-chip counters | Leave open | 10.2, 10.4 | Waiting for the owner |
| Q27 | Argon2id parameters for the software test token | Memory, time and parallelism values | Choose values before the test token is built | 12.5 `U13` | Waiting for the owner |
| Q28 | Supervisor binary name and `reboot` behaviour | Name the binary and the reboot action | Name them before step 2 | 6.3, 8.5 | Waiting for the owner |
| Q29 | How a process finds a running service | Socket path or Xous name | Define one lookup rule per target | 7, 8.2 | Waiting for the owner |
| Q30 | Base container file for section 16.4 | Publish one signed test container after test signing is decided | Wait for Q1 | 16.4 | Waiting for the owner |
| Q31 | Byte form of `presence_key` | Raw public key bytes, or an OpenPGP or COSE encoding | Choose one form per slot type before sealing is implemented | 12.3, 12.5 `U10` | Waiting for the owner |
| Q32 | Software test token file format | Path, salt storage and Argon2id encoding | Name the file format together with Q27 | 12.5 `U13`, 16.5 | Waiting for the owner |
| Q33 | Linux TPM object names | NV index, key handle and counter index | Name them before the Linux loader stores a version | 10.4 `L17` | Waiting for the owner |
| Q34 | Own linker or included linker | Use a linker already on the computer, or ship a linker with the compiler | Leave the choice open. `seglc` now uses `ld` from `PATH`, tested with GNU ld 2.42 (`B19`) | 14.1 | Waiting for the owner |
| Q35 | Where `C6` gets the previous version of a contract, and how "stricter" and "weaker" are decided | A new option, a stored copy, or a registry lookup | Define the input and the comparison. Until then `seglc` does not check `C6`, and `C6-1` is not stored | 6.2 `C6`, 14.5, 16.3 | Waiting for the owner |
| Q36 | `Y1-1` expects `let r := Ok(1)` to run, but section 5.5 says `Ok` without context is `E0201` | Give `Y1-1` a written type, or define a default error type | Write `let r: Result<i32, i32> := Ok(1)` in `Y1-1`. Until then `seglc` follows section 5.5 and `Y1-1` is not stored. `Y1-10` holds the typed form | 5.5, 16.3 | Waiting for the owner |
| Q37 | `M30` and section 14.2 forbid references in enums, while `Vec.get` returns `Option<&T>` | Read `M30` as covering only declared enums, or change `get` | Say that `M30` covers declared records and enums. `seglc` uses that reading (`V44`) | 5.5, 6.1 `M30`, 14.2 | Waiting for the owner |
| Q38 | `STR-1` calls `len()` after `as_str()`, but section 5.5 defines `len` only for arrays, slices, `Vec` and `String` | Define `len` on `str`, or change `STR-1` | Define `len` on `str` as a byte count. Until then `STR-1` is not stored | 5.5, 16.3 | Waiting for the owner |
| Q39 | Whether `str`, `[T]` and `()` are `Copy`, and whether a returned `str` follows `M4` | Add them to `M12`, or keep them moved | Decide together with a rule for `str` lifetimes. See `V46` and `V47` | 5.5, 6.1 `M4`, `M12` | Waiting for the owner |

Questions answered in 0.4.0: Q2, Q3, Q4, Q5, Q7, Q8, Q10, Q11, Q12 in part, Q13, Q14 for Linux, Q15 for Linux, Q16, Q17, Q18 for the memory limit, Q19 and Q20.

## Conflicts and notes

- No 0.4.0 decision had to be left out because it conflicted with a rule that had to stay unchanged.
- The CESS ban was not applied, because the owner answered NO.
- No algorithm was set to `active`.
- No review was recorded as opened or confirmed.
- Classic McEliece 6688128 is `suspended`, as the work request asked.
- `covers_parameter_set` stays `false` until a maintainer checks the document.
- Recovery keys, seal MACs and other current formats still name SHA-256, HMAC-SHA-256 or ChaCha20-Poly1305. Those algorithms stay `proposed`, so a release tool still cannot use them until they are `active`. This is the same signing blocker as before. It is not a new weakening.
- `presence_key` is required by the owner's presence rules. Its byte form is still open (`Q31`). Two implementations could disagree until that form is chosen.
- The software token is named, but Argon2id parameters and the file format are still open (`Q27`, `Q32`).
- Section 12 changes in this draft still need approval from two maintainers (`Z3`).
- The container tool now requires `--target` on an unknown host, as `L22` says.
- No language gap from the last session conflicted with an existing rule.
- Licences, the Linux sandbox proposal, the bridge proposal, Xous format and Xous storage stay open.
- Release signing stays blocked. The project still has one maintainer, and no algorithm is `active`.
- Packing programs and services waits until the compiler can build them (`B11`).
- Changes to specification sections 9 to 12 stay drafts (`Z3`). `N8` and `N15` are in section 9.
- The old design, which translated Segl to Rust and used `rustc` to produce native code, is replaced. The owner decided that Segl must have its own compiler. Rules `V1` to `V3` are withdrawn and must not be reused.
- `T26-2` was stored with a `new i64` type, which `T5` refuses anyway. It now uses a range type whose base is `i64`. The expected result is unchanged.
- `C6`, `Y1-1`, `M30` and `STR-1` are gaps or conflicts in the specification. See `Q35` to `Q38`.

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
| V4 | `keys create` is a helper that exists only in the test build. It does not overwrite existing key files. | Provisional |
| V5 | An unsigned packed container has signature count 0. Verify refuses it with `L-SIG`. | Provisional |
| V6 | This draft packs libraries only. | Provisional |
| V7 | The default target is `linux-x86_64`, `linux-arm64` or `linux-rv64` from the host architecture. On any other host, `--target` is required. A missing required `--target` is exit code 2. | Provisional. Replaces the old unknown-host guess. |
| V8 | Verify reads policy keys before step 3, because a signature from a key that is not in the policy is `L-SIG`. Policy purpose, policy signature, rules, threshold and revoked keys are applied in step 5. | Provisional |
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
| V26 | A library pack writes `toolchain.backend` as `none`, because this draft packs no machine code. | Provisional |
| V29 | If the compiler cannot prove a use is safe, it refuses with the code of the rule that would be broken: `E0301`, `E0302` or `E0303`. `M32` itself names no new code. | Provisional |
| V30 | A source file may be at most 1 MiB. Nesting may be at most 256. Blocks, brackets, patterns, types, unary operators, each operator in a chain and each postfix step count. A larger file or deeper nesting is refused. The specification names no error code for these limits. | Provisional |
| V31 | After `.`, the keyword `new` is accepted as a name, because section 5.5 uses `String.new` and `Vec.new`. Other keywords after `.` are `E0001`. | Provisional |
| V32 | A column counts Unicode scalar values, starting from 1. | Provisional |
| V33 | `T25-1` and `T27-1` put the unknown type in a function parameter. `T25-1` writes `Map<str, i32>`. | Provisional |
| V34 | A file given to `seglc` that sits beside `segl.toml` loads the whole folder. Without `segl.toml`, `x.segl` and `x.spec.segl` are paired and `W1` to `W3` do not apply (`W8`). | Provisional |
| V35 | A missing path is exit code 2. Errors with no code in section 14.3, such as a bad `segl.toml`, `break` outside a loop and compiler limits, have a position and exit code 1. Faulty SIR is exit code 5. | Provisional |
| V36 | `segl.toml` is read in a small subset: one key per line, double-quoted text, and `targets` on one line. A missing specification or body file in a folder is `E0405`. | Provisional |
| V37 | Built-in type names and the names of section 5.5 that stand alone cannot be declared. Methods cannot be named `from` or `try_from`. A second `profile`, a repeated test name, and the same local name twice in one block are `E0102`. An inner block may reuse an outer name. | Provisional |
| V38 | A fully defined type or a trait in the specification needs no copy in the body. A copy must be identical. Constants and `impl` blocks must be repeated in the body. Signatures must match exactly, parameter names included. | Provisional |
| V39 | `C5` compares syntax trees and ignores positions, comments and spacing. | Provisional |
| V40 | A range whose low bound is above its high bound, an empty enum, a negative array length, and a type that contains itself are `E0201`. | Provisional |
| V41 | A `record layout` uses `u8`, `u16`, `u32` or `u64`. Each field is an unsigned integer at least as wide as its bits. Bit positions include both ends. A bit position outside a layout is `E0205`. A valid layout and a valid delta are not supported yet. | Provisional |
| V42 | Constants may be integers, `bool` or `str`, built from literals, other constants and `+ - * / %`. Overflow in a constant is `E0202` and division by zero is `E0201`. | Provisional |
| V43 | A value may be at most 1 MiB, counting 8 bytes per scalar, and a type may nest at most 64 levels. | Provisional |
| V44 | `Option`, `Result`, tuples and arrays may hold references. This is not the strictest reading of `M30`, but `Vec.get` returns `Option<&T>` (`Q37`). | Provisional |
| V45 | References in a `Vec`, slices of references, and references to a value that holds references are `E0201`. | Provisional |
| V46 | Only the types in `M12` to `M14` are `Copy`. `()`, `str`, `[T]`, tuples, arrays, `Option`, `Result` and `Range_Error` are moved. | Provisional |
| V47 | A `str` is followed like a shared reference. A returned `str` that borrows must come from `self`, the only reference parameter, or, with no reference parameter, the only `str` parameter. A returned literal is allowed. Storing `str` in records, enums, `Vec` or slices, and references to it, are not supported yet. | Provisional |
| V48 | A named reference that is never used stays in use until the end of its block. The stored test `M2-1` needs this. | Provisional |
| V49 | A reference that outlives its value is `E0303`, also when the value is dropped at the end of a block. | Provisional |
| V50 | Changing a value that is not `mut`, or using `&` as `&mut`, is `E0302`. Parameters and loop variables cannot be reassigned. | Provisional |
| V51 | A `&mut` value used where a reference type is expected is reborrowed, and may become `&`. Elsewhere it is moved. This lets one `&mut` be passed to several calls in turn. | Provisional |
| V52 | `let r := &f()` keeps the temporary value until the end of the block. Other temporaries end with their statement. | Provisional |
| V53 | Assigning to a moved variable makes it usable again. Moving a part out of a tuple, an element or a reference is `E0301`, as `M28` says for fields. A pattern may take the parts of a whole owned value. | Provisional |
| V54 | The checker reports the first ownership error in each function, preferring one that needs no second turn of a loop. After 1000 rounds it refuses with `E0302`. | Provisional |
| V55 | A reborrow may be used beside its ancestors only when they are its ancestors on every path. When a loop puts two reborrows both above and below each other, using one while the other is in use is `E0302`. | Provisional |
| V56 | A `for` loop borrows its collection for the whole loop. A `match` guard borrows the matched value. In a comparison, a left operand that is not `Copy` is borrowed while the right one runs (`G4`). | Provisional |
| V57 | `match` on a reference matches the referenced value and can bind only `Copy` parts. Arms with guards do not count for coverage. Integers and `str` need a catch-all arm. A `let` pattern that can fail is `E0203`. | Provisional |
| V58 | A function that can reach its end without a value is `E0201`. An `if` with `else` or a `match` that returns everywhere, and a `loop` without `break`, count as returning. | Provisional |
| V59 | `for i in a .. b` with `a > b` runs zero times. | Provisional |
| V60 | Integer division truncates toward zero and `%` has the sign of the left side. `%` on a range type has the base type, like `T14`. The smallest signed value divided or taken modulo `-1` is `F-OVERFLOW`. Negating an unsigned value is `E0201`. | Provisional |
| V61 | A shift by a negative count or by the width or more is `F-OVERFLOW`. So is a left shift that loses bits. A right shift keeps the sign. Bit operators take only plain integers. | Provisional |
| V62 | Arithmetic on a `new` type gives the same `new` type, and a result outside its range is `F-RANGE` at once. `T14` would give the base type, which could not be stored back under `T5`. | Provisional |
| V63 | A value of the base type may be stored in a range type with a check. A comparison needs the same type on both sides. | Provisional |
| V64 | `T.from` exists when every value of the source type fits `T`. `from` and `try_from` work between all integer, range and `new` types. A literal argument is `i32`. | Provisional |
| V65 | A literal or literal-only operand takes its type from the other operand. `None` and `[]` need an expected type. `?` passes the function return type on as context, which `G12-2` needs. | Provisional |
| V66 | `Vec.new()` without an expected type takes its element type from a later `push` or use. Otherwise it is `E0201`. `VEC-1` needs this. | Provisional |
| V67 | `[T]` and `&[T]` are shared slices and `&mut [T]` is a mutable one. `&array` is accepted as `[T]` and `&mut array` as `&mut [T]`. `a[i .. j]` is a shared slice. Indexes start at 0. | Provisional |
| V68 | `impl` is allowed only for types declared in the container. A missing, extra or different trait method is `E0402`. `self` must come first. | Provisional |
| V69 | In a file without a specification, every function counts as public for `C1`. Methods of a public trait are public. | Provisional |
| V70 | For `C1`, a function can change a record when it returns one or reaches one through `&mut`, directly or nested. Invariants are checked before `post`, inner records first. An invariant names fields directly. | Provisional |
| V71 | `&mut`, a call of a `&mut` method, and `?` in a contract are `E0401`. Moving a value in a contract is `E0301`. `old` inside `old` is `E0201`. | Provisional |
| V72 | A fault report is one line: `code container version file:line:column`. A file without a specification reports version `0.0.0`. | Provisional |
| V73 | More than 10000 nested calls is `F-POOL`. | Provisional |
| V74 | `fn main() -> ()` is `E0903`, because `W1` says `main` returns nothing. | Provisional |
| V75 | Tests that need `segl.toml` or two files live in `tests/projects/<ID>/`. The line `-- main: 0`, `1` or a fault code gives the result of `main`. | Provisional |
| V76 | `seglc test` starts one child process per test and selects it with the variable `SEGLC_TEST`. A file without tests is exit code 1. | Provisional |
| V77 | SIR adds `make`, `slice`, `len`, `is_variant`, `convert`, `end` and the bit operations. `and` and `or` become branches (`G3`). | Provisional |
| V78 | `seglc build` writes the program to `<folder>/<container name in lower case>`. It replaces an existing ELF file there and refuses any other existing path. | Provisional |
| V79 | `seglc build` refuses a single file and a library with exit code 1. It needs every target in `segl.toml` to be supported (`J2`). | Provisional |
| V80 | A built program exits with 0 after a normal end, 1 after `Err` and 1 after a fault, as `W10` says for `segl run`. The fault report goes to standard error. Command-line arguments are ignored. | Provisional |
| V81 | A missing `ld` is exit code 1. A failing `ld` is an internal error, exit code 5. | Provisional |
| V82 | Native code stores each scalar in 8 bytes. An enum starts with an 8-byte tag. Functions that cannot be reached are left out. | Provisional |
| V83 | The runtime reserves 1 GiB of address space for the stack. Running out of it is `F-POOL`. A function with more than 64 MiB of local values is not supported yet. | Provisional |
| V84 | The runtime applies relative relocations itself at start-up. Any other relocation, or a panic in the runtime, ends the process with exit code 5. | Provisional |
| V85 | The compiler tests link each test file once with `segl_compiler::native::link_tests` and select a test by argument. `seglc test` still uses the interpreter. | Provisional |
| V86 | One `Vec` holds at most 67108864 elements and one `String` at most 67108864 bytes. More is `F-POOL` in the interpreter and in native code. Native code also raises `F-POOL` when the system refuses memory. | Provisional |
| V87 | Native `Vec` and `String` buffers start at 4 items and double. `clear` keeps the buffer. Small freed blocks are reused, and blocks over 128 KiB go back to the system. | Provisional |
| V88 | A SIR store into a field, an element or a referenced value drops the old value. A store into a whole slot needs a `drop` first. The SIR checker refuses a copy of a value that owns memory. | Provisional |
| V89 | The interpreter and the test runtime treat memory left at the end of a function or test as an internal error. A fault frees nothing (`F2`). | Provisional |
| V90 | `seglc pack`, `seglc build <path> --accel gpu` and `seglc build <path> --target T` answer `not supported yet` at line 1, column 1. Other extra arguments stay exit code 2. | Provisional |

## Crates used by the compiler

`tools/segl-compiler/Cargo.lock` locks every version. `tools/segl-rt` uses no crates.

| Crate | Version | Licence |
|---|---|---|
| `allocator-api2` | 0.2.22 | MIT OR Apache-2.0 |
| `anyhow` | 1.0.106 | MIT OR Apache-2.0 |
| `arbitrary` | 1.5.0 | MIT OR Apache-2.0 |
| `bumpalo` | 3.20.4 | MIT OR Apache-2.0 |
| `cfg-if` | 1.0.5 | MIT OR Apache-2.0 |
| `cranelift-assembler-x64` | 0.134.4 | Apache-2.0 WITH LLVM-exception |
| `cranelift-assembler-x64-meta` | 0.134.4 | Apache-2.0 WITH LLVM-exception |
| `cranelift-bforest` | 0.134.4 | Apache-2.0 WITH LLVM-exception |
| `cranelift-bitset` | 0.134.4 | Apache-2.0 WITH LLVM-exception |
| `cranelift-codegen` | 0.134.4 | Apache-2.0 WITH LLVM-exception |
| `cranelift-codegen-meta` | 0.134.4 | Apache-2.0 WITH LLVM-exception |
| `cranelift-codegen-shared` | 0.134.4 | Apache-2.0 WITH LLVM-exception |
| `cranelift-control` | 0.134.4 | Apache-2.0 WITH LLVM-exception |
| `cranelift-entity` | 0.134.4 | Apache-2.0 WITH LLVM-exception |
| `cranelift-frontend` | 0.134.4 | Apache-2.0 WITH LLVM-exception |
| `cranelift-isle` | 0.134.4 | Apache-2.0 WITH LLVM-exception |
| `cranelift-module` | 0.134.4 | Apache-2.0 WITH LLVM-exception |
| `cranelift-object` | 0.134.4 | Apache-2.0 WITH LLVM-exception |
| `cranelift-srcgen` | 0.134.4 | Apache-2.0 WITH LLVM-exception |
| `crc32fast` | 1.5.6 | MIT OR Apache-2.0 |
| `equivalent` | 1.0.3 | Apache-2.0 OR MIT |
| `fnv` | 1.0.7 | Apache-2.0 / MIT |
| `foldhash` | 0.2.0 | Zlib |
| `gimli` | 0.33.0 | MIT OR Apache-2.0 |
| `hashbrown` | 0.16.1 | MIT OR Apache-2.0 |
| `hashbrown` | 0.17.2 | MIT OR Apache-2.0 |
| `heck` | 0.5.0 | MIT OR Apache-2.0 |
| `indexmap` | 2.15.0 | Apache-2.0 OR MIT |
| `libm` | 0.2.16 | MIT |
| `log` | 0.4.35 | MIT OR Apache-2.0 |
| `memchr` | 2.8.4 | Unlicense OR MIT |
| `object` | 0.39.1 | Apache-2.0 OR MIT |
| `proc-macro2` | 1.0.113 | MIT OR Apache-2.0 |
| `quote` | 1.0.47 | MIT OR Apache-2.0 |
| `regalloc2` | 0.15.4 | Apache-2.0 WITH LLVM-exception |
| `rustc-hash` | 2.1.5 | Apache-2.0 OR MIT |
| `serde` | 1.0.230 | MIT OR Apache-2.0 |
| `serde_core` | 1.0.230 | MIT OR Apache-2.0 |
| `serde_derive` | 1.0.230 | MIT OR Apache-2.0 |
| `smallvec` | 1.16.8 | MIT OR Apache-2.0 |
| `stable_deref_trait` | 1.2.1 | MIT OR Apache-2.0 |
| `syn` | 3.0.15 | MIT OR Apache-2.0 |
| `target-lexicon` | 0.13.6 | Apache-2.0 WITH LLVM-exception |
| `unicode-ident` | 1.0.27 | (MIT OR Apache-2.0) AND Unicode-3.0 |
| `wasmtime-internal-core` | 47.0.4 | Apache-2.0 WITH LLVM-exception |
