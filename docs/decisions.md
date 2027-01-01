# Decisions

This file records the decisions used for specification 0.7.0, the decisions applied in this round, and the questions that still wait for the owner.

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
| A2 | `segl build` compiles library source from the verified container, never from an unpacked copy. | 8.2 `D9` | Specified. No compiler exists. |
| C1 | `for` bounds and the loop variable share one type. | 4.4 `G15` | Used in the draft |
| C2 | `for x in v` over an array, slice or `Vec` gives a shared reference. | 4.4 `G16` | Used in the draft |
| C3 | A `&self` method may be called through `&mut`. | 6.1 `M22` | Used in the draft |
| C4 | `str` and `String` compare by bytes. | 6.1 `M15` | Used in the draft |
| C5 | Different range types may mix in arithmetic when the base types match. | 5.2 `T26` | Used in the draft |
| C6 | Function pointers, closures, `goto`, `volatile`, `async`, SIMD and reflection are not in version 1. | 5.2 `T27` | Used in the draft |

## Decisions applied in this round

| ID | Decision | Sections | Status |
|---|---|---|---|
| B8 | A container has exactly one specification file and one body file, named as `T17` says. Any other `.segl` file in the top folder is `L-SOURCE` in `verify-source` and `E0405` in the compiler. | 5.2 `T17`, 9 `N8`, 14.3, 16.3, 16.4 | Used in the draft |
| B9 | `T27` also lists metatables, Objective-C blocks and a host for scripts. | 5.2 `T27` | Used in the draft |
| B10 | Provisional choices `V19` to `V22` are accepted. | `docs/decisions.md` | Accepted |
| B11 | Packing programs and services waits until the compiler can build them. | 8, tool | Waiting |
| B12 | Segl has its own compiler. It checks Segl, lowers it to SIR, and produces machine code. It does not translate Segl to Rust and does not need `rustc` to build a Segl program. The first compiler is written in Rust. Cranelift is the first machine-code generator, behind a small interface. The first target is `linux-x86_64`. | 1, 6.1 `M6`, 9 `N15`, 13, 14, 17 | Used in the draft. The old design is replaced. |
| B13 | `toolchain.rustc` is replaced by `toolchain.backend`, which holds the name and version of the machine-code generator. A library pack writes `none`. | 9.3 `N15` | Used in the draft. Sections 9 to 12 stay drafts (`Z3`). |
| B14 | Ownership is checked on SIR along every path. The new rules `M23` to `M32` do not conflict with `M1` to `M22` or with the current examples. `M28` uses `E0301`. `M30` uses `E0201`. | 6.1 | Used in the draft |
| B15 | The compiler program is `seglc` in `tools/segl-compiler`. Section 14.5 still names `segl` for check and build. | 14.5 | Used. The owner asked for `seglc`. |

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
| Q34 | Own linker or included linker | Use a linker already on the computer, or ship a linker with the compiler | Record the linker that is used. Leave the choice open | 14.1 | Waiting for the owner |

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

These choices were easy to change later and did not weaken a security rule. Each one is the strictest simple option used in this draft.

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
| V30 | A source file may be at most 1 MiB. Nesting of `(`, `[`, `{` and `<` may be at most 256. A larger file or deeper nesting is refused. The specification names no error code for these limits. | Provisional |
| V31 | After `.`, a keyword such as `new` is accepted as a name, because section 5.5 uses `String.new` and `Vec.new` while `new` is a keyword. | Provisional |
| V32 | A column counts Unicode scalar values, starting from 1. | Provisional |
