# Completeness report

Checked document: `SPECIFICATION.md`, specification version 0.4.0 (draft). `README.md` is a short introduction.

This report keeps every finding from the first check. Each finding has a status: closed, partly closed, waiting for a decision, or open. A finding is closed only when the text answers it completely.

## Verdict

**Not complete.**

The draft now applies the owner's language, platform and sealing decisions, and the specification lives in `SPECIFICATION.md`. It is still not complete. Release signing stays blocked while every needed algorithm is `proposed`, and the test-signing proposal is still waiting. The Linux sandbox and the bridge interfaces are proposals only. The byte form of `presence_key`, the software-token file format, Xous build format and Xous counter storage stay open. Licences are still waiting. No compiler exists, and the test tables are not stored as test files.

## Build steps

| Step | Can start | Can finish | What is missing |
|---|---|---|---|
| 1. Container library | Packing can start. Release signing cannot. | No | Algorithms are `proposed`. Test signing waits for the owner. |
| 2. Linux x86-64 loader | Only after a signed container exists. | No | Sandbox proposal waits for the owner. Linux ELF format is named. TPM object names wait for the owner. |
| 3. Xous loader | Only after step 2. | No | Hosted mode is development only. Xous image format and token I/O stay open. |
| 4. Post-quantum signatures and rollback | Only after step 1. | No | Hybrid algorithms are `proposed`. Linux TPM records are named. Xous storage stays open. |
| 5. Sealing | Only after a loader path exists. | No | Slot message and recovery text are defined. `presence_key` bytes, Argon2id parameters and real-token settings still wait. |
| 6. Lexer and parser | Yes. | No | No parser exists. Fragments are marked. |
| 7. Functions, records, enums and range types | Only after a parser. | No | Literal typing is defined. Tests are listed, not stored as files. |
| 8. Ownership and contracts | Only after step 7. | No | Tests are not stored as files. |
| 9. Tasks, protected objects and channels | Only after step 8. | No | Channel rules are defined. Tests are not stored as files. |
| 10. Bridges | Only after loaders exist. | No | Bridge interfaces are a proposal only. |
| 11. GPU acceleration | After a CPU compiler exists. | No | GPU threshold waits for the owner. |

## Findings

| Severity | Section or rule | Problem | Suggested fix | Status | Closed by |
|---|---|---|---|---|---|
| blocker | 11.2, 11.3, 14.5, build step 1 | Every algorithm starts as `proposed`. `segl` refuses any algorithm that is not `active`. | Owner decision on test signing. | waiting for a decision | `docs/proposals/test-signing.md` |
| blocker | 10.3, 14.5 | Policy files and `segl run` policy option. | Already defined. | closed | 10.4, 14.5 |
| blocker | 8.1, D2 | `segl.toml` and `segl.lock` formats. | Already defined. | closed | 8.5 |
| blocker | 5, 16.2, examples | Program start and end. | Already defined. | closed | 8.4 |
| blocker | 5.3, 5.4, T4, T6, F1, P4, P5, C4 | Built-in names. | Define remaining names from the decisions. | partly closed | 5.5. `Usb_Error` waits for the bridge proposal. |
| blocker | M1, C4, P1 | `Copy`, comparison, printing and channel types. | Apply decisions 5 and 6. | closed | `M12` to `M16`, `T24`, `P16`, `P17` |
| blocker | 8.3, 13.2, build step 2 | Linux sandbox rules. | Owner decision on the proposal. | waiting for a decision | `docs/proposals/linux-sandbox.md` |
| blocker | 9.3 N6, D3, N7 | Source tree and library payload. | Already defined. | closed | `N8`, `N9` |
| blocker | D1, 9.3, 10.2, 12.1 | Fingerprint encodings. | Already defined. | closed | `L12`, `L13`, `N11` |
| blocker | 4.1, 9.3 | Missing `profile`. | Apply decision 2. | closed | `T22`, `D8` |
| blocker | 12.3, 12.4, U6 | Sealed encodings. | Apply decisions 14 and 15. | partly closed | `E10`, `E11`, `U6`. `presence_key` byte form waits. |
| blocker | 16.4 S-2 | Two error codes. | Already defined. | closed | `L14` |
| blocker | 13.1, build step 10 | Bridge interfaces and shared tests. | Owner decision on the proposal. | waiting for a decision | `docs/proposals/bridges.md` |
| blocker | 7, between containers | CBOR and service messages. | Channel types now match decision 6. | closed | `P13` to `P17` |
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
| major | 4.2, 8.1 | File names. | Already defined. | closed | `T17` |
| major | M4, M5, M10 | Lifetimes, drop, stack units. | Already defined. | closed | `M17` to `M19` |
| major | M9, M10, P6, P7 | Server tasks and priority. | Already defined. | closed | `P9`, `P10` |
| major | P4, P5 | Channel signatures and errors. | Apply decision 3. | closed | 5.5, `P18` |
| major | P8 | Missed-start count. | Already defined. | closed | `P8` |
| major | C3, C4 | `old` and `result`. | Already defined. | closed | `G6` |
| major | C6 | Contract version check. | Already defined. | closed | `C6` |
| major | F2, F4, 8.1 | Supervisor binary. | Name the binary. | waiting for a decision | `docs/decisions.md` Q28 |
| major | 8.1, M11 | `pool_bytes`. | Already defined. | closed | 8.5 |
| major | D3, D4, 9.3 | Service lookup. | Define lookup. | waiting for a decision | `docs/decisions.md` Q29 |
| major | A2, A4 | Warning and permission codes. | Already defined. | closed | `A6`, `A7` |
| major | 9.2 S2, 11.3 | Missing hash registry entries. | Apply decision 13. | closed | 9.2, 11.3, registry |
| major | 10.1, 10.2 L4, L5 | Counter store. | Apply decision 10 for Linux. Xous stays open. TPM object names wait. | partly closed | `L17`. Q26, Q33 |
| major | 10.3 steps 8 to 11 | Build file format. | Apply decision 9 for Linux. Xous stays open. | partly closed | `L16`. Q25 |
| major | 11.4, 11.2 | Hybrid mode needs `active` algorithms. | Keep the rule. | partly closed | `L15`. Activation waits for maintainers. |
| major | 12.1, 12.2 | `seal.toml` schema. | Describe every field. | closed | 12.1 |
| major | U2, U5 | Challenge and seal commands. | Write numbered rules and commands. | partly closed | `U7` to `U13`, 14.5.1. `presence_key` bytes wait. |
| major | 13.1 R2, R6 | Generated trait and bridge tests. | Wait for the bridge proposal. | waiting for a decision | `docs/proposals/bridges.md` |
| major | 13.2 | `usize` and later loaders. | Already defined. | closed | 13.2 |
| major | 14.3 | Missing error codes. | Add codes for new rules. | partly closed | 14.3. Some old rules still share a general code. |
| major | 14.5 | Command options. | Define seal and slot commands. | closed | 14.5, 14.5.1 |
| major | 16.2, 16.3 | Tests without exact results. | Add table rows. | partly closed | 16. Test files are still not stored. |
| major | 16.2 test T2-1 | Wrong column. | Already corrected. | closed | 16.2 |
| major | 16.4 | Base container and fuzz limits. | Apply the 16 MiB limit. Base container waits. | partly closed | 16.4. Q30 |
| major | 15 | Specification file name. | Apply decision 17. | closed | `SPECIFICATION.md` |
| major | 18 | Known open decisions. | Leave known. Licences still waiting. | waiting for a decision | Section 18 |
| minor | 3.2 | Unused `all` and `any`. | Leave for later. | open | |
| minor | 4.6 G1 | G1 repeats the grammar. | Leave for later. | open | |
| minor | 14.2 | Rust sketch uses `RangeError`. | Leave for later. | open | |
| minor | 6.3 | No fault code for `?`. | `?` returns an error value. It is not a fault. | closed | `G12` |
| minor | 12.5 | Warning line uses a symbol. | Leave for later. | open | |
| minor | 16.3, 16.4 | Test IDs look like rule IDs. | Leave for later. | open | |
| minor | 14.4 | GPU links are background. | Leave for later. | open | |

## Rules without a test

Many rules still have no stored test file. Table rows now exist for the new 0.4.0 rules. Rules that still have no test ID include X4, G3, G4, T12, M5, M6, M10, M11, C2, F2, F3, F4, P1, P2, P6, D1, D2, D3, A1, A5, and most of sections 9 to 14.

## Owner decisions

Used in this draft: language decisions 1 to 8, platform decisions 9 to 12, signing and sealing decisions 13 to 16, repository decision 17, and the CESS candidate list.

Waiting: test signing, licences, Linux sandbox proposal, bridge proposal, `presence_key` bytes, software-token parameters and file format, Linux TPM object names, Xous format, Xous storage, supervisor name, service lookup, and the section 18 items.

## What could not be checked

- No Segl compiler or parser exists. Changes were checked by reading.
- No tests, builds or programs were run.
- CESS review documents were not opened. Review claims from CESS were not copied.
- RFC 9580 packet versions were read from the published RFC text in an earlier pass.
- Presence-token settings were not confirmed on real hardware.
- The Linux sandbox and bridge proposals were not tested on a real system.
- External links were not fetched in this pass.
