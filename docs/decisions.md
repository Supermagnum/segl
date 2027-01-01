# Decisions

This file records the decisions used for specification 0.4.0 and the questions that still wait for the owner.

Changes to sections 9 to 12 need approval from two maintainers (`Z3`).

## Owner's answers in this round

| Question | Answer | Status |
|---|---|---|
| Ban AES, SHA-2, SHA-3 and ML-KEM as CESS does | NO | Not applied. No ban report was written. |
| Test-signing proposal | WAITING | Question stays open. Specification unchanged on that point. |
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

## Open questions

| ID | Question | Options | Recommendation | Sections | Status |
|---|---|---|---|---|---|
| Q1 | Test signing while algorithms are `proposed` | See `docs/proposals/test-signing.md` | Accept the test build, or wait for activation | 11, 17 | Waiting for the owner |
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
