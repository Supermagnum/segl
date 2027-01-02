# Test signing results

Date: 2 January 2027. Specification and tools 0.16.0 (draft).

This report records one run of the tests for container format 2. It does not approve any algorithm. Every algorithm used is still `proposed`. No entry is `active`. Format 2 signatures are built for test builds only (`K28`).

AI tools were used to write the tools, the tests and this report (`Z4`).

## Tool versions

| Tool | Version |
|---|---|
| `rustc` and `cargo` | 1.101.0 |
| GnuPG | 2.4.4 |
| Botan | 3.14.1, through `botan` 0.14.1 and `botan-src` 0.31401.0 |
| `sha3` | 0.12.0 |
| `sha2` | 0.11.3 |

`docs/proposals/cipher-migration.md` explains the choice of libraries and lists their audits and test vectors.

## Commands and counts

| Folder under `tools/` | Command | Passed |
|---|---|---|
| `segl-container` | `cargo test --offline --locked --features test-signing` | 107 |
| `segl-container` | `cargo test --offline --locked` | 10 |
| `segl-crypto-helper` | `cargo test --offline --locked` | 18 |
| `segl-test-signer` | `cargo test --offline --locked` | 9 |
| `segl-loader` | `cargo test --offline --locked` | 39 |

No test failed. The 107 tests are 7 unit tests, `container` 34, `format2` 17, `gpg` 2, `parsers` 12, `release` 10, `signing` 10 and `source` 15. The packing and `segl-test run` tests, including the four example programs and the tests of the crypto broker, are in `docs/compiler-results.md`.

GnuPG always used a new temporary `GNUPGHOME`, which was deleted afterwards.

## Results

| ID | Expected | Actual |
|---|---|---|
| B-1 | Accepted | As expected |
| B-2 | `L-HEADER` | As expected |
| B-3 | `L-HEADER` | As expected |
| B-4 | `L-HEADER` | As expected |
| B-5 | `L-HEADER` | As expected |
| S-1 | `L-SIG` | As expected |
| S-2 | `L-SIG` | As expected |
| S-3 | `L-SIG` | As expected |
| N-1 | `L-MANIFEST` | As expected |
| N-2 | `L-MANIFEST` | As expected |
| N-3 | `L-MANIFEST` | As expected |
| N-4 | `L-MANIFEST` | As expected |
| H-1 | `L-HASH` | As expected |
| H-2 | `L-HASH` | As expected |
| P-1 | `L-POLICY` | As expected |
| P-2 | `L-POLICY` | As expected |
| P-3 | `L-POLICY` | As expected |
| Q-1 | `L-POLICY` | As expected |
| Q-2 | `L-SIG` | As expected |
| Q-3 | `L-SIG` | As expected |
| K-1 | `L-SIG` | As expected |
| K-2 | `L-SIG` | As expected |
| L-2 | `L-POLICY` | As expected |
| N-5 | `L-MANIFEST` | As expected |
| S-4 | `L-SIG` | As expected |
| S-5 | `L-SIG` | As expected |
| T-1 | Accepted | As expected |
| T-2 | `L-PURPOSE` | As expected |
| T-3 | `L-SIG` | As expected |
| T-4 | `L-PURPOSE` | As expected |
| T-5 | `L-MANIFEST` | As expected |
| T-6 | `L-MANIFEST` | As expected |
| T-7 | `L-SIG` | As expected |
| T-8 | `L-SIG` | As expected |
| T-9 | `L-POLICY` | As expected |
| T-10 | `L-POLICY` | As expected |
| T-11 | Unknown command, exit code 2 | As expected |
| VS-1 | Accepted | As expected |
| VS-2 | `L-SOURCE`, and the file is named | As expected |
| VS-3 | `L-SOURCE` | As expected |
| VS-4 | `L-SOURCE`, and the file is named | As expected |
| VS-5 | `L-SOURCE`, and the file is named | As expected |
| VS-6 | `L-SOURCE` | As expected |
| VS-7 | `L-SOURCE` | As expected |
| VS-8 | `L-SOURCE` | As expected |
| VS-9 | Accepted, and the file is listed as not checked | As expected |
| VS-10 | The same code as `segl verify` | As expected |
| VS-11 | `L-SIG` | As expected |
| VS-12 | Identical | As expected |
| VS-13 | Exit code 2 | As expected |
| VS-14 | `L-SOURCE`, and the file is named | As expected |
| SG-1 | `L-SIG` | As expected |
| SG-2 | `L-SIG` | As expected |
| SG-3 | `L-SIG`, or `L-POLICY` for a policy | As expected |
| SG-4 | `L-SIG` | As expected |
| SG-5 | Refused | As expected |
| SG-6 | `L-HEADER` with a message | As expected |
| SG-7 | `L-SIG` | As expected |
| SG-8 | `L-SIG` | As expected |
| SG-9 | `L-POLICY` | As expected |
| SG-10 | `L-POLICY` | As expected |
| CH-1 | Refused | As expected |
| CH-2 | Refused | As expected |
| CH-3 | Refused | As expected |
| CH-4 | Refused | As expected |
| CH-5 | Refused | As expected |
| CH-6 | Refused | As expected |
| XS-1 | Second refused | As expected |
| XS-2 | Number not used again | As expected |
| XS-3 | Refused | As expected |
| XS-4 | Refused | As expected |
| XS-5 | Refused | As expected |
| N-6 | `L-SOURCE` in `verify-source` | As expected |
| L-3 | `L-TARGET` | As expected |
| SG-11 | `L-POLICY` | As expected |
| SG-12 | `L-SIG` | As expected |
| SG-13 | `L-HEADER` | As expected |
| SG-14 | Read within 5 seconds | As expected |
| SG-15 | Same identifier | As expected |
| CH-7 | Statically linked helper in its own namespaces | As expected |
| PS-1 to PS-3 | Refused, or listed below | As expected |
| Every byte outside the signature section changed, one at a time | Every changed file refused | As expected |
| Pack twice | Identical files | As expected |
| Stored base container | Matches a fresh pack | As expected |
| `K-1` for each of the four algorithms | `L-SIG` | As expected |
| OpenPGP parser with cut and altered packets | Refused | As expected |
| GnuPG signs the `manifest` output | Accepted, then `L-SIG` after one changed byte | As expected |
| GnuPG verifies a stored OpenPGP part | Accepted | As expected |
| `segl-test sign` without state, then with state | Exit code 3, then accepted | As expected |
| `sign` with an unlisted key | Refused | As expected |
| Release program with format 2 and format 1 | Refused | As expected |
| SHA3-512 known answer and deeply nested CBOR | Matched, refused | As expected |
| XMSS and ECDSA vectors through the helper | As expected | As expected |
| Malformed helper requests | No answer | As expected |
| XMSS signature with another number than reserved | Not released | As expected |

## How some tests were run

- One XMSS signature takes about 6.5 seconds. Most tests therefore reuse signatures stored in `tests/containers/signatures/`. They use numbers below 4096. If an ordinary signature is missing, for example because another linker produced a different program, the test signs live and is slower.
- `T-4` uses a made-up registry that exists only in unit-test code. It runs inside the test build, because the release program has no helper.
- `S-3`, `S-4` and `S-5` change the hash byte of a valid signature. GnuPG does not make those signatures on this curve. The parser refuses them before any signature is checked.
- `CH-1` to `CH-4` and `CH-6` use stand-in programs in place of the helper.
- Most XMSS state tests use a stand-in signature. One test signs for real. `XS-2` simulates the stop with an error. No process was killed and no power was cut.

## Changed expectations

- `Q-1` now checks that a policy with the withdrawn `crypto` field is refused.
- `Q-2` and `Q-3` now break the ECDSA part and the XMSS part.
- `S-4` and `S-5` no longer depend on the registry status of the hash.
- `D-1` names `manifest_sha3_512`.

## Changes in 0.14.0

The root key and the policy signature are now checked before the policy is read (step 2a, `L25`). No existing test changed its code, because a refused algorithm or a missing helper stays `L-SIG`. These combinations changed:

| Case | Before | Now |
|---|---|---|
| Bad, missing or malformed container signature and a bad policy signature or root key | `L-SIG` | `L-POLICY` |
| Bad manifest or wrong container purpose and a bad policy signature or root key | `L-MANIFEST` or `L-PURPOSE` | `L-POLICY` |
| Bad container signature or manifest and a policy with the wrong purpose | `L-SIG`, `L-MANIFEST` or `L-PURPOSE` | `L-POLICY` |
| Bad policy signature or root key and a refused algorithm, in the test build | `L-SIG` | `L-POLICY` |
| Policy that can't be parsed and a refused algorithm | `L-POLICY` | `L-SIG` |
| `segl-test run` with a build that is not static PIE | Exit code 2 | `L-TARGET`, exit code 3 |

`N-6` moved to `verify-source` and expects `L-SOURCE`. `verify` now prints `source_hash not checked`. No tool hashed a whole container file before `N16`.

## Changes in 0.15.0

- `dependencies` in a manifest must have the form of `N17`. Other content is `L-MANIFEST`.
- A revoked signer of a listed dependency is `L-POLICY` (`L26`). `verify` lists the dependencies (`J60`).
- `segl-test pack` packs libraries strictly (`J58`). The test of `N4` now packs its tree through the release path and marks it as a test.
- `segl-test sign` checks the form of the signature it made.

## Changes in 0.16.0

- `toolchain` may hold `runtime_sha3_512`, `ld` and `ld_sha3_512` (`N18`). The build record format is `segl-build-3`.
- A listed library signer outside the policy gives a warning (`L27`).
- `segl-test` accepts `crypto.use` and starts `segl-crypto-broker` (`A13`, `J74`).

### GnuPG versions

The form of `S6` was tested only with GnuPG 2.4.4. No other version was available on the test computer without root, and `gpg2` there is a link to the same program. A signature of another form is refused with a line that explains this (`S8`).

### Fixed parser tests

`PS-1` to `PS-3` in `tools/segl-container/tests/parsers.rs` use one stored signature and `tests/containers/base.sbx`. They are not a fuzzer.

- Every shorter length of the OpenPGP packet and of the container was refused.
- Each of the 512 bits of the container header was refused.
- Each bit of the OpenPGP packet was changed and given to the parser. The parser alone accepted 96 bits of the issuer fingerprint, 32 of the creation time, 16 of the digest prefix and 1014 of `r` and `s`. The last count depends on the stored signature. These fields hold values that differ between valid signatures. The digest prefix check refused the first three groups. All 1014 others went through the helper and were refused.
- Each length field of the header, the signature section and the packet was set to 0, 1, its largest value and one more than allowed. All were refused except the valid count of 1. This ran with 256 MiB of address space.

## The signature helper

`segl-crypto-helper` verifies ECDSA and XMSS with Botan in a separate process (`J31` to `J34`). It has no code for private keys.

- Before it reads a request, the helper gives up access to files, forbids new processes and limits its system calls. It can only read from its input and write to its output. It is statically linked and works in a child process inside its own namespaces with an empty file system.
- Each process answers one request in a fixed format. A crash, a wrong or long answer, or no answer within 10 seconds refuses the signature.
- The build of `segl-test` also builds the helper and stores its SHA3-512 digest inside `segl-test`. At run time `segl-test` reads the helper once, compares the digest and starts the same bytes from a sealed memory file. Replacing the file later has no effect. The signer is pinned in the same way.

Limits: the pin trusts the build. The kernel still maps its vDSO page into the process. Building the helper needs the static C and C++ libraries, and verifying needs unprivileged user namespaces. Whoever can replace `segl-test` can replace the pin. Nobody independent has reviewed the helper or its sandbox.

## XMSS state and its limits

An XMSS key must never sign two messages with the same number (`K20`). `segl-test-signer` keeps the next number in a file (`J35` to `J37`).

- It holds an exclusive lock for the whole operation. A second signer is refused.
- It writes the next number to a new file, flushes it, renames it, flushes the folder and reads it back before it makes the signature.
- It refuses missing or damaged state, state lower than its second copy or than a number it can see in use, and a key with no numbers left.

Software alone cannot detect these cases:

- **A restored backup.** If the whole state folder is restored, both copies agree and numbers are used again. The same holds for a virtual machine snapshot, a file system snapshot or a copied disk image.
- **A second folder.** `init` in another folder, or after deleting the folder, starts again at the first number.
- **A second computer.** Every copy of the published test keys starts at the same number. The tests do this on purpose.
- **A disk that lies.** A drive or file system that reports a flush before the data is stored can lose the new number in a power cut.
- **Deliberate changes.** The check value finds damage. Anyone who can write the folder can compute a new one.
- **Another program.** Whoever has the private key can sign with any number outside this tool.

This is acceptable only for published test keys. Real keys need state that cannot be copied or rolled back, such as a hardware token or a monotonic counter (`K21`, `K22`).

## Not run

| ID | Reason |
|---|---|
| R-1 | No version counter is stored (`J24`) |
| L-4 | There is no release loader and no software test token |
| L-6 | There is no Xous support |
| FZ-1 and other fuzzing | No fuzzer was written or run |
| Sealed container tests | Sealing is not built |
| Official XMSS and OpenPGP vectors | None were available |

Covered only indirectly:

| ID | What ran |
|---|---|
| L-1 | `segl-test run` without `--policy` gives exit code 2. The release program has no `run` |
| L-5 | `segl-test run` printed that rollback protection is unavailable when the guide was followed by hand |
| L-8 | `VS-13` covers the same lookup for `verify-source` |
| F-1 | The compiler tests refuse an unknown key in `segl.toml` through the library |
| D-1 | Run by `tools/segl-compiler/tests/libraries.rs` |

`verify` reports that it did not check container rollback or policy rollback. For dependencies it reports that it checked the form of the list and revocation, and not the libraries themselves, their signatures or whether the program was built from them.

## What this does not approve

- No algorithm was set to `active`.
- No review was recorded as opened or confirmed.
- The project still has one maintainer. Release signing stays blocked until a second maintainer exists.
- Changes to specification sections 9 to 12 stay drafts (`Z3`).
