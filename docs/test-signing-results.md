# Test signing results

Date: 1 January 2027

This report records one run of the container tool tests. It does not approve any algorithm. Every registry entry that the programs use is still `proposed` or `suspended`. No entry is `active`.

AI tools were used to write the tool, the tests and this report (`Z4`).

Update, 2 January 2027: the container format and signatures are unchanged. `cargo test --test release` passed 8 tests after the registry changes for `Q46` to `Q52`, including the new `k5_answers_of_0_13_are_in_the_registry`. The other container tests were not run again. The new signatures were not built, because official test vectors were missing. See `docs/proposals/cipher-migration.md`.

## Tool versions

| Tool | Version |
|---|---|
| `rustc` | 1.94.0 |
| `cargo` | 1.94.0 |
| GnuPG | 2.4.4 |
| `pgp` | 0.23.1, MIT OR Apache-2.0 |
| `minicbor` | 2.3.1, BlueOak-1.0.0. The tool encodes CBOR itself and uses this crate only as a recorded dependency. |
| `sha2` | 0.11.3, MIT OR Apache-2.0 |
| `rand` | 0.10.5, MIT OR Apache-2.0 |

The parsers in the tool check lengths before they read data. The tests below used those parsers. Fuzz tests were not run.

## Commands

```text
cd tools/segl-container
cargo test --features test-signing --offline
cargo test --offline
```

The first command builds `segl-test`. The second builds `segl`.

GnuPG tests used a new temporary `GNUPGHOME`. They did not use the normal GnuPG folder. The temporary folder was deleted after the test.

## Results

| ID | Expected | Actual |
|---|---|---|
| B-1 | Accepted | Accepted |
| B-2 | `L-HEADER` | `L-HEADER` |
| B-3 | `L-HEADER` | `L-HEADER` |
| B-4 | `L-HEADER` | `L-HEADER` |
| B-5 | `L-HEADER` | `L-HEADER` |
| S-1 | `L-SIG` | `L-SIG` |
| S-2 | `L-SIG` | `L-SIG` |
| S-3 | `L-SIG` | `L-SIG` |
| N-1 | `L-MANIFEST` | `L-MANIFEST` |
| N-2 | `L-MANIFEST` | `L-MANIFEST` |
| N-3 | `L-MANIFEST` | `L-MANIFEST` |
| N-4 | `L-MANIFEST` | `L-MANIFEST` |
| H-1 | `L-HASH` | `L-HASH` |
| H-2 | `L-HASH` | `L-HASH` |
| P-1 | `L-POLICY` | `L-POLICY` |
| P-2 | `L-POLICY` | `L-POLICY` |
| P-3 | `L-POLICY` | `L-POLICY` |
| K-1 | `L-SIG` | `L-SIG` |
| K-2 | `L-SIG` | `L-SIG` |
| T-1 | Accepted | Accepted |
| T-2 | `L-PURPOSE` | `L-PURPOSE` |
| T-3 | `L-SIG` | `L-SIG` |
| T-4 | `L-PURPOSE` | `L-PURPOSE` |
| T-5 | `L-MANIFEST` | `L-MANIFEST` |
| T-6 | `L-MANIFEST` | `L-MANIFEST` |
| T-7 | `L-SIG` | `L-SIG` |
| T-8 | `L-SIG` | `L-SIG` |
| T-9 | `L-POLICY` | `L-POLICY` |
| T-10 | `L-POLICY` | `L-POLICY` |
| T-11 | Unknown command, exit code 2 | Exit code 2 |
| Byte flip outside the signature section | Every changed file refused | Every changed file refused |
| Pack twice | Identical files | Identical files |
| Release build refuses a signed test container | `L-SIG` | `L-SIG` |
| Release build refuses a `proposed` algorithm | `L-SIG` | `L-SIG` |
| Test build refuses a container that is not marked test | `L-PURPOSE` | `L-PURPOSE` |
| `sign` refuses a key that is not listed | Refused | Exit code 3 |
| GnuPG signs the `segl manifest` output | Accepted, then `L-SIG` after one byte change | Accepted, then `L-SIG` |
| Release `pack` writes purpose `release` | Purpose `release` | Purpose `release` |

Passed: 39
Failed: 0
Not run: the items in the next section

T-4 used a made-up registry that exists only in unit-test code. `crypto/registry.toml` was not changed.

## Not tested

| ID | Status |
|---|---|
| Q-1 | Not implemented |
| Q-2 | Not implemented |
| Q-3 | Not implemented |
| R-1 | Not implemented |
| S-4 | Not run |
| S-5 | Not run |
| L-1 to L-6 | Not run |
| N-5, N-6 | Not run |
| D-1, F-1 | Not run |
| FZ-1 and other fuzz tests | Not run |
| Sealed container tests | Not run |
| Program and service packing | Not run. This draft packs libraries only. |
| Rollback, dependencies, sandbox, sealing | Not implemented in this tool |

`verify` reports that it did not check container rollback, policy rollback or dependencies.

## What this does not approve

- No algorithm was set to `active`.
- No review was recorded as opened or confirmed.
- The project still has one maintainer. Release signing stays blocked until a second maintainer exists.
- Changes to specification sections 9 to 12 stay drafts (`Z3`).
