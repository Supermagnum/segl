# Source check results

Date: 1 January 2027

This report records the container tool tests after `verify-source` was added, and a later run after `N8` refused an extra top-level `.segl` file. It does not approve any algorithm. Every registry entry that the programs use is still `proposed` or `suspended`. No entry is `active`.

AI tools were used to write the tool, the tests and this report (`Z4`).

Update, 2 January 2027: this report describes the withdrawn format 1. `VS-1` to `VS-14` were run again with format 2. See `docs/test-signing-results.md`.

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

The parsers in the tool check lengths before they read data. Fuzz tests were not run. No fuzzer was written.

## Commands

```text
cd tools/segl-container
cargo test --features test-signing --offline
cargo test --offline
```

The first command builds `segl-test`. The second builds `segl`.

GnuPG tests used a new temporary `GNUPGHOME`. They did not use the normal GnuPG folder.

## Source-check results

| ID | Expected | Actual |
|---|---|---|
| VS-1 | Accepted | Accepted |
| VS-2 | `L-SOURCE`, and the file is named | `L-SOURCE`, `step_counter.segl` named |
| VS-3 | `L-SOURCE` | `L-SOURCE` |
| VS-4 | `L-SOURCE`, and the file is named | `L-SOURCE`, `tests/extra.txt` named |
| VS-5 | `L-SOURCE`, and the file is named | `L-SOURCE`, `assets/icon.txt` named |
| VS-6 | `L-SOURCE` | `L-SOURCE` |
| VS-7 | `L-SOURCE` | `L-SOURCE` |
| VS-8 | `L-SOURCE` | `L-SOURCE` |
| VS-9 | Accepted, and the file is listed as not checked | Accepted, `notes.txt` listed as not checked |
| VS-10 | The same code as `segl verify` | Same code as `segl verify` |
| VS-11 | `L-SIG` | `L-SIG` |
| VS-12 | Identical | Identical |
| VS-13 | Exit code 2 | Exit code 2 from the unknown-architecture helper |
| VS-14 | `L-SOURCE`, and the file is named | `L-SOURCE`, `extra.segl` named |

VS-13 was not run as `segl verify` on an unknown host. This machine is `x86_64`. The helper that chooses the default target returned exit code 2 for architecture `sparc`.

## Full test run

The latest run is 1 January 2027, after the `N8` check.

| Command | Result |
|---|---|
| `cargo test --features test-signing --offline` | Passed. Library unit test 1, `container` 33, `gpg` 1, `release` 4, `signing` 11, `source` 15. |
| `cargo test --offline` | Passed. `release` 4. |

Passed in the source-check file: 15
Failed: 0

The earlier container tests still passed. No expected result was changed to make a test pass.

## Not tested

| Item | Status |
|---|---|
| FZ-1 and other fuzz tests | Not run. No fuzzer exists. |
| Leak tests of Segl programs | Not run here. See `docs/compiler-results.md`. |
| Illegal-operation tests of Segl programs | Not run here. See `docs/compiler-results.md`. |
| `seglc build` reading a library from a verified container | Specified in `D9`. Built in 0.15.0 for test builds. See `docs/compiler-results.md`. |
| Program and service packing | Not run. This draft packs libraries only. |
| `verify-source` of a program or service folder | Not run. This draft packs libraries only. |
| Process run of VS-13 on an unknown host | Not run. This host is `x86_64`. |
| Sealed containers, rollback, sandbox | Not implemented in this tool |

`verify` and `verify-source` report that they did not check container rollback, policy rollback or dependencies.

## What this does not approve

- No algorithm was set to `active`.
- No review was recorded as opened or confirmed.
- The project still has one maintainer. Release signing stays blocked until a second maintainer exists.
- Changes to specification sections 9 to 12 stay drafts (`Z3`).
