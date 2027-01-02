# AGENTS.md

Instructions for AI tools that work on this repository.

## What Segl is

Segl is a draft programming language. It combines ownership, range types, contracts, and OpenPGP-signed containers. The specification is the only source of truth.

## Current state

- The specification is a draft, version 0.16.0.
- Segl has its own compiler design. The compiler checks Segl, lowers it to SIR, and produces machine code. It does not translate Segl to Rust.
- `seglc` in `tools/segl-compiler` checks names, types, ranges, ownership, contracts, source file names (`N8`) and `main` (`W1` to `W3`). `seglc emit-sir` writes SIR. `seglc test` runs each `test` block in its own process in an interpreter. `seglc build` produces unsigned `linux-x86_64` programs with Cranelift. They are not sandboxed when started directly. `segl-test pack` can put them into a test container, and `segl-test run` starts such a container in a sandbox when the program has no bridges and no permissions other than console, storage and `crypto.use`. A separate broker process grants console and storage permissions, and another one grants `crypto.use`. `Vec` and `String` work. `Console` and `Storage` give a program text output, text input and text files. Tasks, protected objects and channels work inside one program. A test build of `seglc` (`--features test-signing`) accepts signed libraries from test containers (`D10` to `D22`), compares a container with a new build through `seglc rebuild` (`J64`) and offers the draft `Crypto` module (`T52`). `C6` (`E0404`) is checked with `seglc check --previous`.
- `seglc` supports: Integers up to 128 bits, `f32`, `f64`, `Duration`, `Instant`, `bool`, `()`, range and `new` types, records, enums, tuples, arrays, slices, `Option`, `Result`, `?`, `str`, `String`, `Vec`, functions, methods (also with `self` by value), traits, generic functions, records, enums and `impl` blocks with trait bounds, constants, `if`, `match`, loops, ownership and borrowing, `pre`, `post`, `old`, `result`, `invariant`, protected objects, tasks and channels in programs, `loop every`, `select`, `Console` and `Storage` with their permissions in programs, `String.from`, `push` and `byte` for text, `Secret<T>` and `Console.read_secret`, signed libraries, `Crypto` and bytes in `Storage` in a test build of `seglc`, `test` blocks and `main`.
- `seglc` does not support: Service calls, bridges, other permissions, dependencies outside a test build, the `embedded` profile, fixed-point types, record layout, generic traits, methods with their own type parameters, targets other than `linux-x86_64`, GPU support and `seglc pack`. `docs/compiler-results.md` has the full list.
- Do not claim that a program built by `seglc` is signed or sandboxed by itself. The only sandbox is the one `segl-test run` applies to test programs without bridges, with no permissions or only console, storage and `crypto.use` permissions. The release program `segl` has no `run`. `seglc` itself does not pack it. `seglc test` uses the interpreter.
- A container tool exists in `tools/segl-container`. It does not compile Segl source.
- The fixed cipher set in sections 11.6 to 11.9 is a draft. Container format 2 uses ECDSA on brainpoolP512r1 together with XMSS-SHAKE256_16_256, and SHA3-512. It is built for test builds only, and the release program refuses every signature (`K28`). Format 1 and Ed25519 are removed from the container tool (`B5`). Key agreement and sealing of containers are not built.
- The `Crypto` module (`T52` to `T56`, `K31` to `K38`) is a draft for test builds. Its format needs review by a cryptographer. Do not present it as fit for real data. `seglc test` uses a stand-in that encrypts nothing (`T56`).
- Encrypted disks (section 12.7) are a draft. `tools/segl-keyholder` is only a test simulation with stand-in algorithms. There is no key holder hardware or firmware.
- The examples in `examples/` pass `seglc check`. `examples/notes` uses a library, so it needs the test build of `seglc` and the signed library (`docs/first-program.md`). `examples/locked_notes` also needs the test build. Their tests run in the interpreter and, in the compiler tests, as machine code.
- Do not call Segl, or software written in it, "secure", "tamper-proof" or "unhackable". Say what is checked, when, and what is not.
- No independent person has reviewed the code or the design. Keep the "Security status" section in `README.md`.

## Where things are

| Path | Role |
|---|---|
| `SPECIFICATION.md` | The specification. |
| `LICENSE`, `LICENSES/` | Which licence applies to each path, and the licence texts. |
| `README.md` | Introduction for a programmer who has not heard of Segl. |
| `docs/completeness-report.md` | Known gaps and their status. Do not treat a gap as a hidden feature. |
| `docs/decisions.md` | Decisions already used, and questions that wait for the owner. |
| `docs/proposals/` | Proposals that are not specification text. |
| `docs/ai-tools.md` | Which tool reads which instruction file. |
| `crypto/registry.toml` | Algorithm registry. No entry is `active`. |
| `examples/` | Example containers. |
| `examples/step_counter/` | Small library with a range type, enum, contract, `Result`, `match` and tests. |
| `examples/first_program/` | Small program with `main`. `docs/first-program.md` shows how to pack and start it. |
| `examples/two_tasks/` | Small program with two tasks and channels. |
| `examples/notes/` | Small program that reads a text file, shows a count and writes a report. It uses `Text_Tools`. |
| `examples/text_tools/` | Small library that counts lines and words. |
| `examples/locked_notes/` | Small program that encrypts a note with a password and opens it again. |
| `examples/porting/` | Porting examples. Checked and run by `seglc`. Each Segl folder matches its container name (`T17`). |
| `docs/porting/` | Porting guides, including a computer-vision plan. |
| `docs/compiler-results.md` | Compiler test results and unsupported features. |
| `docs/ownership-review.md` | Where `seglc` enforces `M1` to `M32`, for a human reviewer. |
| `docs/review-guide.md` | Guide for a volunteer reviewer. No independent review has happened. |
| `docs/published-tests.md` | Results of tests with published answers, and what has none. |
| `tests/published/` | Published test files. `SOURCES.tsv` gives source, version, licence and SHA3-512. Never change an expected answer. |
| `docs/releasing.md` | How a compiler release would be built and signed. |
| `docs/test-signing-results.md` | Container tool test results. This does not approve any algorithm. |
| `docs/source-check-results.md` | Source-check test results. This does not approve any algorithm. |
| `docs/ai-testing.md` | How to plan leak tests, illegal-operation tests and fuzzing. |
| `tools/segl-container/` | Container pack, sign, attach, verify and verify-source tool. `segl-test run` starts a test program. |
| `tools/segl-compiler/` | Segl compiler, version 0.16.0. |
| `tools/segl-rt/` | Runtime for built programs. `seglc` carries it inside its own binary. |
| `tools/segl-loader/` | Sandbox loader behind `segl-test run`, for test programs, and the broker for console and storage permissions. It also holds the sandbox code of the signature helper. |
| `tools/segl-crypto-helper/` | Confined helper that verifies signatures with Botan 3.14.1 for test builds (section 14.8). The same folder holds `segl-crypto-broker`, a separate process for `Crypto` (section 14.12). |
| `tools/segl-test-signer/` | Test-only signer behind `segl-test sign`. It keeps the XMSS state. |
| `tools/segl-keyholder/` | Test-only simulated key holder. Build with `--features simulated`. |
| `tools/segl-crypto-trial/` | Trial of Sequoia and Botan. Not part of any release. Results are in `docs/proposals/cipher-migration.md`. |
| `docs/proposals/cipher-migration.md` | Order of work, libraries, trial results and conflicts for the fixed cipher set. |
| `docs/proposals/libraries.md` | Provisional choices for libraries in `seglc`. |
| `docs/proposals/crypto-module.md` | Provisional choices for the `Crypto` module. |
| `docs/manual/encrypted-disks.md` | Guide to the draft encrypted disk design. |
| `docs/manual/permissions.md` | Guide to permissions and the broker for beginners. |
| `docs/manual/libraries.md` | Guide to signed libraries for beginners. |
| `docs/manual/secrets.md` | Guide to secrets, passwords and encryption for beginners. |
| `tests/compile-pass/`, `tests/compile-fail/`, `tests/run/`, `tests/projects/` | Language tests for `seglc`. |
| `tests/keys/` | Published test keys. Never trust them. |
| `tests/containers/` | Stored test containers and signatures. |

## Working rules

- Treat the specification as the only source of truth.
- Never invent language features, functions, error codes, file fields, or tool options.
- If the specification has no answer, report a gap. Do not fill it from Rust, Ada, or another language unless the specification says Segl behaves the same way.
- Cite rule identifiers such as `T2`, `M1` or `L-SIG`. Never renumber them.
- Change the specification only when a person asks for that change.
- Do not create extra files unless a person asks for them.
- Run tests or builds only when the person asks. Then say what was not checked.
- Do not commit or push unless a person asks.
- Write plain English. Do not use emojis in code, comments, or documentation.
- Contributors must state when they used AI tools (`Z4`).

## Security rules

- Never handle real private keys, PINs, or recovery keys.
- Never sign anything for a person.
- Never weaken a security check.
- `unsafe` Rust is allowed only in bridge crates, in `tools/segl-rt` and in `tools/segl-loader` (`R4`). In `tools/segl-rt` it is only for system calls, start-up and memory, in `src/sys.rs`. In `tools/segl-loader` it is only for system calls and process start, including the shared sandbox code for the signature helper, in `src/sys.rs`. In test builds `segl-crypto-broker` and `segl-crypto-vectors` use it only to call Botan. Every block needs a `// SAFETY:` comment. `tools/segl-compiler` forbids it.
- Never mark an algorithm as `active`. Two maintainers must confirm two independent reviews first (`K1` to `K3`, section 11.2).
- Never write that a review is confirmed. Never write your own cipher, curve, hash, key derivation, random number generator or signature algorithm.
- Run `cryptsetup` only on image files in a temporary folder, and GnuPG only with a temporary home folder.
- Do not put secrets in logs, examples, or fault reports (`F3`, `H6`).
- Report security problems only as section 15.2 `Z5` describes. Do not open a public issue for them unless a person asks.

## Codeberg

Codeberg is the preferred host. Its terms ban projects that mostly consist of AI-generated code. People must write most of the code. Contributors state when they used AI. See specification section 15.1.

## Segl syntax that is easy to confuse

Use only forms the specification defines. These pairs are easy to mix up.

| Segl | Easy to confuse with | What the specification says |
|---|---|---|
| `-- comment` | Rust `//` | Comments run to the end of the line. There are no block comments (`X4`). Ada also uses `--`. |
| `:=` | Rust `=` | Assignment uses `:=`. |
| `end` | Rust `}` | Blocks, types, matches and containers close with `end`. |
| `elsif` | Rust `else if` | The keyword is `elsif`. |
| `a .. b` in `for` | Rust `a..b` exclusive | `for i in a .. b` includes both ends, as in Ada. |
| `and` `or` `not` | Rust `&&` `\|\|` `!` | Use the word operators (`G3`). |
| `type P is range 0 .. 100` | A Rust newtype or an Ada subtype | A value outside the range must not be stored (`T2`). |
| `pre` / `post` | A comment or a Rust attribute | Contracts are checked in every build (`C2`). Body and specification contracts must match (`C5`). |
| `container` / `container body` | A Rust module | A container has a specification file and a body file. |
| `use Sensors 1.4 signed_by "..."` | Rust `use` | This names a signed dependency (`D1`). |
| `Sensors.read(1)` | A short import | Names of a library are always written in full (`T18`, `D15`). |
| `test "name" is` | Rust `#[test]` | Tests are declarations in the language. |
| `match x is` / `when` | Rust `match` arms | `match` must cover every case (`T7`). |
| `Ok(())` | A fully defined Rust `Result` | `Ok`, `Err`, `Some` and `None` are defined in section 5.5. |
| `fn main()` | A Rust or C entry point | A program or service needs exactly one `main` (`W1`). A library has none (`W3`). |
| No `unsafe` in Segl source | Rust `unsafe` | Segl source has no `unsafe` (`M6`). |
| `.sbx` / `.sbxs` | An ordinary binary or archive | A container is signed. A sealed container is also encrypted. |
| `xs[i]` | Indexing a `Vec` | `G7` and `G14` cover arrays and slices. A `Vec` uses `get`. |
| `channel C: i32 capacity 4` | Rust `channel(4)` | A channel is declared at container level (`P4`). `Sender` and `Receiver` are withdrawn (`P19`). |
| `len` | A character count | `len` on `String` counts bytes. |
| `Console.write(text, 5s)` | Rust `println!` | Output needs `requires console.write` and a timeout (`T24`, `T42`). |
| `requires storage.read(area => "data")` | A file path | An area is a name. The person who starts the program connects it to a folder (`A9`, `A10`). |
| `Crypto.seal(&key, text, context)` | A cipher chosen by the program | Algorithms and settings are fixed. The call needs `requires crypto.use` and a context (`A13`, `T52`, `K36`). |

## Safety testing

Read `docs/ai-testing.md` before you plan leak tests, illegal-operation tests or fuzzing. Do not create or run a fuzzer, and do not start a long test, unless a person asks in that session. Test only this project's code.

## When the specification is silent

Stop and report the gap. Point to `docs/completeness-report.md` if the gap is already listed. Do not guess a rule so that an example looks complete.
