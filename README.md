# Segl

## Open Invention Network

![Open Invention Network member](docs/oin-member-horiz.jpg)

This project is registered with the [Open Invention Network (OIN)](https://openinventionnetwork.com/). OIN is a defensive patent pool: members cross-license Linux-related patents so participants can ship and use open-source software with reduced patent exposure.

---

Segl is a draft programming language for programs that must keep working when input is wrong or hostile. It is based on Rust and Ada. From Rust it takes ownership, and from Ada it takes range types and contracts. It adds signed containers to these. Segl has its own compiler. That compiler checks Segl, lowers it to SIR, and produces machine code. It is written in Rust for now. A user of a finished compiler does not need Rust.

New to programming? Read [Segl for Dummies](docs/segl-for-dummies.md).

Status: the specification is a draft, version 0.16.0. `seglc` in `tools/segl-compiler` checks names, types, ranges, ownership, contracts, source file names (`N8`) and `main` (`W1` to `W3`). `seglc emit-sir` writes SIR. `seglc test` runs each `test` block in its own process in an interpreter. `seglc build` produces unsigned `linux-x86_64` programs with Cranelift. They are not sandboxed when started directly. `segl-test pack` can put them into a test container, and `segl-test run` starts such a container in a sandbox when the program has no bridges and no permissions other than console, storage and `crypto.use`. A separate broker process grants console and storage permissions, and another one grants `crypto.use`. `Vec` and `String` work. `Console` and `Storage` give a program text output, text input and text files. Tasks, protected objects and channels work inside one program. A test build of `seglc` (`--features test-signing`) accepts signed libraries from test containers (`D10` to `D22`), compares a container with a new build through `seglc rebuild` (`J64`) and offers the draft `Crypto` module (`T52`). `C6` (`E0404`) is checked with `seglc check --previous`. A container tool in `tools/segl-container` has been tested only with published test keys. Those keys must never be trusted. See [SPECIFICATION.md](SPECIFICATION.md) for the rules.

## Security status

- Segl is a draft. Don't use it to protect real data or real systems.
- No independent person has reviewed the code or the design. The code was written and checked with AI tools.
- The project has one maintainer, so release signing is blocked.
- Published tests are used. They show correct calculation, not a safe design. See [docs/published-tests.md](docs/published-tests.md).
- Reviewers are welcome. [docs/review-guide.md](docs/review-guide.md) says where to look. These parts need review first:
  1. Ownership checker
  2. OpenPGP parser
  3. Sandbox and brokers
  4. Runtime locks
  5. `Secret<T>`
  6. Key combination
  7. Encryption format

## A short example

This library is in [examples/step_counter/](examples/step_counter/). It shows a range type, a contract and a `Result`. The examples in `examples/` pass `seglc check`. `examples/notes` uses a library, so it needs the test build of `seglc` and the signed library (`docs/first-program.md`). `examples/locked_notes` also needs the test build. Their tests run in the interpreter and, in the compiler tests, as machine code.

```segl
type Level is range 0 .. 5

type Step_Error is enum
   At_Limit
end

fn accept(n: Level, limit: Level) -> Result<Level, Step_Error>
   pre  n != limit
   post result.is_ok()
```

A value outside `0 .. 5` must not be stored in `Level`. The `pre` contract is checked on entry. Failure of `accept` is a `Result`, not an exception.

## Language features

- **Ownership without a garbage collector.** Each value has one owner, so use after free and double free are compile errors (`M1`, `M5`).
- **Range types.** A value outside the stated range must not be stored, which stops many overflow and limit bugs (`T2`).
- **Contracts.** `pre`, `post` and `invariant` are checked in every build, so a broken assumption ends the process instead of continuing (`C1`, `C2`).
- **`Result` and `Option`.** Failure and absence are values. There are no exceptions and no null (`T1`, `T13`).
- **Exhaustive `match`.** Every case must be handled, so a new variant cannot be forgotten (`T7`).
- **No implicit conversions.** A conversion must be written, so a silent change of type cannot hide (`T6`).
- **Checks stay on in release builds.** Range, bounds, overflow and contract checks are not removed for speed (`H2`).
- **Tasks without data races.** Tasks share data only through protected objects, channels or immutable values (`P1`).
- **`Secret<T>`.** Secret data is wiped on drop and can never be shown or written to a file (`M8`, `M21`). A program can compare secrets and, in test builds, hand them to `Crypto` (`M20`, `M37`).
- **Permissions.** A container can use only the permissions listed in its manifest (`A1`). A program shows text and uses files only with such a permission (`T24`, `T42`).
- **Signed libraries.** A dependency must be signed by the key the program names and must match `segl.lock` (`D1`, `D2`).
- **Signed containers.** A loader refuses a container whose signature or file hashes do not match (`L-SIG`, `L-HASH`).
- **Sealed containers.** A sealed container stays encrypted until an enrolled key unlocks it. This is specified, not built.
- **Post-quantum options.** Hybrid signatures and encryption are specified. Those algorithms are still `proposed`, so a release tool cannot use them yet.
- **Optional GPU-accelerated compiling.** `--accel gpu` is a compiler option. It does not run Segl programs on a GPU. GPU support is not built.

## What Segl borrows from Rust and Ada

The specification names ownership from Rust, and range types, contracts and inclusive `for` ranges from Ada. The other features below also resemble those languages. Segl has its own rules for each of them, so check the specification for the exact behaviour.

### Versions and dialects

- **Ada:** Segl is inspired by Ada 2012, the version that added preconditions, postconditions, type invariants, `'Old` and `'Result`. Protected objects have been part of Ada since Ada 95.
- **Ada dialects:** No Ada dialect or profile was used on purpose. Some rules still resemble SPARK and the Ravenscar profile. Like SPARK, Segl combines contracts with ownership rules and leaves out features that are hard to check, such as closures (`T27`). Like Ravenscar, the `embedded` profile creates all its tasks at startup (`P6`). Segl does not implement SPARK or Ravenscar, and it has no proof tool.
- **Rust:** Segl is inspired by the Rust 2018 edition. In that edition it became standard for a reference to count as in use only until its last use, which is also how `M24` works.
- **Rust dialects:** Segl follows standard Rust. No Rust dialect was used.

### From Rust

- **Ownership and moves.** Each value has one owner. Assigning or passing a value moves it, unless its type is `Copy` (`M1`).
- **Borrowing.** A value has either one `&mut` reference or any number of `&` references (`M2`, `M3`).
- **Dropping values.** Values are dropped at the end of their block, so no garbage collector is needed (`M5`).
- **Variables and functions.** `let`, `let mut`, `fn`, `->`, `&self` and `&mut self`.
- **`Option` and `Result`.** `Some`, `None`, `Ok` and `Err`, and the `?` operator that passes on a failure (`T1`, `G12`).
- **Enums with data and exhaustive `match`** (`T7`).
- **Traits and generics.** `trait`, `impl Trait for Type`, and bounds such as `<T: Bound>` (`T34` to `T38`).
- **Built-in types.** `i8` to `i128`, `u8` to `u128`, `usize`, `f32`, `f64`, `bool`, `str`, `String`, `Vec<T>`, `Instant`, arrays `[T; N]`, slices `&[T]` and tuples.
- **Conversions and arithmetic.** No implicit numeric conversions, `from` and `try_from`, and `wrapping_add` and `checked_add` (`T4`, `T6`).
- **Channels.** A channel is declared at container level, as `channel Readings: i32 capacity 8` (`P4`). Tasks call `Readings.send(value, timeout)` and `Readings.receive(timeout)` (`P20`).

### From Ada

- **Range types.** `type Level is range 0 .. 5` limits the values a variable can hold (`T2`).
- **Contracts.** Preconditions (`pre`), postconditions (`post`) and invariants (`invariant`), with `old(x)` and `result` (`C1`, `C4`).
- **Derived and private types.** `type A is new B` makes a separate type (`T5`). `type A is private` hides its content (`T11`).
- **Fixed-point types.** Declared with `delta` and `range` (`T8`).
- **Records with a bit layout.** `record layout` gives each field a bit position (`T9`).
- **Separate specification and body.** A container has a specification file and a `container body` file, as an Ada package does.
- **Tasks and protected objects.** Tasks can have a stack size and a priority. Protected objects guard shared data (`P1`, `P2`). `select` waits for one of several events, with a time limit (`P5`).
- **Syntax.** `--` comments, `:=` for assignment, `is` and `end`, `elsif`, `when`, `loop`, and the word operators `and`, `or` and `not`.
- **Inclusive ranges.** `for i in a .. b` includes both ends.

### Where Segl differs

- Segl source has no `unsafe` (`M6`).
- A failed range, bounds, overflow or contract check is a fault that ends the process. It cannot be caught (`F1`, `F2`).
- Checks stay on in every build (`C2`, `H2`).
- Lifetimes are inferred and cannot be written (`M4`).
- Names are case-sensitive (`X2`).
- Version 1 has no closures or function pointers (`T27`).

## Status

| Feature | Status | Where |
|---|---|---|
| Language rules, range types, contracts, `Result`, `Option` | Specified | [SPECIFICATION.md](SPECIFICATION.md) sections 4 to 7 |
| Signed container format | Specified | Sections 9 and 10 |
| Container pack, sign, attach and verify with test keys | Tested with test keys | [docs/test-signing-results.md](docs/test-signing-results.md) |
| Source check of an unpacked folder with test keys | Tested with test keys | [docs/source-check-results.md](docs/source-check-results.md) |
| Release signing | Specified | Section 11. Waiting for a second maintainer |
| Sealed containers | Specified | Section 12 |
| Fixed cipher set with hybrid signatures and key agreement | Draft, partly built | Sections 11.6 to 11.9. The container signatures and SHA3-512 work in test builds only (`K28`). Key agreement and sealing are not built. Algorithms stay `proposed`, and no official test vectors were run for the signatures. See [docs/proposals/cipher-migration.md](docs/proposals/cipher-migration.md) |
| Encrypted disks with a key holder | Draft | Section 12.7. Only a test simulation exists. See [docs/manual/encrypted-disks.md](docs/manual/encrypted-disks.md) |
| Linux sandbox | Partly built | `segl-test run` starts test programs in a sandbox (section 14.7). A broker grants console and storage permissions (section 14.9). Other permissions wait. See [docs/proposals/linux-sandbox.md](docs/proposals/linux-sandbox.md) |
| Bridge interfaces | Proposed | [docs/proposals/bridges.md](docs/proposals/bridges.md) |
| GPU-accelerated compiling | Specified | Section 14.4 |
| Segl compiler | Partly built | Checks, SIR, an interpreter and `linux-x86_64` machine code exist. Programs are unsigned, and not sandboxed unless `segl-test run` starts them. See [docs/compiler-results.md](docs/compiler-results.md) |
| Tasks, protected objects and channels | Partly built | Inside one program. Containers communicate only through service calls, which are not built. See [examples/two_tasks/](examples/two_tasks/) |
| Console and file storage | Partly built | Text, and bytes in files with a test build of `seglc`, in test programs. See [docs/manual/permissions.md](docs/manual/permissions.md) and [examples/notes/](examples/notes/) |
| `Secret<T>` | Partly built | Secrets can be held, compared and given to `Crypto`. `Console.read_secret` reads one without echo. See [docs/compiler-results.md](docs/compiler-results.md) |
| Signed libraries | Partly built | Test builds and test containers only. See [docs/manual/libraries.md](docs/manual/libraries.md) |
| Rebuild check | Partly built | `seglc rebuild` in test builds (section 14.11). See [docs/first-program.md](docs/first-program.md) |
| `Crypto` module | Draft, test builds only | Encryption with a key or a password (`K31` to `K38`). The format needs review by a cryptographer and must not protect real data. See [docs/manual/secrets.md](docs/manual/secrets.md) |
| Licence | Chosen | [LICENSE](LICENSE) |

## The compiler today

`seglc` has five commands: `new`, `check`, `emit-sir`, `test` and `build`. A test build, made with `--features test-signing`, adds `lock` and `rebuild`. Build it with `cargo build --release` in `tools/segl-compiler`. `seglc build` needs the linker `ld` and does not need Rust.

Supported: Integers up to 128 bits, `f32`, `f64`, `Duration`, `Instant`, `bool`, `()`, range and `new` types, records, enums, tuples, arrays, slices, `Option`, `Result`, `?`, `str`, `String`, `Vec`, functions, methods (also with `self` by value), traits, generic functions, records, enums and `impl` blocks with trait bounds, constants, `if`, `match`, loops, ownership and borrowing, `pre`, `post`, `old`, `result`, `invariant`, protected objects, tasks and channels in programs, `loop every`, `select`, `Console` and `Storage` with their permissions in programs, `String.from`, `push` and `byte` for text, `Secret<T>` and `Console.read_secret`, signed libraries, `Crypto` and bytes in `Storage` in a test build of `seglc`, `test` blocks and `main`.

Not supported yet: Service calls, bridges, other permissions, dependencies outside a test build, the `embedded` profile, fixed-point types, record layout, generic traits, methods with their own type parameters, targets other than `linux-x86_64`, GPU support and `seglc pack`. `seglc` refuses them with a `not supported yet` message.

`C6` (`E0404`) is checked with `seglc check --previous`. Programs from `seglc build` are unsigned and not sandboxed. [docs/first-program.md](docs/first-program.md) shows how to put one into a test container and start it in a sandbox with `segl-test run`. [docs/compiler-results.md](docs/compiler-results.md) has the test results and the full list of limits. [docs/releasing.md](docs/releasing.md) describes how a release would be built.

## Protection against tampering

Segl has three layers. Each one covers something the one before it leaves open.

### 1. Signature

A Segl container holds a manifest and the files. The manifest lists a hash of every file. A signature covers the manifest. If a file or the manifest is changed after signing, verification fails and the container is refused.

`source_hash` in the manifest records the source a program was built from. `segl verify-source` rechecks an unpacked source folder against a signed container. It first checks the container. It then compares the source tree with the signed `source_hash`. If they differ, the result is `L-SOURCE`. For a library it can name files that were changed, added or removed. For a program or service it can only say that something differs. Files that are not part of the source tree are listed as not checked. The command never changes, repairs or runs anything in the folder. The result is true only for the moment of the check. It shows that the files match what the publisher signed.

**What it does not protect against:** harmful or faulty code that was signed, a stolen signing key, a malicious signer, a program that was swapped before signing, and a verifier that was itself replaced.

### 2. Locked libraries

A library ships its source inside a signed container. A program that uses the library writes `use Name version signed_by "<key identifier>"`. That ties the dependency to a key pair. `segl.lock` records the exact version and the hash of the dependency manifest. If a dependency does not match `segl.lock` or its signer, the build fails with `E0701`.

The manifest of a program lists the libraries inside it. `verify` refuses the program when the key of one of them is revoked (`L26`) and warns when that key is not in the trust policy (`L27`).

**What it does not protect against:** harmful code in a library you chose to trust, a wrong library accepted the first time it is locked, and a changed signer or older version after `segl.lock` was deleted. `verify` also cannot prove that the program was built from the listed libraries (`J60`).

### 3. Rebuild check

`seglc rebuild` verifies a container, builds the source again with the same libraries and compares the program byte for byte. It also compares libraries, permissions, assets and tool versions (`J64` to `J71`). The answer is `identical`, `different` or `can't be compared`. This finds a program, asset, permission or library list that was changed before signing. The command never starts the program.

**What it does not protect against:** harmful source or libraries, an old container offered again, and a changed or faulty compiler, runtime, linker or operating system used for both builds, which gives the same wrong result twice (`J72`). The signer records the tool versions and can record others to turn `different` into `can't be compared`. A second person who repeats the check on another computer makes it stronger (`J73`).

### Status

Today only test keys work. Release signing waits for a second maintainer. No algorithm is `active`. `verify-source`, locked libraries and `seglc rebuild` also work only with test keys today.

Each signature in container format 2 has two parts: an OpenPGP signature on brainpoolP512r1 and a post-quantum XMSS signature. Both must be valid for the same key pair. Files are hashed with SHA3-512. This is a draft for test builds. A separate, confined helper program checks the signatures with Botan 3.14.1. The release program `segl` has no helper and refuses every signature.

## How this differs from Rust

These facts were checked on 1 January 2027.

Cargo checks downloaded crates against a SHA-256 checksum from the registry and `Cargo.lock`. This finds downloads that were changed or damaged on the way. See the [Cargo registry index](https://doc.rust-lang.org/cargo/reference/registry-index.html).

Crates on crates.io have no signature from their author that Cargo checks, so a checksum does not prove who published a crate. If the registry itself were compromised, a matching checksum would not reveal it. See [Package Registry Provenance Status: 2026 Edition](https://zenn.dev/sqer/articles/e4df3d397f5651?locale=en).

Cargo checks a download against a checksum. It has no built-in command that rechecks the unpacked source. See [Cargo issue 16850](https://github.com/rust-lang/cargo/issues/16850).

Rust programs can be signed with separate tools, but the language and Cargo do not require it. In Segl, a signature is required before a container is loaded.

Segl has its own compiler. It does not compile through Rust, and a finished compiler does not need `rustc` to build a Segl program. The first compiler is written in Rust. Bridges may still be written in Rust, because each bridge is a separate program in its own process.

Rust and Cargo do have integrity checks. The difference is who is named, and whether a signature is required before load.

## Example use: computer vision

A computer vision library such as OpenCV reads image files from untrusted sources. [docs/porting/opencv.md](docs/porting/opencv.md) is a plan for moving the parts that read those files first. It is a plan, not a finished port. `seglc` checks Segl, runs tests in an interpreter and builds `linux-x86_64` programs. OpenCV has not been ported.

## Porting guides

Guides and small examples are listed in [docs/porting/README.md](docs/porting/README.md). The Segl files pass `seglc check` and `seglc test`.

## Test results

Container tool results are in [docs/test-signing-results.md](docs/test-signing-results.md). Source-check results are in [docs/source-check-results.md](docs/source-check-results.md). Those results do not approve any algorithm.

## How to contribute

Read [SPECIFICATION.md](SPECIFICATION.md) section 15. A language or format change needs a written proposal, a specification change and at least one test. Changes to sections 9 to 12 need two maintainers. Contributors state when they used AI tools. Security problems are reported privately, as section 15.2 describes.

## Where to read next

- [docs/segl-for-dummies.md](docs/segl-for-dummies.md) for an introduction for non-programmers
- [SPECIFICATION.md](SPECIFICATION.md) for the language, containers and tools
- [docs/completeness-report.md](docs/completeness-report.md) for gaps and their status
- [docs/decisions.md](docs/decisions.md) for decisions and open questions
- [docs/ownership-review.md](docs/ownership-review.md) for how `seglc` checks ownership
- [examples/step_counter/](examples/step_counter/) for a small library example
- [docs/first-program.md](docs/first-program.md) for a program from source to a test container started in a sandbox
- [docs/manual/encrypted-disks.md](docs/manual/encrypted-disks.md) for a guide to the draft design for encrypted disks with a key holder
- [examples/two_tasks/](examples/two_tasks/) for two tasks and channels
- [examples/notes/](examples/notes/) for a program that reads and writes text files
- [docs/manual/permissions.md](docs/manual/permissions.md) for a beginner's guide to permissions
- [examples/text_tools/](examples/text_tools/) for the library that `examples/notes` uses
- [docs/manual/libraries.md](docs/manual/libraries.md) for a beginner's guide to signed libraries
- [examples/locked_notes/](examples/locked_notes/) for a program that encrypts a note
- [docs/manual/secrets.md](docs/manual/secrets.md) for a beginner's guide to secrets and encryption
- [docs/porting/README.md](docs/porting/README.md) for porting guides
- [AGENTS.md](AGENTS.md) for instructions to AI tools
- [docs/ai-testing.md](docs/ai-testing.md) for leak tests, illegal operations and fuzzing plans

Codeberg is the preferred host. GitHub is the current host. See specification section 15, including the rule on AI-generated code.

## Licence

- The compiler and the other tools: GPL-3.0-or-later.
- The runtime in `tools/segl-rt` and the examples: Apache-2.0 WITH LLVM-exception.
- The specification and the documentation: CC-BY-4.0.

The Open Invention Network logo belongs to the Open Invention Network and is not covered. [LICENSE](LICENSE) maps every path and explains what applies to programs you build with `seglc`.
