# Guide for reviewers

Thank you for looking at Segl. This guide points to the parts that need review first. An AI tool wrote it, like the code it describes. The lists of weaknesses are what the authors know about, so expect to find more.

Segl is a draft. No independent person has reviewed the code or the design. Report security problems privately, as `Z5` in `SPECIFICATION.md` asks. Rule identifiers such as `M2` refer to `SPECIFICATION.md`. `docs/decisions.md` records choices that the specification left open, and `docs/completeness-report.md` lists known gaps.

Each folder in `tools/` is a separate Cargo project. `cargo test --locked` runs its tests. `tools/segl-container` and `tools/segl-compiler` need `--features test-signing` for the tests of signatures, the sandbox, libraries and `Crypto`.

## 1. Ownership checker

**Files.** `tools/segl-compiler/src/own.rs` (the checker), `recheck.rs` (the second check), `sircheck.rs`, `sir.rs`, `lower.rs`, `generic.rs`, `conc.rs` and `units.rs`. Tests are in `tools/segl-compiler/tests/own.rs`, `recheck.rs` and `suite.rs`, and in `tests/`. `docs/ownership-review.md` maps each rule to functions.

**Rules.** `M1` to `M34`, `P3`, `P16`, `P23`, `P25`, `D19` and `J63`.

**Known weaknesses.**

- Both checks see only SIR and trust that `lower.rs` emits every move, borrow and end of scope.
- `recheck.rs` does not check `M2` and follows only values that own heap memory.
- Reborrows inside loops are approximated in `C::settle`.
- Checks that the compiler inserts for invariants are exempt.
- The same AI tool wrote both checks and most tests. There has been no fuzzing.

**Questions.**

1. Can a program reach a use after move, two conflicting references or a dangling reference?
2. Does `lower.rs` ever drop a loan or turn a move into a copy?
3. Is the handling of reborrows in loops sound?
4. Can the exemption for invariants be misused?
5. Does any path accept a program that the checker cannot prove safe (`M32`)?
6. Can a library reach private names or permissions of another container?

## 2. OpenPGP parser

**Files.** `tools/segl-container/src/openpgp.rs`, `armor.rs`, `container.rs`, `verify.rs`, `policy.rs`, `keys.rs` and `helper.rs`, `tools/pair_format.rs`, `tools/helper_protocol.rs` and `tools/segl-crypto-helper/src/main.rs`. Tests are in `tools/segl-container/tests/format2.rs`, `parsers.rs` and `gpg.rs`.

**Rules.** `S1` to `S8`, `K13`, `K17`, `K18`, `K26`, `K28` to `K30` and `J31` to `J34`. `K29` requires this review before release use.

**Known weaknesses.**

- The parser is new and has not been fuzzed.
- It accepts only the form that GnuPG 2.4.4 writes (`S6`, `S8`).
- `S6` compares the unhashed issuer with the hashed one, although `S4` says unhashed data must not affect a decision.
- ECDSA signatures can be changed to a second valid form unless high `s` values are refused.
- Botan 3.14.1 has no audit.

**Questions.**

1. Can any input make the parser panic, read out of bounds or accept a form outside `S6`?
2. Is the SHA-512 digest computed exactly as RFC 9580 requires?
3. Can unhashed data or the creation time influence trust?
4. Is every accepted entry bound to both keys of one pair (`S7`)?
5. Can a fault of the helper, or its cache of accepted inputs, turn into an acceptance?
6. Does signature malleability matter anywhere in Segl?

## 3. Sandbox and brokers

**Files.** `tools/segl-loader/src/lib.rs`, `sys.rs`, `filter.rs` and `broker.rs`, `tools/segl-container/src/load.rs`, `tools/segl-crypto-helper/src/crypto.rs` and `tools/segl-rt/src/io.rs`. Tests are in `tools/segl-loader/src/tests.rs` and `broker_tests.rs` and in `tools/segl-compiler/tests/loader.rs` and `io.rs`. `docs/proposals/linux-sandbox.md` explains the design.

**Rules.** `J22` to `J55`, `J74` to `J81`, `A9`, `A10` and `L6` and `L8`.

**Known weaknesses.**

- There is no limit on processor time and no rollback protection (`J24`).
- For programs with tasks the loader cannot enforce the second filter from outside (`J30`).
- A file operation that has started ignores the timeout (`J52`).
- Another process that moves a folder out of an area can leave it reachable.
- `storage.write` reveals whether a name exists.
- If the loader is killed, the terminal can stay changed (`J55`).
- `sys.rs` uses `unsafe` Rust for system calls and process start.

**Questions.**

1. Is there a gap between checking a container and starting its program?
2. Does the allowlist permit any call or argument that reaches outside the sandbox?
3. Is every failure to apply a layer detected (`J27`)?
4. Can a request escape an area, or race with another process that changes the folder?
5. Can a program exhaust memory, disk or descriptors of the host?
6. Can output still control a terminal or imitate a loader message?

## 4. Runtime locks

**Files.** `tools/segl-rt/src/sync.rs` and `sys.rs`, `tools/segl-compiler/src/conc.rs`, `codegen.rs` and `sched.rs`. Tests are in `tools/segl-compiler/tests/tasks.rs`.

**Rules.** `P1` to `P12`, `P16` to `P32` and `J30`.

**Known weaknesses.**

- Tests do not prove that there are no race conditions. No model checker was used.
- The locks and channels are outside both ownership checks.
- Native programs with tasks do not count leaks.
- The order in which waiting tasks are served is unspecified (`P30`), so a task may starve.
- Priorities are ignored (`P27`).

**Questions.**

1. Are the memory orderings of the mutex and the reader-writer lock sufficient?
2. Can a wake-up be lost in a lock, a channel or `select`?
3. Is each message delivered exactly once and in order?
4. Can the analysis behind `P25` miss a call that waits under a lock?
5. What happens to other tasks and held locks when one task faults?

## 5. Secret<T>

**Files.** `tools/segl-compiler/src/check.rs`, `lower.rs`, `sir.rs`, `recheck.rs`, `codegen.rs` and `interp.rs`, `tools/segl-rt/src/sys.rs` and `io.rs`, and operation 6 in `tools/segl-loader/src/broker.rs`. Tests are in `tools/segl-compiler/tests/secret.rs`.

**Rules.** `M8`, `M16`, `M20`, `M21`, `M35` to `M41`, `F3`, `F5`, `J55` and `T53`.

**Known weaknesses.**

- The comparison is a fixed assembly loop. One short measurement was made, which proves nothing.
- Unequal lengths answer at once (`M37`).
- Copies can remain in registers, spill slots and plain variables (`M41`). `Secret.new(same(x))` is allowed.
- Another task can write while memory is overwritten after a fault.
- `sircheck.rs` and `own.rs` share one helper for secrets.

**Questions.**

1. Is there any way to get the content of a secret out in plain form?
2. Can an optimisation remove or shorten the overwriting?
3. Does the comparison take the same time for all contents of equal length?
4. Which copies does generated code leave behind?
5. Is the set of allowed uses in `M36` reasonable?

## 6. Key combination

**Files.** `SPECIFICATION.md` section 11.6 and `docs/proposals/cipher-migration.md`. No combiner is built. `tools/segl-crypto-trial/tests/botan.rs` only shows that the parts exist. For signatures see `tools/segl-container/src/verify.rs` and `tools/pair_format.rs`.

**Rules.** `K13`, `K16`, `K17`, `K19`, `K26` and `S7`.

**Known weaknesses.**

- ETSI TS 103 744 V1.2.1 does not list brainpoolP512r1, FrodoKEM or HKDF-SHA3-512 for CatKDF.
- The encoding of the inputs is open, so no key agreement is built.
- The sealed format in section 12 has not moved to the fixed set.
- The identifier of `K26` and the signed bytes of `K17` are own designs.

**Questions.**

1. Is CatKDF with HKDF-SHA3-512 a sound combiner for these two algorithms?
2. How should the inputs be encoded, and in which order?
3. Is the implicit rejection of FrodoKEM handled safely?
4. Are the purpose texts and the identifier of `K17` and `K26` unambiguous?
5. Is it enough to put two independent signatures side by side?

## 7. Encryption format

**Files.** `tools/segl-crypto-helper/src/crypto.rs`, `src/bin/broker.rs` and `src/bin/vectors.rs`, `tools/segl-rt/src/crypt.rs` and `tools/segl-compiler/src/lower.rs`. Tests are in `tools/segl-crypto-helper/tests/broker.rs` and `tools/segl-compiler/tests/crypto.rs`. `docs/proposals/crypto-module.md` explains the format.

**Rules.** `K31` to `K38`, `T52` to `T56`, `A13` and `J74` to `J81`. The format needs review by a cryptographer.

**Known weaknesses.**

- The key commitment borrows an idea from published work. The proof of that work does not cover this construction.
- Uniqueness of keys rests on 32 random bytes for each message.
- Lengths are visible, older valid data is accepted and no author is named (`K37`).
- Passwords are not normalised (`K34`).
- `salt_of` returns a salt before the data is checked (`T54`).
- The broker calls Botan through `unsafe` Rust.

**Questions.**

1. Does the check value commit to the key, the header and the context?
2. Does a public check value weaken anything, especially for password keys?
3. Is a fixed zero nonce with a derived key per message acceptable?
4. Are the Argon2id parameters and the limits of `J77` reasonable?
5. Do all failures look the same to an observer, also in timing?
6. Can the test operations of `J80` or the stand-in of `T56` reach a real program?
7. Are copies of keys overwritten in the broker and the runtime?
