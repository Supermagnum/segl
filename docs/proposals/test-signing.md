# Proposal: test signing while algorithms are proposed

**Status:** Accepted for test builds

This proposal is now specification text for test builds. Changes to sections 9 to 12 stay drafts until two maintainers approve them (`Z3`).

The project has one maintainer. No algorithm can become `active`, and no release container can be signed, until a second maintainer exists.

## Problem

Section 11.2 says `segl` refuses to use any algorithm that is not `active`. Section 11.3 says every starting entry is `proposed`. Two human maintainers must confirm K1 to K3 before an entry can become `active`. Until then, build step 1 cannot sign or verify a release container.

The review rule stays as written. This proposal does not set any algorithm to `active`. It does not say that any review has been opened or confirmed.

## Accepted design

There are two programs. `segl` is the release program. `segl-test` is the test program. Test support is the Cargo feature `test-signing`. It is off by default. No command option, setting or environment variable can enable it in a program that is already built.

The signed manifest field `"purpose"` is required. It is `"release"` or `"test"`. Header flags stay 0. A missing or other value is `L-MANIFEST`. After rules N1 to N7 pass, a test build refuses a purpose other than `"test"`, and a release build refuses a purpose other than `"release"`. That refusal is `L-PURPOSE`, with exit code 3.

`segl pack` in a test build always writes `"test"`. In a release build it always writes `"release"`. There is no option to choose. Packing still makes an unsigned container, which verify refuses.

A test build may accept a `proposed` algorithm only for a signature made by a listed test key. Any other signature gives `L-SIG`. Algorithms that are `suspended`, `removed` or not listed are always refused.

A release build refuses every test container. While no algorithm is `active`, that refusal is `L-SIG`, because the signature is checked before the purpose.

`segl-test` prints `TEST BUILD - NOT FOR RELEASE` to standard error each time it runs, and shows `test` in its version. Only `segl-test` has the `sign` command.

The test-key list is `tests/keys/test-keys.toml`. It is built into the test program when it is compiled. A release program contains no test keys. `crypto/registry.toml` is built into both programs when they are compiled.

The policy has the same required `"purpose"` field. Each program accepts only its own kind. A wrong value gives `L-POLICY`. `segl verify <file> --policy <p> --root-key <k>` checks the policy signature with that root key. In `segl-test` the root key must be a listed test key.

## Test keys

Each entry looks like this:

```toml
[[key]]
id = "test-a"
fingerprint = "<upper-case hexadecimal, no spaces>"
public = "test-a.pub.asc"
secret = "test-a.sec.asc"
```

The key files are in the same folder. Two keys are created once:

- `test-a`: a version 4 key that GnuPG can import, for algorithm 22.
- `test-b`: a version 6 key, for algorithm 27.

Both have the user ID `SEGL TEST KEY - DO NOT TRUST`, no password and no expiry date. The helper must not overwrite existing keys.

The secret test keys are published on purpose. Anyone can sign with them. They must never be trusted.

Only a maintainer may add a key, in a signed commit. A key that is used for anything else must never be added.

## What stays unchanged

- Every registry status stays `proposed` until two maintainers confirm K1 to K3.
- A release loader refuses a non-`active` algorithm.
- Release signing stays blocked while the project has one maintainer.
