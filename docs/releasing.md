# Releasing the compiler

**Security status:** Segl is a draft. Don't use it to protect real data or real systems. No independent person has reviewed the code or the design, and the code was written and checked with AI tools. With one maintainer, release signing is blocked. Published tests show correct calculation, not a safe design. Reviewers are welcome: see [the review guide](review-guide.md).

This document describes how a release of `seglc` would be built and signed. No release has been made.

**A proper release waits for a second maintainer.** The project has one maintainer today.

## Steps

1. The maintainer signs a Git tag for the source (`Z2`), for example with `git tag -s`.
2. Two builds are made from that tag with the same Rust version, pinned in `rust-toolchain.toml`. One build runs on the maintainer's computer. The other runs in a clean virtual machine. Both use `cargo build --release --locked` in `tools/segl-compiler`.
3. The virtual machine has only the public key. It uses that key to check the tag with `git verify-tag` before it builds. It never gets a private key, and the hardware token is never connected to it.
4. The SHA3-512 hashes of both builds are compared. If they differ, nothing is signed until the reason is known.
5. The maintainer signs the list of hashes on their own computer with a hardware token.
6. Users check the list with GnuPG, for example `gpg --verify SHA3-512SUMS.asc SHA3-512SUMS` and then `openssl dgst -sha3-512` on each file. They compare the full fingerprint of the key with the fingerprint published in several places.

The file names in step 6 are examples. The release layout is not decided.

`Z2` still asks only for an OpenPGP signature. Section 11.9 lists it among the places that have not moved to the fixed cipher set, so these steps have no XMSS part yet. The older trials below used SHA-256.

## The container tool

In 0.16.0 the release program `segl` cannot sign, has no signature helper and refuses every signature (`K28`). `segl-test`, `segl-crypto-helper`, `segl-crypto-broker`, `segl-crypto-vectors`, `segl-test-signer` and a `seglc` built with `--features test-signing` are for tests only and must not be shipped as a release. A release that checks format 2 signatures needs:

- algorithms set to `active` by two maintainers (`K1` to `K3`),
- an independent review of the OpenPGP parser by a person (`K29`),
- official test vectors, an audit of the Botan version in use, XMSS storage that can't be rolled back, a token for both signatures, and a helper whose pinned hash covers all its code (`K30`).
- a review of the `Crypto` format by a cryptographer before that module leaves test builds (`K31`).

## Checking a released program

The steps above compare two builds of the compiler. `seglc rebuild` does a similar check for one Segl program in a container (section 14.11). Today only a test build of `seglc` has it.

```sh
seglc rebuild <folder> --container <file> --policy <p> --root-key <k> [--library <file>]...
```

1. It verifies the container as `verify` does.
2. It reads the source once into memory, as `verify-source` does.
3. It verifies the libraries and builds in a private temporary folder.
4. It compares the program byte for byte, and also the source hash, libraries, permissions, assets, tool versions and the rest of the manifest.
5. It reads the source again to see whether it changed meanwhile.

The command never starts the program. The result is `identical` (exit code 0), `different` (6) with one `differs:` line for each part, or `can't be compared` (7).

The build record and the manifest hold the versions of `seglc` and Cranelift, the hash of the runtime, and the version and SHA3-512 of `ld` (`N18`). Whoever publishes a program should name those tools so that others can get the same ones. If the tools differ and the program differs, the result is `can't be compared`. If the program is identical anyway, the result is `identical`. Differences in source, libraries, permissions or assets do not depend on the tools and stay `different` (`J69`). The folder, user name, time and language settings do not affect the result (`J71`).

`identical` proves that this `seglc`, runtime and `ld` make exactly this content from this source and these libraries. It finds content that was changed before signing. It does not prove that the source or the libraries are harmless. It does not find a changed or faulty compiler, runtime, linker or operating system used for both builds, because a changed compiler gives the same wrong result twice. It does not find an old container offered again. The signer writes the tool versions, so a signer can turn `different` into `can't be compared` by recording other tools (`J72`). Treat that answer as unchecked.

To make the check stronger, a second person repeats it on another computer (`J73`):

1. That person gets the source of `seglc` and builds it there, and gets `ld` separately.
2. That person gets the program source and the libraries by another route.
3. Both run `seglc rebuild` and compare the SHA3-512 of the program that it prints.

Agreement rules out a change that exists on only one of the two computers. A fault present in both, such as one in the shared compiler source, remains.

## Licences

`seglc` is under GPL-3.0-or-later. The runtime it carries is under Apache-2.0 WITH LLVM-exception. See `LICENSE`.

1. Ship `LICENSE` and `LICENSES/` with every binary.
2. Provide the corresponding source, as section 6 of the GPL requires. The signed tag in step 1 names that source.
3. Ship the licence notices of the crates linked into `seglc`. `docs/decisions.md` lists them.
4. Check that the licence of every new dependency is compatible with GPL-3.0.

## Check advisories before each release

Do this before step 1.

1. List every dependency and its version from `tools/segl-compiler/Cargo.lock` and `tools/segl-container/Cargo.lock`. For test builds, also read those of `tools/segl-crypto-helper` and `tools/segl-test-signer`, and the [Botan security page](https://botan.randombit.net/security.html).
2. Look up each crate in the [RustSec advisory database](https://rustsec.org/advisories/). `cargo audit` can do this for a whole lock file.
3. Read the [Wasmtime security advisories](https://github.com/bytecodealliance/wasmtime/security/advisories). They often name only `wasmtime`, although the fault is in Cranelift. Cranelift `0.N` belongs to Wasmtime `N - 87`, so Cranelift 0.139 belongs to Wasmtime 52.
4. If an advisory affects a version in use, upgrade to a fixed version, or record why the fault cannot be reached. Then run all tests again.

Cranelift was moved from 0.134.4 to 0.139.1 for this reason. GHSA-grwg-pjfq-cww7 (spill slots wrap above 2^24 of them) and GHSA-wpp4-fx5c-2pjv (jump offsets wrap near 2 GiB of code) have no fix for 0.134. `seglc` also limits the size of each function (`V101` in `docs/decisions.md`). The second advisory says that limits on input size alone are not a reliable defence, so the limits do not replace an upgrade.

## Limits

- A virtual machine on the same computer is not fully independent. Whoever controls that computer can change both builds.
- A changed `rustc` would affect both builds in the same way. Equal hashes would not show it. The same holds for a changed dependency in `Cargo.lock`.
- One maintainer means one key. A stolen or misused key is enough to sign a release.
- Equal hashes show that two builds agree. They do not show that the source is correct.

## Trial with two builds

`seglc` from the source of the commit that moved to Cranelift 0.139.1 was built twice on one computer, in two folders with different names. Both builds used `rustc` 1.101.0 and `cargo build --release --locked --offline`. No virtual machine was used.

| Build | SHA-256 of `seglc` |
|---|---|
| First folder | `777ee5fbf73ecc1552a831d62d8361eca56985b52413e97c655da4852b5cc007` |
| Second folder | `8f5b3b7d3b2b494789a6eb0f65b1dd28d637f59aca3ca672637d3f953694a467` |

The builds differ. The binary holds absolute paths to source files that Cranelift generates inside the build folder. The runtime objects from `tools/segl-rt` were identical.

### What makes them equal

Replace the build folder and the Cargo folder in those paths with fixed names:

```sh
root=$PWD
cd tools/segl-compiler
RUSTFLAGS="--remap-path-prefix=$root=/segl --remap-path-prefix=$HOME/.cargo=/cargo" \
  cargo build --release --locked
```

With these flags both builds gave `ee14e88ae9cd11b15806e5e1dbfd2a96beb68495aa2176baf9658c05e1f28fa4`. Building in the same fixed path on both machines is another way.

On two different machines, the system linker and C library used to link `seglc` would also have to match. That was not tried. A release build should fix these flags and tools in a build script or image.

## Comparison for 0.11.0

`seglc` from commit `4c18518` was built the same way, in two folders on one computer. No virtual machine was used.

| Build | SHA-256 of `seglc` |
|---|---|
| One folder, plain | `2111f9688f508925286b6b0a40fede4100f42b19fde9fdfc2e14612d9d8e8bfd` |
| Other folder, plain | `e4b773303b8964731258f936fedd7f011548041e77430267630be467f21c3598` |
| Both folders, with the `--remap-path-prefix` flags above | `b5ddb273a86b5acefa901857ae9b3372fbf38fdcd628c5f2ac3d08530d8c76f5` |

As before, the plain builds differ and the remapped builds are equal. The cause of the difference was not examined again.
