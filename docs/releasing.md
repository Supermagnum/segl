# Releasing the compiler

This document describes how a release of `seglc` would be built and signed. No release has been made.

**A proper release waits for a second maintainer.** The project has one maintainer today.

## Steps

1. The maintainer signs a Git tag for the source (`Z2`), for example with `git tag -s`.
2. Two builds are made from that tag with the same Rust version, pinned in `rust-toolchain.toml`. One build runs on the maintainer's computer. The other runs in a clean virtual machine. Both use `cargo build --release --locked` in `tools/segl-compiler`.
3. The virtual machine has only the public key. It uses that key to check the tag with `git verify-tag` before it builds. It never gets a private key, and the hardware token is never connected to it.
4. The SHA-256 hashes of both builds are compared. If they differ, nothing is signed until the reason is known.
5. The maintainer signs the list of hashes on their own computer with a hardware token.
6. Users check the list with GnuPG, for example `gpg --verify SHA256SUMS.asc SHA256SUMS` and then `sha256sum -c SHA256SUMS`. They compare the full fingerprint of the key with the fingerprint published in several places.

The file names in step 6 are examples. The release layout is not decided.

## Limits

- A virtual machine on the same computer is not fully independent. Whoever controls that computer can change both builds.
- A changed `rustc` would affect both builds in the same way. Equal hashes would not show it. The same holds for a changed dependency in `Cargo.lock`.
- One maintainer means one key. A stolen or misused key is enough to sign a release.
- Equal hashes show that two builds agree. They do not show that the source is correct.

## Trial with two builds

`seglc` from commit `6ef3bf2` was built twice on one computer, in two folders with different names. Both builds used `rustc` 1.94.0 and `cargo build --release --locked --offline`. No virtual machine was used.

| Build | SHA-256 of `seglc` |
|---|---|
| First folder | `24f016181ae2a303f0716e4b8b655e13d0c1fab92c4964172f9c00c708b6c21f` |
| Second folder | `93e358d909d0554fd28a6b3312a90698850481afa7dbc030fc9166256e5a7603` |

The builds differ. The binary holds absolute paths to source files that Cranelift generates inside the build folder. The runtime objects from `tools/segl-rt` were identical.

### What makes them equal

Replace the build folder and the Cargo folder in those paths with fixed names:

```sh
root=$PWD
cd tools/segl-compiler
RUSTFLAGS="--remap-path-prefix=$root=/segl --remap-path-prefix=$HOME/.cargo=/cargo" \
  cargo build --release --locked
```

With these flags both builds gave `cbc8eeaf49b4ff7dd1e6b0f0eb2446b61a000642e90c28499b371b285ac5e750`. Building in the same fixed path on both machines is another way.

On two different machines, the system linker and C library used to link `seglc` would also have to match. That was not tried. A release build should fix these flags and tools in a build script or image.
