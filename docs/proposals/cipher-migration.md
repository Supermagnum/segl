# Proposal: moving to the fixed cipher set

Status: proposal. Not specification text. The rules are the draft in sections 11.6 to 11.9 of `SPECIFICATION.md` (`Z3`).

Since 0.13.0 container format 2 uses the new signatures and SHA3-512, in test builds only (`K28`). Ed25519 and format 1 are removed from the container tool. The registry entries marked `only for existing tests` remain.

Sources were looked up on 2 January 2027 by an AI tool. No maintainer has checked them.

## Order of work

1. Done: the owner answered `Q46` to `Q52`. `Q56` and `Q57` remain for sealing.
2. Maintainers open the candidate reviews and record the result.
3. Partly done: `Q58` and `Q59` are answered. The libraries are recorded as comments in the registry. Official test vectors are still missing.
4. Done: Write the new formats: header, signature slots, manifest, policy, root key and the bytes that are signed.
5. Done: Replace SHA-256 with SHA3-512 in the manifest, `source_hash`, `segl.lock` and build records.
6. Done: Add ECDSA on brainpoolP512r1 and check it against GnuPG.
7. Done: Add XMSS verification, then a test signer that stores its state before it releases a signature.
8. Done: Make new test keys and a new stored test policy. Move the container, pack and loader tests.
9. Partly done: `K9` and the `crypto` field are withdrawn. The entries marked `only for existing tests` remain.
10. Fix the CatKDF inputs and write the new sealed format before sealing is built.
11. Two maintainers approve the changes (`Z3`).

## Libraries found

Versions and licences come from crates.io and the projects' own pages. "None found" means that the project's README named no audit.

| Need | Library | Licence | Audits | Notes |
|---|---|---|---|---|
| OpenPGP | `pgp` (rPGP) 0.23.1 | MIT OR Apache-2.0 | [Radically Open Security 2024, and an assessment in 2019](https://github.com/rpgp/rpgp/blob/main/docs/SECURITY_STATUS.md) | Used before 0.13.0. Supports brainpoolP256r1 and P384r1, but not P512r1 |
| OpenPGP | `sequoia-openpgp` 2.6.0 | LGPL-2.0-or-later | [None, according to its status page from 2024](https://www.sequoia-pgp.org/status/) | That page lists brainpoolP512r1 with the OpenSSL and Botan backends. The OpenSSL backend was rewritten in 2.4.0, The Botan backend works. See the trial below |
| brainpoolP512r1 | OpenSSL 3 | Apache-2.0 | [Trail of Bits for OSTIF, 2023](https://ostif.org/openssl-audit-complete/), limited to the provider design and new primitives | C library. The `openssl` crate 0.10.83 is Apache-2.0. OpenSSL 3.6.5 listed no FrodoKEM or XMSS |
| Most of the set | Botan 3.14.1 | BSD-2-Clause | [BSI projects reviewed several versions up to 3.11.0](https://github.com/sehlen-bsi/botan-docs/releases) | C++. Has brainpool512r1, FrodoKEM-1344-SHAKE and XMSS-SHAKE256_16_256. The `botan` crate 0.14.1 is MIT. The crate exposes these. See the trial below |
| FrodoKEM | `frodo-kem` 0.2.0 | Apache-2.0 OR MIT | None, says the README | Follows the ISO text. `frodo-kem-rs` 0.11.0 has the same README |
| FrodoKEM, XMSS | liboqs | MIT, with other licences for some parts | None found | Its FrodoKEM page cites the 2023 proposal. XMSS signing is off by default and meant for experiments. The `oqs` crate 0.11.0 is from May 2025 |
| XMSS | `xmss` 0.1.0-pre.0 | MIT/Apache-2.0 | None, says the README | Pre-release. Its README table names SHAKE128 for the `_512` sets, where RFC 8391 uses SHAKE256 |
| XMSS | `pq-xmss` 0.2.0 | Apache-2.0 OR MIT | None, says the README | Same README text as `xmss` |
| ChaCha20-Poly1305 | `chacha20poly1305` 0.11.0 | Apache-2.0 OR MIT | [NCC Group, 2020](https://web.archive.org/web/20200606025324/https://research.nccgroup.com/2020/02/26/public-report-rustcrypto-aes-gcm-and-chacha20poly1305-implementation-review/), an older version | |
| SHA3-512 | `sha3` 0.12.0 | MIT OR Apache-2.0 | None found | SHAKE moved to a separate `shake` crate |
| HMAC, HKDF | `hmac` 0.13.0, `hkdf` 0.13.0 | MIT OR Apache-2.0 | None found | |
| Argon2id | `argon2` 0.6.0 | MIT OR Apache-2.0 | None found | |
| Camellia-256-XTS | Linux kernel and cryptsetup | Not checked | Not checked | cryptsetup 2.7.0 made a LUKS2 header with `camellia-xts-plain64` and a 512-bit key on an image file. The kernel had Camellia as a module |

## Library trial

`tools/segl-crypto-trial` tries Sequoia and Botan. No other tool depends on it, and it is not part of any release. Run it with `cargo test --release --locked` in that folder. On 2 January 2027 all 10 tests passed on `linux-x86_64`. An AI tool wrote the trial and this section (`Z4`).

**Result: the libraries work, but the check for official test vectors failed for XMSS and for OpenPGP.** No official vector for either exact scheme could be run. The owner then accepted the independent vectors for test builds only (`B69`).

| Check | OpenPGP with ECDSA on brainpoolP512r1 | XMSS-SHAKE256_16_256 | FrodoKEM-1344-SHAKE |
|---|---|---|---|
| Builds without system packages | Passed | Passed | Passed |
| Exact set available from Rust | Passed | Passed | Passed |
| Official test vectors | Failed: none found | Failed: none available | Passed against the designers' vectors. Not compared with the ISO text |
| Independent vectors | Passed | Passed | Same vectors |
| GnuPG and Sequoia accept each other | Passed | Does not apply | Does not apply |
| Published audit of the tested version | None | None | None |

### Versions and build

| Trial | Crates | Botan |
|---|---|---|
| OpenPGP | `sequoia-openpgp` 2.6.0 with `crypto-botan`, `botan` 0.11.1, `botan-src` 0.30701.2 | 3.7.1 |
| XMSS and FrodoKEM | `botan` 0.14.1, `botan-sys` 1.20261104.0, `botan-src` 0.31401.0 | 3.14.1 |

- Both build Botan from source inside the crates. The build needs `python3`, `make` and a C++ compiler, which were already installed. The programs link only the C and C++ runtime libraries.
- Sequoia 2.6.0 accepts only `botan` below 0.12, so without a system Botan it gets Botan 3.7.1. BSI advises against plain 3.7.1 because of an ECDH flaw. The trial therefore uses two separate test programs, each with one Botan.
- The SHA-256 of the upstream Botan 3.14.1 archive matched the value pinned in `botan-src`. `botan-src` skips its own check when `BOTAN_SRC_DIR` or `BOTAN_SRC_TARBALL` is set.
- `Cargo.lock` pins every crate.

### OpenPGP

- Sequoia generated a version 4 key with `brainpoolp512_for_signing`, signed and verified. The older `CipherSuite` list has no brainpool entry.
- GnuPG 2.4.4 and Sequoia each verified a detached SHA-512 signature made by the other, and each refused a changed message. Sequoia also signed with a secret key exported from GnuPG. GnuPG used a temporary home folder.
- RFC 9580 appendix A and the LibrePGP draft have no brainpool vector. The [OpenPGP interoperability test suite](https://tests.openpgp.org/elliptic_curve_cryptography.html) has brainpoolP512r1 tests, but it is not a standards body. The key shipped with Sequoia was made by GnuPG.
- The official Ed25519 vector in RFC 9580 A.1 and A.2 passed. It checks only the OpenPGP handling.
- 319 of the 337 [Wycheproof](https://github.com/C2SP/wycheproof) vectors for raw ECDSA with SHA-512 passed through Sequoia's key verification. The other 18 have a wrong length, which has no equivalent in OpenPGP, and were skipped.

### XMSS

- The exact name exists in NIST SP 800-208 table 14 and in Botan. A new key allows 65,536 signatures. The public key is 68 bytes and a signature 2,692.
- The crate has no loader for raw XMSS or FrodoKEM keys. The trial wraps them in DER. For XMSS it uses the identifier 0.4.0.127.0.15.1.1.13.0 from Botan's table.
- SP 800-208 and RFC 8391 contain no vectors. NIST's validation program has none for XMSS ([ACVP-Server issue 465](https://github.com/usnistgov/ACVP-Server/issues/465)). ISO/IEC 14888-4:2024 has examples in Annex C. That annex is sold and was not read, so it is unknown whether it covers this set. The free preview shows the same SHAKE256 construction with 32-byte prefixes.
- The independent vector was made with [xmss-reference](https://github.com/XMSS/xmss-reference) at commit `171ccbd`, the code that RFC 8391 section 7 names for testing. Botan verified its signature and produced the same bytes from the same key and index.
- Botan's own vectors were not used, because their origin is not stated. The liboqs vectors come from code derived from the same reference.
- Key generation took about 6.5 seconds and each signature about 6.5 seconds, because Botan rebuilds the tree. A test suite that signs often would be slow.
- Botan keeps the index in memory for the life of the process. Storing it on disk is left to the caller. Botan refused to sign after the last index.

### FrodoKEM and CatKDF

- Botan decapsulated the first known answer from the [FrodoKEM team's repository](https://github.com/microsoft/PQCrypto-LWEKE) at commit `c62e524`. A changed ciphertext gave another secret. Key generation and encapsulation were only round-tripped.
- Botan's source still says that FrodoKEM "is being standardized" by ISO. Nobody compared it with ISO/IEC 18033-2:2006/Amd 2:2026.
- Botan 3.14.1 has no CatKDF. It has the parts: ECDH on brainpoolP512r1, FrodoKEM, HKDF-SHA3-512 and HMAC-SHA3-512. CatKDF was not assembled, because `K19` leaves the encoding open.

### Licences

| Part | Licence | With GPL-3.0-or-later |
|---|---|---|
| `sequoia-openpgp`, `buffered-reader` | LGPL-2.0-or-later | Compatible. Section 3 of LGPL 2.0 allows applying the GPL, also a later version, and the "or later" grant leads to LGPL 2.1 and 3, which the FSF lists as compatible with GPLv3 |
| Botan | BSD-2-Clause | Compatible. The crates that carry it declare MIT |
| `botan`, `botan-sys` | MIT | Compatible |
| Other crates | MIT, Apache-2.0, Unlicense, Zlib, BSL-1.0, Unicode-3.0 | Compatible |

This is a reading of the licence texts by an AI tool, not legal advice. A distributed program must keep the notices.

### Audits

| Library | Audit | Versions covered |
|---|---|---|
| `sequoia-openpgp` | None. The [status page](https://sequoia-pgp.org/status/) of October 2024 says it has not been audited. A bug bounty exists. Several advisories were fixed in 2.5.0 and 2.6.0 | None |
| Botan | [BSI project 663](https://github.com/sehlen-bsi/botan-docs/releases), by MTG AG, November 2026. Reviews changes since 3.7.1. `xmss`, `frodokem`, `ecdsa` and `ffi` are in scope | 3.11.0 |
| Botan | Earlier BSI projects, same page | 3.1.1, 3.2.0, 3.3.0, 3.4.0, 3.5.0, 3.6.1, 3.7.1-RSCS1 |
| `botan` crate | None found | None |

Neither tested Botan version, 3.7.1 or 3.14.1, has an audit. Botan 3.14.0 changed XMSS and FrodoKEM after the last audit.

## Choice for 0.13.0

The owner chose Botan 3.14.1 (`B70`). Sequoia 2.6.0 cannot use it without a system Botan or a patched crate, and rPGP has no brainpoolP512r1.

| Part | Choice |
|---|---|
| OpenPGP format | A small, strict parser in `tools/segl-container/src/openpgp.rs`. It reads only the form in `S6` and does no cryptography |
| SHA-512 inside OpenPGP | `sha2` 0.11.3 in the container tool |
| ECDSA and XMSS verification | Botan 3.14.1 through `botan` 0.14.1 in `tools/segl-crypto-helper` |
| OpenPGP signing | GnuPG, started by `tools/segl-test-signer` in a temporary home folder |
| XMSS signing | Botan 3.14.1 in `tools/segl-test-signer` |
| SHA3-512 | `sha3` 0.12.0 |

Botan is built from the source pinned in `botan-src`. `tools/segl-container/build.rs` removes `BOTAN_SRC_DIR` and `BOTAN_SRC_TARBALL`, so that the pinned source is used. The tools need no system Botan, no Botan 3.7.1 and no fork of Sequoia. The separate trial still builds 3.7.1.

The cost is a new parser that nobody independent has reviewed. It accepts one narrow form, so a signature that GnuPG makes with other subpackets, for example an expiry time, is refused. The parser stays, and an independent person must review it before release use (`K29`). The registry has no fields for `K4`, so the libraries are noted there as comments.

### Checks repeated on this code

| Check | Result |
|---|---|
| XMSS vector from xmss-reference, through the confined helper | Accepted. A changed message, signature or parameter set was refused |
| 337 Wycheproof ECDSA vectors | 319 gave the expected result through the helper. The other 18 are invalid and have a wrong length, which the fixed message format refuses |
| GnuPG 2.4.4 signs, `segl-test` verifies | Accepted. Refused after a change |
| `segl-test` verifies, GnuPG 2.4.4 verifies the same stored part | Accepted |
| SHA3-512, FIPS 202 example for "abc" | Matched |

Because GnuPG makes every OpenPGP part, the reverse direction only shows that both accept the same GnuPG output. The parser was not tried with signatures from another OpenPGP program. The vectors stay in `tools/segl-crypto-trial/tests/vectors/`.

## What is missing

- An audited OpenPGP library with brainpoolP512r1.
- A pure Rust implementation of brainpoolP512r1. RustCrypto has `bp256` and `bp384`. There is no `bp512` crate.
- An audited pure Rust FrodoKEM or XMSS.
- Official test vectors for XMSS-SHAKE256_16_256 and for OpenPGP with brainpoolP512r1.
- A fixed encoding of CatKDF inputs for this set.
- Storage for XMSS state that survives power loss and can't be rolled back.
- A hardware token known to support both brainpoolP512r1 and XMSS-SHAKE256_16_256.
- A review of the Camellia-256-XTS combination.
- Fixed Argon2id parameters.

## Conflicts with the principle

| Topic | Finding |
|---|---|
| HMAC and HKDF | HMAC comes from Bellare, Canetti and Krawczyk (RFC 2104). HKDF comes from Krawczyk and Eronen (RFC 5869). Neither was designed by NSA or NIST, so they fit `K14` |
| ECDSA | Proposed by Scott Vanstone in 1992. It is derived from DSA, which David Kravitz invented at NSA. Now listed in `K15` |
| SHA-256 outside OpenPGP | `U6` and section 12.4 still use it. `D2`, `D5`, `N6`, the manifest, `J16` and `J18` moved to SHA3-512 |
| OpenPGP hash | ECDSA on this curve needs a 512-bit hash. GnuPG 2.4.4 offers SHA-512 and no SHA-3. The GnuPG release notes up to 2.5.25 mention no SHA-3 |
| Fingerprints | A version 4 fingerprint is SHA-1. `K26` replaces it for decisions |
| AES in OpenPGP | RFC 9580 table 30 gives AES-256 key wrap for brainpoolP512r1. GnuPG 2.4.4 encrypted with AES-256 and OCB by default and protected an exported key with AES-128. `K15` now has an exception for it |
| GnuPG key passwords | GnuPG 2.4.4 protected the exported key with iterated SHA-1, not Argon2id |
| FrodoKEM sizes | 21,520 and 21,696 bytes, close to the expected 21 KB. The private key is 43,088 bytes. Three ciphertexts nearly fill the 65,536-byte slot limit |
| GnuPG and brainpoolP512r1 | Works in GnuPG 2.4.4 with `--quick-gen-key` and `--quick-add-key` |
| Camellia in the kernel | Present as `CONFIG_CRYPTO_CAMELLIA` on the test kernel 7.0. A kernel built without it can't open such a disk |
| LUKS2 | `--hash sha3-512` changed the key slot and digest hashes. The header checksum stayed SHA-256, which `K15` now allows |
| XMSS | NIST SP 800-208 defined XMSS-SHAKE256_16_256. `K15` lists it |
| FIDO2 | CTAP uses P-256, SHA-256 and AES-256. `E13` forbids a group of only FIDO2 slots |
| TPM, TLS, boot | Their algorithms are set by others. `K15` now allows them |
| Presence checks | `U14` to `U17` use HMAC-SHA3-512. Ordinary tokens can't compute it |
| CatKDF | ETSI TS 103 744 V1.2.1 lists SHA-256, SHA-384 and KMAC, curves up to brainpoolP384r1, and ML-KEM only. BSI allows other post-quantum schemes it recommends, but says nothing about brainpoolP512r1 or SHA3-512 there |
| Earlier decision | The owner earlier said no to banning AES, SHA-2, SHA-3 and ML-KEM. The new set replaces that answer in part |

## Sources

- [ETSI TS 103 744 V1.2.1](https://www.etsi.org/deliver/etsi_ts/103700_103799/103744/01.02.01_60/ts_103744v010201p.pdf)
- [ISO/IEC 14888-4:2024](https://www.iso.org/standard/80492.html)
- [RFC 8391](https://www.rfc-editor.org/rfc/rfc8391) and [erratum 6024](https://errata.rfc-editor.org/eid6024/)
- [NIST SP 800-208](https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-208.pdf), footnote 5
- [RFC 9580](https://www.rfc-editor.org/rfc/rfc9580), section 5.2.3.2 and table 30
- [draft-longa-cfrg-frodokem](https://datatracker.ietf.org/doc/html/draft-longa-cfrg-frodokem-02), section 9.1, for sizes
- [BSI TR-02102-1](https://www.bsi.bund.de/SharedDocs/Downloads/EN/BSI/Publications/TechGuidelines/TG02102/BSI-TR-02102-1.pdf)
- [liboqs XMSS](https://openquantumsafe.org/liboqs/algorithms/sig_stfl/xmss.html) and [FrodoKEM](https://openquantumsafe.org/liboqs/algorithms/kem/frodokem.html)
- [CTAP 2.2](https://fidoalliance.org/specs/fido-v2.2-ps-20250714/fido-client-to-authenticator-protocol-v2.2-ps-20250714.html)
- [Johnson, Menezes and Vanstone on ECDSA](https://link.springer.com/article/10.1007/s102070100002)
