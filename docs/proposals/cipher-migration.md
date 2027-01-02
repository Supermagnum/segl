# Proposal: moving to the fixed cipher set

Status: proposal. Not specification text. The rules are the draft in sections 11.6 to 11.9 of `SPECIFICATION.md` (`Z3`).

The container tool's signature code is unchanged. It still signs and checks with Ed25519 and SHA-256. The only code change is that the registry reader refuses an unknown `cipher_set` value, and refuses an `active` entry marked `only for existing tests`.

Sources were looked up on 2 January 2027 by an AI tool. No maintainer has checked them.

## Order of work

1. Done: the owner answered `Q46` to `Q52`. `Q56` and `Q57` remain for sealing.
2. Maintainers open the candidate reviews and record the result.
3. Choose libraries and record them under `K4`. Add official test vectors to `tests/crypto/`.
4. Write the new formats: header, signature slots, manifest, policy, root key and the bytes that are signed.
5. Replace SHA-256 with SHA3-512 in the manifest, `source_hash`, `segl.lock` and build records.
6. Add ECDSA on brainpoolP512r1 and check it against GnuPG.
7. Add XMSS verification, then a test signer that stores its state before it releases a signature.
8. Make new test keys and a new stored test policy. Move the container, pack and loader tests.
9. Remove the entries marked `only for existing tests`, `K9` and the `crypto` field.
10. Fix the CatKDF inputs and write the new sealed format before sealing is built.
11. Two maintainers approve the changes (`Z3`).

## Libraries found

Versions and licences come from crates.io and the projects' own pages. "None found" means that the project's README named no audit.

| Need | Library | Licence | Audits | Notes |
|---|---|---|---|---|
| OpenPGP | `pgp` (rPGP) 0.23.1 | MIT OR Apache-2.0 | [Radically Open Security 2024, and an assessment in 2019](https://github.com/rpgp/rpgp/blob/main/docs/SECURITY_STATUS.md) | Used today. Supports brainpoolP256r1 and P384r1, but not P512r1 |
| OpenPGP | `sequoia-openpgp` 2.6.0 | LGPL-2.0-or-later | [None, according to its status page from 2024](https://www.sequoia-pgp.org/status/) | That page lists brainpoolP512r1 with the OpenSSL and Botan backends. The OpenSSL backend was rewritten in 2.4.0, so this must be tried again |
| brainpoolP512r1 | OpenSSL 3 | Apache-2.0 | [Trail of Bits for OSTIF, 2023](https://ostif.org/openssl-audit-complete/), limited to the provider design and new primitives | C library. The `openssl` crate 0.10.83 is Apache-2.0. OpenSSL 3.6.5 listed no FrodoKEM or XMSS |
| Most of the set | Botan 3.14.1 | BSD-2-Clause | [BSI project reviewed 3.6.1 and 3.7.1-RSCS1](https://www.bsi.bund.de/EN/Themen/Unternehmen-und-Organisationen/Informationen-und-Empfehlungen/Freie-Software/Kryptobibliothek-Botan/kryptobibliothek-botan_node.html) | C++. Has brainpool512r1, FrodoKEM-1344-SHAKE and XMSS-SHAKE256_16_256. The `botan` crate 0.14.1 is MIT. Check that it exposes these and follows the final ISO text |
| FrodoKEM | `frodo-kem` 0.2.0 | Apache-2.0 OR MIT | None, says the README | Follows the ISO text. `frodo-kem-rs` 0.11.0 has the same README |
| FrodoKEM, XMSS | liboqs | MIT, with other licences for some parts | None found | Its FrodoKEM page cites the 2023 proposal. XMSS signing is off by default and meant for experiments. The `oqs` crate 0.11.0 is from May 2025 |
| XMSS | `xmss` 0.1.0-pre.0 | MIT/Apache-2.0 | None, says the README | Pre-release. Its README table names SHAKE128 for the `_512` sets, where RFC 8391 uses SHAKE256 |
| XMSS | `pq-xmss` 0.2.0 | Apache-2.0 OR MIT | None, says the README | Same README text as `xmss` |
| ChaCha20-Poly1305 | `chacha20poly1305` 0.11.0 | Apache-2.0 OR MIT | [NCC Group, 2020](https://web.archive.org/web/20200606025324/https://research.nccgroup.com/2020/02/26/public-report-rustcrypto-aes-gcm-and-chacha20poly1305-implementation-review/), an older version | |
| SHA3-512 | `sha3` 0.12.0 | MIT OR Apache-2.0 | None found | SHAKE moved to a separate `shake` crate |
| HMAC, HKDF | `hmac` 0.13.0, `hkdf` 0.13.0 | MIT OR Apache-2.0 | None found | |
| Argon2id | `argon2` 0.6.0 | MIT OR Apache-2.0 | None found | |
| Camellia-256-XTS | Linux kernel and cryptsetup | Not checked | Not checked | cryptsetup 2.7.0 made a LUKS2 header with `camellia-xts-plain64` and a 512-bit key on an image file. The kernel had Camellia as a module |

## What is missing

- An audited OpenPGP library with brainpoolP512r1.
- A pure Rust implementation of brainpoolP512r1. RustCrypto has `bp256` and `bp384`. There is no `bp512` crate.
- An audited pure Rust FrodoKEM or XMSS.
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
| SHA-256 outside OpenPGP | `D2`, `D5`, `N6`, the manifest, `U6`, section 12.4, `J16` and `J18` use it. They stay until migration |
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
