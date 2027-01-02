# Published tests

This page lists tests whose expected answers come from outside the project. A passed test shows that a calculation or a parser gives the published answer for that case. It does not show that the design is safe. No independent person has reviewed Segl.

The files are in `tests/published/`. `SOURCES.tsv` there gives the source, version, licence and SHA3-512 of every file. Files ending in `.vec` hold the same values in a simpler line format. The tests download nothing.

## Results

| Part | Published test | Source | Passed | Failed | Not used | Why not used |
|---|---|---|---|---|---|---|
| ChaCha20-Poly1305 | RFC 8439, 2.8.2 and A.5 | [RFC 8439](https://www.rfc-editor.org/rfc/rfc8439) | 2 | 0 | 28 | 6 examples in section 2 and 22 vectors in A.1 to A.4 cover only the inner parts (ChaCha20 or Poly1305 alone). Segl calls only the combined construction |
| ChaCha20-Poly1305 | Wycheproof `chacha20_poly1305_test.json` | [Wycheproof](https://github.com/C2SP/wycheproof) | 316 | 0 | 9 | Nonces of another length than 12 bytes. The test operation has no way to pass them |
| Argon2id | RFC 9106, 5.3 | [RFC 9106](https://www.rfc-editor.org/rfc/rfc9106) | 1 | 0 | 2 | 5.1 and 5.2 are Argon2d and Argon2i |
| SHA3-512 | ACVP `SHA3-512-2.0` | [NIST ACVP-Server](https://github.com/usnistgov/ACVP-Server) | 86 | 0 | 601 | 596 lengths that are not whole bytes, 1 Monte Carlo test, 4 tests of several gigabytes |
| SHAKE256 | ACVP `SHAKE-256-1.0` | NIST ACVP-Server | 210 | 0 | 1451 | 1450 lengths that are not whole bytes, 1 Monte Carlo test |
| HMAC-SHA3-512 | NIST example values | [NIST examples](https://csrc.nist.gov/CSRC/media/Projects/Cryptographic-Standards-and-Guidelines/documents/examples/HMAC_SHA3-512.pdf) | 4 | 0 | 0 | |
| HKDF method | RFC 5869, A.1 to A.3 (SHA-256) | [RFC 5869](https://www.rfc-editor.org/rfc/rfc5869) | 3 | 0 | 4 | A.4 to A.7 use SHA-1 |
| HKDF-SHA3-512 | ACVP `KDA-HKDF-Sp800-56Cr2` | NIST ACVP-Server | 50 | 0 | 1950 | 900 cases for other hashes, 1000 cases with several expansions, 50 validation cases with deliberately wrong answers |
| ECDSA brainpoolP512r1 | Wycheproof `ecdsa_brainpoolP512r1_sha512_p1363_test.json` | Wycheproof | 319 | 0 | 18 | Signatures of another length than 128 bytes. The helper's message has a fixed length |
| XMSS-SHAKE256_16_256 | One vector made with the reference code | [xmss-reference](https://github.com/XMSS/xmss-reference) | 1 | 0 | 0 | No official vector was found |
| FrodoKEM-1344-SHAKE | Known answers of the designers | [PQCrypto-LWEKE](https://github.com/microsoft/PQCrypto-LWEKE) | 1 | 0 | 99 | Only the first of the 100 entries is stored |
| Camellia | RFC 3713, appendix A | [RFC 3713](https://www.rfc-editor.org/rfc/rfc3713) | 3 | 0 | 0 | |
| CBOR | RFC 8949, appendix A | [RFC 8949](https://www.rfc-editor.org/rfc/rfc8949) | 81 | 0 | 0 | 33 are accepted and 48 refused, as listed below |
| OpenPGP | Signature made by Sequoia 2.6.0 | [sequoia-openpgp](https://gitlab.com/sequoia-pgp/sequoia) | 1 | 0 | 0 | Made for this test. It is not a published vector |
| Ownership checker | `tests/ui/borrowck` | [Rust compiler](https://github.com/rust-lang/rust/tree/fc780b21f0d62555a3bd429a146d237d1b61c2bb/tests/ui/borrowck) | 81 | 0 | 458 | Not chosen. Most need closures, named lifetimes, traits with references, raw pointers or other Rust features that Segl lacks |

## What each test reaches

- **ChaCha20-Poly1305 and HKDF** go through `segl-crypto-vectors`, which is built from the same code as the crypto broker and runs in the same sandbox (`J80`). Only that test program can choose a nonce. The pinned broker treats every test operation as a damaged request.
- **Argon2id.** RFC 9106 uses a secret and associated data. Botan's C interface, which the broker calls, cannot take them, so the test calls Botan's C++ function. The broker's own call is compared with a second library in `cr2_argon2_and_format_agree_with_other_libraries`.
- **HKDF.** RFC 5869 has no vectors for SHA3-512. Its SHA-256 cases test the method through the same function with another hash name. The NIST cases test HKDF-SHA3-512 itself.
- **SHA3-512** goes through the function that the container tool uses.
- **HMAC-SHA3-512 and SHAKE256.** Segl never calls them directly. They are used inside HKDF and XMSS. The tests call Botan from `segl-crypto-vectors`. One HMAC example has a shortened answer, and only those bytes are compared.
- **ECDSA and XMSS** go through the real helper, started as the container tool starts it. The Wycheproof cases use SHA-512, as OpenPGP signatures in Segl do.
- **XMSS.** SP 800-208 and RFC 8391 contain no vectors, and NIST's validation program has none for XMSS. The annex with examples in ISO/IEC 14888-4 is sold and was not read. The one vector was made with the reference code that RFC 8391 section 7 names.
- **FrodoKEM.** Only the designers' own vectors were found. No Segl tool uses FrodoKEM yet, so the test calls Botan directly. It checks decapsulation only.
- **Camellia.** Segl has no Camellia code. The test asks the Linux kernel for `ecb(camellia)` without root. It is skipped with a `NOT RUN` line when `python3` or that kernel interface is missing.
- **OpenPGP.** Sequoia signed a message with the published key `test-a`. Sequoia always adds a salt notation to version 4 signatures, so `S6` requires a refusal. The parser refuses it, also with the packet header that GnuPG writes. The test then takes the ECDSA value out itself and checks it through the helper. An accepted signature from another program than GnuPG was not tested. rPGP 0.23 has no brainpoolP512r1.

## CBOR examples that must be refused

The decoder in `tools/segl-container/src/cbor.rs` serves manifests and trust policies. Section 9.3, `N1`, `N10` and `L9` allow only deterministic CBOR with unsigned integers, byte strings, text, arrays and maps with text keys. Negative integers are skipped by the decoder and refused wherever a manifest field is read. Booleans and `null` belong to service calls (`P14`), which are not built.

| Reason | Count | Examples |
|---|---|---|
| Tags, including big integers, are not used | 8 | `18446744073709551616`, `-18446744073709551617`, `0("2013-03-21T20:04:00Z")`, `1(1363896240)`, `1(1363896240.5)`, `23(h'01020304')`, `24(h'6449455446')`, `32("http://www.example.com")` |
| Floating-point numbers are not used | 22 | `0.0` (`f90000`), `-0.0` (`f98000`), `1.0` (`f93c00`), `1.1` (`fb3ff199999999999a`), `1.5` (`f93e00`), `65504.0` (`f97bff`), `100000.0` (`fa47c35000`), `3.4028234663852886e+38` (`fa7f7fffff`), `1.0e+300` (`fb7e37e43c8800759c`), `5.960464477539063e-8` (`f90001`), `0.00006103515625` (`f90400`), `-4.0` (`f9c400`), `-4.1` (`fbc010666666666666`), `Infinity` (`f97c00`), `NaN` (`f97e00`), `-Infinity` (`f9fc00`), `Infinity` (`fa7f800000`), `NaN` (`fa7fc00000`), `-Infinity` (`faff800000`), `Infinity` (`fb7ff0000000000000`), `NaN` (`fb7ff8000000000000`), `-Infinity` (`fbfff0000000000000`) |
| Booleans, `null` and other simple values are not used | 6 | `false`, `true`, `null`, `undefined`, `simple(16)`, `simple(255)` |
| Map keys must be text | 1 | `{1: 2, 3: 4}` |
| Indefinite lengths are not deterministic | 11 | `(_ h'0102', h'030405')`, `(_ "strea", "ming")`, `[_ ]`, `[_ 1, [2, 3], [_ 4, 5]]`, `[_ 1, [2, 3], [4, 5]]`, `[1, [2, 3], [_ 4, 5]]`, `[1, [_ 2, 3], [4, 5]]`, `[_ 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25]`, `{_ "a": 1, "b": [_ 2, 3]}`, `["a", {_ "b": "c"}]`, `{_ "Fun": true, "Amt": -2}` |

## Ownership checker

No standard answers exist for Segl. 81 cases from the Rust compiler's borrow checker tests were written again in Segl. Each file in `tests/published/borrowck/` names its original, and the originals are in `rust/`. The expected result and error code were chosen from the specification before the first run. 15 cases must be accepted and 66 refused.

The Segl versions are adaptations. `String` replaces `Box`, explicit references replace `ref` patterns, arrays replace indexed vectors, and only the relevant part of a long file is kept. In `borrowck-rvalues-mutable` the receiver is a named variable, because the specification says nothing about changing a temporary value. In `borrowck-move-out-from-array-no-overlap` indexing replaces slice patterns. `two-phase-across-loop` and `cannot-assign-borrowed-ref-in-slice` are refused earlier, for holding references in a collection (`M30`).

### Differences from Rust

| Original | Rust | Segl | Intended? | Reason |
|---|---|---|---|---|
| `borrow-of-moved-value-in-for-loop-61108` | Refused | Accepted | Yes | Rust's `for` takes ownership of the vector. In Segl `for` only borrows it for the length of the loop (`G16`, `V56`), as `for l in &v` does in Rust. After the loop nothing borrows the vector, so changing it is allowed. `mutate-vec-while-iterating` checks that a change inside the loop is refused |
| `array-disjoint-borrows-issue-135671` | Accepted | Refused, `E0302` | Yes | Borrowing any element counts as borrowing the whole array or slice (`M29`) |
| `borrowed-pointer-in-struct-5884` | Accepted | Refused, `E0201` | Yes | A record cannot hold a reference (`M30`) |
| `borrowck-unused-mut-locals` | Accepted | Refused, `E0201` | Yes | A record cannot hold a reference (`M30`) |
| `borrowck-move-out-from-array-no-overlap` | Accepted | Refused, `E0301` | Yes | A single element cannot be moved out (`M28`, `V53`) |

## Licences

- RFCs may be copied unchanged. Extracted values are covered by `NOTICE-IETF`.
- Wycheproof is under Apache-2.0.
- The NIST notice allows changed copies and is kept in `NOTICE-NIST` with a note of the change. The HMAC examples are a work of the United States government.
- xmss-reference is CC0. The FrodoKEM vectors and the Rust tests are under MIT.

## What has no published test

- The format of the `Crypto` module and its check value (`K32` to `K38`).
- Argon2id with the exact settings and the exact call that the broker uses.
- XMSS-SHAKE256_16_256 from a standards body, and the storage of XMSS state.
- FrodoKEM key generation and encapsulation, and CatKDF.
- The container format, manifests, trust policies and the build record.
- An accepted OpenPGP signature made by another program than GnuPG.
- The sandbox, the brokers and the runtime locks.
- Wiping and constant-time comparison of `Secret<T>`.
- Segl's own rules for ownership, ranges, contracts and tasks.
