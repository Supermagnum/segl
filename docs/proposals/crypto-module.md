# Proposal: a Crypto module for test builds

**The whole format needs review by a cryptographer.** Nobody has reviewed it. It must not protect real data.

This proposal was written before the code for 0.16.0 and updated for the key commitment in 0.17.0. The rules that came out of it are `A13`, `T51` to `T56`, `K31` to `K38` and `J74` to `J81` in `SPECIFICATION.md`. Those rules decide where this text differs. Every choice below is provisional and listed in `docs/decisions.md`.

## Algorithms

Only algorithms of the fixed set (`K16`) are used:

| Purpose | Algorithm |
|---|---|
| Encryption | ChaCha20-Poly1305 |
| One key for each encryption | HKDF with HMAC-SHA3-512 |
| Keys from passwords | Argon2id, version 0x13 |

A program cannot choose an algorithm, a nonce or a parameter. Botan 3.14.1, the library of `segl-crypto-helper`, computes all three. Random bytes come from the `getrandom` call of the operating system.

## Types

| Type | Made by | Holds |
|---|---|---|
| `Seal_Key` | `Crypto.new_key`, `Crypto.open_key` | 32 random bytes |
| `Password_Key` | `Crypto.key_from_password` | 32 bytes from Argon2id and the 16-byte salt |
| `Crypto_Error` | Any `Crypto` call | One of `Refused`, `Invalid_Input`, `Too_Large`, `Limit`, `Unavailable`, `Failed` |

The two key types are different, so a key from a password cannot stand where a random key is expected. Both follow the rules of `Secret<T>`: they are moved, never copied, overwritten on drop and cannot be shown or stored. `Secret.new` cannot make them. `==` and `!=` do not apply to them.

## Functions

`key` below is `&Seal_Key` or `&Password_Key`. The compiler picks one of two fixed operations from the type.

| Call | Result |
|---|---|
| `Crypto.new_key()` | `Seal_Key` |
| `Crypto.key_from_password(password: &Secret<String>, salt: &Vec<u8>)` | `Password_Key` |
| `Crypto.random_bytes(count: usize)` | `Vec<u8>` |
| `Crypto.salt_of(data: &Vec<u8>)` | `Vec<u8>` with the salt stored in `data` |
| `Crypto.seal(key, content, context: str)` | `Vec<u8>`. `content` is `str` or `&Vec<u8>` |
| `Crypto.open(key, data: &Vec<u8>, context: str)` | `String` |
| `Crypto.open_bytes(key, data, context)` | `Vec<u8>` |
| `Crypto.seal_secret(key, secret: &Secret<String>, context)` | `Vec<u8>` |
| `Crypto.open_secret(key, data, context)` | `Secret<String>` |
| `Crypto.seal_key(key, inner: &Seal_Key, context)` | `Vec<u8>` |
| `Crypto.open_key(key, data, context)` | `Seal_Key` |

Every result is wrapped in `Result<T, Crypto_Error>`.

- `Crypto.salt_of` is added because a `Vec` has no slicing and the salt has to be read from stored data before the key can be made again.
- The kind of content is written into the data and checked. Data made by `seal_secret` or `seal_key` cannot be opened by `open` or `open_bytes`. Otherwise any program that holds the key could turn a secret into plain text.
- A `Password_Key` cannot be stored. It is made again from the password and the salt.
- Calls take no timeout. A fixed limit applies to each call.

## Format

Numbers are little-endian.

| Offset | Size | Field |
|---|---|---|
| 0 | 8 | `SEGLCRY2`, the version mark |
| 8 | 1 | Kind of key: 1 `Seal_Key`, 2 `Password_Key` |
| 9 | 1 | Kind of content: 1 text, 2 bytes, 3 secret text, 4 `Seal_Key` |
| 10 | 2 | Zero |
| 12 | 4 | Argon2id memory in KiB |
| 16 | 4 | Argon2id passes |
| 20 | 4 | Argon2id lanes |
| 24 | 16 | Argon2id salt |
| 40 | 32 | Fresh random salt for this encryption |
| 72 | 32 | Check value |
| 104 | n | Ciphertext |
| 104 + n | 16 | Poly1305 tag |

```text
header  = bytes 0 to 103
bound   = bytes 0 to 71
out     = HKDF-SHA3-512(secret = key, salt = fresh salt,
                        info = "segl-crypto-2 message" || 0 || bound || context,
                        length = 64)
message = out[0..32], check value = out[32..64]
output  = header || ChaCha20-Poly1305(message, nonce = 12 zero bytes,
                                      additional data = header || context, content)
```

For a `Seal_Key` the Argon2id fields are zero. For a `Password_Key` they are exactly 65,536 KiB, 3 passes and 4 lanes. A reader refuses every other value before it derives anything. Only one set of parameters exists, so weaker and larger values are both refused. The salt in the data must equal the salt of the key.

The context has 1 to 256 bytes. It is not stored. Both sides must give the same text. The header has a fixed length, so joining it with the context is unambiguous.

### Why a key and nonce are not used twice

Section 12.4 derives a new key with HKDF for each encryption and then uses a fixed nonce. This format does the same. Each call takes 32 fresh random bytes from the operating system and derives a key that encrypts exactly one message.

- No counter and no stored state is involved, so a restart or a restored backup changes nothing.
- Two programs that share a key each draw their own salt.
- The chance that one of `n` encryptions under one key repeats a salt is about `n * n / 2^257`. For a billion encryptions that is below `2^-196`.
- This depends on the operating system's random numbers. If `getrandom` fails, the call fails. A virtual machine that is copied while it runs can repeat random numbers. This format does not protect against that.

`E1` in section 12.4 leaves the additional data empty. Here the header and the context go into both the derivation and the additional data.

### Key commitment

ChaCha20-Poly1305 alone does not commit to one key. Someone who makes data on purpose may be able to make it open under two keys.

HKDF gives 64 bytes for each message. The first 32 are the encryption key and the last 32 are a check value stored in the header. A reader derives both again and compares the check value with Botan's constant-time comparison before it decrypts. A mismatch is `Refused`, like every other failure. Data that opens under two keys would need the same 32-byte check value for both. The header fields and the context go into the derivation, so the check value covers them too. The check value itself cannot be an input of its own derivation. It is part of the additional data.

The method follows the UtC transform in [M. Bellare and V. T. Hoang, "Efficient Schemes for Committing Authenticated Encryption", EUROCRYPT 2022, Cryptology ePrint Archive 2022/268](https://eprint.iacr.org/2022/268). [RFC 9771](https://www.rfc-editor.org/rfc/rfc9771) section 4.3.3 describes key commitment. That paper proves its own construction. This use of the idea with HKDF-SHA3-512 needs review by a cryptographer.

### Passwords

Argon2id uses 3 passes, 4 lanes, 64 MiB, a 16-byte salt and a 32-byte result. The password has 1 to 1024 bytes. It is used exactly as typed, without Unicode normalisation. This is taken up again before a second operating system is supported.

## Errors

`Refused` is the one answer to a wrong key, a wrong password, changed or cut data, a wrong context, swapped data, another kind of key or content, and parameters that are not accepted. The other errors describe the caller's own arguments or the state of the broker.

## Process

`crypto.use` starts `segl-crypto-broker`, a separate program built from the same crate as `segl-crypto-helper`. The signature helper stays as it is and never receives keys. The broker uses the sandbox of the helper: its own namespaces, an empty root, Landlock without access, and an allowlist without files or network. The program talks to it over a second private socket at descriptor 5.

| Limit | Value |
|---|---|
| Memory of the broker | 256 MiB |
| Time for one request | 20 seconds |
| Content | 1,048,456 bytes, so that the result fits in a 1 MiB file |
| Context | 1 to 256 bytes |
| Random bytes in one call | 1 to 1024 |
| Requests in one run | 100,000 |
| Argon2id calls in one run | 100 |
| Data in one run | 256 MiB |

## Imitation for tests

`seglc test` and the interpreter use an obvious stand-in. It encrypts nothing. Its output starts with `FAKE-NOT-ENCRYPTED` and holds the content in plain form. The broker refuses that mark. The code of the stand-in is only in the interpreter and in the runtime that `seglc` uses for tests.

## Test vectors

- RFC 8439 section 2.8.2 for ChaCha20-Poly1305. The nonce of that vector is not zero, so a separate test program built from the same code, `segl-crypto-vectors`, accepts a chosen nonce. Only `cargo test` builds it. The pinned broker has no such operation.
- RFC 9106 section 5.3 for Argon2id. That vector needs the secret and associated data inputs of Argon2. Botan's C interface does not offer them. That test program calls Botan's C++ code directly. The broker's own path is compared with the RustCrypto `argon2` crate.
- RFC 5869 has no vectors for HKDF with SHA3-512. No official vector was found. The result is compared with the RustCrypto `hkdf` crate. Agreement between two libraries is weaker evidence than an official vector.

## What the format does not do

- It does not hide the length of the content.
- It does not notice an older valid file put back in place of a newer one.
- It does not say who made the data. Everyone with the key can make it.
- A weak password can still be guessed.
