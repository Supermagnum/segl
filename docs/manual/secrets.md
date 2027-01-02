# Secrets, passwords and encryption in Segl

**Security status:** Segl is a draft. Don't use it to protect real data or real systems. No independent person has reviewed the code or the design, and the code was written and checked with AI tools. With one maintainer, release signing is blocked. Published tests show correct calculation, not a safe design. Reviewers are welcome: see [the review guide](../review-guide.md).

**This is a draft. Do not use it to protect real data yet.** The encryption described here exists only in test builds. Its format needs review by a cryptographer, and nobody has reviewed it.

This guide explains how a Segl program holds a secret and how it can lock data with a password or a key. [The walkthrough](../first-program.md#a-program-that-locks-a-note) shows the commands for the example `examples/locked_notes`.

## What a secret is

A `Secret<T>` holds a value that the program should not leak, such as a password. The compiler refuses code that prints it, writes it to a file or turns it into ordinary text. When the value is no longer used, the program overwrites its memory with zeros.

The program itself cannot look inside a secret. It can compare two secrets to see whether they are equal, and it can hand a secret to the built-in `Crypto` functions.

## Passwords

A password is something a person remembers and types. Ask for it with `Console.read_secret`, which needs the permission `console.read`:

```text
let password := Console.read_secret(1000, 60s)?
```

The call reads at most 1000 bytes and waits up to 60 seconds. Nothing appears on the screen while the person types. The result is a `Secret<String>`.

A password is usually much easier to guess than a random key. `Crypto.key_from_password` turns it into a key with Argon2id, a method that is slow on purpose and needs 64 MiB of memory. That makes each guess more expensive. It cannot save a short or common password.

The call also needs a **salt**, 16 random bytes from `Crypto.random_bytes(16)`. The salt is not secret. It makes sure that two people with the same password get different keys. The salt is stored inside the locked data, and `Crypto.salt_of` reads it back later.

Segl uses a password exactly as it was typed. Some letters can be stored in two ways that look the same. "å" can be one character, or the letter "a" followed by a separate ring. The two forms give different keys, so a password that looks right may be refused. This can happen when you type the same password on another device or copy it from another program. Using only plain letters, digits and common signs avoids the problem.

## Keys

A key is 32 bytes that lock and unlock data. Segl has two kinds, and the compiler keeps them apart:

| Type | Where it comes from | Can it be kept? |
|---|---|---|
| `Seal_Key` | `Crypto.new_key()` makes a random one | Only locked under another key, with `Crypto.seal_key` |
| `Password_Key` | `Crypto.key_from_password` makes it from a password | No. Make it again from the password and the salt |

A key follows the same rules as a secret. It cannot be printed or written to a file in plain form. Keys cannot be compared with each other either.

## Locking and opening

The specification file must ask for permission with `requires crypto.use`. Then a program can lock text like this:

```text
let sealed := Crypto.seal(&key, "meet at noon", "locked notes 1")?
let note := Crypto.open(&key, &sealed, "locked notes 1")?
```

`sealed` is a list of bytes. `Storage.create_bytes` or `Storage.replace_bytes` can write it to a file, and `Storage.read_bytes` reads it again.

The last argument is the **context**. It names what the data is for. The data opens only with exactly the same context. Give each file its own context, for example one that includes the file name. Then nobody can swap two locked files without being noticed. The context is not stored and is not secret.

| To lock | Use | To open |
|---|---|---|
| Text | `Crypto.seal` | `Crypto.open` |
| Bytes | `Crypto.seal` | `Crypto.open_bytes` |
| A `Secret<String>` | `Crypto.seal_secret` | `Crypto.open_secret` |
| A `Seal_Key` | `Crypto.seal_key` | `Crypto.open_key` |

Each kind opens only with its own function. A locked secret therefore comes back as a secret.

Every problem with the data gives the same error, `Refused`. That covers a wrong password, a wrong key, changed or cut data and a wrong context. Tell the user that the data could not be opened.

You do not choose a method or any settings. Segl fixes them. Locking the same text twice gives different bytes.

## A lost password cannot be recovered

**If the password is lost, the locked data is lost.** Segl keeps no copy of the password and there is no back door. Nobody, including the authors of Segl and of the program, can open the data without it. The same holds for a random key that was not kept.

## What is protected

When the design works as intended:

- Someone who gets the locked file without the key or password cannot read its content.
- A change to the file, or a swap with a file that has another context, is noticed when the file is opened.
- Mistakes in the program that would print or store a secret are stopped by the compiler.
- The memory of secrets and keys is overwritten when they are dropped and after a fault.

The work happens in a separate process, the crypto broker. It has no access to files or the network. The process that checks container signatures never receives keys from programs.

## What is not protected

- **Length.** Anyone can see how long the content is.
- **Old copies.** Someone can put back an older locked file with the same context. It opens without a warning.
- **Authorship.** Everyone who has the key or password can make valid data. The file does not say who made it.
- **Weak passwords.** Whoever has the file can try guesses on their own computer for as long as they like.
- **Opened text.** Text that goes into `Crypto.seal` or comes out of `Crypto.open` is ordinary text. The program may print or store it.
- **The running computer.** Whoever controls the computer while the program runs can read the password and the keys.
- **Leftover copies.** Copies can remain in processor registers, in the operating system or in swap space.
- **Copied virtual machines.** Each locking uses fresh random bytes. A virtual machine copied while it runs can repeat them.
- **Who prepared the data.** A check value inside the file is meant to tie it to one key. That method also waits for review.

## Tests

`seglc test` does not encrypt. It uses a stand-in whose output starts with `FAKE-NOT-ENCRYPTED` and holds the content unchanged. The stand-in gives the same results every time, so tests can rely on it. A built program does not contain it.

## Limits

- Content can be up to 1,048,456 bytes, a little under 1 MiB.
- A password has 1 to 1024 bytes and a context 1 to 256 bytes.
- One run can make 100 keys from passwords and 100,000 calls in total.
- A call that takes more than 20 seconds stops the broker. Later calls in that run give `Unavailable`.
- A program started directly, without `segl-test run`, gets `Unavailable`.

The rules are `M20`, `M35` to `M41`, `T50` to `T56`, `A13`, `K31` to `K38` and `J74` to `J81` in the [specification](../../SPECIFICATION.md). [The proposal](../proposals/crypto-module.md) explains the choices.
