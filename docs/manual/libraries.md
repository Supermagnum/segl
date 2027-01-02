# Libraries in Segl

**Security status:** Segl is a draft. Don't use it to protect real data or real systems. No independent person has reviewed the code or the design, and the code was written and checked with AI tools. With one maintainer, release signing is blocked. Published tests show correct calculation, not a safe design. Reviewers are welcome: see [the review guide](../review-guide.md).

This guide explains how one Segl program uses code from a library, and what the compiler checks before it accepts that code. You need no earlier knowledge of signatures.

Today this works only with test tools and published test keys. Anyone can sign with those keys, so use them only for trying things out. [A first program in a test container](../first-program.md) walks through every command with a real example.

## What a library is

A **library** is code that other programs can use. It has no `main` and does not start by itself. In Segl a library is a container of kind `library`, with two source files:

- The specification file, such as `text_tools.spec.segl`, lists what others may use. This is the public part.
- The body file, such as `text_tools.segl`, holds the code. Anything that appears only there is private.

The library in `examples/text_tools` offers one type and one function:

```segl
type Counts is record
   lines: usize
   words: usize
   invariant lines > 0 or words == 0
end

fn count(text: str) -> Counts
   post result.words <= text.len()
```

Its body also has a helper called `is_space`. A program that tries to call `Text_Tools.is_space` is refused with `E0101`.

## Using a library

The program names the library in its own specification file:

```segl
use Text_Tools 1.0 signed_by "<key identifier>"
```

This line says three things:

- `Text_Tools` is the name of the library.
- `1.0` accepts version 1.0.0 or any later version that starts with 1. Version 2.0.0 is refused.
- `signed_by` names the key that must have signed the library. In real code the identifier is 128 characters long.

In the body you put the library's name in front of everything you use from it:

```segl
let c: Text_Tools.Counts := Text_Tools.count("one two")
```

The full name is always required. There is no short form, so two libraries can both have a function called `count` without confusion.

## Why the library is signed

A library travels as one file, a **container** ending in `.sbx`. It holds the source code and a list of fingerprints, called hashes. The author signs that list with a private key.

Before the compiler uses a library, it checks that the signature is valid, that it comes from the key named in `use`, and that the content still matches the hashes. If one byte was changed after signing, the build stops with `E0701`.

The compiler reads the file once into memory and compiles exactly what it checked. It never unpacks the library to a folder, so nobody can swap the files between the check and the build.

## Telling the compiler where things are

`seglc` downloads nothing and searches no folders. You give it each file yourself:

```text
seglc build notes --policy policy.cbor --root-key root.pair --library text_tools.sbx
```

- `--library` names one library file. Repeat it for each library, also for libraries that your libraries use.
- `--policy` names the **trust policy**. It says which keys may sign which containers, and which keys have been withdrawn.
- `--root-key` names the public key that signed the trust policy.

## Remembering the exact version

`use Text_Tools 1.0` allows many versions. To keep every build the same, `seglc lock` writes the file `segl.lock`. For each library it records the exact version, the hash of the library's signed list and the key that signed it.

The first time `seglc lock` adds a library, it shows the version and the key identifier. Compare that identifier with one you got from the author in another way, for example in person or on a page you trust. `seglc` cannot tell you whether this first key is the right one.

Every later build compares the libraries with `segl.lock`. A missing, extra or different entry stops the build with `E0701`. An ordinary build never changes the file.

When you want a newer version, run `seglc lock` again. Two changes are risky enough to need an extra step:

- A library signed by another key needs `--allow-new-signer <name>`.
- An older version needs `--allow-downgrade <name>`.

A library that keeps its version number but has other content is always refused.

Do not delete `segl.lock` to get past such a refusal. Deleting it also removes the protection against a changed signer and against older versions. The next `seglc lock` then treats every library as new.

## What stays the same across the border

The compiler builds the library and the program together. Contracts, range limits, invariants and the ownership rules are checked in the same way as inside one container. If a check fails inside a library while the program runs, the message names that library and its version.

## Permissions

A library that wants to show text, use files or use `Crypto` must list the permission in its own specification file. Your program must list the same permission. Otherwise the build stops with `E0603` and names the library. A library therefore cannot add a permission that your program's own list does not show. [The guide to permissions](permissions.md) explains the rest.

## After the build

The finished program's manifest lists every library inside it. `segl-test verify` and `segl-test run` show that list. If the trust policy has withdrawn the key of one of those libraries, both refuse the program with `L-POLICY`. If that key is not in your trust policy at all, both print a warning and go on. `verify` checks only the form of the list and whether a listed key was withdrawn. It does not look at the libraries themselves or at their signatures.

`verify` cannot prove that the program was really built from the listed libraries. The list is a statement by whoever signed the program. To check it, get the source and the same libraries and run `seglc rebuild` (`J64`). It builds again and compares the result with the container. [The walkthrough](../first-program.md) shows the command.

## Comparison with Rust and Cargo

Cargo, the build tool of Rust, checks each downloaded package against a SHA-256 checksum. The checksum comes from the registry and is kept in `Cargo.lock`. This finds a package that was damaged or changed on the way, and it keeps later builds on the same content.

Cargo does not check a signature from the author of a package. Trust rests on the registry, on the account that published the package and on the encrypted connection. If the registry itself handed out a changed package with a matching checksum, a first download would not reveal it.

| Question | Cargo | Segl |
|---|---|---|
| Is the content checked against a hash? | Yes, SHA-256 | Yes, SHA3-512 |
| Is a signature from the author checked? | No | Yes, from the key named in `use` |
| Are exact versions recorded? | Yes, in `Cargo.lock` | Yes, in `segl.lock` |
| Does the tool fetch packages? | Yes | No, you supply each file |
| Can two versions of one library be in one program? | Yes, when they are incompatible | No |

Rust and Cargo are mature and widely used, and crates.io offers other protections, such as withdrawing a bad release. Segl's library support is a draft that works only with test keys and has had no independent review. Cargo's approach is far more convenient. Segl asks you to handle keys and files yourself in exchange for tying each library to a key you chose.

## What a signature does not tell you

A valid signature shows that the holder of a key signed this content and that it has not changed since. It does not show that the code is correct or harmless. It does not help when the key was stolen or when you chose to trust the wrong author.

## Limits of this version

- Only a test build of `seglc`, made with `cargo build --features test-signing`, accepts libraries. A normal build refuses them, because release signatures do not exist yet.
- One build can hold at most 16 libraries, in chains of at most 8.
- A library cannot have tasks, channels, protected objects or bridges.
- Traits cannot be used across the border between containers.
- A `private` type in a library must be a record or an enum.

The rules are `D1` to `D22`, `L27` and `J56` to `J73` in the [specification](../../SPECIFICATION.md). [The proposal](../proposals/libraries.md) explains the choices.
