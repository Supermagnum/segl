# Porting to Segl

These guides show how a small part of a project can be written as Segl.

`seglc` checks Segl, runs tests in an interpreter and builds `linux-x86_64` programs.

## Guides

| Guide | Example |
|---|---|
| [c.md](c.md) | [examples/porting/c/](../../examples/porting/c/) |
| [cpp.md](cpp.md) | [examples/porting/cpp/](../../examples/porting/cpp/) |
| [python.md](python.md) | [examples/porting/python/](../../examples/porting/python/) |
| [java.md](java.md) | [examples/porting/java/](../../examples/porting/java/) |
| [cmake.md](cmake.md) | [examples/porting/cmake/](../../examples/porting/cmake/) |
| [cuda.md](cuda.md) | [examples/porting/cuda/](../../examples/porting/cuda/) |
| [objective-c.md](objective-c.md) | [examples/porting/objective-c/](../../examples/porting/objective-c/) |
| [objective-cpp.md](objective-cpp.md) | [examples/porting/objective-cpp/](../../examples/porting/objective-cpp/) |
| [csharp.md](csharp.md) | [examples/porting/csharp/](../../examples/porting/csharp/) |
| [lua.md](lua.md) | [examples/porting/lua/](../../examples/porting/lua/) |
| [opencv.md](opencv.md) | [examples/porting/opencv/](../../examples/porting/opencv/) |

The OpenCV guide is a plan, not a finished port.

## Recommended order

1. Choose one small part with a clear input and output.
2. Write its specification file.
3. Turn limits into range types (`T2`) and assumptions into contracts (`C2`).
4. Port the logic.
5. Port the tests as `test` blocks.
6. Replace the old part only after the compiler supports what the part needs and the tests pass.

## What version 1 cannot express

| Need | What the specification says |
|---|---|
| Format strings such as `printf` | There is no general format language. `String.from` and `push` build text (`T24`, `T40`). |
| Opening any path, binary files, streams | `Storage` reads and writes whole text files of at most 1 MiB in named areas (`T42`, `T45`). |
| Null pointers | There is no null. Absence is `Option<T>` (`T1`). |
| Unchecked overflow | Overflow is a fault (`T4`). |
| `unsafe` in Segl source | Segl source has no `unsafe` (`M6`). |
| Macros, header files, unions | The grammar has no such forms. |
| Class inheritance | Types are records, enums, `new` types and traits. There is no inheritance. |
| Garbage collection | Values are dropped when their owner ends (`M5`). |
| Interactive mode | No such mode is defined. |
| GPU execution of Segl programs | Not part of version 1. `--accel gpu` is a compiler option. |
| Dictionary or map types | Version 1 has no map type (`T25`). |
| CUDA kernels | No GPU program form is defined. A kernel can stay outside Segl only after the bridge proposal is accepted. |
| Function pointers, `volatile`, `goto` | No such forms. Drop replaces clean-up `goto`. Hardware uses a bridge. |
| Objective-C runtime, Cocoa, UIKit | No runtime features. Apple platforms are not version 1 targets. |
| C# `async`, LINQ, reflection | No such forms. |
| Lua metatables, closures, embedding | No such forms. |
| SIMD | No SIMD form is defined. |

## Console and files

A program reaches the console and files only with permissions listed in its specification file (`A8`, `A9`). Each call returns `Result<T, Io_Error>` and takes a timeout (`T42`).

| Need | Segl | Permission |
|---|---|---|
| Show text | `Console.write(text, 5s)` | `console.write` |
| Read a line | `Console.read_line(limit, 5s)` | `console.read` |
| Read a password | `Console.read_secret(limit, 5s)` | `console.read` |
| Read a whole file | `Storage.read("data", name, limit, 5s)` | `storage.read(area => "data")` |
| Write a new file | `Storage.create("data", name, text, 5s)` | `storage.write(area => "data")` |
| Replace a file | `Storage.replace("data", name, text, 5s)` | `storage.write(area => "data")` |
| Read or write bytes (test builds) | `Storage.read_bytes`, `create_bytes`, `replace_bytes` with `Vec<u8>` | The same as for text (`T51`) |
| Turn a number into text | `String.from(n)`, `s.push(n)` | None |
| Look at one byte of text | `text.byte(i)` | None |

Replace fixed paths with an area name. The person who starts the program chooses the folder. A library may use these calls when it and the program that uses it list the same permission (`A12`, `D17`). Tests imitate files in memory (`T48`). [examples/notes/](../../examples/notes/) shows the calls, and [the guide to permissions](../manual/permissions.md) explains them.

## Libraries

Code shared between programs goes into a library container. A program names it with `use Name 1.0 signed_by "<key identifier>"` and writes each name in full, as in `Name.function()` (`D1`, `T18`, `D15`). Only the specification file is public (`T16`).

- `seglc` has no search path and downloads nothing. Give each library with `--library` (`J56`).
- `seglc lock` writes `segl.lock` (`J57`).
- `seglc rebuild` checks that a container holds the program built from given source and libraries (`J64`).
- A library has no tasks, channels or protected objects, and traits do not cross between containers (`D20`).
- This works only in a test build of `seglc` (`D10`).

[examples/text_tools/](../../examples/text_tools/) is a small library and [the guide to libraries](../manual/libraries.md) explains the steps.

## Secrets

`Secret<T>` holds a value that is overwritten when it is dropped (`M8`, `M38`). It replaces wiping a buffer by hand. A secret can be moved, held and compared for equality. The program cannot read the content (`M20`, `M37`).

In test builds the `Crypto` module uses secrets. It needs `requires crypto.use` (`A13`, `T52`).

| Need | Segl |
|---|---|
| Random key | `Crypto.new_key()` gives a `Seal_Key` |
| Key from a password | `Crypto.key_from_password(&password, &salt)` gives a `Password_Key` |
| Salt or other public random bytes | `Crypto.random_bytes(16)` |
| Encrypt and decrypt | `Crypto.seal` and `Crypto.open` or `Crypto.open_bytes` |
| Store a secret or a key | `Crypto.seal_secret`, `Crypto.seal_key` and their `open` calls |

- Algorithms, nonces and settings are fixed (`K31`). Drop code that chooses them.
- Existing encrypted data in another format cannot be read. Decrypt it outside Segl and encrypt it again.
- Give each use its own context text (`K36`).
- Every fault in the data is the single error `Refused` (`T55`).
- There is no hashing, signing or public-key encryption for programs, and code that sends a password elsewhere cannot be ported.
- `seglc test` uses a stand-in that encrypts nothing (`T56`).
- The format is a draft that needs review by a cryptographer.

[examples/locked_notes/](../../examples/locked_notes/) shows the calls, and [the guide to secrets](../manual/secrets.md) explains them.

## Ranges and empty loops

`for i in a .. b` includes both ends. A C loop `for (i = 0; i < n; i++)` becomes `for i in 0 .. n - 1` when `n` is at least 1.

If `n` is 0 and the index type is unsigned, `n - 1` overflows and is a fault (`T4`). The port must refuse an empty length before it builds that range, or use a range type whose lowest value is 1.

`len` returns `usize`. In `for i in 0 .. n - 1`, the literal `0` takes the type of `n` (`G15`).

An array or slice index may be any integer type or a range type (`G14`). A `Vec` uses `get`, not `a[i]`.

## Gaps found while writing the guides

Closed in specification 0.6.0:

- Methods of `Vec<T>` and `String` listed in section 5.5.
- Range types as array indexes (`G14`).
- No map type (`T25`). Port folders now follow `T17`.
- Default `segl verify` target on a known host (`L22`). An unknown host needs `--target`.

Closed in specification 0.7.0 and this round:

- Two different range types may be multiplied when their base types match (`T26`).
- `str` and `String` may be compared with `==` and `!=` (`M15`).
- A `for` loop variable has the type of the bounds (`G15`).
- Function pointers, closures, `goto`, `volatile`, `async`, SIMD, reflection, metatables, Objective-C blocks and a host for scripts are not part of version 1 (`T27`).

Closed in specification 0.14.0:

- Text output, text input and text files through permissions (`T24`, `T42`).
- Turning integers and `bool` into text (`T40`).

Closed in specification 0.15.0:

- `Console` and `Storage` in libraries (`A12`, `D17`).
- Using signed libraries from a program, in test builds (`D10` to `D22`).

Closed in specification 0.16.0:

- Using a secret for encryption, in test builds (`M20`, `T52`).
- Reading and writing bytes in files, in test builds (`T51`).

Still open:

- Hashing, signing and public-key encryption in programs.
- The bridge proposal is still waiting, so a CUDA kernel or a camera cannot be called from Segl.
- A camera permission is not in section 8.3.
