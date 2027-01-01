# Porting to Segl

These guides show how a small part of a project can be written as Segl.

No Segl compiler exists. The Segl code in these guides has been checked only by reading it against the grammar in specification section 4 and the rules that the specification already defines. Nothing here has been compiled or run.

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
6. Replace the old part only after a compiler exists and the tests pass.

## What version 1 cannot express

| Need | What the specification says |
|---|---|
| Printing | Version 1 has no printing (`T24`). |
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

Still open:

- The bridge proposal is still waiting, so a CUDA kernel or a camera cannot be called from Segl.
- A camera permission is not in section 8.3.
