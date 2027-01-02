# Porting C to Segl

This guide uses the example in `examples/porting/c/`. `seglc` checks Segl, runs tests in an interpreter and builds `linux-x86_64` programs.

## Concept map

| C | Segl | Rules |
|---|---|---|
| Pointer plus length | Array `[T; N]`, slice `&[T]`, or `Vec<T>` | `T15`, `G7`, `G14`, `M7` |
| Error number | `Result<T, E>` | `T13` |
| `NULL` | `Option<T>` | `T1` |
| Unchecked overflow | Fault, or `checked_add` | `T4` |
| `malloc` / `free` | Ownership and drop. `Vec` and `String` grow until `F-POOL`. | `M1`, `M5`, `M11` |
| Macro | Named function or constant | Grammar in section 4 |
| `union` | No union. A record or enum is the closest defined form. | Section 4.2 |
| Header file | Specification file `name.spec.segl` | `T16`, `T17` |
| Undefined behaviour | A failed check is a fault, or a compile error | `F1`, `H2` |
| `printf` | `Console.write` with a permission. Build text with `push` | `T24`, `T40` |
| `fopen`, `fread`, `fwrite` | Whole text files through `Storage` in a named area | `T42` |
| String with a terminating zero | `str` or `String`. Length is bytes, not a terminator. | `T15`, `len` |
| Function pointer | No function type. A trait can stand for a callback. | `T27` |
| `goto` for clean-up | Drop at the end of the block | `M5`, `T27` |
| `volatile` hardware access | No `volatile`. Hardware is a bridge. | `M6`, `T27`, section 13.1 |
| `memset` or `explicit_bzero` on a key | `Secret<T>`, overwritten on drop | `M8`, `M38` |
| OpenSSL or libsodium encryption | `Crypto.seal` and `Crypto.open`, fixed algorithms, test builds only | `T52`, `K31` |
| `fread` and `fwrite` on binary files | `Storage.read_bytes` and `create_bytes`, whole files, test builds only | `T51` |

## Original and port

The original adds a bounded list of integers and refuses a null pointer or an empty list.

```c
int sum_list(const int *xs, size_t n, int *out)
{
    size_t i;
    int sum = 0;
    if (xs == NULL || out == NULL) {
        return -1;
    }
    if (n == 0 || n > 8) {
        return -2;
    }
    for (i = 0; i < n; i++) {
        sum += xs[i];
    }
    *out = sum;
    return 0;
}
```

```segl
fn sum_list(xs: [i32; 8]) -> i32 is
   let mut sum := 0
   let n := xs.len()
   if n == 0 then
      return 0
   end
   for i in 0 .. n - 1 loop
      sum := sum + xs[i]
   end
   return sum
end
```

A C loop `i < n` includes `n - 1` as the last index. If `n` is 0 and the index is unsigned, `n - 1` overflows (`T4`). The port refuses an empty length first. The array length is always 8, so this empty check cannot run for this type. It is there to show the rule.

## Undefined behaviour, strings, callbacks, clean-up and hardware

C undefined behaviour has no Segl form. A bad index is `F-BOUNDS`. Overflow is `F-OVERFLOW`. These checks stay on in a release build (`H2`).

A C string ends at a zero byte. Segl `len` on `String` counts bytes. There is no terminator. `push_str` adds bytes. It does not add a zero.

A C function pointer has no Segl type. A trait with one function can stand for a callback. There is no pointer to a function.

C often uses `goto` to free memory on every path. Segl drops owned values at the end of the block (`M5`).

C `volatile` access to a hardware register has no Segl keyword. Version 1 reaches hardware through a bridge. The bridge proposal is still waiting.

## What changed and why

- The pointer and length became an array (`T15`).
- The loop uses `len` and a checked index (`G14`, `M7`).
- Addition is checked. Overflow is a fault (`T4`).
- The public names moved to the specification file (`T16`).
- The folder is `sum_list/`, as `T17` requires.

## Common mistakes

- Writing `i < n` as `0 .. n`. The Segl range includes `n`.
- Building `0 .. n - 1` when `n` can be 0.
- Treating `String.len()` as a count of characters. It counts bytes.
- Using `//` comments. Segl comments start with `--` (`X4`).
- Looking for `volatile` or a function pointer.

## What cannot be ported yet

- Direct use of `malloc` and `free`.
- Macros, unions and header files as C writes them.
- Function pointers, `goto` and `volatile` as C writes them.
- Hardware access, until a bridge interface is accepted.
- Any claim that the example is a finished or signed program. `seglc` checks it and runs its tests.
- Hashing, signing, public-key encryption and data in other encrypted formats. See [Secrets](README.md#secrets).
