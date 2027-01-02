# Porting Objective-C++ to Segl

This guide uses the example in `examples/porting/objective-cpp/`. `seglc` checks Segl, runs tests in an interpreter and builds `linux-x86_64` programs.

Objective-C++ mixes C++ and Objective-C in one file. Port the parts in this order:

1. The C++ part.
2. The Objective-C part.
3. The thin layer that calls between them.

Read [cpp.md](cpp.md) for C++ classes, RAII, exceptions, templates and `shared_ptr`. Read [objective-c.md](objective-c.md) for messages, protocols, `nil`, `NSError`, ARC and runtime features. This page does not repeat those maps.

Apple platforms are not Segl targets in version 1. Section 13.2 lists `xous-rv32` and three Linux targets. Cocoa and UIKit code cannot be ported.

## Concept map

| Objective-C++ | Segl | Rules |
|---|---|---|
| C++ class behind a C function | Ordinary function | Section 4.6 |
| Objective-C wrapper | Direct call of the Segl function | Section 4.6 |
| C++ exception | `Result<T, E>` | `T13` |
| `NSError` or Objective-C exception | `Result<T, E>` | `T13` |
| C++ RAII owner | One Segl owner | `M1`, `M5` |
| Objective-C retain count | One Segl owner | `M1`, `M5` |
| Mixed `.mm` file | One container. No mixed language form. | Section 8.1 |
| CommonCrypto or a C++ crypto library | `Crypto.seal` and `Crypto.open`, fixed algorithms, test builds only | `T52`, `K31` |
| `NSData` read from a file | `Storage.read_bytes` gives a `Vec<u8>`, test builds only | `T51` |

## Two ownership models

C++ RAII drops a value when its C++ owner ends. Objective-C ARC drops a value when the retain count reaches zero. A `.mm` file can hold both. A C++ object can own an Objective-C object, and the reverse can happen with care.

Segl has one ownership model (`M1`). Crossing the thin layer must move or borrow a Segl value. There is no retain count and no C++ destructor to write (`M5`).

## Two kinds of exceptions

C++ `throw` and Objective-C `@throw` are two different control paths. Segl has neither. Both become `Result` (`T13`). A caller that ignored an `NSError` must now use the `Result`. An unused `Result` is `E0204`.

## Original and port

The original keeps the add in C++, exposes a C function, and wraps it in Objective-C.

```cpp
class MixBox {
public:
    int add(int a, int b)
    {
        return a + b;
    }
};

extern "C" int mix_pair(int a, int b, int *out)
{
    MixBox box;
    if (out == 0) {
        return -1;
    }
    *out = box.add(a, b);
    return 0;
}
```

```objc
- (NSInteger)mixA:(NSInteger)a b:(NSInteger)b error:(NSError **)error
{
    int out = 0;
    if (mix_pair((int)a, (int)b, &out) != 0) {
        if (error != NULL) {
            *error = [NSError errorWithDomain:@"Mixer" code:1 userInfo:nil];
        }
        return 0;
    }
    return out;
}
```

```segl
fn mix_pair(a: i32, b: i32) -> Result<i32, Mix_Error> is
   match checked_add(a, b) is
      when Some(sum) =>
         return Ok(sum)
      when None =>
         return Err(Overflow)
   end
end
```

The C++ add, the C bridge and the Objective-C wrapper became one function. Overflow is `checked_add` (`T4`), not a wrap and not a silent cast.

## What changed and why

- The three layers became one Segl function.
- Both exception paths became `Result` (`T13`).
- Both ownership models became one owner (`M1`).
- Overflow is checked (`T4`).
- The folder is `mixer/`, as `T17` requires.

## Common mistakes

- Porting the `.mm` file as one block and leaving the C++ and Objective-C rules mixed.
- Expecting C++ `throw` or `@throw` to remain.
- Expecting Cocoa types on a Segl target.
- Repeating the C++ or Objective-C guide instead of following the port order.

## What cannot be ported yet

- Cocoa and UIKit.
- A mixed C++, Objective-C and Segl build.
- C++ or Objective-C exceptions as a control path.
- Any claim that the example is a finished or signed program. `seglc` checks it and runs its tests.
- Hashing, signing, public-key encryption and data in other encrypted formats. See [Secrets](README.md#secrets).
