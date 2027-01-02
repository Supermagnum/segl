# Porting Objective-C to Segl

This guide uses the example in `examples/porting/objective-c/`. `seglc` checks Segl, runs tests in an interpreter and builds `linux-x86_64` programs.

Apple platforms are not Segl targets in version 1. Section 13.2 lists `xous-rv32` and three Linux targets. Cocoa and UIKit code cannot be ported.

## Concept map

| Objective-C | Segl | Rules |
|---|---|---|
| Message send | Direct call | Section 4.6 |
| Protocol | Trait | Section 4.2 |
| `nil` receiver | `Option<T>`. A call still needs a value. | `T1` |
| `NSError **` | `Result<T, E>` | `T13` |
| Property | Record field | Section 4.2 |
| Block | No block type. A trait can stand for a callback. | `T27` |
| ARC retain and release | One owner, then drop | `M1`, `M5` |
| Category | No category. Add a function or a trait impl. | Section 4.2 |
| Swizzling and the runtime | No equivalent | Grammar in section 4 |
| CommonCrypto encryption | `Crypto.seal` and `Crypto.open`, fixed algorithms, test builds only | `T52`, `K31` |
| `NSData` read from a file | `Storage.read_bytes` gives a `Vec<u8>`, test builds only | `T51` |

## Original and port

The original reads a meter. A message to `nil` returns 0. Failure uses `NSError`.

```objc
- (NSInteger)read
{
    return self.value;
}

- (BOOL)readInto:(NSInteger *)out error:(NSError **)error
{
    if (out == NULL) {
        if (error != NULL) {
            *error = [NSError errorWithDomain:@"Meter" code:1 userInfo:nil];
        }
        return NO;
    }
    *out = [self read];
    return YES;
}

NSInteger read_or_zero(Meter *meter)
{
    return [meter read];
}
```

```segl
trait Reading
   fn read(&self) -> i32
end

fn read_or_missing(meter: Option<&Count>) -> Result<i32, Read_Error>
```

The protocol became a trait. The missing meter became `Option`. The `NSError` path became `Result`. A message to `nil` in Objective-C does nothing and returns a zero value. Segl has no `nil`. The caller must handle `None`.

## Reference counting and retain cycles

Objective-C uses reference counting. Two objects can keep each other alive. That is a retain cycle.

Segl gives each value one owner (`M1`). Drop runs at the end of the owner's block (`M5`). There is no shared owner and no weak reference. A cycle of owning records is not a defined form. Use one owner and references (`M2`, `M3`).

## Categories, blocks and dynamic features

A category adds methods to a class that already exists. Segl has no category. Put the extra function in the same container, or add a trait impl.

A block is a closure object. Segl has no block type and no lambda. A trait with one function can stand for a callback.

Swizzling, `performSelector`, and other runtime changes have no equivalent. Names are resolved from the specification. Unknown names are `E0101`.

## What changed and why

- Message sends became direct calls.
- The protocol became a trait.
- `nil` became `Option` (`T1`).
- `NSError` became `Result` (`T13`).
- ARC became ownership and drop (`M1`, `M5`).
- The folder is `meter/`, as `T17` requires.

## Common mistakes

- Expecting a call on a missing object to return 0.
- Looking for a weak reference or a retain count.
- Porting a category as a second class with the same name.
- Expecting Cocoa types. Apple platforms are not version 1 targets.

## What cannot be ported yet

- Cocoa and UIKit.
- ARC retain cycles as Objective-C writes them.
- Categories, blocks (`T27`), swizzling and other runtime features.
- Any claim that the example is a finished or signed program. `seglc` checks it and runs its tests.
- Hashing, signing, public-key encryption and data in other encrypted formats. See [Secrets](README.md#secrets).
