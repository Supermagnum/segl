# Porting Java to Segl

This guide uses the example in `examples/porting/java/`. `seglc` checks Segl, runs tests in an interpreter and builds `linux-x86_64` programs.

## Concept map

| Java | Segl | Rules |
|---|---|---|
| `null` | `Option<T>` | `T1` |
| Interface | Trait | Section 4.2 |
| Checked exception | `Result<T, E>` | `T13` |
| Thread and lock | Task and protected object | `P1`, `P2`, `P9` |
| Garbage collection | Drop when the owner ends | `M5` |
| Inheritance | Not defined | Grammar in section 4 |
| A `char[]` password cleared by hand | `Secret<String>` | `M38`, `T50` |
| `Cipher` or `SecretKeyFactory` | `Crypto.seal` and `Crypto.key_from_password`, fixed algorithms, test builds only | `T52`, `K31` |
| `Files.readAllBytes` | `Storage.read_bytes`, test builds only | `T51` |

## Original and port

```java
interface Reader {
    int read();
}

final class Counter implements Reader {
    private Integer value;
    public int read() throws IllegalStateException {
        if (value == null) {
            throw new IllegalStateException();
        }
        return value;
    }
}
```

```segl
trait Reader
   fn read(&self) -> Result<i32, Read_Error>
end
```

The Java field can be `null`. The Segl form uses `Option<i32>` and `Result`. A lock around shared state becomes a protected object if two tasks share it (`P1`).

## What changed and why

- `null` became `Option` (`T1`).
- The interface became a trait.
- The checked exception became `Result` (`T13`).
- There is no garbage collector. The owner drops the value (`M5`).
- There is no subclass. Shared behaviour is a trait.
- The folder is `counter/`, as `T17` requires.

## Common mistakes

- Porting a class tree as nested records with hidden parent fields.
- Using a task without a protected object for shared data (`P1`).
- Treating a trait as a Java interface that can also store fields.

## What cannot be ported yet

- Inheritance.
- Garbage collection.
- `synchronized` as a Java keyword. The defined form is a protected object.
- Hashing, signing, public-key encryption and data in other encrypted formats. See [Secrets](README.md#secrets).
