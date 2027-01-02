# Porting C++ to Segl

This guide uses the example in `examples/porting/cpp/`. `seglc` checks Segl, runs tests in an interpreter and builds `linux-x86_64` programs.

## Concept map

| C++ | Segl | Rules |
|---|---|---|
| Class | Record with functions, or `impl` | Section 4.2 |
| RAII | Ownership and drop | `M1`, `M5` |
| Exception | `Result<T, E>` | `T13` |
| Template | Generic with a bound | Section 4.2 |
| Virtual function | Trait, where a trait is enough | Section 4.2 |
| Move | Assignment moves a value that is not `Copy` | `M1` |
| `shared_ptr` | No shared owner. One owner, or a reference. | `M1`, `M2` |
| Inheritance | Not defined | Grammar in section 4 |
| A destructor that wipes a key | `Secret<T>`, overwritten on drop | `M8`, `M38` |
| A crypto library such as Botan or Crypto++ | `Crypto.seal` and `Crypto.open`, fixed algorithms, test builds only | `T52`, `K31` |
| `std::ios::binary` streams | `Storage.read_bytes` and `create_bytes`, whole files, test builds only | `T51` |

## Original and port

The original keeps a level in a class and refuses a value above the limit.

```cpp
class LevelBox {
public:
    explicit LevelBox(int limit) : limit_(limit), value_(0) {}
    int set(int value) {
        if (value < 0 || value > limit_) {
            throw 1;
        }
        value_ = value;
        return value_;
    }
private:
    int limit_;
    int value_;
};
```

```segl
type Level is range 0 .. 5

type Box_Error is enum
   Out_Of_Range
end

fn set_level(value: i32) -> Result<Level, Box_Error>
```

The Segl form does not keep hidden fields. The caller passes the current level and receives the new one. Drop of a record follows `M5`. There is no destructor to write.

## What changed and why

- The class became a range type and a function.
- The exception became `Result` (`T13`).
- The limit became a range check (`T2`).
- There is no `shared_ptr`. The value has one owner (`M1`).
- The folder is `level_box/`, as `T17` requires.

## Common mistakes

- Looking for a base class. Segl has no inheritance.
- Using a trait as if it were a virtual table with stored fields. A trait holds functions.
- Expecting a moved value to stay usable (`M1`).

## What cannot be ported yet

- Inheritance and `shared_ptr`.
- Exceptions as a control path.
- Templates that need features the grammar does not list.
- Hashing, signing, public-key encryption and data in other encrypted formats. See [Secrets](README.md#secrets).
