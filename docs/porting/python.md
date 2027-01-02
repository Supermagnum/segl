# Porting Python to Segl

This guide uses the example in `examples/porting/python/`. `seglc` checks Segl, runs tests in an interpreter and builds `linux-x86_64` programs.

## Concept map

| Python | Segl | Rules |
|---|---|---|
| Dynamic type | Declared type | `T12` |
| Exception | `Result<T, E>` | `T13` |
| `None` | `Option<T>` | `T1` |
| Unlimited `int` | A chosen integer or range type | `T2`, `T4` |
| `list` | Array, slice or `Vec<T>` | `T15`, `len`, `push` |
| `dict` | No map type. Search a `Vec` of records. | `T25` |
| `print` | `Console.write` with the permission `console.write` | `T24`, `T42` |
| `input` | `Console.read_line` with a limit and a timeout | `T42` |
| `open` for text files | `Storage.read`, `Storage.create`, `Storage.replace` in a named area | `T42` |
| `str(n)` | `String.from(n)` | `T40` |
| Interactive mode | Not defined | Version 1 |
| `getpass` | `Console.read_secret` | `T50` |
| Fernet or `hashlib.scrypt` | `Crypto.seal` and `Crypto.key_from_password`, fixed algorithms, test builds only | `T52`, `K31` |
| `secrets.token_bytes` for a salt | `Crypto.random_bytes(16)` | `T52` |
| `open(name, "rb")` | `Storage.read_bytes`, whole files, test builds only | `T51` |

## Original and port

```python
def clamp(n, low, high):
    if n is None:
        raise ValueError("missing")
    if n < low:
        return low
    if n > high:
        return high
    return n

def find(items, key):
    for entry in items:
        if entry["key"] == key:
            return entry["value"]
    return None
```

```segl
fn clamp(n: Option<i32>, low: i32, high: i32) -> Result<i32, Clamp_Error>
   pre low <= high

fn find(items: &Vec<Entry>, key: i32) -> Option<i32>
```

`None` became `Option`. The exception became `Clamp_Error`. The integers are `i32`, not unlimited Python integers.

A Python `dict` has no Segl type (`T25`). `find` walks a `Vec<Entry>` with `get` and `len`. That search is slower than a map.

## What changed and why

- Types are written on the signature (`T12`).
- Absence is `Option` (`T1`).
- Failure is `Result` (`T13`).
- A lookup uses `Vec.get` and `len`. `Vec` has no `a[i]` form.
- There is no interactive prompt. A program can show text only with `Console.write` and its permission (`T24`). `True` becomes `true` in text (`T40`).
- The folder is `clamp/`, as `T17` requires.

## Common mistakes

- Keeping a Python `int` without a range.
- Using a dictionary because messages use CBOR maps (`P14`). That rule is not a source type.
- Forgetting that a search through a `Vec` is slower.
- Writing `items[i]` for a `Vec`. Use `get`.

## What cannot be ported yet

- Map types.
- Unlimited integers.
- An interactive mode.
- Format strings and f-strings. Build the text with `push` (`T40`).
- Reading a file piece by piece (`T42`). Binary files work only in test builds (`T51`).
- Hashing, signing, public-key encryption and data in other encrypted formats. See [Secrets](README.md#secrets).
