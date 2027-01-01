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
| Interactive mode | Not defined | Version 1 |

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
- There is no interactive prompt. Version 1 has no printing (`T24`).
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
- Printing of results (`T24`).
