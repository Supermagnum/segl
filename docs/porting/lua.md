# Porting Lua to Segl

This guide uses the example in `examples/porting/lua/`. `seglc` checks Segl, runs tests in an interpreter and builds `linux-x86_64` programs.

## Concept map

| Lua | Segl | Rules |
|---|---|---|
| Table used as a list | Array, slice or `Vec<T>` | `T15`, `len`, `push` |
| Table used as a record | Record | Section 4.2 |
| Table used as a map | No map type. Search a `Vec` of records. | `T25` |
| `nil` | `Option<T>` | `T1` |
| `pcall` | `Result<T, E>` | `T13` |
| Index starting at 1 | Index starting at 0 | `G7`, `G14` |
| Dynamic type | Declared type | `T12` |
| Metatable | Not part of version 1 | `T27` |
| Closure | No closure type. A trait can stand for a callback. | `T27` |
| Coroutine | Task, where a task is enough | Section 7 |
| Embedded script | Not part of version 1 | `T27` |
| An encryption module from C | `Crypto.seal` and `Crypto.open`, fixed algorithms, test builds only | `T52`, `K31` |
| `io.open(name, "rb")` | `Storage.read_bytes`, whole files, test builds only | `T51` |

## Original and port

The original appends a number to a table, sums from index 1, and uses `pcall`.

```lua
local function add_score(list, value)
    if list == nil then
        return nil, "missing"
    end
    list[#list + 1] = value
    local sum = 0
    for i = 1, #list do
        sum = sum + list[i]
    end
    return sum
end

local ok, result = pcall(add_score, {1, 2, 3}, 4)
```

```segl
fn add_score(list: Option<&mut Vec<i32>>, value: i32) -> Result<i32, Score_Error> is
   match list is
      when None =>
         return Err(Missing)
      when Some(items) =>
         items.push(value)
         let n := items.len()
         if n == 0 then
            return Err(Empty)
         end
         let mut sum := 0
         for i in 0 .. n - 1 loop
            match items.get(i) is
               when Some(v) =>
                  sum := sum + *v
               when None =>
                  return Err(Empty)
            end
         end
         return Ok(sum)
   end
end
```

Lua index 1 became Segl index 0. The table became a `Vec<i32>`. `nil` became `Option`. `pcall` became `Result`. `push` without free memory is `F-POOL`.

## Dynamic types, metatables, closures, coroutines and embedding

A Lua value can change type at run time. A Segl name has one type (`T12`).

A metatable can change indexing, addition and lookup. Segl has no metatable (`T27`).

A Lua function can close over local values. Segl has no closure type. A trait with one function can stand for a callback.

A coroutine yields and resumes. A Segl task runs as a task (section 7). It is not a Lua coroutine.

Lua is often an embedded scripting language. Version 1 has no script host and no way to load Segl as a script inside another program (`T27`).

## What changed and why

- The table became a `Vec` with declared `i32` values.
- Index 1 became index 0.
- `nil` became `Option` (`T1`).
- `pcall` became `Result` (`T13`).
- The loop uses `len` and `get`. A `Vec` has no `a[i]` form.
- The folder is `score/`, as `T17` requires.

## Common mistakes

- Starting a loop at 1.
- Writing `list[i]` for a `Vec`. Use `get`.
- Treating a table as a map (`T25`).
- Expecting a metatable, a closure, or an embedded interpreter.

## What cannot be ported yet

- Map types and metatables.
- Closures as Lua writes them.
- Coroutines as Lua writes them.
- Lua as an embedded scripting language.
- Any claim that the example is a finished or signed program. `seglc` checks it and runs its tests.
- Hashing, signing, public-key encryption and data in other encrypted formats. See [Secrets](README.md#secrets).
