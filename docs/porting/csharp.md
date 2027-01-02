# Porting C# to Segl

This guide uses the example in `examples/porting/csharp/`. `seglc` checks Segl, runs tests in an interpreter and builds `linux-x86_64` programs.

## Concept map

| C# | Segl | Rules |
|---|---|---|
| `null` and `T?` | `Option<T>` | `T1` |
| Exception | `Result<T, E>` | `T13` |
| Interface | Trait | Section 4.2 |
| `using` / `IDisposable` | Drop at the end of the block | `M5` |
| Property | Record field, or a function | Section 4.2 |
| Garbage collection | One owner, then drop | `M1`, `M5` |
| Unchecked integer overflow | Fault, or `checked_add` | `T4` |
| `async` / `await` | Not part of version 1 | `T27` |
| LINQ | Ordinary loops | Section 4.4 |
| Reflection | Not part of version 1 | `T27` |
| `unsafe` | Segl source has no `unsafe` | `M6` |
| `SecureString` | `Secret<String>` | `M35`, `T50` |
| `AesGcm` or `Rfc2898DeriveBytes` | `Crypto.seal` and `Crypto.key_from_password`, fixed algorithms, test builds only | `T52`, `K31` |
| `File.ReadAllBytes` | `Storage.read_bytes`, test builds only | `T51` |

## Original and port

The original keeps a nullable code, throws on a missing or closed ticket, and clears the ticket in `Dispose`.

```csharp
public int Read()
{
    if (!_open)
    {
        throw new ObjectDisposedException("Ticket");
    }
    if (Code == null)
    {
        throw new InvalidOperationException();
    }
    return Code.Value;
}

public void Dispose()
{
    _open = false;
    Code = null;
}
```

```segl
fn read(pass: &Pass) -> Result<i32, Ticket_Error> is
   if not pass.open then
      return Err(Closed)
   end
   match pass.code is
      when None =>
         return Err(Missing)
      when Some(n) =>
         return Ok(n)
   end
end

fn close(pass: &mut Pass) is
   pass.open := false
   pass.code := None
end
```

`int?` became `Option<i32>`. The exceptions became `Result`. `Dispose` became `close`. The owner still drops the record at the end of the block (`M5`). There is no `using` keyword.

## Garbage collection, async, LINQ, properties and reflection

C# uses a garbage collector. Segl does not. Each value has one owner (`M1`).

`async` and `await` have no Segl form. A task is a declared `task`, not a compiler-generated state machine. Shared data still goes through a protected object (`P1`).

LINQ query syntax has no equivalent. Write a loop, a `match`, or a `Vec` walk.

A C# property can run code on get or set. A Segl record field is only a field. Put extra checks in a function or a contract (`C1`).

Reflection can find types and methods at run time. Segl has no reflection.

C# `unsafe` has no Segl form (`M6`).

C# ignores integer overflow by default. Segl overflow is a fault in every build (`T4`, `H2`).

## What changed and why

- `null` became `Option` (`T1`).
- Exceptions became `Result` (`T13`).
- `Dispose` became an ordinary function. Drop still runs (`M5`).
- Overflow is checked (`T4`).
- The folder is `ticket/`, as `T17` requires.

## Common mistakes

- Keeping `null` as a missing value.
- Catching a fault. A fault ends the process (`F2`).
- Expecting `async`, LINQ, properties as methods, or reflection.
- Assuming overflow wraps. It does not, unless the code calls `wrapping_add`.

## What cannot be ported yet

- Garbage collection.
- `async` and `await`.
- LINQ, reflection and C# `unsafe`.
- Any claim that the example is a finished or signed program. `seglc` checks it and runs its tests.
- Hashing, signing, public-key encryption and data in other encrypted formats. See [Secrets](README.md#secrets).
