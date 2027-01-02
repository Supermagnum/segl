# Libraries in seglc

This proposal answers the questions that came up when `seglc` learned to build a program with signed libraries. Each answer is the strictest simple option. All of them are provisional. The rules `D10` to `D22` and `J56` to `J63` in `SPECIFICATION.md` hold the same choices.

## Naming public parts

`T18` already says that a public name of `Sensors` is written `Sensors.name`.

- Functions, constants and types: `Sensors.read(1)`, `Sensors.Limit`, `x: Sensors.Level`.
- Variants and functions of a type: `Sensors.Mode.Fast`, `Sensors.Level.try_from(3)`. A variant of another container is never visible without its full name, also in a pattern.
- Record values: `Sensors.Point { x: 1, y: 2 }`. The grammar gains this one form.
- Methods are called on a value as usual.
- Only libraries named in a `use` clause of the container itself can be named. There is no re-export and no short form. A value whose type comes from an indirect library can be passed on, but its methods and content are closed until the container names that library in its own `use`.

## What is private

- Only declarations in the library's specification file can be used from outside (`T16`). A method is public only when it stands in an `impl` of that file.
- Anything else is `E0101`. The message says that the name is private.
- A `private` type (`T11`) must be a record or an enum. Outside its library nobody can build it, read its fields, match it or compare it.
- A public declaration must not mention a type that only the body declares (`E0101`).
- `impl` blocks are only for types of the same container. Traits do not cross the border, because a bound is a single name and `T36` allows only traits of the same container.

## What crosses the border

The library is compiled together with the program (`D3`), so the same checks run everywhere.

- Contracts are checked inside the called function, whoever calls it.
- Range types keep their checks when a value is stored.
- Invariants are checked when a public function returns (`C1`). A public record can still be changed from outside between such calls, as inside one container. A library that wants to prevent that uses a `private` type.
- Generic functions and types can be used from outside. Each copy follows the rules of the container that declared it. Bounds other than `Copy` can only be met by types of the library itself.
- Ownership and borrowing follow the same rules. Both ownership checks also refuse calls and access that cross the border wrongly.
- Protected objects do not cross the border in this version. A library may not declare them.

## Tasks and channels

A library has no tasks and no channels in this version. `loop every` and `Instant.now()` are allowed.

## Name conflicts

- Each container has its own names. Two libraries may declare the same name.
- The name of a used library must not be a built-in name, and must not be used for a declaration, type parameter or variable in the container that uses it (`E0102`).
- One library may be named in one `use` clause only (`E0102`).
- Two different containers with the same name in one build are `E0701`.

## Verifying without a second copy

`seglc` links the library of `tools/segl-container` and calls the same verification code as `segl-test verify`. Only a test build of `seglc`, made with `cargo build --features test-signing`, contains it. The code returns the manifest, the signers and the files taken from the bytes it verified.
