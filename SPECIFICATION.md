# Segl Language Specification

**Version:** 0.16.0 (draft)
**Date:** 2 January 2027
**Name:** "Segl" (Norwegian for "seal") is a working title.

Segl is a memory-safe programming language that combines Rust's ownership with Ada's range types and contracts. Every program ships in an OpenPGP-signed container, so tampering is detected before the program runs. A container can also be encrypted until a hardware token unlocks it.

> **Repository:** Codeberg (<https://codeberg.org>) is the preferred home for this specification, the code examples and the documentation. See [section 15](#15-repository-and-contributions), including Codeberg's rule on AI-generated code.

> **Draft status:** The parser in `tools/segl-compiler` reads the grammar and the complete examples. That compiler checks and builds only part of the language. `docs/compiler-results.md` lists what is missing. The container tool implements part of sections 9 to 11 with test keys. Loaders, sealing and tasks have no implementation. If the prose and the grammar disagree, report it as a defect.

> **Security status:** Segl is a draft. Don't use it to protect real data or real systems. No independent person has reviewed the code or the design, and the code was written and checked with AI tools. With one maintainer, release signing is blocked. Published tests show correct calculation, not a safe design. Reviewers are welcome: see `docs/review-guide.md`.

## Contents

1. [Scope and terms](#1-scope-and-terms)
2. [Threat model](#2-threat-model)
3. [Lexical structure](#3-lexical-structure)
4. [Grammar](#4-grammar)
5. [Types and expressions](#5-types-and-expressions)
6. [Ownership, contracts and faults](#6-ownership-contracts-and-faults)
7. [Tasks and communication](#7-tasks-and-communication)
8. [Containers and permissions](#8-containers-and-permissions)
9. [Signed container format](#9-signed-container-format)
10. [Loading and trust](#10-loading-and-trust)
11. [Cryptography and post-quantum support](#11-cryptography-and-post-quantum-support)
12. [Sealed containers](#12-sealed-containers)
13. [Bridges, targets and hardening](#13-bridges-targets-and-hardening)
14. [Compiler, GPU acceleration and tools](#14-compiler-gpu-acceleration-and-tools)
15. [Repository and contributions](#15-repository-and-contributions)
16. [Conformance tests](#16-conformance-tests)
17. [Build plan](#17-build-plan)
18. [Open decisions](#18-open-decisions)
19. [References](#19-references)

---

## 1. Scope and terms

Segl targets Xous-class embedded devices, servers and desktops from one source language. The compiler checks Segl itself, lowers it to the Segl intermediate representation SIR, and produces machine code. It does not translate Segl to Rust, and it does not need `rustc` to build a Segl program. The first compiler is written in Rust. A user of a finished compiler does not need Rust.

**MUST**, **SHOULD** and **MAY** mark requirements, recommendations and options. Rules have identifiers such as `T2`, which tests refer to.

| Term | Meaning |
|---|---|
| Container | The unit of source, compilation, signing and distribution |
| Program | A container that runs as its own process |
| Service | A container that runs as its own process and answers messages |
| Library | A container whose source is compiled into another container |
| Bridge | A typed interface to hardware or the operating system |
| Loader | The component that verifies and starts containers |
| Publisher | Whoever signs a container |
| Device owner | Whoever controls the device's root key and trust policy |
| Fault | A failed run-time check, which ends the process |
| Sealed | Encrypted until an enrolled key unlocks it |

---

## 2. Threat model

| Threat | Protection | Section |
|---|---|---|
| Container changed in storage or transit | Signature over a manifest of hashes | 9, 10 |
| Old, vulnerable version reinstalled | Stored version counter | 10 |
| Device stolen while powered off | Encryption unlocked by a hardware token | 12 |
| Recorded data decrypted by a future quantum computer | Hybrid post-quantum algorithms | 11 |
| Memory bugs in application code | Ownership and run-time checks | 6 |
| Faulty or hostile driver or parser | Separate process, listed permissions | 8, 13 |

These are **outside** the threat model:

- A stolen signing key, or a publisher who signs malicious code.
- Physical attacks on a running or unlocked device.
- Flaws in the CPU or boot ROM.
- A replaced loader on a device without secure boot.

---

## 3. Lexical structure

- **X1.** Source files are UTF-8 without a byte order mark. Line endings are LF. CRLF is accepted and treated as LF. A byte order mark, invalid UTF-8, or a lone CR is `E0002`.
- **X2.** Identifiers are ASCII. Names are case-sensitive. A non-ASCII identifier is `E0002`.
- **X3.** Bidirectional control characters are rejected everywhere, including in comments and strings.
- **X4.** Comments start with `--` and run to the end of the line. There are no block comments.
- **X5.** The bidirectional control characters are U+061C, U+200E, U+200F, U+202A to U+202E, and U+2066 to U+2069.

### 3.1 Tokens

```ebnf
letter    = "A" … "Z" | "a" … "z" ;
digit     = "0" … "9" ;
hexdigit  = digit | "A" … "F" | "a" … "f" ;
bindigit  = "0" | "1" ;
character = any Unicode scalar value except '"', "\", CR, LF
            and a bidirectional control character ;
NAME      = letter { letter | digit | "_" } ;      (* and not a keyword *)
INT       = digit { digit | "_" }
          | "0x" hexdigit { hexdigit | "_" }
          | "0b" bindigit { bindigit | "_" } ;
DECIMAL   = digit { digit } "." digit { digit } ;
DURATION  = INT [ " " ] ( "ns" | "us" | "ms" | "s" ) ;
STRING    = '"' { character | escape } '"' ;
escape    = "\n" | "\t" | "\\" | "\"" | "\0" | "\x" hexdigit hexdigit ;
SEMVER    = INT "." INT "." INT ;
MINVER    = INT "." INT ;
```

`SEMVER` and `MINVER` are recognised only after `version` and after the name in a `use` clause.

- **X6.** The lexer uses the longest match. An underscore in `INT` is ignored and MUST NOT be the first or last character of that integer.
- **X7.** `DURATION` is one token. At most one space may stand between the integer and the unit. `100ms` and `100 ms` are the same duration.
- **X8.** Outside a `version` or `use` clause, `1.2` is `DECIMAL`. `1.2.3` is a syntax error.
- **X9.** The keyword `new` may be used as a name only after `.` and only for the built-in functions `Vec.new`, `String.new` and `Secret.new`. A program cannot declare a function called `new`. Any other use as a name is `E0001`, except that the keyword `use` may follow `crypto.` in a `requires` clause (`A13`).

### 3.2 Keywords

```text
all       and       any       at        body      bool      break
bridge    const     container continue  delta     elsif     else
end       enum      every     false     fn        for       if
impl      in        invariant is        layout    let       loop
match     mut       new       not       or        post      pre
priority  private   profile   protected range     record    requires
return    select    self      signed_by stack     task      test
then      trait     true      type      use       version   when
while     within
```

### 3.3 Line endings

A line ending produces the token `NL`, except in these places, where it is ignored:

- Inside `(`…`)`, `[`…`]` and `{`…`}`.
- After a binary operator, `,`, `:=` or `->`.
- On an empty line, or a line that holds only a comment.

---

## 4. Grammar

Notation: `{ x }` is zero or more, `[ x ]` is optional, `|` separates alternatives, and quoted text is literal.

### 4.1 Files and containers

```ebnf
spec_file   = "container" NAME "version" SEMVER NL
              { clause NL } { declaration NL } "end" { NL } ;
body_file   = "container" "body" NAME NL
              { declaration NL } "end" { NL } ;

clause      = "profile" ( "embedded" | "server" )
            | "requires" permission
            | "use" NAME MINVER "signed_by" STRING ;
permission  = NAME { "." NAME } [ "(" named_arg { "," named_arg } ")" ] ;
named_arg   = NAME "=>" expression ;
```

`embedded` and `server` are ordinary names that have a meaning only after `profile`.

A container specification file MUST include `profile`. A missing `profile` is `E0208` (`T22`). The grammar still allows the clause to be absent. A single-file test may omit the specification file (`T22`).

### 4.2 Declarations

```ebnf
declaration = type_decl | const_decl | fn_decl | trait_decl | impl_decl
            | protected_decl | task_decl | channel_decl | bridge_decl | test_decl ;

const_decl  = "const" NAME ":" type ":=" expression ;

type_decl   = "type" NAME [ generics ] "is" type_def ;
type_def    = "private"
            | "new" type [ "range" bounds ]
            | "range" bounds
            | "delta" expression "range" bounds
            | "enum" NL { variant NL } "end"
            | "record" [ "layout" type ] NL { field NL }
              { "invariant" expression NL } "end" ;
bounds      = expression ".." expression ;
variant     = NAME [ "(" NAME ":" type { "," NAME ":" type } ")" ] ;
field       = NAME ":" type [ "at" INT ".." INT ] ;

generics    = "<" NAME [ ":" bound ] { "," NAME [ ":" bound ] } ">" ;
bound       = NAME { "+" NAME } ;

fn_decl     = signature [ [ NL ] "is" NL block "end" ] ;
signature   = "fn" NAME [ generics ] "(" [ params ] ")" [ "->" type ]
              { NL contract } ;
params      = param { "," param } ;
param       = [ "&" [ "mut" ] ] "self" | NAME ":" type ;
contract    = ( "pre" | "post" ) expression ;
post_name   = "result" | "old" "(" expression ")" ;

trait_decl  = "trait" NAME [ generics ] NL { fn_decl NL } "end" ;
impl_decl   = "impl" [ generics ] [ type "for" ] type NL
              { fn_decl NL } "end" ;

protected_decl = "protected" NAME "is" NL
                 { NAME ":" type ":=" expression NL }
                 { fn_decl NL } "end" ;
task_decl   = "task" NAME [ "stack" INT ] [ "priority" INT ] "is" NL
              block "end" ;
channel_decl = "channel" NAME ":" type "capacity" expression ;
bridge_decl = "bridge" NAME NL { "requires" permission NL }
              { signature NL } "end" ;
test_decl   = "test" STRING "is" NL block "end" ;
```

### 4.3 Types

```ebnf
type        = "&" [ "mut" ] type
            | "[" type [ ";" expression ] "]"
            | "(" [ type { "," type } ] ")"
            | "bool"
            | NAME { "." NAME } [ "<" type { "," type } ">" ] ;
```

### 4.4 Statements

```ebnf
block       = { statement NL } ;
statement   = "let" [ "mut" ] pattern [ ":" type ] ":=" expression
            | "return" [ expression ]
            | "break" | "continue"
            | if_stmt | match_stmt | loop_stmt | select_stmt
            | expression [ assign_op expression ] ;
assign_op   = ":=" | "+=" | "-=" | "*=" | "/=" ;

if_stmt     = "if" expression "then" NL block
              { "elsif" expression "then" NL block }
              [ "else" NL block ] "end" ;
match_stmt  = "match" expression "is" NL { arm } "end" ;
arm         = "when" pattern [ "if" expression ] "=>" [ NL ] block ;
loop_stmt   = "loop" [ "every" expression ] NL block "end"
            | "while" expression "loop" NL block "end"
            | "for" pattern "in" range_expr "loop" NL block "end" ;
range_expr  = expression [ ".." expression ] ;
select_stmt = "select" NL
              { "when" [ pattern ":=" ] expression "=>" [ NL ] block }
              "within" expression "=>" [ NL ] block
              "end" ;
```

`for i in a .. b` includes both ends, as in Ada.

- **G15.** In `for i in a .. b`, both bounds have the same type, and `i` has that type. A literal bound takes the type of the other bound. Two literal bounds give `i32`. Bounds of different types are `E0201`.
- **G16.** `for x in v` may walk an array, a slice or a `Vec<T>`. `x` is a shared reference to each element. Any other collection is `E0201`.

### 4.5 Patterns

```ebnf
pattern     = "_" | literal
            | "(" [ pattern { "," pattern } ] ")"
            | NAME { "." NAME } [ "(" pattern { "," pattern } ")" ] ;
```

A single name matches an enum variant if one with that name is in scope. Otherwise it binds a new variable.

### 4.6 Expressions

```ebnf
expression  = and_expr { "or" and_expr } ;
and_expr    = not_expr { "and" not_expr } ;
not_expr    = [ "not" ] comparison ;
comparison  = bit_expr [ ( "==" | "!=" | "<" | "<=" | ">" | ">=" ) bit_expr ] ;
bit_expr    = shift_expr { ( "|" | "^" | "&" ) shift_expr } ;
shift_expr  = sum { ( "<<" | ">>" ) sum } ;
sum         = product { ( "+" | "-" ) product } ;
product     = unary { ( "*" | "/" | "%" ) unary } ;
unary       = ( "-" | "~" | "*" | "&" [ "mut" ] ) unary | postfix ;
postfix     = primary { "." NAME | "." "new" | "." INT | "[" range_expr "]"
                      | "(" [ arg { "," arg } ] ")" | "?" } ;
arg         = [ NAME ":" ] expression ;
primary     = literal | "self" | NAME
            | NAME [ "." NAME ] "{" NAME ":" expression { "," NAME ":" expression } "}"
            | "(" [ expression { "," expression } ] ")"
            | "[" [ expression { "," expression } ] "]" ;
literal     = INT | DECIMAL | DURATION | STRING | "true" | "false" ;
```

- **G1.** Comparisons don't chain. `a < b < c` is a syntax error.
- **G2.** Mixing `|`, `^` and `&` without parentheses is a compile error.
- **G3.** `and` and `or` evaluate the right side only when needed.
- **G4.** All other operands are evaluated from left to right.
- **G5.** Mixing `|`, `^` and `&` without parentheses is `E0206`.
- **G6.** In a `post` expression, `result` is the return value and `old(x)` is the value of `x` on entry. These names are not keywords. A declaration MUST NOT use the name `result` or `old`. Such a declaration is `E0102`.
- **G7.** `a[i]` reads an array or slice. A bad index is `F-BOUNDS` (`M7`).
- **G14.** The index of an array or slice may be any integer type or a range type. The value is checked. A negative value, or a value that is not less than the length, is `F-BOUNDS`. This is not a conversion (`T6`).
- **G8.** `|`, `^`, `&`, `<<`, `>>` and `~` apply to integers of the same type. Overflow of a shift is `F-OVERFLOW`.
- **G9.** `%` is the remainder of integer division. A zero divisor is `F-DIVZERO` (`T10`).
- **G10.** `+=`, `-=`, `*=` and `/=` apply the operator to the current value and the right side, then store the result.
- **G11.** Unary `&` and `&mut` make a reference. Unary `*` reads the referenced value. `*r := value` is allowed when `r` is a `&mut` reference. The new value is calculated first, then the old value is dropped and the new one is stored. With an `&` reference it is `E0302`.
- **G12.** `?` works on a `Result` in a function that returns a `Result` with the same error type, and on an `Option` in a function that returns an `Option`. It converts nothing. Any other use is `E0201`.
- **G13.** `a[i .. j]` is a slice that includes both ends. If `j` is less than `i`, the slice is empty. An index outside the array is `F-BOUNDS`.

---

## 5. Types and expressions

### 5.1 Built-in types

| Type | Meaning |
|---|---|
| `i8` … `i128`, `u8` … `u128`, `usize` | Integers |
| `f32`, `f64` | IEEE 754 floating point |
| `bool`, `str` | Boolean, UTF-8 string slice |
| `Option<T>`, `Result<T, E>` | Absence, expected failure |
| `Vec<T>`, `String` | Growable data, taken from the declared pool in the `embedded` profile |
| `Secret<T>` | Data that is wiped and can't be printed |
| `Duration`, `Instant` | Time |

### 5.2 Rules

- **T1.** There is no null. Absence is `Option<T>`.
- **T2.** A value outside its range MUST NOT be stored in a range type. Constants that don't fit are compile errors. Other values are checked at run time.
- **T3.** Arithmetic on a range type uses its base type, and the result is checked when it is stored. The base type is the smallest of `i32`, `i64` and `i128` that holds the range. For `new T range`, it is `T`.
- **T4.** Overflow in the base type is a fault in every build. `wrapping_add`, `checked_add` and similar functions are available where another behaviour is wanted.
- **T5.** Types declared with `new` don't mix, even when their ranges match.
- **T6.** There are no implicit numeric conversions. `T.from(x)` exists only when no information can be lost. `T.try_from(x)` returns `Result<T, Range_Error>`.
- **T7.** `match` MUST cover every case.
- **T8.** Fixed-point types (`delta`) are stored as integer multiples of the delta, which MUST be a power of two or a power of ten. Results are rounded to nearest, with ties to even.
- **T9.** A `record layout` type gives every field a bit position. Gaps, overlaps and fields that are too wide are compile errors. Unused bits need a named field.
- **T10.** Division by zero is a fault.
- **T11.** A `private` type in a specification MUST be completed in the body. Other containers can't see its content.
- **T12.** `let` types are inferred. Function signatures, constants and fields need written types.
- **T13.** An unused `Result` is a compile error. `let _ := f()` discards it deliberately.
- **T14.** The result of `+`, `-`, `*` or `/` on two values of the same range type has the base type of that range (`T3`). The result is checked when it is stored in the range type.
- **T15.** `[T; N]` is an array of `N` values. `N` is a constant. `[T]` is a slice. It can only be used behind a reference, as `&[T]` or `&mut [T]`. Any other use is `E0201`. `a[i .. j]` (`G13`) gives `&[T]`. `(T, U)` is a tuple. `()` is the unit value. A `STRING` literal has type `str`.
- **T16.** A declaration in a specification file is public. A declaration that appears only in the body is private to that container. The body MUST complete every function, type and constant named in the specification. A missing completion is `E0402`.
- **T17.** A container name MUST match the manifest `name` rule. The folder name and the file stem are that name with ASCII letters changed to lowercase and every other character kept. `Tank_Control` uses `tank_control/`, `tank_control.spec.segl` and `tank_control.segl`.
- **T18.** `use Sensors 1.4 signed_by "..."` makes each public name of `Sensors` visible as `Sensors.` followed by that name.
- **T19.** A missing completion of a `private` type is `E0402` (`T11`). A missing written type on a signature, constant or field is `E0201` (`T12`).
- **T20.** A `delta` that is not a power of two or a power of ten is `E0207` (`T8`).
- **T21.** An integer literal takes the type its context expects, if the value fits. Otherwise it is `E0202`. Without an expected type it is `i32`. The literal takes that type directly. `T6` still holds.
- **T22.** Every container must state its profile. A missing profile is `E0208`. A single-file test may omit the profile and then uses `server`.
- **T23.** A layout field is read as an unsigned integer of the field width. A value that does not fit the field is `F-RANGE`.
- **T24.** A program shows text only through `Console.write`, which needs the permission `console.write` (`T42`). There is no printing trait and no general format language.
- **T25.** Version 1 has no map type. A lookup can search a `Vec` of records. That search is slower than a map.
- **T26.** Arithmetic on two different range types is allowed when their base types are the same. The result has that base type. Types declared with `new` still do not mix (`T5`). Different base types are `E0201`.
- **T27.** Function pointers, closures, `goto`, `volatile`, `async`, SIMD, reflection, metatables, Objective-C blocks and a host for scripts are not part of version 1.
- **T28.** `f32` and `f64` follow IEEE 754 and round to nearest, with ties to even. A `DECIMAL` literal takes the `f32` or `f64` type its context expects, or `f64`. A literal that rounds to infinity is `E0202`. An `INT` literal is never a float. `+`, `-`, `*`, `/` and unary `-` work on two values of the same type. Other mixes, `%`, bit operators, `for` bounds and float literals in patterns are `E0201`. A result too large for the type is infinity. Operations are not fused, so every implementation gives the same bits.
- **T29.** Dividing a float by `0.0` or `-0.0` is `F-DIVZERO` (`T10`).
- **T30.** Every NaN that an operation or conversion produces has the bits `0x7fc00000` for `f32` and `0x7ff8000000000000` for `f64`. This includes unary `-`. When either operand is NaN, `!=` is true and every other comparison is false. `0.0 == -0.0` is true. Fields of records and enums compare the same way.
- **T31.** `T.from(x)` exists between equal float types, from `f32` to `f64`, and from an integer type to a float when every value of that integer type lies within 2^24 for `f32` or 2^53 for `f64`. `T.try_from(x)` exists between any float and integer type and between floats. It returns `Ok` only when the result equals `x` exactly. A float with a fraction, NaN, infinity or a value outside the target gives `Err(Range_Error)` when the target is an integer. Between floats, NaN converts to NaN.
- **T32.** `i128` and `u128` follow the rules for the other integers, including overflow, shifts, `wrapping_add`, `checked_add`, conversions and indexes. A range type that does not fit `i64` uses `i128` (`T3`). A range bound outside `i128` is `E0202`.
- **T33.** A `Duration` is a whole number of nanoseconds from 0 to 2^64 - 1. A literal above that is `E0202`. Two durations can be added and subtracted, also with `+=` and `-=`. A result outside that span is `F-OVERFLOW`. All comparison operators work. Any other operator, mixing with integers, conversion to or from integers, `for` bounds and use as an index are `E0201`.
- **T34.** A function may have type parameters. A call does not write type arguments. The compiler infers them first from the expected result type, then from the arguments. Arguments whose type depends on the context, such as literals, `None`, `Ok`, `Err`, `Vec.new` and other generic calls or constructors, are used after the others, and number literals last. Each type parameter takes the first type found for it. An argument that does not fit that type, and a type parameter that cannot be inferred, are `E0201`. Arguments still run from left to right. A type parameter that repeats another one, a built-in name or the name of a declared type is `E0102`. `main` cannot be generic (`E0903`). The specification file and the body must have the same type parameters and bounds (`E0402`).
- **T35.** A record or enum may have type parameters. A written type gives exactly that many type arguments (`E0201`). A constructor infers them as in `T34`. A copy of a generic type is not `Copy`. A type argument cannot be a reference, a `str`, or a value that holds one (`E0201`).
- **T36.** A bound is `Copy` or a trait of this container. An unknown trait is `E0101`. A type argument that does not meet a bound is `E0201`. Each generic declaration is checked once on its own, even when nothing uses it. There a type parameter is an unknown type that can be moved, borrowed and passed on. It can be copied only with the `Copy` bound, and it has only the methods of its bounds. Arithmetic and comparison on it are `E0201`. Two bounds with the same method name are `E0102`.
- **T37.** Each distinct list of type arguments gives one separate copy of the function or type. Contracts and invariants are checked in every copy. A copy that contains itself is `E0201`. `seglc` refuses a program that needs more than 1000 copies, copies nested more than 32 deep, or a copied type with more than 10000 parts (`E1005`).
- **T38.** `impl<T> W<T>` and `impl<T> Trait for W<T>` give methods to a generic record or enum. The arguments of the type in the `impl` header must be the type parameters of the `impl`, each once and in the same order (`E0201`). Each must repeat the bounds that the type declares (`E0201`) and may add more. A method exists for a copy only when the copy meets those bounds. Calling it otherwise is `E0201`. A copy meets a trait bound when such an `impl` of that trait applies to it. `W.f(...)` infers the type arguments as in `T34`. Two methods with one name for the same type, two `impl` blocks of one trait for the same type, and a method named like a variant are `E0102`, whatever the bounds. `T36` and the limits of `T37` apply to these methods.
- **T39.** An `Instant` is a point on a monotonic clock, in nanoseconds from a start that is fixed for the whole run. `Instant.now()` reads the clock. `Instant + Duration` gives an `Instant`, also with `+=`. `Instant - Instant` gives a `Duration`. A result outside 0 to 2^64 - 1 nanoseconds is `F-OVERFLOW`. All comparison operators work. Any other operator, conversion, `for` bound, index and constant of this type is `E0201`. Reading the clock in a contract, directly or through other functions, is `E0401` (`C3`).
- **T40.** `String.from(x)` makes a new `String` from an integer, a range type, a `new` type, a `bool` or a `str`. `s.push(x)` adds the same text to the end of `s`. Integers are written in decimal with a leading `-` when negative. A `bool` is `true` or `false`. Any other type is `E0201`.
- **T41.** `t.byte(i)` on a `str` or `String` gives `Some` of the byte at index `i`, or `None` when `i` is negative or not less than the length.
- **T42.** `Console` and `Storage` are built-in modules (section 5.5). They are neither values nor types (`E0201`). Each call returns `Result<T, Io_Error>` and takes a `timeout`. Files hold text, or bytes with the calls of `T51`. `limit` is the largest number of bytes accepted.
- **T43.** The `area` argument of a `Storage` call is a text literal (`E0201`). A call whose permission, with that area, is not listed by the container is `E0601` (`A3`). The broker checks the same permission at run time and answers `Denied`.
- **T44.** `Io_Error` is `Copy` and has the variants `Denied`, `Timeout`, `Too_Large`, `Invalid_Text`, `Invalid_Name`, `Not_Found`, `Exists`, `Not_A_File`, `No_Space`, `Limit`, `End_Of_Input`, `Unavailable` and `Failed`, with the meanings of `J43` to `J52`. `P32` applies to its variant names. Without an expected type, a name shared with `Channel_Error` means the variant of `Channel_Error`, so programs written before `Io_Error` keep their meaning.
- **T45.** A `limit` above 65,536 for `Console.read_line` or 1,048,576 for `Storage.read`, and text above 65,536 bytes for `Console.write` or 1,048,576 bytes for a file, give `Too_Large`. A file name longer than 1024 bytes gives `Invalid_Name`. These are checked before the request is sent.
- **T46.** Calls from several tasks are served one at a time. The timeout covers the wait for a turn. After that `J52` applies. Without a broker, or after the broker stopped, every call that passes `T45` gives `Unavailable`.
- **T47.** A call of `Console` or `Storage` counts as a call that waits. `P25` applies: `E0503` in a protected object and `E0401` in a contract.
- **T48.** `test` blocks, and every run in the interpreter, use an imitation in memory in place of the broker. Each run starts with empty areas, no input and no output. `Console.write` keeps the cleaned text (`J50`). `Console.read_line` reads the input given so far and gives `End_Of_Input` when none is left. Areas have no folders, so a name with `/` that passes `J47` gives `Not_Found`. The imitation holds at most 256 files and 16 MiB of files, input and output each, and gives `Limit` beyond that. It never waits. The interpreter and native code behave the same.
- **T49.** Three calls exist only for tests: `Console.test_input(text)` adds input, `Console.test_output()` returns and clears the kept output, and `Storage.test_file(area, name, text)` puts a file into an area. They need no permission. A call outside a `test` block is `E0201`.
- **T50.** `Console.read_secret(limit, timeout)` reads one line as `Console.read_line` does and returns it as `Secret<String>` (`R8`). It needs `console.read`. `T45` to `T48` apply as for `Console.read_line`. `J55` describes the broker.
- **T51.** `Storage.read_bytes`, `Storage.create_bytes` and `Storage.replace_bytes` work like `read`, `create` and `replace`, with the same permissions, rules and limits (`T42` to `T48`). Content is `Vec<u8>` when read and `&Vec<u8>` when written. The content need not be UTF-8, so `Invalid_Text` does not occur. These calls exist in test builds of `seglc` only.
- **T52.** `Crypto`, `Seal_Key`, `Password_Key` and `Crypto_Error` are built-in names in test builds of `seglc` only. A release build does not know them. `Crypto` is a module (`E0201` as a value or type). Every call needs `crypto.use` (`E0601`), returns `Result<T, Crypto_Error>` and counts as a call that waits (`T47`). Calls take no timeout. `J77` bounds each one.
- **T53.** `Seal_Key` and `Password_Key` are two different types. Only `Crypto` calls make them. They follow `M16`, `M21`, `M35`, `M38`, `M39`, `M40` and `F5` as a `Secret<T>` does, and may be held in the same places. They cannot be compared (`E0201`), and `Secret<Seal_Key>` is `E0201`. In the table of section 5.5 `K` is `&Seal_Key` or `&Password_Key`. Any other type is `E0201`.
- **T54.** `Crypto.seal` takes `str` or `&Vec<u8>`. Sealed text opens only with `open`, bytes only with `open_bytes`, a `Secret<String>` only with `open_secret` and a `Seal_Key` only with `open_key`. A `Password_Key` cannot be sealed. `Crypto.salt_of` returns the salt stored in data sealed with a `Password_Key`, without checking the data. `salt_of` and every `open` call give `Refused` for data above 1,048,576 bytes.
- **T55.** `Crypto_Error` is `Copy` with the variants `Refused`, `Invalid_Input`, `Too_Large`, `Limit`, `Unavailable` and `Failed`. `Refused` is written alone only where `Crypto_Error` is expected, and otherwise as `Crypto_Error.Refused`. The other names follow `T44`. `Refused` is the single answer to every fault in sealed data: wrong key or password, changed, cut or added bytes, wrong context, another kind of key or content, and parameters that `K34` does not accept. `Invalid_Input` is an empty context or password, a salt that is not 16 bytes, or a count of 0. `Too_Large` is a context above 256 bytes, a password or count above 1024, or content above 1,048,456 bytes. `Limit` follows `J77`. `Unavailable` means that there is no broker, that it stopped or that it took too long. `Failed` means that the operating system gave no random bytes or that the library failed.
- **T56.** `test` blocks and the interpreter use a stand-in for `Crypto` that encrypts nothing. Its output starts with the text `FAKE-NOT-ENCRYPTED` and holds the content unchanged. Its keys and random bytes come from a counter that starts at 1 in each run, or, for a password, from the order in which passwords were first seen. It keeps the checks of `T54` and `T55` and the limits of `J77`, and it refuses every change to its output. It remembers at most 256 outputs and 16 MiB and gives `Limit` beyond that. The interpreter and native code behave the same. The runtime of a built program does not contain the stand-in, and the broker refuses its output.

### 5.3 Small library example

The library in `examples/step_counter/` is a complete container. It shows a range type (`T2`), an enum, a `Result` (`T13`), a contract that is the same in the specification and the body (`C5`), a `match` that covers every case (`T7`), and three test blocks. Integer literals take the expected range type when they fit (`T21`). `Ok`, `assert` and `is_ok` are defined in section 5.5.

```segl
-- step_counter.spec.segl
container Step_Counter version 1.0.0
   profile server

   type Level is range 0 .. 5

   type Step_Error is enum
      At_Limit
   end

   fn accept(n: Level, limit: Level) -> Result<Level, Step_Error>
      pre  n != limit
      post result.is_ok()

   fn name_error(e: Step_Error) -> bool
end
```

```segl
-- step_counter.segl
container body Step_Counter

   fn accept(n: Level, limit: Level) -> Result<Level, Step_Error>
      pre  n != limit
      post result.is_ok()
   is
      return Ok(n)
   end

   fn name_error(e: Step_Error) -> bool is
      match e is
         when At_Limit =>
            return true
      end
   end

   test "accept returns a result" is
      let r := accept(1, 5)
      assert(r.is_ok())
   end

   test "match covers the error variant" is
      assert(name_error(At_Limit))
   end

   test "accept keeps a level below the limit" is
      let r := accept(0, 5)
      assert(r.is_ok())
   end
end
```

### 5.4 Tank control example

```segl
-- tank_control.spec.segl
container Tank_Control version 1.2.0
   profile embedded
   requires gpio.write(bank => 2)

   type Percent is range 0 .. 100

   type Valve_Error is enum
      Not_Ready
      Stuck(at_position: Percent)
   end

   type Valve is private

   fn new_valve() -> Valve
   fn is_ready(v: &Valve) -> bool
   fn position(v: &Valve) -> Percent

   fn set_valve(v: &mut Valve, p: Percent) -> Result<(), Valve_Error>
      pre  is_ready(v)
      post result.is_err() or position(v) == p
end
```

```segl
-- tank_control.segl
container body Tank_Control

   type Valve is record
      ready: bool
      current: Percent
   end

   fn new_valve() -> Valve is
      return Valve { ready: true, current: 0 }
   end

   fn is_ready(v: &Valve) -> bool is
      return v.ready
   end

   fn position(v: &Valve) -> Percent is
      return v.current
   end

   fn set_valve(v: &mut Valve, p: Percent) -> Result<(), Valve_Error>
      pre  is_ready(v)
      post result.is_err() or position(v) == p
   is
      v.current := p
      return Ok(())
   end

   test "valve moves to the requested position" is
      let mut v := new_valve()
      let r := set_valve(&mut v, 40)
      assert(r.is_ok())
      assert(position(&v) == 40)
   end
end
```

The tank control example shows types, contracts and a test. A program or service body also needs `main` ([section 8.4](#84-program-start-and-end)). A library has no `main`.

### 5.5 Built-in names

These names are visible in every container. A program MUST NOT declare the same name. A clash is `E0102`.

`Copy` is a trait with no methods. Decision rules for `Copy` are `M12` to `M16`.

#### Types and constructors

| Name | Signature or form | Behaviour | Errors or faults | Rule |
|---|---|---|---|---|
| `Option<T>` | `Some(T)` or `None` | Absence of a value | None | `T1` |
| `Result<T, E>` | `Ok(T)` or `Err(E)` | Success or expected failure | Unused `Result` is `E0204` | `T13` |
| `Range_Error` | Type with no fields | Error of `try_from` | None | `T6` |
| `Secret<T>` | `Secret.new(x)` | Takes ownership of `x` and wipes on drop | `Secret.new` of a named `Copy` variable is `E0304`. No function returns the content | `M8`, `M20` |
| `Channel_Error` | `Timeout` | Error of `send` and `receive` | None | `P5` |
| `Io_Error` | `Denied`, `Timeout`, `Too_Large` and ten more | Error of `Console` and `Storage` | None | `T44` |
| `Crypto_Error` | `Refused`, `Invalid_Input`, `Too_Large`, `Limit`, `Unavailable`, `Failed` | Error of `Crypto` in test builds | None | `T55` |
| `Seal_Key`, `Password_Key` | Made only by `Crypto` | Keys in test builds | None | `T53` |

`Some`, `None`, `Ok` and `Err` are constructors. `Some(x)` has type `Option<T>` when `x` has type `T`. `Ok(x)` and `Err(e)` need the other type argument from context. A missing context is `E0201`. There is no default error type.

#### Functions and methods

| Name | Signature | Behaviour | Errors or faults | Rule |
|---|---|---|---|---|
| `assert` | `fn assert(c: bool)` | Does nothing when `c` is true | `F-ASSERT` when `c` is false | `F1` |
| `from` | `T.from(x: U) -> T` | Converts when no information can be lost | Missing conversion is `E0201` | `T6` |
| `try_from` | `T.try_from(x: U) -> Result<T, Range_Error>` | Converts or returns `Err` | `Err(Range_Error)` when the value does not fit | `T6` |
| `wrapping_add` | `fn wrapping_add(a: T, b: T) -> T` | Integer add that wraps | None | `T4` |
| `checked_add` | `fn checked_add(a: T, b: T) -> Option<T>` | Integer add | `None` on overflow | `T4` |
| `is_ok` | `fn is_ok(&self) -> bool` on `Result<T, E>` | True for `Ok` | None | examples |
| `is_err` | `fn is_err(&self) -> bool` on `Result<T, E>` | True for `Err` | None | examples |
| `send` | `<Name>.send(value: T, timeout: Duration) -> Result<(), Channel_Error>` on a declared channel | Moves one value into the channel or waits up to `timeout`. After a timeout the value is dropped | `Timeout` | `P5`, `P20` |
| `receive` | `<Name>.receive(timeout: Duration) -> Result<T, Channel_Error>` on a declared channel | Receives one value or waits up to `timeout` | `Timeout` | `P5`, `P20` |
| `Secret.new` | `fn new(x: T) -> Secret<T>` | Takes ownership of `x` | Named `Copy` variable is `E0304` | `M20` |
| `old` | `old(x)` in `post` only | Value of `x` on entry | `x` MUST be `Copy`. Otherwise `E0403` | `C4` |
| `result` | Name in `post` only | Return value | Use outside `post` is `E0101` | `C4` |
| `len` | `fn len(&self) -> usize` on `[T; N]`, `[T]`, `Vec<T>`, `str` and `String` | Number of elements. For `str` and `String`, the number of bytes | None | `T15` |
| `Vec.new` | `fn new() -> Vec<T>` | Empty vector | None | `M11` |
| `push` | `fn push(&mut self, value: T)` on `Vec<T>` | Adds one value at the end | `F-POOL` if there is no free memory | `M11` |
| `pop` | `fn pop(&mut self) -> Option<T>` on `Vec<T>` | Removes and returns the last value | `None` if the vector is empty | `T1` |
| `get` | `fn get(&self, index: I) -> Option<&T>` on `Vec<T>` | Borrows the element at `index` | `None` if the index is negative or not less than the length | `M4`, `G14` |
| `clear` | `fn clear(&mut self)` on `Vec<T>` and `String` | Removes every element or byte | None | `M1` |
| `String.new` | `fn new() -> String` | Empty string | None | `M11` |
| `push_str` | `fn push_str(&mut self, s: str)` on `String` | Adds the bytes of `s` | `F-POOL` if there is no free memory | `M11` |
| `as_str` | `fn as_str(&self) -> str` on `String` | Borrows the string as `str` | None | `M4` |
| `Instant.now` | `fn now() -> Instant` | Reads the monotonic clock | `E0401` in a contract | `T39` |
| `String.from` | `fn from(x: X) -> String` | New string with the text of `x` | `F-POOL` if there is no free memory | `T40` |
| `push` | `fn push(&mut self, x: X)` on `String` | Adds the text of `x` | `F-POOL` if there is no free memory | `T40` |
| `byte` | `fn byte(&self, index: I) -> Option<u8>` on `str` and `String` | One byte | `None` outside the text | `T41` |
| `Console.write` | `fn write(text: str, timeout: Duration) -> Result<(), Io_Error>` | Shows text. Needs `console.write` | `Io_Error` | `T42`, `J50` |
| `Console.read_line` | `fn read_line(limit: usize, timeout: Duration) -> Result<String, Io_Error>` | Reads one line. Needs `console.read` | `Io_Error` | `T42`, `J51` |
| `Console.read_secret` | `fn read_secret(limit: usize, timeout: Duration) -> Result<Secret<String>, Io_Error>` | Reads one line without showing it. Needs `console.read` | `Io_Error` | `T50`, `J55` |
| `Storage.read` | `fn read(area: str, name: str, limit: usize, timeout: Duration) -> Result<String, Io_Error>` | Reads a whole file. Needs `storage.read` | `Io_Error` | `T42`, `J48` |
| `Storage.create` | `fn create(area: str, name: str, text: str, timeout: Duration) -> Result<(), Io_Error>` | Writes a new file. Needs `storage.write` | `Exists` when the name is taken | `T42`, `J49` |
| `Storage.replace` | `fn replace(area: str, name: str, text: str, timeout: Duration) -> Result<(), Io_Error>` | Replaces a file in one step or creates it. Needs `storage.write` | `Io_Error` | `T42`, `J49` |
| `Console.test_input` | `fn test_input(text: str) -> Result<(), Io_Error>` | Adds input for a test | `E0201` outside a test | `T49` |
| `Console.test_output` | `fn test_output() -> Result<String, Io_Error>` | Returns and clears the output of a test | `E0201` outside a test | `T49` |
| `Storage.test_file` | `fn test_file(area: str, name: str, text: str) -> Result<(), Io_Error>` | Puts a file in place for a test | `E0201` outside a test | `T49` |
| `Storage.read_bytes` | `fn read_bytes(area: str, name: str, limit: usize, timeout: Duration) -> Result<Vec<u8>, Io_Error>` | Reads a whole file as bytes. Needs `storage.read` | `Io_Error` | `T51` |
| `Storage.create_bytes` | `fn create_bytes(area: str, name: str, data: &Vec<u8>, timeout: Duration) -> Result<(), Io_Error>` | Writes a new file. Needs `storage.write` | `Io_Error` | `T51` |
| `Storage.replace_bytes` | `fn replace_bytes(area: str, name: str, data: &Vec<u8>, timeout: Duration) -> Result<(), Io_Error>` | Replaces a file or creates it. Needs `storage.write` | `Io_Error` | `T51` |
| `Crypto.new_key` | `fn new_key() -> Result<Seal_Key, Crypto_Error>` | Makes a random key. Needs `crypto.use` | `Crypto_Error` | `T52` to `T55` |
| `Crypto.key_from_password` | `fn key_from_password(password: &Secret<String>, salt: &Vec<u8>) -> Result<Password_Key, Crypto_Error>` | Derives a key with Argon2id. Needs `crypto.use` | `Crypto_Error` | `T52` to `T55` |
| `Crypto.random_bytes` | `fn random_bytes(count: usize) -> Result<Vec<u8>, Crypto_Error>` | Random bytes that are not secret. Needs `crypto.use` | `Crypto_Error` | `T52` to `T55` |
| `Crypto.salt_of` | `fn salt_of(data: &Vec<u8>) -> Result<Vec<u8>, Crypto_Error>` | The salt stored in sealed data. Needs `crypto.use` | `Crypto_Error` | `T52` to `T55` |
| `Crypto.seal` | `fn seal(key: K, content: str or &Vec<u8>, context: str) -> Result<Vec<u8>, Crypto_Error>` | Encrypts text or bytes. Needs `crypto.use` | `Crypto_Error` | `T52` to `T55` |
| `Crypto.open` | `fn open(key: K, data: &Vec<u8>, context: str) -> Result<String, Crypto_Error>` | Decrypts text. Needs `crypto.use` | `Crypto_Error` | `T52` to `T55` |
| `Crypto.open_bytes` | `fn open_bytes(key: K, data: &Vec<u8>, context: str) -> Result<Vec<u8>, Crypto_Error>` | Decrypts bytes. Needs `crypto.use` | `Crypto_Error` | `T52` to `T55` |
| `Crypto.seal_secret` | `fn seal_secret(key: K, secret: &Secret<String>, context: str) -> Result<Vec<u8>, Crypto_Error>` | Encrypts a secret. Needs `crypto.use` | `Crypto_Error` | `T52` to `T55` |
| `Crypto.open_secret` | `fn open_secret(key: K, data: &Vec<u8>, context: str) -> Result<Secret<String>, Crypto_Error>` | Decrypts a secret. Needs `crypto.use` | `Crypto_Error` | `T52` to `T55` |
| `Crypto.seal_key` | `fn seal_key(key: K, inner: &Seal_Key, context: str) -> Result<Vec<u8>, Crypto_Error>` | Encrypts a key. Needs `crypto.use` | `Crypto_Error` | `T52` to `T55` |
| `Crypto.open_key` | `fn open_key(key: K, data: &Vec<u8>, context: str) -> Result<Seal_Key, Crypto_Error>` | Decrypts a key. Needs `crypto.use` | `Crypto_Error` | `T52` to `T55` |

`I` in `get` is any integer type or a range type, as in `G14`. `get` and `as_str` return a reference derived from `self` (`M4`). A returned reference that would outlive the vector or string is `E0303`.

`T` in `wrapping_add` and `checked_add` is an integer type. The same two names exist for subtraction, multiplication and division, because `T4` allows similar functions. `wrapping_div` and `checked_div` treat a zero divisor as `F-DIVZERO`.

The only `Channel_Error` variant is `Timeout`.

`Usb_Error` appears in the USB bridge example. Its variants wait for the owner. See `docs/proposals/bridges.md`.

---

## 6. Ownership, contracts and faults

### 6.1 Ownership

- **M1.** Every value has one owner. Assigning or passing a value moves it, unless its type implements `Copy`.
- **M2.** At any point a value has either one `&mut` reference or any number of `&` references.
- **M3.** A reference MUST NOT outlive the value it points to.
- **M4.** Lifetimes are inferred. A function that returns a reference derives it from `self`, or from its only reference parameter. Other cases are compile errors in version 1. `str` parameters and reference parameters are counted together. If there is no `self` and more than one of them, returning a borrowed `str` or reference is an error.
- **M5.** Values are dropped in reverse order of declaration at the end of their block.
- **M6.** Segl source has no `unsafe`.
- **M7.** Array and slice access is always checked.
- **M8.** `Secret<T>` is wiped when dropped, doesn't implement `Copy` or any printing trait, and compares in constant time.

In the `embedded` profile:

- **M9.** Recursion, direct or indirect, is a compile error.
- **M10.** Every task declares its stack size. The compiler rejects a task whose worst-case stack use is larger, or can't be determined.
- **M11.** Heap memory comes from a pool whose size is fixed in the build configuration.
- **M12.** These types are `Copy`: integers, `f32`, `f64`, `bool`, `Duration`, `Instant`, fixed-point types, `str`, `()`, and `&T`, which includes `&[T]`.
- **M13.** A range type is `Copy` when its base type is `Copy`. A `new` type is `Copy` when its base type is `Copy`.
- **M14.** A record or enum is `Copy` only when the source contains `impl Copy for Name` with no functions, and every field is `Copy`. A missing `Copy` field in that impl is `E0201`.
- **M15.** A record or enum may be compared with `==` or `!=` when every field can be compared with `==`. Integers, floats, `bool`, range types, `new` types, `Duration`, `Instant`, `str` and `String` may be compared with the operators in the grammar. `str` and `String` comparison compares bytes.
- **M16.** `Secret<T>` is never `Copy`. Rule `M8` still applies.
- **M17.** A lifetime case other than the two cases in `M4` is `E0303`.
- **M18.** A moved value is not dropped again. Drop runs only for a value that still owns its data (`M5`).
- **M19.** A task `stack` value is a size in bytes.
- **M20.** `Secret.new(x)` takes ownership of `x`. If `x` is a named variable of a `Copy` type, the call is `E0304`, because a copy would remain. Version 1 has no function that returns the content. Only bridges that accept `&Secret<T>` and the built-in `Crypto` functions can use it. The `Crypto` functions are defined in test builds only.
- **M21.** `Secret<T>`, and any value that holds one, can never be shown on the console, written to storage or turned into text. Passing one to `Console`, `Storage`, `String.from` or `push` on a `String` is `E0305`.
- **M22.** A method that takes `&self` may be called through a `&mut` reference. During that call the value counts as borrowed by a shared reference (`M2`).
- **M23.** Ownership is checked on SIR, along every possible path through a function.
- **M24.** A reference is in use from the instruction that creates it to its last possible use on SIR. It is not always in use until the end of its block. A reference that is never used is in use only where it is created.
- **M25.** While a `&mut` reference is in use, its value MUST NOT be read, changed, moved or borrowed again in any other way. Such a use is `E0302`.
- **M26.** While an `&` reference is in use, its value MUST NOT be changed, moved or dropped. Such a use is `E0302`.
- **M27.** A value that is moved on any path counts as moved where the paths meet. Using it there is `E0301`.
- **M28.** Moving a single field out of a record is not allowed in version 1. Such a move is `E0301`. Borrowing two different fields of the same record at the same time is allowed.
- **M29.** Borrowing any element of an array, a slice or a `Vec` counts as borrowing all of it.
- **M30.** A declared record or enum, a tuple, an array and a `Vec` MUST NOT contain a reference in version 1. This includes `str` (`M33`). Use `String` there. `Option` and `Result` may hold a reference. Such a forbidden type is `E0201`.
- **M31.** A returned reference follows `M4`. Any other returned reference is `E0303`.
- **M32.** If the compiler cannot prove that a use is safe under `M1` to `M31`, it refuses the program. It MUST NOT accept a program whose safety it cannot prove.
- **M33.** A `str` counts as a shared reference in every ownership rule. A string literal is valid for the whole program, so a function may always return one.
- **M34.** A method that takes `self` by value receives the value as an ordinary parameter. The call moves it, or copies it when its type is `Copy` (`M1`), before the other arguments are evaluated (`G4`). Inside the method `self` cannot be changed. A contract cannot make such a call on a value that is not `Copy` (`E0301`). A method like this has no borrowed `self`, so it cannot return a borrowed `str` or reference (`E0303`, `M4`, `M17`). It may return a string literal (`M33`).
- **M35.** `T` in `Secret<T>` is an integer type, a range type, a `new` type, `bool`, `String`, or an array or `Vec` of an integer type, a range type, a `new` type or `bool`. Any other `T`, also a type parameter, is `E0201`. A `Secret<T>` may be held in a record, enum, tuple, array, `Vec`, `Option`, `Result` or channel, and may be a type argument. It has no fields and no methods (`E0101`, or `E0201` for `.0` and indexing), and no `impl` (`E0201`).
- **M36.** `Secret.new(x)` takes the type of `x` from the expected `Secret<T>` when there is one. When `x` is of a `Copy` type and reads a variable, a field, an element or a value behind a reference anywhere outside a nested call, the call is `E0304`. This extends `M20` to parts of a variable and to expressions such as `x + 1`. A constant and the result of a call are allowed.
- **M37.** Two values of the same `Secret<T>` type may be compared with `==` and `!=`. The comparison looks at every byte and does not stop at the first difference. When the lengths differ the answer is unequal and no content is compared. The time taken therefore shows whether the lengths are equal and, when they are, how long the content is. Other comparisons are `E0201`. A record or enum that holds a `Secret<T>` cannot be compared (`E0201`), because its comparison may stop early.
- **M38.** The memory of a `Secret<T>` is overwritten with zeros when the value is dropped or replaced. After a move the old place is overwritten. This includes the places used to pass arguments and to return results. When a `Vec` that holds secrets grows, its old buffer is overwritten before it is freed. The content of a `Secret<T>` itself never grows (`M20`). In a program that uses `Secret<T>`, a `String` or `Vec` that grows also overwrites its old buffer. A compiler must make sure that optimisation does not remove the overwriting. `seglc` does this with a call into the runtime, which is compiled separately and overwrites memory with an assembly instruction that neither compiler may remove.
- **M39.** `E0305` applies to every argument of a call of `Console` or `Storage`, and to `push_str`, also when the value is a reference to a secret or holds one.
- **M40.** Compiler errors name the type of a secret and never its value. `emit-sir` and the program itself hold the literals written in the source.
- **M41.** Overwriting has limits. Copies can remain in processor registers, in spill slots and other stack memory that the compiler or the runtime used, in plain variables from which the secret was made, in the kernel, in swap space and in memory after a sudden power loss. The interpreter overwrites its own copies as far as safe Rust allows and gives no promise about timing. A program that branches on the result of a comparison can reveal that result.

### 6.2 Contracts

- **C1.** `pre` is checked on entry, `post` on return, and a record's `invariant` when a public function that can change it returns.
- **C2.** Contracts are checked in every build. The compiler MAY remove a check only when it has proved that it always holds.
- **C3.** Contract expressions MUST NOT have side effects. They may call only functions that have no `&mut` parameters, use no bridges and don't touch protected objects.
- **C4.** In `post`, `result` is the return value and `old(x)` is the value of `x` on entry. `x` MUST implement `Copy`.
- **C5.** A contract in the body MUST match the one in the specification.
- **C6.** Making `pre` stricter or `post` weaker requires a new major version. `seglc check --previous <specification file>` compares each function with the function of the same name in the previous file. Without a higher major version, a `pre` may only be removed and a `post` may only be added. Any added or changed `pre`, and any removed or changed `post`, is `E0404`. Contracts are compared as syntax trees, ignoring positions, comments and spacing. The compiler does not try to prove that a changed expression is equal or weaker. A function that is not in the previous file is not checked. Without `--previous`, `seglc check` says that `C6` was not checked.
- **C7.** `old(x)` where `x` is not `Copy` is `E0403`.

### 6.3 Faults

- **F1.** A failed range, bounds, overflow, contract or `assert` check is a fault.
- **F2.** A fault ends the whole process and can't be caught inside it. Destructors for `Secret<T>` run where possible, and the operating system reclaims the rest.
- **F3.** The report holds the fault code, container name, version and source position. It MUST NOT contain variable values.
- **F4.** The supervisor applies the policy `restart`, `stop` or `reboot`. The default is to restart up to three times within 60 seconds, then stop.
- **F5.** For `F2`, the runtime of a program that uses `Secret<T>` overwrites all heap memory and the used part of every stack before the process ends after a fault, and also when `main` returns while tasks still run. Secrets in protected objects and channels are overwritten in the same cases. When another task still runs during this, it can write again or end the process early.

| Fault code | Cause |
|---|---|
| `F-RANGE` | Value outside its range type |
| `F-OVERFLOW` | Arithmetic overflow |
| `F-DIVZERO` | Division by zero |
| `F-BOUNDS` | Index outside an array or slice |
| `F-PRE`, `F-POST`, `F-INVARIANT` | Broken contract |
| `F-ASSERT` | Failed `assert` |
| `F-POOL` | Memory pool exhausted |

---

## 7. Tasks and communication

This is a fragment. It is not a complete container file. Step 6 wraps a fragment as `container body Fragment` ... `end` before the parse check.

```segl
protected Tank_State is
   level: Percent := 0

   fn read(&self) -> Percent is
      return self.level
   end

   fn update(&mut self, p: Percent) is
      self.level := p
   end
end

task Monitor stack 4096 priority 5 is
   loop every 100 ms
      Tank_State.update(Sensors.read_level())
   end
end
```

- **P1.** Tasks share data only through protected objects, channels or immutable values.
- **P2.** `&self` functions on a protected object may run at the same time. A `&mut self` function runs alone.
- **P3.** Code in a protected object MUST NOT block, wait, use a channel or call another protected object.
- **P4.** `channel <Name>: <type> capacity <n>` at container level declares a channel with room for `n` messages. `channel` and `capacity` are ordinary names that have a meaning only in this declaration. `n` is a constant. A non-constant is `E0201`.
- **P5.** `send` and `receive` take a timeout and return `Result`. `select` always has a `within` branch.
- **P6.** In the `embedded` profile, tasks are declared at container level and are all created at startup.
- **P7.** Priorities run from 1 (lowest) to 31. On Xous, and on Linux without real-time rights, they are hints.
- **P8.** `loop every d` starts each pass `d` after the previous planned start. If a pass overruns, missed starts are skipped and counted. The count is kept by the runtime. A program cannot read it in this draft.
- **P9.** In the `server` profile, tasks declared at container level are started before `main`. A task MUST NOT be created later in version 1. `stack` may be omitted in `server`. `priority` may be omitted and then defaults to 1.
- **P10.** A priority outside 1 to 31 is `E0504`.
- **P11.** A `select` `when` expression MUST be a `receive` call. Any other expression is `E0201`.
- **P12.** `send` and `receive` timeouts use `Duration`.

These rules prevent data races. They don't prevent every deadlock, because two tasks can wait for each other until their timeouts expire.

Between containers, service calls carry deterministic CBOR (RFC 8949, section 4.2.1), with a maximum of 64 KiB per message unless the service's specification sets another limit. The receiver checks every range type while decoding, and a value out of range is an error rather than a fault. The transport is Xous messages on Xous and Unix sockets on Linux.

- **P13.** A service specification sets another message limit with `const Message_Limit: usize := N` where `N` is at most 1,048,576. If that constant is absent, the limit is 64 KiB.
- **P14.** Integers and `bool` use CBOR integers and booleans. `str` and `String` use CBOR text. Arrays, slices and `Vec<T>` use CBOR arrays. A record uses a CBOR map whose keys are field names. An enum without fields is the variant name as text. An enum with fields is a map with one key, the variant name. `Option` is `null` or the value. `Result` is a map with key `Ok` or `Err`. A range type is encoded as its base integer. A receiver MUST refuse any other encoding.
- **P15.** A service call is a CBOR map with keys `"fn"` (text) and `"args"` (array). The reply is a map with key `"ok"` or `"err"`.
- **P16.** Inside a container, a channel can carry any owned value without references. A type that holds a reference is `E0201`.
- **P17.** Withdrawn. Not reused.
- **P18.** `Channel_Error` has one variant, `Timeout`. A channel is never closed. The variants `Closed`, `Too_Large` and `Invalid_Message` are withdrawn.
- **P19.** The function `channel(n)` and the types `Sender<T>` and `Receiver<T>` are withdrawn from version 1.
- **P20.** `<Name>.send(value, timeout)` and `<Name>.receive(timeout)` work from `main`, from every task and from functions they call. `send` moves the value. After a timeout the value is dropped.
- **P21.** Protected objects and channels are created before any task starts. The start value of each field of a protected object MUST be a constant. Any other start value is `E0201`.
- **P22.** Each `test` block starts with newly created protected objects and empty channels.
- **P23.** A function of a protected object takes `&self` or `&mut self` (`E0201`). Outside the object it is called as `<Name>.<function>(...)`, after its arguments are evaluated. Its fields are reached only through `self`. The object itself is neither a value nor a type (`E0201`). A function of a protected object cannot return a reference or a borrowed `str` (`E0303`).
- **P24.** A constant start value is a literal, a named constant, arithmetic on these, `Vec.new()`, `String.new()`, or a constructor, tuple or array whose parts are constant start values.
- **P25.** `P3` also covers calls made through other functions. A call that can reach a protected object, including the same one, a channel, `select` or `loop every` is `E0503`. A contract that can reach one of these, directly or through other functions, is `E0401` (`C3`). Invariants are checked when a function of a protected object returns, as for a public function (`C1`).
- **P26.** A task runs its body once. When the body ends or `return` is reached, that task ends and the others go on. A task has no parameters and returns nothing. Each task has its own stack. Using more than that stack holds is `F-POOL`. A fault in any task ends the whole process (`F2`).
- **P27.** In the `server` profile a `stack` of 0 is `E0202`. `seglc` gives a task 8 MiB when `stack` is omitted, rounds up to whole pages, and accepts at most 64 tasks and 1 GiB of task stacks together (`E1006`). `seglc` checks `priority` and otherwise ignores it on Linux (`P7`).
- **P28.** `d` in `loop every d` is a `Duration`, evaluated once before the first pass. Another type is `E0201` and a constant 0 is `E0202`. The first pass starts at once. After each pass, and after `continue`, the loop waits for the next planned start that is not in the past. A `d` of 0 found at run time never waits. `loop every` may be used in `main`, tasks, tests and functions.
- **P29.** Each `test` block runs in the place of `main`. The tasks start before it and are stopped when it ends.
- **P30.** A channel hands out messages in the order they were sent. `send` and `receive` succeed at once when they can, also with a timeout of 0. Otherwise they wait up to the timeout. The order in which waiting tasks are served is not specified. A capacity below 1 is `E0202`. `seglc` accepts a capacity of at most 65536 and at most 16 MiB for all channels together (`E1003`). A channel is neither a value nor a type (`E0201`).
- **P31.** In `select`, each `when` is `<Name>.receive()` without arguments, because `within` gives the one timeout. A `receive` with arguments there is `E0201`. `within` takes a `Duration`. The pattern binds the received value of type `T` and must cover every case (`E0203`). Without a pattern the value is dropped. When several channels hold a message, the first `when` in the source is taken. If none arrives within the timeout, the `within` branch runs.
- **P32.** `Channel_Error` is `Copy`. A program may declare a variant with the same name as one of its variants. The expected type then decides, and without one the program's own variant is meant. `Channel_Error.Timeout` always names the built-in variant.
- **P33.** Version 1 has no channels between containers. Containers communicate only through service calls (`P13` to `P15`).
- **P34.** The parameters and the result of a service call can carry `bool`, numbers, range and fixed-point types, `String`, and arrays, `Vec`, `Option`, `Result`, records and enums made of these. They cannot carry `Secret`, references or `Instant`. Such a type is `E0201`. `()` is allowed as a result. `seglc` does not check this rule yet.

---

## 8. Containers and permissions

### 8.1 Source layout

```text
tank_control/
├── segl.toml                  build configuration
├── segl.lock                  exact dependency versions and hashes
├── tank_control.spec.segl     specification (public)
├── tank_control.segl          body
├── bridges/                   Rust crates, only in bridge containers
├── tests/
└── assets/
```

```toml
# segl.toml
kind = "program"            # program, service or library
targets = ["xous-rv32", "linux-x86_64"]

[embedded]
pool_bytes = 65536

[supervisor]
on_fault = "restart"
```

### 8.2 Dependencies

- **D1.** `use Sensors 1.4 signed_by "<key identifier>"` accepts version 1.4.0 or later within major version 1, signed by the key pair with that identifier (`K26`).
- **D2.** `segl.lock` records the exact version and the SHA3-512 of each dependency's manifest. A build fails if they don't match.
- **D3.** A library ships its source and is compiled into the importing container. A service ships native builds and runs as its own process.
- **D4.** Cyclic dependencies are a compile error.
- **D9.** `seglc build` reads the source of a library directly from its verified container each time, and compiles exactly the bytes it verified. It never compiles an unpacked copy. A container that fails the check stops the build with `E0701`.

`D10` to `D22` are provisional choices from `docs/proposals/libraries.md`.

- **D10.** Only a test build of `seglc` accepts `use`, and only test containers. Any other build of `seglc` refuses `use` and says that release signatures do not exist. Only programs and libraries may have `use`.
- **D11.** A `use` clause names a container of kind `library` with profile `server`. The key identifier must have the form of `L12`, and a valid signature by that key must be among those counted in loading step 5. The version must fit `D1`. Any failure here, and any refusal in loading steps 1 to 7, is `E0701`.
- **D12.** The payload of a library holds exactly the source tree of `N8`, and its `source_hash` must match. Name, version, kind and profile in the source must equal the manifest. `permissions` in the manifest must equal the `requires` clauses, and `dependencies` must equal the library's own `segl.lock`. A library with `unsafe_bridges`, `hardening_off`, a `bridge` declaration or files under `bridges/` is refused. Each of these is `E0701`.
- **D13.** A library may use other libraries. A cycle, found by name before hashes are compared, is `E0702`. A chain of more than 8 libraries or more than 16 different libraries in one build is `E1003`. The same name with another version, manifest hash or signer in one build is `E0701`. The `dependencies` of each library must equal the libraries that `seglc` found below it (`E0701`).
- **D14.** `segl.lock` lists every library of the build, also indirect ones. A missing file, a missing, extra or different entry, and any damaged content are `E0701`. The file has exactly the form above: each entry is `[[dependency]]` and the four keys in that order, entries are separated by one empty line, and each line ends with LF. Only `seglc lock` writes it (`J57`).
- **D15.** A public name is used as `Lib.name` (`T18`). Variants and functions of a type are `Lib.Type.name`, also in patterns, and a record value is `Lib.Type { field: value }`. A variant of another container is never visible by its bare name. Only libraries in the container's own `use` clauses can be named. The content and methods of a type from an indirect library are closed (`E0101`) until the container names that library itself. The value can still be held, moved, borrowed and passed on.
- **D16.** Only declarations in the specification file are public. A method is public only when it stands in an `impl` of that file. Using anything else from outside is `E0101`. A declaration in a library's specification file that mentions a type declared only in the body is `E0101`.
- **D17.** A `Console` or `Storage` call in a library needs the permission in that library's own specification file (`E0601`). Each container must list every permission of the libraries it uses, with the same arguments (`A4`). Otherwise it is `E0603`, and the message names the library.
- **D18.** A `private` type of a library must be a record or an enum. Another kind is refused as not supported. Outside the library, building it, reading its fields and naming its variants are `E0101`, and comparing it is `E0201`.
- **D19.** Contracts, ranges, invariants, ownership and borrowing follow the same rules across the border as inside one container. Invariants are checked when a public function returns (`C1`). Generic functions and types can be used from outside. Each copy follows the rules of the container that declared it. `test` blocks of a used library are checked but not run.
- **D20.** In this version a library has no protected objects, tasks or channels. An `impl` is only for a type of the same container (`E0201`). Traits of another container cannot be named, implemented or used as bounds. Protected objects and traits do not cross between containers in this version.
- **D21.** Each container has its own names. The name of a used library must not be a built-in name or the name of the container itself, and the using container must not use it for a declaration, variant, type parameter, parameter or variable. Two `use` clauses for one name are refused. Each of these is `E0102`.
- **D22.** A fault in a library reports the name, version and file of that library.

### 8.3 Permissions

| Permission | Arguments |
|---|---|
| `gpio.read`, `gpio.write` | `bank`, `pin` |
| `usb.device`, `usb.host` | `class`, `vendor`, `product` |
| `net.connect`, `net.listen` | `host`, `port`, `protocol` |
| `gui.window` | None |
| `console.write`, `console.read` | None (`A8`) |
| `storage.read`, `storage.write` | `area`, required in this version (`A9`) |
| `crypto.use` | None. Test builds only (`A13`) |
| `token.use` | `kind` |
| `boot.state` | None (read only) |
| `service.call` | `name` |
| `disk.control` | `name`, required. Planned (`DK17`) |

- **A1.** Access is denied unless the manifest lists it.
- **A2.** An omitted argument means "any", except where `A9` or `DK17` requires it. The compiler warns about it, and `segl verify` shows it to the user.
- **A3.** The compiler rejects use of a bridge without its permission. The operating system enforces the same limit at run time.
- **A4.** A library's permissions MUST also be listed by the container that uses it.
- **A5.** On Linux, `net.connect` with a host name is enforced by the network bridge, because the kernel only filters addresses and ports.
- **A6.** The warning for an omitted permission argument is `W0001`.
- **A7.** A library permission that the using container does not list is `E0603`.
- **A8.** `console.write` lets a program show text on the console. `console.read` lets it read lines from the console. Neither takes arguments.
- **A9.** `storage.read` and `storage.write` each need exactly the argument `area`, a text literal. An area name has 1 to 64 characters from `a` to `z`, `0` to `9` and `_`, and starts with a letter. It is a name and never a path. In this version an omitted `area` is refused and does not mean "any". `storage.write` gives no right to read. It can still show whether a name is taken, because creating a file fails when the name exists.
- **A10.** The person who starts a program connects each area to a folder. A program may name at most 16 different areas. The same permission with the same arguments may be listed once.
- **A11.** In this version only the test loader grants these four permissions, through a broker (section 14.9). Each further kind of access, such as network or USB, gets its own broker in its own process with its own sandbox. Console and storage share the one broker that exists. `crypto.use` has its own broker (`A13`, section 14.12).
- **A12.** For the permissions of `A8` and `A9`, a missing, unknown or repeated argument and an invalid area name are `E0604`. A permission listed twice is `E0102`. More than 16 areas is `E1003`. A library may use them when the program that uses the library lists the same permission (`A4`). `D17` applies. `seglc` refuses them in services.
- **A13.** `crypto.use` lets a program call `Crypto`. It takes no arguments and exists in test builds only. `A10` and `A12` apply to it. The loader starts a broker of its own for it (section 14.12). `J19` accepts the line `requires crypto.use` and `J38` accepts it with empty `args`. `D17` and `J63` apply to `Crypto` calls as to `Console` calls.

### 8.4 Program start and end

- **W1.** A program or service body has exactly one function named `main`, with no parameters. It returns nothing, or `Result<(), E>`.
- **W2.** A missing `main` in a program or service is `E0901`. A second `main` is `E0902`. A `main` with parameters or another return type is `E0903`.
- **W3.** A library has no `main`. A `main` in a library is `E0904`.
- **W4.** Tasks declared at container level start before `main` runs.
- **W5.** A program ends normally when `main` returns nothing or `Ok`. Remaining tasks are then stopped.
- **W6.** When `main` returns `Err`, the program has a failed end. This is not a fault. The supervisor does not apply the fault policy.
- **W7.** A service normally runs until the supervisor stops it. If its `main` returns, the service ends in the same way as a program.
- **W8.** A `run-pass` test passes when every `test` block in the file finishes without a fault. A test file does not need `main`.
- **W9.** A fault still ends the process (`F2`). The supervisor then applies `on_fault` (`F4`).
- **W10.** `segl run` returns exit code 0 after a normal end, 1 after a failed end, and 1 after a fault. Verification refusal stays exit code 3. Unlock failure stays exit code 4.

This is a fragment of a body file. A complete program also needs a specification file with a profile.

Example of a program body start:

```segl
container body Hello

   fn main() is
      assert(true)
   end
end
```

### 8.5 Build files

`segl.toml` is UTF-8 with LF line endings. A reader MUST refuse any other encoding, an unknown key, or a missing required key.

| Key | Required | Encoding |
|---|---|---|
| `kind` | Yes | `"program"`, `"service"` or `"library"` |
| `targets` | Yes | Array of one or more names from section 13.2 |
| `embedded.pool_bytes` | When the specification has `profile embedded` | Positive integer |
| `supervisor.on_fault` | No | `"restart"`, `"stop"` or `"reboot"`. Default `"restart"` |

`segl.lock` is UTF-8 with LF line endings. A reader MUST refuse any other encoding.

```toml
[[dependency]]
name = "Sensors"
version = "1.4.2"
manifest_sha3_512 = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
signer = "0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF"
```

- **D5.** `version` is `SEMVER`. `manifest_sha3_512` is 128 lowercase hexadecimal digits. `signer` is the key identifier text in `K26`.
- **D6.** Dependencies are sorted by `name`. A duplicate name is refused.
- **D7.** A cyclic dependency is `E0702`.

- **D8.** A missing `profile` in a container specification file is `E0208` (`T22`).

---

## 9. Signed container format

File extension: `.sbx`. All integers are little-endian.

> **Draft:** format 2 in sections 9 and 10 uses the fixed cipher set of sections 11.6 to 11.9. It is a draft (`Z3`) and is built for test builds only (`K28`). Section 12 has not moved yet.

### 9.1 Header (64 bytes)

| Offset | Size | Field | Value |
|---|---|---|---|
| 0 | 8 | `magic` | ASCII `SEGLBOX1` |
| 8 | 2 | `major` | 2 |
| 10 | 2 | `minor` | 0 |
| 12 | 4 | `flags` | 0 |
| 16 | 8 | `manifest_off` | 64 |
| 24 | 8 | `manifest_len` | At most 262,144 |
| 32 | 8 | `sigs_off` | `manifest_off + manifest_len` |
| 40 | 8 | `sigs_len` | 32,768 |
| 48 | 8 | `payload_off` | `sigs_off + sigs_len`, rounded up to a multiple of 4096 |
| 56 | 8 | `payload_len` | Rest of the file |

- **B1.** The loader MUST check each field against this table, using overflow-safe arithmetic, before allocating memory.
- **B2.** `payload_off + payload_len` MUST equal the file size.
- **B3.** All padding bytes MUST be zero.
- **B4.** An unknown `major`, `minor` or flag is rejected.
- **B5.** Format 1 (`major` 1) is withdrawn. It is refused with `L-HEADER` and a message that says so. `sigs_len` is fixed, so that adding a signature does not change the signed header.
- **B6.** A container file is at most 268,435,456 bytes (256 MiB). A tool checks the size before it reads the file into memory, and refuses a larger file, or one that is not a regular file, with `L-HEADER`. `pack` does not write a larger file.

### 9.2 Signature section

```text
u32      count                 1 to 8. An unsigned container has 0
count times one entry:
   u8[64]    key_id            key identifier (K26)
   u32       openpgp_len       1 to 512
   u8[]      openpgp           one binary OpenPGP signature packet
   u32       xmss_len          2,692
   u8[2692]  xmss              one XMSS-SHAKE256_16_256 signature
u8[]     zero bytes up to sigs_len
```

- **S1.** The OpenPGP part is a detached OpenPGP signature of type 0x00 (binary document). Both parts cover the bytes that `K17` defines, each with its own purpose text.
- **S2.** The hash inside the OpenPGP signature MUST be SHA-512 (`K18`). Every other hash is refused.
- **S3.** The only algorithms are those of the fixed set (`K16`): ECDSA on brainpoolP512r1 and XMSS-SHAKE256_16_256.
- **S4.** Data in the unhashed part of a signature packet MUST NOT affect any decision. `key_id` finds the key pair.
- **S5.** Release keys SHOULD be kept on a hardware token that supports brainpoolP512r1 and XMSS.
- **S6.** The OpenPGP packet has the one form that GnuPG writes: the old packet header `0x88` with a one-byte length, a version 4 signature with algorithm 19 and hash 10, a hashed area of exactly one issuer fingerprint (type 33, version 4) followed by exactly one creation time (type 2), and an unhashed area of exactly one issuer key identifier (type 16) equal to the last eight bytes of that fingerprint. No subpacket carries the critical bit. Every other form or subpacket is refused, including an expiry time. `r` and `s` are minimally encoded numbers of 1 to 512 bits. Trailing bytes are refused. The issuer fields are not used to choose a key, and comparing them with each other is no trust decision (`S4`).
- **S7.** An entry is valid only when both parts verify with the two keys of the one pair that `key_id` names. A missing part, parts from different pairs, a wrong length, a `count` outside 1 to 8, nonzero filler or an XMSS number of 65,536 or more is `L-SIG`. Lengths are checked before memory is reserved.
- **S8.** The form of `S6` was tested only with GnuPG 2.4.4. When a tool refuses an OpenPGP packet of another form, it keeps the code `L-SIG` or `L-POLICY` and adds a line that says the form is not accepted and which version was tested.

### 9.3 Manifest

The manifest is deterministic CBOR (RFC 8949, section 4.2.1). Its structure in CDDL (RFC 8610):

```cddl
manifest = {
  "format":         "segl-manifest-2",
  "purpose":        "release" / "test",
  "name":           name,
  "version":        [major: uint, minor: uint, patch: uint],
  "kind":           "program" / "service" / "library",
  "profile":        "embedded" / "server",
  "permissions":    [* permission],
  "dependencies":   [* dependency],
  "builds":         [* build],
  "files":          [+ file],
  "unsafe_bridges": [* name],
  "hardening_off":  [* tstr],
  "source_hash":    digest,
  "toolchain":      { "segl": tstr, "backend": tstr,
                      ? "runtime_sha3_512": digest, ? "ld": tstr,
                      ? "ld_sha3_512": digest }
}

name       = tstr .regexp "[A-Za-z][A-Za-z0-9_]{0,63}"
digest     = bstr .size 64
permission = { "id": tstr, "args": { * tstr => tstr / uint } }
dependency = { "name": name, "version": [uint, uint, uint],
               "manifest_sha3_512": digest, "signer": digest }
build      = { "target": tstr, "path": tstr }
file       = { "path": tstr, "offset": uint, "size": uint,
               "sha3_512": digest }
```

- **N1.** Duplicate keys, unknown keys, non-deterministic encoding and trailing bytes are rejected.
- **N2.** `files` is sorted by the bytes of `path`. File data follows the same order in the payload.
- **N3.** `offset` counts from `payload_off`. Each file starts at the next multiple of 4096, and the payload ends with the last file.
- **N4.** Paths are ASCII, use `/`, and are at most 255 bytes. Empty parts, `.`, `..`, a leading `/`, a backslash and duplicates are rejected. Names that differ only in case are duplicates.
- **N5.** There are no symbolic links, devices or permission bits in a container.
- **N6.** `source_hash` is the SHA3-512 of the source tree, encoded as a deterministic CBOR array of `[path, sha3_512]` pairs sorted by path.
- **N7.** Programs and services have at least one build. Libraries have none.
- **N8.** A container has exactly one specification file and one body file. They are named after the container as `T17` says: `<stem>.spec.segl` and `<stem>.segl`. The source tree is `segl.toml`, `segl.lock` when it exists, those two files, and every regular file under `tests/`, `assets/` and `bridges/`. Any other `.segl` file in the top folder is refused. `verify-source` refuses it with `L-SOURCE`. The compiler refuses it with `E0405`. Other files are left out. Paths use the rules in `N4`.
- **N9.** A library payload holds the source-tree files. It holds no native build. A program or service payload holds each build file named in `builds` and every file under `assets/`.
- **N10.** A reader MUST refuse a manifest that does not match the CDDL in this section, including a wrong type or a missing required key.
- **N11.** `signer` is the 64-byte key identifier of `K26`.
- **N12.** `"purpose"` is required. It MUST be `"release"` or `"test"`. A missing or other value is `L-MANIFEST`. Header `flags` stay 0.
- **N13.** After rules N1 to N7 pass, a test build MUST refuse a purpose other than `"test"`, and a release build MUST refuse a purpose other than `"release"`. That refusal is `L-PURPOSE`.
- **N14.** `segl verify-source` reads the source tree in the given folder as `N8` defines it, calculates `source_hash` as `N6` defines it, and compares that hash with the signed manifest. It compares exact bytes. Git can change line endings on checkout. A repository SHOULD keep a `.gitattributes` file that turns that conversion off for Segl source files and test data. A `.segl` file in the top folder that is not the specification file or the body file named by `N8` is `L-SOURCE`.
- **N15.** `toolchain.backend` holds the name and version of the machine-code generator. A library pack that has no machine code writes `none`. A leftover `rustc` key is `L-MANIFEST`. Changes to this section stay drafts until two maintainers approve them (`Z3`).
- **N16.** A container is identified by the SHA3-512 of its manifest bytes. No tool identifies a container by a hash of the whole file, because more than one valid signature section can exist for the same manifest.
- **N17.** Each `dependency` entry has exactly the keys and types above. Entries are sorted by the bytes of `name`, names are unique and there are at most 16. Any other form is `L-MANIFEST`. For a program the list holds every library compiled into it, also indirect ones.
- **N18.** `runtime_sha3_512`, `ld` and `ld_sha3_512` in `toolchain` appear all three or none, and only in the manifest of a program. `runtime_sha3_512` is the SHA3-512 of the runtime object linked into the program. `ld` is the first line that `ld --version` prints, 1 to 200 printable ASCII characters without `"` and `\`. `ld_sha3_512` is the SHA3-512 of that `ld` file. Any other form is `L-MANIFEST`. `segl-test pack` always writes them for a program (`J19`). A manifest without them is still accepted, and `seglc rebuild` treats its tools as unknown. These values are statements by the signer.

---

## 10. Loading and trust

> **Draft:** format 2 in sections 9 and 10 uses the fixed cipher set of sections 11.6 to 11.9. It is a draft (`Z3`) and is built for test builds only (`K28`). Section 12 has not moved yet.

### 10.1 Chain of trust

| Stage | Checks | Signature type |
|---|---|---|
| Boot ROM or UEFI | Bootloader | The platform's own scheme |
| Bootloader | Kernel, Segl loader and root key | The platform's scheme (`K15`) |
| Segl loader | Trust policy and containers | OpenPGP ECDSA together with XMSS |

OpenPGP parsing stays out of the first two stages to keep them small. Without secure boot, an attacker with write access can replace the loader. The loader MUST report that state to the user.

### 10.2 Trust policy

The device owner's root key pair signs the policy (`L10`).

```cddl
policy = {
  "format":  "segl-policy-2",
  "purpose": "release" / "test",
  "version": uint,
  "keys":    { * keyid => pair },
  "rules":   [* rule],
  "revoked": [* bstr .size 64]        ; key identifiers (K26)
}
pair  = { "openpgp": bstr .size 147, "xmss": bstr .size 68 }
keyid = tstr
rule  = { "containers": tstr,         ; exact name, or prefix ending in "*"
          "keys":       [+ keyid],
          "threshold":  uint,
          ? "unsafe_threshold": uint }
```

- **L1.** The rule with an exact name wins. Otherwise the longest matching prefix wins. With no match, the container is refused.
- **L2.** `threshold` counts valid entries from different key pairs. `unsafe_threshold` replaces it when `unsafe_bridges` isn't empty.
- **L3.** A key pair is revoked by publishing a policy with a higher `version`. An older policy than the stored one is refused.
- **L4.** Version counters use storage that can't be rolled back, such as a TPM or on-chip counters. Where none exists, the loader MUST report rollback protection as unavailable.
- **L5.** A device without a trusted clock ignores key expiry dates and relies on L3.

### 10.3 Loading steps

The loader does these in order, and any failure stops the load with the code shown.

| Step | Action | Error code |
|---|---|---|
| 1 | Check the header and limits | `L-HEADER` |
| 2 | If the container is sealed, unlock it (section 12) | `L-SEAL` |
| 2a | Check the root key and the policy signature, and only then parse the policy and check its purpose (`L25`) | `L-POLICY`, or `L-SIG` for a refused algorithm |
| 3 | Verify both parts of every signature entry over the bytes of `K17` | `L-SIG` |
| 4 | Parse the manifest and check rules N1 to N11, then the purpose | `L-MANIFEST`, then `L-PURPOSE` |
| 5 | Apply the rules, threshold and revoked list of the trust policy | `L-POLICY` |
| 6 | Compare the version with the highest version seen | `L-ROLLBACK` |
| 7 | Hash every file, and check that padding is zero | `L-HASH` |
| 8 | Find a build for this target | `L-TARGET` |
| 9 | Load the services it depends on, using these same steps | `L-DEP` |
| 10 | Create the process with only the listed permissions | `L-SANDBOX` |
| 11 | Store the new highest version, then start | `L-COUNTER` |

- **L6.** The bytes that run MUST be the bytes that were verified. They are held in private memory, or in storage locked against writing before step 3.
- **L7.** Every refusal is logged with the container name (if step 4 passed), the error code and the key identifier of `K26`.
- **L8.** On Linux, a sealed `memfd` or fs-verity meets L6. On Xous, the image is mapped read-only and no other process can write to it.

### 10.4 Policy files and key identifiers

- **L9.** A trust policy is deterministic CBOR of the CDDL in section 10.2. A reader MUST refuse any other encoding, an unknown key, or trailing bytes.
- **L10.** The policy signature is one entry in the layout of section 9.2. Each part signs its purpose text from `K17`, one zero byte and the exact policy bytes. The signature file is the policy path with `.sig` added.
- **L11.** `segl verify` takes `--policy <p>` and `--root-key <k>`. There is no default path in this draft. A missing required option is exit code 2.
- **L12.** A key identifier in text is exactly 128 uppercase hexadecimal digits with no spaces (`K26`). Any other text is refused.
- **L13.** A policy `keys` value binds one OpenPGP key to one XMSS key. `openpgp` is the 147-byte body of a version 4 OpenPGP public key packet for ECDSA on brainpoolP512r1 with an uncompressed point. `xmss` is the 68-byte XMSS public key that starts with `0x00000011`. Any other form is refused. The same OpenPGP point or the same XMSS key in two entries is refused. A root key file is the ASCII text `SEGLKEY2` followed by these two values, 223 bytes in all.
- **L14.** Loading step 3 verifies both parts of each entry (`S7`). A container signature from a key that is not in the policy `keys` is `L-SIG`. A valid signature that the rules, threshold or revoked list do not allow is `L-POLICY`.
- **L15.** A release loader refuses a `proposed`, `suspended` or `removed` algorithm with `L-SIG`. Every loader checks `ECDSA-BrainpoolP512r1`, `XMSS-SHAKE256_16_256` and `SHA3-512`, which must be marked `member`, and `SHA-512`, which must be marked `openpgp-only`. Any other mark is `L-SIG`. This applies in step 2a too, where a refusal for an algorithm or a missing helper is also `L-SIG`.
- **L19.** `"purpose"` in a policy is required. A test program accepts only `"test"`. A release program accepts only `"release"`. A wrong or missing value is `L-POLICY`.
- **L20.** The policy signature is in a file next to the policy, with `.sig` added to the name. A missing or invalid policy signature is `L-POLICY`. A policy file is at most 262,144 bytes.
- **L21.** `segl verify` checks the policy signature with `--root-key`. In a test build, that root key MUST be a listed test key.
- **L22.** `--target` chooses the target for loading step 8. If `--target` is absent, the default is `linux-x86_64` on an `x86_64` host, `linux-arm64` on an `aarch64` host, and `linux-rv64` on a `riscv64` host. On any other host, `--target` is required. A missing required `--target` is exit code 2. Step 8 is skipped for libraries.
- **L23.** `verify` MUST state that it did not check container rollback, policy rollback or `source_hash`. For dependencies it states what it checked, which is the form of the list (`N17`) and that no listed signer is revoked (`L26`), and what it did not check, which is the libraries themselves, their signatures and whether the program was built from them. It does not check `source_hash` and MUST NOT claim that it did. Only `verify-source` checks it (`N14`).
- **L24.** `segl verify-source <folder> --container <file> --policy <p> --root-key <k>` first checks the container with the same steps, error codes and limits as `segl verify`, except step 8. It then applies `N14`. A difference is `L-SOURCE` with exit code 3. For a library, it also compares each source file with the hashes in the manifest and lists files that were changed, added or removed. For a program or service, the manifest holds only one hash for the whole source tree, so it can only say that something differs. It lists files in the folder that `N8` does not cover, and says that they were not checked. That listing alone is not an error. A symbolic link, a device, or a path that breaks `N4` in the source tree is `L-SOURCE`. It never changes, repairs or runs anything in the folder. The result is true only for the moment of the check. It shows that the files match what the publisher signed. It does not show that the code is good.
- **L25.** Step 2a comes before step 3 and keeps the numbers of the other steps. The loader checks the size of the policy, the root key (`L21`) and the policy signature over the exact bytes (`L10`). It parses the policy only after that signature is valid. A policy purpose that `L19` refuses is `L-POLICY` in this step.
- **L16.** A Linux build is a statically linked, position-independent ELF file. The Xous build format stays open.
- **L17.** On Linux, version records are kept in a file authenticated by a TPM 2.0 key and tied to a TPM counter. Without a TPM, rollback protection is reported as unavailable (`L4`). Xous storage stays open.
- **L18.** A release loader refuses a software test token.
- **L26.** After step 8, every loader and `verify` refuse a container when the `signer` of one of its `dependencies` is in the `revoked` list of the policy (`L-POLICY`).
- **L27.** When the `signer` of a `dependency` is not among the `keys` of the policy, `verify`, `verify-source` and `segl-test run` print a warning that names the library and the key. The container is still accepted. A revoked key is refused under `L26`.

---

## 11. Cryptography and post-quantum support

Changes to this section are drafts until two maintainers approve them (`Z3`).

### 11.1 Review rule

- **K1.** An algorithm MUST have a published review by **at least two independent organizations** before Segl may use it.
- **K2.** A review counts only if all of these hold:
  - The organization is a national or international standards body, a government cryptography authority, or a recognised public cryptography research body.
  - It published a standard, recommendation or analysis that covers this algorithm **and** the parameter set used.
  - It didn't design the algorithm.
- **K3.** Two organizations are independent if neither controls, funds or belongs to the other. One adopting the other's text without its own assessment counts as one review.
- **K4.** Every implementation needs its own check. The library's version, its published audits and its results on official test vectors are recorded in the registry. A reviewed algorithm doesn't make an unreviewed implementation safe.
- **K5.** An algorithm is suspended when a reviewer withdraws its recommendation, or when a practical attack is published. Suspended algorithms can't be used for new signatures or encryption.

### 11.2 Algorithm registry

The registry is the file `crypto/registry.toml` in the specification repository. Each entry looks like this:

```toml
[[algorithm]]
id = "SHA3-512"
use = "hash"
status = "proposed"          # proposed, active, suspended or removed
quantum_resistant = true
cipher_set = "member"        # member, openpgp-only, only for existing tests, outside

[[algorithm.review]]
organization = "BSI"
document = "TR-02102-1, version 2026-01"
url = "https://www.bsi.bund.de/"
covers_parameter_set = false
opened = false               # true only after a maintainer has opened the document
```

An entry becomes `active` when two maintainers have opened both documents and confirmed K1 to K3. A release program refuses to use any algorithm that isn't `active`.

`cipher_set` says where an entry belongs. `member` is part of the fixed set (`K16`). `openpgp-only` is allowed only inside OpenPGP data (`K15`). `only for existing tests` follows `K24`. `outside` is not used. A reader refuses an unknown value, and an entry marked `only for existing tests` whose status is `active`.

The project has one maintainer. No algorithm can become `active`, and no release container can be signed, until a second maintainer exists.

- **K6.** Test support is the Cargo feature `test-signing`. It is off by default. No command option, setting or environment variable can enable it in a program that is already built.
- **K7.** The release program is `segl`. The test program is `segl-test`. Only `segl-test` has `sign`. It hands the work to the separate test signer (`J35`).
- **K8.** In a test build, a `proposed` algorithm is allowed only for a signature made by a listed test key. Any other signature is `L-SIG`. A `suspended`, `removed` or unlisted algorithm is always refused.
- **K9.** Withdrawn. Not reused.
- **K10.** The test-key list is `tests/keys/test-keys.toml`. It is built into the test program at compile time. A later change to the file does not change a built program. A release program contains no test keys.
- **K11.** `crypto/registry.toml` is built into both programs at compile time. A made-up registry that marks algorithms `active` MAY exist only in unit-test code.

### 11.3 Starting set

This was the starting set before the fixed cipher set (`K16`). Of these entries only ChaCha20-Poly1305 and SHA3-512 are members. All entries start as `proposed`. The reviews below are candidates that maintainers still have to confirm.

| Algorithm | Use | Quantum-resistant | Candidate reviews |
|---|---|---|---|
| Ed25519 | Signature | No | NIST FIPS 186-5, CRYPTREC (EdDSA) |
| X25519 | Key agreement | No | IRTF CFRG RFC 7748, NIST SP 800-186 (the curve only) |
| ML-DSA-65 | Signature | Yes | NIST FIPS 204, BSI TR-02102-1 |
| SLH-DSA-SHAKE-256s | Signature | Yes | NIST FIPS 205, BSI TR-02102-1 |
| ML-KEM-768 | Key encapsulation | Yes | NIST FIPS 203, BSI TR-02102-1, CRYPTREC |
| AES-256-GCM | Encryption | Yes | NIST SP 800-38D, CRYPTREC |
| ChaCha20-Poly1305 | Encryption | Yes | IRTF CFRG RFC 8439, CRYPTREC |
| SHA-256, SHA-512 | Hash | Yes | NIST FIPS 180-4, CRYPTREC |
| HMAC-SHA-256 | Authentication | Yes | NIST FIPS 198-1, CRYPTREC |
| HKDF-SHA-256 | Key derivation | Yes | IETF RFC 5869, NIST SP 800-56C |

X25519 has left the set (`K24`).

SHA-384, SHA3-256 and SHA3-512 each have their own registry entry. `S2` now allows only SHA-512 inside OpenPGP signatures.

### 11.3.1 Candidate entries from CESS

The entries below are candidates. They are not approvals. Review claims from CESS were not copied. A maintainer must check every document. Status is `proposed` unless the table says otherwise.

| Algorithm | Use | Candidate reviews and notes | Segl format |
|---|---|---|---|
| Camellia-256 | Block cipher | CRYPTREC list; NESSIE selection, 2003. Key size must be checked | Disk encryption (`K16`) |
| BrainpoolP384r1 | Key agreement | BSI TR-02102-1; NIST SP 800-186, which allows it only for interoperability. BSI took part in the design, so its review does not count (`K2`, section 11.8) | Not used by any format |
| BrainpoolP512r1 | Key agreement | Same notes as BrainpoolP384r1 | Key agreement (`K16`) |
| Argon2id | Password hashing | IRTF CFRG RFC 9106, written partly by its designers; BSI TR-02102-1 | Passwords (`K16`) |
| FrodoKEM-1344 | Key encapsulation, hybrid only | BSI TR-02102-1; ISO/IEC 18033-2:2006/Amd 2:2026 | Replaced by `FrodoKEM-1344-SHAKE` |
| Serpent-256 | Block cipher | NIST report on the development of AES, 2000. BSI no longer recommends it, so `K1` is not met | Not used by any format |
| Twofish-256 | Block cipher | Same notes as Serpent-256 | Not used by any format |
| BLAKE3 | Hash | No qualifying review found, so `K1` is not met | Not used by any format |
| HKDF-BLAKE3 | Key derivation | No qualifying review found, so `K1` is not met | Not used by any format |
| Classic McEliece 6688128 | Key encapsulation | Status `suspended`. BSI advised against new use on 1 October 2026 (`K5`) | Not used by any format |

A review of a block cipher does not cover a combination such as Camellia-256-CTR with Poly1305. Each combination needs its own entry and reviews before a file format may use it.

The post-quantum signature is now XMSS (`K16`). ML-DSA is marked `only for existing tests` (`K24`), and SLH-DSA is outside the set.

### 11.4 Post-quantum modes

There is no choice of mode any more. `K13` replaces the modes and the RFC 9980 table of earlier drafts.

- **Q1.** Withdrawn. Not reused.
- **Q2.** Withdrawn. Not reused.
- **Q3.** Withdrawn. Not reused.
- **Q4.** Both parts of a combined signature MUST verify (`K13`).
- **Q5.** Withdrawn. Not reused.
- **Q6.** Every algorithm in a combination MUST be `active` in the registry.
- **Q7.** The algorithms come only from the specification version (`K12`). A container can't ask for others.

### 11.5 Adding an algorithm

1. Open a proposal with both review documents, the parameter set and the intended use.
2. Two maintainers confirm K1 to K3.
3. Add official test vectors to `tests/crypto/`.
4. Record the implementation review (K4).
5. Set the entry to `active` in a new minor version of the specification. Adding it to the fixed set also needs a change to `K16`.

### 11.6 Fixed cipher set (draft)

This is a draft (`Z3`). Only the container signatures, SHA3-512 and the algorithms of `K31` are built, for test builds (`K28`).

- **K12.** Each version of this specification has one fixed set of algorithms. A container, a policy, a program or a command option can't choose other algorithms. "Fixed" does not mean secret. Every algorithm, parameter set and format is public.
- **K13.** Every key agreement and every container signature combines one classical and one post-quantum algorithm. Both MUST succeed. There is no classical-only mode. `"crypto": "classical"` and `Q1` are withdrawn. A failure of either part refuses the whole operation. FrodoKEM answers a changed ciphertext with an unrelated secret, so the check that uses the combined key MUST fail in that case.
- **K14.** Algorithms designed by NSA or NIST, and algorithms defined only by a NIST standard, are not used. The only exceptions are in `K15`. This is a choice of origin. It is not a claim that any algorithm has a known backdoor.
- **K15.** Exceptions to `K14`:

| Exception | Where | Reason |
|---|---|---|
| SHA3-512, SHAKE128, SHAKE256 | Everywhere the set names them | Keccak was designed by cryptographers outside NIST and NSA. NIST selected it in 2012 and standardised SHA-3 and SHAKE. FrodoKEM and XMSS need SHAKE, or an alternative with more NSA or NIST influence (AES or SHA-2) |
| SHA-2 and SHA-1 | Only inside OpenPGP data | GnuPG's format needs them. A version 4 fingerprint is SHA-1, and GnuPG 2.4 offers no SHA-3. Nothing else in Segl may depend on them |
| XTS mode | Disk encryption | It is the mode Linux disk encryption supports. IEEE specified it in 1619-2007, and NIST approved it later in SP 800-38E |
| AES | Only inside OpenPGP encryption and OpenPGP key files | OpenPGP ECDH wraps the session key with AES, and GnuPG uses AES for messages and exported keys |
| Algorithms of outside platforms | Only inside TPM, TLS, secure boot and the LUKS2 header checksum | Segl does not control these platforms |
| ECDSA | The classical half of the container signature | ECDSA comes from DSA, which was designed at NSA |
| XMSS-SHAKE256_16_256 | The post-quantum half of the container signature | XMSS was designed outside NIST. NIST SP 800-208 named this parameter set |

Because of these exceptions, the set is not completely free of NIST and NSA influence. Section 11.9 lists further conflicts.

- **K16.** The set for this version:

| Purpose | Algorithm |
|---|---|
| Key agreement | ECDH on brainpoolP512r1 together with FrodoKEM-1344-SHAKE, the standard variant of ISO/IEC 18033-2:2006/Amd 2:2026 |
| Combiner | CatKDF from ETSI TS 103 744 with HKDF-SHA3-512 (`K19`) |
| Container signature | An OpenPGP signature with ECDSA on brainpoolP512r1, and a separate XMSS-SHAKE256_16_256 signature |
| Data encryption | ChaCha20-Poly1305 |
| Hash | SHA3-512 |
| Key derivation | HKDF with HMAC-SHA3-512 |
| Message authentication | HMAC-SHA3-512 |
| Passwords | Argon2id |
| Disk encryption | Camellia-256 in XTS mode, done by Linux |

- **K17.** Both container signatures cover the same header and manifest bytes. Each has its own slot and its own purpose text. The signed bytes are the purpose text, one zero byte, the 64 header bytes and the manifest. The purpose texts are `segl-container-2 ecdsa` and `segl-container-2 xmss`. The trust policy is signed in the same way with `segl-policy-2 ecdsa` and `segl-policy-2 xmss`. One entry in the policy binds one OpenPGP key to one XMSS key, and `threshold` counts such pairs.
- **K18.** The OpenPGP signature uses SHA-512. RFC 9580 requires a hash of at least 512 bits for this curve, and GnuPG 2.4 offers only SHA-512 of that size. GnuPG 2.4.4 made such a signature in a trial on 2 January 2027.
- **K19.** The two secrets of a key agreement are combined with CatKDF from [ETSI TS 103 744 V1.2.1](https://www.etsi.org/deliver/etsi_ts/103700_103799/103744/01.02.01_60/ts_103744v010201p.pdf), clause 8.2.3, using HKDF-SHA3-512. The ECDH secret comes first. The inputs bind both public keys and both ciphertexts. That version of the ETSI text lists only SHA-256, SHA-384 and KMAC for its KDFs, and does not list brainpoolP512r1 or FrodoKEM. BSI TR-02102-1 allows CatKDF with other post-quantum schemes that BSI recommends. The exact encoding of the inputs is open, and no key agreement may be built before it is fixed.

### 11.7 XMSS state (draft)

The parameter set is `XMSS-SHAKE256_16_256`, identifier `0x00000011`. [NIST SP 800-208](https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-208.pdf), table 14, named it. It uses SHAKE256 with 32-byte values and a tree height of 16. One key can make **65,536 signatures**.

- BSI TR-02102-1 recommends all parameter sets of SP 800-208. The SHAKE sets of RFC 8391 are not among them.
- Height 10 gives 1,024 signatures, which a project that signs every build can use up. Height 20 gives 1,048,576, but key generation costs about 16 times as much as height 16. 65,536 is about 18 signatures a day for ten years.
- A signature is 2,692 bytes and a public key 68 bytes with its 4-byte identifier.

A maintainer must check that ISO/IEC 14888-4:2024 lists exactly this set.

- **K20.** A signature number MUST never be used twice. The signer MUST store the next number durably, and check that it was stored, before the signature leaves the signer. Only one signing operation per key runs at a time. When all numbers are used, the key is retired.
- **K21.** An XMSS signing key MUST NOT be copied, backed up, or used in a virtual machine with snapshots. If the state is lost, damaged or uncertain, the key is retired.
- **K22.** Each signing device has its own XMSS key, made on that device.
- **K23.** Replacing a lost or retired key:
  1. Make a new key on a signing device.
  2. The device owner publishes a policy with a higher `version` (`L3`) that adds the new pair and puts the old one in `revoked`.
  3. Containers that must still load are signed again with the new key.

  For the root key, a second root pair on a separate device SHOULD be enrolled when the device is set up. If one is lost, the other signs the next policy. If every root pair is lost, a new root MUST be installed by hand on each device. A signature from the classical key alone never replaces an XMSS key.

### 11.8 Registry, migration and advice on curves (draft)

- **K24.** Ed25519, X25519, ML-KEM, ML-DSA, AES and SHA-256 leave the set. Their registry entries stay `proposed` and are marked `only for existing tests` until section 12 has moved to the fixed set. Release programs MUST NOT accept them. Format 2 does not use them.
- **K25.** Every review in the registry is marked `opened = false` until a maintainer has opened it.
- **K26.** A key pair is identified by SHA3-512 over these bytes: the purpose text `segl-key-2`, one zero byte, the length of the first public key as a 4-byte little-endian number, the first public key, and the second public key. For signing, the first key is the body of the OpenPGP public key packet of the signing key and the second is the 68-byte XMSS public key. For key agreement, the first is the body of the OpenPGP encryption key packet and the second is the FrodoKEM public key. In text the identifier is 128 uppercase hexadecimal digits. `D1`, `D5`, `N11`, `L7`, `L12`, the trust policy, sealing slots and every other place that pins a key use it. An OpenPGP fingerprint MAY be shown to help people. It MUST NOT decide whether a key is trusted.
- **K27.** Camellia-256-XTS is used only by Linux disk encryption. Camellia and XTS mode have separate candidate reviews. The combination has none. Advice from a cryptographer is required before release use.
- **K28.** Format 2 signatures are built for test builds only. The independent test vectors in `docs/proposals/cipher-migration.md` are accepted for test builds only. In this draft the release program has no signature helper and refuses every signature with `L-SIG`.
- **K29.** The small OpenPGP parser of `S6` stays. An independent review of it by a person is required before release use.
- **K30.** A release build gets a signature helper only when all of these hold: official test vectors pass, the Botan version in use has an audit, XMSS state is stored where it can't be rolled back, a token supports both signatures, and the pinned hash of the helper (`J34`) covers all code it runs, including libraries.

| Algorithm | Candidate reviews | Note |
|---|---|---|
| brainpoolP512r1 (ECDH and ECDSA) | NIST SP 800-186; ECCG Agreed Cryptographic Mechanisms 2.0; ANSSI-PA-120 (ECDH in IPsec) | BSI does not count, see below. NIST allows the curve only for interoperability |
| FrodoKEM-1344-SHAKE | BSI TR-02102-1; ISO/IEC 18033-2:2006/Amd 2:2026; ECCG 2.0; ANSSI 2023 | BSI cites the 2021 specification |
| XMSS-SHAKE256_16_256 | ISO/IEC 14888-4:2024; BSI TR-02102-1 | Named by NIST SP 800-208. A maintainer must check that ISO lists exactly this set |
| CatKDF with HKDF-SHA3-512 | ETSI TS 103 744 V1.2.1; BSI TR-02102-1 | Neither covers this exact combination |
| ChaCha20-Poly1305 | RFC 8439; CRYPTREC | Not in BSI TR-02102-1 or ECCG 2.0 |
| SHA3-512 | NIST FIPS 202; BSI TR-02102-1; CRYPTREC | |
| SHAKE128, SHAKE256 | NIST FIPS 202; CRYPTREC | Check `K2` for NIST |
| HMAC-SHA3-512 | BSI TR-02102-1; CRYPTREC; ECCG 2.0 | BSI advises cutting an HMAC tag to at most half its length |
| HKDF-SHA3-512 | BSI TR-02102-1; ECCG 2.0 | Both recommend HKDF in general |
| Argon2id | BSI TR-02102-1; ACN 2026; RFC 9106; ANSSI R29 | Parameters are not fixed |
| Camellia-256 | CRYPTREC; NESSIE 2003 | |
| XTS mode | NIST SP 800-38E; BSI TR-02102-1 | Both cover XTS with AES. BSI attaches conditions |
| Camellia-256-XTS | None | The combination has no review (`K27`) |

**BSI and Brainpool.** RFC 5639 was written by Manfred Lochter of BSI and Johannes Merkle of secunet. [Lochter's biography](https://icmconference.org/speaker/manfred-lochter/) says he was responsible for generating and standardising the curves. BSI therefore took part in the design, and its review does not count under `K2`. ECCG includes BSI and ANSSI, so maintainers must also check `K3`.

**Advice on curves, December 2026.** Three authorities advised against elliptic curves under 384 bits, citing new cryptanalytic research. BSI says the published work is not validated and poses no acute threat:

- [BSI, 18 December 2026](https://www.bsi.bund.de/DE/Service-Navi/Presse/Alle-Meldungen-News/Meldungen/2026/KI-Modelle_Kryptografie_261215.html): where a quick move to post-quantum cryptography is not possible, replace 256-bit curves soon with curves of at least 384 bits. BSI also says that 384-bit curves could fall below its target if the results hold.
- [ANSSI, 18 December 2026](https://cyber.gouv.fr/enjeux-technologiques/cryptographie-post-quantique/), "Avis de l'ANSSI sur les courbes elliptiques et la transition post-quantique": curves of at least 384 bits as a transitional step. This summary comes from reports about the notice. The notice itself was not read.
- [NIST, 30 December 2026](https://www.nist.gov/news-events/news/2026/12/accelerating-cryptographic-algorithm-transition-timelines): curves under 384 bits are deprecated now and disallowed after 31 December 2027. Larger curves are deprecated after 31 December 2028.

All three put the move to post-quantum cryptography first. A [joint US statement](https://www.nist.gov/news-events/news/2026/12/usg-follow-joint-statement-post-quantum-cryptography) of the same day names prime-field curves other than P-384 and P-521 for faster migration. Read literally, that includes brainpoolP512r1.

- **K31.** This rule and `K32` to `K38` are a draft for test builds. **The whole format needs review by a cryptographer.** It MUST NOT protect real data. It uses ChaCha20-Poly1305, HKDF with HMAC-SHA3-512 and Argon2id from `K16`. No program chooses an algorithm, a nonce or a parameter.
- **K32.** Sealed data has this layout. Numbers are little-endian.

| Offset | Size | Field |
|---|---|---|
| 0 | 8 | `SEGLCRY2` |
| 8 | 1 | Kind of key: 1 `Seal_Key`, 2 `Password_Key` |
| 9 | 1 | Kind of content: 1 text, 2 bytes, 3 `Secret<String>`, 4 `Seal_Key` |
| 10 | 2 | Zero |
| 12 | 4 | Argon2id memory in KiB |
| 16 | 4 | Argon2id passes |
| 20 | 4 | Argon2id lanes |
| 24 | 16 | Argon2id salt |
| 40 | 32 | Fresh salt |
| 72 | 32 | Check value |
| 104 | n | Ciphertext |
| 104 + n | 16 | Poly1305 tag |

- **K33.** `header` is bytes 0 to 103 and `bound` is its first 72 bytes. For each encryption the fresh salt is 32 new random bytes. `out = HKDF-SHA3-512(key, fresh salt, "segl-crypto-2 message" || 0 || bound || context)` with 64 bytes of output. `message_key` is bytes 0 to 31 of `out` and the check value is bytes 32 to 63. The content is encrypted with ChaCha20-Poly1305 under `message_key`, a nonce of 12 zero bytes and `header || context` as additional data. As in `E2`, a new key for each encryption keeps the pair of key and nonce unique. Nothing is counted or stored, so this holds after a restart and for several programs with one key, as long as the random bytes of the operating system do not repeat.
- **K34.** Argon2id is version 0x13 with 65,536 KiB, 3 passes, 4 lanes, a 16-byte salt and 32 bytes of output, without secret or associated data. The password is used exactly as typed, without Unicode normalisation. This is taken up again before a second operating system is supported. For kind of key 1, bytes 12 to 39 are zero. For kind 2 they hold exactly these parameters and the salt of the key. Any other value is refused before memory for Argon2id or for the content is reserved.
- **K35.** A reader checks length, mark, both kinds, the zero bytes, `K34` and that the salt equals the salt of the key. Then it derives `out` and compares the stored check value with the derived one, using the constant-time comparison of the library. Only when they are equal does it decrypt. Content of kind 1 or 3 must be UTF-8 and content of kind 4 must be 32 bytes. Every failure is `Refused` and releases nothing.
- **K36.** The context is 1 to 256 bytes of UTF-8 and is not stored. Data opens only with the same context.
- **K37.** Keys, fresh salts and random bytes come from the operating system. When it fails, the call fails with `Failed` and nothing else is used. The format does not hide lengths, does not detect an older valid copy and does not name an author.
- **K38.** The check value ties sealed data to one key. ChaCha20-Poly1305 alone allows data made on purpose to open under more than one key. Here the check value comes from the same derivation as `message_key`, so data that opens under two keys would need two keys with the same 32-byte output of HKDF-SHA3-512. The derivation also covers the header fields and the context. The method follows the UtC transform in M. Bellare and V. T. Hoang, "Efficient Schemes for Committing Authenticated Encryption", EUROCRYPT 2022, Cryptology ePrint Archive 2022/268. RFC 9771 section 4.3.3 describes key commitment. This use of it needs review by a cryptographer.

### 11.9 What must change for the fixed set (draft)

| Size | Bytes |
|---|---|
| FrodoKEM-1344 public key | 21,520 |
| FrodoKEM-1344 ciphertext | 21,696 |
| FrodoKEM-1344 private key | 43,088 |
| FrodoKEM-1344 shared secret | 32 |
| brainpoolP512r1 public point, uncompressed | 129 |
| XMSS-SHAKE256_16_256 public key | 68 |
| Key identifier (`K26`) | 64 |
| XMSS-SHAKE256_16_256 signature | 2,692 |
| SHA3-512 digest | 64 |

Format 2 covers sections 9 and 10, `D1`, `D2`, `D5`, `K9`, `K10`, `J16`, `J18` and the tests in 16.4, 16.8 and 16.9. These places remain:

| Place | Needed change |
|---|---|
| 12.1, 12.2 | `openpgp` slots need a FrodoKEM part and a place for its key. `chip` depends on the chip |
| 12.3 | New `version`. Remove `aead` 2. `slots_len` of 65,536 holds at most three FrodoKEM ciphertexts. `mac` and the `data` offset change if the MAC grows to 64 bytes |
| 12.4 | HKDF-SHA3-512, HMAC-SHA3-512 and the combiner of `K19` |
| `E9`, `E10`, `E11` | Add the FrodoKEM ciphertext. OpenPGP ECDH wraps with AES-256 and SHA-512. GnuPG 2.4 writes an OCB packet by default |
| `U6` | SHA3-512 checksum |
| `U13` | Fix Argon2id parameters |
| Outside 9 to 12 | 13.1 network and token bridges, `Z2`, and a signature helper for release builds (`K28`) |
| Tests 16.5 | `E-1` to `E-15`, `U-3`, `U-4`, `U-13`, `U-14`, `U-18` |

Open conflicts: the ETSI text for CatKDF does not list the algorithms of this set (`K19`), and ordinary OpenPGP and FIDO2 tokens can't compute HMAC-SHA3-512 (`U16`). `docs/proposals/cipher-migration.md` describes them.

---

## 12. Sealed containers

> **Transition:** the fixed cipher set in sections 11.6 to 11.9 is a draft (`Z3`). Section 12 still describes the earlier design. Section 11.9 lists what must change.

Sealing is optional. A sealed container is encrypted on disk and can't be read or started until an enrolled key unlocks it. This replaces code obfuscation, because obfuscated code can still be copied and analysed.

File extension: `.sbxs`. All integers are little-endian, except a nonce field that this section says is big-endian.

### 12.1 Sealing policy

The device owner writes the policy when installing. It isn't part of the container, so the publisher's signature stays valid.

```toml
# seal.toml
pin = true
touch = true
on_removal = "lock"          # keep, lock or halt

[[slot]]
id = "daily"
type = "openpgp"
key_id = "<key identifier>"

[[slot]]
id = "device"
type = "chip"

[[slot]]
id = "paper"
type = "recovery"

[unlock]
any_of = [["daily", "device"], ["paper"]]
```

Any one group in `any_of` opens the container, and every slot in that group is needed. In this example, the daily token works only together with this device's chip, and the recovery key works by itself.

`seal.toml` is UTF-8 with LF line endings. A reader MUST refuse any other encoding, an unknown key, or a value outside the table.

| Field | Type | Allowed values | Default | Error |
|---|---|---|---|---|
| `pin` | bool | `true` or `false` | `true` | Refuse the file |
| `touch` | bool | `true` or `false` | `true` | Refuse the file |
| `on_removal` | string | `keep`, `lock` or `halt` | `lock` | Refuse the file |
| `slot.id` | string | Non-empty ASCII, unique | None. Required | Refuse the file |
| `slot.type` | string | `openpgp`, `fido2`, `chip` or `recovery` | None. Required | Refuse the file |
| `slot.key_id` | string | Key identifier text from `K26` | Optional | Refuse a bad identifier |
| `slot.key` | string | Chip key name | Required for `chip` | Refuse the file |
| `unlock.any_of` | array of arrays of slot ids | Each id names a slot | None. Required | Refuse the file |

A `chip` slot MUST name `key`. A `recovery` slot has no extra field.

- **E13.** A `fido2` slot uses P-256, so it MUST NOT be the only slot in a group. Every group with a `fido2` slot also needs a slot of another type. A policy that breaks this is refused, and a sealed file that breaks it is `L-SEAL`.

### 12.2 Slot types

| Type | Example | Slot secret | Proves a person is present |
|---|---|---|---|
| `openpgp` | Nitrokey 3, or a Baochip-1x running OpenPGP card firmware such as Galdralag | 32 random bytes encrypted to the token's key | Yes, with PIN and touch |
| `fido2` | Nitrokey 3 and other tokens with `hmac-secret` | Output of `hmac-secret` for this slot's salt | Yes, with PIN and touch |
| `chip` | TPM 2.0, Baochip-1x key slots | Key released by the chip after a verified boot | No |
| `recovery` | Printed key kept offline | 32 random bytes | No |

- On the Nitrokey 3, the [OpenPGP card uses the secure element but works only over USB, while FIDO2 also works over NFC but doesn't use the secure element](https://docs.nitrokey.com/nitrokey3/features).
- A `chip` slot by itself doesn't protect a stolen device, because the device can still unlock itself.
- The Baochip-1x developer signing key is [published, and accepted until it is revoked with `lockdown`](https://github.com/betrusted-io/xous-core/blob/dev/README-baochip.md). A `chip` slot MUST NOT be created before that.

**Post-quantum:** an `openpgp` slot needs a FrodoKEM part (`K13`). A `fido2` slot stores no public-key ciphertext on disk, but its protocol uses P-256 (`E13`).

### 12.3 File format

| Offset | Size | Field | Value |
|---|---|---|---|
| 0 | 8 | `magic` | ASCII `SEGLSEA1` |
| 8 | 2 | `version` | 1 |
| 10 | 2 | `aead` | 1 = ChaCha20-Poly1305, 2 = AES-256-GCM |
| 12 | 4 | `chunk` | 65,536 |
| 16 | 8 | `padded_len` | Length of the padded plaintext |
| 24 | 4 | `slots_len` | At most 65,536 |
| 28 | 4 | `reserved` | 0 |
| 32 | 32 | `salt` | Random |
| 64 | `slots_len` | `slots` | Deterministic CBOR, see below |
| 64 + `slots_len` | 32 | `mac` | HMAC-SHA-256 |
| 96 + `slots_len` | Rest | `data` | Encrypted chunks |

```cddl
slots = {
  "format":     "segl-seal-1",
  "pin":        bool,
  "touch":      bool,
  "on_removal": "keep" / "lock" / "halt",
  "slots":      [+ slot],
  "groups":     [+ group]
}
slot = { "id": tstr, "type": "openpgp", ? "key_id": bstr .size 64, "message": bstr, ? "presence": true }
     / { "id": tstr, "type": "fido2", "credential": bstr, "salt": bstr .size 32, ? "presence": true }
     / { "id": tstr, "type": "chip", "key": tstr }
     / { "id": tstr, "type": "recovery" }
group = { "slots": [+ tstr], "wrapped": bstr .size 48 }
```

### 12.4 Encryption

`HKDF(secret, info)` means HKDF-SHA-256 with `salt` from the header and a 32-byte output. `||` joins bytes.

```text
data_key    = 32 random bytes
payload_key = HKDF(data_key, "segl-seal-1 payload")
header_key  = HKDF(data_key, "segl-seal-1 header")

For each group g, numbered from 0:
   joined  = secrets of its slots, joined in the order listed
   kek     = HKDF(joined, "segl-seal-1 group" || u32(g))
   wrapped = AEAD(kek, nonce = 12 zero bytes, data_key)
             written as ciphertext || 16-byte tag

mac         = HMAC-SHA-256(header_key, bytes 0 to 64 + slots_len)

plaintext   = u64(length of .sbx) || .sbx || zero padding
              up to a multiple of 65,536
chunk i     = AEAD(payload_key, nonce_i, plaintext chunk i)
nonce_i     = i as 11 bytes, big-endian || last
              (last = 1 for the final chunk, otherwise 0)
```

- **E1.** The additional authenticated data is empty in every AEAD call.
- **E2.** `data_key` and `salt` MUST be new whenever the container content or the set of groups changes. This keeps every key and nonce pair unique.
- **E3.** Removing a slot re-encrypts the whole file. A copy made earlier can still be opened with the old slot.
- **E4.** The final chunk MUST be marked as last, and nothing may follow it.
- **E5.** Leaving out `key_id` hides which key opens the slot. The loader then tries each connected token.
- **E6.** Sealing never replaces signing. After decryption, the loader continues from step 1 with the inner container.
- **E7.** `u32(g)` and `u64(length of .sbx)` are little-endian.
- **E8.** Each payload chunk is AEAD ciphertext followed by a 16-byte tag. A reader MUST refuse any other layout.
- **E9.** A `slots` value that does not match the CDDL, including an unknown key, is refused with `L-SEAL`.
- **E10.** An OpenPGP slot `message` is binary, not ASCII-armored. It holds exactly one encrypted session key packet and one integrity-protected data packet. Inside is one binary literal packet with exactly 32 bytes, an empty file name and a zero date. Compression, signatures and extra packets are refused.
- **E11.** For a version 4 key, the session key packet is PKESK version 3 and the data packet is SEIPD version 1. For a version 6 key, the session key packet is PKESK version 6 and the data packet is SEIPD version 2. These pairs come from RFC 9580. Any other pair is refused.
- **E12.** `presence` is covered by the header `mac`.

### 12.5 Unlocking and locking

1. The verified loader reads the header and asks for the tokens of one group.
2. The user enters the PIN and touches the token.
3. The loader derives `kek`, unwraps `data_key` and checks `mac`. If the check fails, it stops.
4. It decrypts to memory, never to disk, and checks every chunk before using it.
5. It verifies and starts the inner container.

- **U1.** `lock` suspends the container and wipes `data_key` and the keys derived from it. `halt` ends the process and wipes its memory. `keep` does nothing.
- **U2.** Presence is checked by having the token answer a random challenge. Seeing a USB device isn't enough. Loss MUST be noticed within 2 seconds.
- **U3.** Wrong PINs are counted by the token, not by the loader.
- **U4.** Decrypted memory MUST NOT be written to unencrypted swap, crash dumps or hibernation files.
- **U5.** At least two groups that share no slot are required. A single group needs `--allow-single-group`.
- **U6.** A recovery key is shown once and isn't stored. The encoded bytes are the 32 key bytes followed by the 3 checksum bytes. The checksum is the first 3 bytes of SHA-256(`"segl-recovery-1"` || key). Those 35 bytes are encoded with the RFC 4648 Base32 alphabet, without padding, which gives 56 characters. A writer prints 14 groups of 4 characters, separated by spaces. Readers accept lower case and ignore spaces and hyphens, and refuse everything else.
- **U7.** Unlocking needs the PIN and touch when `pin` or `touch` is true. Later presence checks need neither.
- **U8.** The loader reacts to a USB removal event at once. It also sends a new random 32-byte challenge every second and allows 500 ms for the answer. Together these MUST meet the 2-second limit in `U2`.
- **U9.** Withdrawn. Not reused.
- **U10.** Withdrawn. Not reused.
- **U11.** Withdrawn. Not reused.
- **U12.** Withdrawn. Not reused.
- **U13.** The software token is for tests only. It is an OpenPGP key in a file, protected with Argon2id. A release loader refuses it (`L18`).
- **U14.** Presence checks use HMAC-SHA3-512. At unlock, the loader and the token both derive `presence_secret = HKDF-SHA3-512(slot secret, "segl-presence-2 key")` with the header `salt` and a 64-byte output. It is kept only in memory and wiped at `lock`.
- **U15.** Every challenge is new and random. The answer is HMAC-SHA3-512(`presence_secret`, `"segl-presence-2"` || challenge). The loader compares it in constant time.
- **U16.** The token computes the answer itself. Ordinary OpenPGP and FIDO2 tokens have no such command, so they can't answer `U15` today.
- **U17.** `segl seal` writes `"presence": true` when the token can answer `U15`. A group without such a slot can only use `on_removal = "keep"`. Any other `on_removal` is refused.

> ⚠️ If every token and recovery key is lost, the data can't be recovered.

### 12.6 Limits

- **Loader and prompt:** these can be signed but not encrypted. On Linux, combine sealing with LUKS2, which [supports FIDO2 tokens and recovery keys](https://man7.org/linux/man-pages/man1/systemd-cryptenroll.1.html).
- **Fake prompt:** without secure boot, a changed loader could capture the PIN.
- **Locked, not off:** with `lock`, code and data already in memory stay there. Use `halt` when theft is the concern.
- **Unattended servers:** a server that needs a token can't restart by itself unless the token stays plugged in, which removes most of the theft protection.

### 12.7 Encrypted disks with a key holder (draft)

This section is a draft (`Z3`). No firmware and no disk service exist. `docs/proposals/encrypted-disks.md` explains the design and the protocol.

#### Parts

- **DK1.** The key holder is a Baochip-1x or a similar chip. It keeps the GnuPG private key only in volatile memory, in one fixed area. The loading device sends that key over USB or serial and can then be removed. The host is the Linux computer with the LUKS2 disk.
- **DK2.** Linux does the disk encryption with LUKS2 and dm-crypt, using Camellia-256 in XTS mode and Argon2id (`K16`). Segl does not replace it.

#### Loading the key

- **DK3.** The USB controller of the Baochip-1x works only as a [USB device](https://baochip.github.io/baochip-1x/ch05-00-usb.html), so it can't read a USB stick. The loading device MUST be the USB host, or use serial. The key holder MUST keep power when the loading device is removed.
- **DK4.** The loading device and the host are each paired with the key holder before use. Pairing stores each side's identity on the other side and records the role. Both sides check each other on every connection. The key and the password travel only inside a connection encrypted to the key holder, because USB and serial can be listened to. That connection follows `K13` and `K16`.
- **DK5.** The key is a password-protected private key exported by ordinary GnuPG. The user enters the password on the loading device. The loading device sends the protected key and the password inside the protected connection, and the key holder opens the key. The password MUST NOT be sent unprotected or stored.
- **DK6.** The key holder compares the key's identifier (`K26`) with its stored policy and refuses any other key. After a successful load it reports that the loading device can be removed. No command returns the private key.

#### Unlocking

- **DK7.** Each disk has its own random 64-byte secret as LUKS2 passphrase. It is stored only as an OpenPGP message encrypted to the GnuPG key. Ordinary GnuPG MUST be able to make and open that message.
- **DK8.** The host sends the message to the key holder. The key holder decrypts it and returns the 64 bytes only over a protected connection to a paired host. It refuses a message that is changed, has another content length, or arrives in a repeated or cut frame.
- **DK9.** The host passes the secret to `cryptsetup` through a pipe, read as a key file of exactly 64 bytes. The secret MUST NOT be written to disk, a command line, an environment variable or a log, and is wiped after use.
- **DK10.** Every disk MUST have a second, separate recovery key slot. Its passphrase does not depend on the GnuPG key or the key holder, and opens the disk without Segl, the key holder or GnuPG.
- **DK11.** The OpenPGP message alone is only as strong as its brainpoolP512r1 key and is not safe against a quantum computer. Before real use, the message MUST be wrapped in a second layer that uses FrodoKEM-1344-SHAKE, as the proposal describes. The format of that layer is open. Without the layer, only tests are allowed.

#### Erasing

- **DK12.** The key is lost when the key holder loses power. The key holder MUST also erase it on reset, on a lock command and at the first tamper or glitch alarm. Boot code MUST wipe the same area before other software starts. After an alarm the key holder accepts no key until it is reset.

Today's Baochip-1x does not do this. In the [Xous firmware read on 2 January 2027](https://github.com/betrusted-io/xous-core/blob/master/libs/bao1x-hal/src/hardening.rs), glitch sensors raise an interrupt, or a reset in paranoid mode, and the handler does not erase RAM. Outside paranoid mode it ignores up to 16 alarms since boot and then halts. In paranoid mode it erases stored secrets only after more than 127 recorded attacks. The same file notes that a slow power-off can cause about 10 alarms. `DK12` needs new firmware.

#### Loss of the key holder

- **DK13.** While a disk is open, Linux keeps the disk key in the computer's memory. The key holder can't protect that copy.
- **DK14.** The host checks every second, over the protected connection, that the key holder is present and still holds its key. Two missed checks in a row count as loss.
- **DK15.** The policy for each disk chooses `keep`, `suspend` or `shutdown`. `keep` leaves the disk open. `suspend` runs `cryptsetup luksSuspend`, which wipes the key from kernel memory and blocks all access. Cached file contents and file system metadata can remain. `shutdown` starts an orderly shutdown and forces power off if the computer is still running after 30 seconds. The default is `suspend` for a data disk and `shutdown` for a system disk.
- **DK16.** A disk that holds `cryptsetup`, the disk service or the running system MUST NOT be suspended. A policy that asks for it is refused. For such a disk use `shutdown`.

#### Language support (planned)

- **DK17.** The permission `disk.control(name => "<disk>")` names one disk. Unlike `A2`, the argument is required. The administrator maps each name to a disk on the host.
- **DK18.** A small separate service does the privileged work. A normal program gets no access to device-mapper. The service checks the caller's permission and never returns a key.
- **DK19.** The planned interface:

```segl
container Encrypted_Disk version 0.1.0
   profile server

type Disk_State is enum
   Closed
   Open
   Suspended
end

type Disk_Error is enum
   Unknown_Disk
   Denied
   Wrong_State
   No_Key_Holder
   Not_Allowed
   Failed
end

fn unlock(name: str) -> Result<(), Disk_Error>
fn suspend(name: str) -> Result<(), Disk_Error>
fn resume(name: str) -> Result<(), Disk_Error>
fn close(name: str) -> Result<(), Disk_Error>
fn state(name: str) -> Result<Disk_State, Disk_Error>
end
```

The functions belong to a service named `Encrypted_Disk`. `unlock` goes from `Closed` to `Open`, `suspend` from `Open` to `Suspended`, `resume` back, and `close` from either to `Closed`. Another transition is `Wrong_State`. Suspending a system disk is `Not_Allowed`.

- **DK20.** The interface is planned. The broker of section 14.9 does not grant `disk.control`, and `seglc` refuses it.

---

## 13. Bridges, targets and hardening

### 13.1 Bridges

A bridge is declared in Segl and implemented as a separate program for each target. That program may be written in Rust. It runs in its own process (`R1`). It is not part of compiling a Segl program. Compiling a Segl program does not use `rustc`.

This is a fragment. It is not a complete container file. Step 6 wraps a fragment as `container body Fragment` ... `end` before the parse check.

```segl
bridge Usb_Device
   requires usb.device(class => "hid")
   fn send(report: &[u8; 64]) -> Result<(), Usb_Error>
   fn receive(timeout: Duration) -> Result<[u8; 64], Usb_Error>
end
```

```text
bridges/usb_device/
├── xous-rv32/        Rust crate
├── linux/            Rust crate
└── tests/            one shared test suite
```

| Bridge | Common interface | Xous | Linux |
|---|---|---|---|
| GUI | Labels, buttons, text and secret input, lists, images | Native graphics server | Slint or egui |
| USB | HID, serial and smartcard classes | USB service | `nusb`, or gadget mode on devices |
| Network | TCP, UDP and TLS 1.3 | Network service, if the board has one | Sockets with `rustls` |
| Token | OpenPGP card, FIDO2 | See section 18 | PC/SC and hidraw |
| Secure boot | Boot state, version counters, attestation | On-chip key slots and counters | UEFI state and TPM 2.0 |

- **R1.** Each bridge runs as a service in its own process.
- **R2.** The bridge declaration is the interface. The bridge program implements that interface. The Segl compiler does not generate Rust for a bridge.
- **R3.** A bridge MUST check every length and value from outside before passing it on.
- **R4.** `unsafe` is allowed only in bridge crates, in the compiler runtime library, in the loader `tools/segl-loader` and, in test builds, in `segl-crypto-broker` and `segl-crypto-vectors` (`J74`, `J80`). Those two use it only to call Botan. The runtime uses it only for system calls, start-up and memory. The loader uses it only for system calls and process start, including the shared sandbox code for the signature helper (`J33`). Every block needs a `// SAFETY:` comment, and the build runs with Clippy's `undocumented_unsafe_blocks` as an error.
- **R5.** A bridge that contains `unsafe` is listed in `unsafe_bridges`.
- **R6.** A bridge that is missing for a target is a compile error.
- **R7.** The secure boot bridge can't change boot keys or turn off verification.
- **R8.** Text typed into a secret input reaches the container only as `Secret<String>`.

### 13.2 Targets

| Segl target | Machine code | Isolation |
|---|---|---|
| `xous-rv32` | Not produced by Cranelift. Xous needs a later generator. | Xous processes |
| `linux-x86_64` | x86-64 | Namespaces, seccomp, Landlock |
| `linux-arm64` | ARM64 | Namespaces, seccomp, Landlock |
| `linux-rv64` | RISC-V 64 | Namespaces, seccomp, Landlock |

`usize` is 32 bits on `xous-rv32` and 64 bits on the three Linux targets. Loaders for `linux-arm64` and `linux-rv64` come after the x86-64 loader. They are not a separate step in section 17.

Linux builds are statically linked, position-independent ELF files (`L16`). The Xous image format is not settled by a cited source in this draft.

Xous hosted mode is for development only. The loader reports that isolation is unavailable, and release containers do not run in it.

Cranelift supports x86-64, ARM64 and RISC-V 64. It does not support 32-bit RISC-V. A later machine-code generator can be added for `xous-rv32`. Systems without an MMU are outside version 1. The first compiler target is `linux-x86_64` only.

### 13.3 Hardening

These are on by default. Turning off H3 or H4 is recorded in `hardening_off`. The others can't be turned off.

The Cranelift documentation read on 1 January 2027 is `cranelift-codegen` 0.139.1 on docs.rs, and the Cranelift site. That documentation names position-independent code (`is_pic`), stack probes (`enable_probestack`), ARM64 pointer authentication (`sign_return_address`) and ARM64 branch target identification (`use_bti`). It does not name CET, stack canaries, address randomisation or RELRO. `cranelift-object` writes object files. Linking is a separate step.

`seglc` builds unsigned `linux-x86_64` programs. The notes below say what was observed in those programs. They are not a claim about release builds.

- **H1.** Memory is never writable and executable at the same time. This is a property of the finished binary. In the inspected `seglc` output, no segment was both writable and executable.
- **H2.** Range, bounds, overflow and contract checks stay on in release builds. Each check is a SIR instruction (`V5`).
- **H3.** Linux builds use address randomisation, full RELRO and stack protection where the toolchain supports it. Cranelift documents stack probes and position-independent code. It does not document stack canaries, address randomisation or RELRO. `seglc` output is position-independent and uses stack probes. It has no stack canaries. The linker marks a RELRO segment, but the runtime does not make it read-only.
- **H4.** Control-flow protection is used where the CPU and toolchain support it: CET on x86-64, and PAC and BTI on ARM64. Cranelift documents PAC and BTI for ARM64. The x86-64 settings document no CET option. The first target is `linux-x86_64`, so H4 is not supported there yet.
- **H5.** A process starts with only its listed permissions and can't gain more.
- **H6.** Crash reports and logs never include secrets.
- **H7.** Release builds are reproducible. The same source and toolchain give identical files. Two runs of `seglc build` on one computer gave identical files. Release builds do not exist yet.

---

## 14. Compiler, GPU acceleration and tools

### 14.1 Compiler stages

| Stage | Input | Output |
|---|---|---|
| 1. Lex | Source | Tokens with positions |
| 2. Parse | Tokens | Syntax tree |
| 3. Resolve | Syntax tree, dependency specifications | Names linked to declarations |
| 4. Check | Resolved tree | Types, contracts, permissions, stack use |
| 5. Lower | Checked tree | SIR |
| 6. Check ownership | SIR | SIR whose moves and borrows follow section 6.1 |
| 7. Generate | Checked SIR | Machine code for the target |
| 8. Link | Machine code, runtime | Native program |
| 9. Pack | Builds, assets | `.sbx` file |

Stages 1 to 6 SHOULD be written in Rust with no `unsafe`. The first target is `linux-x86_64`. The machine-code generator is Cranelift, kept behind a small interface so that another generator can be added later. Cranelift does not support `xous-rv32`. `seglc` MUST NOT start `rustc`.

### 14.2 Intermediate representation

SIR is the Segl intermediate representation. Every value, type, block, branch, call, move, borrow, drop, check and fault has a source position. A position is a file name, a line and a column, starting from 1.

A SIR program is a list of functions. It also lists its protected objects, each with the function that builds its start value, its tasks, each with its function, stack size and priority, its channels, each with its type and capacity, and its permissions. Each function has a name, typed parameters, a return type, local slots, and a list of blocks. Each block has a name and a list of instructions. The last instruction of a block is a branch, a jump, a return or a fault.

#### Types

SIR types are: unit, `bool`, each integer type, `f32`, `f64`, a range type with its low and high bounds, a `new` type, a record with named fields, an enum with named variants, `[T; N]`, `&[T]`, `&mut [T]`, `Option<T>`, `Result<T, E>`, `&T`, `&mut T`, `Vec<T>`, `String`, `str`, `Duration` and `Instant`. Only `Option` and `Result` may contain a reference in version 1 (`M30`).

#### Values

A value is a constant, a parameter, a local slot, or the result of an earlier instruction in the same function. A constant integer takes the type SIR records for it (`T21`).

#### Instructions

Each instruction names its result slot when it produces a value, and the source position.

| Instruction | Meaning |
|---|---|
| `const` | A constant value |
| `load` | Read a local slot or a borrowed place |
| `store` | Write a place. A range store comes after its `check_range` |
| `add`, `sub`, `mul`, `div`, `rem` | Arithmetic. Overflow uses `check_overflow`. Division and remainder use `check_divzero` |
| `fadd`, `fsub`, `fmul`, `fdiv`, `fneg` | Floating-point arithmetic (`T28` to `T30`). `fdiv` uses `check_divzero` |
| `and`, `or`, `not`, `cmp` | Boolean and comparison |
| `field` | Name a record field |
| `index` | Name an array, slice or `Vec` element. Comes after its `check_bounds`, except for `Vec.get` (`V13`) |
| `call` | Call a function with moved or borrowed arguments |
| `locked` | Call a function of a protected object while holding its lock (`P2`). The object is the first argument |
| `now` | Read the monotonic clock (`T39`) |
| `tick` | Wait for the next planned start of `loop every` and give that start (`P8`, `P28`) |
| `send` | Move a value into a channel or wait. Gives `Result<(), Channel_Error>` and drops the value after a timeout |
| `receive` | Take a value out of a channel or wait. Gives `Result<T, Channel_Error>` |
| `select` | Wait until one of several channels holds a message, at most for a `Duration` from a given `Instant`. Gives its index, or their number after the timeout. A `receive` with timeout 0 follows, and `select` runs again when another task took the message |
| `io` | One call of `Console` or `Storage` (`T42`). Gives `Result<T, Io_Error>`. In test builds also one call of `Crypto`, which gives `Result<T, Crypto_Error>` and may borrow secrets only in the places that `T53` and `T54` name |
| `move` | Move a value. The old place is unusable |
| `borrow` | Make `&T` |
| `borrow_mut` | Make `&mut T` |
| `drop` | Drop a value that still owns its data (`M5`, `M18`) |
| `jump` | Go to one block |
| `branch` | Go to one of two blocks on a `bool` |
| `return` | Leave the function |
| `check_range` | Fault `F-RANGE` if the value is outside the range |
| `check_overflow` | Fault `F-OVERFLOW` if the operation overflowed |
| `check_divzero` | Fault `F-DIVZERO` if the divisor is zero |
| `check_bounds` | Fault `F-BOUNDS` if the index is outside the length |
| `check_pre` | Fault `F-PRE` if the `pre` value is false |
| `check_post` | Fault `F-POST` if the `post` value is false |
| `check_invariant` | Fault `F-INVARIANT` if the invariant is false |
| `check_assert` | Fault `F-ASSERT` if the `assert` value is false |
| `fault` | End the process with a fault code and the source position (`F2`, `F3`) |

A `?` on `Result` or `Option` becomes a branch on the constructor and a return of the error or `None` (`G12`). It is not a fault.

Ownership is checked on SIR, not on the source tree (section 6.1).

A check comes before the operation it guards. Every check MUST be its own instruction. A later stage MUST NOT remove a check unless `C2` allows it. If `C2` removes a check, SIR still records that the check was proved.

- **V1.** Withdrawn. Not reused.
- **V2.** Withdrawn. Not reused.
- **V3.** Withdrawn. Not reused.
- **V4.** Every error, fault and SIR instruction names its Segl source position.
- **V5.** Every range, overflow, division, bounds, contract and `assert` check is its own SIR instruction.
- **V6.** The same source, compiler version and backend version give identical SIR, identical machine-code files and identical error messages.

### 14.3 Compiler errors

| Code | Meaning |
|---|---|
| `E0001` | Syntax error |
| `E0002` | Forbidden character in source |
| `E0101` | Unknown name |
| `E0102` | Duplicate declaration |
| `E0201` | Type mismatch |
| `E0202` | Constant outside its range |
| `E0203` | `match` doesn't cover every case |
| `E0204` | Unused `Result` |
| `E0205` | Invalid record layout |
| `E0206` | Mixed `|`, `^` and `&` without parentheses |
| `E0207` | Invalid fixed-point delta |
| `E0208` | Missing profile |
| `E0301` | Use after move |
| `E0302` | Conflicting borrows |
| `E0303` | Reference outlives its value |
| `E0304` | `Secret.new` of a named `Copy` variable |
| `E0305` | `Secret<T>` passed to output or turned into text (`M21`) |
| `E0401` | Contract has side effects |
| `E0402` | Body doesn't match the specification |
| `E0403` | `old(x)` where `x` is not `Copy` |
| `E0404` | Contract change without a new major version |
| `E0405` | Extra or wrongly named `.segl` file in the top folder |
| `E0501` | Recursion in the `embedded` profile |
| `E0502` | Stack use too large or unknown |
| `E0503` | Blocking call in a protected object |
| `E0504` | Priority outside 1 to 31 |
| `E0601` | Missing permission |
| `E0602` | Bridge missing for a target |
| `E0603` | Library permission not listed by the user |
| `E0604` | Invalid or missing permission argument (`A12`) |
| `E0701` | Dependency doesn't match `segl.lock` or its signer |
| `E0702` | Cyclic dependency |
| `E0801` | Algorithm not `active` in the registry |
| `E0901` | Missing `main` |
| `E0902` | More than one `main` |
| `E0903` | `main` has parameters or a wrong return type |
| `E0904` | `main` in a library |
| `E1001` | Source file larger than the compiler accepts |
| `E1002` | Nesting deeper than the compiler accepts |
| `E1003` | Value larger than the compiler accepts |
| `E1004` | Type nested deeper than the compiler accepts |
| `E1005` | Too many, too deep or too large copies of generics (`T37`) |
| `E1006` | Function or program too large for code generation |
| `E1101` | Packing refused: build record or program missing or malformed (`J16`, `J18`) |
| `E1102` | Packing refused: build record does not match (`J18`) |
| `E1103` | Packing refused: program is not an ELF file for the target (`J18`) |
| `E1104` | Packing refused: this kind of container is not supported (`J19`, `J21`) |
| `E1105` | Packing refused: invalid source tree, manifest or output path (`J18`, `J19`) |
| `W0001` | Permission argument omitted |

### 14.4 GPU-accelerated compilation (optional)

`segl build --accel gpu` lets the compiler run suitable stages on a GPU. Published research has shown [lexing, parsing and semantic analysis](https://theses.liacs.nl/pdf/2020-2021-VoetterRobin.pdf) and [code generation](https://theses.liacs.nl/pdf/2020-2021-HuijbenMarcel.pdf) running on GPUs.

| Stage | On the GPU | Why |
|---|---|---|
| Lexing | Yes | The same small task repeated over the source text |
| Parsing | Yes | Possible with a grammar suited to parallel parsing |
| Name lookup and simple type checks | Optional | Parallel for each function |
| SHA3-512 of many files | Yes | Each file is independent |
| Ownership checking, SIR checks, machine-code generation | No | These stages stay on the CPU in this draft |
| Signing, sealing, key handling | **Never** | GPU memory isn't protected well enough for secrets |

- **GA1.** The CPU compiler is the reference. GPU support is optional for a conforming implementation.
- **GA2.** Both MUST produce identical output files and identical error messages.
- **GA3.** If no suitable GPU is found, or a GPU stage fails, the compiler falls back to the CPU and says so.
- **GA4.** Hashes in a release manifest are recomputed on the CPU before signing.
- **GA5.** The recommended interface is Vulkan compute through `wgpu`, so that it isn't tied to one manufacturer.
- **GA6.** The compiler uses the GPU only above a size threshold, because copying data to the GPU costs time on small projects.

**Expected gain:** lexing, parsing and hashing can run on a GPU. Ownership checking and machine-code generation stay on the CPU in this draft. The GPU option is optional. It MUST give the same output as the CPU (`GA2`). GPU support is not built yet.

Running Segl programs themselves on a GPU is a different feature and isn't part of version 1.

### 14.5 Commands

`seglc` is the compiler. It has the commands `new`, `check`, `emit-sir`, `test`, `build` and `lock`. `segl` and `segl-test` have the container commands. In the table, `segl` stands for both programs unless a row says otherwise.

| Command | Purpose |
|---|---|
| `seglc new <name>` | Create a project |
| `seglc check [--previous <specification file>]` | Run stages 1 to 6. `--previous` also checks `C6` |
| `seglc emit-sir` | Run stages 1 to 6 and write the SIR |
| `segl build [--target T] [--accel gpu]` | Run stages 1 to 8 |
| `seglc test` | Run `test` blocks and files in `tests/` |
| `seglc lock <folder> --policy <p> --root-key <k> --library <file>... [--allow-new-signer <name>]... [--allow-downgrade <name>]...` | Test build only. Write `segl.lock` (`J57`) |
| `seglc rebuild <folder> --container <file> --policy <p> --root-key <k> [--library <file>]...` | Test build only. Build again and compare with a container (section 14.11) |
| `segl pack` | Create an unsigned `.sbx` with purpose `release` |
| `segl manifest <file>` | Write out the bytes that the OpenPGP part signs (`K17`) for an external signing tool |
| `segl sign <file> --key <key id> [--state <folder>]` | Test build only. Sign a test container with a listed test key |
| `segl attach <file> <sig>` | Add one signature entry with both parts (section 9.2) |
| `segl verify <file> --policy <p> --root-key <k> [--target T]` | Do steps 1, 2a, 3, 4, 5, 7 and 8 without starting |
| `segl verify-source <folder> --container <file> --policy <p> --root-key <k>` | Check the container, then compare an unpacked source tree with the signed `source_hash` |
| `segl run <file> --policy <p>` | Verify and start |
| `segl-test run <file> --policy <p> --root-key <k> [--area <name>=<folder>]...` | Test build only. Verify and start a program in a sandbox (sections 14.7 and 14.9) |
| `segl seal <file> --policy <seal.toml> [--out <file>] [--force] [--allow-single-group]` | Add encryption |
| `segl unseal <file> [--out <file>] [--force]` | Remove encryption |
| `segl slot add <file> --policy <seal.toml> --slot <id> [--force]` | Add an unlock slot |
| `segl slot list <file>` | List unlock slots |
| `segl slot remove <file> --slot <id> [--out <file>] [--force]` | Remove an unlock slot |

Exit codes: 0 success, 1 compile or test failure or a failed program end, 2 wrong usage, 3 verification refused, 4 unlock failed, 5 internal error. `seglc rebuild` adds 6 and 7 (`J66`). With `--json`, results are written as one JSON object per line.

- **J1.** `seglc new <name>` creates the layout in section 8.1 for a program, with `kind = "program"` and an empty `main`. `<name>` is the container name (`T17`). The project has `segl.toml` with the target `linux-x86_64`, a specification file with version `0.1.0` and `profile server`, a body file, and empty `tests/` and `assets/` folders. It has no `segl.lock` and no `bridges/`. An invalid name or an existing folder is exit code 1, and nothing is overwritten.
- **J2.** `seglc build` without `--target` builds every target in `segl.toml`.
- **J3.** `segl pack` writes `<folder-name>.sbx` in the project folder. A test build writes purpose `test`. A release build writes purpose `release`. There is no option to choose the purpose. The packed file is unsigned. Verify refuses it.
- **J4.** A missing required option is exit code 2.
- **J10.** `segl-test` prints `TEST BUILD - NOT FOR RELEASE` to standard error on every run, and shows `test` in its version.
- **J11.** `sign` refuses a container whose purpose is not `test`, and a key that is not listed. `attach` in each program refuses a container with the other purpose.
- **J12.** The release program has no `sign` command. An unknown command is exit code 2.
- **J13.** Verification refusal, including `L-PURPOSE` and `L-SOURCE`, is exit code 3.
- **J14.** `segl verify-source` requires `--container`, `--policy` and `--root-key`. A missing required option is exit code 2. Test and release builds apply the same purpose and algorithm rules as `verify`.

### 14.5.1 Seal and slot commands

A PIN or recovery key MUST NOT be accepted as an argument or an environment variable (`J8`). Seal and slot commands prompt on the terminal. They do not read a PIN or recovery key from redirected standard input (`J9`). An existing output file is never overwritten unless `--force` is given.

#### `segl seal`

| Item | Rule |
|---|---|
| `<file>` | Required. Path of the `.sbx` file to seal. |
| `--policy <seal.toml>` | Required. Sealing policy from section 12.1. |
| `--out <file>` | Optional. Default: `<file>.sbxs`. |
| `--force` | Optional. Default: absent. Without it, an existing output file is refused. |
| `--allow-single-group` | Optional. Default: absent. Required when the policy has one group (`U5`). |
| Prompt | For each slot in a chosen group: ask for the token if needed, then the PIN when `pin` is true, then touch when `touch` is true. A recovery slot is created by the tool. |
| Output | Writes the sealed file. If a recovery slot was created, prints the recovery key once in the form in `U6`. Prints the output path. |
| Exit 0 | Sealed file written. |
| Exit 2 | Missing argument, bad `seal.toml`, refused group rule, existing output without `--force`, or a PIN or recovery key given as an argument or environment variable. |
| Exit 4 | Token, PIN or unlock step failed. |
| Exit 5 | Internal error. |

#### `segl unseal`

| Item | Rule |
|---|---|
| `<file>` | Required. Path of the `.sbxs` file. |
| `--out <file>` | Optional. Default: `<file>` with a trailing `.sbxs` replaced by `.sbx`. If `<file>` does not end in `.sbxs`, `--out` is required. |
| `--force` | Optional. Default: absent. |
| Prompt | Ask which group to use when more than one group can be tried. Then prompt for that group's tokens, PIN and touch as the sealed header requires. A recovery group prompts for the recovery key. |
| Output | Writes the inner `.sbx`. Prints the output path. |
| Exit 0 | Inner container written. |
| Exit 2 | Missing argument, missing default output name, or existing output without `--force`. |
| Exit 4 | Unlock failed. |
| Exit 5 | Internal error. |

#### `segl slot add`

| Item | Rule |
|---|---|
| `<file>` | Required. Path of the `.sbxs` file. |
| `--policy <seal.toml>` | Required. The policy MUST contain the slot named by `--slot`. |
| `--slot <id>` | Required. Slot id to add. |
| `--force` | Optional. Default: absent. The command rewrites `<file>` only when `--force` is given. Without `--force` it refuses to overwrite. |
| Prompt | Unlock with one current group, then enroll the new slot. |
| Output | Rewrites the sealed file (`E3`). Prints the slot id. |
| Exit 0 | Slot added. |
| Exit 2 | Missing argument, unknown slot id, slot already present, or rewrite without `--force`. |
| Exit 4 | Unlock or enrollment failed. |
| Exit 5 | Internal error. |

#### `segl slot list`

| Item | Rule |
|---|---|
| `<file>` | Required. Path of the `.sbxs` file. |
| Prompt | None. Slot ids and types are in the unencrypted `slots` value. |
| Output | One line per slot: the slot id, a space, and the slot type. |
| Exit 0 | List written. |
| Exit 2 | Missing argument. |
| Exit 3 | The file is not a readable sealed container. |
| Exit 5 | Internal error. |

#### `segl slot remove`

| Item | Rule |
|---|---|
| `<file>` | Required. Path of the `.sbxs` file. |
| `--slot <id>` | Required. Slot id to remove. |
| `--out <file>` | Optional. Default: rewrite `<file>`. |
| `--force` | Optional. Default: absent. Required to overwrite an existing output file, including a rewrite of `<file>`. |
| Prompt | Unlock with one remaining group. |
| Output | Writes the re-encrypted file (`E3`). Prints the slot id. |
| Exit 0 | Slot removed. |
| Exit 2 | Missing argument, unknown slot id, removal that would leave no group, or overwrite without `--force`. |
| Exit 4 | Unlock failed. |
| Exit 5 | Internal error. |

- **J5.** `segl seal` follows the table in this section.
- **J6.** `segl unseal` follows the table in this section.
- **J7.** `segl slot add`, `segl slot list` and `segl slot remove` follow the tables in this section.
- **J8.** A PIN or recovery key MUST NOT be accepted as an argument or an environment variable. Such use is exit code 2.
- **J9.** Seal and slot commands prompt on the terminal. They do not read a PIN or recovery key from redirected standard input.

The OpenPGP part can be made by hand with GnuPG. `attach` needs a whole entry, so the XMSS part must be joined to it first. In this draft `segl-test sign` makes both.

```sh
segl-test manifest first_program.sbx > signed.bin
gpg --local-user <fingerprint> --digest-algo SHA512 --detach-sign --output openpgp.sig signed.bin
```

### 14.6 Build records and packing programs

This section is a draft. It uses only the manifest fields and limits of section 9.

```toml
format = "segl-build-3"
name = "First_Program"
version = "1.0.0"
target = "linux-x86_64"
source_hash = "<128 hex digits>"
program_sha3_512 = "<128 hex digits>"
seglc = "0.16.0"
cranelift = "0.139.1"
runtime_sha3_512 = "<128 hex digits>"
ld = "GNU ld 2.42"
ld_sha3_512 = "<128 hex digits>"
```

- **J15.** `seglc build` writes the program as `<stem>` in the project folder and a build record as `<stem>.build` next to it. `<stem>` is the name `T17` gives. Neither file is part of the source tree (`N8`). An existing file at either path is replaced only when it looks like an earlier output.
- **J16.** A build record is ASCII text of at most 4096 bytes, or 16384 bytes with the lines of `J59`. It has exactly the eleven lines above, in that order, followed only by the lines of `J59`. Each line is `key = "value"` and ends with one LF. Comments, blank lines and escapes are not allowed. `format` is `segl-build-3`. `name` follows the `name` rule of the manifest. `version`, `seglc` and `cranelift` are three decimal numbers with no leading zeros. `target` is a Linux target from section 13.2. `source_hash` (`N6`), `program_sha3_512`, `runtime_sha3_512` and `ld_sha3_512` are SHA3-512 digests written as 128 lowercase hex digits. `ld` follows `N18`. `seglc` finds `ld` through `PATH`, hashes that file and runs the same path. It refuses to build when `ld --version` gives no usable line or when the file changed while it ran. A linker of Segl's own is postponed until the recorded `ld` proves too hard to match on other computers.
- **J17.** `seglc` refuses to build when a file it compiled differs from the source tree it hashes, or when that tree holds a symbolic link, a device or a path that breaks `N4`.
- **J18.** `segl-test pack` packs a program from `<stem>` and `<stem>.build`. It reads each file once and packs the bytes it checked. It refuses, with exit code 2, a code from `E1101` to `E1105` and no output file, unless `name` and `version` match the specification file, `targets` in `segl.toml` holds exactly the one `target`, `source_hash` matches the source tree, `program_sha3_512` matches the program, and the program is a 64-bit little-endian ELF file of type `ET_DYN` with no `PT_INTERP` header and the `e_machine` of the target (62 for `linux-x86_64`, 183 for `linux-arm64`, 243 for `linux-rv64`).
- **J19.** The payload holds the program at `builds/<target>/<stem>` and every file under `assets/` (`N9`). `builds` has one entry. `toolchain.segl` is `seglc` and `toolchain.backend` is `cranelift <version>` (`N15`). `runtime_sha3_512`, `ld` and `ld_sha3_512` are copied into `toolchain` (`N18`). `permissions` holds the `requires` clauses of the specification file, sorted by `id` and then `area`. Each such clause stands alone on one line in the form `requires console.write` or `requires storage.read(area => "name")`, with single spaces. `dependencies` follows `J59`. `unsafe_bridges` and `hardening_off` are empty. A program with any other `requires`, `bridge`, files under `bridges/` or a profile other than `server` is refused.
- **J20.** A build record is not signed. It catches mistakes between building and packing. It does not prove that the program was built from the source.
- **J21.** The release program `segl` does not pack programs. Services are not packed. `segl run` in the release program stays unsupported. Only `segl-test run` starts a program from a container (section 14.7).

### 14.7 Starting test programs

This section is a draft for test builds. It changes nothing in sections 9 to 12.

- **J22.** `segl-test run <file> --policy <p> --root-key <k>` requires both options. `J39` adds `--area`. A missing or unknown option is exit code 2. The release program `segl` has no `run` command (`J12`).
- **J23.** The loader reads the container once into private memory and does loading steps 1, 2a, 3, 4, 5, 7 and 8 with the same checks and codes as `segl verify`. A sealed container is refused as `segl verify` refuses it. Step 2 is not supported.
- **J24.** No version counter is stored. In place of steps 6 and 11 the loader writes to standard error that rollback protection is unavailable (`L4`).
- **J25.** After step 8 the loader refuses, with exit code 2 and no code, a container that is not a `program` with profile `server`, or that lists a permission other than those `J38` accepts, `unsafe_bridges` or `hardening_off`, or has more than one build for the target. Step 9 is not needed, because libraries are compiled into the program (`D3`). `J61` applies to them. A build that is not a static, position-independent ELF file for `linux-x86_64` is then refused with `L-TARGET` and exit code 3. A build with a segment that is both writable and executable is refused with exit code 2 and no code.
- **J26.** The loader copies the verified program into a `memfd` and seals it (`L6`, `L8`). It never writes the program to disk. The program gets no environment variables and no arguments from the caller. `J54` adds one fixed argument.
- **J27.** The process runs in new user, mount, PID, network and IPC namespaces with an empty read-only root, `no_new_privs`, Landlock that grants no access, and a seccomp allowlist. Only descriptors 1 and 2 stay open. Address space is limited to 4 GiB, new processes to none and core dumps off (`RLIMIT_CORE` of 1, which also stops piped core handlers). If a layer is missing, blocked or not in effect, the loader refuses with `L-SANDBOX` and exit code 3. No option skips or weakens a layer. Descriptors 1 and 2 lead to a pipe that the loader reads (`J50`).
- **J28.** The allowlist is `write` to descriptor 1 or 2, `mmap` of private anonymous memory that is readable and writable, `mprotect` to no access, `munmap`, `exit_group`, and `execveat` with `AT_EMPTY_PATH` on the one descriptor that holds the program. That descriptor is closed when the program starts. Any other call ends the process.
- **J29.** Exit codes follow `W10`. When the sandbox ends the process, the loader says so on standard error and exits with 5. This is not a Segl fault. Any other end of the process is also exit code 5.
- **J30.** A build that carries the ELF note `Segl` of type 1, which `seglc` writes for programs with tasks, channels or a clock, also may call `clone` with exactly the flags for a thread, `futex` with the private wait and wake operations, `clock_gettime` and `clock_nanosleep` on the monotonic clock, `exit`, and `seccomp` to add a filter for all threads. For such a build the process limit is 65. Before `main` starts, the runtime adds a second filter that forbids `clone` and `seccomp`. A build without the note gets only the list in `J28`.

### 14.8 Signature helper and test signer

This section is a draft for test builds (`K28`).

- **J31.** `segl-crypto-helper` verifies ECDSA on brainpoolP512r1 and XMSS-SHAKE256_16_256 with Botan in its own process. It has no code that reads or uses a private key. The caller reads the OpenPGP format and computes the SHA-512 digest.
- **J32.** One process answers one request. The helper writes `SEGLRDY1` when its sandbox is in place. The request is `SEGLREQ1`, one operation byte (1 ECDSA, 2 XMSS), the message length as a 4-byte little-endian number, the key, the signature and the message, followed by end of input. ECDSA takes a 129-byte point, a 128-byte signature and a 64-byte digest. XMSS takes a 68-byte key, a 2,692-byte signature and at most 262,272 bytes. The answer is exactly `SEGLGOOD` or `SEGLBAD!`, followed by end of output and exit code 0. A missing or replaced helper, a crash, any other answer, or no answer within 10 seconds refuses the signature. The caller MAY remember accepted inputs within one process.
- **J33.** Before it reads the request, the helper applies the shared code of `tools/segl-loader`. It enters new user, mount, PID, network and IPC namespaces and starts one child there with an empty read-only root. The first process only waits and passes on the exit code. The child applies `no_new_privs`, Landlock with no access, limits of 1 GiB of memory, no new processes and no core dumps, only descriptors 0 and 1 open, and a seccomp allowlist. The list is `read` from 0, `write` to 1, private anonymous `mmap` and `mprotect` without execute permission, `munmap`, `brk`, `mremap`, `madvise`, `rt_sigreturn`, `futex`, `getrandom` and `exit_group`. Before it sends the request, the caller checks that the child has the filter and its own namespaces. The helper gets no arguments and only the variable `BOTAN_THREAD_POOL_SIZE=none`.
- **J34.** Building the test program also builds the helper, statically linked so that its digest covers its libraries, and the test signer and stores their SHA3-512 digests in the program. The caller reads the file once, compares the digest, copies the same bytes into a sealed `memfd` and starts that copy. It looks next to itself and then in the folder where it was built.
- **J35.** `segl-test-signer` is a separate test-only program. It signs only with listed test keys. GnuPG makes the OpenPGP part in a temporary home folder, and Botan makes the XMSS part. `segl-test sign` checks `J11` and passes the work to it. `segl-test-signer init <key id> [--state <folder>]` creates the state once. `segl-test-signer sign <key id> container|policy <lowest number> [--state <folder>]` reads the unsigned body and writes one entry. The default folder is `$XDG_STATE_HOME/segl-test` or `~/.local/state/segl-test`.
- **J36.** The signer holds an exclusive lock on `<name>.lock` for the whole operation. A second signer is refused. `<name>.state` holds the next number and `<name>.witness` holds a second copy, each with the key identifier and a SHA3-512 check value. The signer writes the next number to a new file, flushes it, renames it, flushes the folder and reads it back before it makes the signature. It releases the signature only if it carries the reserved number.
- **J37.** The signer refuses when the state is missing or damaged, when it is lower than the witness, than `first_number` in the test key list or than a number already used by that key in the container or in an earlier signature file at the same path, and when all 65,536 numbers are used. A refusal is exit code 3.

### 14.9 Broker for test programs (draft)

This section is a draft for test builds only. It changes nothing in sections 9 to 12. `docs/proposals/linux-sandbox.md` explains the design.

- **J38.** `segl-test run` accepts the permissions `console.write` and `console.read` with empty `args`, and `storage.read` and `storage.write` with exactly `{"area": <text>}` following `A9` and `A10`. Any other permission, argument or form, and a repeated entry, is refused as in `J25`. A program without permissions gets no broker and no calls beyond `J28` and `J30`.
- **J39.** `--area <name>=<folder>` may be given once for each area. A malformed or repeated option is exit code 2. After `J25`, an area of the manifest without `--area`, an `--area` that the manifest does not list, and a folder that cannot be opened as a folder are refused with `L-SANDBOX` and exit code 3. Nothing is started.
- **J40.** The broker is a separate process that the loader starts before the program. It takes its permissions only from the verified manifest. The program has one connection to it, a Unix stream socket at descriptor 4, open when the program starts. Its allowlist adds only `read` and `write` on descriptor 4. `SIGPIPE` is ignored, so a write to a stopped broker fails with an error.
- **J41.** The broker runs in its own user, mount, PID, network and IPC namespaces with an empty read-only root, `no_new_privs`, limits on memory, descriptors, processes and core dumps, and a seccomp allowlist that has no call to create sockets, connect, start programs or create processes. Landlock grants access only below the connected folders: reading files for `storage.read`, and writing, creating and removing files for `storage.write`. The loader checks that the filter is active before the program starts. A missing layer is `L-SANDBOX`.
- **J42.** A request is a 32-byte header followed by the area, the name and the data. Numbers are little-endian.

| Offset | Size | Field |
|---|---|---|
| 0 | 4 | `SGB1` |
| 4 | 1 | Operation: 1 write text, 2 read line, 3 read file, 4 write new file, 5 replace file, 6 read secret line, 16 read bytes, 17 write new file of bytes, 18 replace file with bytes |
| 5 | 3 | Zero |
| 8 | 2 | Length of the area, at most 64 |
| 10 | 2 | Length of the name, at most 1024 |
| 12 | 4 | Length of the data, at most 65,536 for operation 1 and 1,048,576 for 4, 5, 17 and 18 |
| 16 | 4 | Limit for the answer, at most 65,536 for operations 2 and 6 and 1,048,576 for 3 and 16 |
| 20 | 4 | Zero |
| 24 | 8 | Timeout in nanoseconds |

- **J43.** Fields that an operation does not use are zero. Operations 1, 2 and 6 have no area and no name. An answer is `SGR1`, a 4-byte status and a 4-byte length, followed by that many bytes of data. Only status 0 of operations 2, 3, 6 and 16 carries data. The statuses are 0 success, 1 `Denied`, 2 `Timeout`, 3 `Too_Large`, 4 `Invalid_Text`, 5 `Invalid_Name`, 6 `Not_Found`, 7 `Exists`, 8 `Not_A_File`, 9 `No_Space`, 10 `Limit`, 11 `End_Of_Input`, 12 `Unavailable` and 13 `Failed`. The broker never sends 12. A runtime uses it when the connection is closed or the answer is malformed.
- **J44.** A wrong mark, an unknown operation, a nonzero reserved field, a field that the operation does not use, a length or limit above `J42`, or a request cut off in the middle ends the program. The loader reports this on standard error and exits with 5. The broker checks the header before it reads the rest.
- **J45.** The broker serves one request at a time and keeps no queue of its own. It holds one descriptor for each area and at most four more during a request. One run may carry at most 256 MiB of data in both directions together, 1,000,000 requests and 1,000 written files. A request beyond one of these limits gets `Limit`. Every request with a valid header counts toward the limit of requests, also one that is refused.
- **J46.** The broker checks in this order: the limit of requests (`Limit`), permission (`Denied`), the other limits of `J45`, file name (`Invalid_Name`), whether the data is UTF-8 (`Invalid_Text`), and then does the operation. A file that is longer than the limit of the request gives `Too_Large`, and content that is not UTF-8 gives `Invalid_Text`. A full disk or quota gives `No_Space`. Operations 16, 17 and 18 follow operations 3, 4 and 5 in every rule of this section, except that their content is not checked for UTF-8.
- **J47.** A file name is UTF-8 with `/` between parts. It has 1 to 1024 bytes, and each part has 1 to 255 bytes. The parts `.` and `..`, control characters, and a last part that starts with `.segl-` are refused. A leading `/` gives an empty part and is refused.
- **J48.** Every open below an area uses `openat2` with `RESOLVE_BENEATH`, `RESOLVE_NO_SYMLINKS`, `RESOLVE_NO_MAGICLINKS` and `RESOLVE_NO_XDEV`. If `openat2` is not available, the loader refuses with `L-SANDBOX`. Only ordinary files and folders are opened. A symbolic link, device, pipe or socket, a folder in place of a file, a file in place of a folder, a mount point, and a file with more than one hard link give `Not_A_File`. The broker checks the kind of a file before it opens that file for reading, and then opens the same file.
- **J49.** To write, the broker creates a new temporary file with mode `0600` in the folder of the target, writes all data, flushes it and renames it to the target. Operation 4 never replaces an existing entry (`Exists`). Operation 5 replaces an ordinary file or creates one. A replaced file keeps the read, write and execute bits of the old file (mask `0777`) and never gets setuid, setgid or the sticky bit. A new file gets `0600`. The temporary file is named `.segl-` followed by two decimal numbers joined by `-`. It can remain when the broker or the computer stops during a write. After a failure the temporary file is removed and the old file stays. The broker does not create folders. No write operation returns file content.
- **J50.** Before text is shown, every control character except new line and tab, and the characters U+061C, U+200E, U+200F, U+2028, U+2029, U+202A to U+202E and U+2066 to U+2069, become U+FFFD. Each line starts with `| `. A write that does not end with a new line gets one. The text goes to standard output. For every program, with or without a broker, descriptors 1 and 2 lead to a pipe. The loader cleans that text in the same way, replaces bytes that are not UTF-8, and writes it to standard error before it reports the end. Fault reports take this way. After 1 MiB the rest is dropped, except that the loader keeps the last 4096 dropped bytes and shows them when the program ends in any way other than exit code 0.
- **J51.** Operation 2 reads from standard input up to a new line and returns the line without it. A carriage return before the new line is removed. The last line needs no new line. At the end of input the answer is `End_Of_Input`. A line longer than the limit gives `Too_Large` and the rest of that line is skipped. After `Timeout` the bytes already read are kept for the next request.
- **J52.** The timeout bounds the wait for console input and output. A timeout of 0 tries once. A file operation that has started runs to its end. If the broker stops, the program gets no further access. The loader ends the broker when the program ends.
- **J53.** `seglc` chooses one of three runtimes from what the program uses. The basic runtime serves programs without `Console`, `Storage`, tasks, channels or a clock, also when they turn integers into text. It has the calls of `J28`. The broker runtime serves programs with `Console` or `Storage` and without tasks, channels or a clock. It adds only `read` and `write` on descriptor 4, passes the whole timeout to the broker and takes no lock. The task runtime serves programs with tasks, channels or a clock. Only it carries the note of `J30`. `J58` covers libraries with these permissions. The release program `segl` refuses to pack such a library (`E1104`).
- **J54.** The loader starts a program that has a broker with the fixed program name `segl-broker` as its only argument. Without that argument the runtime does not touch descriptor 4 and every call gives `Unavailable`. The argument grants nothing by itself.
- **J55.** Operation 6 reads a line like operation 2 and needs `console.read`. When standard input is a terminal, the broker turns off echo and the interrupt, quit and suspend keys before it reads, and restores the earlier settings before it answers, also after an error or `Timeout`. The loader remembers the settings and restores them when the broker or the program stops during the read. For this the broker's allowlist adds `ioctl` with only `TCGETS` and `TCSETS`, and only on the input descriptor when that is a terminal. The broker reads one byte at a time into a buffer that does not grow and overwrites its copies of the line. After `Timeout` the bytes already read are overwritten and dropped. Other input, such as a pipe or a file, is read unchanged. If the loader itself is killed, the terminal can stay changed.

### 14.10 Libraries in test builds (draft)

- **J56.** `seglc check`, `emit-sir`, `test`, `build` and `lock` take `--policy <p>`, `--root-key <k>` and one `--library <file>` for each library, also indirect ones. There is no search path and nothing is downloaded. A given file that no `use` needs, two files for one name and a missing file are `E0701`. `seglc` reads each file once into memory, verifies those bytes with the verification code of the container tool and compiles the same bytes. It writes no library source to disk. Each child process of `seglc test` does this again.
- **J57.** `seglc lock` checks everything except the old `segl.lock` and then writes a new one. When the old file is damaged, it refuses. When an entry gets another signer, it refuses unless `--allow-new-signer <name>` is given. A lower version needs `--allow-downgrade <name>`. The same version with another manifest hash is refused. These refusals are `E0701` and leave the old file unchanged. For each library that had no entry in the old file, `seglc lock` prints its name, version and key identifier, so that a person can compare them. Deleting `segl.lock` removes the protection against a changed signer and a lower version.
- **J58.** `segl-test pack` packs a library strictly. It reads `segl.toml` and the source tree as for a program, needs both source files and `profile server`, copies `requires` as `J19` says and copies `segl.lock` into `dependencies`. It refuses bridges, files under `bridges/` and anything in the source tree that it cannot pack. It does not compile the source. Files outside the source tree of `N8` are not part of a container.
- **J59.** For each library in `segl.lock` the build record has one more line `dependency = "<name> <version> <manifest_sha3_512> <signer>"`, in the same order. `segl-test pack` refuses a record whose lines differ from `segl.lock` (`E1102`) and copies the list into `dependencies`. Each `use` clause stands alone on one line in the form `use Name 1.2 signed_by "<key identifier>"` and must fit its entry in `segl.lock`. A `use` without `segl.lock`, a `segl.lock` without `use` and a clause that does not fit are `E1105`.
- **J60.** `verify` and `verify-source` add one line for each dependency with its name, version, manifest hash and signer. They then say that they cannot prove that the program was built from these libraries.
- **J61.** `segl-test run` writes the same lines to standard error before it starts the program. `L26` applies.
- **J62.** To check the list, get the source and the listed libraries, run `segl-test verify-source`, build again with the same `seglc` and linker (`H7`), pack the result and compare the payload hashes and `dependencies` of both manifests. `seglc rebuild` does this in one step (section 14.11).
- **J63.** SIR records for each function and type the container it comes from. Both ownership checks refuse a call of a private function of another container, access to a `private` type from outside, and a `Console` or `Storage` call without the permission of its own container.

### 14.11 Rebuild check (draft)

- **J64.** `seglc rebuild <folder> --container <file> --policy <p> --root-key <k> [--library <file>]...` answers whether a container holds exactly the program that the source gives. Only a test build of `seglc` has it. A missing or unknown option is exit code 2. The command never starts the program, neither the one in the container nor the one it builds, and it writes nothing in the source folder.
- **J65.** The steps are: (1) read the container once and verify it as `segl verify` does, with target `linux-x86_64`; (2) read the source tree once into memory, as `verify-source` does (`L24`); (3) verify the libraries and compile that copy; (4) link in a private temporary folder that is removed afterwards; (5) make in memory the manifest and payload that `segl-test pack` would make; (6) compare; (7) read the source tree again.
- **J66.** The first line on standard output is the result. `identical` is exit code 0, `different` is exit code 6 and `can't be compared` is exit code 7. Later lines give details. For `different` each differing part has a line that starts with `differs:`.
- **J67.** The parts compared are the program byte for byte, `source_hash`, the libraries in `dependencies`, `permissions`, each asset, the tool versions in `toolchain`, and every other field of the manifest. `identical` requires that the whole manifest and payload equal those made in step 5, except for the case in `J69`.
- **J68.** A `source_hash` that differs is `different`. The command goes on, so that it can name further parts. When a given library was verified but does not fit `segl.lock` or the `use` clause, that is `different`. When the source does not compile after a differing `source_hash`, the result stays `different`.
- **J69.** The tools are the same when every value in `toolchain` equals the one of this build. When they are not, or `N18` values are missing, the command names the tools that differ. If the program is identical anyway and nothing else differs, the result is `identical`. If the program differs, or the source does not compile although `source_hash` matches, the result is `can't be compared`. A difference in `source_hash`, libraries, permissions, assets or another manifest field does not depend on the tools and stays `different`.
- **J70.** The result is `can't be compared` when the container is refused, when it is not a program with exactly one build, when the source tree cannot be read, when a library is missing or refused, when the source or the build fails with matching `source_hash` and the same tools, and when the source tree read in step 7 differs from step 2. A change that is undone before step 7 has no effect, because only the first copy is used.
- **J71.** The program, the build record and the result do not depend on the name or place of the folder, the user name, the time or the language settings. `seglc` runs `ld` with fixed relative file names and an environment that holds only `PATH`.
- **J72.** `identical` shows that this `seglc`, this runtime and this `ld` make exactly the content of the container from this source and these libraries. It finds a program, asset, permission or library list that was changed before signing. It does not show that the source or the libraries are harmless. It does not find a changed or faulty compiler, runtime, linker or operating system that is used for both builds, because that gives the same wrong result twice. It does not find an old container offered again. `toolchain` is written by the signer, so a signer who records other tools can turn `different` into `can't be compared`.
- **J73.** The check is stronger when a second person repeats it on another computer, with tools that person obtained and built independently, and with source and libraries obtained separately. Both compare the SHA3-512 of the program that the command prints. Agreement then rules out a change that exists on only one of the two computers.

### 14.12 Crypto broker (draft)

This section is a draft for test builds only. `docs/proposals/crypto-module.md` explains it.

- **J74.** `segl-crypto-broker` is a separate program that uses the same Botan library as `segl-crypto-helper`. `segl-crypto-helper` has no code for keys and never receives one. `J34` applies to the broker. When the verified manifest lists `crypto.use`, the loader starts the broker before the program. A missing or replaced broker, or one that cannot be confined, is `L-SANDBOX`.
- **J75.** The broker confines itself as in `J33`, with a limit of 256 MiB of memory. It has no access to files or the network. Descriptors 0 and 1 are one end of a private Unix stream socket. The other end is descriptor 5 of the program, whose allowlist adds `read` and `write` on 5. The loader starts such a program with the name `segl-crypto`. The broker of section 14.9 also runs, with no rights when the manifest lists only `crypto.use`. Without `crypto.use` descriptor 5 is closed and forbidden.
- **J76.** A request is a 24-byte header followed by key, context and data. Numbers are little-endian.

| Offset | Size | Field |
|---|---|---|
| 0 | 4 | `SGC1` |
| 4 | 1 | Operation: 1 new key, 2 key from password, 3 random bytes, 4 seal, 5 open, 6 salt of |
| 5 | 1 | Kind of key for 4 and 5, otherwise 0 |
| 6 | 1 | Kind of content for 4 and 5, otherwise 0 |
| 7 | 1 | Zero |
| 8 | 2 | Length of the key: 32 for kind 1, 48 (key and salt) for kind 2, 1 to 1024 for operation 2, otherwise 0 |
| 10 | 2 | Length of the context: 1 to 256 for 4 and 5, otherwise 0 |
| 12 | 4 | Length of the data: 16 for operation 2, at most 1,048,456 for 4, at most 1,048,576 for 5 and 6, otherwise 0 |
| 16 | 4 | Count for operation 3, 1 to 1024, otherwise 0 |
| 20 | 4 | Zero |

The answer is `SGA1`, a 4-byte status and a 4-byte length, then the data. The statuses are 0 success, 1 `Refused`, 2 `Invalid_Input`, 3 `Too_Large`, 4 `Limit` and 6 `Failed`. The runtime checks `Invalid_Input` and `Too_Large` before it sends, so the broker does not send 2 or 3. Any other header, a request cut off, text that is not UTF-8 in a password, a context or sealed text, and a key to be sealed that is not 32 bytes end the program as in `J44`.

- **J77.** One run has at most 100,000 requests, 100 calls of operation 2 and 256 MiB of data in both directions together. Beyond that the answer is `Limit`. The process that waits for the broker ends it when one request takes more than 20 seconds. That process sees only the time. When the broker stops or answers wrongly, this and every later call give `Unavailable`. Calls from several tasks are served one at a time.
- **J78.** Keys and secrets travel only over the private socket. The runtime and the broker overwrite their copies after each request. Neither writes files or messages that hold them. Core dumps are off in both. `M41` applies.
- **J79.** A program that calls `Crypto` or uses bytes in `Storage` gets a runtime of its own. Other programs keep the runtimes of `J53`.
- **J80.** Only a separate test program, `segl-crypto-vectors`, built from the same code, accepts operations that choose a nonce or call the algorithms directly. `cargo test` builds it and a plain `cargo build` does not. No tool builds, pins or starts it. The pinned broker does not contain those operations and treats them as damaged requests.
- **J81.** The loader ends the broker when the program ends.

---

## 15. Repository and contributions

**Codeberg is the preferred repository** for the specification, code examples and documentation. Mirrors elsewhere are read-only copies.

```text
segl-spec/
├── SPECIFICATION.md
├── LICENSE
├── LICENSES/
├── CHANGELOG.md
├── crypto/registry.toml
├── examples/
│   ├── step_counter/
│   └── porting/
│       ├── c/sum_list/
│       ├── cpp/level_box/
│       ├── python/clamp/
│       ├── java/counter/
│       ├── cmake/clamp/
│       ├── cuda/vector_add/
│       ├── objective-c/meter/
│       ├── objective-cpp/mixer/
│       ├── csharp/ticket/
│       ├── lua/score/
│       └── opencv/grey_image/
├── docs/
│   ├── porting/
│   ├── proposals/
│   ├── ai-testing.md
│   ├── ai-tools.md
│   ├── compiler-results.md
│   ├── completeness-report.md
│   ├── decisions.md
│   ├── first-program.md
│   ├── releasing.md
│   ├── segl-for-dummies.md
│   ├── source-check-results.md
│   └── test-signing-results.md
├── rust-toolchain.toml
├── tools/
│   ├── build_record.rs
│   ├── helper_protocol.rs
│   ├── pair_format.rs
│   ├── version.rs
│   ├── segl-compiler/
│   ├── segl-container/
│   ├── segl-crypto-helper/
│   ├── segl-loader/
│   ├── segl-test-signer/
│   └── segl-rt/
└── tests/
    ├── compile-pass/
    ├── compile-fail/
    ├── run/
    ├── projects/
    ├── container/
    ├── sealed/
    ├── crypto/
    └── keys/
```

### 15.1 Codeberg rules to know first

- **AI-generated code:** since July 2026, Codeberg's terms have [banned projects that mostly consist of code written by generative AI tools](https://www.omgubuntu.co.uk/2026/07/codeberg-bans-ai-generated-code). People have to write most of the code for a project hosted there. Ask Codeberg if a project's situation is unclear.
- **Licence:** Codeberg is meant for [free and open-source content](https://docs.codeberg.org/getting-started/faq/). The licences are in section 15.4.
- **Fallback:** if a repository doesn't fit Codeberg's rules, a self-hosted Forgejo server uses the same software.

### 15.2 Contribution rules

- **Z1.** A change to the language or a format needs a written proposal, a specification change and at least one test.
- **Z2.** Commits and releases are signed with OpenPGP.
- **Z3.** Changes to sections 9 to 12 need approval from two maintainers.
- **Z4.** Contributors state when AI tools were used.
- **Z5.** Security problems are reported privately to the maintainers' published OpenPGP key.
- **Z6.** The specification uses semantic versioning. Before 1.0, any version may break compatibility.

### 15.3 State of the repository in 0.16.0

- `tools/segl-compiler` holds the first compiler, `seglc`. It covers build steps 6 to 9 in part. `docs/compiler-results.md` records its tests and limits. A test build accepts signed libraries (section 14.10), and `docs/manual/libraries.md` explains them. It also has `seglc rebuild` (section 14.11).
- `tools/segl-rt` holds the runtime that `seglc` links into programs.
- `tools/segl-loader` holds the loader that `segl-test run` uses (section 14.7) and the broker for console and storage permissions (section 14.9). `docs/manual/permissions.md` explains them.
- `tools/segl-keyholder` holds a test-only simulation of the key holder in section 12.7. `docs/manual/encrypted-disks.md` explains the design.
- `tools/segl-crypto-helper` verifies signatures, holds the separate crypto broker (section 14.12), which `docs/manual/secrets.md` explains, and `tools/segl-test-signer` makes test signatures (section 14.8). `tests/containers/` holds stored test containers and signatures.
- Of the fixed cipher set (sections 11.6 to 11.9) container signatures, SHA3-512 and the algorithms of `K31` are built, for test builds. `docs/proposals/cipher-migration.md` gives the order of work.
- `tools/version.rs` holds the Segl version that `seglc` and the container tool both use.
- `tools/build_record.rs` holds the build record format, the `segl.lock` format and source tree hash that both tools use.
- `rust-toolchain.toml` pins the Rust version that builds the tools.
- `docs/decisions.md` records provisional choices. They are not specification text.
- `docs/ownership-review.md` maps `M1` to `M32` to the compiler code for a human reviewer.
- `docs/review-guide.md` guides a volunteer reviewer through the parts that need review first.
- `docs/releasing.md` describes how a compiler release would be built and signed. A release waits for a second maintainer.
- `LICENSE` maps each path to its licence, and `LICENSES/` holds the texts. `CHANGELOG.md` does not exist yet.

### 15.4 Licences

| Part | Licence |
|---|---|
| `tools/segl-compiler`, `tools/segl-container`, `tools/segl-loader`, `tools/segl-keyholder` and other tool code | GPL-3.0-or-later |
| `tools/segl-rt` and `examples/` | Apache-2.0 WITH LLVM-exception |
| `SPECIFICATION.md`, `README.md` and the documentation | CC-BY-4.0 |
| `docs/oin-member-horiz.jpg` | Excluded. It belongs to the Open Invention Network |

`LICENSE` covers every other path, the output of `seglc` and files written by `seglc new`.

---

## 16. Conformance tests

### 16.1 Levels

| Level | Covers | Requires |
|---|---|---|
| 1. Container | Sections 8.3, 9, 10 and 11 | None |
| 2. Language | Sections 3 to 8, 13 and 14 | Level 1 |
| 3. Sealed | Section 12 | Level 1 |
| GPU option | Section 14.4 | Level 2 |

### 16.2 Test file format

Language tests are single `.segl` files. Comments on the first lines state what is expected.

```segl
-- test: T2-constant-out-of-range
-- expect: compile-fail
-- error: E0202 at 9:26
container body Test

   type Percent is range 0 .. 100

   fn f() is
      let p: Percent :=  101
   end
end
```

`expect` is `compile-pass`, `compile-fail`, `run-pass` or `fault`. For `fault`, the line `-- fault: F-RANGE` gives the code. Positions are `line:column`, starting from 1. A single-file test may leave out its specification file. A single-file test may omit `profile` and then uses `server` (`T22`).

```segl
-- test: T2-runtime-out-of-range
-- expect: fault
-- fault: F-RANGE
container body Test

   type Percent is range 0 .. 100

   fn add(a: Percent, b: Percent) -> Percent is
      return a + b
   end

   test "sum leaves the range" is
      let p := add(60, 60)
   end
end
```

### 16.3 Language tests to write first

| ID | Program | Expected |
|---|---|---|
| X3-1 | Bidirectional control character in a comment | `E0002` |
| G1-1 | `a < b < c` | `E0001` |
| T2-1 | Constant 101 stored in `Percent` | `E0202` |
| T2-2 | 60 + 60 stored in `Percent` | `F-RANGE` |
| T3-1 | `(60 + 60) / 2` stored in `Percent`, then `assert` that the value equals 60 | `run-pass` |
| T4-1 | `i32` maximum plus 1 | `F-OVERFLOW` |
| T5-1 | Two `new u8` types added together | `E0201` |
| T7-1 | `match` with a missing variant | `E0203` |
| T9-1 | Record layout with overlapping bits | `E0205` |
| T10-1 | Division by a variable that is 0 | `F-DIVZERO` |
| T13-1 | Call that ignores its `Result` | `E0204` |
| M1-1 | Value used after being moved | `E0301` |
| M2-1 | Two `&mut` references at the same time, both used afterwards | `E0302` |
| M3-1 | Returned reference to a local value | `E0303` |
| M7-1 | Index equal to the array length | `F-BOUNDS` |
| M8-1 | Passing a `Secret<T>` to `Console.write` | `E0305` |
| M8-2 | `Secret.new` of a named integer variable | `E0304` |
| M9-1 | Two functions that call each other, `embedded` | `E0501` |
| C1-1 | Call that breaks `pre` | `F-PRE` |
| C1-2 | Body that breaks `post` | `F-POST` |
| C3-1 | Contract that calls a `&mut` function | `E0401` |
| P3-1 | `receive` inside a protected object | `E0503` |
| A3-1 | Bridge used without its permission | `E0601` |
| X1-1 | Source file that starts with a UTF-8 byte order mark | `E0002` |
| X2-1 | Identifier that contains a non-ASCII letter | `E0002` |
| G2-1 | `a | b & c` without parentheses | `E0206` |
| T8-1 | `delta 3 range 0 .. 10` | `E0207` |
| T11-1 | Specification has `type Valve is private`, body has no `Valve` | `E0402` |
| T16-1 | Specification function missing from the body | `E0402` |
| M12-1 | Integer assigned, then the first name used again | `compile-pass` |
| M14-1 | `impl Copy for P` on a record whose field is not `Copy` | `E0201` |
| M15-1 | `==` on two records whose fields are integers | `run-pass` |
| M16-1 | Use of a `Secret<T>` value after a move | `E0301` |
| C4-1 | `old(x)` where `x` is a `String` | `E0403` |
| C5-1 | Body `pre` text differs from the specification `pre` | `E0402` |
| C6-1 | `pre` changed with the same major version, checked with `--previous` | `E0404` |
| P4-1 | `channel C: i32 capacity f()` with a non-constant capacity | `E0201` |
| P7-1 | `priority 0` | `E0504` |
| P11-1 | `select` `when` that is not `receive` | `E0201` |
| W1-1 | Program body with `fn main() is end` and one passing test | `run-pass` |
| W2-1 | Program body with no `main` | `E0901` |
| W2-2 | Program body with two `main` functions | `E0902` |
| W2-3 | `fn main(x: i32)` | `E0903` |
| W3-1 | Library body with `main` | `E0904` |
| W5-1 | `main` returns `Ok(())` | `run-pass`, `segl run` exit 0 |
| W6-1 | `main` returns `Err(())` | Failed end, not a fault, `segl run` exit 1 |
| W8-1 | Test file with two `test` blocks and no `main` | `run-pass` |
| Y1-1 | `let r: Result<i32, i32> := Ok(1)` used with `assert(r.is_ok())` | `run-pass` |
| Y1-2 | `assert(false)` | `F-ASSERT` |
| Y1-3 | `Percent.try_from(101)` then match `Err` | `run-pass` |
| A2-1 | `requires gpio.write` with no arguments | `W0001` |
| A4-1 | Program uses a library and omits the library permission | `E0603` |
| D4-1 | Two containers that `use` each other | `E0702` |
| P13-1 | Service message of 64 KiB plus 1 byte, no `Message_Limit` | Decode refused, not a fault |
| P14-1 | Range value 101 encoded as integer 101 for `Percent` | Decode refused, not a fault |
| P15-1 | Service call map missing `"args"` | Decode refused, not a fault |
| T21-1 | `let p: Percent := 40` | `compile-pass` |
| T21-2 | `let n := 1` with no other type | Type `i32`, `compile-pass` |
| T22-1 | Specification file with no `profile` | `E0208` |
| T22-2 | Single-file test with no profile | Uses `server`, `compile-pass` if otherwise valid |
| G12-1 | `?` on a `Result` in a function that returns `bool` | `E0201` |
| G12-2 | `?` on `Ok(1)` in a function that returns `Result<i32, E>` | `run-pass` |
| G13-1 | Slice `a[2 .. 1]` of a 4-element array | Empty slice, `run-pass` |
| G13-2 | Slice `a[0 .. 4]` of a 4-element array | `F-BOUNDS` |
| P16-1 | `channel C: &i32 capacity 1` | `E0201` |
| P17-1 | Withdrawn. Not reused | None |
| P18-1 | Withdrawn. Not reused | None |
| Y2-1 | `Secret.new(1)` from a literal | `compile-pass` |
| T21-3 | `let p: Percent := 101` | `E0202` |
| T23-1 | Layout record with field `n` at bits `0 .. 7`, store 5, read `n` | Read value 5, `run-pass` |
| T24-1 | Call of a name `print` | `E0101` |
| T40-1 | `String.from` and `push` with integers, `bool` and text | Decimal text, `true` or `false` |
| T41-1 | `byte` inside and outside the text | `Some` or `None` |
| T43-1 | Each call of `Console` and `Storage` without its permission | `E0601` |
| T43-2 | The permission is missing from the manifest only | `Denied` at run time |
| T46-1 | Several tasks use `Storage` at the same time | Every call succeeds |
| T48-1 | The same test in the interpreter and as native code | Same result |
| G12-3 | `?` on `None` in a function that returns `Option<i32>` | Returns `None` |
| G12-4 | `?` on `Some(1)` in a function that returns `Option<i32>` | Continues with `1` |
| G13-3 | Slice `a[1 .. 2]` of `[10, 20, 30]` | Slice `[20, 30]`, `run-pass` |
| M20-1 | `Secret.new(x)` where `x` is a named `i32` | `E0304` |
| M21-1 | `impl` of a trait named `Display` | `E0101` |
| P16-2 | `channel C: i32 capacity 1` inside one container | `compile-pass` |
| P17-2 | Withdrawn. Not reused | None |
| P18-2 | Withdrawn. Not reused | None |
| P18-3 | Withdrawn. Not reused | None |
| G14-1 | Index a 4-element array with a value of `type Ix is range 0 .. 3` equal to 2 | The element, `run-pass` |
| G14-2 | Index an array with `i32` value `-1` | `F-BOUNDS` |
| G14-3 | Index a 4-element array with `usize` value 4 | `F-BOUNDS` |
| LEN-1 | `[1, 2, 3].len()` | `3`, `run-pass` |
| LEN-2 | `String.new()`, `push_str("ab")`, `len()` | `2`, `run-pass` |
| VEC-1 | `Vec.new()`, `push(1)`, `len()` | `1`, `run-pass` |
| VEC-2 | `pop` on an empty `Vec<i32>` | `None`, `run-pass` |
| VEC-3 | `get(-1)` on a `Vec<i32>` | `None`, `run-pass` |
| VEC-4 | `get(0)` then use the reference after the vector is dropped | `E0303` |
| STR-1 | `String.new()`, `push_str("hi")`, `as_str()`, `len()` | `2`, `run-pass` |
| T25-1 | A type written as a map from `str` to `i32` | `E0101` |
| G15-1 | `for i in 0 .. 3` and use `i` as `i32` | `compile-pass` |
| G15-2 | `for i in 0 .. n` where `n` is `usize` | `i` has type `usize`, `compile-pass` |
| G15-3 | `for i in a .. b` where `a` is `u8` and `b` is `i32` | `E0201` |
| G16-1 | `for x in xs` where `xs` is `[i32; 2]`, then read `*x` | `run-pass` |
| M22-1 | Call `len` on a `&mut Vec<i32>` | `compile-pass` |
| M15-2 | `"ab" == "ab"` | `true`, `run-pass` |
| T26-1 | Add a `type Width is range 1 .. 8` value and a `type Height is range 1 .. 8` value | Result type `i32`, `compile-pass` |
| T26-2 | Add a range whose base is `i32` to a range whose base is `i64` | `E0201` |
| T27-1 | A declaration that uses the name `volatile` as a type | `E0101` |
| N8-1 | Extra `.segl` file in the top folder of a project the compiler checks | `E0405` |
| M23-1 | A value moved in one `if` branch, then used after the `if` | `E0301` |
| M24-1 | Shared borrow ends after its last use, then the value is changed | `compile-pass` |
| M25-1 | Read a value while a `&mut` borrow of it is still in use | `E0302` |
| M26-1 | Change a value while an `&` borrow of it is still in use | `E0302` |
| M27-1 | A value moved on one path and used after the paths meet | `E0301` |
| M28-1 | Move one field out of a record | `E0301` |
| M28-2 | Borrow two different fields of one record at the same time | `compile-pass` |
| M29-1 | Borrow one array element, then change another element of the same array | `E0302` |
| M30-1 | Record field whose type is `&i32` | `E0201` |
| M31-1 | Function with one `&` parameter that returns that reference | `compile-pass` |
| M32-1 | Two `&mut` borrows of the same value, which the compiler cannot treat as disjoint | `E0302` |
| P18-4 | `Channel_Error.Closed` | `E0101` |
| P20-1 | Send and receive between two tasks | `run-pass` |
| P20-2 | Use a value after `send` | `E0301` |
| P30-1 | `send` on a full channel and `receive` on an empty one | `Err(Timeout)`, `run-pass` |
| P30-2 | `channel C: i32 capacity 0` | `E0202` |
| P31-1 | `select` over two channels and a timeout | `run-pass` |
| P34-1 | Service function that takes and returns a `String` | `compile-pass` |
| P34-2 | Service function with a parameter of type `Instant` | `E0201` |
| T39-1 | `Instant.now()` twice and add a `Duration` | `run-pass` |
| T39-2 | Add two `Instant` values | `E0201` |
| T39-3 | Subtract a later `Instant` from an earlier one | `F-OVERFLOW` |
| P26-1 | Two tasks add to one protected object | Correct total, `run-pass` |
| P26-2 | Fault in a task while `main` waits | `F-ASSERT` |
| P26-3 | `main` returns while a task loops | Normal end |
| P28-1 | Three passes of `loop every 2ms` | At least 4 ms, `run-pass` |
| P2-1 | Read and change a protected object | `run-pass` |
| P3-2 | Call another protected object through a function | `E0503` |
| P3-3 | Contract calls a protected object through a function | `E0401` |
| P21-1 | Start value of a protected field is a call | `E0201` |
| P23-1 | Return a reference from a protected object | `E0303` |
| T38-1 | Call methods of generic records and enums | `run-pass` |
| T38-2 | Call a method whose `impl` bound is not met | `E0201` |
| T38-3 | Use a generic value after a method took `self` | `E0301` |
| T38-10 | Generic `impl` for one fixed type argument | `E0201` |
| LIM-3 | Array larger than the compiler accepts | `E1003` |
| T34-1 | Call generic functions with several types | `run-pass` |
| T34-2 | Break a `pre` of a generic function | `F-PRE` |
| T34-3 | Call a generic function whose type cannot be inferred | `E0201` |
| T34-5 | Pass a `str` for a type parameter | `E0201` |
| T35-1 | Use generic records and enums | `run-pass` |
| T35-3 | Return a record with a broken invariant through a generic function | `F-INVARIANT` |
| T36-1 | Pass a type that does not meet a trait bound | `E0201` |
| T36-3 | Move a value of a type parameter twice in an unused function | `E0301` |
| T37-1 | Generic record that contains itself | `E0201` |
| T33-1 | Add, subtract and compare durations | `run-pass` |
| T33-2 | Add `1ns` to the largest `Duration` | `F-OVERFLOW` |
| T33-3 | Subtract `2ms` from `1ms` | `F-OVERFLOW` |
| T33-5 | Multiply two durations | `E0201` |
| T32-1 | Arithmetic on `i128` and `u128` | `run-pass` |
| T32-3 | Add 1 to the largest `i128` | `F-OVERFLOW` |
| T32-11 | Index an array with the `u128` value 2^64 | `F-BOUNDS` |
| T32-14 | A `u128` literal above its maximum | `E0202` |
| T28-1 | Arithmetic on `f32` and `f64` | `run-pass` |
| T28-4 | Add an `f32` and an `f64` | `E0201` |
| T29-1 | Divide an `f64` by `0.0` | `F-DIVZERO` |
| T30-1 | Compare NaN and signed zeros | `run-pass` |
| T31-1 | Convert between floats and integers | `run-pass` |
| T31-2 | `i32.from(x)` where `x` is `f64` | `E0201` |
| M34-1 | Call methods that take `self` by value | `run-pass` |
| M34-4 | Use a value after a method took it as `self` | `E0301` |
| M34-9 | Return a borrowed reference from a method that takes `self` by value | `E0303` |
| M35-1 | `Secret<f64>` | `E0201` |
| M35-2 | `len` on a `Secret<String>` | `E0101` |
| M36-1 | `Secret.new(x + 1)` where `x` is a variable | `E0304` |
| M37-1 | Compare secrets of each kind | `run-pass` |
| M37-2 | `<` on two secrets | `E0201` |
| M38-1 | Move, pass, return and drop secrets in collections | `run-pass` |
| M38-2 | Search the memory of a built program after a secret was dropped | The pattern is gone |
| M39-1 | `String.from` of a secret | `E0305` |
| M40-1 | Fault and compiler error with a secret | The output does not hold the value |
| T50-1 | `Console.read_secret` in a test | The line equals the expected secret |
| F5-1 | Search the heap and the stacks of a built program after a fault | The known secrets are gone |
| M37-3 | Measure the time of comparisons with an early and a late difference | The numbers are reported. They prove nothing |

### 16.4 Container tests to write first

Start from one valid container signed with a test key, make one change, and run `segl verify`.

| ID | Change | Expected |
|---|---|---|
| B-1 | None | Accepted |
| B-2 | Wrong `magic` | `L-HEADER` |
| B-3 | `manifest_len` larger than the file | `L-HEADER` |
| B-4 | `flags` set to 1 | `L-HEADER` |
| B-5 | One byte added at the end | `L-HEADER` |
| S-1 | One bit changed in the manifest | `L-SIG` |
| S-2 | Valid signature made by a key that isn't in the policy | `L-SIG` |
| S-3 | Signature that uses SHA-1 | `L-SIG` |
| N-1 | Signed manifest with an unknown key | `L-MANIFEST` |
| N-2 | Signed manifest with keys in the wrong order | `L-MANIFEST` |
| N-3 | Signed manifest with the path `../x` | `L-MANIFEST` |
| N-4 | Signed manifest with `A.txt` and `a.txt` | `L-MANIFEST` |
| H-1 | One bit changed in a file | `L-HASH` |
| H-2 | Padding byte that isn't zero | `L-HASH` |
| P-1 | One signature where the threshold is 2 | `L-POLICY` |
| P-2 | Two signatures from the same key where the threshold is 2 | `L-POLICY` |
| P-3 | Signing key listed in `revoked` | `L-POLICY` |
| R-1 | Version lower than the highest seen | `L-ROLLBACK` |
| Q-1 | Policy that still has the withdrawn `crypto` field | `L-POLICY` |
| Q-2 | Entry with a broken ECDSA part | `L-SIG` |
| Q-3 | Entry with a broken XMSS part | `L-SIG` |
| K-1 | Algorithm marked `suspended` in the registry | `L-SIG` |
| K-2 | Algorithm marked `proposed` in the registry, release loader | `L-SIG` |
| L-1 | `segl run` with no `--policy` | Exit code 2 |
| L-2 | Policy file that is not deterministic CBOR | `L-POLICY` |
| N-5 | Library container that lists a build | `L-MANIFEST` |
| N-6 | `verify-source` with a `source_hash` that omits `segl.toml` | `L-SOURCE`. `verify` accepts and says that `source_hash` was not checked |
| D-1 | `segl.lock` whose `manifest_sha3_512` uses uppercase hex | Build refused, `E0701` |
| F-1 | `segl.toml` with an unknown key | Build refused, exit code 1 |

In addition, change every byte outside the signature section, one at a time. Every changed file MUST be refused. Fuzz the header, CBOR and OpenPGP parsers. They MUST never crash, hang or exceed their memory limits. Each container parser may use at most 16 MiB of memory in fuzz tests.

| ID | Change | Expected |
|---|---|---|
| S-4 | Signature that uses SHA-384 | `L-SIG` |
| L-3 | `segl-test run` with a Linux build that is not a static PIE ELF file | `L-TARGET` |
| L-4 | Release loader given a software test token | Refused |
| L-5 | Linux loader with no TPM | Reports rollback protection as unavailable |
| L-6 | Release container started in Xous hosted mode | Refused |
| FZ-1 | Fuzz input that would make a parser use more than 16 MiB | Parser stops. The test fails if the limit is exceeded |
| S-5 | Signature that uses SHA3-256 | `L-SIG` |
| T-1 | Test container in `segl-test` | Accepted |
| T-2 | Container marked `release`, signed with a test key, in `segl-test` | `L-PURPOSE` |
| T-3 | Test container in the release program | `L-SIG` |
| T-4 | Test container under the release rules with the made-up registry | `L-PURPOSE` |
| T-5 | Signed manifest without `purpose` | `L-MANIFEST` |
| T-6 | Signed manifest with the purpose `debug` | `L-MANIFEST` |
| T-7 | `purpose` changed after signing | `L-SIG` |
| T-8 | Signature from a key in the policy that isn't a listed test key, in `segl-test` | `L-SIG` |
| T-9 | Release policy in `segl-test` | `L-POLICY` |
| T-10 | Policy with a changed byte | `L-POLICY` |
| T-11 | `sign` in the release program | Unknown command, exit code 2 |
| L-8 | `segl verify` of a program container with no `--target`, on a host that is not `x86_64`, `aarch64` or `riscv64` | Exit code 2 |
| VS-1 | Unchanged source folder | Accepted |
| VS-2 | One byte changed in the body file | `L-SOURCE`, and the file is named |
| VS-3 | One byte changed in `segl.toml` | `L-SOURCE` |
| VS-4 | Extra file under `tests/` | `L-SOURCE`, and the file is named |
| VS-5 | File removed from `assets/` | `L-SOURCE`, and the file is named |
| VS-6 | Two source files swapped | `L-SOURCE` |
| VS-7 | Line endings changed from LF to CRLF | `L-SOURCE` |
| VS-8 | Symbolic link in the source tree | `L-SOURCE` |
| VS-9 | Extra file outside the source tree, such as `notes.txt` | Accepted, and the file is listed as not checked |
| VS-10 | Valid source, but a changed container | The same code as `segl verify` |
| VS-11 | Test container in the release program | `L-SIG` |
| VS-12 | The folder before and after the check | Identical |
| VS-13 | Unknown host without `--target` | Exit code 2 |
| VS-14 | Extra `.segl` file in the top folder | `L-SOURCE`, and the file is named |

Tests of format 2 and section 14.8. `tests/containers/base.sbx` is the base container.

| ID | Change | Expected |
|---|---|---|
| SG-1 | Entry with only one part | `L-SIG` |
| SG-2 | Parts from different key pairs | `L-SIG` |
| SG-3 | Swapped or wrong purpose texts | `L-SIG`, or `L-POLICY` for a policy |
| SG-4 | One changed bit in each part (`Q-2`, `Q-3`) | `L-SIG` |
| SG-5 | Wrong parameter set, curve or algorithm | Refused |
| SG-6 | Container of format 1 | `L-HEADER` with a message |
| SG-7 | Signature that is too long, too many entries, nonzero filler | `L-SIG` |
| SG-8 | Header changed after signing | `L-SIG` |
| SG-9 | Two policy entries share a half | `L-POLICY` |
| SG-10 | Policy signature with a broken or missing part, or a wrong root key | `L-POLICY` |
| CH-1 | Helper crashes | Refused |
| CH-2 | Helper hangs | Refused |
| CH-3 | Helper returns too much data | Refused |
| CH-4 | Helper gives a wrong answer | Refused |
| CH-5 | Helper missing or replaced | Refused |
| CH-6 | Helper without its sandbox | Refused |
| CH-7 | The helper is statically linked and runs in its own namespaces | Accepted only then |
| XS-1 | Two signers at once | Second refused |
| XS-2 | Stop between saving the state and releasing the signature | Number not used again |
| XS-3 | Missing or damaged state | Refused |
| XS-4 | State older than expected | Refused |
| XS-5 | Key with no numbers left | Refused |
| SG-11 | Bad container signature together with a bad policy signature or root key | `L-POLICY` |
| SG-12 | Another packet header form, missing or reordered subpackets, or an unhashed issuer that differs | `L-SIG` |
| SG-13 | Container file larger than `B6` allows | `L-HEADER` before reading |
| SG-14 | CBOR map that fills the largest manifest | Read within 5 seconds |
| SG-15 | The same manifest with two different signature sections | Same identifier (`N16`) |
| PS-1 | Every shorter length of a valid OpenPGP packet and container | Refused |
| PS-2 | Every single changed bit of a valid OpenPGP packet and container header | Refused, or listed with a reason |
| PS-3 | Every length field set to 0, 1, its largest value and one more than allowed | Refused unless the value is valid. No crash and no large memory use |
| SG-16 | OpenPGP packet of another form given to `attach`, `verify` or `run` | `L-SIG` and a line about the form |

### 16.5 Sealed container tests to write first

Use a software token in automated tests, and real tokens before a release.

| ID | Test | Expected |
|---|---|---|
| E-1 | Seal, then unseal with each group | Identical `.sbx` |
| E-2 | Only one slot of a two-slot group | `L-SEAL` |
| E-3 | One bit changed in `slots` | `L-SEAL` |
| E-4 | Two chunks swapped | `L-SEAL` |
| E-5 | Last chunk removed | `L-SEAL` |
| E-6 | Inner container with a bad signature | `L-SIG` |
| E-7 | Sealing with a single group and no override | Refused, exit code 2 |
| U-1 | Token removed while running, `halt` | Process ends within 2 seconds |
| U-2 | Search disk and swap for known plaintext | Nothing found |
| E-8 | Sealed header integer stored big-endian | `L-SEAL` |
| E-9 | `u32` group number in the KDF stored big-endian, then unlock | `L-SEAL` |
| E-10 | Wrapped key that is not 32-byte ciphertext plus 16-byte tag | `L-SEAL` |
| E-11 | OpenPGP slot message that is ASCII-armored | `L-SEAL` |
| E-12 | Version 4 key with PKESK version 6 | `L-SEAL` |
| E-13 | Slot message whose literal packet is not 32 bytes | `L-SEAL` |
| U-3 | Recovery key with a wrong checksum | Unlock refused |
| U-4 | Recovery key in lower case with hyphens | Accepted if the key is right |
| U-5 | USB removal during `halt` | Process ends within 2 seconds |
| U-6 | Withdrawn. Not reused | None |
| U-7 | `segl seal` with a PIN on the command line | Exit code 2 |
| U-8 | `segl seal` when the output file exists and `--force` is absent | Exit code 2 |
| U-9 | `seal.toml` with `on_removal = "stop"` | File refused |
| E-14 | Withdrawn. Not reused | None |
| U-10 | Presence check after unlock, with `pin` and `touch` true | Check succeeds with no PIN and no touch |
| U-11 | Challenge with no answer for 500 ms | Presence treated as lost |
| U-12 | Withdrawn. Not reused | None |
| U-13 | Recovery key with padding character `=` | Unlock refused |
| U-14 | Recovery key shorter than 56 letters after spaces are removed | Unlock refused |
| U-15 | `segl unseal` when the output file exists and `--force` is absent | Exit code 2 |
| U-16 | `segl slot list` on a sealed file | One line per slot id and type, exit code 0 |
| U-17 | `SEGL_PIN` set in the environment for `segl seal` | Exit code 2 |
| U-18 | Release loader asked to use a software token file | Refused |
| J-1 | `segl seal` with no `--policy` | Exit code 2 |
| J-2 | `segl slot add` with no `--slot` | Exit code 2 |
| J-3 | `segl slot remove` of an unknown id | Exit code 2 |
| U-19 | Unlock with `pin = true` and no PIN entered | Unlock refused |
| L-7 | Linux build that is a dynamic ELF file | `L-TARGET` |
| E-15 | OpenPGP slot message with a compressed packet | `L-SEAL` |
| U-20 | Withdrawn. Not reused | None |
| E-16 | Group with only a `fido2` slot | `L-SEAL` |
| E-17 | `presence` changed after sealing | `L-SEAL` |
| U-21 | Group with no `presence` slot and `on_removal = "lock"` | Refused, exit code 2 |
| U-22 | Presence answer over other bytes, or an old answer | Presence treated as lost |
| U-23 | Group with a `presence` slot and `on_removal = "lock"` | Accepted if the rest of the policy is valid |

### 16.6 Leak tests and illegal operations

Before a release, an implementation MUST have leak tests and tests of illegal operations. The method is in `docs/ai-testing.md`. Existing identifiers in this section stay as they are. Leak tests measure memory from outside the program. They do not add a language function.

The fuzzing requirement in section 16.4 stays. A fuzzer is not part of this draft.

### 16.7 GPU tests

- Every language test gives the same result with and without `--accel gpu`.
- Every example gives byte-identical output with both.
- With the GPU disabled during a build, the build finishes on the CPU.

### 16.8 Programs in test containers

These tests use the rules in section 14.6.

| ID | Case | Expected |
|---|---|---|
| PB-1 | Build, pack, sign with a test key, verify | Accepted |
| PB-2 | One byte of the program changed after signing | `L-HASH` |
| PB-3 | Program changed after the build, before packing | Packing refused, `E1102`, exit code 2 |
| PB-4 | Source changed after the build, before packing | Packing refused, `E1102`, exit code 2 |
| PB-5 | Build record for another target | Packing refused, `E1102`, exit code 2 |
| PB-6 | Container without a build for this computer | `L-TARGET` |
| PB-7 | `verify-source` with the right source | Accepted |
| PB-8 | `verify-source` with changed source | `L-SOURCE` |
| PB-9 | The same source built and packed twice | Identical files |
| PB-10 | The container in the release program | `L-SIG` |

### 16.9 Starting test programs

These tests use the rules in section 14.7.

| ID | Case | Expected |
|---|---|---|
| RUN-1 | `examples/first_program` | Exit code 0, rollback protection reported unavailable |
| RUN-2 | `main` returns `Err` | Exit code 1 |
| RUN-3 | `main` faults | Exit code 1 and the fault report |
| RUN-4 | Any container that `verify` refuses | Same code, nothing started |
| RUN-5 | Container with a permission that `J38` does not accept, hardening turned off or a bridge, or a service or library | Exit code 2, nothing started |
| RUN-6 | Program opens a file, creates a socket or process, starts another program, uses `ptrace`, maps writable and executable memory, or writes to an inherited descriptor | Ended by the sandbox, exit code 5 |
| RUN-7 | Program looks at its environment and arguments | None |
| RUN-8 | One sandbox layer missing | `L-SANDBOX`, exit code 3 |
| RUN-9 | Container file changed after it was read | The verified program runs |
| RUN-10 | `segl run` in the release program | Exit code 2 |
| RUN-11 | Program with tasks and `loop every` | Exit code 0 |
| RUN-12 | Program with the task note creates a process, or a program without the note creates a thread | Ended by the sandbox |
| RUN-13 | Tasks exchange messages through a channel and `select` | Exit code 0 |
| RUN-14 | `examples/two_tasks` with the stored test policy | Exit code 0 |
| RUN-15 | Exact allowlist of each runtime of `J53` | Only the listed calls and arguments |
| RUN-16 | Program of the basic or broker runtime creates a thread | Ended by the sandbox |
| RUN-17 | Program without permissions writes control characters, or faults | Cleaned text with `| `. The fault report is shown |

### 16.10 Broker

These tests use the rules in section 14.9.

| ID | Case | Expected |
|---|---|---|
| BR-1 | Each operation without its permission, sent by a hand-made program | `Denied` |
| BR-2 | `..`, absolute path, empty part, zero byte, part over 255 bytes | `Invalid_Name` |
| BR-3 | Symbolic link, device, pipe or socket | `Not_A_File` |
| BR-4 | A file is exchanged with a symbolic link while it is read | Content outside the area is never returned |
| BR-5 | Full disk | `No_Space`, old file unchanged |
| BR-6 | File over the limit, text that is not UTF-8 | `Too_Large`, `Invalid_Text` |
| BR-7 | Terminal escape sequences | Replaced, each line starts with `| ` |
| BR-8 | Damaged or too large request | Program ended, exit code 5 |
| BR-9 | Broker stops during a request | End of input or an error on the connection |
| BR-10 | Missing area, unlisted area | `L-SANDBOX`, nothing started |
| BR-11 | Program without permissions uses descriptor 4 | Ended by the sandbox |
| BR-12 | One layer of the broker sandbox missing | `L-SANDBOX` |
| BR-13 | `storage.write` only, then a read | `Denied` |
| BR-14 | Limits of `J45` passed | `Limit` |
| BR-15 | Replace a file with mode `07755` | Mode `0755`. A new file gets `0600` |
| BR-16 | Refused requests | Counted. Beyond the limit `Limit` |
| BR-17 | Operation 6 on a terminal | No echo while reading. Settings restored afterwards |
| BR-18 | Operation 6 with a timeout, a stopped program or a stopped broker | Settings restored |
| BR-19 | `ioctl` other than `TCGETS` and `TCSETS` in the broker | Ended by the sandbox |
| BR-20 | A built program calls `Console.read_secret` on a pseudo terminal: normal input, timeout, a crashed program, a stopped broker | Settings restored. The text was never shown |

### 16.11 Libraries

These tests use `D10` to `D22` and section 14.10. `A4-1`, `D4-1` and `D-1` belong here too.

| ID | Case | Expected |
|---|---|---|
| LIB-1 | One byte of a library changed | `E0701` |
| LIB-2 | Library signed by another allowed key, by an unknown key, or with purpose `release` | `E0701` |
| LIB-3 | Library file replaced after `seglc` read it | The verified bytes are compiled |
| LIB-4 | Older version, wrong hash, missing, extra or damaged line in `segl.lock` | `E0701` |
| LIB-5 | `seglc lock` with another signer or a lower version | Refused without the extra option |
| LIB-6 | Library calls `Console` without its own permission, directly or through a second library | `E0601` |
| LIB-7 | Permission of an indirect library missing | `E0603` naming the library |
| LIB-8 | Use of a private item or the content of a `private` type | `E0101` |
| LIB-9 | Declaration or variable named like a used library | `E0102` |
| LIB-10 | Too many libraries, too deep a chain, two versions of one library | `E1003`, `E1003`, `E0701` |
| LIB-11 | Revoked library key at build time and at start | `E0701`, `L-POLICY` |
| LIB-12 | Values moved, borrowed and dropped across the border | Same result in the interpreter and native code, no leaks |
| LIB-13 | Contracts, ranges, invariants and generics across the border | Same result in the interpreter and native code |
| LIB-14 | Build record and manifest list every library. `verify` shows them | Lists agree. A changed record is `E1102` |
| LIB-15 | Library with a bridge or hardening turned off | `E0701` |
| LIB-16 | SIR that crosses the border wrongly | Refused by both ownership checks |
| LIB-17 | `use` in a normal build of `seglc` | Refused with a message about release signatures |
| LIB-18 | Library file changed while `seglc` reads it | `E0701` when the bytes read are mixed |
| LIB-19 | Listed library signed by a key outside the policy | Accepted with a warning. A revoked key is still `L-POLICY` |
| LIB-20 | `seglc lock` adds a library for the first time | Version and key identifier are shown once |
| LIB-21 | `verify` report on dependencies | States what was and was not checked |

### 16.12 Rebuild check

| ID | Case | Expected |
|---|---|---|
| RB-1 | Same source and libraries | `identical`, exit code 0 |
| RB-2 | One character of the source changed | `different`, exit code 6, naming source and program |
| RB-3 | Another library given | `different`, naming the library |
| RB-4 | One asset changed | `different`, naming the asset |
| RB-5 | Program replaced before signing | `different`, naming the program |
| RB-6 | Another `seglc` version recorded | `can't be compared`, exit code 7, or `identical` when the program is identical |
| RB-7 | Another `ld` recorded or used | `can't be compared`, or `identical` when the program is identical |
| RB-8 | Source folder changed during the build | `can't be compared` |
| RB-9 | Two folders with other user, time and language settings | Same program, record and result |
| RB-10 | Permission added to the manifest, or a refused container | `different`, `can't be compared` |
| RB-11 | Only some of the `N18` keys, or the keys in a library | `L-MANIFEST` |

### 16.13 Crypto module

| ID | Case | Expected |
|---|---|---|
| CR-1 | RFC 8439 section 2.8.2 and RFC 9106 section 5.3 | Same output |
| CR-2 | HKDF-SHA3-512 and Argon2id compared with a second library | Same output |
| CR-3 | Every bit changed, every shorter length, wrong key, password or context, swapped data | `Refused` |
| CR-4 | The same text sealed twice | Different output |
| CR-5 | Weak or very large Argon2id parameters | `Refused` |
| CR-6 | A call without `crypto.use`, mixed key types, a key made or compared by hand | `E0601`, `E0201` |
| CR-7 | Damaged requests from a hand-made program | Program ended, exit code 5 |
| CR-8 | Broker stopped during a request, or too slow | `Unavailable` |
| CR-9 | Search for secrets in messages, memory and files | Not found |
| CR-10 | Stand-in in the interpreter and as native code | Same results |
| CR-11 | Stand-in output given to the broker, and a built program searched for the stand-in | `Refused`, not found |
| CR-12 | Random source fails | `Failed` |
| CR-13 | Bytes written and read through `Storage` | Same bytes, same limits as text |
| CR-14 | A changed check value, or the check value of another key, with ciphertext made to fit | `Refused` |
| CR-15 | Data in the earlier format `SEGLCRY1`, or that mark on current data | `Refused` |

---

## 17. Build plan

Each step is useful by itself and ends with something that can be tested.

| Step | Build | Done when |
|---|---|---|
| 1 | Container library in Rust: pack, sign, verify | Tests in 16.4 pass, except Q and R. Step 1 may use the test build. Release signing stays blocked |
| 2 | Loader for Linux x86-64 with permissions | A signed Segl program runs with only its listed permissions |
| 3 | Loader for Xous, first in hosted mode | The same container runs on Linux and Xous. Hosted mode is for development only. Release containers do not run in it |
| 4 | Post-quantum signatures and rollback counters | Q and R tests pass |
| 5 | Sealing with a software token, then real tokens | Tests in 16.5 pass |
| 6 | Lexer and parser | All examples in this document parse |
| 7 | Names, types, ranges, SIR, ownership and contracts | T, M and C tests pass. Ownership is checked on SIR |
| 8 | Machine code for `linux-x86_64` | Interpreter and native program give the same result for each test |
| 9 | Tasks, protected objects and channels | P tests pass |
| 10 | USB and token bridges, then network and GUI | Shared bridge tests pass on both systems |
| 11 | GPU acceleration | Tests in 16.7 pass |

Steps 1 to 5 use ordinary Rust programs, so they don't have to wait for the language. The Segl compiler is written in Rust for now. It does not call `rustc` to build a Segl program.

**Suggested starting points in Rust**

| Need | Crate to evaluate |
|---|---|
| OpenPGP | `pgp` (rPGP) or `sequoia-openpgp` |
| CBOR | `minicbor` |
| Encryption and hashing | RustCrypto crates |
| Lexer and parser | Hand-written lexer and recursive descent parser |
| Machine code | Cranelift, behind a small interface. First target `linux-x86_64` |
| Error messages | Positions as `line:column`. No extra crate is required |
| Linux isolation | `landlock`, `seccompiler` |
| FIDO2 and smartcards | `ctap-hid-fido2`, `pcsc`, `openpgp-card` |

These are suggestions, not approvals. Check each crate's maintenance, licence and audits, and record cryptographic ones under K4.

---

## 18. Open decisions

Further questions from the 0.4.0 draft are in `docs/decisions.md`. The licences are chosen (section 15.4). Changes to sections 9 to 12 need approval from two maintainers (`Z3`).

| Question | Recommendation |
|---|---|
| Who advises on Camellia-256-XTS? | Ask a cryptographer before release use (`K27`) |
| How are CatKDF inputs encoded for this set? | Fix the encoding with a cryptographer (`K19`) |
| How does a Xous device talk to a token? | Confirm USB host support first. Many microcontrollers can only act as a USB device. The alternatives are a smartcard interface or a token chip on the board |
| Which tokens support brainpoolP512r1 and XMSS? | Check before choosing hardware |
| Who reviews the OpenPGP parser? | An independent person before release use (`K29`) |
| Will the project meet Codeberg's rule on AI-generated code? | Decide how the code will be written before choosing the host |
| Final name? | Search for existing projects and trademarks before choosing |

---

## 19. References

- OpenPGP: [RFC 9580](https://www.rfc-editor.org/rfc/rfc9580)
- Post-quantum OpenPGP: [RFC 9980](https://www.rfc-editor.org/rfc/rfc9980.pdf)
- CBOR: [RFC 8949](https://www.rfc-editor.org/rfc/rfc8949)
- CDDL: [RFC 8610](https://www.rfc-editor.org/rfc/rfc8610)
- HKDF: [RFC 5869](https://www.rfc-editor.org/rfc/rfc5869)
- X25519: [RFC 7748](https://www.rfc-editor.org/rfc/rfc7748)
- ChaCha20-Poly1305: [RFC 8439](https://www.rfc-editor.org/rfc/rfc8439)
- ML-KEM, ML-DSA, SLH-DSA: NIST FIPS 203, 204 and 205
- BSI TR-02102-1, version 2026-01: [PDF](https://www.bsi.bund.de/SharedDocs/Downloads/EN/BSI/Publications/TechGuidelines/TG02102/BSI-TR-02102-1.pdf)
- CRYPTREC Ciphers List: [Specifications](https://www.cryptrec.go.jp/en/method.html), [List (Japanese)](https://www.cryptrec.go.jp/list/cryptrec-ls-0001-2022r2.pdf)
- Xous: [Xous Book](https://betrusted.io/xous-book/)
- Nitrokey 3: [Features](https://docs.nitrokey.com/nitrokey3/features)
- Base32: [RFC 4648](https://www.rfc-editor.org/rfc/rfc4648)
- Argon2: [RFC 9106](https://www.rfc-editor.org/rfc/rfc9106)
- XMSS: [RFC 8391](https://www.rfc-editor.org/rfc/rfc8391)
- Brainpool curves: [RFC 5639](https://www.rfc-editor.org/rfc/rfc5639)
- FrodoKEM: [frodokem.org](https://frodokem.org/)
- XTS: [NIST SP 800-38E](https://nvlpubs.nist.gov/nistpubs/Legacy/SP/nistspecialpublication800-38e.pdf)
