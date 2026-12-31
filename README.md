# Segl Language Specification

**Version:** 0.2 (draft)
**Date:** 31 December 2026
**Name:** "Segl" (Norwegian for "seal") is a working title.

Segl is a memory-safe programming language that combines Rust's ownership with Ada's range types and contracts. Every program ships in an OpenPGP-signed container, so tampering is detected before the program runs. A container can also be encrypted until a hardware token unlocks it.

> **Repository:** Codeberg (<https://codeberg.org>) is the preferred home for this specification, the code examples and the documentation. See [section 15](#15-repository-and-contributions), including Codeberg's rule on AI-generated code.

> **Draft status:** The grammar, examples and binary formats in this version have not been checked by a parser or an implementation. If the prose and the grammar disagree, report it as a defect.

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

Segl targets Xous-class embedded devices, servers and desktops from one source language. The compiler translates Segl to Rust, and `rustc` produces native code.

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

- **X1.** Source files are UTF-8 without a byte order mark. Line endings are LF. CRLF is accepted and treated as LF.
- **X2.** Identifiers are ASCII. Names are case-sensitive.
- **X3.** Bidirectional control characters are rejected everywhere, including in comments and strings.
- **X4.** Comments start with `--` and run to the end of the line. There are no block comments.

### 3.1 Tokens

```ebnf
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

### 4.2 Declarations

```ebnf
declaration = type_decl | const_decl | fn_decl | trait_decl | impl_decl
            | protected_decl | task_decl | bridge_decl | test_decl ;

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

trait_decl  = "trait" NAME [ generics ] NL { fn_decl NL } "end" ;
impl_decl   = "impl" [ generics ] [ type "for" ] type NL
              { fn_decl NL } "end" ;

protected_decl = "protected" NAME "is" NL
                 { NAME ":" type ":=" expression NL }
                 { fn_decl NL } "end" ;
task_decl   = "task" NAME [ "stack" INT ] [ "priority" INT ] "is" NL
              block "end" ;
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
postfix     = primary { "." NAME | "." INT | "[" range_expr "]"
                      | "(" [ arg { "," arg } ] ")" | "?" } ;
arg         = [ NAME ":" ] expression ;
primary     = literal | "self" | NAME
            | NAME "{" NAME ":" expression { "," NAME ":" expression } "}"
            | "(" [ expression { "," expression } ] ")"
            | "[" [ expression { "," expression } ] "]" ;
literal     = INT | DECIMAL | DURATION | STRING | "true" | "false" ;
```

- **G1.** Comparisons don't chain. `a < b < c` is a syntax error.
- **G2.** Mixing `|`, `^` and `&` without parentheses is a compile error.
- **G3.** `and` and `or` evaluate the right side only when needed.
- **G4.** All other operands are evaluated from left to right.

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
| `Sender<T>`, `Receiver<T>` | Channel ends |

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

### 5.3 Example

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

---

## 6. Ownership, contracts and faults

### 6.1 Ownership

- **M1.** Every value has one owner. Assigning or passing a value moves it, unless its type implements `Copy`.
- **M2.** At any point a value has either one `&mut` reference or any number of `&` references.
- **M3.** A reference MUST NOT outlive the value it points to.
- **M4.** Lifetimes are inferred. A function that returns a reference derives it from `self`, or from its only reference parameter. Other cases are compile errors in version 1.
- **M5.** Values are dropped in reverse order of declaration at the end of their block.
- **M6.** Segl source has no `unsafe`. Generated crates start with `#![forbid(unsafe_code)]`.
- **M7.** Array and slice access is always checked.
- **M8.** `Secret<T>` is wiped when dropped, doesn't implement `Copy` or any printing trait, and compares in constant time.

In the `embedded` profile:

- **M9.** Recursion, direct or indirect, is a compile error.
- **M10.** Every task declares its stack size. The compiler rejects a task whose worst-case stack use is larger, or can't be determined.
- **M11.** Heap memory comes from a pool whose size is fixed in the build configuration.

### 6.2 Contracts

- **C1.** `pre` is checked on entry, `post` on return, and a record's `invariant` when a public function that can change it returns.
- **C2.** Contracts are checked in every build. The compiler MAY remove a check only when it has proved that it always holds.
- **C3.** Contract expressions MUST NOT have side effects. They may call only functions that have no `&mut` parameters, use no bridges and don't touch protected objects.
- **C4.** In `post`, `result` is the return value and `old(x)` is the value of `x` on entry. `x` MUST implement `Copy`.
- **C5.** A contract in the body MUST match the one in the specification.
- **C6.** Making `pre` stricter or `post` weaker requires a new major version.

### 6.3 Faults

- **F1.** A failed range, bounds, overflow, contract or `assert` check is a fault.
- **F2.** A fault ends the whole process and can't be caught inside it. Destructors for `Secret<T>` run where possible, and the operating system reclaims the rest.
- **F3.** The report holds the fault code, container name, version and source position. It MUST NOT contain variable values.
- **F4.** The supervisor applies the policy `restart`, `stop` or `reboot`. The default is to restart up to three times within 60 seconds, then stop.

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
- **P4.** `channel(n)` returns a `Sender<T>` and a `Receiver<T>` with room for `n` messages. `n` is a constant.
- **P5.** `send` and `receive` take a timeout and return `Result`. `select` always has a `within` branch.
- **P6.** In the `embedded` profile, tasks are declared at container level and are all created at startup.
- **P7.** Priorities run from 1 (lowest) to 31. On Xous, and on Linux without real-time rights, they are hints.
- **P8.** `loop every d` starts each pass `d` after the previous planned start. If a pass overruns, missed starts are skipped and counted.

These rules prevent data races. They don't prevent every deadlock, because two tasks can wait for each other until their timeouts expire.

Between containers, channels carry deterministic CBOR (RFC 8949, section 4.2.1), with a maximum of 64 KiB per message unless the service's specification sets another limit. The receiver checks every range type while decoding, and a value out of range is an error rather than a fault. The transport is Xous messages on Xous and Unix sockets on Linux.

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

- **D1.** `use Sensors 1.4 signed_by "<fingerprint>"` accepts version 1.4.0 or later within major version 1, signed by that key.
- **D2.** `segl.lock` records the exact version and the SHA-256 of each dependency's manifest. A build fails if they don't match.
- **D3.** A library ships its source and is compiled into the importing container. A service ships native builds and runs as its own process.
- **D4.** Cyclic dependencies are a compile error.

### 8.3 Permissions

| Permission | Arguments |
|---|---|
| `gpio.read`, `gpio.write` | `bank`, `pin` |
| `usb.device`, `usb.host` | `class`, `vendor`, `product` |
| `net.connect`, `net.listen` | `host`, `port`, `protocol` |
| `gui.window` | None |
| `storage.read`, `storage.write` | `area` |
| `token.use` | `kind` |
| `boot.state` | None (read only) |
| `service.call` | `name` |

- **A1.** Access is denied unless the manifest lists it.
- **A2.** An omitted argument means "any". The compiler warns about it, and `segl verify` shows it to the user.
- **A3.** The compiler rejects use of a bridge without its permission. The operating system enforces the same limit at run time.
- **A4.** A library's permissions MUST also be listed by the container that uses it.
- **A5.** On Linux, `net.connect` with a host name is enforced by the network bridge, because the kernel only filters addresses and ports.

---

## 9. Signed container format

File extension: `.sbx`. All integers are little-endian.

### 9.1 Header (64 bytes)

| Offset | Size | Field | Value |
|---|---|---|---|
| 0 | 8 | `magic` | ASCII `SEGLBOX1` |
| 8 | 2 | `major` | 1 |
| 10 | 2 | `minor` | 0 |
| 12 | 4 | `flags` | 0 |
| 16 | 8 | `manifest_off` | 64 |
| 24 | 8 | `manifest_len` | At most 262,144 |
| 32 | 8 | `sigs_off` | `manifest_off + manifest_len` |
| 40 | 8 | `sigs_len` | At most 262,144 |
| 48 | 8 | `payload_off` | `sigs_off + sigs_len`, rounded up to a multiple of 4096 |
| 56 | 8 | `payload_len` | Rest of the file |

- **B1.** The loader MUST check each field against this table, using overflow-safe arithmetic, before allocating memory.
- **B2.** `payload_off + payload_len` MUST equal the file size.
- **B3.** All padding bytes MUST be zero.
- **B4.** An unknown `major`, `minor` or flag is rejected.

### 9.2 Signature section

```text
u32   count                    1 to 8
count times:
   u32   length
   u8[]  one binary OpenPGP signature packet
```

- **S1.** Each signature is a detached OpenPGP signature of type 0x00 (binary document) over the exact manifest bytes.
- **S2.** The signature hash MUST be SHA-256, SHA-384, SHA-512, SHA3-256 or SHA3-512, and MUST meet the requirements of the signature algorithm.
- **S3.** Allowed signature algorithms are those in [section 11](#11-cryptography-and-post-quantum-support).
- **S4.** Data in the unhashed part of a signature packet MUST NOT affect any decision, except to help find the key.
- **S5.** Release keys SHOULD be kept on a hardware token.

### 9.3 Manifest

The manifest is deterministic CBOR (RFC 8949, section 4.2.1). Its structure in CDDL (RFC 8610):

```cddl
manifest = {
  "format":         "segl-manifest-1",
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
  "toolchain":      { "segl": tstr, "rustc": tstr }
}

name       = tstr .regexp "[A-Za-z][A-Za-z0-9_]{0,63}"
digest     = bstr .size 32
permission = { "id": tstr, "args": { * tstr => tstr / uint } }
dependency = { "name": name, "version": [uint, uint, uint],
               "manifest_sha256": digest, "signer": bstr }
build      = { "target": tstr, "path": tstr }
file       = { "path": tstr, "offset": uint, "size": uint,
               "sha256": digest }
```

- **N1.** Duplicate keys, unknown keys, non-deterministic encoding and trailing bytes are rejected.
- **N2.** `files` is sorted by the bytes of `path`. File data follows the same order in the payload.
- **N3.** `offset` counts from `payload_off`. Each file starts at the next multiple of 4096, and the payload ends with the last file.
- **N4.** Paths are ASCII, use `/`, and are at most 255 bytes. Empty parts, `.`, `..`, a leading `/`, a backslash and duplicates are rejected. Names that differ only in case are duplicates.
- **N5.** There are no symbolic links, devices or permission bits in a container.
- **N6.** `source_hash` is the SHA-256 of the source tree, encoded as a deterministic CBOR array of `[path, sha256]` pairs sorted by path.
- **N7.** Programs and services have at least one build. Libraries have none.

---

## 10. Loading and trust

### 10.1 Chain of trust

| Stage | Checks | Signature type |
|---|---|---|
| Boot ROM or UEFI | Bootloader | The platform's own scheme |
| Bootloader | Kernel, Segl loader and root key | Ed25519 or the platform's scheme |
| Segl loader | Trust policy and containers | OpenPGP |

OpenPGP parsing stays out of the first two stages to keep them small. Without secure boot, an attacker with write access can replace the loader. The loader MUST report that state to the user.

### 10.2 Trust policy

The device owner's root key signs the policy with a detached OpenPGP signature over its exact bytes.

```cddl
policy = {
  "format":  "segl-policy-1",
  "version": uint,
  "crypto":  "classical" / "hybrid",
  "keys":    { * keyid => bstr },     ; OpenPGP public keys
  "rules":   [* rule],
  "revoked": [* bstr]                 ; fingerprints
}
keyid = tstr
rule  = { "containers": tstr,         ; exact name, or prefix ending in "*"
          "keys":       [+ keyid],
          "threshold":  uint,
          ? "unsafe_threshold": uint }
```

- **L1.** The rule with an exact name wins. Otherwise the longest matching prefix wins. With no match, the container is refused.
- **L2.** `threshold` counts signatures from different keys. `unsafe_threshold` replaces it when `unsafe_bridges` isn't empty.
- **L3.** A key is revoked by publishing a policy with a higher `version`. An older policy than the stored one is refused.
- **L4.** Version counters use storage that can't be rolled back, such as a TPM or on-chip counters. Where none exists, the loader MUST report rollback protection as unavailable.
- **L5.** A device without a trusted clock ignores key expiry dates and relies on L3.

### 10.3 Loading steps

The loader does these in order, and any failure stops the load with the code shown.

| Step | Action | Error code |
|---|---|---|
| 1 | Check the header and limits | `L-HEADER` |
| 2 | If the container is sealed, unlock it (section 12) | `L-SEAL` |
| 3 | Verify the signatures over the raw manifest bytes | `L-SIG` |
| 4 | Parse the manifest and check rules N1 to N7 | `L-MANIFEST` |
| 5 | Apply the trust policy | `L-POLICY` |
| 6 | Compare the version with the highest version seen | `L-ROLLBACK` |
| 7 | Hash every file, and check that padding is zero | `L-HASH` |
| 8 | Find a build for this target | `L-TARGET` |
| 9 | Load the services it depends on, using these same steps | `L-DEP` |
| 10 | Create the process with only the listed permissions | `L-SANDBOX` |
| 11 | Store the new highest version, then start | `L-COUNTER` |

- **L6.** The bytes that run MUST be the bytes that were verified. They are held in private memory, or in storage locked against writing before step 3.
- **L7.** Every refusal is logged with the container name (if step 4 passed), the error code and the key fingerprint.
- **L8.** On Linux, a sealed `memfd` or fs-verity meets L6. On Xous, the image is mapped read-only and no other process can write to it.

---

## 11. Cryptography and post-quantum support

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
id = "ML-KEM-768"
use = "key-encapsulation"
status = "proposed"          # proposed, active, suspended or removed
quantum_resistant = true

[[algorithm.review]]
organization = "NIST"
document = "FIPS 203"
url = "https://csrc.nist.gov/pubs/fips/203/final"
covers_parameter_set = true

[[algorithm.review]]
organization = "BSI"
document = "TR-02102-1, version 2026-01"
url = "https://www.bsi.bund.de/"
covers_parameter_set = true
```

An entry becomes `active` when two maintainers have opened both documents and confirmed K1 to K3. `segl` refuses to use any algorithm that isn't `active`.

### 11.3 Starting set

All entries start as `proposed`. The reviews below are candidates that maintainers still have to confirm.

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

X25519 has the weakest case under K2, because the NIST document covers the curve rather than the X25519 function. It needs a decision before it can become `active` (section 18).

BSI's guideline doesn't recommend the 128-bit SLH-DSA sets. `SLH-DSA-SHAKE-128s` and `128f` therefore don't meet K1 through the reviews listed here.

### 11.4 Post-quantum modes

Post-quantum OpenPGP is defined in [RFC 9980](https://www.rfc-editor.org/rfc/rfc9980.pdf) (June 2026).

| Purpose | RFC 9980 algorithm | ID | Segl status |
|---|---|---|---|
| Signature | ML-DSA-65+Ed25519 | 30 | Required for `hybrid` |
| Signature | ML-DSA-87+Ed448 | 31 | Optional |
| Signature | SLH-DSA-SHAKE-256s | 34 | Optional, suited to long-lived root keys |
| Encryption | ML-KEM-768+X25519 | 35 | Required for `hybrid` |
| Encryption | ML-KEM-1024+X448 | 36 | Optional |

- **Q1.** With `"crypto": "classical"`, Ed25519 signatures are accepted, and so are all hybrid ones.
- **Q2.** With `"crypto": "hybrid"`, every counted signature MUST use a quantum-resistant algorithm from the table.
- **Q3.** ML-DSA and ML-KEM are used only together with their classical partner. An attacker then has to break both.
- **Q4.** Both parts of a composite signature MUST verify.
- **Q5.** RFC 9980 requires version 6 keys and signatures for ML-DSA and SLH-DSA.
- **Q6.** Every algorithm in a composite MUST be `active` in the registry.
- **Q7.** The mode comes only from the signed trust policy. A container can't ask for a weaker mode.

**Tool support:** choose signing software that implements RFC 9980. GnuPG has followed its own format for newer keys, so check that a given version produces RFC 9980 signatures before using it in `hybrid` mode. Classical Ed25519 signing works with ordinary GnuPG. Check hardware tokens in the same way.

**Size:** an ML-DSA-65 signature is 3,309 bytes and its public key 1,952 bytes, compared with 64 and 32 bytes for Ed25519. Loaders on small devices need buffers for this.

### 11.5 Adding an algorithm

1. Open a proposal with both review documents, the parameter set and the intended use.
2. Two maintainers confirm K1 to K3.
3. Add official test vectors to `tests/crypto/`.
4. Record the implementation review (K4).
5. Set the entry to `active` in a new minor version of the specification.

---

## 12. Sealed containers

Sealing is optional. A sealed container is encrypted on disk and can't be read or started until an enrolled key unlocks it. This replaces code obfuscation, because obfuscated code can still be copied and analysed.

File extension: `.sbxs`.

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
fingerprint = "<fingerprint>"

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

**Post-quantum:** an `openpgp` slot is quantum-resistant only if the token supports ML-KEM-768+X25519. A `fido2` slot stores no public-key ciphertext on disk, so it is the better choice for long-term secrecy until tokens support ML-KEM.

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
slot = { "id": tstr, "type": "openpgp", ? "fpr": bstr, "message": bstr }
     / { "id": tstr, "type": "fido2", "credential": bstr, "salt": bstr .size 32 }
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
- **E5.** Leaving out `fpr` hides which key opens the slot. The loader then tries each connected token.
- **E6.** Sealing never replaces signing. After decryption, the loader continues from step 1 with the inner container.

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
- **U6.** A recovery key is shown once, as Base32 with a checksum, and isn't stored.

> ⚠️ If every token and recovery key is lost, the data can't be recovered.

### 12.6 Limits

- **Loader and prompt:** these can be signed but not encrypted. On Linux, combine sealing with LUKS2, which [supports FIDO2 tokens and recovery keys](https://man7.org/linux/man-pages/man1/systemd-cryptenroll.1.html).
- **Fake prompt:** without secure boot, a changed loader could capture the PIN.
- **Locked, not off:** with `lock`, code and data already in memory stay there. Use `halt` when theft is the concern.
- **Unattended servers:** a server that needs a token can't restart by itself unless the token stays plugged in, which removes most of the theft protection.

---

## 13. Bridges, targets and hardening

### 13.1 Bridges

A bridge is declared in Segl and implemented as a Rust crate for each target.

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
- **R2.** The compiler generates a Rust trait from the declaration, and the crate implements it.
- **R3.** A bridge MUST check every length and value from outside before passing it on.
- **R4.** `unsafe` is allowed only in bridge crates. Every block needs a `// SAFETY:` comment, and the build runs with Clippy's `undocumented_unsafe_blocks` as an error.
- **R5.** A bridge that contains `unsafe` is listed in `unsafe_bridges`.
- **R6.** A bridge that is missing for a target is a compile error.
- **R7.** The secure boot bridge can't change boot keys or turn off verification.
- **R8.** Text typed into a secret input reaches the container only as `Secret<String>`.

### 13.2 Targets

| Segl target | Rust target | Isolation |
|---|---|---|
| `xous-rv32` | `riscv32imac-unknown-xous-elf` | Xous processes |
| `linux-x86_64` | `x86_64-unknown-linux-musl` | Namespaces, seccomp, Landlock |
| `linux-arm64` | `aarch64-unknown-linux-musl` | Namespaces, seccomp, Landlock |
| `linux-rv64` | `riscv64gc-unknown-linux-musl` | Namespaces, seccomp, Landlock |

The Xous target is [tier 3 in Rust](https://doc.rust-lang.org/rustc/platform-support/riscv32imac-unknown-xous-elf.html), so the Rust project doesn't build or test it automatically. Systems without an MMU are outside version 1.

### 13.3 Hardening

These are on by default. Turning off H3 or H4 is recorded in `hardening_off`. The others can't be turned off.

- **H1.** Memory is never writable and executable at the same time.
- **H2.** Range, bounds, overflow and contract checks stay on in release builds.
- **H3.** Linux builds use address randomisation, full RELRO and stack protection where the toolchain supports it.
- **H4.** Control-flow protection is used where the CPU and toolchain support it: CET on x86-64, and PAC and BTI on ARM64.
- **H5.** A process starts with only its listed permissions and can't gain more.
- **H6.** Crash reports and logs never include secrets.
- **H7.** Release builds are reproducible. The same source and toolchain give identical files.

---

## 14. Compiler, GPU acceleration and tools

### 14.1 Compiler stages

| Stage | Input | Output |
|---|---|---|
| 1. Lex | Source | Tokens with positions |
| 2. Parse | Tokens | Syntax tree |
| 3. Resolve | Syntax tree, dependency specifications | Names linked to declarations |
| 4. Check | Resolved tree | Types, contracts, permissions, stack use |
| 5. Lower | Checked tree | Rust crate and source map |
| 6. Build | Rust crate | Native build from `rustc` |
| 7. Pack | Builds, assets | `.sbx` file |

Stages 1 to 5 SHOULD be written in Rust with no `unsafe`.

### 14.2 Translation to Rust

| Segl | Rust |
|---|---|
| Range type | Newtype with a private field and a checked constructor |
| `new` type | Newtype |
| Fixed-point type | Newtype over an integer |
| `enum`, `record`, `trait`, `impl` | `enum`, `struct`, `trait`, `impl` |
| `pre` | Check at the start of the function |
| `post` | The body becomes an inner function, and its result is checked |
| Protected object | `static` with a reader-writer lock |
| Task | Thread with a set stack size |
| Channel | Bounded channel |
| `Secret<T>` | Wrapper that wipes on drop |
| `a + b` | Checked addition that faults on overflow |
| Fault | Call to the runtime's `fault(code, position)`, then abort |

For example, `type Percent is range 0 .. 100` becomes:

```rust
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Percent(i32);

impl Percent {
    pub fn try_from_base(v: i32) -> Result<Self, RangeError> {
        if (0..=100).contains(&v) { Ok(Self(v)) } else { Err(RangeError) }
    }
    pub(crate) fn store(v: i32, pos: SourcePos) -> Self {
        match Self::try_from_base(v) {
            Ok(p) => p,
            Err(_) => segl_rt::fault(FaultCode::Range, pos),
        }
    }
}
```

- **V1.** Generated names that could clash with Rust keywords get the prefix `r#`, or the suffix `_` where `r#` isn't allowed.
- **V2.** The source map links every generated line to a Segl position. Errors from `rustc` MUST be shown at the Segl position.
- **V3.** The generated crate uses `panic = "abort"` and `overflow-checks = true`.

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
| `E0301` | Use after move |
| `E0302` | Conflicting borrows |
| `E0303` | Reference outlives its value |
| `E0401` | Contract has side effects |
| `E0402` | Body doesn't match the specification |
| `E0501` | Recursion in the `embedded` profile |
| `E0502` | Stack use too large or unknown |
| `E0503` | Blocking call in a protected object |
| `E0601` | Missing permission |
| `E0602` | Bridge missing for a target |
| `E0701` | Dependency doesn't match `segl.lock` or its signer |
| `E0801` | Algorithm not `active` in the registry |

### 14.4 GPU-accelerated compilation (optional)

`segl build --accel gpu` lets the compiler run suitable stages on a GPU. Published research has shown [lexing, parsing and semantic analysis](https://theses.liacs.nl/pdf/2020-2021-VoetterRobin.pdf) and [code generation](https://theses.liacs.nl/pdf/2020-2021-HuijbenMarcel.pdf) running on GPUs.

| Stage | On the GPU | Why |
|---|---|---|
| Lexing | Yes | The same small task repeated over the source text |
| Parsing | Yes | Possible with a grammar suited to parallel parsing |
| Name lookup and simple type checks | Optional | Parallel for each function |
| SHA-256 of many files | Yes | Each file is independent |
| Borrow checking, optimisation, `rustc` | No | `rustc` runs on the CPU |
| Signing, sealing, key handling | **Never** | GPU memory isn't protected well enough for secrets |

- **GA1.** The CPU compiler is the reference. GPU support is optional for a conforming implementation.
- **GA2.** Both MUST produce identical output files and identical error messages.
- **GA3.** If no suitable GPU is found, or a GPU stage fails, the compiler falls back to the CPU and says so.
- **GA4.** Hashes in a release manifest are recomputed on the CPU before signing.
- **GA5.** The recommended interface is Vulkan compute through `wgpu`, so that it isn't tied to one manufacturer.
- **GA6.** The compiler uses the GPU only above a size threshold, because copying data to the GPU costs time on small projects.

**Expected gain:** while Segl compiles through Rust, `rustc` will probably take most of the build time, and the GPU can't shorten that part. A large gain would need a separate GPU code generator, which could be added later for debug builds.

Running Segl programs themselves on a GPU is a different feature and isn't part of version 1.

### 14.5 Commands

| Command | Purpose |
|---|---|
| `segl new <name>` | Create a project |
| `segl check` | Run stages 1 to 4 |
| `segl build [--target T] [--accel gpu]` | Run stages 1 to 6 |
| `segl test` | Run `test` blocks and files in `tests/` |
| `segl pack` | Create an unsigned `.sbx` |
| `segl manifest <file>` | Write out the raw manifest bytes for an external signing tool |
| `segl sign --key <fpr>` | Sign using a token or OpenPGP tool |
| `segl attach <file> <sig>` | Add a signature made elsewhere |
| `segl verify <file> --policy <p>` | Do steps 1 to 8 without starting |
| `segl run <file>` | Verify and start |
| `segl seal`, `segl unseal` | Add or remove encryption |
| `segl slot add\|list\|remove` | Manage unlock slots |

Exit codes: 0 success, 1 compile or test failure, 2 wrong usage, 3 verification refused, 4 unlock failed, 5 internal error. With `--json`, results are written as one JSON object per line.

Signing by hand with GnuPG:

```sh
segl manifest tank_control.sbx > manifest.cbor
gpg --local-user <fingerprint> --detach-sign --output manifest.sig manifest.cbor
segl attach tank_control.sbx manifest.sig
```

---

## 15. Repository and contributions

**Codeberg is the preferred repository** for the specification, code examples and documentation. Mirrors elsewhere are read-only copies.

```text
segl-spec/
├── SPECIFICATION.md
├── LICENSE
├── CHANGELOG.md
├── crypto/registry.toml
├── examples/
├── docs/
└── tests/
    ├── compile-pass/
    ├── compile-fail/
    ├── run/
    ├── container/
    ├── sealed/
    └── crypto/
```

### 15.1 Codeberg rules to know first

- **AI-generated code:** since July 2026, Codeberg's terms have [banned projects that mostly consist of code written by generative AI tools](https://www.omgubuntu.co.uk/2026/07/codeberg-bans-ai-generated-code). People have to write most of the code for a project hosted there. Ask Codeberg if a project's situation is unclear.
- **Licence:** Codeberg is meant for [free and open-source content](https://docs.codeberg.org/getting-started/faq/). Choose a licence before publishing.
- **Fallback:** if a repository doesn't fit Codeberg's rules, a self-hosted Forgejo server uses the same software.

### 15.2 Contribution rules

- **Z1.** A change to the language or a format needs a written proposal, a specification change and at least one test.
- **Z2.** Commits and releases are signed with OpenPGP.
- **Z3.** Changes to sections 9 to 12 need approval from two maintainers.
- **Z4.** Contributors state when AI tools were used.
- **Z5.** Security problems are reported privately to the maintainers' published OpenPGP key.
- **Z6.** The specification uses semantic versioning. Before 1.0, any version may break compatibility.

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
-- error: E0202 at 9:24
container body Test

   type Percent is range 0 .. 100

   fn f() is
      let p: Percent :=  101
   end
end
```

`expect` is `compile-pass`, `compile-fail`, `run-pass` or `fault`. For `fault`, the line `-- fault: F-RANGE` gives the code. Positions are `line:column`, starting from 1. A single-file test may leave out its specification file.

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
| T3-1 | (60 + 60) / 2 stored in `Percent` | Passes with 60 |
| T4-1 | `i32` maximum plus 1 | `F-OVERFLOW` |
| T5-1 | Two `new u8` types added together | `E0201` |
| T7-1 | `match` with a missing variant | `E0203` |
| T9-1 | Record layout with overlapping bits | `E0205` |
| T10-1 | Division by a variable that is 0 | `F-DIVZERO` |
| T13-1 | Call that ignores its `Result` | `E0204` |
| M1-1 | Value used after being moved | `E0301` |
| M2-1 | Two `&mut` references at the same time | `E0302` |
| M3-1 | Returned reference to a local value | `E0303` |
| M7-1 | Index equal to the array length | `F-BOUNDS` |
| M8-1 | Printing a `Secret<T>` | `E0201` |
| M9-1 | Two functions that call each other, `embedded` | `E0501` |
| C1-1 | Call that breaks `pre` | `F-PRE` |
| C1-2 | Body that breaks `post` | `F-POST` |
| C3-1 | Contract that calls a `&mut` function | `E0401` |
| P3-1 | `receive` inside a protected object | `E0503` |
| A3-1 | Bridge used without its permission | `E0601` |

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
| S-2 | Signature made by a key that isn't in the policy | `L-SIG` or `L-POLICY` |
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
| Q-1 | Ed25519 signature with policy `hybrid` | `L-POLICY` |
| Q-2 | Composite signature with a broken Ed25519 part | `L-SIG` |
| Q-3 | Composite signature with a broken ML-DSA part | `L-SIG` |
| K-1 | Algorithm marked `suspended` in the registry | `L-SIG` |

In addition, change every byte outside the signature section, one at a time. Every changed file MUST be refused. Fuzz the header, CBOR and OpenPGP parsers. They MUST never crash, hang or exceed their memory limits.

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

### 16.6 GPU tests

- Every language test gives the same result with and without `--accel gpu`.
- Every example gives byte-identical output with both.
- With the GPU disabled during a build, the build finishes on the CPU.

---

## 17. Build plan

Each step is useful by itself and ends with something that can be tested.

| Step | Build | Done when |
|---|---|---|
| 1 | Container library in Rust: pack, sign, verify | Tests in 16.4 pass, except Q and R |
| 2 | Loader for Linux x86-64 with permissions | A signed Rust program runs with only its listed permissions |
| 3 | Loader for Xous, first in hosted mode | The same container runs on Linux and Xous |
| 4 | Post-quantum signatures and rollback counters | Q and R tests pass |
| 5 | Sealing with a software token, then real tokens | Tests in 16.5 pass |
| 6 | Lexer and parser | All examples in this document parse |
| 7 | Functions, records, enums and range types | T tests pass |
| 8 | Ownership and contracts | M and C tests pass |
| 9 | Tasks, protected objects and channels | P tests pass |
| 10 | USB and token bridges, then network and GUI | Shared bridge tests pass on both systems |
| 11 | GPU acceleration | Tests in 16.6 pass |

Steps 1 to 5 use ordinary Rust programs, so they don't have to wait for the language.

**Suggested starting points in Rust**

| Need | Crate to evaluate |
|---|---|
| OpenPGP | `pgp` (rPGP) or `sequoia-openpgp` |
| CBOR | `minicbor` |
| Encryption and hashing | RustCrypto crates |
| Lexer and parser | `logos`, with a hand-written recursive descent parser |
| Error messages | `ariadne` or `miette` |
| Linux isolation | `landlock`, `seccompiler` |
| FIDO2 and smartcards | `ctap-hid-fido2`, `pcsc`, `openpgp-card` |

These are suggestions, not approvals. Check each crate's maintenance, licence and audits, and record cryptographic ones under K4.

---

## 18. Open decisions

| Question | Recommendation |
|---|---|
| Does X25519 meet the two-organization rule? | Find a second review of the X25519 function itself, or let maintainers decide whether the review of the curve is enough. RFC 9980's main encryption algorithm depends on it |
| How does a Xous device talk to a token? | Confirm USB host support first. Many microcontrollers can only act as a USB device. The alternatives are a smartcard interface or a token chip on the board |
| Which tokens support post-quantum keys? | Check before choosing `hybrid`. Use `fido2` slots for sealing until then |
| Which OpenPGP library should the loader use? | Compare rPGP and Sequoia for size, memory use and RFC 9980 support |
| Will the project meet Codeberg's rule on AI-generated code? | Decide how the code will be written before choosing the host |
| Which licences? | One open licence for the code and one for the text |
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
