# Ownership review

This document is for a person who reviews how `seglc` 0.16.0 enforces `M1` to `M32` of the specification. An AI tool wrote it from reading the code. It is not an independent review, and nobody has proved the checker correct.

## Where to look

Source files are in `tools/segl-compiler/src`. Test files named after a rule are in `tests/compile-pass`, `tests/compile-fail` and `tests/run`. `tools/segl-compiler/tests/suite.rs` runs all of them, and `tools/segl-compiler/tests/own.rs` runs the ownership ones.

`compile` in `lib.rs` runs four steps, and `deps::compile` does the same for a build with libraries. `check.rs` and `lower.rs` check types and produce SIR. `sircheck.rs` checks that the SIR is well formed. `own.rs` checks ownership on the SIR. `recheck.rs` then checks the finished SIR again.

## Second check

`recheck.rs` has its own analysis. It uses the SIR data types and the type helpers in `sir.rs`, but no code from `own.rs` or `sircheck.rs` apart from the name of the internal error. On every reachable path it requires that:

- each value that owns heap memory is dropped or moved before it is overwritten or the function returns, and is never copied
- no value, and no part taken out of a temporary, is used after it was moved or dropped
- no reference is used after the slot it points to ended or was moved, and no reference to a local slot is returned
- each overflow, division, bounds and range check comes before the operation it protects, and still holds there

A failure is an internal error (exit code 5). `native::build` runs the check again before it writes anything. `tests/recheck.rs` holds faulty SIR for each of these rules.

What the second check does not cover:

- It does not check `M2`, so two conflicting `&mut` references are refused only by `own.rs`.
- It follows values that own heap memory. A wrong copy of a record without heap memory passes.
- A second `drop` of the same slot is allowed, because lowering emits `drop` after conditional moves and both backends ignore a drop of an empty slot.
- It trusts `ret_from` and does not look at whether contract and `assert` checks were emitted. For a `new` type the range check comes directly after the arithmetic that produced the value.
- The step of a `for` loop over a range type needs no range check when the counter is known to differ from the upper bound.
- It does not walk unreachable code, which is never run. Generic bodies checked alone skip it.
- The same AI tool wrote both checks, so they may share wrong assumptions.

## What is hard to check

- **Trust in lowering.** `own.rs` sees only SIR. If `lower.rs` leaves out a move, a borrow or an `end`, the checker cannot know. `lower.rs` is several times larger than `own.rs`.
- **Reborrows in loops.** One instruction has one loan for all turns of a loop. `C::settle` approximates which reborrow is inside which. This is the most intricate part.
- **Temporaries.** Partial moves out of temporaries, and hidden borrows for comparisons and patterns, rely on conventions in `lower.rs`.
- **Exemptions for invariants.** `C::inst` skips instructions that touch a temporary named `invariant` and the borrows passed to invariant functions.
- **Exhaustive matches.** `InstKind::ops`, `dst`, `inspected`, `succ` and `is_term`, `Builtin::returns_ref`, `own.rs` and `recheck.rs` name every instruction, so a new one is a compile error. A reviewer still has to see that each new instruction went into the right arm. `sircheck.rs`, `lower.rs` and `codegen.rs` still use `if let` and catch-all arms.
- **Built-ins.** `Builtin::returns_ref` is written by hand. `recheck.rs` has a second hand-written list.
- **Backends.** A correct checker does not show that `codegen.rs` and `tools/segl-rt` keep the same guarantees. The tests compare results and count leaks.
- **Test origin.** Most tests were written together with the checker, with an AI tool. There has been no fuzzing of the checker.

## Rules

### M1

Every value has one owner. Assigning or passing a value moves it, unless its type implements `Copy`.

- Enforced by: `L::take` in `lower.rs` chooses a move or a copy. `C::read_op` and `C::access_as` in `own.rs` record moves and refuse later use. `C::owned` in `sircheck.rs` refuses a plain load of a value that owns memory.
- Tests: `M1-1`, `M1-10` to `M1-55`.
- Known weakness: The checker trusts that lowering emits `move`. `sircheck.rs` catches a wrong load only for values that own heap memory, so a wrong copy of a record without heap memory would pass. `L::binary` turns moves into loads on purpose for comparisons.

### M2

At any point a value has either one `&mut` reference or any number of `&` references.

- Enforced by: `C::inst` (the `Borrow`, `Call` and `Make` arms) and `C::access_as` in `own.rs`. `Loc::overlaps` decides whether two places overlap.
- Tests: `M2-1`, `M2-10` to `M2-39`.
- Known weakness: Different parameters are assumed not to overlap, which relies on every caller being checked. A returned reference keeps the loan of its argument whole, so it is often stricter than needed.

### M3

A reference MUST NOT outlive the value it points to.

- Enforced by: `C::inst` (the `Drop` and `End` arm) in `own.rs`. `L::release`, `L::release_temps`, `L::release_scopes` and `L::close` in `lower.rs` emit those instructions.
- Tests: `M3-1`, `M3-10` to `M3-47`.
- Known weakness: Both checks work only where lowering emits `drop` or `end`. `recheck.rs` proves that every slot with heap memory is dropped or moved. No pass proves that other slots are ended on every path. The reported position is the latest store position and can be imprecise.

### M4

Lifetimes are inferred. A function that returns a reference derives it from `self`, or from its only reference parameter. Other cases are compile errors in version 1. `str` parameters and reference parameters are counted together. If there is no `self` and more than one of them, returning a borrowed `str` or reference is an error.

- Enforced by: `Cx::signature` in `check.rs` picks `ret_from`. `C::inst` (the `Return` and `Call` arms) in `own.rs` enforces it.
- Tests: `M4-10`, `M4-90` to `M4-99`.
- Known weakness: `sircheck.rs` only checks that `ret_from` is a valid parameter index. It does not recompute the choice.

### M5

Values are dropped in reverse order of declaration at the end of their block.

- Enforced by: `L::close` and `L::release_scopes` in `lower.rs`. `drop_at` in `codegen.rs` frees the memory.
- Tests: `M5-10` to `M5-16`. `drops_run_in_reverse_order` in `tests/recheck.rs` records the order in the interpreter and in the test runtime. Also `run_files_agree` and `the_test_runtime_finds_leaks` in `tests/native.rs` for leaks.
- Known weakness: One test observes the order of drops, for named variables only. The native record lists every `drop` instruction of a named variable, also after a move. The order inside a record is not tested. Order cannot be observed from Segl today because there are no user destructors. A fault ends the process without dropping.

### M6

Segl source has no `unsafe`.

- Enforced by: No dedicated function. The grammar has no `unsafe`, so `parse_decl` in `parse.rs` gives `E0001`, and as an expression `L::expr` in `lower.rs` gives `E0101`.
- Tests: None.
- Known weakness: `unsafe` is an ordinary identifier. Nothing would stop a later grammar change from adding an escape.

### M7

Array and slice access is always checked.

- Enforced by: `L::inspect`, `L::for_stmt`, `L::each` and `L::expr` in `lower.rs` emit `check_bounds`. `C::place` in `sircheck.rs` requires a check for each index. `exec` in `interp.rs` and `inst` in `codegen.rs` run it.
- Tests: `M7-1`. Also other tests that expect `F-BOUNDS` in `tests/run`.
- Known weakness: Only one test is named after this rule. `sircheck.rs` collects checks over the whole function. `recheck.rs` requires the check on every path. `Vec.get` is checked inside each backend.

### M8

`Secret<T>` is wiped when dropped, doesn't implement `Copy` or any printing trait, and compares in constant time.

- Enforced by: `Cx::secret_of` in `check.rs` makes a type that is never `Copy`. `L::can_eq` in `lower.rs` allows only `==` and `!=`. `C::drop_body`, `C::carry` and `C::eq_call` in `codegen.rs` call `segl_rt_wipe`, `segl_rt_move` and `segl_rt_same` in `tools/segl-rt/src/sys.rs`. `M::free` and `same_secret` in `interp.rs` do the same in the interpreter.
- Tests: `M8-1`, `M8-2`, `M37-1`, `M37-2`, `M38-1` and `tests/secret.rs`.
- Known weakness: The comparison is a fixed assembly loop, and one short measurement was made (see below). Unequal lengths answer at once (`M37`). Copies can remain in registers and spill slots (`M41`). The interpreter gives no promise about timing or about every copy.

### M9

Recursion, direct or indirect, is a compile error.

- Enforced by: None. `Cx::run` in `check.rs` refuses the `embedded` profile.
- Tests: `unsupported_features_say_so_with_a_position` in `tests/suite.rs`, which only shows that the feature is refused. `M9-1` is not stored.
- Known weakness: Not implemented. In other profiles recursion is allowed and ends in a fault when too deep (`deep_recursion_is_a_fault`).

### M10

Every task declares its stack size. The compiler rejects a task whose worst-case stack use is larger, or can't be determined.

- Enforced by: `Cx::add_task` in `conc.rs` reads the value. `segl_rt_spawn` in `tools/segl-rt/src/sys.rs` maps that many bytes, rounded up to whole pages.
- Tests: `P27-1`, `P27-2`. `a_task_has_its_own_stack_limit` in `tests/tasks.rs`.
- Known weakness: The interpreter ignores the size. No test measures the exact size.

### M11

Heap memory comes from a pool whose size is fixed in the build configuration.

- Enforced by: None. `Cx::run` in `check.rs` refuses the `embedded` profile.
- Tests: `unsupported_features_say_so_with_a_position` in `tests/suite.rs`, which only shows that the feature is refused.
- Known weakness: Not implemented. Built programs take heap memory from the operating system.

### M12

These types are `Copy`: integers, `f32`, `f64`, `bool`, `Duration`, `Instant`, fixed-point types, `str`, `()`, and `&T`, which includes `&[T]`.

- Enforced by: `Program::is_copy` in `sir.rs`.
- Tests: `M12-1`, `M12-40` to `M12-41`, `M12-90` to `M12-91`.
- Known weakness: `Instant` and fixed-point types are not supported. Tuples, arrays, `Option` and `Result` are never `Copy`.

### M13

A range type is `Copy` when its base type is `Copy`. A `new` type is `Copy` when its base type is `Copy`.

- Enforced by: `Cx::resolve_def` in `check.rs` sets `copy` for range and `new` types.
- Tests: None.
- Known weakness: No test is named after `M13`. Only integer bases are supported, so the flag is always true.

### M14

A record or enum is `Copy` only when the source contains `impl Copy for Name` with no functions, and every field is `Copy`. A missing `Copy` field in that impl is `E0201`.

- Enforced by: `Cx::run` in `check.rs`, in the handling of `impl Copy` and the loop over `copies`.
- Tests: `M14-1`.
- Known weakness: Only one test. Copies of generic types are never `Copy` (`V126`).

### M15

A record or enum may be compared with `==` or `!=` when every field can be compared with `==`. Integers, floats, `bool`, range types, `new` types, `Duration`, `Instant`, `str` and `String` may be compared with the operators in the grammar. `str` and `String` comparison compares bytes.

- Enforced by: `L::can_eq` and `L::binary` in `lower.rs`. `Val::eq` in `interp.rs`, and `eq_into` and `compare_bytes` in `codegen.rs`, compare the values.
- Tests: `M15-1` to `M15-2`, `M15-10` to `M15-13`.
- Known weakness: The left operand of a comparison is held by a hidden borrow that lowering adds. A mistake there would not be seen by `own.rs`.

### M16

`Secret<T>` is never `Copy`. Rule `M8` still applies.

- Enforced by: `Program::is_copy` in `sir.rs` and the refusal of `impl` in `check.rs`. `Program::keeps_secrets` is used by `sircheck.rs` and `own.rs`. `secret_types` and `V::guard` in `recheck.rs` check it again.
- Tests: `M16-1`, `all_checks_guard_secrets` and `m35_to_m39_misuse_is_refused` in `tests/secret.rs`.
- Known weakness: `sircheck.rs` and `own.rs` share one helper. Only `recheck.rs` is separate.

### M17

A lifetime case other than the two cases in `M4` is `E0303`.

- Enforced by: `L::function_body` in `lower.rs` and `C::inst` in `own.rs`.
- Tests: `M17-10` to `M17-16`. Also the `M4` and `M31` tests.
- Known weakness: A function that returns a reference type without a source is refused even if it never returns. The same function returning `str` is accepted when it returns only literals.

### M18

A moved value is not dropped again. Drop runs only for a value that still owns its data (`M5`).

- Enforced by: `put` in `codegen.rs` zeroes moved memory and `drop_at` ignores zeros. `op` and `exec` in `interp.rs` mark moved values as gone.
- Tests: `M18-19` to `M18-34`, `M18-41` to `M18-48`. Also `run_files_agree` in `tests/native.rs`.
- Known weakness: The interpreter and the native test runtime both count allocations. An empty `Vec` or `String` has no allocation, so only `recheck.rs` notices when it is lost. The shipped runtime does not count.

### M19

A task `stack` value is a size in bytes.

- Enforced by: `Cx::add_task` in `conc.rs` reads the value. `segl_rt_spawn` in `tools/segl-rt/src/sys.rs` maps that many bytes, rounded up to whole pages.
- Tests: `P27-1`, `P27-2`. `a_task_has_its_own_stack_limit` in `tests/tasks.rs`.
- Known weakness: The interpreter ignores the size. No test measures the exact size.

### M20

`Secret.new(x)` takes ownership of `x`. If `x` is a named variable of a `Copy` type, the call is `E0304`, because a copy would remain. Version 1 has no function that returns the content. Only bridges that accept `&Secret<T>` and the built-in `Crypto` functions can use it. The `Crypto` functions are defined in test builds only.

- Enforced by: `L::secret_new` and `L::reads_var` in `lower.rs`. The content has a field name that source code cannot write. `Program::keeps_secrets` and `V::guard` refuse any access to it in SIR.
- Tests: `M20-1`, `M35-1`, `M35-2`, `M36-1`, `Y2-1` and `tests/secret.rs`.
- Known weakness: A call such as `Secret.new(same(x))` is allowed, and plain copies made before the call can remain. Both SIR checks only see a named variable that is passed directly.

### M21

`Secret<T>`, and any value that holds one, can never be shown on the console, written to storage or turned into text (`E0305`).

- Enforced by: `L::no_secret` and `L::not_secret` in `lower.rs`. `Program::keeps_secrets` and `V::guard` refuse such arguments in SIR.
- Tests: `M8-1`, `M21-1`, `M39-1` and `tests/secret.rs`.
- Known weakness: `L::no_secret` needs to find the type of the argument. Where it cannot, the argument is still refused, but with another code.

### M22

A method that takes `&self` may be called through a `&mut` reference. During that call the value counts as borrowed by a shared reference (`M2`).

- Enforced by: `L::method` and `L::receiver` in `lower.rs` borrow the receiver. `C::borrow` in `own.rs` records the reborrow.
- Tests: `M22-1`, `M22-10` to `M22-16`.
- Known weakness: Depends on the reborrow handling described under `M32`.

### M23

Ownership is checked on SIR, along every possible path through a function.

- Enforced by: `compile` in `lib.rs` calls `check_own`. `check_fn` in `own.rs` walks every reachable block and then each unreachable region. `Cx::check_alone` in `generic.rs` checks generic bodies.
- Tests: `M23-1`, `M23-10` to `M23-22`.
- Known weakness: Unreachable code is checked from the state just before the code left its block (`Function::dead`). Where several exits lead there, their states are joined. A jump from unreachable code back into live code is not followed. Unreachable code is not run. Only the first error in a function is reported. Generic bodies checked alone skip `sircheck.rs`, although every real copy goes through it.

### M24

A reference is in use from the instruction that creates it to its last possible use on SIR. It is not always in use until the end of its block. A reference that is never used is in use only where it is created.

- Enforced by: The liveness loop in `check_fn`, with `uses`, `defines` and `C::active` in `own.rs`.
- Tests: `M24-1`, `M24-10` to `M24-29`, `M24-90` to `M24-92`.
- Known weakness: Liveness depends on `InstKind::ops`, `dst` and `inspected` in `sir.rs`, which name every instruction. An operand left out of the right arm would still shorten lifetimes.

### M25

While a `&mut` reference is in use, its value MUST NOT be read, changed, moved or borrowed again in any other way. Such a use is `E0302`.

- Enforced by: `C::access_as` in `own.rs`.
- Tests: `M25-1`, `M25-10` to `M25-33`.
- Known weakness: Invariant checks that the compiler inserts are exempt. That is sound only while those checks cannot change anything.

### M26

While an `&` reference is in use, its value MUST NOT be changed, moved or dropped. Such a use is `E0302`.

- Enforced by: `C::access_as` and the `Drop` arm of `C::inst` in `own.rs`.
- Tests: `M26-1`, `M26-10` to `M26-20`.
- Known weakness: Same dependence on lowering and on `InstKind` as `M3` and `M24`.

### M27

A value that is moved on any path counts as moved where the paths meet. Using it there is `E0301`.

- Enforced by: `State::merge` and `C::access_as` in `own.rs`.
- Tests: `M27-1`, `M27-10` to `M27-15`.
- Known weakness: `own.rs` tracks moves per whole slot. Only `recheck.rs` tracks partial moves out of temporaries (see `M28`).

### M28

Moving a single field out of a record is not allowed in version 1. Such a move is `E0301`. Borrowing two different fields of the same record at the same time is allowed.

- Enforced by: `C::read_op`, `split` and `Loc::overlaps` in `own.rs`.
- Tests: `M28-1` to `M28-2`, `M28-10` to `M28-34`.
- Known weakness: A partial move is allowed out of a temporary slot, which is how `match` and `let` patterns take values apart. `own.rs` does not check that a part is moved once. `recheck.rs` refuses a second use, as an internal error.

### M29

Borrowing any element of an array, a slice or a `Vec` counts as borrowing all of it.

- Enforced by: `split` in `own.rs` stops the path at the first index.
- Tests: `M29-1`, `M29-10` to `M29-38`.
- Known weakness: Deliberately coarse. Two different elements cannot be borrowed mutably at once.

### M30

A declared record or enum, a tuple, an array and a `Vec` MUST NOT contain a reference in version 1. This includes `str` (`M33`). Use `String` there. `Option` and `Result` may hold a reference. Such a forbidden type is `E0201`.

- Enforced by: `no_ref_in`, `vec_elem_ok`, `Cx::member` and `Cx::resolve_inner` in `check.rs`, and `L::expr`, `L::for_stmt` and `L::method` in `lower.rs`. `ty_ok` in `sircheck.rs` repeats the check for tuples, arrays, slices and `Vec`. `Cx::bind` in `generic.rs` refuses such type arguments.
- Tests: `M30-1`, `M30-10` to `M30-22`, `M30-90` to `M30-105`.
- Known weakness: `ty_ok` does not look inside record and enum definitions, so for those only `Cx::member` enforces the rule.

### M31

A returned reference follows `M4`. Any other returned reference is `E0303`.

- Enforced by: `C::inst` (the `Return` arm) in `own.rs`.
- Tests: `M31-1`, `M31-10` to `M31-47`.
- Known weakness: A returned value that carries no loan is accepted. That is intended for string literals. If lowering or a new built-in lost a loan, the same path would accept it.

### M32

If the compiler cannot prove that a use is safe under `M1` to `M31`, it refuses the program. It MUST NOT accept a program whose safety it cannot prove.

- Enforced by: `check_fn` gives up after 1000 rounds. `C::settle` and `C::access_as` refuse tangled reborrows. `Cx::resolve_inner` refuses references to values that hold references.
- Tests: `M32-1`, `M32-10` to `M32-13`, `M32-20` to `M32-30`, `M32-40` to `M32-45`.
- Known weakness: This rule cannot be proved by tests. The last arm of `C::inst` lists the instructions that only read operands and carry no loans. The limit of 1000 rounds has no test. Several `M32` tests check refusals in the type checker.

## Related rules

`M33` (`str` as a shared reference) is enforced through `Ty::tracks` in `sir.rs`. `M34` (`self` by value) is enforced in `Cx::signature` and `L::method`, with tests `M34-1` to `M34-15`.

`P3`, `P16`, `P20` and `P23` keep shared data apart. `Cx::add_object` and `Cx::add_channel` in `conc.rs` refuse references in shared values and references returned from a protected object. `Cx::check_effects` refuses waits under a lock. `send` takes its value like any call argument, so `own.rs` records the move. `shared` and `V::inst` in `recheck.rs` check the same points again, and `tests/tasks.rs` holds faulty SIR for them. Known weakness: the locks and channels in `tools/segl-rt/src/sync.rs` and `sys.rs` are outside both checks, and native programs with tasks do not count leaks.

`M35` to `M41` and `F5` add detail for `Secret<T>`. `seglc` overwrites memory through a call into the runtime, which is compiled separately, so Cranelift cannot see into it or remove the call. Inside the runtime the overwriting is an assembly instruction that the Rust compiler must keep. `tests/secret.rs` searches the memory of a running program for leftovers. `F5-1` changes the last system call of a built program so that it waits, and then searches heap and stacks after a fault. Known weakness: another running task can write again during the overwriting.

`M37-3` measured 400 comparisons of 60000 bytes in a built program, ten runs for each case. With a difference in the first byte the least, median and most time were 12032, 12420 and 15827 microseconds. With a difference in the last byte they were 12031, 12488 and 13417 microseconds. This is one short measurement on one computer. It is not proof that the comparison takes constant time.

`T53` and `T54` cover keys and `Crypto` calls. In SIR a key is a secret record with its own name (`Program::key`). `L::crypto_call` in `lower.rs` checks the arguments, `Program::keeps_secrets` in `sir.rs` checks them again for `sircheck.rs` and `own.rs`, and `crypto_call` in `recheck.rs` checks them independently. Both refuse SIR that builds or compares a key. `CR-6` in `tests/crypto.rs` tests this. Known weakness: the checks recognise a key by its type name together with the hidden field.

`D19` and `J63` cover the border between containers. Libraries are lowered into the same SIR as the program, so every rule above applies unchanged. `src/units.rs` and `src/lower.rs` refuse private names. `border` in `own.rs` and `borders` in `recheck.rs` then refuse calls of private functions, calls into a container that is not used, access to private types and `Console`, `Storage` or `Crypto` calls without the permission of the calling container. `LIB-12` and `LIB-16` in `tests/libraries.rs` test this. Known weakness: both checks trust the table of containers that lowering writes into SIR, and they cannot see private constants or range types, which leave no trace in SIR.
