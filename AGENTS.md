# AGENTS.md

Instructions for AI tools that work on this repository.

## What Segl is

Segl is a draft programming language. It combines ownership, range types, contracts, and OpenPGP-signed containers. The specification is the only source of truth.

## Current state

- The specification is a draft, version 0.4.0.
- No Segl compiler exists yet.
- Do not claim that any Segl code compiles, parses, or runs.
- The grammar, examples and binary formats have not been checked by an implementation.

## Where things are

| Path | Role |
|---|---|
| `SPECIFICATION.md` | The specification. |
| `README.md` | Short introduction with links. |
| `docs/completeness-report.md` | Known gaps and their status. Do not treat a gap as a hidden feature. |
| `docs/decisions.md` | Decisions already used, and questions that wait for the owner. |
| `docs/proposals/` | Proposals that are not specification text. |
| `docs/ai-tools.md` | Which tool reads which instruction file. |
| `crypto/registry.toml` | Algorithm registry. No entry is `active`. |
| `examples/` | Example containers. |
| `examples/step_counter/` | Small library with a range type, enum, contract, `Result`, `match` and tests. |

## Working rules

- Treat the specification as the only source of truth.
- Never invent language features, functions, error codes, file fields, or tool options.
- If the specification has no answer, report a gap. Do not fill it from Rust, Ada, or another language unless the specification says Segl behaves the same way.
- Cite rule identifiers such as `T2`, `M1` or `L-SIG`. Never renumber them.
- Change the specification only when a person asks for that change.
- Do not create extra files unless a person asks for them.
- Run tests or builds only when the person asks. Then say what was not checked.
- Do not commit or push unless a person asks.
- Write plain English. Do not use emojis in code, comments, or documentation.
- Contributors must state when they used AI tools (`Z4`).

## Security rules

- Never handle real private keys, PINs, or recovery keys.
- Never sign anything for a person.
- Never weaken a security check.
- Never mark an algorithm as `active`. Two maintainers must confirm two independent reviews first (`K1` to `K3`, section 11.2).
- Do not put secrets in logs, examples, or fault reports (`F3`, `H6`).
- Report security problems only as section 15.2 `Z5` describes. Do not open a public issue for them unless a person asks.

## Codeberg

Codeberg is the preferred host. Its terms ban projects that mostly consist of AI-generated code. People must write most of the code. Contributors state when they used AI. See specification section 15.1.

## Segl syntax that is easy to confuse

Use only forms the specification defines. These pairs are easy to mix up.

| Segl | Easy to confuse with | What the specification says |
|---|---|---|
| `-- comment` | Rust `//` | Comments run to the end of the line. There are no block comments (`X4`). Ada also uses `--`. |
| `:=` | Rust `=` | Assignment uses `:=`. |
| `end` | Rust `}` | Blocks, types, matches and containers close with `end`. |
| `elsif` | Rust `else if` | The keyword is `elsif`. |
| `a .. b` in `for` | Rust `a..b` exclusive | `for i in a .. b` includes both ends, as in Ada. |
| `and` `or` `not` | Rust `&&` `\|\|` `!` | Use the word operators (`G3`). |
| `type P is range 0 .. 100` | A Rust newtype or an Ada subtype | A value outside the range must not be stored (`T2`). |
| `pre` / `post` | A comment or a Rust attribute | Contracts are checked in every build (`C2`). Body and specification contracts must match (`C5`). |
| `container` / `container body` | A Rust module | A container has a specification file and a body file. |
| `use Sensors 1.4 signed_by "..."` | Rust `use` | This names a signed dependency (`D1`). |
| `test "name" is` | Rust `#[test]` | Tests are declarations in the language. |
| `match x is` / `when` | Rust `match` arms | `match` must cover every case (`T7`). |
| `Ok(())` | A fully defined Rust `Result` | `Ok`, `Err`, `Some` and `None` are defined in section 5.5. |
| `fn main()` | A Rust or C entry point | A program or service needs exactly one `main` (`W1`). A library has none (`W3`). |
| No `unsafe` in Segl source | Rust `unsafe` | Segl source has no `unsafe` (`M6`). |
| `.sbx` / `.sbxs` | An ordinary binary or archive | A container is signed. A sealed container is also encrypted. |

## When the specification is silent

Stop and report the gap. Point to `docs/completeness-report.md` if the gap is already listed. Do not guess a rule so that an example looks complete.
