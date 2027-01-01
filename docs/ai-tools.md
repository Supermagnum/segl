# AI tools and this repository

This page tells people which instruction file each tool reads, what AI tools are useful for here, and where they stop.

`seglc` checks Segl, runs tests in an interpreter and builds `linux-x86_64` programs. The specified compiler produces machine code itself. It does not translate Segl to Rust.

## Which file each tool reads

| Tool | File it reads | Notes |
|---|---|---|
| Tools that follow `AGENTS.md` | `AGENTS.md` | Main instructions for this repository. |
| Claude Code | `CLAUDE.md` | That file contains only `@AGENTS.md`, so Claude Code loads the same instructions. |
| Cursor | `.cursor/rules/segl.mdc` for `**/*.segl` files | The rule is a short checklist. It is not always applied. Cursor can also read `AGENTS.md` when a person or the product loads it. |
| GitHub Copilot | `.github/copilot-instructions.md` | Some Copilot features do not read `AGENTS.md`. This file repeats the most important rules. |
| Gemini CLI | `.gemini/settings.json` | `context.fileName` is `["AGENTS.md", "GEMINI.md"]`. This repository does not ship a `GEMINI.md`. Gemini still loads `AGENTS.md`. |

If two files disagree, the specification in `SPECIFICATION.md` wins. Then `AGENTS.md` wins over the shorter tool files.

## What AI tools are useful for

- Finding a rule identifier in the specification, such as `T2` or `L-SIG`.
- Comparing an example with the grammar in section 4.
- Listing gaps, as in `docs/completeness-report.md`.
- Drafting documentation that a person then checks against the specification.
- Explaining a format table that the specification already defines.
- Planning leak tests, illegal-operation tests and fuzz targets, as `docs/ai-testing.md` describes.

A person still has to decide open questions. Section 18 of the specification lists known open decisions.

## Limits

- The specification is a draft. `seglc` and the container tool implement only part of it.
- An AI tool must not invent a language feature to fill a gap.
- An AI tool may claim that Segl code parses, compiles or runs only after running `seglc` on it.
- Tests and builds run only when a person asks. The tool must say what it did not check.
- An AI tool must not handle real private keys, PINs, or recovery keys, and must not sign anything for a person.
- An AI tool must not weaken a security check or mark an algorithm as `active`.
- Codeberg, the preferred host, bans projects that mostly consist of AI-generated code. Contributors state when they used AI. See specification section 15.

## Files to open first

1. `SPECIFICATION.md` for the language and container rules.
2. `AGENTS.md` for the working and security rules.
3. `docs/completeness-report.md` for places where the specification is silent.
4. `docs/ai-testing.md` before any safety-test plan. Do not create or run a fuzzer unless a person asks in that session.
