# Copilot instructions for Segl

The specification is `SPECIFICATION.md`. It is the only source of truth. A lexer and parser exist. They do not compile Segl. Do not claim that Segl code compiles. The specified compiler produces machine code itself. It does not translate Segl to Rust.

Never invent language features, functions, error codes, or file fields. If the specification has no answer, report a gap. Do not fill gaps from Rust or Ada unless the specification says Segl behaves the same way.

Cite rule identifiers such as `T2`. Never renumber them.

Segl uses `:=` for assignment, `end` to close blocks, `--` for comments, and `elsif` rather than `else if`. A `for` range includes both ends. Contracts in a body file must match the specification file.

Run tests or builds only when a person asks. Then say what was not checked.

Never handle real private keys, PINs, or recovery keys. Never sign anything for a person. Never weaken a security check. Never mark an algorithm as `active`. Two maintainers must confirm two independent reviews first.

Codeberg, the preferred host, bans projects that mostly consist of AI-generated code. Contributors state when they used AI.

See `AGENTS.md` for the full instructions.
