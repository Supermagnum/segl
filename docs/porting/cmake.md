# Porting a CMake project to Segl

CMake is a build system. This guide ports the project structure, not CMake language features. The example is in `examples/porting/cmake/`. `seglc` checks Segl, runs tests in an interpreter and builds `linux-x86_64` programs.

## Concept map

| CMake | Segl | Rules |
|---|---|---|
| `project` | Container name and folder layout | `T17`, section 8.1 |
| `add_library` | `kind = "library"` in `segl.toml` | Section 8.5 |
| `add_executable` | `kind = "program"` | `W1`, section 8.5 |
| `target_link_libraries` | `use Name version signed_by "..."` | `D1`, `T18` |
| `find_package` | No equivalent. A dependency is a signed container. | `D1`, `D2` |
| `add_test` | `test` blocks | `W8` |
| Build options | `profile` and `targets` | `T22`, section 8.5, 13.2 |
| Installed package config | `segl.lock` records version, hash and signer. `seglc lock` writes it | `D2`, `D5`, `J57` |
| Reproducible build check | `seglc rebuild` compares a new build with a container | `J64` |

## Original and port

The original CMake file builds a small library.

```cmake
cmake_minimum_required(VERSION 3.16)
project(clamp C)
add_library(clamp clamp.c)
add_test(NAME clamp_low COMMAND clamp_test)
```

```toml
kind = "library"
targets = ["linux-x86_64"]
```

The Segl library is in `examples/porting/cmake/clamp/`. It has `clamp.spec.segl`, `clamp.segl` and `segl.toml`. The folder name matches the container, as `T17` requires. Tests live in `test` blocks in the body. There is no `find_package`. A program writes `use Clamp 1.0 signed_by "<key identifier>"` once the library is packed and signed. [The guide to libraries](../manual/libraries.md) explains how.

## Gradual move

A project can keep CMake for its C or C++ part while one library is rewritten as Segl. The Segl side is a separate container. The CMake side stays a CMake project. Version 1 does not define a mixed CMake and Segl build file. Do not invent one.

`seglc check` and `seglc test` work on the Segl library. `segl-test pack` puts it into a test container (`J58`).

## What changed and why

- The library is a Segl container, not a CMake target.
- Tests are declarations in the language.
- Dependencies need a signature (`D1`).

## Common mistakes

- Looking for a Segl form of `find_package`.
- Putting C sources in the Segl payload. A library payload holds the source-tree files named in `N8` and `N9`.
- Inventing a build option that `segl.toml` does not list.

## What cannot be ported yet

- `find_package`, generator expressions and custom commands.
- Two versions of one library in one program (`D13`).
- A mixed CMake and Segl build.
- Any claim that the example is a finished or signed program. `seglc` checks it and runs its tests.
