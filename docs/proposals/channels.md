# Proposal: channels declared at container level

**Status:** Applied in the draft at the owner's request

The rules are `P4` and `P19` to `P22` in section 7 of the specification. This document keeps the reasoning. Where the two differ, the specification applies.

## Problem

Before this change `channel(n)` returned a `Sender<T>` and a `Receiver<T>`. Tasks are declared at container level and take no parameters (`P9`), and a protected object cannot hand out a channel end. No task could receive an end, so channels could not connect two tasks.

## Change

A channel is declared once at container level, like a protected object:

```segl
channel Readings: i32 capacity 8
```

- `channel` and `capacity` are ordinary names. They have a meaning only in this declaration.
- `<Name>.send(value, timeout)` and `<Name>.receive(timeout)` work from `main` and from every task.
- `send` moves the value. After a timeout the value is dropped.
- The function `channel`, `Sender<T>` and `Receiver<T>` are withdrawn from version 1.
- Inside a container a channel is never closed. `Closed` was later withdrawn (`P18`).
- Protected objects and channels are created before any task starts. Their start values must be constants.

## Why this form

- A declared channel has a fixed name, so every task can reach it without parameters.
- The number of channels and their capacity are known when the program is built. This also suits the `embedded` profile.
- No channel end can be stored, passed on or dropped, so ownership rules for ends are not needed.

## Costs

- The number of channels is fixed in the source.
- Any code in the container that is not inside a protected object or a contract can send and receive. The compiler does not limit which task sends.
- A value given to `send` is lost when the send times out.

## Between containers

Version 1 has no channels between containers. Containers communicate only through service calls (`P33`).
