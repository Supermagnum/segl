# Proposal: Linux sandbox

This document has two parts. The first part is accepted. The second part is still a proposal.

Changes to sections 9 to 12 need approval from two maintainers (`Z3`). This document is mainly about sections 8.3, 13.2 and 14.7.

## Part 1: Programs without permissions

**Status:** Accepted for test builds, and only for programs without permissions

The rules are `J22` to `J30` in section 14.7 of the specification. `tools/segl-loader` implements them and `segl-test run` uses them. The release program `segl` has no `run` command.

### What is started

Only a test container of kind `program` with profile `server`, no permissions, no dependencies, no `unsafe_bridges` and nothing in `hardening_off`. The build must be a static, position-independent `linux-x86_64` ELF file with no segment that is writable and executable.

### Layers

The loader reads the container once into private memory and verifies those bytes. It copies the program from that memory into a `memfd` and seals it against writing, growing and shrinking (`L6`, `L8`). The program is never written to disk.

A child process then applies these layers in order. After each one it checks that the layer is in effect. If any layer cannot be applied or is not in effect, the loader refuses with `L-SANDBOX`. There is no option to skip a layer.

1. New user, mount, PID, network and IPC namespaces. The program is process 1 in its PID namespace.
2. An empty, read-only `tmpfs` as the root file system. It is mounted on `/tmp` inside the new namespace, and the old root is detached.
3. Limits: 4 GiB of address space, no new processes and no core dumps. The core limit is 1 byte, because the kernel then also skips a piped core handler. The address space limit is above the 1 GiB that `tools/segl-rt` reserves for its stack.
4. Every file descriptor is closed except 1 (standard output), 2 (standard error) and, until the program starts, the one that holds the program.
5. `no_new_privs`.
6. Landlock with every file system right handled and no rule that grants access. On newer kernels it also denies TCP bind and connect, abstract Unix sockets and signals outside the sandbox.
7. A seccomp filter with an allowlist. The child waits until the loader has read in `/proc` that the filter is active.

The program gets no environment variables and no arguments from the caller. The kernel supplies one empty argument.

### Allowlist

The list holds only the system calls that `tools/segl-rt` makes, and the one call that starts the program.

| Call | Allowed arguments | Why |
|---|---|---|
| `write` | Descriptor 1 or 2 | Fault reports |
| `mmap` | Address 0, read and write only, flags `MAP_PRIVATE`, `MAP_ANONYMOUS` and `MAP_NORESERVE` | Stack and heap |
| `mprotect` | No access at all | Guard page below the stack |
| `munmap` | Any | Freeing large blocks |
| `exit_group` | Any | End of the program |
| `execveat` | Only descriptor 3, only with `AT_EMPTY_PATH` | Starting the program |

Every other call, every other argument and every call from another architecture ends the process. The loader reports this on standard error and exits with 5. It is not a Segl fault.

### Calls for programs with tasks

A program with tasks, channels, `select`, `loop every` or `Instant.now()` is linked with a second build of `tools/segl-rt`. That build carries an ELF note named `Segl` of type 1. Only then does the loader add these calls and raise the process limit to 65 (`J30`). Other programs get neither the calls nor the note. Channels and `select` need no further calls.

| Call | Allowed arguments | Why |
|---|---|---|
| `clone` | Exactly `CLONE_VM`, `CLONE_FS`, `CLONE_FILES`, `CLONE_SIGHAND`, `CLONE_THREAD` and `CLONE_SYSVSEM` | Starts one thread per task. No new process or namespace |
| `exit` | Any | Ends one task |
| `futex` | Private `FUTEX_WAIT_BITSET` and `FUTEX_WAKE` | Waiting for a lock or a channel, with a timeout for channels |
| `clock_gettime` | `CLOCK_MONOTONIC` | The clock |
| `clock_nanosleep` | `CLOCK_MONOTONIC` with `TIMER_ABSTIME` | `loop every` |
| `seccomp` | `SECCOMP_SET_MODE_FILTER` with `SECCOMP_FILTER_FLAG_TSYNC` | The runtime adds a second filter |

After it has started the tasks and before `main` runs, the runtime adds a second filter to every thread. That filter forbids `clone` and `seccomp`. A filter added this way can only take rights away.

The loader cannot check that the program adds the second filter. A hand-made program with the note can keep creating threads up to the process limit. Any signed test program may carry the note.

### Why `execveat` cannot be used again

The filter must be active before the program starts, so it has to allow the one `execveat` call that starts it. That call may use only descriptor 3, which holds the sealed program, and only the flag `AT_EMPTY_PATH`, so no path is followed.

Descriptor 3 is marked close-on-exec. The kernel closes it when the program starts. The loader checks that mark before it starts the program. After that the program has only descriptors 1 and 2, and the allowlist has no call that opens, creates or duplicates a descriptor. A second `execveat` on descriptor 3 therefore fails in the kernel with `EBADF`. A call on any other descriptor, or with other flags, ends the process.

### Tests

`tools/segl-loader/src/tests.rs` runs small helper programs that try to open a file, create a socket, start another program, create a process, use `ptrace`, make memory writable and executable, read the environment and use an inherited descriptor. It also leaves out one layer at a time and checks that the loader refuses. This code exists only in test builds of the loader.

### Limits of this design

- Nobody has reviewed this sandbox independently.
- The program can write anything to standard output and standard error, including text that looks like a loader message or a fault report.
- There is no limit on processor time.
- The limit on processes does not bind the root user. The seccomp filter still denies process creation.
- In a program with tasks, the limit of 65 threads counts every thread of the same user. On a busy account starting a task can fail with `F-POOL`.
- Rollback protection is unavailable, because no counter is stored (`L4`).

## Part 2: Programs with permissions

**Status:** Waiting for the owner's decision

This part is not part of the specification. `segl-test run` refuses every container that lists a permission.

The earlier draft allowed a longer list of common calls. A later design should take its calls from what the runtime really uses, as part 1 does.

### Permission rules

| Permission | Landlock | Extra system calls | Notes |
|---|---|---|---|
| `gpio.read`, `gpio.write` | Device node for that bank and pin, if the node exists | `ioctl` on that node only | **Needs another design.** seccomp sees only the descriptor number and cannot limit `ioctl` to one device. A missing node is a start failure |
| `usb.device`, `usb.host` | USB device node that matches class, vendor and product | `ioctl` on that node only | **Needs another design.** seccomp sees only the descriptor number and cannot limit `ioctl` to one device. The USB bridge still checks class |
| `net.connect` | None | `socket`, `connect`, `sendto`, `recvfrom`, `getsockopt`, `setsockopt` | **Needs another design.** seccomp cannot check the address or socket path given to `connect` or `bind`. Address and port must match. A host name is checked by the network bridge (`A5`) |
| `net.listen` | None | `socket`, `bind`, `listen`, `accept`, `recvfrom`, `sendto` | **Needs another design.** seccomp cannot check the address or socket path given to `connect` or `bind`. Port must match |
| `gui.window` | Socket of the GUI bridge only | `socket`, `connect` to that socket | **Needs another design.** seccomp cannot check the address or socket path given to `connect` or `bind`. No direct framebuffer |
| `storage.read` | Read on the named `area` | `openat`, `read`, `close`, `fstat` | **Needs another design.** seccomp cannot check file paths. No write |
| `storage.write` | Write on the named `area` | `openat`, `read`, `write`, `close`, `fstat` | **Needs another design.** seccomp cannot check file paths. No path outside `area` |
| `token.use` | Token device node of the named `kind` | `ioctl` on that node only | **Needs another design.** seccomp sees only the descriptor number and cannot limit `ioctl` to one device. PIN entry stays in the loader |
| `boot.state` | Read of the named boot-state file | `openat`, `read`, `close` | **Needs another design.** seccomp cannot check file paths. Read only |
| `service.call` | Unix socket of the named service | `socket`, `connect`, `sendto`, `recvfrom` | **Needs another design.** seccomp cannot check the address or socket path given to `connect` or `bind`. Other services stay hidden |

An omitted argument means "any" (`A2`) and still needs a matching rule. The loader must not treat "any" as "no sandbox".

### What must be tested on a real system

- A container with `net.connect` to one port cannot connect to another port.
- A container with `storage.read` cannot write.
- A host name in `net.connect` is enforced by the network bridge, not only by the kernel (`A5`).

### Why this part is not in the specification yet

The owner has accepted the sandbox only for programs without permissions. A wrong allowlist can deny a valid program or allow a call that a permission should block. Two maintainers should review it before it becomes a rule.
