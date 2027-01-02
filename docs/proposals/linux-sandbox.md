# Proposal: Linux sandbox

This document has two parts. The first part is accepted. In the second part the broker for console and storage is accepted for test builds only. The rest of that part is still a proposal.

Changes to sections 9 to 12 need approval from two maintainers (`Z3`). This document is mainly about sections 8.3, 13.2, 14.7 and 14.9.

## Part 1: Programs without permissions

**Status:** Accepted for test builds, and only for programs without permissions

The rules are `J22` to `J30` in section 14.7 of the specification. `tools/segl-loader` implements them and `segl-test run` uses them. The release program `segl` has no `run` command.

### What is started

Only a test container of kind `program` with profile `server`, no permissions other than console and storage, at most 16 listed dependencies, no `unsafe_bridges` and nothing in `hardening_off`. The build must be a static, position-independent `linux-x86_64` ELF file with no segment that is writable and executable.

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

**Status:** The broker for `console.write`, `console.read`, `storage.read` and `storage.write` is accepted for test builds only. Every other permission is still refused.

The earlier draft gave the program itself more system calls. seccomp sees only numbers, so it cannot check a path, an address or a device. This design keeps the program's sandbox almost unchanged and moves the access into a separate process, the broker. The rules are `A8` to `A12` and `J38` to `J54` in the specification.

### The broker

The broker is a separate process that the loader starts before the program. It gets its permissions only from the manifest that the loader verified. The program cannot add to them.

The loader opens one Unix stream socket pair. The program finds its end at descriptor 4, and the fixed program name `segl-broker` tells its runtime that a broker is there. The only calls added to the program's allowlist are `read` and `write` on descriptor 4. The program still cannot open a file, create a socket or receive a descriptor. The loader closes its own copies of both ends, and the broker closes the program's end.

A program without permissions gets no broker and no extra system calls.

### Sandbox of the broker

The broker runs in its own user, mount, PID, network and IPC namespaces with an empty read-only root. Before it enters them, the loader opens each permitted folder, and the broker keeps those descriptors. It reaches files only below them. Landlock grants rights only on those folders: reading files where `storage.read` is given, and writing, creating and removing files where `storage.write` is given. The broker has `no_new_privs`, resource limits and its own seccomp allowlist without `socket`, `connect`, `execve` or `fork`. `openat` is allowed only to reopen, for reading, a file that the broker has already looked at. The loader checks that the filter is active before it starts the program. If a layer is missing, the start is refused with `L-SANDBOX`.

### Requests

Each request has a 32-byte header with a fixed mark, an operation, lengths, a limit and a timeout, followed by the area, the file name and the data. Each answer has a 12-byte header. The broker checks every length before it reads the rest. A damaged request or a length above the fixed maximum ends the program. A request without permission gets the answer `Denied` and changes nothing.

If the broker stops, `read` returns end of input and `write` fails with `EPIPE`, because the loader ignores `SIGPIPE` in the program. The runtime then answers `Unavailable`. Nothing else opens up.

### Bounds on resources

The broker serves one request at a time. Further bytes wait in the kernel buffer of the socket, which has a fixed size. Each request holds at most about 1 MiB. The broker keeps one descriptor per area, at most 16, and at most four more while it serves a request. One run may move 256 MiB, make 1,000,000 requests and write 1,000 files.

### Areas and files

An area is a name such as `notes`. The person who starts the program connects it to a folder with `--area notes=<folder>`. A missing area, or an area that the manifest does not list, stops the start. In this version `area` is required.

File names are relative, with `/` between parts. Each part has 1 to 255 bytes. `.`, `..`, zero bytes and other control characters are refused. Every open uses `openat2` with `RESOLVE_BENEATH`, `RESOLVE_NO_SYMLINKS`, `RESOLVE_NO_MAGICLINKS` and `RESOLVE_NO_XDEV`. If `openat2` is missing, the loader refuses to start.

To read, the broker first looks at the entry without opening it for reading, checks that it is an ordinary file with one link, and only then opens that same file. To write, it creates a new temporary file in the same folder, writes and flushes it, and renames it. A new file never replaces an existing one. `storage.write` gives no way to read content.

### Console

The broker replaces control characters, including the escape character that starts terminal sequences, and characters that change text direction. New line and tab stay. Every line from the program starts with `| `, and every write ends with a new line. For programs with a broker, descriptors 1 and 2 lead to a pipe, and the loader passes that text on to standard error in the same cleaned form, so a hand-made program cannot get around the cleaning.

### How this answers Q9

`Q9` asked for a Linux allowlist for programs with permissions. The answer is that the program's allowlist stays the same for every permission: `read` and `write` on one connection. The checks that seccomp cannot do, on paths, addresses and devices, happen in the broker, which reads the whole request and compares it with the verified manifest. A new permission adds operations to the broker and no system calls to the program.

The owner accepted this as the design rule in 0.15.0: each kind of access gets its own broker (`A11`). In 0.16.0 `crypto.use` got the second broker, with one more connection at descriptor 5 (section 14.12).

### Network and USB later

These are not built.

- `net.connect`: a request names a host and port. A broker for the network looks up the name, checks host, port and protocol against the manifest (`A5`), connects itself and passes data over the same connection. The program never holds a socket. Landlock can limit that broker to the permitted ports.
- `usb.host` and `usb.device`: a broker for USB opens only the device that matches class, vendor and product, and makes the `ioctl` calls itself. The program sends fixed requests for transfers.
- Each kind of access should get its own broker process, so that the storage broker keeps no network.

### Limits of the broker

- Nobody has reviewed this design independently.
- The limits apply to one run. Starting a program again starts new limits.
- `storage.write` shows whether a name exists, because a new file fails when the name is taken. Replacing a file removes the old content.
- A file operation that has started is not interrupted by the timeout.
- The broker trusts the kernel's `openat2` and Landlock. A file moved out of the folder by another process while the broker holds its parent folder can still be reached.
- Since 0.15.0 the loader also cleans the direct output of programs without permissions (`J50`).

### Earlier table

This table is the earlier design. Its rows for storage are replaced by the broker. The other rows show why direct access was not accepted.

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

### What is still open

The brokers for console and storage and for `crypto.use` are in the specification as drafts for test builds. Two maintainers should review them before they become rules.
