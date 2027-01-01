# Proposal: Linux sandbox

**Status:** Waiting for the owner's decision

This proposal is not part of the specification. The specification is unchanged on this point.

Changes to sections 9 to 12 need approval from two maintainers (`Z3`). This proposal is mainly about sections 8.3 and 13.2.

## Rule

On Linux, a container starts only if the loader can apply every needed kernel feature. If namespaces, Landlock or seccomp are missing, the loader refuses to start and returns `L-SANDBOX`.

Everything that is not listed is denied. A denied system call ends the process. It is not a Segl fault.

The container runs in its own mount, PID, network and user namespaces. The root of the mount namespace is empty except for the verified image and the paths a listed permission needs.

## Common allowlist

These calls are allowed for every container, because the runtime needs them:

- `read`, `write`, `close`, `exit`, `exit_group`, `futex`, `clock_gettime`, `nanosleep`
- `mmap`, `munmap`, `mprotect` with no `PROT_EXEC` together with `PROT_WRITE`
- `brk`, `rt_sigreturn`, `rt_sigaction`, `restart_syscall`
- `getpid`, `gettid`, `sched_yield`

`execve` is denied after start. `ptrace`, `mount`, `unshare` and `bpf` are denied.

## Permission rules

| Permission | Landlock | Extra system calls | Notes |
|---|---|---|---|
| none | No extra paths | Common allowlist only | Default |
| `gpio.read`, `gpio.write` | Device node for that bank and pin, if the node exists | `ioctl` on that node only | A missing node is a start failure |
| `usb.device`, `usb.host` | USB device node that matches class, vendor and product | `ioctl` on that node only | The USB bridge still checks class |
| `net.connect` | None | `socket`, `connect`, `sendto`, `recvfrom`, `getsockopt`, `setsockopt` | Address and port must match. A host name is checked by the network bridge (`A5`) |
| `net.listen` | None | `socket`, `bind`, `listen`, `accept`, `recvfrom`, `sendto` | Port must match |
| `gui.window` | Socket of the GUI bridge only | `socket`, `connect` to that socket | No direct framebuffer |
| `storage.read` | Read on the named `area` | `openat`, `read`, `close`, `fstat` | No write |
| `storage.write` | Write on the named `area` | `openat`, `read`, `write`, `close`, `fstat` | No path outside `area` |
| `token.use` | Token device node of the named `kind` | `ioctl` on that node only | PIN entry stays in the loader |
| `boot.state` | Read of the named boot-state file | `openat`, `read`, `close` | Read only |
| `service.call` | Unix socket of the named service | `socket`, `connect`, `sendto`, `recvfrom` | Other services stay hidden |

An omitted argument means "any" (`A2`) and still needs a matching Landlock or seccomp rule. The loader must not treat "any" as "no sandbox".

## What must be tested on a real system

- Start fails when Landlock is absent.
- Start fails when seccomp is absent.
- Start fails when a needed namespace cannot be created.
- A thread start of the Segl runtime still works after the allowlist is applied. If it does not, the allowlist is incomplete.
- The musl runtime system calls used at process start are listed from a real trace before this proposal is accepted.
- A container with no `net.connect` cannot open a TCP socket.
- A container with `net.connect` to one port cannot connect to another port.
- A container with `storage.read` cannot write.
- A container cannot `ptrace` another process.
- Writable and executable memory together is refused (`H1`).
- A host name in `net.connect` is enforced by the network bridge, not only by the kernel (`A5`).
- The verified bytes that run are the bytes that were checked (`L6`).

## Why this is not in the specification yet

The owner has not accepted this allowlist. A wrong allowlist can deny a valid program or allow a call that a permission should block. Two maintainers should review it before it becomes a rule.
