# Porting CUDA to Segl

Segl programs cannot run on a GPU in version 1. This guide ports a small vector add to an ordinary loop on the CPU. The example is in `examples/porting/cuda/`. `seglc` checks Segl, runs tests in an interpreter and builds `linux-x86_64` programs.

`--accel gpu` speeds up the compiler. It does not run Segl programs on a GPU.

## Concept map

| CUDA | Segl | Rules |
|---|---|---|
| Kernel | Ordinary function with a loop | Section 4.4 |
| `threadIdx` | Loop index | `G7`, `G14` |
| Device array | Array or slice | `T15` |
| Host launch | Direct call | Section 4.6 |
| GPU program | Not in version 1 | Section 14.4 |

## Original and port

```cuda
__global__ void add(const int *a, const int *b, int *out, int n)
{
    int i = blockIdx.x * blockDim.x + threadIdx.x;
    if (i < n) {
        out[i] = a[i] + b[i];
    }
}
```

```segl
type Ix is range 0 .. 3

fn add_at(a: [i32; 4], b: [i32; 4], i: Ix) -> i32 is
   return a[i] + b[i]
end
```

A range type may be used as an index (`G14`). The value is checked. This is not a conversion.

The port adds one index at a time on the CPU. The caller can loop `for i in 0 .. 3`. That range includes both ends.

If the length is a variable `n`, the loop is `0 .. n - 1` only when `n` is at least 1. If `n` is 0 and the index is unsigned, `n - 1` overflows (`T4`).

## Kernel left outside Segl

A CUDA kernel could stay outside Segl behind a bridge. That is a design note, not working code. It needs the bridge proposal to be accepted, and a new permission. Version 1 has no GPU permission. A bridge may use `unsafe` only in its Rust crate (`R4`). Segl source still has no `unsafe` (`M6`).

## What changed and why

- The kernel became a CPU function.
- The index is a range type (`G14`).
- Bounds are checked (`M7`).
- Overflow is a fault (`T4`).
- The folder is `vector_add/`, as `T17` requires.

## Common mistakes

- Treating `--accel gpu` as a way to run the program on a GPU.
- Writing a kernel in Segl. The grammar has no kernel form.
- Calling a bridge that the specification does not define.

## What cannot be ported yet

- GPU execution of Segl programs.
- A CUDA bridge, until the bridge proposal is accepted.
- Encryption on the GPU. `Crypto` runs on the processor in a separate process (`J74`).
