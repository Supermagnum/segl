# Moving a computer vision library toward Segl

This guide is a plan. It is not a finished port. OpenCV has not been ported. The example in `examples/porting/opencv/` was written from scratch. It does not copy OpenCV code. `seglc` checks Segl, runs tests in an interpreter and builds `linux-x86_64` programs.

## Why it matters

Image decoders handle files from untrusted sources. A crafted file can reach a decoder bug.

CVE-2025-53644 is an example. OpenCV's JPEG 2000 decoder used an uninitialised pointer in `readHeader`. A crafted image could lead to a heap write. The issue was reported as GHSL-2025-057 and fixed in OpenCV 4.12.0. See the [GitHub Security Lab advisory](https://securitylab.github.com/advisories/GHSL-2025-057_OpenCV).

## What Segl would improve

Each item names the rule that would apply.

- **Bounds checks on every pixel access.** An index outside an array or slice is `F-BOUNDS` (`M7`, `G14`). A `Vec` uses `get`, which returns `None` for a bad index.
- **Overflow checks on image sizes.** Width times height that overflows is `F-OVERFLOW` (`T4`). A size outside a range type must not be stored (`T2`).
- **No uninitialised memory in Segl code.** A `let` needs a value. There is no uninitialised local. This would reduce the class of bug in CVE-2025-53644 for code that stays in Segl.
- **Decoders in a separate process with few permissions.** A service runs as its own process. Access is denied unless the manifest lists it (`A1`, `H5`). A fault in the decoder ends that process (`F2`). This can limit damage to the rest of the program.
- **Signed containers for the program and its model files.** A loader refuses a container whose signature or file hashes do not match (`L-SIG`, `L-HASH`). A signature shows who signed and that nothing changed afterwards. It does not show that the model is good.

These points reduce risk. They do not make a vision program safe against every attack.

## What it would not solve

- Wrong results from a correct algorithm, or from a bad model.
- Images made to fool a model.
- Flaws in the GPU driver or camera firmware.
- Unsafe code in bridges (`R4`). Segl source still has no `unsafe` (`M6`).
- C++ parts that have not been ported yet.

## What is missing today

- A Segl compiler with services, bridges and more permissions. `Storage` handles whole files of at most 1 MiB, and bytes only in test builds (`T42`, `T45`, `T51`).
- A release sandbox with more permissions. Today the sandbox exists only for test programs with console, storage and `crypto.use` permissions.
- A camera bridge and its permission. The bridge proposal is still waiting. Version 1 has no camera permission.
- GPU programs and SIMD. `--accel gpu` is a compiler option. It does not run Segl programs on a GPU.

Expect slower code because of the added checks (`H2`) and because GPU and SIMD paths are missing.

## A plan in stages

1. Image type and size checks.
2. Simple pixel operations, such as a threshold.
3. Filters that read a neighbourhood, still with checked indexes.
4. One image decoder in its own service.
5. Larger parts, one at a time.

During the move, the remaining C++ stays outside Segl behind a bridge. That needs an accepted interface. Until then, do not invent a bridge.

OpenCV is very large. A full port would be a long project. Start with the parts that read untrusted data.

## Licensing

Code translated from OpenCV stays under OpenCV's licence, so keep its notices. Version 4.5.0 and later use Apache-2.0. Segl's examples use Apache-2.0 WITH LLVM-exception. See `LICENSE`.

The example below was written from scratch. It is not a translation of OpenCV.

## Concept map

| OpenCV or C image code | Segl | Rules |
|---|---|---|
| `cv::Mat` with raw pointer | Record with `Vec` of pixels | `T15`, `M1` |
| Width and height as `int` | Range types | `T2` |
| Unchecked `width * height` | Checked multiply | `T4` |
| Pixel `src[i]` | `Vec.get` or a checked index | `M7`, `G14` |
| Error code | `Result<T, E>` | `T13` |
| Decoder in the same process | Later, a service | Section 8 |
| Reading the bytes of an image file | `Storage.read_bytes`, at most 1 MiB, test builds only | `T51`, `T45` |

## Original and port

The original thresholds an 8-bit buffer. It was written for this guide.

```c
int threshold_u8(const unsigned char *src, unsigned char *dst,
                 size_t width, size_t height, unsigned char limit)
{
    size_t i;
    size_t n;
    if (src == NULL || dst == NULL) {
        return -1;
    }
    if (width == 0 || height == 0) {
        return -2;
    }
    n = width * height;
    if (n / width != height) {
        return -3;
    }
    for (i = 0; i < n; i++) {
        dst[i] = src[i] >= limit ? 255 : 0;
    }
    return 0;
}
```

```segl
type Side is range 1 .. 64
type Pixel is range 0 .. 255

type Grey is record
   width: Side
   height: Side
   pixels: Vec<Pixel>
end

fn make(width: i32, height: i32, pixels: Vec<Pixel>) -> Result<Grey, Image_Error>
fn threshold(img: &Grey, limit: Pixel) -> Result<Grey, Image_Error>
```

`make` converts width and height with `Side.try_from`, multiplies the two `Side` values, and checks that `pixels.len()` matches. `threshold` walks `0 .. n - 1` with `get` and writes 0 or 255.

The example uses a small `Side` so the product fits in `i32` and in `usize` on every version 1 target.

## What changed and why

- Raw pointers became a record and a `Vec`.
- Width and height became range types (`T2`).
- The size product is checked (`T4`).
- Pixel access uses `get`.
- The folder is `grey_image/`, as `T17` requires.

## Common mistakes

- Copying OpenCV source into a Segl file and dropping the original notices.
- Treating this plan as a finished port.
- Calling the result a secure environment. Say that a check reduces risk or limits damage.
- Using `--accel gpu` as a way to run filters on a GPU.
- Starting with a large module that does not read untrusted files.

## What cannot be ported yet

- A full OpenCV port.
- Camera capture, GPU kernels and SIMD (`T27`).
- A decoder service, until services and an accepted sandbox exist.
- Any claim that the example is a finished or signed program. `seglc` checks it and runs its tests.
- Hashing, signing, public-key encryption and data in other encrypted formats. See [Secrets](README.md#secrets).
