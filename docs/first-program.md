# A first program in a test container

This guide builds the program in `examples/first_program`, packs it into a test container, signs it with a published test key and verifies it. Section 14.6 of the specification has the rules.

The test keys in `tests/keys` are public. Anyone can sign with them, so a container signed this way proves nothing about who made it. Use this guide only to try the tools.

You need an x86-64 Linux computer, the Rust version in `rust-toolchain.toml` and the linker `ld`.

## 1. Build the tools

Start in the top folder of the repository.

```sh
(cd tools/segl-compiler && cargo build --locked)
(cd tools/segl-container && cargo build --locked --features test-signing)
seglc=$PWD/tools/segl-compiler/target/debug/seglc
segltest=$PWD/tools/segl-container/target/debug/segl-test
```

## 2. Copy the example

Work on a copy, so that the output stays out of the repository. Keep the folder name, because `pack` names the container after it (`J3`).

```sh
work=$(mktemp -d)
cp -r examples/first_program "$work/"
dir=$work/first_program
```

The folder has three files:

- `segl.toml` says that this is a program for `linux-x86_64`.
- `first_program.spec.segl` declares the types and the public function.
- `first_program.segl` holds the code, `main` and two tests.

## 3. Check, test and build

```sh
"$seglc" check "$dir"
"$seglc" test "$dir"
"$seglc" build "$dir"
cat "$dir/first_program.build"
```

`check` notes that `C6` was not checked. `test` runs both tests in the interpreter. `build` writes two files:

- `first_program` is the program. It is unsigned and not sandboxed.
- `first_program.build` is the build record. It holds the name, version, target, the hash of the source, the hash of the program, and the versions of `seglc` and Cranelift.

## 4. Pack

```sh
"$segltest" pack "$dir"
```

This writes `first_program.sbx`. The container holds the program and a manifest. It is not signed yet.

`pack` refuses when the name, version, target, source hash or program hash in the build record does not match, or when the program is not an ELF file for that target. If you change the source, run `seglc build` again.

## 5. Sign with a test key

```sh
"$segltest" sign "$dir/first_program.sbx" --key 284D2C7F7A026448E51E3A52D65CDB2287A7337F
"$segltest" attach "$dir/first_program.sbx" "$dir/first_program.sbx.sig"
```

The fingerprint belongs to `test-a`. `sign` writes a separate signature, and `attach` puts it into the container.

## 6. Verify

```sh
"$segltest" verify "$dir/first_program.sbx" \
  --policy tests/keys/test-policy.cbor --root-key tests/keys/test-a.pub.asc
```

The answer starts with `accepted`. The lines after it name the checks that were not done. The stored test policy allows only the container name `First_Program`.

## 7. Check the source

```sh
"$segltest" verify-source "$dir" --container "$dir/first_program.sbx" \
  --policy tests/keys/test-policy.cbor --root-key tests/keys/test-a.pub.asc
```

This compares the source files with the hash in the signed manifest. The output files are listed as not checked, because they are not part of the source tree (`N8`).

## 8. See a refusal

```sh
echo '-- changed' >> "$dir/first_program.segl"
"$segltest" verify-source "$dir" --container "$dir/first_program.sbx" \
  --policy tests/keys/test-policy.cbor --root-key tests/keys/test-a.pub.asc
```

The result is `L-SOURCE` and exit code 3. The release program `segl` refuses this test container with `L-SIG`.

## What this does not do

- No command starts a program from a container. `segl run` stays unsupported until the sandbox is decided.
- The build record is not signed. It catches mistakes between building and packing. It does not prove that the program came from that source (`J20`).
- Only test containers can hold a program. Services cannot be packed.
