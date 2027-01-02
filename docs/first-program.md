# A first program in a test container

This guide builds the program in `examples/first_program`, packs it into a test container, signs it with a published test key, verifies it and starts it in a sandbox. Sections 14.6 and 14.7 of the specification have the rules.

The test keys in `tests/keys` are public. Anyone can sign with them, so a container signed this way proves nothing about who made it. Use this guide only to try the tools.

You need an x86-64 Linux computer, the Rust version in `rust-toolchain.toml`, the linker `ld`, a C++ compiler for building Botan, and GnuPG. The computer must support unprivileged user namespaces, Landlock and seccomp, and have the static C and C++ libraries.

## 1. Build the tools

Start in the top folder of the repository.

```sh
(cd tools/segl-compiler && cargo build --locked --features test-signing)
(cd tools/segl-container && cargo build --locked --features test-signing)
seglc=$PWD/tools/segl-compiler/target/debug/seglc
segltest=$PWD/tools/segl-container/target/debug/segl-test
signer=$PWD/tools/segl-container/target/debug/segl-test-signer
```

The option `--features test-signing` makes a test build of `seglc`, which the rebuild check and the later examples need. Building `segl-test` also builds three programs next to it. `segl-crypto-helper` checks signatures, `segl-crypto-broker` does encryption for programs and `segl-test-signer` makes signatures. The first build compiles Botan from source and takes a few minutes.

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
- `first_program.build` is the build record. It holds the name, version, target, the SHA3-512 hash of the source, the SHA3-512 hash of the program, the versions of `seglc`, Cranelift and `ld`, and the SHA3-512 hashes of the runtime and of `ld`.

## 4. Pack

```sh
"$segltest" pack "$dir"
```

This writes `first_program.sbx`. The container holds the program and a manifest. It is not signed yet.

`pack` refuses when the name, version, target, source hash or program hash in the build record does not match, or when the program is not an ELF file for that target. If you change the source, run `seglc build` again.

## 5. Sign with a test key

```sh
key=9F0FD4B5BA6D6AA9FA1D829B568F0E164C563258B529D26F0235D7636BCABD911A44AB90377379D07710C4652AA0AB7609309DD5E6C1234842E871CA58AB1B00
"$signer" init "$key"
"$segltest" sign "$dir/first_program.sbx" --key "$key"
"$segltest" attach "$dir/first_program.sbx" "$dir/first_program.sbx.sig"
```

The identifier belongs to `test-a`. Run `init` only the first time. It creates the XMSS state in `~/.local/state/segl-test`, or under `$XDG_STATE_HOME` if that is set. A second `init` is refused.

`sign` takes several seconds and writes a separate signature with two parts. GnuPG makes the OpenPGP part in a temporary folder, and Botan makes the XMSS part. `attach` puts both into the container.

## 6. Verify

```sh
"$segltest" verify "$dir/first_program.sbx" \
  --policy tests/keys/test-policy.cbor --root-key tests/keys/test-a.pair
```

`verify` sends both parts of each signature to the helper, which runs confined in its own process. The answer starts with `accepted`. The lines after it name the checks that were not done. The stored test policy allows `test-a` to sign only `First_Program`, `Two_Tasks`, `Notes` and `Locked_Notes`, and `test-b` to sign only the library `Text_Tools`.

## 7. Check the source

```sh
"$segltest" verify-source "$dir" --container "$dir/first_program.sbx" \
  --policy tests/keys/test-policy.cbor --root-key tests/keys/test-a.pair
```

This compares the source files with the hash in the signed manifest. The output files are listed as not checked, because they are not part of the source tree (`N8`).

### Check that the program comes from the source

A matching source hash does not show that the program inside the container was built from that source. `seglc rebuild` checks that.

```sh
"$seglc" rebuild "$dir" --container "$dir/first_program.sbx" \
  --policy tests/keys/test-policy.cbor --root-key tests/keys/test-a.pair
echo $?
```

The command verifies the container, reads the source, builds it again and compares the result with the container. It compares the program byte for byte, and also the libraries, permissions, assets and tool versions. It never starts the program and writes nothing in the source folder.

| Result | Exit code | Meaning |
|---|---|---|
| `identical` | 0 | This source gives exactly the content of the container. |
| `different` | 6 | Something differs. Each `differs:` line names one part. |
| `can't be compared` | 7 | The check could not decide, for example because the container was refused or the source changed during the build. |

Another `seglc`, runtime or `ld` can give other bytes from the same source. When the tools differ from the recorded ones and the program differs, the answer is `can't be compared`. When the program is identical anyway, the answer is `identical`.

`identical` shows that these tools make this content from this source. It does not show that the source is harmless. A changed compiler used for both builds gives the same wrong result twice. The check is stronger when a second person repeats it on another computer, with tools and source obtained separately, and both compare the hash of the program that the command prints (`J72`, `J73`). [The release notes](releasing.md#checking-a-released-program) say more.

## 8. Start it in a sandbox

```sh
"$segltest" run "$dir/first_program.sbx" \
  --policy tests/keys/test-policy.cbor --root-key tests/keys/test-a.pair
echo $?
```

`run` does the same checks as `verify` and then starts the program from memory. It prints that rollback protection is unavailable, because no version counter is stored. This program has no permissions and prints nothing. The exit code is 0 after a normal end and 1 after `Err` or a fault.

The program runs in its own namespaces with an empty file system, Landlock and a short list of allowed system calls. If your computer does not allow one of these, for example unprivileged user namespaces, the answer is `L-SANDBOX` and exit code 3. There is no option to start without the sandbox. If the program makes a forbidden system call, `run` says so and exits with 5.

## 9. See a refusal

```sh
echo '-- changed' >> "$dir/first_program.segl"
"$segltest" verify-source "$dir" --container "$dir/first_program.sbx" \
  --policy tests/keys/test-policy.cbor --root-key tests/keys/test-a.pair
"$seglc" rebuild "$dir" --container "$dir/first_program.sbx" \
  --policy tests/keys/test-policy.cbor --root-key tests/keys/test-a.pair
echo $?
```

The result of `verify-source` is `L-SOURCE` and exit code 3. `seglc rebuild` answers `different` and exit code 6. The release program `segl` refuses this test container with `L-SIG`.

A container in the older format 1 is refused with `L-HEADER` and a message that says the format is no longer supported. Build, pack and sign again.

## A program with two tasks

`examples/two_tasks` has two tasks. `Producer` sends the numbers 1 to 10 into the channel `Numbers`. `Squarer` receives them and sends their squares into `Squares`. `main` adds the squares and waits for each one with `select`.

```sh
"$seglc" test examples/two_tasks
```

Each `test` block runs in the place of `main`, with both tasks started again (`P29`). The interpreter runs the tasks in one fixed order.

You can also build, pack, sign and start a copy of this folder as in steps 2 to 8. Use `two_tasks` in place of `first_program` and skip `init`. The stored test policy allows this container too.

## A program that uses a signed library

`examples/notes` leaves the counting to the library in `examples/text_tools`. [The guide to libraries](manual/libraries.md) explains the idea. These commands use the variables from steps 1 to 5.

Pack a copy of the library and sign it with the second test key, `test-b`.

```sh
cp -r examples/text_tools "$work/"
lib=$work/text_tools
libkey=BBE36FA8D8009AAEA80804946612113610E99D56B37FA0083EDAD5BACA4B7BB1C17268671C2045E149E9063376CE997567C330DFDC87E9E4893545414C421094
"$seglc" test "$lib"
"$segltest" pack "$lib"
"$signer" init "$libkey"
"$segltest" sign "$lib/text_tools.sbx" --key "$libkey"
"$segltest" attach "$lib/text_tools.sbx" "$lib/text_tools.sbx.sig"
```

The container holds the source of the library. Run `init` only the first time here too.

The specification file of `Notes` names the library and that key. The file `segl.lock` in `examples/notes` already records the exact version and hash. `seglc lock` writes the same file again. If `segl.lock` were missing, `lock` would show the version and key identifier of each new library so that you can compare them.

```sh
cp -r examples/notes "$work/"
notes=$work/notes
with() {
  "$seglc" "$1" "$notes" --policy tests/keys/test-policy.cbor \
    --root-key tests/keys/test-a.pair --library "${2:-$lib/text_tools.sbx}"
}
with lock
cat "$notes/segl.lock"
```

`with` is a small shell function that saves typing. `seglc` has no search path, so every command needs the policy, the root key and the library file.

## A program that reads and writes files

`examples/notes` reads `notes.txt` from the area `input`, counts its lines and words, shows the result and writes it to `report.txt` in the area `output`. Its specification file asks for three permissions:

```segl
requires console.write
requires storage.read(area => "input")
requires storage.write(area => "output")
```

An area is only a name. You choose the folder for each area when you start the program. [The guide to permissions](manual/permissions.md) explains the idea.

Build, pack and sign the copy. `pack` needs no library, because the library is compiled into the program.

```sh
with check
with test
with build
cat "$notes/notes.build"
"$segltest" pack "$notes"
"$segltest" sign "$notes/notes.sbx" --key "$key"
"$segltest" attach "$notes/notes.sbx" "$notes/notes.sbx.sig"
```

`seglc test` touches no real files. It imitates the console and the areas in memory (`T48`). `pack` copies the three permissions and the list of libraries into the manifest, so the signature covers them.

```sh
"$segltest" verify "$notes/notes.sbx" \
  --policy tests/keys/test-policy.cbor --root-key tests/keys/test-a.pair
```

`verify` shows a `dependency:` line for `Text_Tools`. It also says that it cannot prove that the program was built from that library. Above that line it says what it checked about dependencies and what it did not. `seglc rebuild` checks the list by building again (`J62`):

```sh
"$seglc" rebuild "$notes" --container "$notes/notes.sbx" \
  --policy tests/keys/test-policy.cbor --root-key tests/keys/test-a.pair \
  --library "$lib/text_tools.sbx"
```

Make one folder for each area and put a text file in the first.

```sh
mkdir "$work/in" "$work/out"
printf 'Segl counts words\nin this small file\n' > "$work/in/notes.txt"
```

Start the program without the folders first:

```sh
"$segltest" run "$notes/notes.sbx" \
  --policy tests/keys/test-policy.cbor --root-key tests/keys/test-a.pair
echo $?
```

The loader refuses with `L-SANDBOX` and exit code 3, because the areas have no folders. Now give them:

```sh
"$segltest" run "$notes/notes.sbx" \
  --policy tests/keys/test-policy.cbor --root-key tests/keys/test-a.pair \
  --area input="$work/in" --area output="$work/out"
echo $?
cat "$work/out/report.txt"
```

`run` shows the same `dependency:` line. The program shows `| lines: 2` and `| words: 7` and exits with 0. Every line that comes from the program starts with `| `. The file `report.txt` holds the same two lines without that mark.

The loader started a second process, the broker. The program cannot open files itself. It asks the broker, which checks each request against the signed manifest (section 14.9). If you start `notes/notes` directly, there is no broker, the first call fails with `Unavailable` and the exit code is 1.

## See a changed library refused

Change one byte inside the signed library. The command replaces the first `is_space` in the file.

```sh
sed '0,/is_space/s//is_spacz/' "$lib/text_tools.sbx" > "$work/changed.sbx"
with build "$work/changed.sbx"
echo $?
```

`seglc` refuses with `E0701` and `L-HASH`, and the exit code is 1. The content no longer matches the signed hash.

Now change the source and sign it again with the right key, keeping version 1.0.0.

```sh
mkdir "$work/other"
cp -r examples/text_tools "$work/other/"
other=$work/other/text_tools
echo '-- changed' >> "$other/text_tools.segl"
"$segltest" pack "$other"
"$segltest" sign "$other/text_tools.sbx" --key "$libkey"
"$segltest" attach "$other/text_tools.sbx" "$other/text_tools.sbx.sig"
with build "$other/text_tools.sbx"
echo $?
with lock "$other/text_tools.sbx"
echo $?
```

This time the signature is valid. `build` still refuses with `E0701`, because the manifest hash differs from the one in `segl.lock`. `lock` refuses too, since one version number must stand for one content (`J57`). The author of the library has to raise the version.

## A program that locks a note

`examples/locked_notes` asks for a note and a password, encrypts the note into the file `note.locked`, asks for the password again and shows the note. **This is a draft for test builds. Do not use a real password or real secrets.** [The guide to secrets](manual/secrets.md) explains the ideas.

```sh
cp -r examples/locked_notes "$work/"
locked=$work/locked_notes
"$seglc" check "$locked"
"$seglc" test "$locked"
"$seglc" build "$locked"
"$segltest" pack "$locked"
"$segltest" sign "$locked/locked_notes.sbx" --key "$key"
"$segltest" attach "$locked/locked_notes.sbx" "$locked/locked_notes.sbx.sig"
mkdir "$work/locked"
```

`seglc test` uses a stand-in that encrypts nothing (`T56`). The built program uses the real crypto broker. The next command gives it a note and the same made-up password twice:

```sh
printf 'meet at noon\nexample\nexample\n' | "$segltest" run "$locked/locked_notes.sbx" \
  --policy tests/keys/test-policy.cbor --root-key tests/keys/test-a.pair \
  --area notes="$work/locked"
head -c 8 "$work/locked/note.locked"; echo
```

The last line from the program is `| meet at noon`. The file starts with `SEGLCRY2` and does not show the note. Now give another password the second time:

```sh
printf 'meet at noon\nexample\nother\n' | "$segltest" run "$locked/locked_notes.sbx" \
  --policy tests/keys/test-policy.cbor --root-key tests/keys/test-a.pair \
  --area notes="$work/locked"
```

The program says that the note could not be opened and exits with 1. To type the answers yourself, leave out `printf` and the `|`. The terminal then hides the password.

## What this does not do

- Only `segl-test run` starts a program, and only a test program without bridges. The only permissions it grants are `console.write`, `console.read`, `storage.read`, `storage.write` and `crypto.use`. The release program `segl` has no `run`. Nobody independent has reviewed the sandbox or the broker. [The sandbox description](proposals/linux-sandbox.md) lists its limits.
- The build record is not signed. It catches mistakes between building and packing. It does not prove that the program came from that source (`J20`). `seglc rebuild` checks that, within the limits of `J72`.
- Only test containers can hold a program, and only a test build of `seglc` accepts libraries. Services cannot be packed.
- The signatures are a draft for test builds. [The test signing results](test-signing-results.md) describe the helper and the limits of the XMSS state.
