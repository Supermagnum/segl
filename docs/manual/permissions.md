# Permissions for beginners

**Security status:** Segl is a draft. Don't use it to protect real data or real systems. No independent person has reviewed the code or the design, and the code was written and checked with AI tools. With one maintainer, release signing is blocked. Published tests show correct calculation, not a safe design. Reviewers are welcome: see [the review guide](../review-guide.md).

This guide explains how a Segl program asks for access to the console and to files, and how you give it one folder. [A first program](../first-program.md) has the full commands for the example `examples/notes`.

Permissions are a draft. Only the test tools support them today, and nobody independent has reviewed the design.

## What a permission is

A Segl program starts with no access to the outside world. It can calculate, but it cannot show text or touch a file.

A **permission** is one named right that the author writes into the specification file of the program. Whatever is not listed stays forbidden (`A1`). Four permissions work today:

| Permission | What it allows |
|---|---|
| `console.write` | Show text in the terminal |
| `console.read` | Read lines typed in the terminal |
| `storage.read(area => "name")` | Read text files in one area |
| `storage.write(area => "name")` | Create and replace text files in one area |

The specification file of a small program could look like this:

```segl
container Diary version 1.0.0
   profile server
   requires console.write
   requires storage.read(area => "diary")
end
```

The body of the program then uses the built-in modules `Console` and `Storage`:

```segl
container body Diary

   fn main() -> Result<(), Io_Error> is
      let text := Storage.read("diary", "today.txt", 10000, 5s)?
      Console.write(text.as_str(), 5s)?
      return Ok(())
   end
end
```

Every call says how long it may wait, here five seconds. Calls that read also say how many bytes they accept at most. Each call returns a `Result`, so the program has to deal with failure. The `?` passes a failure on to the caller.

Two checks guard each permission:

1. When you build, the compiler refuses a call without its permission with the error `E0601`.
2. When the program runs, a separate helper process called the **broker** checks every request again. The permissions are part of the signed list inside the container, so they cannot be changed after signing without breaking the signature.

## How to give access to one folder

The program never names a real folder. It uses an **area**, which is only a name such as `diary`. An area name uses lowercase letters, digits and `_`, and starts with a letter.

You decide which folder that name means when you start the program:

```sh
segl-test run diary.sbx --policy policy.cbor --root-key root.pair --area diary=/home/me/diary
```

- Give one `--area` for each area the program asks for. If one is missing, or if you give one that the program does not ask for, the program does not start.
- The program can use the files in that folder and in the folders below it. File names inside the program are relative, such as `today.txt` or `2027/today.txt`.
- Choose a folder made for this purpose. With `storage.write` the program may replace any file there. Do not hand over your home folder.

Reading and writing are separate rights. `storage.write` alone does not let the program read what is in a file. It can still learn whether a name is taken, because creating a file fails when the name exists.

## How long a call waits

Every call has a timeout, but it means different things for the console and for files (`J52`).

- **Console.** The timeout limits how long the broker waits for you to type a line or for the output to be taken. When the time is up, the call returns `Timeout`. What you had typed so far is kept for the next read. A timeout of 0 looks once and does not wait.
- **Files.** Once the broker has started to read or write a file, it finishes that work. The timeout does not cut it off, so a slow disk can take longer than the time you gave.
- **Several tasks.** Only one call is served at a time. Here the timeout also limits how long a task waits for its turn, for files too.

If the broker stops, the program gets no further access. When the program ends, the loader ends the broker.

## Replacing files and leftovers

A new file can be read and written only by you (mode `0600`). When `Storage.replace` replaces a file, the new file gets the read, write and execute rights of the old one. Special bits such as setuid are never carried over.

The broker first writes a temporary file in the same folder and then renames it. If the computer loses power or the broker is killed at that moment, the temporary file can stay behind. You recognise it by its name, which looks like `.segl-1234567890-1`: it starts with `.segl-` and continues with two numbers. Use `ls -a` to see it. When no Segl program is running, you can delete it. The original file is either unchanged or fully replaced.

## What you see in the terminal

Every line from a program started by `segl-test run`, including its fault reports, starts with `| `. Messages from the loader do not. Characters that could control the terminal or change the direction of text are replaced by a placeholder. New lines and tabs are kept.

## Reading a password

`Console.read_secret(limit, timeout)` needs `console.read` and reads one line without showing what you type. The program receives a `Secret<String>`, which it can compare or give to `Crypto` ([guide to secrets](secrets.md)) but not print or store in plain form. While it waits, Ctrl-C and Ctrl-Z do nothing. The broker restores the terminal before it answers, and the loader does so if the broker or the program stops. If the loader itself is killed, type `reset` and press Enter.

## What the program still cannot do

- Open files or network connections by itself. The sandbox stops a program that tries.
- Leave the folder you gave it. Names with `..` and absolute paths such as `/etc/passwd` are refused.
- Follow symbolic links, or open devices, pipes, sockets and files that have more than one hard link.
- Delete files, list a folder or create folders. There are no calls for that.
- Read or write part of a file. Files are read and written whole. `Storage.read`, `create` and `replace` handle UTF-8 text. A test build of `seglc` adds `read_bytes`, `create_bytes` and `replace_bytes` for binary data.
- Use unlimited space in one run. A file has at most 1 MiB. One run may make 1,000,000 requests, including refused ones, write 1,000 files and move 256 MiB in total. The next run starts counting again.
- Use the network, USB or other hardware. Those permissions are refused in this version.
- Show a `Secret<T>` or store it in plain form. The compiler refuses it (`M21`, `M39`).

If the broker stops, later calls fail with `Unavailable`. The program gets no other way out.

## Common errors

| Error | Meaning |
|---|---|
| `Denied` | The signed container does not have this permission |
| `Timeout` | The wait took too long |
| `Too_Large` | The text or file is longer than the limit |
| `Invalid_Text` | The content is not UTF-8 text |
| `Invalid_Name` | The file name is not allowed |
| `Not_Found` | There is no such file |
| `Exists` | `Storage.create` found the name taken |
| `Not_A_File` | The name leads to something other than an ordinary file |
| `No_Space` | The disk is full |
| `Limit` | A limit for this run is used up |
| `End_Of_Input` | There is no more input |
| `Unavailable` | There is no broker, for example when the program was started directly |
| `Failed` | Another error of the system |

## Testing

`seglc test` uses no broker and touches no real files. Each test gets empty areas in memory. `Storage.test_file` puts a file there, `Console.test_input` supplies input and `Console.test_output` returns what was shown.

## Limits today

Programs can use these permissions. A library can use them when the program that uses the library lists the same ones ([guide to libraries](libraries.md)). Services cannot yet. `crypto.use` has a broker of its own and is described in [the guide to secrets](secrets.md). The rules are `A8` to `A12`, `T40` to `T49` and section 14.9 of the [specification](../../SPECIFICATION.md). [The sandbox description](../proposals/linux-sandbox.md) explains the design and its weaknesses.
