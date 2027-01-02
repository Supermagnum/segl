# Segl for Dummies

**Security status:** Segl is a draft. Don't use it to protect real data or real systems. No independent person has reviewed the code or the design, and the code was written and checked with AI tools. With one maintainer, release signing is blocked. Published tests show correct calculation, not a safe design. Reviewers are welcome: see [the review guide](review-guide.md).

This page explains Segl for people who do not write software. You do not need any technical background.

## What Segl is

A programming language is a way for people to write instructions that a computer can follow. Segl is a new programming language. It is meant for software that has to cope with wrong or hostile input, such as a file from a stranger or a faulty reading from a sensor.

"Segl" is the Norwegian word for "seal", as in the wax seal on a letter. The name is a working title.

Segl is still a draft, version 0.16.0. This page describes how it is designed. Many parts have not been built yet. The [README](../README.md) says what works today.

## The main idea

Many software problems start small. A number goes out of range, a program reads the wrong piece of memory, or someone changes a file before it reaches you. Segl tries to catch such problems early.

- A tool called the **compiler** checks the instructions before they become a program. If it finds a mistake, it refuses to build the program.
- Checks that cannot be done in advance happen while the program runs.
- Finished software travels in a signed package, so the receiver can check who sent it and whether it was changed.

## Where the ideas come from

Segl is based on two existing languages, Rust and Ada.

- **Rust** is known for rules that prevent mistakes with computer memory.
- **Ada** is used in areas such as aviation and railways. It is known for strict limits on values and for rules that state what a piece of software promises to do.

Segl combines ideas from both and adds signed packages.

## The main features

### Limits on numbers

A programmer can say which numbers are allowed. For example, the level of a water tank might be a percentage from 0 to 100. Segl will not store 150 in that place. If the mistake is visible in advance, the compiler refuses the program. If it only shows up later, the running program stops.

Segl also has numbers with fractions and lengths of time, such as five milliseconds. A length of time that would become negative or too large is a fault.

### Promises that are checked

A piece of software can state what must be true before it starts and what must be true when it finishes. These promises are called **contracts**.

Here is a real example from this project. It describes a step counter with levels from 0 to 5.

```segl
type Level is range 0 .. 5

type Step_Error is enum
   At_Limit
end

fn accept(n: Level, limit: Level) -> Result<Level, Step_Error>
   pre  n != limit
   post result.is_ok()
```

In plain words:

- A `Level` is a whole number from 0 to 5.
- `Step_Error` is a kind of failure. Its only case is `At_Limit`.
- `accept` takes two levels and gives back either a level or a failure.
- `pre` says that the two levels must be different before `accept` starts.
- `post` says that `accept` must succeed when it finishes.

A later version of the same software should keep its promises. The compiler can compare a new version with an earlier one. Unless the main version number goes up, the new version may not ask for more beforehand or promise less afterwards.

### One owner for each piece of data

Programs keep their data in the computer's memory. Trouble starts when two parts of a program change the same data at once, or when one part uses data that another part has thrown away.

Segl gives each piece of data one owner. The owner can lend it out. Either many parts may look at it, or one part may change it. The compiler checks this before the program runs. When the owner is finished, the memory is freed.

### Expected problems are handled openly

Some problems are normal. A search may find nothing, or a device may not answer. In Segl, the answer itself says whether there is a value or whether something failed. The programmer has to deal with that answer.

When there are several possible cases, the program must cover every one of them. If someone later adds a new case and forgets to handle it, the compiler complains.

### Stopping when something impossible happens

If a check fails while the program runs, Segl calls this a **fault**. Dividing by zero is one example. A fault stops the whole program, and the program cannot ignore it. The idea is that stopping is better than carrying on with wrong data.

A separate supervisor can then restart the program, leave it stopped, or reboot. By default it restarts up to three times within 60 seconds and then stops. The fault report says where the problem happened and leaves out the data itself.

These checks stay switched on in the finished software.

### Writing something once for many kinds of data

A programmer can write one piece of code that works with different kinds of data, for example a pair that holds numbers or text. These are called **generics**. The compiler makes a separate copy for each kind that is used.

### Doing several things at once

A program can have several **tasks** running side by side. They may share data only in controlled ways, for example by sending messages to each other or by using a guarded storage place where only one task at a time can make changes. Messages travel through **channels**, which are named queues with a fixed size. A task that waits for a message always says how long it is willing to wait. Channels work only inside one program. Separate programs are meant to talk through service calls.

### Keeping secrets out of sight

Data marked as secret is wiped from memory when it is no longer used, and it can never be shown on screen or written to a file. A program can ask for a password without showing what is typed. A program can check whether two secrets are equal, but it cannot look inside. In a test version it can also use a password to lock data so that only someone with that password can open it. A forgotten password cannot be recovered. This locking is a draft that no expert has reviewed, so it must not be used for real data. The [guide to secrets](manual/secrets.md) explains more. Wiping has limits: copies can remain in places the program does not control, such as inside the operating system.

## Signed packages

Segl software is delivered in a package called a **container**. A container holds the files and a list of their digital fingerprints. The publisher signs that list with a digital key.

Before the software starts, a tool called the **loader** checks the signature and the fingerprints. If anything was changed after signing, the loader refuses the container.

A program often borrows ready-made code from others. Such code is called a **library**. In Segl a library is a signed container too. The program states whose signature it expects, and the compiler checks that signature before it uses the code. The [guide to libraries](manual/libraries.md) explains this.

A signature does not show that the program in the container really comes from the source code its publisher shows. A test tool can build the program again from that source and compare the two. If they match, that source gives that program. If the compiler itself was tampered with, both builds can be wrong in the same way. Having a second person repeat the check on another computer helps against that.

The design also includes:

- **Protection against old versions.** A stored version counter is used to refuse an old version that may have known flaws.
- **Sealed containers.** The content stays encrypted until an approved key unlocks it. This is meant to help if a device is stolen while it is switched off.
- **Preparation for quantum computers.** Future quantum computers may break some of today's encryption. In the draft design, every signature and every exchange of keys combines an established method with a newer one designed to resist that. Both must succeed. Each version of Segl fixes one public list of methods. The test tools use the two signatures. The exchange of keys has not been built.
- **Encrypted disks.** A draft design keeps the key to an encrypted Linux disk in a small chip. The key disappears when the chip loses power. While the disk is open, the computer still holds a copy of the disk key in its memory. Only a simulation exists. The [manual](manual/encrypted-disks.md) explains it.

## Asking for permission

A container must list what it needs, such as access to the network, to storage or to a USB device. Anything not on the list is denied. The part that talks to hardware or the operating system is called a **bridge** and runs separately from the program.

For files, a program asks for an **area**, which is only a name. The person who starts the program decides which folder that name stands for. A separate helper, the **broker**, checks each request and opens the file on the program's behalf. Even showing text on screen needs a permission. The [guide to permissions](manual/permissions.md) explains this.

## Where Segl is meant to run

The same language is intended for small devices, servers and desktop computers. Small devices follow stricter rules, because they have little memory. The first target for the compiler is Linux on ordinary 64-bit PCs.

## What works today

- The compiler checks the limits on numbers, contracts, ownership, expected problems and simple generics. It also builds programs with several tasks that pass messages to each other. It builds programs for Linux on 64-bit PCs.
- A built program can be put into a test container and signed with a test key. Each signature has the two parts described above, and the test tool checks both. [A first program in a test container](first-program.md) shows the steps.
- Programs built by the compiler are not signed or confined by the compiler itself. The test tool can start such a container in a sandbox, a confined space where the program cannot open files, use the network or start other programs. A test program with the right permissions can show and read text and use text files in folders you choose. Nobody independent has reviewed that sandbox or the broker.
- The compiler handles secret data. A test version of the compiler can build a program together with signed libraries, check a container by building it again, and let programs lock data with a password or key.

Calls between separate programs, the rest of the new list of encryption methods, a real key chip, other permissions such as network access, bridges, the release loader and the supervisor have not been built.

## What Segl cannot do

- A signature shows who signed the software and that it has not changed since. It does not show that the software is good.
- Segl cannot help if a signing key is stolen or if the publisher signs harmful software on purpose.
- The design does not cover physical attacks on a device that is running or unlocked, or flaws in the processor itself.
- A program can follow every rule and still do the wrong thing, for example because the programmer chose the wrong limit.

## Small glossary

| Word | Meaning |
|---|---|
| Source code | The instructions people write |
| Compiler | The tool that checks source code and turns it into a program |
| Container | The package in which Segl software is written, built, signed and delivered |
| Contract | A promise about what must be true before or after a piece of software runs |
| Fault | A failed check that stops the running program |
| Loader | The tool that checks a container and starts it |
| Publisher | The person or organisation that signs a container |
| Bridge | A separate program that gives Segl access to hardware or the operating system |

## Where to go next

- [README](../README.md) for more detail and the current status.
- [SPECIFICATION.md](../SPECIFICATION.md) for the exact rules.
- [Completeness report](completeness-report.md) for what is still missing.
