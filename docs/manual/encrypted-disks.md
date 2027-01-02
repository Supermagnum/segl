# Encrypted disks with a key holder

**Security status:** Segl is a draft. Don't use it to protect real data or real systems. No independent person has reviewed the code or the design, and the code was written and checked with AI tools. With one maintainer, release signing is blocked. Published tests show correct calculation, not a safe design. Reviewers are welcome: see [the review guide](../review-guide.md).

This manual explains the draft design for unlocking an encrypted Linux disk with a small chip. You need to know Linux. You do not need to know cryptography.

**This is a draft.** No real key holder exists yet. Real use also requires a second, post-quantum layer around the GnuPG file, which is not designed in detail. Practise only with the image file described below.

## How it works

```text
+----------------+        +----------------+        +----------------------+
| Loading device | -----> |   Key holder   | <----> | Host (Linux)         |
|                |  USB   |                |  USB   |                      |
| GnuPG key file |   or   | GnuPG private  |   or   | disk.secret.gpg      |
| and password   | serial | key, in memory | serial |                      |
+----------------+        | only           |        |  +----------------+  |
                          +----------------+        |  | LUKS2 disk     |  |
                                                    |  +----------------+  |
                                                    +----------------------+
```

- **LUKS2** is the standard Linux format for encrypted disks. The kernel part `dm-crypt` does the encryption, and `cryptsetup` is the command that manages it.
- The **disk secret** is 64 random bytes. It is the passphrase that opens the disk.
- **GnuPG** locks that secret inside a file, `disk.secret.gpg`. Only your GnuPG private key can open it.
- The **key holder** is a small chip, such as a Baochip-1x. It keeps the GnuPG private key in memory while it has power.
- The **loading device** puts the private key into the key holder. After that you take it away.
- The **host** is the computer with the disk. It asks the key holder to open `disk.secret.gpg` and gets the disk secret back.

## About the commands

Commands marked **Tested** were run with GnuPG 2.4.4 and cryptsetup 2.7.0 on an image file. In that run, passwords were passed in batch mode and `--batch-mode` skipped the confirmation questions. The interactive password prompts were not tested. Commands marked **Not tested** were not run.

### Make a practice area

**Tested.** This keeps the practice keys apart from your own GnuPG keys.

```sh
work=$(mktemp -d)
cd "$work"
export GNUPGHOME="$work/gnupg"
mkdir -m 700 "$GNUPGHOME"
truncate -s 32M disk.img
```

## 1. Prepare the GnuPG key

Use a separate key only for disks. For real use, do this on a computer you trust, preferably offline.

**Tested.** GnuPG asks for a password. Choose a long one.

```sh
gpg --quick-generate-key "Disk key <disk@example.org>" brainpoolP512r1 cert never
fpr=$(gpg --with-colons --list-keys disk@example.org | awk -F: '$1 == "fpr" { print $10; exit }')
gpg --quick-add-key "$fpr" brainpoolP512r1 encr never
gpg --fingerprint "$fpr"
```

The fingerprint is the long code that identifies the key. Write it down.

**Tested.** Export the key. The private key file is still protected by your password.

```sh
gpg --armor --output disk-key.sec.asc --export-secret-keys "$fpr"
gpg --armor --output disk-key.pub.asc --export "$fpr"
```

Keep a backup of `disk-key.sec.asc` offline, and keep the password somewhere else.

## 2. Pair the devices (planned)

Pairing teaches the devices to recognise each other. It happens once, in a place you trust.

1. Pair the loading device with the key holder.
2. Pair the host with the key holder.
3. Store the identifier of your key in the key holder.

How you confirm pairing on real hardware, for example with a button and a code, is not decided. There is no command for it.

## 3. Create the disk

**Tested.** Make the disk secret and lock it with GnuPG in one step, so it is never written to a file in the clear.

```sh
head -c 64 /dev/urandom | gpg --batch --trust-model always --recipient "$fpr" --output disk.secret.gpg --encrypt
```

**Warning: the next command erases everything on the target.** Check the target name twice. Here it is only the practice file `disk.img`.

**Tested.**

```sh
gpg --quiet --decrypt disk.secret.gpg | cryptsetup luksFormat --type luks2 \
  --cipher camellia-xts-plain64 --key-size 512 --hash sha3-512 --pbkdf argon2id \
  --key-file /dev/stdin --keyfile-size 64 disk.img
```

The key size is 512 because XTS mode uses two 256-bit keys. Keep `--key-file /dev/stdin --keyfile-size 64`. Without them `cryptsetup` stops reading at the first newline byte in the secret.

## 4. Add the recovery key

Every disk needs a second way in that works without GnuPG and without the key holder.

**Tested.**

```sh
openssl rand -hex 32 > recovery.txt
gpg --quiet --decrypt disk.secret.gpg | cryptsetup luksAddKey --pbkdf argon2id --hash sha3-512 \
  --key-file /dev/stdin --keyfile-size 64 disk.img recovery.txt
cryptsetup luksDump disk.img
```

`luksDump` should show key slots 0 and 1.

**Tested.** Check that both work. This does not open the disk.

```sh
gpg --quiet --decrypt disk.secret.gpg | cryptsetup open --test-passphrase --key-file /dev/stdin --keyfile-size 64 disk.img && echo "GnuPG way works"
cryptsetup open --test-passphrase --key-file recovery.txt disk.img && echo "Recovery key works"
```

For real use, print the recovery key or store it offline, then remove `recovery.txt` from the computer. Deleting a file may leave traces on the disk, so do this setup on a trusted system.

**Tested.** Back up the LUKS header. If the header is damaged, no key helps.

```sh
cryptsetup luksHeaderBackup disk.img --header-backup-file disk.header
```

## Every boot (planned)

### Over USB

The Baochip-1x can only act as a USB device. It cannot read a USB stick, so the loading device must be the USB host.

1. Give the key holder power that stays on after loading.
2. Connect the loading device to the key holder with USB.
3. The two devices check each other and open an encrypted connection.
4. Type the key password on the loading device.
5. The loading device sends the protected key and the password through that connection.
6. The key holder opens the key and checks its identifier.
7. The key holder reports that the key is loaded. Remove the loading device.
8. The host connects to the key holder. Both check each other.
9. The host sends `disk.secret.gpg` and receives the disk secret.
10. The host passes the secret to `cryptsetup` through a pipe and wipes it from its own memory.

### Over serial

1. Power the key holder, for example through a USB cable to the host that stays connected.
2. Connect the serial cable from the loading device.
3. Follow steps 3 to 7 above.
4. The host continues with steps 8 to 10 over its own connection.

Wiring, serial speed and how one board offers both connections are not decided.

### When can the loading device be removed?

Only after the key holder reports that the key is loaded. If the key holder gets its only power from the loading device, unplugging it erases the key at once.

## Power loss, alarms and unplugging

| Event | The key in the key holder | What you do |
|---|---|---|
| Power loss | Gone | Load the key again |
| Reset | Erased | Load the key again |
| Lock command | Erased | Load the key again |
| Tamper or glitch alarm | Erased at the first alarm | Reset the key holder, then load the key again |
| Unplugged from the host | Gone if that cable was its only power | Reconnect and load the key if needed |

Pairings survive all of these.

Erasing at the first alarm **needs new firmware**. The Xous firmware for the Baochip-1x read on 2 January 2027 does not erase memory when a sensor fires. See `DK12` in `SPECIFICATION.md`.

The host checks the key holder every second. After two missed checks it acts according to the policy for each disk:

| Policy | What happens | Default for |
|---|---|---|
| `keep` | The disk stays open | Nothing |
| `suspend` | `cryptsetup luksSuspend` removes the disk key from kernel memory. Access waits until the disk is resumed | Data disks |
| `shutdown` | The computer shuts down in an orderly way. After 30 seconds it is forced off | System disks |

Never suspend the disk that holds `cryptsetup`, the watching service or the running system. The computer would freeze and could not resume.

## Recover with ordinary GnuPG

You need `disk.secret.gpg`, `disk-key.sec.asc` and its password.

**Tested.**

```sh
gpg --import disk-key.sec.asc
gpg --quiet --decrypt disk.secret.gpg | cryptsetup open --test-passphrase --key-file /dev/stdin --keyfile-size 64 disk.img
```

**Not tested.** These commands need root and open a real mapping named `data`.

```sh
gpg --quiet --decrypt disk.secret.gpg | sudo cryptsetup open --key-file /dev/stdin --keyfile-size 64 /dev/sdX data
sudo cryptsetup open --key-file recovery.txt /dev/sdX data
sudo cryptsetup luksSuspend data
gpg --quiet --decrypt disk.secret.gpg | sudo cryptsetup luksResume --key-file /dev/stdin --keyfile-size 64 data
sudo cryptsetup close data
```

The second line is the alternative when you have only the recovery key.

**Warning: the next command removes every key slot. The data on the target can no longer be opened.**

**Tested** on the image file.

```sh
cryptsetup luksErase disk.img
```

## What is protected

| Situation | Protected by this design? |
|---|---|
| Someone steals the disk while it is off | Yes, if they have none of the keys |
| Someone listens to the USB or serial cable | Yes, once the real encrypted connection exists |
| Someone connects an unpaired computer | Yes, the key holder refuses it |
| Someone asks the key holder for the private key | No command returns it. Physical attacks are not ruled out |
| The disk is open | **No.** Linux keeps the disk key in the computer's memory. The key holder cannot protect that copy |
| Malware runs as root on the host | No. It can read open files and ask the key holder for the secret |
| The disk is suspended | Partly. Cached file contents can remain in memory |
| The loading device is compromised | No. It sees the key file and the password |
| A future quantum computer | Not with the GnuPG file alone. Real use requires a second, post-quantum layer, which is not built |

## What exists today

| Part | Status |
|---|---|
| GnuPG key on brainpoolP512r1, export and import | Works with GnuPG |
| LUKS2 header with Camellia-256-XTS and Argon2id, recovery slot, passphrase check | Works with `cryptsetup` |
| Opening, suspending and resuming a real disk | Linux supports it. Not tested here |
| Loading, states, erasing, alarms, refusing bad requests | Simulated in `tools/segl-keyholder` |
| Reaction to losing the key holder | Simulated. It runs no command |
| Encrypted connection | Simulated with test-only algorithms |
| Real key holder, firmware, pairing and boot support | Planned |
| Disk service and Segl interface | Planned |
| Post-quantum layer around the disk secret | Planned. Required before real use |

## Try the simulator

**Tested.** The simulator uses a published test key on brainpoolP384r1.

```sh
cd tools/segl-keyholder
cargo run --features simulated
```

The rules are in section 12.7 of `SPECIFICATION.md`, and the design notes are in `docs/proposals/encrypted-disks.md`.
