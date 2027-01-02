# Proposal: encrypted disks with a key holder

Status: proposal. The draft rules are `DK1` to `DK20` in section 12.7 of `SPECIFICATION.md`. Nothing here runs on hardware.

## Parts

| Part | What it is | What it holds |
|---|---|---|
| Key holder | Baochip-1x or a similar chip | The GnuPG private key in RAM. Pairings and the allowed fingerprint in permanent storage |
| Loading device | A computer or small device | The password-protected GnuPG export |
| Host | Linux computer with the LUKS2 disk | The encrypted disk secret and the disk policy |

The Baochip-1x has 2 MiB of SRAM and 4 MiB of permanent RRAM ([reference manual](https://baochip.github.io/baochip-1x/)). Its USB controller is [device-mode only](https://baochip.github.io/baochip-1x/ch05-00-usb.html). A [third-party experiment](https://rvembedded.com/blog/usb-host-on-dabao-baochip-1x/) drives USB as a host in software on an I/O core. This design does not rely on that.

If the loading device supplies the only power over USB, unplugging it erases the key. A board therefore needs its own supply, or power from the host, while the loading device is removed. One way is to load over serial while USB stays connected to the host.

## Pairing

Pairing happens once, in a place the owner trusts. Each side stores the other's public identity. The key holder also stores the role, `loader` or `host`, and the fingerprint of the allowed GnuPG key. Pairing is accepted only in the `empty` state. How the owner confirms pairing on real hardware, for example with a button and a displayed code, is open.

## Loading

1. The loading device opens a protected connection. Both sides check the identity stored at pairing.
2. The user types the key password on the loading device. A bare chip has no keyboard, so this is the place chosen.
3. The loading device sends the protected export and the password inside that connection.
4. The key holder opens the key and compares its fingerprint with the policy.
5. The key holder answers that the key is loaded and that the loading device can be removed.

The loading device sees the password and holds the protected export. It must be trusted.

## States and protocol

| State | Meaning |
|---|---|
| `empty` | No pairing |
| `paired` | Paired, no key |
| `loaded` | The key is in memory |
| `erased` | The key was erased |

| Event | From | To |
|---|---|---|
| Pairing done | `empty` | `paired` |
| Load accepted | `paired`, `erased` | `loaded` |
| Lock, alarm | `loaded` | `erased` |
| Alarm | `paired` | `erased` |
| Reset, power returns | `paired`, `loaded`, `erased` | `paired` |

After an alarm, loading is refused until reset. Pairings survive power loss.

Each frame is a 4-byte little-endian length followed by the protected bytes. Inside, the first byte is the command. A reply starts with a status byte.

| Command | Role | Content | Reply |
|---|---|---|---|
| 1 `status` | Any paired | None | State |
| 2 `load` | `loader` | Password length (2 bytes), password, protected key | State |
| 3 `decrypt` | `host` | OpenPGP message | 64-byte secret |
| 4 `lock` | Any paired | None | State |

Every refusal uses the same status and carries no detail. An unknown command, a bad frame or a cut connection closes the connection. The protected connection must refuse changed and repeated frames. The stored OpenPGP message itself can be sent again by a paired host, because that is how the disk is opened at each boot.

## The disk

- LUKS2 with `camellia-xts-plain64`, a 512-bit key (two 256-bit keys for XTS), Argon2id and `--hash sha3-512`. The LUKS2 header checksum stays SHA-256.
- The 64-byte secret goes through a pipe to `--key-file /dev/stdin --keyfile-size 64`. Plain standard input would stop at the first newline byte.
- The recovery slot holds a different, long random passphrase kept offline.
- The encrypted message can live next to the disk or in a LUKS2 token. The place is not fixed.

GnuPG 2.4.4 encrypts to its own keys with an OCB packet (tag 20) by default and may compress. A key holder that wants to accept ordinary GnuPG output must read that form, or the user must create the key without OCB.

## A second layer with FrodoKEM

The OpenPGP message alone falls to a quantum computer that can break brainpoolP512r1. A possible second layer:

1. Make the OpenPGP message as usual.
2. Encapsulate to a FrodoKEM-1344-SHAKE public key and derive a key with HKDF-SHA3-512.
3. Encrypt the OpenPGP message with ChaCha20-Poly1305 and store it with the FrodoKEM ciphertext.
4. To open, remove the outer layer first. What remains is an ordinary OpenPGP message for GnuPG.

The FrodoKEM private key would have to be loaded with the GnuPG key and backed up beside it. Recovery would then need one extra tool before GnuPG. The recovery slot still works with `cryptsetup` alone. This layer is not designed in detail.

## Erasing and firmware

The [Xous hardening code](https://github.com/betrusted-io/xous-core/blob/master/libs/bao1x-hal/src/hardening.rs) read on 2 January 2027:

- Sensors raise an interrupt. In paranoid mode a glitch resets the chip.
- Outside paranoid mode, `DISTURB_THRESHOLD` is 16. More alarms than that since boot halt the chip.
- In paranoid mode, stored secrets are erased after more than `WIPE_THRESHOLD` (127) recorded attacks.
- A comment says RAM contents change little after a soft reset.
- A comment says a slow shutdown causes about 10 alarms on some boards.

New firmware must erase the key area at the first alarm and in early boot. Erasing at the first alarm may also erase the key during harmless power changes. That needs testing on hardware. How long SRAM keeps data after power loss was not checked.

## Loss of the key holder

While the disk is open, the kernel holds the disk key. The key holder can't protect it.

| Policy | Action | Use |
|---|---|---|
| `keep` | None | Availability matters more |
| `suspend` | `cryptsetup luksSuspend` | Default for data disks |
| `shutdown` | Power off | Default for system disks |

`cryptsetup-luksSuspend(8)` says that access blocks until `luksResume`, that plaintext can remain in caches and kernel metadata, and that the device holding `cryptsetup` must never be suspended. The same applies to the disk that holds the watching service.

For a system disk, the watcher runs from the running system and powers off when the key holder is lost. A normal shutdown writes pending data first. An immediate power-off is faster and can lose data. Which one to use is open. Unlocking a system disk also needs the host software in the initramfs.

## Language support

See `DK17` to `DK20`. The service maps names to devices, so a program never passes a device path.

## Open points

- The protected connection protocol with brainpoolP512r1 and FrodoKEM.
- The pairing ceremony and where pairings are stored on the chip.
- Where the encrypted message is stored.
- Whether the classical-only OpenPGP message is acceptable under `K13`.
- Power supply and wiring of a real board.
