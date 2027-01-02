# Proposal: USB and token bridges

**Status:** Waiting for the owner's decision

This proposal is not part of the specification. The specification is unchanged on this point. `Usb_Error` stays undefined in the specification until the owner accepts this text.

## Usb_Error

```segl
type Usb_Error is enum
   Not_Found
   Busy
   Timeout
   Io
   Bad_Report
end
```

| Variant | Meaning |
|---|---|
| `Not_Found` | No device matches the listed permission |
| `Busy` | The device is already open |
| `Timeout` | `receive` waited for the timeout |
| `Io` | The transfer failed |
| `Bad_Report` | The report length is not 64 bytes |

## USB device bridge

The existing declaration stays:

```segl
bridge Usb_Device
   requires usb.device(class => "hid")
   fn send(report: &[u8; 64]) -> Result<(), Usb_Error>
   fn receive(timeout: Duration) -> Result<[u8; 64], Usb_Error>
end
```

`send` and `receive` check the length before the transfer (`R3`). A report that is not 64 bytes is `Bad_Report`.

## USB host bridge

```segl
bridge Usb_Host
   requires usb.host
   fn open(vendor: u16, product: u16) -> Result<(), Usb_Error>
   fn send(report: &[u8; 64]) -> Result<(), Usb_Error>
   fn receive(timeout: Duration) -> Result<[u8; 64], Usb_Error>
end
```

`open` succeeds only when the connected device matches the listed `usb.host` permission.

## Token_Error

```segl
type Token_Error is enum
   Not_Found
   Pin_Needed
   Touch_Needed
   Removed
   Refused
end
```

## Token bridge

```segl
bridge Token
   requires token.use
   fn list() -> Vec<Token_Info>
   fn openpgp_decrypt(message: &[u8]) -> Result<Secret<[u8; 32]>, Token_Error>
   fn fido2_hmac(credential: &[u8], salt: &[u8; 32]) -> Result<Secret<[u8; 32]>, Token_Error>
end
```

`Token_Info` holds the token kind and the key identifier (`K26`). The bridge returns slot secrets as `Secret`. It does not return a PIN.

Xous token I/O is still an open decision in specification section 18. This proposal does not settle that.

## Shared tests

| ID | Bridge | Input | Expected |
|---|---|---|---|
| USB-1 | `Usb_Device` | `send` of a 64-byte report to a matching HID device | `Ok(())` |
| USB-2 | `Usb_Device` | `send` without `usb.device` | `E0601` at compile time |
| USB-3 | `Usb_Device` | `receive` after the timeout | `Err(Timeout)` |
| USB-4 | `Usb_Device` | A report whose length is not 64 | `Err(Bad_Report)` |
| USB-5 | `Usb_Host` | `open` with a vendor and product that do not match | `Err(Not_Found)` |
| TOK-1 | `Token` | `list` with no token | Empty `Vec` |
| TOK-2 | `Token` | `openpgp_decrypt` with no `token.use` | `E0601` at compile time |
| TOK-3 | `Token` | Token removed during decrypt | `Err(Removed)` |
| TOK-4 | `Token` | `fido2_hmac` with a salt that is not 32 bytes | `E0201` or a length check in the bridge |

The same table runs on Linux and Xous when a token path exists on that target.

## Why this is not in the specification yet

These interfaces add names and error types. The owner has not accepted them. Step 10 stays blocked until the owner does.
