//! Verifies one signature and exits (section 14.8). There is no code for private keys.
#![forbid(unsafe_code)]

use botan::{Pubkey, MPI};
use std::io::{Read, Write};

#[path = "../../helper_protocol.rs"]
mod protocol;
use protocol::*;

fn verify(op: u8, key: &[u8], sig: &[u8], msg: &[u8]) -> Option<bool> {
    match op {
        OP_ECDSA => {
            if key[0] != 4 {
                return None;
            }
            let x = MPI::new_from_bytes(&key[1..65]).ok()?;
            let y = MPI::new_from_bytes(&key[65..129]).ok()?;
            let k = Pubkey::load_ecdsa(&x, &y, "brainpool512r1").ok()?;
            k.verify(msg, sig, "Raw(SHA-512)").ok()
        }
        OP_XMSS => {
            if key[..4] != [0, 0, 0, 0x11] || sig[..2] != [0, 0] {
                return None;
            }
            let k = Pubkey::load_der(&xmss_spki(key)).ok()?;
            k.verify(msg, sig, "").ok()
        }
        _ => None,
    }
}

fn serve(input: &mut impl Read, output: &mut impl Write) -> Option<()> {
    output.write_all(READY).ok()?;
    let mut h = [0u8; HEAD];
    input.read_exact(&mut h).ok()?;
    let (op, k, s, m) = head(&h)?;
    let mut body = vec![0u8; k + s + m];
    input.read_exact(&mut body).ok()?;
    if input.read(&mut [0u8; 1]).ok()? != 0 {
        return None;
    }
    let (key, rest) = body.split_at(k);
    let (sig, msg) = rest.split_at(s);
    let good = verify(op, key, sig, msg) == Some(true);
    output.write_all(if good { GOOD } else { BAD }).ok()
}

fn main() {
    let v = botan::Version::current()
        .ok()
        .map(|v| (v.major, v.minor, v.patch));
    if v != Some((3, 14, 1)) {
        std::process::exit(5);
    }
    // Let Botan set itself up before the sandbox closes. Only fixed public data is used.
    let mut warm = [0u8; 68];
    warm[3] = 0x11;
    let _ = verify(OP_XMSS, &warm, &[0u8; 2692], b"");
    let _ = Pubkey::load_ecdsa(&MPI::new().unwrap(), &MPI::new().unwrap(), "brainpool512r1");

    if segl_loader::confine_helper().is_err() {
        std::process::exit(5);
    }
    // Unbuffered, so that nothing is read before the sandbox is in place.
    let ok = serve(&mut segl_loader::HelperPipe, &mut segl_loader::HelperPipe).is_some();
    segl_loader::end_helper(if ok { 0 } else { 2 });
}
