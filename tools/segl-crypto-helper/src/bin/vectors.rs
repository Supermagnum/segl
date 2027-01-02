//! The crypto broker with further operations for test vectors (`J80`).
//! No tool builds, pins or starts this program.

#[path = "../crypto.rs"]
mod crypto;
use crypto::*;

// Botan's C interface has no secret or associated data for Argon2, which
// RFC 9106 section 5.3 needs. These are the C++ functions of Botan 3.14.1.
extern "C" {
    #[link_name = "_ZN5Botan6Argon2C1Ehmmm"]
    fn argon2_new(this: *mut u64, family: u8, m: usize, t: usize, p: usize);
    #[link_name = "_ZNK5Botan6Argon210derive_keyEPhmPKcmPKhmS5_mS5_m"]
    fn argon2_derive(
        this: *const u64,
        out: *mut u8,
        out_len: usize,
        pw: *const u8,
        pw_len: usize,
        salt: *const u8,
        salt_len: usize,
        ad: *const u8,
        ad_len: usize,
        key: *const u8,
        key_len: usize,
    );
}

fn extra(h: &Head, key: &[u8], ctx: &[u8], data: &[u8]) -> Answer {
    match h.op {
        100 | 101 if ctx.len() >= 12 => {
            let seal = h.op == 100;
            let n = if seal {
                data.len() + 16
            } else {
                data.len().checked_sub(16).ok_or(FAILED)?
            };
            let mut o = Wiped::new(n);
            aead(seal, key, &ctx[..12], &ctx[12..], data, &mut o.0)?;
            Ok(o)
        }
        102 if h.count <= 4096 => {
            let mut o = Wiped::new(h.count);
            hkdf(key, ctx, data, &mut o.0)?;
            Ok(o)
        }
        103 if data.len() == 36 && key.len() == 32 => {
            let mut o = Wiped::new(32);
            // The object holds a table pointer, a byte and three numbers.
            let mut this = [0u64; 16];
            let d = data.as_ptr();
            // SAFETY: `this` is larger than the object, the fixed parameters
            // are valid so nothing throws, and every pointer fits its length.
            unsafe {
                argon2_new(this.as_mut_ptr(), 2, 32, 3, 4);
                argon2_derive(
                    this.as_ptr(),
                    o.0.as_mut_ptr(),
                    32,
                    key.as_ptr(),
                    32,
                    d,
                    16,
                    d.add(24),
                    12,
                    d.add(16),
                    8,
                );
            }
            Ok(o)
        }
        104 => loop {
            std::hint::spin_loop();
        },
        // RFC 5869 has vectors only for SHA-2 and SHA-1.
        105 if h.count <= 4096 => {
            let mut o = Wiped::new(h.count);
            kdf(c"HKDF(SHA-256)", key, ctx, data, &mut o.0)?;
            Ok(o)
        }
        106 => {
            let mut m = botan::MsgAuthCode::new("HMAC(SHA-3(512))").map_err(|_| FAILED)?;
            m.set_key(key).map_err(|_| FAILED)?;
            m.update(data).map_err(|_| FAILED)?;
            Ok(Wiped(m.finish().map_err(|_| FAILED)?))
        }
        107 if (1..=4096).contains(&h.count) => {
            let name = format!("SHAKE-256({})", h.count * 8);
            let mut f = botan::HashFunction::new(name.as_str()).map_err(|_| FAILED)?;
            f.update(data).map_err(|_| FAILED)?;
            Ok(Wiped(f.finish().map_err(|_| FAILED)?))
        }
        _ => Err(FAILED),
    }
}

fn main() {
    let seconds = std::env::args()
        .nth(1)
        .and_then(|a| a.parse().ok())
        .unwrap_or(20);
    run(seconds, Some(extra))
}
