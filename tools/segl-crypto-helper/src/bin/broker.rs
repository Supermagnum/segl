//! `segl-crypto-broker` (section 14.12).

#[path = "../crypto.rs"]
mod crypto;

fn main() {
    crypto::run(20, None)
}
