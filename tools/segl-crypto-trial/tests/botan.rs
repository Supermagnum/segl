//! Trial of Botan 3.14.1 through the `botan` crate.
use botan::{KeyDecapsulation, KeyEncapsulation, Privkey, Pubkey, RandomNumberGenerator};
use segl_crypto_trial::*;
use std::time::Instant;

const XMSS: &str = include_str!("vectors/xmss-shake256-16-256.txt");
const FRODO: &str = include_str!("vectors/frodokem-1344-shake.txt");

fn xmss_public(raw: &[u8]) -> Pubkey {
    Pubkey::load_der(&spki(XMSS_OID, &der(0x04, raw))).unwrap()
}

fn xmss_ok(key: &Pubkey, msg: &[u8], sig: &[u8]) -> bool {
    key.verify(msg, sig, "").unwrap_or(false)
}

/// The reference code stores index, SK_SEED, SK_PRF, root, PUB_SEED.
/// Botan stores OID, root, PUB_SEED, index, SK_PRF, SK_SEED and the derivation method.
fn xmss_private(index: u32) -> Privkey {
    let sk = field(XMSS, "sk");
    let pk = field(XMSS, "pk");
    let raw = [
        &pk[..],
        &index.to_be_bytes(),
        &sk[36..68],
        &sk[4..36],
        &[2u8],
    ]
    .concat();
    Privkey::load_der(&pkcs8(XMSS_OID, &der(0x04, &raw))).unwrap()
}

#[test]
fn linked_version() {
    let v = botan::Version::current().unwrap();
    assert_eq!((v.major, v.minor, v.patch), (3, 14, 1));
}

#[test]
fn xmss_verifies_reference_signature() {
    let (pk, msg, sig) = (field(XMSS, "pk"), field(XMSS, "msg"), field(XMSS, "sig"));
    assert_eq!((pk.len(), sig.len()), (68, 2692));
    assert_eq!(&pk[..4], &[0, 0, 0, 0x11]);
    let key = xmss_public(&pk);
    assert_eq!(key.raw_bytes().unwrap(), pk);
    assert!(xmss_ok(&key, &msg, &sig));
    assert!(!xmss_ok(&key, b"other", &sig));
    let mut bad = sig.clone();
    bad[100] ^= 1;
    assert!(!xmss_ok(&key, &msg, &bad));
    assert!(!xmss_ok(&key, &msg, &[&sig[..], &[0]].concat()));
}

/// Botan keeps one index per key in a process, so these steps run in order.
#[test]
fn xmss_signs_like_reference_and_stops_at_the_end() {
    let mut rng = RandomNumberGenerator::new_system().unwrap();
    let key = xmss_private(32768);
    assert!(key.is_stateful().unwrap());
    assert_eq!(key.remaining_operations().unwrap(), Some(32768));
    let t = Instant::now();
    let sig = key.sign(&field(XMSS, "msg"), "", &mut rng).unwrap();
    println!("XMSS signing took {:?}", t.elapsed());
    assert_eq!(sig, field(XMSS, "sig"));
    assert_eq!(key.remaining_operations().unwrap(), Some(32767));

    let last = xmss_private(65535);
    assert_eq!(last.remaining_operations().unwrap(), Some(1));
    let sig = last.sign(b"last", "", &mut rng).unwrap();
    assert!(xmss_ok(&xmss_public(&field(XMSS, "pk")), b"last", &sig));
    assert_eq!(last.remaining_operations().unwrap(), Some(0));
    assert!(last.sign(b"more", "", &mut rng).is_err());
}

#[test]
fn xmss_key_generation() {
    let mut rng = RandomNumberGenerator::new_system().unwrap();
    let t = Instant::now();
    let key = Privkey::create("XMSS", "XMSS-SHAKE256_16_256", &mut rng).unwrap();
    println!("XMSS key generation took {:?}", t.elapsed());
    assert_eq!(key.remaining_operations().unwrap(), Some(65536));
    assert_eq!(
        &key.pubkey().unwrap().raw_bytes().unwrap()[..4],
        &[0, 0, 0, 0x11]
    );
}

#[test]
fn frodokem_known_answer() {
    let (pk, sk, ct, ss) = (
        field(FRODO, "pk"),
        field(FRODO, "sk"),
        field(FRODO, "ct"),
        field(FRODO, "ss"),
    );
    assert_eq!((pk.len(), ct.len(), sk.len()), (21520, 21696, 43088));
    let private = Privkey::load_der(&pkcs8(FRODO_OID, &sk)).unwrap();
    assert_eq!(private.raw_bytes().unwrap(), sk);
    let dec = KeyDecapsulation::new(&private, "Raw").unwrap();
    assert_eq!(dec.decrypt_shared_key(&ct, &[], 32).unwrap(), ss);
    let mut bad = ct.clone();
    bad[0] ^= 1;
    assert_ne!(dec.decrypt_shared_key(&bad, &[], 32).unwrap(), ss);

    let public = Pubkey::load_der(&spki(FRODO_OID, &pk)).unwrap();
    assert_eq!(public.raw_bytes().unwrap(), pk);
    let mut rng = RandomNumberGenerator::new_system().unwrap();
    let (shared, enc) = KeyEncapsulation::new(&public, "Raw")
        .unwrap()
        .create_shared_key(&mut rng, &[], 32)
        .unwrap();
    assert_eq!(dec.decrypt_shared_key(&enc, &[], 32).unwrap(), shared);

    let fresh = Privkey::create("FrodoKEM", "FrodoKEM-1344-SHAKE", &mut rng).unwrap();
    assert_eq!(fresh.pubkey().unwrap().raw_bytes().unwrap().len(), 21520);
}

/// Only checks that the building blocks of CatKDF exist. The encoding is open (`K19`).
#[test]
fn catkdf_building_blocks() {
    assert!(botan::kdf("CatKDF", 64, b"secret", b"salt", b"label").is_err());
    assert_eq!(
        botan::kdf("HKDF(SHA-3(512))", 64, b"secret", b"salt", b"label")
            .unwrap()
            .len(),
        64
    );
    let mut mac = botan::MsgAuthCode::new("HMAC(SHA-3(512))").unwrap();
    mac.set_key(&[1; 64]).unwrap();
    mac.update(b"challenge").unwrap();
    assert_eq!(mac.finish().unwrap().len(), 64);
    let mut rng = RandomNumberGenerator::new_system().unwrap();
    let a = Privkey::create("ECDH", "brainpool512r1", &mut rng).unwrap();
    let b = Privkey::create("ECDH", "brainpool512r1", &mut rng).unwrap();
    let ab = a
        .agree(&b.key_agreement_key().unwrap(), 64, &[], "Raw")
        .unwrap();
    let ba = b
        .agree(&a.key_agreement_key().unwrap(), 64, &[], "Raw")
        .unwrap();
    assert_eq!(ab, ba);
}
