use pgp::composed::{Deserializable, DetachedSignature, SignedPublicKey, SignedSecretKey};
use pgp::crypto::hash::HashAlgorithm;
use pgp::crypto::public_key::PublicKeyAlgorithm;
use pgp::packet::{Packet, PacketParser};
use pgp::ser::Serialize;
use pgp::types::{KeyDetails, KeyVersion, Password};

use crate::armor::hex_upper;
use crate::error::{Error, Result};

#[derive(Clone, Debug)]
pub struct SignatureInfo {
    pub hash_name: String,
    pub pub_alg: u8,
    pub key_version: Option<u8>,
}

pub fn parse_signature_packet(bytes: &[u8]) -> Result<DetachedSignature> {
    let mut parser = PacketParser::new(bytes);
    let packet = parser.next().ok_or(Error::Sig)?.map_err(|_| Error::Sig)?;
    if parser.next().is_some() {
        return Err(Error::Sig);
    }
    match packet {
        Packet::Signature(sig) => Ok(DetachedSignature::new(sig)),
        _ => Err(Error::Sig),
    }
}

pub fn signature_info(sig: &DetachedSignature) -> Result<SignatureInfo> {
    let hash_name = match sig.signature.hash_alg() {
        Some(HashAlgorithm::Sha256) => "SHA-256",
        Some(HashAlgorithm::Sha512) => "SHA-512",
        Some(HashAlgorithm::Sha384) => "SHA-384",
        Some(HashAlgorithm::Sha3_256) => "SHA3-256",
        Some(HashAlgorithm::Sha3_512) => "SHA3-512",
        Some(HashAlgorithm::Sha1) => "SHA-1",
        _ => return Err(Error::Sig),
    };
    let pub_alg = match sig.signature.config().ok_or(Error::Sig)?.pub_alg {
        PublicKeyAlgorithm::Ed25519 => 27,
        PublicKeyAlgorithm::EdDSALegacy => 22,
        _ => return Err(Error::Sig),
    };
    Ok(SignatureInfo {
        hash_name: hash_name.to_string(),
        pub_alg,
        key_version: None,
    })
}

pub fn load_public_key(bytes: &[u8]) -> Result<SignedPublicKey> {
    if bytes.starts_with(b"-----BEGIN") {
        let (key, _) = SignedPublicKey::from_armor_single(std::io::Cursor::new(bytes))
            .map_err(|_| Error::Policy)?;
        Ok(key)
    } else {
        SignedPublicKey::from_bytes(std::io::Cursor::new(bytes)).map_err(|_| Error::Policy)
    }
}

pub fn load_secret_key(bytes: &[u8]) -> Result<SignedSecretKey> {
    if bytes.starts_with(b"-----BEGIN") {
        let (key, _) = SignedSecretKey::from_armor_single(std::io::Cursor::new(bytes))
            .map_err(|_| Error::Sig)?;
        Ok(key)
    } else {
        SignedSecretKey::from_bytes(std::io::Cursor::new(bytes)).map_err(|_| Error::Sig)
    }
}

pub fn public_fingerprint(key: &SignedPublicKey) -> String {
    hex_upper(key.fingerprint().as_bytes())
}

pub fn key_version(key: &SignedPublicKey) -> u8 {
    match key.version() {
        KeyVersion::V4 => 4,
        KeyVersion::V6 => 6,
        _ => 0,
    }
}

pub fn algorithm_allowed(info: &SignatureInfo, key: &SignedPublicKey) -> bool {
    match info.pub_alg {
        27 => true,
        22 => key_version(key) == 4,
        _ => false,
    }
}

pub fn verify_detached(sig: &DetachedSignature, key: &SignedPublicKey, data: &[u8]) -> Result<()> {
    sig.verify(key, data).map_err(|_| Error::Sig)
}

pub fn sign_detached(secret: &SignedSecretKey, data: &[u8]) -> Result<Vec<u8>> {
    sign_detached_with_hash(secret, data, HashAlgorithm::Sha256)
}

pub fn sign_detached_with_hash(
    secret: &SignedSecretKey,
    data: &[u8],
    hash: HashAlgorithm,
) -> Result<Vec<u8>> {
    let mut rng = rand::rng();
    let signed = DetachedSignature::sign_binary_data(
        &mut rng,
        &secret.primary_key,
        &Password::empty(),
        hash,
        data,
    )
    .map_err(|_| Error::Sig)?;
    let mut out = Vec::new();
    signed.to_writer(&mut out).map_err(|_| Error::Sig)?;
    Ok(out)
}

pub fn verify_policy_sig(sig_bytes: &[u8], key: &SignedPublicKey, policy: &[u8]) -> Result<()> {
    let sig = if sig_bytes.starts_with(b"-----BEGIN") {
        let (parsed, _) = DetachedSignature::from_armor_single(std::io::Cursor::new(sig_bytes))
            .map_err(|_| Error::Policy)?;
        parsed
    } else {
        parse_signature_packet(sig_bytes).map_err(|_| Error::Policy)?
    };
    sig.verify(key, policy).map_err(|_| Error::Policy)
}
