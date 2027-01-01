use pgp::composed::{ArmorOptions, KeyType, SecretKeyParamsBuilder, SignedPublicKey};
use pgp::types::KeyVersion;
use std::fs;
use std::path::Path;

use crate::armor::hex_upper;
use crate::cli::keys_dir;
use crate::error::{Error, Result};

const USER_ID: &str = "SEGL TEST KEY - DO NOT TRUST";

pub fn create_keys() -> Result<String> {
    let dir = keys_dir();
    fs::create_dir_all(&dir)?;
    create_one(&dir, "test-a", KeyVersion::V4, KeyType::Ed25519Legacy)?;
    create_one(&dir, "test-b", KeyVersion::V6, KeyType::Ed25519)?;
    write_list(&dir)?;
    Ok("test keys ready\n".into())
}

fn create_one(dir: &Path, id: &str, version: KeyVersion, key_type: KeyType) -> Result<()> {
    let public = dir.join(format!("{id}.pub.asc"));
    let secret = dir.join(format!("{id}.sec.asc"));
    if public.exists() || secret.exists() {
        return Ok(());
    }
    let mut rng = rand::rng();
    let params = SecretKeyParamsBuilder::default()
        .version(version)
        .key_type(key_type)
        .can_sign(true)
        .can_certify(true)
        .primary_user_id(USER_ID.to_string())
        .build()
        .map_err(|e| Error::Internal(e.to_string()))?;
    let secret_key = params
        .generate(&mut rng)
        .map_err(|e| Error::Internal(e.to_string()))?;
    let public_key = SignedPublicKey::from(secret_key.clone());
    let sec = secret_key
        .to_armored_string(ArmorOptions::default())
        .map_err(|e| Error::Internal(e.to_string()))?;
    let publ = public_key
        .to_armored_string(ArmorOptions::default())
        .map_err(|e| Error::Internal(e.to_string()))?;
    fs::write(&secret, sec)?;
    fs::write(&public, publ)?;
    let _ = hex_upper(pgp::types::KeyDetails::fingerprint(&public_key).as_bytes());
    Ok(())
}

fn write_list(dir: &Path) -> Result<()> {
    let mut text = String::from("# Published Segl test keys. Never trust these keys.\n");
    for id in ["test-a", "test-b"] {
        let public = fs::read(dir.join(format!("{id}.pub.asc")))?;
        let key = crate::openpgp::load_public_key(&public)?;
        let fp = crate::openpgp::public_fingerprint(&key);
        text.push_str(&format!(
            "\n[[key]]\nid = \"{id}\"\nfingerprint = \"{fp}\"\npublic = \"{id}.pub.asc\"\nsecret = \"{id}.sec.asc\"\n"
        ));
    }
    let list = dir.join("test-keys.toml");
    if list.exists() {
        let existing = fs::read_to_string(&list)?;
        if existing.contains("fingerprint") {
            return Ok(());
        }
    }
    fs::write(list, text)?;
    Ok(())
}
