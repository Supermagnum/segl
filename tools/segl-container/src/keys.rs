use crate::armor::fingerprint_ok;
use crate::error::{Error, Result};
use crate::registry::BuildKind;

#[derive(Clone, Debug)]
pub struct TestKey {
    pub id: String,
    pub fingerprint: String,
    pub public: String,
    pub secret: String,
}

pub fn embedded_test_keys() -> Result<Vec<TestKey>> {
    #[cfg(feature = "test-signing")]
    {
        parse_test_keys(include_str!("../../../tests/keys/test-keys.toml"))
    }
    #[cfg(not(feature = "test-signing"))]
    {
        Ok(Vec::new())
    }
}

pub fn parse_test_keys(text: &str) -> Result<Vec<TestKey>> {
    let mut keys = Vec::new();
    let mut current = TestKey {
        id: String::new(),
        fingerprint: String::new(),
        public: String::new(),
        secret: String::new(),
    };
    let mut in_entry = false;
    for raw in text.lines() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if line == "[[key]]" {
            if in_entry {
                finish_key(&current)?;
                keys.push(current.clone());
            }
            current = TestKey {
                id: String::new(),
                fingerprint: String::new(),
                public: String::new(),
                secret: String::new(),
            };
            in_entry = true;
            continue;
        }
        if let Some(rest) = line.strip_prefix("id = ") {
            current.id = unquote(rest)?;
        } else if let Some(rest) = line.strip_prefix("fingerprint = ") {
            current.fingerprint = unquote(rest)?;
        } else if let Some(rest) = line.strip_prefix("public = ") {
            current.public = unquote(rest)?;
        } else if let Some(rest) = line.strip_prefix("secret = ") {
            current.secret = unquote(rest)?;
        }
    }
    if in_entry {
        finish_key(&current)?;
        keys.push(current);
    }
    Ok(keys)
}

fn finish_key(key: &TestKey) -> Result<()> {
    if key.id.is_empty() || !fingerprint_ok(&key.fingerprint) || key.public.is_empty() || key.secret.is_empty()
    {
        return Err(Error::Internal("bad test key entry".to_string()));
    }
    Ok(())
}

fn unquote(value: &str) -> Result<String> {
    let value = value.trim();
    if value.len() >= 2 && value.starts_with('"') && value.ends_with('"') {
        Ok(value[1..value.len() - 1].to_string())
    } else {
        Err(Error::Internal("test key value is not quoted".to_string()))
    }
}

pub fn is_listed_test_key(kind: BuildKind, fingerprint: &str, keys: &[TestKey]) -> bool {
    kind == BuildKind::Test && keys.iter().any(|k| k.fingerprint == fingerprint)
}

pub fn listed_public_bytes(keys: &[TestKey], fingerprint: &str) -> Result<Vec<u8>> {
    let key = keys
        .iter()
        .find(|k| k.fingerprint == fingerprint)
        .ok_or(Error::Sig)?;
    let path = format!(
        "{}/../../../tests/keys/{}",
        env!("CARGO_MANIFEST_DIR"),
        key.public
    );
    std::fs::read(path).map_err(|_| Error::Sig)
}
