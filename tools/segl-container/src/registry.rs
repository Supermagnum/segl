use crate::error::{Error, Result};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BuildKind {
    Release,
    Test,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AlgStatus {
    Proposed,
    Active,
    Suspended,
    Removed,
}

#[derive(Clone, Debug)]
pub struct Registry {
    entries: Vec<(String, AlgStatus)>,
}

impl Registry {
    pub fn embedded() -> Result<Self> {
        Self::parse(include_str!("../../../crypto/registry.toml"))
    }

    pub fn parse(text: &str) -> Result<Self> {
        let mut entries = Vec::new();
        let mut current_id: Option<String> = None;
        let mut test_only: Vec<String> = Vec::new();
        for raw in text.lines() {
            let line = raw.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            if line == "[[algorithm]]" {
                current_id = None;
                continue;
            }
            if let Some(rest) = line.strip_prefix("id = ") {
                current_id = Some(unquote(rest)?);
                continue;
            }
            if let Some(rest) = line.strip_prefix("cipher_set = ") {
                let id = current_id.clone().ok_or_else(|| {
                    Error::Internal("registry cipher_set without id".to_string())
                })?;
                match unquote(rest)?.as_str() {
                    "member" | "openpgp-only" | "outside" => {}
                    "only for existing tests" => test_only.push(id),
                    _ => {
                        return Err(Error::Internal("unknown registry cipher_set".to_string()));
                    }
                }
                continue;
            }
            if let Some(rest) = line.strip_prefix("status = ") {
                let id = current_id.clone().ok_or_else(|| {
                    Error::Internal("registry status without id".to_string())
                })?;
                let status = match unquote(rest)?.as_str() {
                    "proposed" => AlgStatus::Proposed,
                    "active" => AlgStatus::Active,
                    "suspended" => AlgStatus::Suspended,
                    "removed" => AlgStatus::Removed,
                    _ => {
                        return Err(Error::Internal("unknown registry status".to_string()));
                    }
                };
                entries.push((id, status));
            }
        }
        if entries.is_empty() {
            return Err(Error::Internal("empty registry".to_string()));
        }
        // K24: an entry kept only for existing tests can never become active.
        if entries
            .iter()
            .any(|(id, status)| *status == AlgStatus::Active && test_only.contains(id))
        {
            return Err(Error::Internal(
                "registry entry only for existing tests cannot be active".to_string(),
            ));
        }
        Ok(Self { entries })
    }

    pub fn status(&self, id: &str) -> Option<&AlgStatus> {
        self.entries.iter().find(|(name, _)| name == id).map(|(_, s)| s)
    }

    #[cfg(test)]
    pub fn with_active(ids: &[&str]) -> Self {
        Self {
            entries: ids
                .iter()
                .map(|id| ((*id).to_string(), AlgStatus::Active))
                .collect(),
        }
    }

    #[cfg(test)]
    pub fn with_status(id: &str, status: AlgStatus) -> Self {
        Self {
            entries: vec![(id.to_string(), status)],
        }
    }
}

fn unquote(value: &str) -> Result<String> {
    let value = value.trim();
    if value.len() >= 2 && value.starts_with('"') && value.ends_with('"') {
        Ok(value[1..value.len() - 1].to_string())
    } else {
        Err(Error::Internal("registry value is not quoted".to_string()))
    }
}

pub fn hash_id(name: &str) -> Option<&'static str> {
    match name {
        "sha256" | "SHA-256" => Some("SHA-256"),
        "sha512" | "SHA-512" => Some("SHA-512"),
        "sha384" | "SHA-384" => Some("SHA-384"),
        "sha3-256" | "SHA3-256" => Some("SHA3-256"),
        "sha3-512" | "SHA3-512" => Some("SHA3-512"),
        _ => None,
    }
}
