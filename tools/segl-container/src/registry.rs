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
    sets: Vec<(String, String)>,
}

impl Registry {
    pub fn embedded() -> Result<Self> {
        Self::parse(include_str!("../../../crypto/registry.toml"))
    }

    pub fn parse(text: &str) -> Result<Self> {
        let mut entries = Vec::new();
        let mut current_id: Option<String> = None;
        let mut test_only: Vec<String> = Vec::new();
        let mut sets = Vec::new();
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
                let id = current_id
                    .clone()
                    .ok_or_else(|| Error::Internal("registry cipher_set without id".to_string()))?;
                sets.push((id.clone(), unquote(rest)?));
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
                let id = current_id
                    .clone()
                    .ok_or_else(|| Error::Internal("registry status without id".to_string()))?;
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
        Ok(Self { entries, sets })
    }

    pub fn cipher_set(&self, id: &str) -> Option<&str> {
        self.sets
            .iter()
            .find(|(name, _)| name == id)
            .map(|(_, s)| s.as_str())
    }

    pub fn status(&self, id: &str) -> Option<&AlgStatus> {
        self.entries
            .iter()
            .find(|(name, _)| name == id)
            .map(|(_, s)| s)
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
