use crate::error::Result;
pub use crate::format::TestKey;
use crate::registry::BuildKind;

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
    crate::format::parse_test_keys(text)
        .ok_or_else(|| crate::Error::Internal("bad test key list".into()))
}

pub fn is_listed_test_key(kind: BuildKind, key_id: &str, keys: &[TestKey]) -> bool {
    kind == BuildKind::Test && keys.iter().any(|k| k.key_id == key_id)
}
