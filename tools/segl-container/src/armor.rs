pub fn hex_upper(bytes: &[u8]) -> String {
    crate::format::upper(bytes)
}

/// Text form of a key identifier (`K26`, `L12`).
pub fn key_id_ok(text: &str) -> bool {
    text.len() == 128 && text.bytes().all(|b| matches!(b, b'0'..=b'9' | b'A'..=b'F'))
}
