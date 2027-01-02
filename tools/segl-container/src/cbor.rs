use crate::error::{Error, Result};

pub fn encode_uint(out: &mut Vec<u8>, value: u64) {
    if value < 24 {
        out.push(value as u8);
    } else if value <= u8::MAX as u64 {
        out.push(24);
        out.push(value as u8);
    } else if value <= u16::MAX as u64 {
        out.push(25);
        out.extend_from_slice(&(value as u16).to_be_bytes());
    } else if value <= u32::MAX as u64 {
        out.push(26);
        out.extend_from_slice(&(value as u32).to_be_bytes());
    } else {
        out.push(27);
        out.extend_from_slice(&value.to_be_bytes());
    }
}

pub fn encode_bytes(out: &mut Vec<u8>, bytes: &[u8]) {
    let len = bytes.len() as u64;
    if len < 24 {
        out.push(0x40 + len as u8);
    } else if len <= u8::MAX as u64 {
        out.push(0x58);
        out.push(len as u8);
    } else if len <= u16::MAX as u64 {
        out.push(0x59);
        out.extend_from_slice(&(len as u16).to_be_bytes());
    } else if len <= u32::MAX as u64 {
        out.push(0x5a);
        out.extend_from_slice(&(len as u32).to_be_bytes());
    } else {
        out.push(0x5b);
        out.extend_from_slice(&len.to_be_bytes());
    }
    out.extend_from_slice(bytes);
}

pub fn encode_text(out: &mut Vec<u8>, text: &str) {
    let bytes = text.as_bytes();
    let len = bytes.len() as u64;
    if len < 24 {
        out.push(0x60 + len as u8);
    } else if len <= u8::MAX as u64 {
        out.push(0x78);
        out.push(len as u8);
    } else if len <= u16::MAX as u64 {
        out.push(0x79);
        out.extend_from_slice(&(len as u16).to_be_bytes());
    } else if len <= u32::MAX as u64 {
        out.push(0x7a);
        out.extend_from_slice(&(len as u32).to_be_bytes());
    } else {
        out.push(0x7b);
        out.extend_from_slice(&len.to_be_bytes());
    }
    out.extend_from_slice(bytes);
}

pub fn encode_array_header(out: &mut Vec<u8>, len: u64) {
    if len < 24 {
        out.push(0x80 + len as u8);
    } else if len <= u8::MAX as u64 {
        out.push(0x98);
        out.push(len as u8);
    } else if len <= u16::MAX as u64 {
        out.push(0x99);
        out.extend_from_slice(&(len as u16).to_be_bytes());
    } else {
        out.push(0x9a);
        out.extend_from_slice(&(len as u32).to_be_bytes());
    }
}

pub fn encode_map_header(out: &mut Vec<u8>, len: u64) {
    if len < 24 {
        out.push(0xa0 + len as u8);
    } else if len <= u8::MAX as u64 {
        out.push(0xb8);
        out.push(len as u8);
    } else if len <= u16::MAX as u64 {
        out.push(0xb9);
        out.extend_from_slice(&(len as u16).to_be_bytes());
    } else {
        out.push(0xba);
        out.extend_from_slice(&(len as u32).to_be_bytes());
    }
}

pub struct Decoder<'a> {
    data: &'a [u8],
    pos: usize,
    depth: u32,
}

impl<'a> Decoder<'a> {
    pub fn new(data: &'a [u8]) -> Self {
        Self { data, pos: 0, depth: 0 }
    }

    pub fn remaining(&self) -> usize {
        self.data.len().saturating_sub(self.pos)
    }

    pub fn finished(&self) -> bool {
        self.pos == self.data.len()
    }

    fn take(&mut self, n: usize) -> Result<&'a [u8]> {
        if n > self.remaining() {
            return Err(Error::Manifest);
        }
        let start = self.pos;
        self.pos += n;
        Ok(&self.data[start..self.pos])
    }

    fn peek(&self) -> Result<u8> {
        self.data.get(self.pos).copied().ok_or(Error::Manifest)
    }

    fn read_len(&mut self, additional: u8) -> Result<u64> {
        match additional {
            n if n < 24 => Ok(u64::from(n)),
            24 => {
                let b = self.take(1)?[0];
                if b < 24 {
                    return Err(Error::Manifest);
                }
                Ok(u64::from(b))
            }
            25 => {
                let b = self.take(2)?;
                let v = u16::from_be_bytes([b[0], b[1]]);
                if v <= u8::MAX as u16 {
                    return Err(Error::Manifest);
                }
                Ok(u64::from(v))
            }
            26 => {
                let b = self.take(4)?;
                let v = u32::from_be_bytes([b[0], b[1], b[2], b[3]]);
                if v <= u16::MAX as u32 {
                    return Err(Error::Manifest);
                }
                Ok(u64::from(v))
            }
            27 => {
                let b = self.take(8)?;
                let v = u64::from_be_bytes(b.try_into().map_err(|_| Error::Manifest)?);
                if v <= u32::MAX as u64 {
                    return Err(Error::Manifest);
                }
                Ok(v)
            }
            _ => Err(Error::Manifest),
        }
    }

    pub fn uint(&mut self) -> Result<u64> {
        let ib = self.take(1)?[0];
        if ib >> 5 != 0 {
            return Err(Error::Manifest);
        }
        self.read_len(ib & 0x1f)
    }

    pub fn bytes(&mut self) -> Result<&'a [u8]> {
        let ib = self.take(1)?[0];
        if ib >> 5 != 2 {
            return Err(Error::Manifest);
        }
        let len = self.read_len(ib & 0x1f)? as usize;
        if len > self.remaining() {
            return Err(Error::Manifest);
        }
        self.take(len)
    }

    pub fn text(&mut self) -> Result<&'a str> {
        let ib = self.take(1)?[0];
        if ib >> 5 != 3 {
            return Err(Error::Manifest);
        }
        let len = self.read_len(ib & 0x1f)? as usize;
        if len > self.remaining() {
            return Err(Error::Manifest);
        }
        let bytes = self.take(len)?;
        std::str::from_utf8(bytes).map_err(|_| Error::Manifest)
    }

    pub fn array_len(&mut self) -> Result<u64> {
        let ib = self.take(1)?[0];
        if ib >> 5 != 4 {
            return Err(Error::Manifest);
        }
        self.read_len(ib & 0x1f)
    }

    pub fn map_start(&mut self) -> Result<Vec<(String, usize)>> {
        let ib = self.take(1)?[0];
        if ib >> 5 != 5 {
            return Err(Error::Manifest);
        }
        let len = self.read_len(ib & 0x1f)? as usize;
        if len > self.remaining() {
            return Err(Error::Manifest);
        }
        let mut keys = Vec::new();
        let mut prev: Option<Vec<u8>> = None;
        for _ in 0..len {
            let key_start = self.pos;
            let key = self.text()?.to_string();
            let encoded = self.data[key_start..self.pos].to_vec();
            if let Some(prev_key) = &prev {
                if encoded.as_slice() <= prev_key.as_slice() {
                    return Err(Error::Manifest);
                }
            }
            if keys.iter().any(|(k, _)| k == &key) {
                return Err(Error::Manifest);
            }
            prev = Some(encoded);
            keys.push((key, self.pos));
            self.skip_value()?;
        }
        Ok(keys)
    }

    pub fn skip_value(&mut self) -> Result<()> {
        // Bounds the stack for nested values.
        if self.depth >= 32 {
            return Err(Error::Manifest);
        }
        self.depth += 1;
        let r = self.skip_inner();
        self.depth -= 1;
        r
    }

    fn skip_inner(&mut self) -> Result<()> {
        let ib = self.peek()?;
        match ib >> 5 {
            0 | 1 => {
                self.uint_or_nint()?;
            }
            2 => {
                self.bytes()?;
            }
            3 => {
                self.text()?;
            }
            4 => {
                let len = self.array_len()?;
                if len as usize > self.remaining() {
                    return Err(Error::Manifest);
                }
                for _ in 0..len {
                    self.skip_value()?;
                }
            }
            5 => {
                let _ = self.map_start()?;
            }
            _ => return Err(Error::Manifest),
        }
        Ok(())
    }

    fn uint_or_nint(&mut self) -> Result<u64> {
        let ib = self.take(1)?[0];
        match ib >> 5 {
            0 | 1 => self.read_len(ib & 0x1f),
            _ => Err(Error::Manifest),
        }
    }

    pub fn seek(&mut self, pos: usize) -> Result<()> {
        if pos > self.data.len() {
            return Err(Error::Manifest);
        }
        self.pos = pos;
        Ok(())
    }
}

pub fn map_get<'a>(keys: &'a [(String, usize)], name: &str) -> Option<usize> {
    keys.iter().find(|(k, _)| k == name).map(|(_, pos)| *pos)
}

pub fn require_keys(keys: &[(String, usize)], required: &[&str], optional: &[&str]) -> Result<()> {
    for name in required {
        if map_get(keys, name).is_none() {
            return Err(Error::Manifest);
        }
    }
    for (name, _) in keys {
        if !required.contains(&name.as_str()) && !optional.contains(&name.as_str()) {
            return Err(Error::Manifest);
        }
    }
    Ok(())
}
