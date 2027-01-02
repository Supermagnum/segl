use std::fmt;

pub type Result<T> = std::result::Result<T, Error>;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Error {
    Usage(String),
    Header,
    /// A container of the withdrawn format 1 (`B5`).
    OldFormat,
    Sig,
    Manifest,
    Purpose,
    Policy,
    Hash,
    Target,
    Source {
        detail: String,
    },
    Internal(String),
}

impl Error {
    pub fn code(&self) -> Option<&'static str> {
        match self {
            Self::Header | Self::OldFormat => Some("L-HEADER"),
            Self::Sig => Some("L-SIG"),
            Self::Manifest => Some("L-MANIFEST"),
            Self::Purpose => Some("L-PURPOSE"),
            Self::Policy => Some("L-POLICY"),
            Self::Hash => Some("L-HASH"),
            Self::Target => Some("L-TARGET"),
            Self::Source { .. } => Some("L-SOURCE"),
            Self::Usage(_) | Self::Internal(_) => None,
        }
    }

    pub fn exit_code(&self) -> i32 {
        match self {
            Self::Usage(_) => 2,
            Self::Internal(_) => 5,
            _ => 3,
        }
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Usage(msg) => write!(f, "{msg}"),
            Self::Internal(msg) => write!(f, "internal error: {msg}"),
            Self::Source { detail } => {
                if detail.is_empty() {
                    write!(f, "L-SOURCE")
                } else {
                    write!(f, "L-SOURCE\n{detail}")
                }
            }
            Self::OldFormat => write!(f, "L-HEADER\ncontainer format 1 is no longer supported; build and sign the container again in format 2"),
            other => write!(f, "{}", other.code().unwrap_or("error")),
        }
    }
}

impl std::error::Error for Error {}

impl From<std::io::Error> for Error {
    fn from(err: std::io::Error) -> Self {
        Self::Internal(err.to_string())
    }
}
