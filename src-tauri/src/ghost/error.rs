use std::fmt;

/// Errors surfaced by the GhostCluely OS-level stealth stack.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GhostError {
    /// Caller supplied bytes or arguments were malformed.
    InvalidInput(String),
    /// PE image parsing, mapping or relocation failure.
    Pe(String),
    /// Feature is not available on the current operating system.
    Unsupported(String),
    /// Win32/NT call failed.
    Os(String),
    /// Payload vault operation failed.
    Vault(String),
    /// Polymorphic engine failure.
    Poly(String),
    /// Filesystem or process control failure.
    Io(String),
}

impl GhostError {
    pub fn invalid(msg: impl Into<String>) -> Self {
        Self::InvalidInput(msg.into())
    }

    pub fn unsupported(msg: impl Into<String>) -> Self {
        Self::Unsupported(msg.into())
    }

    pub fn os(msg: impl Into<String>) -> Self {
        Self::Os(msg.into())
    }
}

impl fmt::Display for GhostError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidInput(m) => write!(f, "invalid input: {m}"),
            Self::Pe(m) => write!(f, "PE error: {m}"),
            Self::Unsupported(m) => write!(f, "unsupported: {m}"),
            Self::Os(m) => write!(f, "OS error: {m}"),
            Self::Vault(m) => write!(f, "vault error: {m}"),
            Self::Poly(m) => write!(f, "polymorphic engine error: {m}"),
            Self::Io(m) => write!(f, "I/O error: {m}"),
        }
    }
}

impl std::error::Error for GhostError {}

impl From<std::io::Error> for GhostError {
    fn from(value: std::io::Error) -> Self {
        Self::Io(value.to_string())
    }
}
