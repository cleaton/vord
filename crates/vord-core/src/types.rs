use serde::{Deserialize, Serialize};
use std::fmt;
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

/// Explicit monotonic or wall-clock millisecond timestamp passed into pure core functions.
#[derive(
    Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
pub struct TimestampMs(pub u64);

/// Supported cryptographic digest types for API key verification.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DigestKind {
    Sha256,
    HmacSha256,
}

/// Errors returned while parsing a hexadecimal [`KeyDigest`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DigestError {
    InvalidLength,
    InvalidHexOrUppercase,
}

impl fmt::Display for DigestError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidLength => f.write_str("digest must be exactly 64 hex characters"),
            Self::InvalidHexOrUppercase => {
                f.write_str("digest must contain only lowercase hexadecimal characters [0-9a-f]")
            }
        }
    }
}

impl std::error::Error for DigestError {}

/// 32-byte key digest with constant-time equality and redacted debug formatting.
#[derive(Clone, Copy)]
pub struct KeyDigest([u8; 32]);

impl KeyDigest {
    /// Constructs a [`KeyDigest`] from raw 32-byte digest bytes.
    #[must_use]
    pub const fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    /// Returns the raw digest bytes.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    /// Parses a strictly 64-character lowercase hexadecimal digest string.
    pub fn from_hex(raw: &str) -> Result<Self, DigestError> {
        if raw.len() != 64 {
            return Err(DigestError::InvalidLength);
        }
        if !raw.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
            return Err(DigestError::InvalidHexOrUppercase);
        }
        let mut out = [0u8; 32];
        hex::decode_to_slice(raw, &mut out).map_err(|_| DigestError::InvalidHexOrUppercase)?;
        Ok(Self(out))
    }

    /// Constant-time equality comparison returning `subtle::Choice`.
    #[must_use]
    pub fn ct_eq_choice(&self, other: &Self) -> subtle::Choice {
        let a = &self.0;
        let b = &other.0;
        let a0 = u64::from_le_bytes([a[0], a[1], a[2], a[3], a[4], a[5], a[6], a[7]]);
        let b0 = u64::from_le_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]]);
        let a1 = u64::from_le_bytes([a[8], a[9], a[10], a[11], a[12], a[13], a[14], a[15]]);
        let b1 = u64::from_le_bytes([b[8], b[9], b[10], b[11], b[12], b[13], b[14], b[15]]);
        let a2 = u64::from_le_bytes([a[16], a[17], a[18], a[19], a[20], a[21], a[22], a[23]]);
        let b2 = u64::from_le_bytes([b[16], b[17], b[18], b[19], b[20], b[21], b[22], b[23]]);
        let a3 = u64::from_le_bytes([a[24], a[25], a[26], a[27], a[28], a[29], a[30], a[31]]);
        let b3 = u64::from_le_bytes([b[24], b[25], b[26], b[27], b[28], b[29], b[30], b[31]]);
        a0.ct_eq(&b0) & a1.ct_eq(&b1) & a2.ct_eq(&b2) & a3.ct_eq(&b3)
    }
}

impl PartialEq for KeyDigest {
    fn eq(&self, other: &Self) -> bool {
        bool::from(self.ct_eq_choice(other))
    }
}

impl Eq for KeyDigest {}

impl fmt::Debug for KeyDigest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("KeyDigest([REDACTED])")
    }
}

/// Zeroizing wrapper for raw caller tokens. Never implements `Display` or `Serialize`.
#[derive(Clone)]
pub struct SecretToken(Zeroizing<Vec<u8>>);

impl SecretToken {
    /// Wraps raw secret token bytes in a zeroizing buffer.
    #[must_use]
    pub fn new(bytes: Vec<u8>) -> Self {
        Self(Zeroizing::new(bytes))
    }

    /// Returns a read-only slice of the raw token bytes.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        self.0.as_slice()
    }

    /// Returns `true` when the token is empty.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

impl fmt::Debug for SecretToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SecretToken([REDACTED])")
    }
}

/// Maximum byte length for identity, key, and role identifiers.
pub const MAX_IDENTIFIER_LEN: usize = 128;

/// Maximum byte length for an HTTP method name.
pub const MAX_METHOD_LEN: usize = 32;

/// Errors returned while validating an [`IdentityId`], [`KeyId`], or [`RoleId`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IdError {
    Empty,
    TooLong,
    InvalidCharacter,
}

impl fmt::Display for IdError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Empty => f.write_str("identifier must not be empty"),
            Self::TooLong => write!(f, "identifier must be at most {MAX_IDENTIFIER_LEN} bytes"),
            Self::InvalidCharacter => f.write_str("identifier must contain only ASCII [a-z0-9._-]"),
        }
    }
}

impl std::error::Error for IdError {}

fn validate_identifier(raw: &str) -> Result<String, IdError> {
    if raw.is_empty() {
        return Err(IdError::Empty);
    }
    if raw.len() > MAX_IDENTIFIER_LEN {
        return Err(IdError::TooLong);
    }
    if !raw
        .bytes()
        .all(|b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'.' | b'_' | b'-'))
    {
        return Err(IdError::InvalidCharacter);
    }
    Ok(raw.to_string())
}

/// Validated identity name (`[a-z0-9._-]+`).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct IdentityId(String);

impl IdentityId {
    /// Parses and validates an identity identifier.
    pub fn parse(raw: &str) -> Result<Self, IdError> {
        validate_identifier(raw).map(Self)
    }

    /// Returns the identifier string slice.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// Validated key identifier (`[a-z0-9._-]+`).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct KeyId(String);

impl KeyId {
    /// Parses and validates a key identifier.
    pub fn parse(raw: &str) -> Result<Self, IdError> {
        validate_identifier(raw).map(Self)
    }

    /// Returns the identifier string slice.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// Validated role identifier (`[a-z0-9._-]+`).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct RoleId(String);

impl RoleId {
    /// Parses and validates a role identifier.
    pub fn parse(raw: &str) -> Result<Self, IdError> {
        validate_identifier(raw).map(Self)
    }

    /// Returns the identifier string slice.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// Errors returned while parsing an [`HttpMethod`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MethodError {
    Empty,
    InvalidMethod,
}

impl fmt::Display for MethodError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Empty => f.write_str("HTTP method must not be empty"),
            Self::InvalidMethod => {
                f.write_str("HTTP method must start with [A-Z] and contain only [A-Z0-9-]")
            }
        }
    }
}

impl std::error::Error for MethodError {}

/// HTTP request method used for route and public-endpoint matching.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum HttpMethod {
    Get,
    Post,
    Put,
    Patch,
    Delete,
    Head,
    Options,
    Custom(String),
}

impl HttpMethod {
    /// Parses a method string starting with `[A-Z]` and containing only `[A-Z0-9-]` up to 32 bytes.
    pub fn parse(raw: &str) -> Result<Self, MethodError> {
        let bytes = raw.as_bytes();
        if bytes.is_empty() {
            return Err(MethodError::Empty);
        }
        if bytes.len() > MAX_METHOD_LEN || !bytes[0].is_ascii_uppercase() {
            return Err(MethodError::InvalidMethod);
        }
        if !bytes[1..]
            .iter()
            .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || *b == b'-')
        {
            return Err(MethodError::InvalidMethod);
        }
        Ok(match raw {
            "GET" => Self::Get,
            "POST" => Self::Post,
            "PUT" => Self::Put,
            "PATCH" => Self::Patch,
            "DELETE" => Self::Delete,
            "HEAD" => Self::Head,
            "OPTIONS" => Self::Options,
            other => Self::Custom(other.to_string()),
        })
    }

    /// Returns the canonical uppercase string representation.
    #[must_use]
    pub fn as_str(&self) -> &str {
        match self {
            Self::Get => "GET",
            Self::Post => "POST",
            Self::Put => "PUT",
            Self::Patch => "PATCH",
            Self::Delete => "DELETE",
            Self::Head => "HEAD",
            Self::Options => "OPTIONS",
            Self::Custom(s) => s.as_str(),
        }
    }
}

/// Downstream/upstream wire protocol classification for audit logging.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Protocol {
    Http1,
    Grpc,
}
