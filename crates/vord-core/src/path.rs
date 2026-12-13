use std::fmt;

/// Default maximum request target length (path + query) in bytes.
pub const DEFAULT_MAX_URL_BYTES: usize = 8192;

/// Errors returned by [`canonicalize_ingress_path`] and [`validate_policy_path_prefix`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PathError {
    Empty,
    UriTooLong,
    MissingLeadingSlash,
    ControlCharacter,
    Backslash,
    SemicolonNotAllowed,
    DoubleSlash,
    FragmentNotAllowed,
    InvalidPercentEncoding,
    ForbiddenEncodedByte,
    NonAsciiByte,
    TraversalSegment,
    QueryNotAllowedInPrefix,
    PercentNotAllowedInPrefix,
}

impl fmt::Display for PathError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Empty => f.write_str("path must not be empty"),
            Self::UriTooLong => f.write_str("request URI exceeds maximum allowed byte length"),
            Self::MissingLeadingSlash => f.write_str("path must start with '/'"),
            Self::ControlCharacter => f.write_str("path contains control or NUL characters"),
            Self::Backslash => f.write_str("path contains forbidden backslash"),
            Self::SemicolonNotAllowed => {
                f.write_str("path contains forbidden ';' matrix delimiter")
            }
            Self::DoubleSlash => f.write_str("path contains forbidden '//'"),
            Self::FragmentNotAllowed => f.write_str("path contains forbidden '#'"),
            Self::InvalidPercentEncoding => f.write_str("path contains malformed percent encoding"),
            Self::ForbiddenEncodedByte => f.write_str(
                "path contains forbidden percent-encoded delimiter, dot, percent, or control byte",
            ),
            Self::NonAsciiByte => f.write_str(
                "path contains a non-ASCII byte (raw or percent-encoded); upstreams that decode \
                 overlong UTF-8 or normalize Unicode could turn it into '.' or '/'",
            ),
            Self::TraversalSegment => f.write_str("path contains '.' or '..' traversal segment"),
            Self::QueryNotAllowedInPrefix => f.write_str("path_prefix must not contain '?'"),
            Self::PercentNotAllowedInPrefix => f.write_str("path_prefix must not contain '%'"),
        }
    }
}

impl std::error::Error for PathError {}

const fn is_control_or_nul(b: u8) -> bool {
    b <= 0x1F || b == 0x7F
}

const fn decode_hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn check_no_dot_segments(bytes: &[u8]) -> Result<(), PathError> {
    let mut seg_start = 0;
    let mut i = 0;
    while i <= bytes.len() {
        if i == bytes.len() || bytes[i] == b'/' {
            let seg = &bytes[seg_start..i];
            if seg == b"." || seg == b".." {
                return Err(PathError::TraversalSegment);
            }
            seg_start = i + 1;
        }
        i += 1;
    }
    Ok(())
}

/// Validates and strips any query string from an incoming request URI target
/// using [`DEFAULT_MAX_URL_BYTES`].
pub fn canonicalize_ingress_path(raw: &str) -> Result<String, PathError> {
    canonicalize_ingress_path_with_limit(raw, DEFAULT_MAX_URL_BYTES)
}

/// Validates and strips any query string from an incoming request URI target.
///
/// Rejects URIs above `max_url_bytes`, path traversal tokens (`..`, `.`), double slashes
/// (`//`), backslashes, `;` matrix parameters, NUL/control bytes, `#`, malformed `%`
/// sequences, and encoded dots/slashes/backslashes/delimiters (`%2e`, `%2f`, `%5c`,
/// `%3b`, `%25`, `%23`, `%3f`, `%00`), and non-ASCII bytes, raw or percent-encoded (`%80`
/// to `%ff`). Non-ASCII is rejected because an upstream that decodes overlong UTF-8
/// (`%c0%ae`) or applies Unicode normalization (fullwidth `．`) would resolve a dot segment
/// that this check cannot see, escaping the `path_prefix` the request was authorized for.
pub fn canonicalize_ingress_path_with_limit(
    raw: &str,
    max_url_bytes: usize,
) -> Result<String, PathError> {
    let raw_bytes = raw.as_bytes();
    if raw_bytes.len() > max_url_bytes {
        return Err(PathError::UriTooLong);
    }

    let mut path_end = raw_bytes.len();
    let mut idx = 0;
    while idx < raw_bytes.len() {
        let b = raw_bytes[idx];
        if is_control_or_nul(b) {
            return Err(PathError::ControlCharacter);
        }
        if b == b'?' && path_end == raw_bytes.len() {
            path_end = idx;
        }
        idx += 1;
    }

    let path = &raw[..path_end];
    let bytes = path.as_bytes();
    if bytes.is_empty() {
        return Err(PathError::Empty);
    }
    if bytes[0] != b'/' {
        return Err(PathError::MissingLeadingSlash);
    }

    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'#' => return Err(PathError::FragmentNotAllowed),
            b'\\' => return Err(PathError::Backslash),
            b';' => return Err(PathError::SemicolonNotAllowed),
            b'/' if i > 0 && bytes[i - 1] == b'/' => return Err(PathError::DoubleSlash),
            0x80..=0xFF => return Err(PathError::NonAsciiByte),
            b'%' => {
                let Some(&hi) = bytes.get(i + 1) else {
                    return Err(PathError::InvalidPercentEncoding);
                };
                let Some(&lo) = bytes.get(i + 2) else {
                    return Err(PathError::InvalidPercentEncoding);
                };
                let (Some(hi_val), Some(lo_val)) = (decode_hex_nibble(hi), decode_hex_nibble(lo))
                else {
                    return Err(PathError::InvalidPercentEncoding);
                };
                let decoded = (hi_val << 4) | lo_val;
                if decoded >= 0x80 {
                    return Err(PathError::NonAsciiByte);
                }
                if is_control_or_nul(decoded)
                    || matches!(decoded, b'.' | b'/' | b'\\' | b';' | b'%' | b'#' | b'?')
                {
                    return Err(PathError::ForbiddenEncodedByte);
                }
                i += 3;
            }
            _ => i += 1,
        }
    }

    check_no_dot_segments(bytes)?;
    Ok(path.to_string())
}

/// Validates a policy `allow[].path_prefix` or `--public` route path.
pub fn validate_policy_path_prefix(prefix: &str) -> Result<String, PathError> {
    let bytes = prefix.as_bytes();
    if bytes.is_empty() {
        return Err(PathError::Empty);
    }
    if bytes[0] != b'/' {
        return Err(PathError::MissingLeadingSlash);
    }

    let mut i = 0;
    while i < bytes.len() {
        let b = bytes[i];
        if is_control_or_nul(b) {
            return Err(PathError::ControlCharacter);
        }
        match b {
            b'?' => return Err(PathError::QueryNotAllowedInPrefix),
            b'#' => return Err(PathError::FragmentNotAllowed),
            b'\\' => return Err(PathError::Backslash),
            b';' => return Err(PathError::SemicolonNotAllowed),
            b'%' => return Err(PathError::PercentNotAllowedInPrefix),
            b'/' if i > 0 && bytes[i - 1] == b'/' => return Err(PathError::DoubleSlash),
            0x80..=0xFF => return Err(PathError::NonAsciiByte),
            _ => {}
        }
        i += 1;
    }

    check_no_dot_segments(bytes)?;
    Ok(prefix.to_string())
}

/// Checks whether `normalized_path` matches `prefix` on a segment boundary.
///
/// For example, `/v1/orders` matches `/v1/orders` and `/v1/orders/123`, never `/v1/orders-admin`.
#[must_use]
pub fn path_matches_prefix(normalized_path: &str, prefix: &str) -> bool {
    if prefix == "/" {
        return normalized_path.starts_with('/');
    }
    let clean_prefix = prefix.strip_suffix('/').unwrap_or(prefix);
    if normalized_path == clean_prefix {
        return true;
    }
    normalized_path.starts_with(clean_prefix)
        && normalized_path.as_bytes().get(clean_prefix.len()) == Some(&b'/')
}
