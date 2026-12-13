use crate::policy::PolicyModel;
use crate::types::{DigestKind, KeyDigest, SecretToken};
use hmac::{Hmac, KeyInit, Mac};
use sha2::{Digest, Sha256};
use std::fmt;
use subtle::{Choice, ConditionallySelectable};

/// Minimum required length (in bytes) for `VORD_HMAC_KEY`.
pub const MIN_HMAC_KEY_LEN: usize = 16;

/// Default maximum accepted bearer/API-key token length in bytes.
pub const DEFAULT_MAX_TOKEN_BYTES: usize = 4096;

/// Errors returned during HMAC digest computation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CryptoError {
    HmacKeyTooShort,
}

impl fmt::Display for CryptoError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::HmacKeyTooShort => {
                write!(f, "HMAC key must be at least {MIN_HMAC_KEY_LEN} bytes")
            }
        }
    }
}

impl std::error::Error for CryptoError {}

/// Computes the raw SHA-256 digest of a [`SecretToken`].
#[must_use]
pub fn compute_sha256(token: &SecretToken) -> KeyDigest {
    let mut hasher = Sha256::new();
    hasher.update(token.as_bytes());
    let digest: [u8; 32] = hasher.finalize().into();
    KeyDigest::from_bytes(digest)
}

/// Computes the HMAC-SHA-256 digest of a [`SecretToken`] with an explicit key.
pub fn compute_hmac_sha256(hmac_key: &[u8], token: &SecretToken) -> Result<KeyDigest, CryptoError> {
    if hmac_key.len() < MIN_HMAC_KEY_LEN {
        return Err(CryptoError::HmacKeyTooShort);
    }
    let mut mac =
        Hmac::<Sha256>::new_from_slice(hmac_key).map_err(|_| CryptoError::HmacKeyTooShort)?;
    mac.update(token.as_bytes());
    let bytes: [u8; 32] = mac.finalize().into_bytes().into();
    Ok(KeyDigest::from_bytes(bytes))
}

/// Extracts a caller secret token from `authorization` (`Bearer ...`) then `x-api-key`
/// using [`DEFAULT_MAX_TOKEN_BYTES`].
#[must_use]
pub fn extract_token(authorization: Option<&str>, x_api_key: Option<&str>) -> Option<SecretToken> {
    extract_token_with_limit(authorization, x_api_key, DEFAULT_MAX_TOKEN_BYTES)
}

/// Extracts a caller secret token from `authorization` (`Bearer ...`) then `x-api-key`,
/// rejecting tokens exceeding `max_token_bytes` or failing UTF-8 boundary checks safely.
#[must_use]
pub fn extract_token_with_limit(
    authorization: Option<&str>,
    x_api_key: Option<&str>,
    max_token_bytes: usize,
) -> Option<SecretToken> {
    if let Some(auth) = authorization {
        let trimmed = auth.trim();
        if trimmed
            .get(..7)
            .is_some_and(|prefix| prefix.eq_ignore_ascii_case("bearer "))
        {
            let rest = trimmed[7..].trim();
            if !rest.is_empty() && rest.len() <= max_token_bytes {
                return Some(SecretToken::new(rest.as_bytes().to_vec()));
            }
            return None;
        }
    }

    if let Some(api_key) = x_api_key {
        let trimmed = api_key.trim();
        if !trimmed.is_empty() && trimmed.len() <= max_token_bytes {
            return Some(SecretToken::new(trimmed.as_bytes().to_vec()));
        }
    }

    None
}

/// Scans every configured key unconditionally and matches digests in constant time.
///
/// Uses a functional fold over all keys with `subtle::Choice` and conditional selection
/// rather than short-circuiting combinators so key position does not leak via timing.
#[must_use]
pub fn match_key_constant_time(
    policy: &PolicyModel,
    sha256_digest: &KeyDigest,
    hmac_digest: Option<&KeyDigest>,
) -> Option<(usize, usize)> {
    let zero_digest = KeyDigest::from_bytes([0u8; 32]);
    let (has_hmac, hmac_ref) = match hmac_digest {
        Some(d) => (Choice::from(1u8), d),
        None => (Choice::from(0u8), &zero_digest),
    };

    let init = (Choice::from(0u8), u32::MAX, u32::MAX);
    let (found, matched_id_idx, matched_key_idx) = policy
        .identities
        .iter()
        .enumerate()
        .flat_map(|(id_idx, identity)| {
            identity
                .keys
                .iter()
                .enumerate()
                .map(move |(key_idx, key)| (id_idx as u32, key_idx as u32, key))
        })
        .fold(
            init,
            |(acc_found, acc_id, acc_key), (id_idx, key_idx, key)| {
                let matches_key = match key.digest_kind {
                    DigestKind::Sha256 => key.digest.ct_eq_choice(sha256_digest),
                    DigestKind::HmacSha256 => has_hmac & key.digest.ct_eq_choice(hmac_ref),
                };
                let take = matches_key & !acc_found;
                let next_found = acc_found | matches_key;
                let next_id = u32::conditional_select(&acc_id, &id_idx, take);
                let next_key = u32::conditional_select(&acc_key, &key_idx, take);
                (next_found, next_id, next_key)
            },
        );

    if bool::from(found) {
        Some((matched_id_idx as usize, matched_key_idx as usize))
    } else {
        None
    }
}
