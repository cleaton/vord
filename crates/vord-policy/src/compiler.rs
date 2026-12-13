use crate::schema::{
    AllowRuleSpec, IdentitySpec, KeySpec, PolicyDocument, PolicyParseError, RoleSpec,
    parse_yaml_strict,
};
use std::collections::{BTreeMap, HashSet};
use std::fmt;
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;
use vord_core::crypto::MIN_HMAC_KEY_LEN;
use vord_core::net::{Cidr, CidrError};
use vord_core::path::{PathError, validate_policy_path_prefix};
use vord_core::policy::{
    AllowRule, DEFAULT_RATE_LIMIT_RPS, IdentityPolicy, KeyPolicy, PolicyModel, PublicRoute,
};
use vord_core::types::{
    DigestError, DigestKind, HttpMethod, IdError, IdentityId, KeyDigest, KeyId, MethodError,
    RoleId, TimestampMs,
};

/// Errors returned while validating and compiling a [`PolicyDocument`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ValidationError {
    Parse(PolicyParseError),
    EmptyIdentities,
    DuplicateIdentity(String),
    InvalidIdentityId(String, IdError),
    EmptyKeys(String),
    DuplicateKeyId {
        identity: String,
        key_id: String,
    },
    InvalidKeyId {
        identity: String,
        key_id: String,
        err: IdError,
    },
    MissingDigest {
        identity: String,
        key_id: String,
    },
    AmbiguousDigest {
        identity: String,
        key_id: String,
    },
    InvalidDigest {
        identity: String,
        key_id: String,
        err: DigestError,
    },
    DuplicateDigestGlobally {
        identity: String,
        key_id: String,
    },
    MissingOrShortHmacKey,
    InvalidExpiresAt {
        identity: String,
        key_id: String,
        value: String,
    },
    EmptyAllowedCidrs(String),
    InvalidCidr {
        context: String,
        raw: String,
        err: CidrError,
    },
    UnrestrictedTrustedProxy(String),
    ZeroRateLimit(String),
    EmptyAllowRules(String),
    InvalidRoleId(String, IdError),
    EmptyRoleAllowRules(String),
    EmptyIdentityRoles(String),
    DuplicateRoleReference {
        identity: String,
        role: String,
    },
    UnknownRole {
        identity: String,
        role: String,
    },
    AmbiguousIdentityPermissions(String),
    MissingIdentityPermissions(String),
    EmptyMethods(String),
    InvalidMethod(String, MethodError),
    InvalidPathPrefix(String, PathError),
    CelFeatureDisabled {
        identity: String,
        path_prefix: String,
    },
    InvalidPublicRoute(String),
}

impl fmt::Display for ValidationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Parse(e) => write!(f, "{e}"),
            Self::EmptyIdentities => f.write_str("policy must define at least one identity"),
            Self::DuplicateIdentity(name) => write!(f, "duplicate identity name '{name}'"),
            Self::InvalidIdentityId(name, err) => {
                write!(f, "invalid identity name '{name}': {err}")
            }
            Self::EmptyKeys(id) => write!(f, "identity '{id}' must define at least one key"),
            Self::DuplicateKeyId { identity, key_id } => {
                write!(f, "duplicate key id '{key_id}' in identity '{identity}'")
            }
            Self::InvalidKeyId {
                identity,
                key_id,
                err,
            } => {
                write!(
                    f,
                    "invalid key id '{key_id}' in identity '{identity}': {err}"
                )
            }
            Self::MissingDigest { identity, key_id } => {
                write!(
                    f,
                    "key '{key_id}' in identity '{identity}' must specify sha256 or hmac_sha256"
                )
            }
            Self::AmbiguousDigest { identity, key_id } => {
                write!(
                    f,
                    "key '{key_id}' in identity '{identity}' cannot specify both sha256 and hmac_sha256"
                )
            }
            Self::InvalidDigest {
                identity,
                key_id,
                err,
            } => {
                write!(
                    f,
                    "invalid digest on key '{key_id}' in identity '{identity}': {err}"
                )
            }
            Self::DuplicateDigestGlobally { identity, key_id } => {
                write!(
                    f,
                    "duplicate key digest on key '{key_id}' in identity '{identity}'"
                )
            }
            Self::MissingOrShortHmacKey => write!(
                f,
                "VORD_HMAC_KEY must be set to at least {MIN_HMAC_KEY_LEN} bytes when hmac_sha256 is configured"
            ),
            Self::InvalidExpiresAt {
                identity,
                key_id,
                value,
            } => {
                write!(
                    f,
                    "invalid RFC 3339 UTC expires_at '{value}' on '{identity}/{key_id}'"
                )
            }
            Self::EmptyAllowedCidrs(ctx) => {
                write!(f, "allowed_cidrs in '{ctx}' must be non-empty when present")
            }
            Self::InvalidCidr { context, raw, err } => {
                write!(f, "invalid CIDR '{raw}' in '{context}': {err}")
            }
            Self::UnrestrictedTrustedProxy(raw) => {
                write!(
                    f,
                    "unrestricted CIDR '{raw}' is not allowed in --trusted-proxy"
                )
            }
            Self::ZeroRateLimit(id) => {
                write!(
                    f,
                    "rate_limit_rps for identity '{id}' must be greater than 0"
                )
            }
            Self::EmptyAllowRules(id) => {
                write!(f, "identity '{id}' must define at least one allow rule")
            }
            Self::InvalidRoleId(role, err) => {
                write!(f, "invalid role name '{role}': {err}")
            }
            Self::EmptyRoleAllowRules(role) => {
                write!(f, "role '{role}' must define at least one allow rule")
            }
            Self::EmptyIdentityRoles(id) => {
                write!(
                    f,
                    "identity '{id}' must reference at least one role when 'roles' is present"
                )
            }
            Self::DuplicateRoleReference { identity, role } => {
                write!(f, "duplicate role '{role}' on identity '{identity}'")
            }
            Self::UnknownRole { identity, role } => {
                write!(f, "identity '{identity}' references unknown role '{role}'")
            }
            Self::AmbiguousIdentityPermissions(id) => {
                write!(
                    f,
                    "identity '{id}' cannot specify both 'roles' and inline 'allow'; use one or the other"
                )
            }
            Self::MissingIdentityPermissions(id) => {
                write!(
                    f,
                    "identity '{id}' must specify either 'roles' or inline 'allow'"
                )
            }
            Self::EmptyMethods(id) => write!(
                f,
                "allow rule in identity '{id}' must specify at least one method"
            ),
            Self::InvalidMethod(m, err) => write!(f, "invalid HTTP method '{m}': {err}"),
            Self::InvalidPathPrefix(p, err) => write!(f, "invalid path_prefix '{p}': {err}"),
            Self::CelFeatureDisabled {
                identity,
                path_prefix,
            } => write!(
                f,
                "allow rule '{path_prefix}' in identity '{identity}' uses 'cel', which requires compiling with --features cel"
            ),
            Self::InvalidPublicRoute(raw) => {
                write!(f, "invalid --public route '{raw}': expected METHOD:/path")
            }
        }
    }
}

impl std::error::Error for ValidationError {}

impl From<PolicyParseError> for ValidationError {
    fn from(value: PolicyParseError) -> Self {
        Self::Parse(value)
    }
}

/// Parses a CLI `--public METHOD:/path` argument into a [`PublicRoute`].
pub fn parse_public_route_arg(raw: &str) -> Result<PublicRoute, ValidationError> {
    let Some((method_str, path_str)) = raw.split_once(':') else {
        return Err(ValidationError::InvalidPublicRoute(raw.to_string()));
    };
    let method = HttpMethod::parse(method_str)
        .map_err(|e| ValidationError::InvalidMethod(method_str.to_string(), e))?;
    let path = validate_policy_path_prefix(path_str)
        .map_err(|e| ValidationError::InvalidPathPrefix(path_str.to_string(), e))?;
    Ok(PublicRoute { method, path })
}

/// Parses a CLI `--trusted-proxy <cidr>` argument, rejecting `0.0.0.0/0` and `::/0`.
pub fn parse_trusted_proxy_arg(raw: &str) -> Result<Cidr, ValidationError> {
    let cidr = Cidr::parse(raw).map_err(|err| ValidationError::InvalidCidr {
        context: String::from("--trusted-proxy"),
        raw: raw.to_string(),
        err,
    })?;
    if cidr.is_unrestricted() {
        return Err(ValidationError::UnrestrictedTrustedProxy(raw.to_string()));
    }
    Ok(cidr)
}

fn compile_cidrs(
    context: &str,
    cidrs: Option<Vec<String>>,
) -> Result<Option<Vec<Cidr>>, ValidationError> {
    let Some(list) = cidrs else {
        return Ok(None);
    };
    if list.is_empty() {
        return Err(ValidationError::EmptyAllowedCidrs(context.to_string()));
    }
    list.into_iter()
        .map(|raw| {
            Cidr::parse(&raw).map_err(|err| ValidationError::InvalidCidr {
                context: context.to_string(),
                raw,
                err,
            })
        })
        .collect::<Result<Vec<_>, _>>()
        .map(Some)
}

fn parse_expires_at(
    identity: &str,
    key_id: &str,
    raw: Option<&str>,
) -> Result<Option<TimestampMs>, ValidationError> {
    let Some(ts) = raw else {
        return Ok(None);
    };
    let parsed =
        OffsetDateTime::parse(ts, &Rfc3339).map_err(|_| ValidationError::InvalidExpiresAt {
            identity: identity.to_string(),
            key_id: key_id.to_string(),
            value: ts.to_string(),
        })?;
    if !parsed.offset().is_utc() {
        return Err(ValidationError::InvalidExpiresAt {
            identity: identity.to_string(),
            key_id: key_id.to_string(),
            value: ts.to_string(),
        });
    }
    let millis_i128 = parsed.unix_timestamp_nanos() / 1_000_000;
    let millis = u64::try_from(millis_i128).map_err(|_| ValidationError::InvalidExpiresAt {
        identity: identity.to_string(),
        key_id: key_id.to_string(),
        value: ts.to_string(),
    })?;
    Ok(Some(TimestampMs(millis)))
}

fn compile_key(
    identity_name: &str,
    spec: KeySpec,
    hmac_key: Option<&[u8]>,
    seen_key_ids: &mut HashSet<String>,
    seen_digests: &mut HashSet<(DigestKind, [u8; 32])>,
) -> Result<KeyPolicy, ValidationError> {
    let id = KeyId::parse(&spec.id).map_err(|err| ValidationError::InvalidKeyId {
        identity: identity_name.to_string(),
        key_id: spec.id.clone(),
        err,
    })?;
    if !seen_key_ids.insert(id.as_str().to_string()) {
        return Err(ValidationError::DuplicateKeyId {
            identity: identity_name.to_string(),
            key_id: spec.id,
        });
    }

    let (digest_kind, digest_hex) = match (spec.sha256, spec.hmac_sha256) {
        (Some(s), None) => (DigestKind::Sha256, s),
        (None, Some(h)) => {
            if hmac_key.is_none_or(|k| k.len() < MIN_HMAC_KEY_LEN) {
                return Err(ValidationError::MissingOrShortHmacKey);
            }
            (DigestKind::HmacSha256, h)
        }
        (Some(_), Some(_)) => {
            return Err(ValidationError::AmbiguousDigest {
                identity: identity_name.to_string(),
                key_id: id.as_str().to_string(),
            });
        }
        (None, None) => {
            return Err(ValidationError::MissingDigest {
                identity: identity_name.to_string(),
                key_id: id.as_str().to_string(),
            });
        }
    };

    let digest =
        KeyDigest::from_hex(&digest_hex).map_err(|err| ValidationError::InvalidDigest {
            identity: identity_name.to_string(),
            key_id: id.as_str().to_string(),
            err,
        })?;

    if !seen_digests.insert((digest_kind, *digest.as_bytes())) {
        return Err(ValidationError::DuplicateDigestGlobally {
            identity: identity_name.to_string(),
            key_id: id.as_str().to_string(),
        });
    }

    let expires_at = parse_expires_at(identity_name, id.as_str(), spec.expires_at.as_deref())?;
    let cidr_ctx = format!("{identity_name}/{}", id.as_str());
    let allowed_cidrs = compile_cidrs(&cidr_ctx, spec.allowed_cidrs)?;

    Ok(KeyPolicy {
        id,
        digest_kind,
        digest,
        expires_at,
        disabled: spec.disabled,
        allowed_cidrs,
    })
}

fn compile_allow_rule(
    owner_context: &str,
    spec: AllowRuleSpec,
) -> Result<AllowRule, ValidationError> {
    if spec.methods.is_empty() {
        return Err(ValidationError::EmptyMethods(owner_context.to_string()));
    }
    let methods = spec
        .methods
        .into_iter()
        .map(|m| HttpMethod::parse(&m).map_err(|err| ValidationError::InvalidMethod(m, err)))
        .collect::<Result<Vec<_>, _>>()?;

    let path_prefix = validate_policy_path_prefix(&spec.path_prefix)
        .map_err(|err| ValidationError::InvalidPathPrefix(spec.path_prefix, err))?;

    #[cfg(not(feature = "cel"))]
    if spec.cel.is_some() {
        return Err(ValidationError::CelFeatureDisabled {
            identity: owner_context.to_string(),
            path_prefix,
        });
    }

    Ok(AllowRule {
        methods,
        path_prefix,
        predicate: spec.cel,
    })
}

fn compile_roles(
    roles_spec: Option<BTreeMap<String, RoleSpec>>,
) -> Result<BTreeMap<RoleId, Vec<AllowRule>>, ValidationError> {
    let Some(map) = roles_spec else {
        return Ok(BTreeMap::new());
    };

    let mut compiled = BTreeMap::new();
    for (raw_name, spec) in map {
        let role_id = RoleId::parse(&raw_name)
            .map_err(|err| ValidationError::InvalidRoleId(raw_name.clone(), err))?;
        if spec.allow.is_empty() {
            return Err(ValidationError::EmptyRoleAllowRules(raw_name));
        }
        let ctx = format!("role:{raw_name}");
        let rules = spec
            .allow
            .into_iter()
            .map(|rule| compile_allow_rule(&ctx, rule))
            .collect::<Result<Vec<_>, _>>()?;
        compiled.insert(role_id, rules);
    }
    Ok(compiled)
}

fn compile_identity(
    spec: IdentitySpec,
    compiled_roles: &BTreeMap<RoleId, Vec<AllowRule>>,
    hmac_key: Option<&[u8]>,
    seen_identities: &mut HashSet<String>,
    seen_digests: &mut HashSet<(DigestKind, [u8; 32])>,
) -> Result<IdentityPolicy, ValidationError> {
    let name = IdentityId::parse(&spec.name)
        .map_err(|err| ValidationError::InvalidIdentityId(spec.name.clone(), err))?;
    if !seen_identities.insert(name.as_str().to_string()) {
        return Err(ValidationError::DuplicateIdentity(spec.name));
    }

    let rate_limit_rps = spec.rate_limit_rps.unwrap_or(DEFAULT_RATE_LIMIT_RPS);
    if rate_limit_rps == 0 {
        return Err(ValidationError::ZeroRateLimit(name.as_str().to_string()));
    }

    let allowed_cidrs = compile_cidrs(name.as_str(), spec.allowed_cidrs)?;

    if spec.keys.is_empty() {
        return Err(ValidationError::EmptyKeys(name.as_str().to_string()));
    }
    let mut seen_key_ids = HashSet::new();
    let keys = spec
        .keys
        .into_iter()
        .map(|k| compile_key(name.as_str(), k, hmac_key, &mut seen_key_ids, seen_digests))
        .collect::<Result<Vec<_>, _>>()?;

    let (roles, allow) = match (spec.roles, spec.allow) {
        (Some(_), Some(_)) => {
            return Err(ValidationError::AmbiguousIdentityPermissions(
                name.as_str().to_string(),
            ));
        }
        (None, None) => {
            return Err(ValidationError::MissingIdentityPermissions(
                name.as_str().to_string(),
            ));
        }
        (Some(role_names), None) => {
            if role_names.is_empty() {
                return Err(ValidationError::EmptyIdentityRoles(
                    name.as_str().to_string(),
                ));
            }
            let mut seen_role_refs = HashSet::new();
            let mut resolved_roles = Vec::with_capacity(role_names.len());
            let mut expanded_allow = Vec::new();
            for raw_role in role_names {
                let role_id = RoleId::parse(&raw_role)
                    .map_err(|err| ValidationError::InvalidRoleId(raw_role.clone(), err))?;
                if !seen_role_refs.insert(role_id.clone()) {
                    return Err(ValidationError::DuplicateRoleReference {
                        identity: name.as_str().to_string(),
                        role: raw_role,
                    });
                }
                let Some(role_rules) = compiled_roles.get(&role_id) else {
                    return Err(ValidationError::UnknownRole {
                        identity: name.as_str().to_string(),
                        role: raw_role,
                    });
                };
                resolved_roles.push(role_id);
                expanded_allow.extend(role_rules.iter().cloned());
            }
            (resolved_roles, expanded_allow)
        }
        (None, Some(allow_specs)) => {
            if allow_specs.is_empty() {
                return Err(ValidationError::EmptyAllowRules(name.as_str().to_string()));
            }
            let allow = allow_specs
                .into_iter()
                .map(|rule| compile_allow_rule(name.as_str(), rule))
                .collect::<Result<Vec<_>, _>>()?;
            (Vec::new(), allow)
        }
    };

    Ok(IdentityPolicy {
        name,
        allowed_cidrs,
        rate_limit_rps,
        roles,
        keys,
        allow,
    })
}

/// Validates and compiles a parsed [`PolicyDocument`] into an immutable [`PolicyModel`].
pub fn compile_policy(
    doc: PolicyDocument,
    public_routes: Vec<PublicRoute>,
    trusted_proxies: Vec<Cidr>,
    hmac_key: Option<&[u8]>,
) -> Result<PolicyModel, ValidationError> {
    if let Some(bad_proxy) = trusted_proxies.iter().find(|c| c.is_unrestricted()) {
        return Err(ValidationError::UnrestrictedTrustedProxy(
            bad_proxy.to_string(),
        ));
    }

    if doc.identities.is_empty() {
        return Err(ValidationError::EmptyIdentities);
    }

    let compiled_roles = compile_roles(doc.roles)?;

    let mut seen_identities = HashSet::new();
    let mut seen_digests = HashSet::new();

    let identities = doc
        .identities
        .into_iter()
        .map(|spec| {
            compile_identity(
                spec,
                &compiled_roles,
                hmac_key,
                &mut seen_identities,
                &mut seen_digests,
            )
        })
        .collect::<Result<Vec<_>, _>>()?;

    Ok(PolicyModel {
        identities,
        public_routes,
        trusted_proxies,
    })
}

/// Strictly parses YAML bytes and compiles them into a [`PolicyModel`].
pub fn parse_and_compile(
    yaml_bytes: &[u8],
    public_routes: Vec<PublicRoute>,
    trusted_proxies: Vec<Cidr>,
    hmac_key: Option<&[u8]>,
) -> Result<PolicyModel, ValidationError> {
    let doc = parse_yaml_strict(yaml_bytes)?;
    compile_policy(doc, public_routes, trusted_proxies, hmac_key)
}
