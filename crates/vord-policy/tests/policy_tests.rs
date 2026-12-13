#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::fs;
use std::time::{SystemTime, UNIX_EPOCH};
use vord_policy::{
    FilePolicySource, MAX_POLICY_BYTES, PolicyParseError, PolicySource, ValidationError,
    build_snapshot_summary, parse_and_compile, parse_public_route_arg, parse_trusted_proxy_arg,
    parse_yaml_strict,
};

const VALID_YAML: &str = r#"
identities:
  - name: billing-service
    allowed_cidrs: ["10.20.0.0/16"]
    keys:
      - id: k_2026_08
        sha256: "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08"
        expires_at: "2027-01-15T00:00:00Z"
        allowed_cidrs: ["10.20.4.0/24"]
      - id: k_2026_12
        sha256: "4b227777d4dd1fc61c6f884f48641d02b4d121d3fd328cb08b5531fcacdabf8a"
    allow:
      - methods: [GET]
        path_prefix: /v1/orders
      - methods: [POST]
        path_prefix: /orders.v1.OrderService/GetOrder
"#;

#[test]
fn parses_and_compiles_minimal_valid_yaml() {
    let public = vec![parse_public_route_arg("GET:/healthz").unwrap()];
    let trusted = vec![parse_trusted_proxy_arg("127.0.0.1/32").unwrap()];
    let model = parse_and_compile(VALID_YAML.as_bytes(), public, trusted, None).unwrap();
    assert_eq!(model.identities.len(), 1);
    assert_eq!(model.identities[0].rate_limit_rps, 200);
    assert_eq!(model.identities[0].keys.len(), 2);

    let summary = build_snapshot_summary("abc123".to_string(), &model);
    let serialized = serde_json::to_string(&summary).unwrap();
    assert!(!serialized.contains("9f86d08188"));
    assert!(serialized.contains("billing-service"));
    assert!(serialized.contains("k_2026_08"));
}

#[test]
fn rejects_unknown_fields_and_duplicate_keys() {
    let unknown_field = r#"
identities:
  - name: svc
    unexpected_key: true
    keys:
      - id: k1
        sha256: "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08"
    allow:
      - methods: [GET]
        path_prefix: /v1
"#;
    assert!(matches!(
        parse_yaml_strict(unknown_field.as_bytes()),
        Err(PolicyParseError::Yaml(_))
    ));

    let dup_key = r#"
identities:
  - name: svc
    name: svc2
    keys:
      - id: k1
        sha256: "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08"
    allow:
      - methods: [GET]
        path_prefix: /v1
"#;
    assert!(matches!(
        parse_yaml_strict(dup_key.as_bytes()),
        Err(PolicyParseError::Yaml(_))
    ));
}

#[test]
fn rejects_alias_bomb_depth_limit_and_oversized_payload() {
    // Exponential billion-laughs style alias expansion
    let alias_bomb = r#"
a: &a ["x", "x", "x", "x", "x", "x", "x", "x", "x"]
b: &b [*a, *a, *a, *a, *a, *a, *a, *a, *a]
c: &c [*b, *b, *b, *b, *b, *b, *b, *b, *b]
identities: *c
"#;
    assert!(parse_yaml_strict(alias_bomb.as_bytes()).is_err());

    let mut deep = String::from("identities:\n");
    for _ in 0..40 {
        deep.push_str("  - [");
    }
    deep.push('1');
    for _ in 0..40 {
        deep.push(']');
    }
    assert!(parse_yaml_strict(deep.as_bytes()).is_err());

    let oversized = vec![b' '; MAX_POLICY_BYTES + 1];
    assert!(matches!(
        parse_yaml_strict(&oversized),
        Err(PolicyParseError::TooLarge { .. })
    ));
}

#[test]
fn rejects_cel_when_compiled_without_cel_feature() {
    let with_cel = r#"
identities:
  - name: svc
    keys:
      - id: k1
        sha256: "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08"
    allow:
      - methods: [POST]
        path_prefix: /v1/ledger/entries
        cel: |
          has_header('x-idempotency-key')
"#;
    let res = parse_and_compile(with_cel.as_bytes(), vec![], vec![], None);
    assert!(matches!(
        res,
        Err(ValidationError::CelFeatureDisabled { .. })
    ));
}

#[test]
fn rejects_bad_cidrs_trusted_proxies_duplicate_digests_and_short_hmac() {
    assert!(matches!(
        parse_trusted_proxy_arg("0.0.0.0/0"),
        Err(ValidationError::UnrestrictedTrustedProxy(_))
    ));
    assert!(matches!(
        parse_trusted_proxy_arg("::/0"),
        Err(ValidationError::UnrestrictedTrustedProxy(_))
    ));

    let bad_cidr = r#"
identities:
  - name: svc
    allowed_cidrs: ["10.20.1.5/16"]
    keys:
      - id: k1
        sha256: "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08"
    allow:
      - methods: [GET]
        path_prefix: /v1
"#;
    assert!(matches!(
        parse_and_compile(bad_cidr.as_bytes(), vec![], vec![], None),
        Err(ValidationError::InvalidCidr { .. })
    ));

    let dup_digest = r#"
identities:
  - name: svc1
    keys:
      - id: k1
        sha256: "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08"
    allow:
      - methods: [GET]
        path_prefix: /v1
  - name: svc2
    keys:
      - id: k2
        sha256: "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08"
    allow:
      - methods: [GET]
        path_prefix: /v1
"#;
    assert!(matches!(
        parse_and_compile(dup_digest.as_bytes(), vec![], vec![], None),
        Err(ValidationError::DuplicateDigestGlobally { .. })
    ));

    let hmac_yaml = r#"
identities:
  - name: svc1
    keys:
      - id: k1
        hmac_sha256: "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08"
    allow:
      - methods: [GET]
        path_prefix: /v1
"#;
    assert!(matches!(
        parse_and_compile(hmac_yaml.as_bytes(), vec![], vec![], Some(b"short")),
        Err(ValidationError::MissingOrShortHmacKey)
    ));
    assert!(
        parse_and_compile(
            hmac_yaml.as_bytes(),
            vec![],
            vec![],
            Some(b"0123456789abcdef")
        )
        .is_ok()
    );
}

#[test]
fn file_policy_source_detects_atomic_rename_reloads() {
    let unique = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!("vord-policy-test-{unique}"));
    fs::create_dir_all(&dir).unwrap();
    let policy_path = dir.join("policy.yaml");
    let tmp_path = dir.join("policy.yaml.tmp");

    fs::write(&policy_path, VALID_YAML).unwrap();
    let source = FilePolicySource::new(&policy_path);
    let first = source.load_if_changed(None).unwrap().unwrap();
    assert!(
        source
            .load_if_changed(Some(&first.sha256_hex))
            .unwrap()
            .is_none()
    );

    let updated = VALID_YAML.replace("k_2026_12", "k_2026_13");
    fs::write(&tmp_path, updated).unwrap();
    fs::rename(&tmp_path, &policy_path).unwrap();

    let second = source
        .load_if_changed(Some(&first.sha256_hex))
        .unwrap()
        .unwrap();
    assert_ne!(first.sha256_hex, second.sha256_hex);

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn roles_compose_rules_and_reject_ambiguous_or_invalid_definitions() {
    let role_yaml = r#"
roles:
  orders_reader:
    allow:
      - methods: [GET]
        path_prefix: /v1/orders
  ledger_writer:
    allow:
      - methods: [POST]
        path_prefix: /v1/ledger/entries
identities:
  - name: billing-service
    roles: [orders_reader, ledger_writer]
    keys:
      - id: k1
        sha256: "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08"
  - name: health-probe
    keys:
      - id: k2
        sha256: "4b227777d4dd1fc61c6f884f48641d02b4d121d3fd328cb08b5531fcacdabf8a"
    allow:
      - methods: [GET]
        path_prefix: /internal/metrics
"#;
    let model = parse_and_compile(role_yaml.as_bytes(), vec![], vec![], None).unwrap();
    assert_eq!(model.identities.len(), 2);
    assert_eq!(model.identities[0].roles.len(), 2);
    assert_eq!(model.identities[0].allow.len(), 2);
    assert_eq!(model.identities[0].allow[0].path_prefix, "/v1/orders");
    assert_eq!(
        model.identities[0].allow[1].path_prefix,
        "/v1/ledger/entries"
    );
    assert!(model.identities[1].roles.is_empty());

    let summary = build_snapshot_summary("abc".to_string(), &model);
    assert_eq!(
        summary.identities[0].roles,
        vec!["orders_reader", "ledger_writer"]
    );
    assert!(summary.identities[1].roles.is_empty());

    // Reject both `roles` and inline `allow`
    let both_yaml = r#"
roles:
  reader:
    allow:
      - methods: [GET]
        path_prefix: /v1/orders
identities:
  - name: svc
    roles: [reader]
    keys:
      - id: k1
        sha256: "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08"
    allow:
      - methods: [GET]
        path_prefix: /v1/extra
"#;
    assert!(matches!(
        parse_and_compile(both_yaml.as_bytes(), vec![], vec![], None),
        Err(ValidationError::AmbiguousIdentityPermissions(_))
    ));

    // Reject neither `roles` nor `allow`
    let neither_yaml = r#"
identities:
  - name: svc
    keys:
      - id: k1
        sha256: "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08"
"#;
    assert!(matches!(
        parse_and_compile(neither_yaml.as_bytes(), vec![], vec![], None),
        Err(ValidationError::MissingIdentityPermissions(_))
    ));

    // Reject unknown role
    let unknown_role = r#"
identities:
  - name: svc
    roles: [missing_role]
    keys:
      - id: k1
        sha256: "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08"
"#;
    assert!(matches!(
        parse_and_compile(unknown_role.as_bytes(), vec![], vec![], None),
        Err(ValidationError::UnknownRole { .. })
    ));

    // Reject empty roles list
    let empty_roles = r#"
roles:
  reader:
    allow:
      - methods: [GET]
        path_prefix: /v1
identities:
  - name: svc
    roles: []
    keys:
      - id: k1
        sha256: "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08"
"#;
    assert!(matches!(
        parse_and_compile(empty_roles.as_bytes(), vec![], vec![], None),
        Err(ValidationError::EmptyIdentityRoles(_))
    ));

    // Reject duplicate role reference on an identity
    let dup_role_ref = r#"
roles:
  reader:
    allow:
      - methods: [GET]
        path_prefix: /v1
identities:
  - name: svc
    roles: [reader, reader]
    keys:
      - id: k1
        sha256: "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08"
"#;
    assert!(matches!(
        parse_and_compile(dup_role_ref.as_bytes(), vec![], vec![], None),
        Err(ValidationError::DuplicateRoleReference { .. })
    ));

    // Reject empty role allow list, invalid role name, and cel inside role
    let empty_role_allow = r#"
roles:
  reader:
    allow: []
identities:
  - name: svc
    roles: [reader]
    keys:
      - id: k1
        sha256: "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08"
"#;
    assert!(matches!(
        parse_and_compile(empty_role_allow.as_bytes(), vec![], vec![], None),
        Err(ValidationError::EmptyRoleAllowRules(_))
    ));

    let bad_role_name = r#"
roles:
  BadRole:
    allow:
      - methods: [GET]
        path_prefix: /v1
identities:
  - name: svc
    roles: [BadRole]
    keys:
      - id: k1
        sha256: "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08"
"#;
    assert!(matches!(
        parse_and_compile(bad_role_name.as_bytes(), vec![], vec![], None),
        Err(ValidationError::InvalidRoleId(_, _))
    ));

    let cel_in_role = r#"
roles:
  reader:
    allow:
      - methods: [GET]
        path_prefix: /v1
        cel: "true"
identities:
  - name: svc
    roles: [reader]
    keys:
      - id: k1
        sha256: "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08"
"#;
    assert!(matches!(
        parse_and_compile(cel_in_role.as_bytes(), vec![], vec![], None),
        Err(ValidationError::CelFeatureDisabled { .. })
    ));
}
