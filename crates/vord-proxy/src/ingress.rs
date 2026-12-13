use crate::state::{InFlightGuard, ProxyState, current_timestamp_ms};
use async_trait::async_trait;
use bytes::Bytes;
use pingora::http::ResponseHeader;
use pingora::prelude::*;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;
use vord_core::{
    AuthDecision, DenyReason, HttpMethod, IngressRequest, NoopPredicateEvaluator, Protocol,
    SecuritySignal, audit::AuditInput, audit::AuditRecord, evaluate_ingress_with_limits,
    resolve_client_ip,
};
use zeroize::Zeroizing;

/// Headers removed from every request before it is forwarded: the caller's credentials,
/// and the identity headers that only vord may set. Matching ignores `_` versus `-`
/// (see [`normalize_header_name`]).
const STRIPPED_HEADERS: [&str; 4] = [
    "authorization",
    "x-api-key",
    "x-caller-identity",
    "x-credential-id",
];

/// Identity headers that vord injects upstream; a client sending one is spoofing.
const IDENTITY_HEADERS: [&str; 2] = ["x-caller-identity", "x-credential-id"];

/// Headers that make common frameworks (Express, Rails/Rack, Symfony, ASP.NET) run a different
/// method than the request line. Method ACLs only see the request line, so these are rejected.
const METHOD_OVERRIDE_HEADERS: [&str; 3] = [
    "x-http-method-override",
    "x-http-method",
    "x-method-override",
];

/// Lowercases a header name and maps `_` to `-`. Upstreams built on CGI-style environments
/// (WSGI, Rack, PHP) cannot tell `X_Caller_Identity` from `X-Caller-Identity`, so every
/// security decision about header names compares the normalized form.
fn normalize_header_name(name: &str) -> String {
    name.bytes()
        .map(|b| {
            if b == b'_' {
                '-'
            } else {
                char::from(b.to_ascii_lowercase())
            }
        })
        .collect()
}

/// What the header names of one request mean for security, after normalization.
#[derive(Debug, Default, PartialEq, Eq)]
struct HeaderNameScan {
    /// Exact header names (as received) to remove before forwarding.
    to_strip: Vec<String>,
    /// The client sent an identity header vord injects, in any spelling.
    spoofed_identity: bool,
    /// The client sent a method-override header, in any spelling.
    method_override: bool,
}

fn scan_header_names<'a>(names: impl Iterator<Item = &'a str>) -> HeaderNameScan {
    let mut scan = HeaderNameScan::default();
    for name in names {
        let normalized = normalize_header_name(name);
        let normalized = normalized.as_str();
        if STRIPPED_HEADERS.contains(&normalized) && !scan.to_strip.iter().any(|n| n == name) {
            scan.to_strip.push(name.to_owned());
        }
        if IDENTITY_HEADERS.contains(&normalized) {
            scan.spoofed_identity = true;
        }
        if METHOD_OVERRIDE_HEADERS.contains(&normalized) {
            scan.method_override = true;
        }
    }
    scan
}

/// Configurable request limits and upstream timeouts for [`IngressProxy`].
#[derive(Clone, Copy, Debug)]
pub struct ProxyLimits {
    pub max_url_bytes: usize,
    pub max_token_bytes: usize,
    pub max_body_bytes: Option<u64>,
    pub upstream_connect_timeout: Duration,
    pub upstream_read_timeout: Duration,
    pub upstream_write_timeout: Duration,
    pub upstream_idle_timeout: Duration,
    /// How long an idle HTTP/1.1 keep-alive connection waits for its next request.
    pub keepalive_timeout_secs: u64,
    /// Refuse requests carrying a token from client IPs past the failed-authentication
    /// threshold (`429 too_many_auth_failures`) until their failures age out of the window.
    pub auth_failure_lockout: bool,
}

impl Default for ProxyLimits {
    fn default() -> Self {
        Self {
            max_url_bytes: vord_core::DEFAULT_MAX_URL_BYTES,
            max_token_bytes: vord_core::DEFAULT_MAX_TOKEN_BYTES,
            max_body_bytes: None,
            upstream_connect_timeout: Duration::from_secs(5),
            upstream_read_timeout: Duration::from_secs(30),
            upstream_write_timeout: Duration::from_secs(30),
            upstream_idle_timeout: Duration::from_secs(60),
            keepalive_timeout_secs: 60,
            auth_failure_lockout: false,
        }
    }
}

/// Per-request context carried across Pingora `ProxyHttp` phases.
pub struct RequestCtx {
    pub start_ms: u64,
    pub protocol: Protocol,
    pub method: String,
    pub path: String,
    pub client_ip: String,
    pub decision: &'static str,
    pub reason: Option<&'static str>,
    pub caller: Option<String>,
    pub key_id: Option<String>,
    pub signals: Vec<SecuritySignal>,
    pub denied_status: Option<u16>,
    pub body_bytes_seen: u64,
    /// Keeps this request counted as in flight until Pingora drops the context.
    _in_flight: InFlightGuard,
}

/// Pingora HTTP/1.1 + h2c gRPC ingress proxy backed by `vord-core`.
pub struct IngressProxy {
    pub state: Arc<ProxyState>,
    pub upstream: SocketAddr,
    pub upstream_grpc: SocketAddr,
    pub limits: ProxyLimits,
}

impl IngressProxy {
    /// Creates a new [`IngressProxy`] with explicit limits and timeouts.
    #[must_use]
    pub fn new(
        state: Arc<ProxyState>,
        upstream: SocketAddr,
        upstream_grpc: SocketAddr,
        limits: ProxyLimits,
    ) -> Self {
        Self {
            state,
            upstream,
            upstream_grpc,
            limits,
        }
    }
}

/// Reads a header expected to appear at most once, returning `Err(())` on duplicates or non-UTF-8.
fn single_header_str(session: &Session, name: &str) -> std::result::Result<Option<String>, ()> {
    let mut values = session.req_header().headers.get_all(name).iter();
    let Some(first) = values.next() else {
        return Ok(None);
    };
    if values.next().is_some() {
        return Err(());
    }
    first.to_str().map(|s| Some(s.to_owned())).map_err(|_| ())
}

/// Joins all values of a repeatable header (such as `x-forwarded-for`) in wire order.
fn joined_header_str(session: &Session, name: &str) -> std::result::Result<Option<String>, ()> {
    let mut out = String::new();
    for val in session.req_header().headers.get_all(name) {
        let s = val.to_str().map_err(|_| ())?;
        if !out.is_empty() {
            out.push_str(", ");
        }
        out.push_str(s);
    }
    if out.is_empty() {
        Ok(None)
    } else {
        Ok(Some(out))
    }
}

fn detect_protocol(session: &Session, content_type: Option<&str>) -> Protocol {
    if !session.is_http2() {
        return Protocol::Http1;
    }
    let Some(ct) = content_type else {
        return Protocol::Http1;
    };
    let trimmed = ct.trim();
    if trimmed.len() < 16 || !trimmed[..16].eq_ignore_ascii_case("application/grpc") {
        return Protocol::Http1;
    }
    match trimmed.as_bytes().get(16) {
        None | Some(b';' | b'+') => Protocol::Grpc,
        Some(_) => Protocol::Http1,
    }
}

const fn map_http_status_to_grpc_code(status: u16) -> &'static str {
    match status {
        400 => "3",       // INVALID_ARGUMENT
        401 => "16",      // UNAUTHENTICATED
        403 => "7",       // PERMISSION_DENIED
        413 | 429 => "8", // RESOURCE_EXHAUSTED
        414 => "3",       // INVALID_ARGUMENT
        _ => "13",        // INTERNAL
    }
}

async fn write_deny_response(
    session: &mut Session,
    protocol: Protocol,
    status: u16,
    reason: DenyReason,
) -> Result<()> {
    let client_msg = reason.client_error_str();
    match protocol {
        Protocol::Http1 => {
            session.set_keepalive(None);
            let body = Bytes::from(format!(r#"{{"error":"{client_msg}"}}"#));
            let mut resp = ResponseHeader::build(status, Some(3))?;
            resp.insert_header("content-type", "application/json")?;
            resp.insert_header("content-length", body.len().to_string())?;
            resp.insert_header("connection", "close")?;
            session.write_response_header(Box::new(resp), false).await?;
            session.write_response_body(Some(body), true).await?;
        }
        Protocol::Grpc => {
            // gRPC Trailers-Only error response over HTTP/2.
            let mut resp = ResponseHeader::build(200, Some(3))?;
            resp.insert_header("content-type", "application/grpc")?;
            resp.insert_header("grpc-status", map_http_status_to_grpc_code(status))?;
            resp.insert_header("grpc-message", client_msg)?;
            session.write_response_header(Box::new(resp), true).await?;
        }
    }
    Ok(())
}

#[async_trait]
impl ProxyHttp for IngressProxy {
    type CTX = RequestCtx;

    fn new_ctx(&self) -> Self::CTX {
        RequestCtx {
            start_ms: current_timestamp_ms().0,
            protocol: Protocol::Http1,
            method: String::new(),
            path: String::new(),
            client_ip: String::new(),
            decision: "deny",
            reason: None,
            caller: None,
            key_id: None,
            signals: Vec::new(),
            denied_status: None,
            body_bytes_seen: 0,
            _in_flight: self.state.in_flight.enter(),
        }
    }

    async fn request_filter(&self, session: &mut Session, ctx: &mut Self::CTX) -> Result<bool> {
        let wall_now = current_timestamp_ms();
        let mono_now = self.state.monotonic_ms();
        ctx.start_ms = wall_now.0;

        // Pingora keeps idle HTTP/1.1 connections open forever by default; bound them.
        // (Deny responses below switch keep-alive off again; no-op for HTTP/2.)
        session.set_keepalive(Some(self.limits.keepalive_timeout_secs));

        let method_raw = session.req_header().method.as_str().to_string();
        ctx.method = method_raw.clone();

        let raw_path_bytes = session.req_header().raw_path().to_vec();
        let raw_path_utf8 = std::str::from_utf8(&raw_path_bytes).map(str::to_owned);
        ctx.path = String::from_utf8_lossy(&raw_path_bytes).into_owned();

        let content_type = single_header_str(session, "content-type");
        let protocol = match &content_type {
            Ok(ct) => detect_protocol(session, ct.as_deref()),
            Err(()) => {
                if session.is_http2() {
                    Protocol::Grpc
                } else {
                    Protocol::Http1
                }
            }
        };
        ctx.protocol = protocol;

        let header_scan = scan_header_names(
            session
                .req_header()
                .headers
                .keys()
                .map(http::HeaderName::as_str),
        );
        let has_spoofed_identity_header = header_scan.spoofed_identity;
        if has_spoofed_identity_header {
            ctx.signals.push(SecuritySignal::IdentityHeaderSpoof);
        }

        let authorization =
            single_header_str(session, "authorization").map(|opt| opt.map(Zeroizing::new));
        let x_api_key = single_header_str(session, "x-api-key").map(|opt| opt.map(Zeroizing::new));
        let xff_header = joined_header_str(session, "x-forwarded-for");
        let content_length_header = single_header_str(session, "content-length");

        // Unconditionally strip auth and identity headers even for --public or denied routes.
        // Every spelling counts (`X_Caller_Identity`, `x-api_key`, ...).
        let req_header = session.req_header_mut();
        for name in &header_scan.to_strip {
            req_header.remove_header(name.as_str());
        }

        // Fail closed if peer address is missing or non-inet (never silently treat as 127.0.0.1).
        let Some(peer_ip) = session
            .client_addr()
            .and_then(|addr| addr.as_inet())
            .map(SocketAddr::ip)
        else {
            ctx.client_ip = String::from("unknown");
            ctx.decision = "deny";
            ctx.reason = Some(DenyReason::MissingPeerAddr.as_str());
            ctx.denied_status = Some(403);
            write_deny_response(session, protocol, 403, DenyReason::MissingPeerAddr).await?;
            return Ok(true);
        };

        let compiled = self.state.policy.load();
        let xff_slice = match &xff_header {
            Ok(v) => v.as_deref(),
            Err(()) => {
                ctx.client_ip = vord_core::canonicalize_ip(peer_ip).to_string();
                ctx.decision = "deny";
                ctx.reason = Some(DenyReason::InvalidRequest.as_str());
                ctx.denied_status = Some(400);
                write_deny_response(session, protocol, 400, DenyReason::InvalidRequest).await?;
                return Ok(true);
            }
        };
        let resolved_ip = resolve_client_ip(peer_ip, xff_slice, &compiled.model.trusted_proxies);
        ctx.client_ip = resolved_ip.to_string();

        // Reject duplicate or non-UTF-8 content-type, authorization, x-api-key, or content-length headers.
        let (Ok(auth_val), Ok(api_key_val), Ok(_), Ok(cl_val)) = (
            authorization,
            x_api_key,
            content_type,
            content_length_header,
        ) else {
            ctx.decision = "deny";
            ctx.reason = Some(DenyReason::InvalidRequest.as_str());
            ctx.denied_status = Some(400);
            write_deny_response(session, protocol, 400, DenyReason::InvalidRequest).await?;
            return Ok(true);
        };

        // Reject invalid UTF-8 raw request targets instead of rewriting with lossy replacement chars.
        let Ok(raw_path_str) = raw_path_utf8 else {
            ctx.signals.push(SecuritySignal::PathTraversalAttempt);
            ctx.decision = "deny";
            ctx.reason = Some(DenyReason::PathTraversal.as_str());
            ctx.denied_status = Some(400);
            write_deny_response(session, protocol, 400, DenyReason::PathTraversal).await?;
            return Ok(true);
        };

        if header_scan.method_override {
            ctx.decision = "deny";
            ctx.reason = Some(DenyReason::InvalidRequest.as_str());
            ctx.denied_status = Some(400);
            write_deny_response(session, protocol, 400, DenyReason::InvalidRequest).await?;
            return Ok(true);
        }

        // Opt-in lockout: once an IP crosses the failed-authentication threshold, stop checking
        // its tokens at all, so further guesses learn nothing until the failures age out.
        let presents_token = auth_val.is_some() || api_key_val.is_some();
        if self.limits.auth_failure_lockout
            && presents_token
            && self.state.is_auth_locked_out(resolved_ip, mono_now)
        {
            ctx.signals.push(SecuritySignal::AuthBruteforce);
            ctx.decision = "deny";
            ctx.reason = Some(DenyReason::TooManyAuthFailures.as_str());
            ctx.denied_status = Some(429);
            write_deny_response(session, protocol, 429, DenyReason::TooManyAuthFailures).await?;
            return Ok(true);
        }

        let Ok(parsed_method) = HttpMethod::parse(&method_raw) else {
            ctx.decision = "deny";
            ctx.reason = Some(DenyReason::InvalidMethod.as_str());
            ctx.denied_status = Some(400);
            write_deny_response(session, protocol, 400, DenyReason::InvalidMethod).await?;
            return Ok(true);
        };

        let req = IngressRequest {
            now: wall_now,
            peer_ip,
            xff_header: xff_slice,
            method: &parsed_method,
            raw_path: &raw_path_str,
            protocol,
            authorization: auth_val.as_deref().map(String::as_str),
            x_api_key: api_key_val.as_deref().map(String::as_str),
            has_spoofed_identity_header,
        };

        let mut outcome = evaluate_ingress_with_limits(
            &compiled.model,
            compiled.hmac_key.as_deref().map(Vec::as_slice),
            &req,
            &NoopPredicateEvaluator,
            self.limits.max_url_bytes,
            self.limits.max_token_bytes,
        );

        ctx.client_ip = outcome.client_ip.to_string();
        if let Some(ref norm_path) = outcome.normalized_path {
            ctx.path = norm_path.clone();
        }

        // Apply sliding-window anomaly detectors and per-key rate limiting using monotonic clock.
        match &outcome.decision {
            AuthDecision::Deny { status: 401, .. } => {
                if self.state.record_401(outcome.client_ip, mono_now) {
                    outcome.signals.push(SecuritySignal::AuthBruteforce);
                }
            }
            AuthDecision::Deny {
                status: 403,
                identity: Some(id),
                key_id: Some(kid),
                ..
            } => {
                if self.state.record_403(id, kid, mono_now) {
                    outcome.signals.push(SecuritySignal::PrivilegeProbing);
                }
            }
            AuthDecision::AllowAuthenticated {
                identity,
                key_id,
                rate_limit_rps,
                ..
            } if !self
                .state
                .check_rate_limit(identity, key_id, *rate_limit_rps, mono_now) =>
            {
                outcome.signals.push(SecuritySignal::RateLimitExceeded);
                outcome.decision = AuthDecision::Deny {
                    status: 429,
                    reason: DenyReason::RateLimitExceeded,
                    identity: Some(identity.clone()),
                    key_id: Some(key_id.clone()),
                };
            }
            _ => {}
        }

        ctx.signals = outcome.signals;

        // Enforce Content-Length fast path for --max-body-bytes on allowed requests.
        if let Some(max_body) = self.limits.max_body_bytes
            && matches!(
                outcome.decision,
                AuthDecision::AllowPublic { .. } | AuthDecision::AllowAuthenticated { .. }
            )
            && let Some(ref cl) = cl_val
            && let Ok(declared_len) = cl.trim().parse::<u64>()
            && declared_len > max_body
        {
            if let AuthDecision::AllowAuthenticated {
                identity, key_id, ..
            } = outcome.decision
            {
                ctx.caller = Some(identity.as_str().to_string());
                ctx.key_id = Some(key_id.as_str().to_string());
            }
            ctx.decision = "deny";
            ctx.reason = Some(DenyReason::PayloadTooLarge.as_str());
            ctx.denied_status = Some(413);
            write_deny_response(session, protocol, 413, DenyReason::PayloadTooLarge).await?;
            return Ok(true);
        }

        match outcome.decision {
            AuthDecision::AllowPublic { .. } => {
                ctx.decision = "allow";
                ctx.reason = None;
                Ok(false)
            }
            AuthDecision::AllowAuthenticated {
                identity, key_id, ..
            } => {
                ctx.decision = "allow";
                ctx.reason = None;
                ctx.caller = Some(identity.as_str().to_string());
                ctx.key_id = Some(key_id.as_str().to_string());
                let req_header = session.req_header_mut();
                req_header.insert_header("x-caller-identity", identity.as_str())?;
                req_header.insert_header("x-credential-id", key_id.as_str())?;
                Ok(false)
            }
            AuthDecision::Deny {
                status,
                reason,
                identity,
                key_id,
            } => {
                ctx.decision = "deny";
                ctx.reason = Some(reason.as_str());
                ctx.caller = identity.map(|i| i.as_str().to_string());
                ctx.key_id = key_id.map(|k| k.as_str().to_string());
                ctx.denied_status = Some(status);
                write_deny_response(session, protocol, status, reason).await?;
                Ok(true)
            }
        }
    }

    async fn request_body_filter(
        &self,
        session: &mut Session,
        body: &mut Option<Bytes>,
        _end_of_stream: bool,
        ctx: &mut Self::CTX,
    ) -> Result<()> {
        let Some(max_body) = self.limits.max_body_bytes else {
            return Ok(());
        };
        let Some(chunk) = body.as_ref() else {
            return Ok(());
        };
        ctx.body_bytes_seen = ctx.body_bytes_seen.saturating_add(chunk.len() as u64);
        if ctx.body_bytes_seen > max_body {
            ctx.decision = "deny";
            ctx.reason = Some(DenyReason::PayloadTooLarge.as_str());
            ctx.denied_status = Some(413);
            if session.response_written().is_none() {
                let _ =
                    write_deny_response(session, ctx.protocol, 413, DenyReason::PayloadTooLarge)
                        .await;
            }
            return Err(Error::new_str("payload_too_large"));
        }
        Ok(())
    }

    async fn upstream_peer(
        &self,
        _session: &mut Session,
        ctx: &mut Self::CTX,
    ) -> Result<Box<HttpPeer>> {
        let addr = match ctx.protocol {
            Protocol::Grpc => self.upstream_grpc,
            Protocol::Http1 => self.upstream,
        };
        let mut peer = Box::new(HttpPeer::new(addr, false, String::new()));
        peer.options.connection_timeout = Some(self.limits.upstream_connect_timeout);
        peer.options.read_timeout = Some(self.limits.upstream_read_timeout);
        peer.options.write_timeout = Some(self.limits.upstream_write_timeout);
        peer.options.idle_timeout = Some(self.limits.upstream_idle_timeout);
        match ctx.protocol {
            Protocol::Grpc => peer.options.set_http_version(2, 2),
            Protocol::Http1 => peer.options.set_http_version(1, 1),
        }
        Ok(peer)
    }

    async fn logging(&self, session: &mut Session, e: Option<&Error>, ctx: &mut Self::CTX) {
        let now = current_timestamp_ms().0;
        let duration_ms = now.saturating_sub(ctx.start_ms);
        let status = ctx
            .denied_status
            .or_else(|| session.response_written().map(|r| r.status.as_u16()))
            .unwrap_or(502);

        let mut reason = ctx.reason;
        let mut decision = ctx.decision;
        if e.is_some() && ctx.denied_status.is_none() && status >= 500 {
            decision = "deny";
            reason = Some("upstream_error");
        }
        let is_allow = decision == "allow";
        let client_ip = if ctx.client_ip.is_empty() {
            session
                .client_addr()
                .and_then(|a| a.as_inet())
                .map_or_else(|| String::from("unknown"), |sa| sa.ip().to_string())
        } else {
            ctx.client_ip.clone()
        };

        let record = AuditRecord::ingress(AuditInput {
            ts_ms: ctx.start_ms,
            is_allow,
            reason,
            caller: ctx.caller.clone(),
            key_id: ctx.key_id.clone(),
            client_ip,
            method: ctx.method.clone(),
            path: ctx.path.clone(),
            protocol: ctx.protocol,
            status,
            duration_ms,
            security_signals: ctx.signals.clone(),
        });
        self.state.logger.emit(&record);
    }
}
