mod conn_limit;
mod ingress;
mod lifecycle;
mod logger;
mod state;
mod supervisor;

use crate::conn_limit::ConnectionLimit;
use crate::ingress::{IngressProxy, ProxyLimits};
use crate::lifecycle::ShutdownController;
use crate::logger::{AuditLogger, log_stderr};
use crate::state::{CompiledPolicy, PolicyReloader, ProxyState, read_hmac_key_env};
use crate::supervisor::{
    ChildStdout, Event, StopWatch, SupervisedChild, signal_exit_code, spawn_signal_listener,
};
use clap::{Args, Parser, Subcommand};
use pingora::apps::HttpServerOptions;
use pingora::protocols::http::v2::server::default_h2_options;
use pingora::proxy::http_proxy;
use pingora::server::configuration::ServerConf;
use pingora::server::{RunArgs, Server};
use pingora::services::background::background_service;
use pingora::services::listening::Service;
use std::io::Read;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;
use std::sync::mpsc;
use std::time::Duration;
use vord_core::{
    Cidr, DEFAULT_MAX_TOKEN_BYTES, DEFAULT_MAX_URL_BYTES, PublicRoute, SecretToken,
    compute_hmac_sha256, compute_sha256,
};
use vord_policy::{
    FilePolicySource, NoopPolicyChangeHook, PolicySource, build_snapshot_summary,
    parse_and_compile, parse_public_route_arg, parse_trusted_proxy_arg,
};
use zeroize::Zeroizing;

#[derive(Parser)]
#[command(
    name = "vord",
    version,
    about = "Minimal security-focused ingress proxy and optional process supervisor"
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Validate policy, start Pingora ingress proxy, and optionally supervise a child binary.
    Run(RunArgsCli),
    /// Parse and validate policy.yaml strictly; exit 0 when valid.
    Validate(ValidateArgs),
    /// Read a raw token from stdin and print its lowercase 64-char hex digest.
    HashKey(HashKeyArgs),
}

#[derive(Args)]
struct RunArgsCli {
    #[arg(long)]
    config: PathBuf,

    #[arg(long, default_value = "0.0.0.0:8080")]
    listen: SocketAddr,

    #[arg(long, default_value = "127.0.0.1:8081")]
    upstream: SocketAddr,

    #[arg(long)]
    upstream_grpc: Option<SocketAddr>,

    #[arg(long = "public")]
    public_routes: Vec<String>,

    #[arg(long = "trusted-proxy")]
    trusted_proxies: Vec<String>,

    #[arg(long, default_value_t = 1000)]
    reload_interval_ms: u64,

    /// Total shutdown budget shared by request draining (at most half when supervising a
    /// child) and child termination before SIGKILL. Keep it below the orchestrator's stop
    /// timeout (Docker 10s, ECS stopTimeout 30s, Kubernetes terminationGracePeriodSeconds 30s).
    #[arg(long, default_value_t = 10)]
    drain_timeout_secs: u64,

    #[arg(long, default_value_t = DEFAULT_MAX_URL_BYTES)]
    max_url_bytes: usize,

    #[arg(long, default_value_t = DEFAULT_MAX_TOKEN_BYTES)]
    max_token_bytes: usize,

    #[arg(long)]
    max_body_bytes: Option<u64>,

    /// Maximum downstream connections served at once; more are closed right after accept.
    /// Keep it below the open-file limit (`ulimit -n`), leaving room for upstream connections.
    #[arg(long, default_value_t = 4096)]
    max_connections: usize,

    /// Seconds an idle HTTP/1.1 keep-alive connection waits for its next request.
    #[arg(long, default_value_t = 60)]
    keepalive_timeout_secs: u64,

    /// Answer `429 too_many_auth_failures` to requests carrying a token from a client IP
    /// (IPv6: its /64) with 15 or more failed authentications in the last 60 s. Only enable
    /// it when vord sees real client IPs (directly, or via `--trusted-proxy`): behind a load
    /// balancer without it, every client shares one IP and one attacker locks everyone out.
    #[arg(long)]
    auth_failure_lockout: bool,

    /// Keep vord dumpable (debugging only). By default vord sets `PR_SET_DUMPABLE=0`, so a
    /// supervised service running as the same user cannot read `/proc/<vord>/environ`
    /// (where `VORD_HMAC_KEY` lives) or attach a debugger to vord. This flag also lets
    /// same-user tools see `/proc/<vord>/fd`, which the soak test uses to watch for leaks.
    #[arg(long)]
    debuggable: bool,

    #[arg(long, default_value_t = 100)]
    h2_max_concurrent_streams: u32,

    #[arg(long, default_value_t = 65_536)]
    h2_max_header_list_bytes: u32,

    /// Where the supervised command's stdout goes: `stderr` (default) keeps vord's
    /// stdout a pure audit JSON stream; `inherit` shares stdout with the audit records.
    #[arg(long, value_enum, default_value_t = ChildStdoutArg::Stderr)]
    child_stdout: ChildStdoutArg,

    #[arg(last = true)]
    command: Vec<String>,
}

#[derive(Clone, Copy, clap::ValueEnum)]
enum ChildStdoutArg {
    Stderr,
    Inherit,
}

#[derive(Args)]
struct ValidateArgs {
    #[arg(long)]
    config: PathBuf,

    #[arg(long = "public")]
    public_routes: Vec<String>,

    #[arg(long = "trusted-proxy")]
    trusted_proxies: Vec<String>,
}

#[derive(Args)]
struct HashKeyArgs {
    /// Hash using HMAC-SHA-256 with VORD_HMAC_KEY instead of plain SHA-256.
    #[arg(long)]
    hmac: bool,
}

fn load_compiled_policy(
    config_path: &PathBuf,
    public_routes: Vec<PublicRoute>,
    trusted_proxies: Vec<Cidr>,
) -> Result<(CompiledPolicy, String), String> {
    let source = FilePolicySource::new(config_path);
    let payload = source
        .load_if_changed(None)
        .map_err(|e| e.to_string())?
        .ok_or_else(|| String::from("policy source returned empty payload"))?;

    let hmac_key = read_hmac_key_env();
    let model = parse_and_compile(
        &payload.bytes,
        public_routes,
        trusted_proxies,
        hmac_key.as_deref().map(Vec::as_slice),
    )
    .map_err(|e| e.to_string())?;

    let summary = build_snapshot_summary(payload.sha256_hex.clone(), &model);
    let sha256_hex = payload.sha256_hex;
    Ok((
        CompiledPolicy {
            model,
            hmac_key,
            summary,
        },
        sha256_hex,
    ))
}

fn parse_cli_routes_and_proxies(
    raw_public: &[String],
    raw_proxies: &[String],
) -> Result<(Vec<PublicRoute>, Vec<Cidr>), String> {
    let public_routes = raw_public
        .iter()
        .map(|raw| parse_public_route_arg(raw))
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| format!("invalid --public argument: {e}"))?;
    let trusted_proxies = raw_proxies
        .iter()
        .map(|raw| parse_trusted_proxy_arg(raw))
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| format!("invalid --trusted-proxy argument: {e}"))?;
    Ok((public_routes, trusted_proxies))
}

fn run_validate(args: ValidateArgs) -> ExitCode {
    let (public_routes, trusted_proxies) =
        match parse_cli_routes_and_proxies(&args.public_routes, &args.trusted_proxies) {
            Ok(v) => v,
            Err(err) => {
                log_stderr(&err);
                return ExitCode::from(1);
            }
        };

    match load_compiled_policy(&args.config, public_routes, trusted_proxies) {
        Ok((compiled, _)) => {
            log_stderr(&format!(
                "valid policy ({} identities)",
                compiled.summary.identity_count
            ));
            ExitCode::SUCCESS
        }
        Err(err) => {
            log_stderr(&format!("validation failed: {err}"));
            ExitCode::from(1)
        }
    }
}

fn run_hash_key(args: HashKeyArgs) -> ExitCode {
    let mut raw = Zeroizing::new(Vec::new());
    if let Err(err) = std::io::stdin().read_to_end(&mut raw) {
        log_stderr(&format!("failed to read token from stdin: {err}"));
        return ExitCode::from(1);
    }

    if raw.ends_with(b"\n") {
        raw.pop();
        if raw.ends_with(b"\r") {
            raw.pop();
        }
    }

    if raw.is_empty() {
        log_stderr("token from stdin must not be empty");
        return ExitCode::from(1);
    }

    let token = SecretToken::new(std::mem::take(&mut *raw));
    let digest = if args.hmac {
        let Some(hmac_key) = read_hmac_key_env() else {
            log_stderr("VORD_HMAC_KEY must be set when --hmac is used");
            return ExitCode::from(1);
        };
        match compute_hmac_sha256(hmac_key.as_slice(), &token) {
            Ok(d) => d,
            Err(err) => {
                log_stderr(&err.to_string());
                return ExitCode::from(1);
            }
        }
    } else {
        compute_sha256(&token)
    };

    println!("{}", hex::encode(digest.as_bytes()));
    ExitCode::SUCCESS
}

fn run_proxy(args: RunArgsCli) -> i32 {
    // Claim every termination signal before doing anything else: from here on no signal can
    // kill the proxy outright (orphaning a child) or be silently ignored when running as PID 1.
    let (events_tx, events_rx) = mpsc::channel::<Event>();
    if let Err(err) = spawn_signal_listener(events_tx.clone()) {
        log_stderr(&format!("failed to install signal handlers: {err}"));
        return 1;
    }

    // Before reading any secret or starting the child: a same-user child must not be able to
    // read vord's memory or /proc/<vord>/environ. The child gets a fresh dumpable flag at exec.
    if !args.debuggable
        && let Err(err) = nix::sys::prctl::set_dumpable(false)
    {
        log_stderr(&format!("failed to set PR_SET_DUMPABLE=0: {err}"));
        return 1;
    }

    if args.reload_interval_ms == 0 {
        log_stderr("--reload-interval-ms must be greater than 0");
        return 1;
    }
    // Pingora treats a keep-alive timeout of 0 as "forever", so 0 is not allowed.
    if args.keepalive_timeout_secs == 0 || args.max_connections == 0 {
        log_stderr("--keepalive-timeout-secs and --max-connections must be greater than 0");
        return 1;
    }
    if args.max_url_bytes == 0 || args.max_token_bytes == 0 {
        log_stderr("--max-url-bytes and --max-token-bytes must be greater than 0");
        return 1;
    }

    let (public_routes, trusted_proxies) =
        match parse_cli_routes_and_proxies(&args.public_routes, &args.trusted_proxies) {
            Ok(v) => v,
            Err(err) => {
                log_stderr(&err);
                return 1;
            }
        };

    let (compiled, initial_sha) =
        match load_compiled_policy(&args.config, public_routes.clone(), trusted_proxies.clone()) {
            Ok(res) => res,
            Err(err) => {
                log_stderr(&format!("startup policy error: {err}"));
                return 1;
            }
        };

    // Pingora retries a busy listen address for 30s with no visible output and then keeps
    // running without a listener. Probe the address first so a port still held (for example
    // by a previous instance that is draining) fails fast, before any child is spawned.
    if let Err(err) = std::net::TcpListener::bind(args.listen) {
        log_stderr(&format!("cannot listen on {}: {err}", args.listen));
        return 1;
    }

    if let Ok(Event::Signal(sig)) = events_rx.try_recv() {
        log_stderr(&format!("received {sig} during startup; exiting"));
        return signal_exit_code(sig);
    }

    let logger = AuditLogger::stdout();
    let state = Arc::new(ProxyState::new(compiled, logger.clone()));
    let upstream_grpc = args.upstream_grpc.unwrap_or(args.upstream);
    let limits = ProxyLimits {
        max_url_bytes: args.max_url_bytes,
        max_token_bytes: args.max_token_bytes,
        max_body_bytes: args.max_body_bytes,
        keepalive_timeout_secs: args.keepalive_timeout_secs,
        auth_failure_lockout: args.auth_failure_lockout,
        ..ProxyLimits::default()
    };

    let child = if args.command.is_empty() {
        None
    } else {
        match SupervisedChild::spawn(
            &args.command,
            match args.child_stdout {
                ChildStdoutArg::Stderr => ChildStdout::Stderr,
                ChildStdoutArg::Inherit => ChildStdout::Inherit,
            },
            events_tx.clone(),
        ) {
            Ok(child) => {
                log_stderr(&format!("supervising child process {}", child.pid()));
                Some(child)
            }
            Err(err) => {
                log_stderr(&format!("failed to spawn supervised command: {err}"));
                return 1;
            }
        }
    };

    let drain_budget = Duration::from_secs(args.drain_timeout_secs);
    // The shutdown controller decides when in-flight requests are drained and exits the
    // process itself; Pingora's fixed grace period is only a backstop that should never fire.
    let server_conf = ServerConf {
        grace_period_seconds: Some(args.drain_timeout_secs.saturating_add(5)),
        graceful_shutdown_timeout_seconds: Some(1),
        ..Default::default()
    };

    let mut server = Server::new_with_opt_and_conf(None, server_conf);
    server.bootstrap();

    let mut app = http_proxy(
        &server.configuration,
        IngressProxy::new(Arc::clone(&state), args.upstream, upstream_grpc, limits),
    );
    let mut server_opts = HttpServerOptions::default();
    server_opts.h2c = true;
    app.server_options = Some(server_opts);
    let mut h2_opts = default_h2_options();
    h2_opts.max_concurrent_streams(args.h2_max_concurrent_streams);
    h2_opts.max_header_list_size(args.h2_max_header_list_bytes);
    app.h2_options = Some(h2_opts);
    let mut proxy_service = Service::new(
        String::from("vord ingress"),
        ConnectionLimit::new(app, args.max_connections),
    );
    proxy_service.add_tcp(&args.listen.to_string());
    server.add_service(proxy_service);

    let reloader = PolicyReloader::new(
        Arc::clone(&state),
        FilePolicySource::new(&args.config),
        public_routes,
        trusted_proxies,
        Duration::from_millis(args.reload_interval_ms),
        initial_sha,
        Arc::new(NoopPolicyChangeHook),
    );
    server.add_service(background_service("policy_reloader", reloader));

    let (stop_tx, stop_watch) = StopWatch::channel();
    let phases = server.watch_execution_phase();
    let server_events = events_tx;
    if let Err(err) = std::thread::Builder::new()
        .name(String::from("pingora-server"))
        .spawn(move || {
            // Reports ProxyStopped even if `run` panics.
            let _notify = NotifyOnDrop(server_events);
            server.run(RunArgs {
                shutdown_signal: Box::new(stop_watch),
            });
        })
    {
        log_stderr(&format!("failed to start proxy server thread: {err}"));
        if let Some(child) = &child {
            child.signal_group(nix::sys::signal::Signal::SIGKILL);
        }
        return 1;
    }

    ShutdownController {
        events: events_rx,
        stop_tx,
        phases,
        child,
        in_flight: Arc::clone(&state.in_flight),
        logger,
        drain_budget,
    }
    .run()
}

struct NotifyOnDrop(mpsc::Sender<Event>);

impl Drop for NotifyOnDrop {
    fn drop(&mut self) {
        let _ = self.0.send(Event::ProxyStopped);
    }
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    match cli.command {
        Command::Validate(args) => run_validate(args),
        Command::HashKey(args) => run_hash_key(args),
        Command::Run(args) => {
            let code = run_proxy(args);
            let exit = u8::try_from(code).unwrap_or(1);
            ExitCode::from(exit)
        }
    }
}
