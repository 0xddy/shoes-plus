mod address;
mod anytls;
mod async_stream;
mod buf_reader;
mod certificates;
mod client_proxy_chain;
mod client_proxy_selector;
mod config;
mod copy_bidirectional;
mod copy_bidirectional_message;
mod crypto;
mod dns;
#[cfg(target_os = "linux")]
mod splice;
// NOTE(shoes-engine): the binary only reaches the config-file half of this module,
// so the parts meant for an embedding control plane read as dead here. They are
// exercised by the library target and by this module's own tests.
#[allow(dead_code, unused_imports)]
mod dynamic;
mod file_watcher;
mod h2mux;
mod http2;
mod http_handler;
mod hysteria2;
mod hysteria2_client;
mod hysteria2_masquerade;
mod hysteria2_obfs;
mod hysteria2_server;
#[cfg(unix)]
mod ip_stack;
mod logging;
mod mixed_handler;
mod naiveproxy;
mod option_util;
mod port_forward_handler;
mod prepend_stream;
mod quic_server;
mod quic_stream;
mod reality;
mod reality_client_handler;
mod replay_filter;
mod resolver;
mod resources;
mod routing;
mod rustls_config_util;
mod rustls_connection_util;
mod shadow_tls;
mod shadowsocks;
mod slide_buffer;
mod snell;
mod socket_util;
mod socks5_udp_relay;
mod socks_handler;
mod stream_reader;
mod sync_adapter;
mod tcp;
mod thread_util;
mod tls_client_handler;
mod tls_server_handler;
mod trojan_handler;
mod tuic_server;
#[cfg(unix)]
mod tun;
mod udp_message_stream;
mod uot;
mod util;
mod uuid_util;
mod vless;
mod vmess;
mod websocket;
#[cfg(unix)]
mod wireguard;
mod xhttp;
mod xudp;

#[cfg(not(any(target_env = "msvc", target_os = "ios", target_os = "android")))]
use tikv_jemallocator::Jemalloc;

#[cfg(not(any(target_env = "msvc", target_os = "ios", target_os = "android")))]
#[global_allocator]
static GLOBAL: Jemalloc = Jemalloc;

use aws_lc_rs::rand::{SecureRandom, SystemRandom};
use base64::engine::{Engine as _, general_purpose::STANDARD};
use log::debug;

use tokio::runtime::Builder;

use crate::reality::generate_keypair;
use crate::shadowsocks::ShadowsocksCipher;
use crate::thread_util::set_num_threads;
use tcp::*;

#[cfg(unix)]
struct ShutdownSignals {
    interrupt: tokio::signal::unix::Signal,
    terminate: tokio::signal::unix::Signal,
}

#[cfg(unix)]
impl ShutdownSignals {
    fn new() -> std::io::Result<Self> {
        use tokio::signal::unix::{SignalKind, signal};
        Ok(Self {
            interrupt: signal(SignalKind::interrupt())?,
            terminate: signal(SignalKind::terminate())?,
        })
    }

    async fn recv(&mut self) {
        tokio::select! {
            _ = self.interrupt.recv() => {},
            _ = self.terminate.recv() => {},
        }
    }
}

#[cfg(windows)]
struct ShutdownSignals(tokio::signal::windows::CtrlC);

#[cfg(windows)]
impl ShutdownSignals {
    fn new() -> std::io::Result<Self> {
        tokio::signal::windows::ctrl_c().map(Self)
    }
    async fn recv(&mut self) {
        self.0.recv().await;
    }
}

struct ReloadSignal {
    #[cfg(unix)]
    signal: tokio::signal::unix::Signal,
}

impl ReloadSignal {
    fn new() -> std::io::Result<Self> {
        Ok(Self {
            #[cfg(unix)]
            signal: tokio::signal::unix::signal(tokio::signal::unix::SignalKind::hangup())?,
        })
    }

    async fn recv(&mut self) {
        #[cfg(unix)]
        {
            self.signal.recv().await;
        }
        #[cfg(not(unix))]
        std::future::pending::<()>().await;
    }
}

struct CliGeneration {
    certificates: certificates::Registry,
    limits: Option<config::GlobalLimits>,
    servers: Vec<config::Config>,
    dns: dns::DnsRegistry,
}

impl CliGeneration {
    async fn start(&mut self) -> std::io::Result<Vec<RunningServer>> {
        self.certificates.bind_pending().await?;
        resources::configure_optional(self.limits)?;
        let mut listeners = Vec::new();
        for server in &self.servers {
            let (settings, tcp) = match server {
                config::Config::Server(s) => {
                    (s.dns.as_ref(), s.transport == config::Transport::Tcp)
                }
                config::Config::TunServer(t) => (t.dns.as_ref(), false),
                _ => unreachable!("validated server"),
            };
            let resolver = self.dns.get_for_server(settings);
            match tcp_server::start_servers_with_users(server.clone(), resolver, None).await {
                Ok(handle) => listeners.push(RunningServer { handle, tcp }),
                Err(error) => {
                    stop_listeners(&mut listeners, std::time::Duration::ZERO).await;
                    return Err(error);
                }
            }
        }
        self.certificates.start().await;
        Ok(listeners)
    }
}

struct RunningServer {
    handle: dynamic::ServerHandle,
    tcp: bool,
}

async fn stop_listeners(listeners: &mut Vec<RunningServer>, grace: std::time::Duration) {
    for server in listeners.iter() {
        if server.tcp && !grace.is_zero() {
            server.handle.stop_accepting();
        } else {
            server.handle.hard_stop();
        }
    }
    for server in listeners.drain(..) {
        server
            .handle
            .shutdown(std::time::Duration::from_millis(500))
            .await;
        if server.tcp && !grace.is_zero() {
            tokio::spawn(async move {
                tokio::time::sleep(grace).await;
                server.handle.hard_stop();
            });
        }
    }
}

async fn run_configs(paths: Vec<String>, no_reload: bool, dry_run: bool) -> std::io::Result<()> {
    let mut snapshot = if no_reload {
        Some(config::load_configs(&paths).await?)
    } else {
        None
    };
    let (changes, mut events) = tokio::sync::mpsc::channel(1);
    let config_paths = if no_reload { Vec::new() } else { paths.clone() };
    let mut watch_paths = config_paths.clone();
    watch_paths.sort();
    watch_paths.dedup();
    let mut watcher = if dry_run || watch_paths.is_empty() {
        None
    } else {
        Some(file_watcher::watch(&watch_paths, changes.clone())?)
    };
    let mut pending_watcher = None;
    let mut active: Option<CliGeneration> = None;
    let mut listeners = Vec::new();
    let policy = dns::PolicyStateRegistry::default();
    let mut stop = ShutdownSignals::new()?;
    let mut hup = ReloadSignal::new()?;
    loop {
        // Register newly discovered certificate parents before re-reading their
        // contents. Keep the previous watcher alive until its successor is ready.
        let prepared = async {
            let mut raw = match &snapshot {
                Some(frozen) => frozen.clone(),
                None => config::load_configs(&paths).await?,
            };
            let paths_for = |files: Vec<std::path::PathBuf>| {
                let mut watched = config_paths.clone();
                if !no_reload {
                    watched.extend(files.into_iter().map(|path| path.to_string_lossy().into_owned()));
                }
                watched.sort();
                watched.dedup();
                watched
            };
            let candidate_paths = paths_for(config::pem_candidate_dependencies(&mut raw)?);
            if !dry_run && candidate_paths != watch_paths
                && pending_watcher.as_ref().is_none_or(|(paths, _)| paths != &candidate_paths)
            {
                match file_watcher::watch(&candidate_paths, changes.clone()) {
                    Ok(next) => {
                        pending_watcher = Some((candidate_paths, next));
                        return Ok(None);
                    }
                    Err(error) if watcher.is_some() => {
                        log::warn!("Could not extend config watcher: {error}. Retaining previous subscriptions");
                    }
                    Err(error) => return Err(error),
                }
            }
            let reload_paths = paths_for(config::pem_reload_dependencies(&mut raw)?);
            let (inputs, _) = config::convert_cert_paths(raw).await?;
            let mut validated = config::create_server_configs(inputs)?;
            for config in &validated.configs {
                if let config::Config::Server(server) = config { certificates::preflight(server)?; }
            }
            if dry_run {
                return Ok(None);
            }
            let replacement = if reload_paths != watch_paths {
                match file_watcher::watch(&reload_paths, changes.clone()) {
                    Ok(watch) => Some((reload_paths, watch)),
                    Err(error) if watcher.is_some() => {
                        log::warn!("Could not replace config watcher: {error}. Retaining previous subscriptions");
                        None
                    }
                    Err(error) => return Err(error),
                }
            } else {
                None
            };
            let certificates = certificates::Registry::prepare_with_retiring(&mut validated,
                active.as_ref().map(|old| &old.certificates),
                active.as_ref().map_or(&[], |old| old.servers.as_slice())).await?;
            let dns =
                dns::build_dns_registry_with_policy_state(validated.dns_groups, &policy).await?;
            Ok(Some((CliGeneration {
                certificates,
                limits: validated.global_limits,
                servers: validated.configs,
                dns,
            }, replacement)))
        }
        .await;
        match prepared {
            Ok(None) if dry_run => {
                println!("Configuration validated successfully.");
                return Ok(());
            }
            Ok(None) => continue,
            Ok(Some((mut next, replacement))) => {
                let grace = std::time::Duration::from_secs(
                    next.limits.unwrap_or_default().reload_grace_secs,
                );
                stop_listeners(&mut listeners, grace).await;
                if let Some(old) = &active {
                    old.certificates.retire_unused(&next.certificates).await;
                }
                match next.start().await {
                    Ok(started) => {
                        pending_watcher = None;
                        if let Some((paths, next)) = replacement {
                            watch_paths = paths;
                            watcher = Some(next);
                        }
                        listeners = started;
                        active = Some(next);
                    }
                    Err(error) => match active.as_mut() {
                        Some(old) => {
                            log::error!("Reload failed: {error}. Restoring previous listeners");
                            drop(next);
                            listeners = old.start().await?;
                        }
                        None => return Err(error),
                    },
                }
            }
            Err(error) if active.is_some() => log::error!("Reload failed: {error}"),
            Err(error) => return Err(error),
        }
        tokio::select! {
            _ = stop.recv() => { stop_listeners(&mut listeners,std::time::Duration::ZERO).await; return Ok(()); }
            _ = hup.recv() => {
                if no_reload {
                    match config::load_configs(&paths).await {
                        Ok(configs) => snapshot=Some(configs),
                        Err(error) => { log::error!("Could not reread config: {error}"); }
                    }
                }
            }
            _ = events.recv(), if watcher.is_some() || pending_watcher.is_some() => {
                tokio::select! {
                    _ = stop.recv() => { stop_listeners(&mut listeners,std::time::Duration::ZERO).await; return Ok(()); }
                    _ = file_watcher::debounce(&mut events,std::time::Duration::from_secs(5)) => {}
                }
            }
        }
    }
}

fn print_usage_and_exit(arg0: String) {
    eprintln!("{arg0} [OPTIONS] <config.yaml> [config.yaml...]");
    eprintln!();
    eprintln!("OPTIONS:");
    eprintln!("    -t, --threads NUM    Set the number of worker threads (default: CPU count)");
    eprintln!(
        "    -l, --log-file PATH  Log to file (repeatable; \"-\" means stderr; default: stderr)"
    );
    eprintln!("    -d, --dry-run        Parse the config and exit");
    eprintln!("    --no-reload          Disable automatic config reloading on file changes");
    eprintln!("    -V, --version        Print version information and exit");
    eprintln!();
    eprintln!("COMMANDS:");
    eprintln!(
        "    generate-reality-mldsa65-keypair               Generate REALITY ML-DSA-65 seed and verification key"
    );
    eprintln!(
        "    generate-vless-encryption [--auth x25519|mlkem768] [--mode native|xorpub|random] [--rtt 0rtt|1rtt] [--lifetime range]"
    );
    eprintln!(
        "    generate-reality-keypair                       Generate a new Reality X25519 keypair"
    );
    eprintln!("    generate-shadowsocks-2022-password <cipher>    Generate a Shadowsocks password");
    eprintln!(
        "    generate-vless-user-id                         Generate a random VLESS/VMESS user ID (UUID v4)"
    );
    std::process::exit(1);
}

fn main() {
    let mut args: Vec<String> = std::env::args().collect();
    let arg0 = args.remove(0);
    let mut num_threads = 0usize;
    let mut dry_run = false;
    let mut no_reload = false;
    let mut log_files: Vec<String> = Vec::new();

    while args
        .first()
        .is_some_and(|arg| arg.starts_with('-') || matches!(arg.as_str(), "check" | "version"))
    {
        if args[0] == "--threads" || args[0] == "-t" {
            args.remove(0);
            if args.is_empty() {
                eprintln!("Missing threads argument.");
                print_usage_and_exit(arg0);
                return;
            }
            num_threads = match args.remove(0).parse::<usize>() {
                Ok(n) => n,
                Err(e) => {
                    eprintln!("Invalid thread count: {e}");
                    print_usage_and_exit(arg0);
                    return;
                }
            };
        } else if args[0] == "--log-file" || args[0] == "-l" {
            args.remove(0);
            if args.is_empty() {
                eprintln!("Missing log-file argument.");
                print_usage_and_exit(arg0);
                return;
            }
            log_files.push(args.remove(0));
        } else if matches!(args[0].as_str(), "--dry-run" | "-d" | "check") {
            args.remove(0);
            dry_run = true;
        } else if args[0] == "--no-reload" {
            args.remove(0);
            no_reload = true;
        } else if matches!(args[0].as_str(), "--version" | "-V" | "version") {
            println!("shoes {}", env!("CARGO_PKG_VERSION"));
            return;
        } else {
            eprintln!("Invalid argument: {}", args[0]);
            print_usage_and_exit(arg0);
            return;
        }
    }

    let directives = logging::resolve_directives();
    let mut writers: Vec<Box<dyn logging::LogWriter>> = Vec::new();

    if log_files.is_empty() || log_files.iter().any(|p| p == "-") {
        writers.push(Box::new(logging::StderrWriter));
    }
    for path in &log_files {
        if path == "-" {
            continue;
        }
        match logging::FileLogWriter::new(path) {
            Ok(w) => writers.push(Box::new(w)),
            Err(e) => {
                eprintln!("Failed to open log file {path}: {e}");
                std::process::exit(1);
            }
        }
    }

    logging::init_multi_logger(writers, directives);

    if args
        .first()
        .is_some_and(|s| s == "generate-vless-encryption")
    {
        match crate::vless::encryption::generator::generate(&args[1..]) {
            Ok((encryption, decryption)) => {
                println!("encryption: {encryption}");
                println!("decryption: {}", *decryption);
            }
            Err(error) => {
                eprintln!("VLESS encryption generation failed: {error}");
                std::process::exit(1);
            }
        }
        return;
    }
    if args
        .first()
        .is_some_and(|s| s == "generate-reality-mldsa65-keypair")
    {
        match crate::reality::generate_mldsa65_keypair() {
            Ok((seed, verify)) => {
                println!("mldsa65_seed: {seed}");
                println!("mldsa65_verify: {verify}");
            }
            Err(error) => {
                eprintln!("REALITY key generation failed: {error}");
                std::process::exit(1);
            }
        }
        return;
    }
    if args.iter().any(|s| s == "generate-reality-keypair") {
        let (private_key, public_key) = generate_keypair().unwrap();
        println!(
            "--------------------------------------------------------------------------------"
        );
        println!("REALITY private key: {}", private_key);
        println!("REALITY public key: {}", public_key);
        println!(
            "--------------------------------------------------------------------------------"
        );
        return;
    }

    if let Some(pos) = args
        .iter()
        .position(|s| s == "generate-shadowsocks-2022-password")
    {
        let cipher = args.get(pos + 1).map(|s| s.as_str());
        match cipher {
            Some(c) => {
                // Strip 2022-blake3- prefix if present for cipher lookup
                let base_cipher = match c.strip_prefix("2022-blake3-") {
                    Some(b) => b,
                    None => {
                        eprintln!(
                            "Password generation is only necessary for shadowsocks 2022 ciphers."
                        );
                        std::process::exit(1);
                    }
                };
                match ShadowsocksCipher::try_from(base_cipher) {
                    Ok(cipher) => {
                        let rng = SystemRandom::new();
                        let mut key_bytes = vec![0u8; cipher.key_len()];
                        rng.fill(&mut key_bytes).expect("RNG failed");
                        let password = STANDARD.encode(&key_bytes);
                        println!(
                            "--------------------------------------------------------------------------------"
                        );
                        println!("Cipher: {}", c);
                        println!("Password: {}", password);
                        println!(
                            "--------------------------------------------------------------------------------"
                        );
                    }
                    Err(_) => {
                        eprintln!("Unknown cipher: {}", c);
                        eprintln!("Supported shadowsocks 2022 ciphers:");
                        eprintln!("  2022-blake3-aes-128-gcm");
                        eprintln!("  2022-blake3-aes-256-gcm");
                        eprintln!("  2022-blake3-chacha20-poly1305");
                        std::process::exit(1);
                    }
                }
            }
            None => {
                eprintln!(
                    "Usage: {} generate-shadowsocks-2022-password <cipher>",
                    arg0
                );
                eprintln!("Supported shadowsocks 2022 ciphers:");
                eprintln!("  2022-blake3-aes-128-gcm");
                eprintln!("  2022-blake3-aes-256-gcm");
                eprintln!("  2022-blake3-chacha20-poly1305");
                std::process::exit(1);
            }
        }
        return;
    }

    if args.iter().any(|s| s == "generate-vless-user-id") {
        let uuid = uuid_util::generate_uuid();
        println!(
            "--------------------------------------------------------------------------------"
        );
        println!("VLESS/VMESS User ID: {}", uuid);
        println!(
            "--------------------------------------------------------------------------------"
        );
        return;
    }

    if args.is_empty() {
        println!("No config specified, assuming loading from file config.shoes.yaml");
        args.push("config.shoes.yaml".to_string())
    }

    if dry_run {
        println!("Starting dry run.");
    }

    if num_threads == 0 {
        num_threads = std::cmp::max(
            2,
            std::thread::available_parallelism()
                .map(|n| n.get())
                .unwrap_or(1),
        );
        debug!("Runtime threads: {num_threads}");
    } else {
        println!("Using custom thread count ({num_threads})");
    }

    // Used by QUIC to figure out the number of endpoints.
    // TODO: can we pass it in instead?
    set_num_threads(num_threads);

    let mut builder = if num_threads == 1 {
        Builder::new_current_thread()
    } else {
        let mut mt = Builder::new_multi_thread();
        mt.worker_threads(num_threads);
        mt
    };

    let runtime = builder
        .enable_io()
        .enable_time()
        .build()
        .expect("Could not build tokio runtime");

    if let Err(error) = runtime.block_on(run_configs(args, no_reload, dry_run)) {
        eprintln!("Could not run configuration: {error}");
        std::process::exit(1);
    }
}
