use anyhow::{anyhow, Context};
use clap::{Args, CommandFactory, FromArgMatches, Parser, Subcommand};
use ollama_bridge::{
    configure, secure_mkdir, secure_write, validate_listen_host, ServicePaths, VERSION,
};
use std::{fs, process::Stdio};
use tokio::net::TcpListener;

#[derive(Parser)]
#[command(
    name = "opencode-proxy",
    version = VERSION,
    about = "Ollama/OpenAI-compatible proxy to OpenCode Zen, DeepSeek, NVIDIA NIM, OpenRouter, Kilo Code, OpenAI, or custom backends"
)]
struct Cli {
    #[command(subcommand)]
    command: Option<Command>,
}

#[derive(Subcommand)]
enum Command {
    /// Run in the foreground
    Run(RunArgs),
    /// Start in the background
    Start(RunArgs),
    /// Stop the background proxy
    Stop,
    /// Show running state, active upstream, and auth state
    Status,
    /// Autostart at login via systemd --user
    InstallService(RunArgs),
    /// Remove the systemd user service
    UninstallService,
}

#[derive(Args, Clone, Debug)]
struct RunArgs {
    /// Listen port (default 11434, the Ollama port)
    #[arg(long, default_value_t = 11434)]
    port: u16,
    /// Listen host (default loopback only)
    #[arg(long, default_value = "127.0.0.1")]
    host: String,
    /// Allow binding outside loopback (trusted networks only)
    #[arg(long)]
    allow_remote: bool,
    /// Upstream provider
    #[arg(long, default_value = "deepseek", value_parser = ["opencode", "deepseek", "nvidia", "openrouter", "kilocode", "openai", "custom"])]
    upstream: String,
    /// Base URL for --upstream custom
    #[arg(long)]
    upstream_url: Option<String>,
    /// Env var holding the API key for --upstream custom
    #[arg(long)]
    api_key_env: Option<String>,
    /// Default upstream model
    #[arg(long)]
    model: Option<String>,
    /// Upstream timeout in seconds
    #[arg(long, default_value_t = 300)]
    timeout: u64,
    /// Permit plain HTTP to non-private upstream hosts
    #[arg(long)]
    allow_insecure_http: bool,
}

impl RunArgs {
    fn argv(&self) -> Vec<String> {
        let mut args = vec![
            "--host".to_string(),
            self.host.clone(),
            "--port".to_string(),
            self.port.to_string(),
            "--upstream".to_string(),
            self.upstream.clone(),
            "--timeout".to_string(),
            self.timeout.to_string(),
        ];
        if self.allow_remote {
            args.push("--allow-remote".to_string());
        }
        if self.allow_insecure_http {
            args.push("--allow-insecure-http".to_string());
        }
        if let Some(value) = &self.upstream_url {
            args.extend(["--upstream-url".to_string(), value.clone()]);
        }
        if let Some(value) = &self.api_key_env {
            args.extend(["--api-key-env".to_string(), value.clone()]);
        }
        if let Some(value) = &self.model {
            args.extend(["--model".to_string(), value.clone()]);
        }
        args
    }
}

async fn build_config(args: &RunArgs) -> anyhow::Result<ollama_bridge::Config> {
    validate_listen_host(&args.host, args.allow_remote).map_err(|err| anyhow!(err.to_string()))?;
    let mut config = configure(
        &args.upstream,
        args.upstream_url.as_deref(),
        args.api_key_env.as_deref(),
        args.model.as_deref(),
        args.timeout,
        args.allow_insecure_http,
    )
    .await
    .map_err(|err| anyhow!(err.to_string()))?;
    config.allow_remote = args.allow_remote;
    Ok(config)
}

async fn run(args: RunArgs) -> anyhow::Result<i32> {
    let config = build_config(&args).await?;
    if config.api_key.is_none() && config.upstream != "custom" {
        eprintln!(
            "[proxy] WARNING: no credentials found for upstream '{}'.",
            config.upstream
        );
        if let Some(env) = &config.key_env {
            eprintln!("[proxy] Set {env} or store a key in ~/.local/share/opencode/auth.json.");
        }
    }
    let app = ollama_bridge::build_router(config.clone())?;
    let host_part = if args.host.starts_with('[') {
        args.host.clone()
    } else if args
        .host
        .parse::<std::net::IpAddr>()
        .map(|ip| ip.is_ipv6())
        .unwrap_or(false)
    {
        format!("[{}]", args.host)
    } else {
        args.host.clone()
    };
    let address = format!("{}:{}", host_part, args.port);
    let listener = TcpListener::bind(&address)
        .await
        .with_context(|| format!("failed to bind {address}"))?;
    println!(
        "[proxy] listening on http://{} -> {} (upstream: {}, model: {})",
        address, config.base, config.upstream, config.default_model
    );
    println!(
        "[proxy] auth: {}",
        if config.api_key.is_some() {
            "key loaded"
        } else {
            "NO KEY"
        }
    );
    axum::serve(listener, app).await?;
    Ok(0)
}

fn read_pid(paths: &ServicePaths) -> Option<i32> {
    fs::read_to_string(&paths.pidfile).ok()?.trim().parse().ok()
}

#[cfg(unix)]
fn pid_running(pid: i32) -> bool {
    if pid <= 0 {
        return false;
    }
    let alive = nix::sys::signal::kill(nix::unistd::Pid::from_raw(pid), None).is_ok();
    if !alive {
        return false;
    }
    fs::read(format!("/proc/{pid}/cmdline"))
        .map(|cmdline| {
            let text = String::from_utf8_lossy(&cmdline).replace('\0', " ");
            text.contains("opencode-proxy")
                || text.contains("ollama-bridge")
                || text.contains("opencode_proxy.main")
        })
        .unwrap_or(false)
}

#[cfg(not(unix))]
fn pid_running(_pid: i32) -> bool {
    false
}

async fn start(args: RunArgs) -> anyhow::Result<i32> {
    let paths = ServicePaths::default();
    if let Some(pid) = read_pid(&paths) {
        if pid_running(pid) {
            println!("opencode-proxy already running (pid {pid})");
            return Ok(0);
        }
    }
    secure_mkdir(&paths.state_dir, 0o700)?;
    let log = fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(&paths.logfile)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&paths.logfile, fs::Permissions::from_mode(0o600))?;
    }
    let stderr = log.try_clone()?;
    let exe = std::env::current_exe()?;
    let mut command = std::process::Command::new(exe);
    command
        .arg("run")
        .args(args.argv())
        .stdin(Stdio::null())
        .stdout(log)
        .stderr(stderr)
        .current_dir("/");
    #[cfg(unix)]
    unsafe {
        use std::os::unix::process::CommandExt;
        command.pre_exec(|| {
            nix::unistd::setsid()
                .map(|_| ())
                .map_err(std::io::Error::other)
        });
    }
    let child = command.spawn()?;
    secure_write(&paths.pidfile, &child.id().to_string(), 0o600)?;
    println!(
        "opencode-proxy started (pid {}), log: {}",
        child.id(),
        paths.logfile.display()
    );
    println!("listening on http://127.0.0.1:11434 - point ProtoFlow there");
    Ok(0)
}

fn stop() -> anyhow::Result<i32> {
    let paths = ServicePaths::default();
    let Some(pid) = read_pid(&paths) else {
        println!("opencode-proxy is not running");
        return Ok(0);
    };
    if !pid_running(pid) {
        println!("opencode-proxy is not running");
        return Ok(0);
    }
    #[cfg(unix)]
    nix::sys::signal::kill(
        nix::unistd::Pid::from_raw(pid),
        nix::sys::signal::Signal::SIGTERM,
    )?;
    let _ = fs::remove_file(&paths.pidfile);
    println!("opencode-proxy stopped (pid {pid})");
    Ok(0)
}

async fn status() -> anyhow::Result<i32> {
    let paths = ServicePaths::default();
    let Some(pid) = read_pid(&paths) else {
        println!("opencode-proxy is not running");
        return Ok(1);
    };
    if !pid_running(pid) {
        println!("opencode-proxy is not running");
        return Ok(1);
    }
    println!("opencode-proxy running (pid {pid})");
    println!("endpoint: http://127.0.0.1:11434");
    let client = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(std::time::Duration::from_secs(3))
        .build()?;
    match client.get("http://127.0.0.1:11434/").send().await {
        Ok(response) => {
            if let Ok(info) = response.json::<serde_json::Value>().await {
                println!(
                    "upstream: {} ({})",
                    info.get("upstream")
                        .and_then(|v| v.as_str())
                        .unwrap_or("unknown"),
                    info.get("base")
                        .and_then(|v| v.as_str())
                        .unwrap_or("unknown")
                );
                println!(
                    "auth: {}",
                    if info
                        .get("authenticated")
                        .and_then(|v| v.as_bool())
                        .unwrap_or(false)
                    {
                        "key loaded"
                    } else {
                        "NO KEY"
                    }
                );
            }
        }
        Err(_) => println!("(could not query the running server)"),
    }
    Ok(0)
}

fn shell_escape(value: &str) -> String {
    if value
        .chars()
        .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '_' | '-' | '.' | '/' | ':' | '='))
    {
        value.to_string()
    } else {
        format!("'{}'", value.replace('\'', "'\\''"))
    }
}

async fn install_service(args: RunArgs) -> anyhow::Result<i32> {
    let config = build_config(&args).await?;
    if config.api_key.is_none() && config.upstream != "custom" {
        eprintln!(
            "[proxy] warning: no credentials found for upstream '{}' in this shell",
            config.upstream
        );
        eprintln!("[proxy] configure the key for the systemd user manager or provider auth file before relying on the service");
    }
    let paths = ServicePaths::default();
    let exe = std::env::current_exe()?;
    let mut command = vec![shell_escape(&exe.to_string_lossy()), "run".to_string()];
    command.extend(args.argv().iter().map(|arg| shell_escape(arg)));
    let exec_start = command.join(" ").replace('%', "%%").replace('$', "$$");
    let unit = format!(
        "[Unit]\nDescription=LLM local proxy (Ollama-compatible bridge for ProtoFlow)\n\n[Service]\nExecStart={exec_start}\nRestart=on-failure\nRestartSec=5\nNoNewPrivileges=true\nPrivateTmp=true\n\n[Install]\nWantedBy=default.target\n"
    );
    if let Some(parent) = paths.service_path.parent() {
        secure_mkdir(parent, 0o700)?;
    }
    secure_write(&paths.service_path, &unit, 0o600)?;
    let _ = std::process::Command::new("systemctl")
        .args(["--user", "daemon-reload"])
        .status();
    let result = std::process::Command::new("systemctl")
        .args(["--user", "enable", "--now", "opencode-proxy"])
        .status();
    match result {
        Ok(status) if status.success() => {
            println!("installed and started: opencode-proxy now runs at login via systemd --user");
            println!("service command: {exec_start}");
            println!("check anytime with: systemctl --user status opencode-proxy");
            println!(
                "tip: run 'loginctl enable-linger $USER' if you want it alive even when logged out"
            );
            Ok(0)
        }
        Ok(status) => {
            println!(
                "service file written to {} but systemctl --user failed; run 'opencode-proxy start' instead",
                paths.service_path.display()
            );
            Ok(status.code().unwrap_or(1))
        }
        Err(_) => {
            println!(
                "service file written to {} but systemctl --user is unavailable; run 'opencode-proxy start' instead",
                paths.service_path.display()
            );
            Ok(1)
        }
    }
}

fn uninstall_service() -> anyhow::Result<i32> {
    let paths = ServicePaths::default();
    let _ = std::process::Command::new("systemctl")
        .args(["--user", "disable", "--now", "opencode-proxy"])
        .status();
    let _ = fs::remove_file(&paths.service_path);
    let _ = std::process::Command::new("systemctl")
        .args(["--user", "daemon-reload"])
        .status();
    println!("systemd user service removed");
    Ok(0)
}

fn usage() {
    println!("Local Ollama/OpenAI-compatible proxy for OpenAI-compatible LLM providers.");
    println!();
    println!("usage: opencode-proxy <command> [options]");
    println!();
    println!("commands:");
    println!("  run                 run in the foreground");
    println!("  start               start in the background");
    println!("  stop                stop the background proxy");
    println!("  status              running state, active upstream and auth");
    println!("  install-service     autostart at login via systemd --user");
    println!("  uninstall-service   remove the systemd user service");
    println!();
    println!("options (for run/start/install-service):");
    println!("  --upstream opencode|deepseek|nvidia|openrouter|kilocode|openai|custom");
    println!("  --upstream-url URL     base URL for custom upstreams");
    println!("  --api-key-env VAR      env var with the key for custom upstreams");
    println!("  --model NAME           default model");
    println!("  --port N               listen port (default 11434)");
    println!("  --allow-remote         bind outside loopback (use carefully)");
    println!("  --allow-insecure-http  permit plain HTTP to non-private hosts");
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::from_default_env())
        .with_writer(std::io::stderr)
        .init();
    let invoked_as = std::env::args().next().unwrap_or_default();
    let binary_name = if invoked_as.ends_with("opencode-proxy") {
        "opencode-proxy"
    } else {
        "ollama-bridge"
    };
    if matches!(
        std::env::args().nth(1).as_deref(),
        Some("-V") | Some("--version") | Some("version")
    ) {
        println!("{binary_name} {VERSION}");
        return Ok(());
    }
    let matches = Cli::command()
        .name(binary_name)
        .display_name(binary_name)
        .get_matches();
    let cli = Cli::from_arg_matches(&matches)
        .map_err(|err| anyhow!("failed to parse command line: {err}"))?;
    let code = match cli.command {
        None => {
            usage();
            0
        }
        Some(Command::Run(args)) => run(args).await?,
        Some(Command::Start(args)) => start(args).await?,
        Some(Command::Stop) => stop()?,
        Some(Command::Status) => status().await?,
        Some(Command::InstallService(args)) => install_service(args).await?,
        Some(Command::UninstallService) => uninstall_service()?,
    };
    std::process::exit(code);
}
