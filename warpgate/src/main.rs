#![recursion_limit = "256"]
mod commands;
mod config;
mod listener_supervisor;
mod logging;

use std::net::IpAddr;
use std::path::PathBuf;

use anyhow::Result;
use clap::{ArgAction, Parser};
use logging::init_logging;
use tracing::error;
use warpgate_common::{GlobalParams, LogFormat, Secret};
use warpgate_version::warpgate_version;

use crate::config::load_config;

#[derive(clap::Parser)]
#[clap(author, about, long_about = None)]
pub struct Cli {
    #[clap(subcommand)]
    command: Commands,

    #[clap(long, short, default_value = "/etc/warpgate.yaml", action=ArgAction::Set, env="WARPGATE_CONFIG")]
    config: PathBuf,

    #[clap(long, short, action=ArgAction::Count)]
    debug: u8,

    /// Log output format (text or json)
    #[clap(long, value_enum)]
    log_format: Option<LogFormat>,

    /// Do not tighten UNIX modes of config and data files
    #[clap(long)]
    skip_securing_files: bool,

    /// Secure the recordings tree by removing bits (directories to at most 750, files to
    /// at most 640, and created at most at those modes) instead of setting exactly 700 / 600, so
    /// a separate reader keeps the read access a default POSIX ACL on the recordings
    /// root gives it. Every access beyond the owner comes from the ACL: `run` refuses to
    /// start unless the umask covers 0077. A group grant on the root alone does not
    /// reach new files: setgid is stripped, so they get Warpgate's primary group. Never
    /// opens up existing files. Has no effect with --skip-securing-files
    #[clap(long)]
    recordings_keep_group_read: bool,

    /// Refuse a session whose recording is enabled but fails to start (an SSH
    /// connection is closed, a web or Kubernetes request fails, a desktop session
    /// ends), instead of logging the failure and letting it continue unrecorded.
    /// Off by default: such sessions are logged and continue unrecorded
    #[clap(long, default_value_t = false, action = ArgAction::Set, value_name = "BOOL")]
    recordings_refuse_unrecorded_sessions: bool,
}

impl Cli {
    #[allow(clippy::wrong_self_convention)]
    pub fn into_global_params(&self) -> anyhow::Result<GlobalParams> {
        Ok(
            warpgate_common::GlobalParams::new(self.config.clone(), !self.skip_securing_files)?
                .with_recordings_keep_group_read(self.recordings_keep_group_read)
                .with_refuse_unrecorded_sessions(self.recordings_refuse_unrecorded_sessions),
        )
    }
}

#[derive(clap::Args)]
pub(crate) struct SetupArgs {
    /// Database URL
    #[clap(long)]
    pub(crate) database_url: Option<String>,

    /// Import SSH host key files (host-ed25519, host-rsa) from this dir
    #[clap(long)]
    pub(crate) import_ssh_host_keys: Option<PathBuf>,

    /// Import SSH client key files (client-ed25519, client-rsa) from this dir
    #[clap(long)]
    pub(crate) import_ssh_client_keys: Option<PathBuf>,
}

#[derive(clap::Args)]
pub(crate) struct UnattendedSetupArgs {
    #[clap(flatten)]
    pub(crate) common: SetupArgs,

    /// Directory to store data in
    #[clap(long)]
    pub(crate) data_path: String,

    /// HTTP port
    #[clap(long)]
    pub(crate) http_port: u16,

    /// Enable SSH and set port
    #[clap(long)]
    pub(crate) ssh_port: Option<u16>,

    /// Enable MySQL and set port
    #[clap(long)]
    pub(crate) mysql_port: Option<u16>,

    /// Enable PostgreSQL and set port
    #[clap(long)]
    pub(crate) postgres_port: Option<u16>,

    /// Enable Kubernetes and set port
    #[clap(long)]
    pub(crate) kubernetes_port: Option<u16>,

    /// Enable VNC and set port
    #[clap(long)]
    pub(crate) vnc_port: Option<u16>,

    /// Enable RDP and set port
    #[clap(long)]
    pub(crate) rdp_port: Option<u16>,

    /// Enable session recording
    #[clap(long)]
    pub(crate) record_sessions: bool,

    /// How to handle unknown SSH host keys of the targets
    #[clap(long, value_enum, default_value_t)]
    pub(crate) host_key_verification: warpgate_common::SshHostKeyVerificationMode,

    /// Password for the initial user (required if WARPGATE_ADMIN_PASSWORD env var is not set)
    #[clap(long)]
    pub(crate) admin_password: Option<String>,

    /// External host used to construct URLs (without a port or scheme)
    #[clap(long)]
    pub(crate) external_host: Option<String>,

    /// What to do when the config file already exists
    #[clap(long, value_enum, default_value_t)]
    pub(crate) if_config_exists: crate::commands::setup::IfConfigExists,

    /// Address all listeners bind to
    #[clap(long, default_value = "::")]
    pub(crate) listen_address: IpAddr,

    /// Install this TLS certificate instead of generating a self-signed one
    #[clap(long, requires = "tls_key")]
    pub(crate) tls_certificate: Option<PathBuf>,

    /// Private key of --tls-certificate
    #[clap(long, requires = "tls_certificate")]
    pub(crate) tls_key: Option<PathBuf>,
}

#[derive(clap::Subcommand)]
pub(crate) enum Commands {
    /// Run first-time setup and generate a config file
    Setup(SetupArgs),
    /// Run first-time setup non-interactively
    UnattendedSetup(UnattendedSetupArgs),
    #[command(hide = true)]
    InternalInstallFiles {
        /// Replace `$NAME` with the value of these environment variables (space-separated)
        #[clap(long, value_delimiter = ' ')]
        substitute_env: Vec<String>,
        source: PathBuf,
        destination: PathBuf,
    },
    /// Show Warpgate's SSH client keys
    ClientKeys,
    /// Manage the keys that sign session statements
    StatementKeys {
        #[clap(subcommand)]
        action: crate::commands::statement_keys::StatementKeysCommand,
    },
    /// Run Warpgate
    Run {
        /// Enable an API token (passed via the `WARPGATE_ADMIN_TOKEN` env var) that automatically maps to the first admin user
        #[clap(long, action=ArgAction::SetTrue)]
        enable_admin_token: bool,
    },
    /// Perform basic config checks
    Check,
    /// Validate, plan and apply resource files, or print their schema
    Config {
        #[clap(subcommand)]
        command: crate::commands::config::ConfigCommand,
    },
    /// Create a new user
    CreateUser {
        #[clap(action=ArgAction::Set)]
        username: String,
        /// Password (required if WARPGATE_NEW_USER_PASSWORD env var is not set)
        #[clap(short, long, action=ArgAction::Set)]
        password: Option<String>,
        #[clap(short, long, action=ArgAction::Set)]
        role: Option<String>,
    },
    /// Reset password and auth policy for a user
    RecoverAccess {
        #[clap(action=ArgAction::Set)]
        username: Option<String>,
    },
    /// Copy the current database contents into another database
    CopyDatabase {
        /// Target database URL
        #[clap(action=ArgAction::Set)]
        target_url: String,
    },
    /// Run database migrations
    #[clap(allow_negative_numbers = true)]
    MigrateDatabase {
        /// Number of migrations to apply (positive) or revert (negative)
        #[clap(value_name = "STEPS", default_value = "1", allow_hyphen_values = true)]
        steps: i32,
        #[clap(long, action=ArgAction::SetTrue)]
        destructive: bool,
    },
    /// Show version information
    Version,
    /// Automatic healthcheck for running Warpgate in a container
    Healthcheck,
}

async fn _main() -> Result<()> {
    let cli = Cli::parse();
    let params = cli.into_global_params()?;

    // Development convenience only, and having no `.env` at all is the normal case -
    // so a failure to find one must not stop the process.
    #[cfg(debug_assertions)]
    let _ = dotenv::dotenv();

    // Resource files are checked on their own, without any Warpgate config
    let config = match cli.command {
        Commands::Config { .. } => None,
        _ => load_config(&params, false).ok(),
    };
    init_logging(config.as_ref(), &cli).await?;

    #[allow(clippy::unwrap_used)]
    rustls::crypto::aws_lc_rs::default_provider()
        .install_default()
        .unwrap();

    match &cli.command {
        Commands::Version => {
            println!("warpgate {}", warpgate_version());
            Ok(())
        }
        Commands::Run { enable_admin_token } => {
            params.check_umask_for_recordings()?;
            crate::commands::run::command(&params, *enable_admin_token).await
        }
        Commands::Check => crate::commands::check::command(&params).await,
        Commands::Config { command } => crate::commands::config::command(command, &params).await,
        Commands::CreateUser {
            username,
            password: explicit_password,
            role,
        } => {
            #[allow(clippy::collapsible_else_if)]
            let password = if let Some(p) = explicit_password {
                p.to_owned()
            } else {
                if let Ok(p) = std::env::var("WARPGATE_NEW_USER_PASSWORD") {
                    p
                } else {
                    error!("You must supply the password either through the --password option");
                    error!("or the WARPGATE_NEW_USER_PASSWORD environment variable.");
                    std::process::exit(1);
                }
            };

            crate::commands::create_user::command(
                &params,
                username,
                &Secret::new(password.clone()),
                role.as_ref(),
            )
            .await
            .map(|_| ())
        }
        Commands::Setup(args) => {
            Box::pin(crate::commands::setup::command(&params, args, None)).await
        }
        Commands::UnattendedSetup(args) => {
            Box::pin(crate::commands::setup::command(
                &params,
                &args.common,
                Some(args),
            ))
            .await
        }
        Commands::InternalInstallFiles {
            substitute_env,
            source,
            destination,
        } => crate::commands::internal_install_files::command(
            &params,
            substitute_env,
            source,
            destination,
        ),
        Commands::ClientKeys => crate::commands::client_keys::command(&params).await,
        Commands::StatementKeys { action } => {
            crate::commands::statement_keys::command(&params, action).await
        }
        Commands::RecoverAccess { username } => {
            crate::commands::recover_access::command(&params, username.as_ref()).await
        }
        Commands::Healthcheck => crate::commands::healthcheck::command(&params).await,
        Commands::MigrateDatabase { steps, destructive } => {
            if *steps < 0 && !destructive {
                error!(
                    "Reverting migrations is a destructive operation. Use the --destructive flag to confirm."
                );
                std::process::exit(1);
            }
            crate::commands::migrate::command(&params, *steps).await
        }
        Commands::CopyDatabase { target_url } => {
            crate::commands::copy_database::command(&params, target_url).await
        }
    }
}

/// The static musl build uses jemalloc; see `warpgate/Cargo.toml`.
#[cfg(target_env = "musl")]
#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

/// Keep this process's memory and environment out of core dumps.
///
/// `LimitCORE=0` alone does not: where `kernel.core_pattern` is a pipe, the
/// kernel ignores a limit of 0 and starts the crash handler, and
/// systemd-coredump logs the crashed process's environment even when it stores
/// no dump. The environment holds the encryption key and the admin token. For a
/// process that is not dumpable the kernel starts no handler. It also keeps
/// other processes of the same user from reading `/proc/<pid>/environ`.
#[cfg(target_os = "linux")]
fn forbid_core_dumps() -> nix::Result<()> {
    nix::sys::prctl::set_dumpable(false)
}

#[tokio::main]
async fn main() {
    // Before anything else, and before logging is set up.
    #[cfg(target_os = "linux")]
    if let Err(error) = forbid_core_dumps() {
        eprintln!("Could not turn core dumps off for this process: {error}");
    }
    warpgate_version::set_warpgate_version(warpgate_version::git_describe!());
    if let Err(error) = _main().await {
        error!(?error, "Fatal error");
        std::process::exit(1);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn refuses(args: &[&str]) -> bool {
        Cli::try_parse_from(args)
            .unwrap()
            .into_global_params()
            .unwrap()
            .refuse_unrecorded_sessions()
    }

    /// The process is not dumpable once core dumps are forbidden. The setting
    /// is the test process's too; nothing here needs it back.
    #[cfg(target_os = "linux")]
    #[test]
    fn core_dumps_are_forbidden() {
        forbid_core_dumps().unwrap();
        assert!(!nix::sys::prctl::get_dumpable().unwrap());
        // Reading our own /proc entries still works.
        std::fs::read_to_string("/proc/self/status").unwrap();
    }

    /// Sessions whose recording cannot start are refused only when the flag turns it on.
    #[test]
    fn unrecorded_sessions_are_not_refused_by_default() {
        assert!(!refuses(&["warpgate", "check"]));
        assert!(refuses(&[
            "warpgate",
            "--recordings-refuse-unrecorded-sessions",
            "true",
            "check"
        ]));
        assert!(!refuses(&[
            "warpgate",
            "--recordings-refuse-unrecorded-sessions",
            "false",
            "check"
        ]));
    }
}
