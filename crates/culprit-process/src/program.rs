//! Shared CLI discovery for terminal and desktop launches. Only the child environment is extended;
//! shell startup files are never loaded. Batch launchers use Rust's native Windows argument escaping.
use std::ffi::{OsStr, OsString};
use std::path::{Path, PathBuf};

use crate::{AWS_CLI_ENV, AZURE_CLI_ENV, BASE_ENV, Command, SSH_ENV, command_with_env_sets};
use culprit_model::{
    error::{Error, Result},
    t,
};

#[derive(Clone, Copy)]
pub enum Cli {
    Azure,
    Aws,
    Ssh,
    /// SSH with the AWS environment enabled for an explicitly selected SSM proxy.
    SshViaSessionManager,
}

#[derive(Clone, Copy)]
enum Platform {
    Macos,
    Linux,
    Windows,
}

impl Cli {
    fn names(self, platform: Platform) -> &'static [&'static str] {
        match (self, platform) {
            (Self::Azure, Platform::Windows) => &["az.cmd", "az.exe", "az.bat"],
            (Self::Aws, Platform::Windows) => &["aws.exe", "aws.cmd", "aws.bat"],
            (Self::Azure, _) => &["az"],
            (Self::Aws, _) => &["aws"],
            (Self::Ssh | Self::SshViaSessionManager, Platform::Windows) => &["ssh.exe"],
            (Self::Ssh | Self::SshViaSessionManager, _) => &["ssh"],
        }
    }

    /// Resolve an executable on each invocation, extending the child PATH with any
    /// helper tools the host supports. Only the selected CLI determines its environment.
    pub fn command(self, home: Option<&Path>, helpers: &[Self]) -> Result<Command> {
        let platform = Platform::current();
        let inherited = std::env::var_os("PATH");
        let mut extra = locations(self, platform, home, |key| std::env::var_os(key));
        for helper in helpers {
            extra.extend(locations(*helper, platform, home, |key| std::env::var_os(key)));
        }
        build(self, platform, inherited.as_deref(), &extra)
    }
}

impl Platform {
    fn current() -> Self {
        if cfg!(windows) {
            Self::Windows
        } else if cfg!(target_os = "macos") {
            Self::Macos
        } else {
            Self::Linux
        }
    }
}

fn locations(
    cli: Cli,
    platform: Platform,
    home: Option<&Path>,
    env: impl Fn(&str) -> Option<OsString>,
) -> Vec<PathBuf> {
    let mut paths = Vec::new();
    if !matches!(platform, Platform::Windows) {
        if let Some(bin) = env("XDG_BIN_HOME") {
            paths.push(bin.into());
        }
        if let Some(home) = home {
            paths.extend([home.join(".local/bin"), home.join("bin")]);
        }
        if matches!(platform, Platform::Macos) {
            paths.push("/opt/homebrew/bin".into());
        }
        paths.extend(["/usr/local/bin".into(), "/usr/bin".into(), "/bin".into(), "/usr/sbin".into(), "/sbin".into()]);
        if matches!(platform, Platform::Linux) {
            paths.extend(["/snap/bin".into(), "/home/linuxbrew/.linuxbrew/bin".into()]);
        }
    } else {
        for variable in ["SystemRoot", "WINDIR"] {
            if let Some(root) = env(variable) {
                let root = PathBuf::from(root);
                paths.extend([root.join("System32"), root.join("System32/WindowsPowerShell/v1.0")]);
            }
        }
        if matches!(cli, Cli::Ssh | Cli::SshViaSessionManager) {
            for variable in ["SystemRoot", "WINDIR"] {
                if let Some(root) = env(variable) {
                    paths.push(PathBuf::from(root).join("System32").join("OpenSSH"));
                }
            }
        }
        for variable in ["ProgramW6432", "ProgramFiles", "ProgramFiles(x86)"] {
            if let Some(root) = env(variable) {
                let root = PathBuf::from(root);
                paths.push(match cli {
                    Cli::Azure => root.join("Microsoft SDKs").join("Azure").join("CLI2").join("wbin"),
                    Cli::Aws => root.join("Amazon").join("AWSCLIV2"),
                    Cli::Ssh | Cli::SshViaSessionManager => root.join("OpenSSH"),
                });
                if matches!(cli, Cli::Aws) {
                    paths.push(root.join("Amazon").join("SessionManagerPlugin").join("bin"));
                }
            }
        }
        if let Some(root) = env("LOCALAPPDATA") {
            let root = PathBuf::from(root);
            if matches!(cli, Cli::Aws) {
                paths.push(root.join("Programs").join("Amazon").join("AWSCLIV2"));
            }
            paths.extend([
                root.join("Microsoft").join("WinGet").join("Links"),
                root.join("Microsoft").join("WindowsApps"),
            ]);
        }
        if let Some(root) = env("SCOOP") {
            paths.push(PathBuf::from(root).join("shims"));
        } else if let Some(home) = home {
            paths.push(home.join("scoop").join("shims"));
        }
        if let Some(root) = env("ChocolateyInstall") {
            paths.push(PathBuf::from(root).join("bin"));
        } else if let Some(root) = env("ProgramData") {
            paths.push(PathBuf::from(root).join("chocolatey").join("bin"));
        }
    }
    paths.retain(|path| path.is_absolute());
    paths
}

fn build(cli: Cli, platform: Platform, inherited: Option<&OsStr>, extra: &[PathBuf]) -> Result<Command> {
    let paths = crate::absolute_search_paths(inherited, extra);
    let binary = crate::resolve_executable(cli.names(platform), inherited, extra).ok_or_else(|| match cli {
        Cli::Azure => Error::not_found(t!("engine.azure_cli.missing")).with_hint(t!("engine.azure_cli.install_plain")),
        Cli::Aws => Error::not_found(t!("engine.program.aws_missing")).with_hint(t!("engine.program.aws_install")),
        Cli::Ssh | Cli::SshViaSessionManager => {
            Error::not_found(t!("engine.program.ssh_missing")).with_hint(t!("engine.program.ssh_install"))
        }
    })?;
    let allow_env: &[&[&str]] = match cli {
        Cli::Azure => &[BASE_ENV, AZURE_CLI_ENV],
        Cli::Aws => &[BASE_ENV, AWS_CLI_ENV],
        Cli::SshViaSessionManager => &[BASE_ENV, SSH_ENV, AWS_CLI_ENV],
        Cli::Ssh => &[BASE_ENV, SSH_ENV],
    };
    let mut command = command_with_env_sets(binary, allow_env);
    if !matches!(cli, Cli::Ssh) {
        crate::forward_validated_proxy_env(&mut command)?;
    }
    if let Ok(path) = std::env::join_paths(&paths) {
        command.env("PATH", path);
    }
    Ok(command)
}

#[cfg(test)]
mod tests;
