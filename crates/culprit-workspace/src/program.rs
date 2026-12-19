//! Workspace-specific SSH configuration and the helper tools available to GUI launches.
use culprit_model::Result;
use culprit_process::Command;
pub(crate) use culprit_process::program::Cli;
use std::path::Path;

// ProxyCommand tools need the same GUI-safe child PATH as direct cloud calls.
const HELPER_TOOLS: &[Cli] = &[Cli::Azure, Cli::Aws, Cli::Ssh];

#[cfg(any(feature = "auth-azure", feature = "auth-aws"))]
pub(crate) fn command(cli: Cli) -> Result<Command> {
    cli.command(dirs::home_dir().as_deref(), HELPER_TOOLS)
}

pub(crate) fn ssh_command(destination: &str) -> Result<Command> {
    let home = dirs::home_dir();
    let cli = if ssh_config_uses_session_manager(home.as_deref(), destination) {
        Cli::SshViaSessionManager
    } else {
        Cli::Ssh
    };
    cli.command(home.as_deref(), HELPER_TOOLS)
}

const MAX_SSH_CONFIG_BYTES: u64 = 256 * 1024;

fn ssh_destination_host(destination: &str) -> &str {
    let trimmed = destination.trim().strip_prefix("ssh://").unwrap_or(destination.trim());
    let host_part = trimmed.rsplit_once('@').map_or(trimmed, |(_, host)| host);
    if let Some(rest) = host_part.strip_prefix('[') {
        rest.split_once(']').map_or(host_part, |(host, _)| host)
    } else if host_part.matches(':').count() == 1 {
        host_part.split_once(':').map_or(host_part, |(host, _)| host)
    } else {
        host_part
    }
}

fn ssh_config_uses_session_manager(home: Option<&Path>, destination: &str) -> bool {
    let Some(home) = home else {
        return false;
    };
    let path = home.join(".ssh").join("config");
    let Ok(file) = std::fs::File::open(path) else {
        return false;
    };
    let mut text = String::new();
    use std::io::Read;
    if file.take(MAX_SSH_CONFIG_BYTES).read_to_string(&mut text).is_err() {
        return false;
    }
    ssh_config_text_uses_session_manager(&text, ssh_destination_host(destination))
}

fn ssh_config_text_uses_session_manager(config: &str, host: &str) -> bool {
    let mut active = true;
    for raw_line in config.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let Some((keyword, value)) = split_ssh_config_directive(line) else {
            continue;
        };
        if keyword.eq_ignore_ascii_case("host") {
            active = ssh_host_patterns_match(value, host);
        } else if keyword.eq_ignore_ascii_case("match") {
            active = value.trim().eq_ignore_ascii_case("all");
        } else if active && keyword.eq_ignore_ascii_case("proxycommand") {
            let value = value.trim().trim_matches('"').trim_matches('\'');
            if value.eq_ignore_ascii_case("none") {
                return false;
            }
            return proxy_command_uses_session_manager(value);
        }
    }
    false
}

fn split_ssh_config_directive(line: &str) -> Option<(&str, &str)> {
    let idx = line.find(|ch: char| ch.is_ascii_whitespace() || ch == '=')?;
    let keyword = &line[..idx];
    let rest = line[idx..].trim_start();
    let value = rest.strip_prefix('=').map_or(rest, str::trim_start);
    (!keyword.is_empty() && !value.is_empty()).then_some((keyword, value))
}

fn ssh_host_patterns_match(patterns: &str, host: &str) -> bool {
    let mut matched_positive = false;
    for token in patterns.split_whitespace() {
        if let Some(negated) = token.strip_prefix('!') {
            if ssh_wildcard_match(negated, host) {
                return false;
            }
        } else if ssh_wildcard_match(token, host) {
            matched_positive = true;
        }
    }
    matched_positive
}

fn ssh_wildcard_match(pattern: &str, text: &str) -> bool {
    let p = pattern.as_bytes();
    let t = text.as_bytes();
    let (mut pi, mut ti) = (0, 0);
    let mut star: Option<(usize, usize)> = None;
    while ti < t.len() {
        if pi < p.len() && (p[pi] == b'?' || p[pi] == t[ti]) {
            pi += 1;
            ti += 1;
        } else if pi < p.len() && p[pi] == b'*' {
            star = Some((pi, ti));
            pi += 1;
        } else if let Some((star_pi, star_ti)) = star {
            pi = star_pi + 1;
            ti = star_ti + 1;
            star = Some((star_pi, ti));
        } else {
            return false;
        }
    }
    while pi < p.len() && p[pi] == b'*' {
        pi += 1;
    }
    pi == p.len()
}

fn proxy_command_uses_session_manager(command: &str) -> bool {
    let lower = command.to_ascii_lowercase();
    if lower.contains("session-manager-plugin") || lower.contains("aws-startsshsession") {
        return true;
    }
    let mut saw_aws = false;
    let mut saw_ssm = false;
    for token in lower.split(|ch: char| ch.is_ascii_whitespace() || matches!(ch, '"' | '\'' | ';' | '&' | '|')) {
        let base = token.rsplit(['/', '\\']).next().unwrap_or(token);
        if matches!(base, "aws" | "aws.exe" | "aws.cmd" | "aws.bat") {
            saw_aws = true;
        } else if base == "ssm" {
            saw_ssm = true;
        }
    }
    saw_aws && saw_ssm
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ssh_config_session_manager_detection_is_scoped_to_matching_host() {
        let config = r#"
            Host bastion
                ProxyCommand none

            Host i-* mi-*
                ProxyCommand sh -c "aws ssm start-session --target %h --document-name AWS-StartSSHSession --parameters 'portNumber=%p'"

            Host jump.example.test
                ProxyCommand ssh -W %h:%p gateway.example.test

            Host * !direct.example.test
                ProxyCommand /usr/local/bin/session-manager-plugin %h
        "#;
        assert!(!ssh_config_text_uses_session_manager(config, "bastion"));
        assert!(ssh_config_text_uses_session_manager(config, "i-0123456789abcdef0"));
        assert!(ssh_config_text_uses_session_manager(config, "mi-0123456789abcdef0"));
        assert!(!ssh_config_text_uses_session_manager(config, "jump.example.test"));
        assert!(!ssh_config_text_uses_session_manager(config, "direct.example.test"));
        assert!(ssh_config_text_uses_session_manager(config, "other.example.test"));
        assert_eq!(ssh_destination_host("ec2-user@i-0123456789abcdef0:2222"), "i-0123456789abcdef0");
        assert_eq!(ssh_destination_host("ssh://admin@bastion"), "bastion");
    }
}
