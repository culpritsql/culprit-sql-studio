//! Fixed native browser openers receive only the pending identity-provider page, never a webview command.
use culprit_auth::DeviceCodePrompt;
use culprit_model::{
    error::{Error, Result},
    format, message,
};
#[allow(clippy::disallowed_types, reason = "synchronous desktop browser launcher for Microsoft device login")]
use std::process::Command;
use std::{
    ffi::{OsStr, OsString},
    io,
    path::{Path, PathBuf},
    process::{ExitStatus, Stdio},
    sync::Mutex,
};

/// Microsoft's device-login pages only. Keep this policy independent of platform command execution.
fn allowed(url: &str) -> bool {
    let Some(rest) = url.strip_prefix("https://") else { return false };
    let host = rest.split(['/', '?', '#']).next().unwrap_or("").to_ascii_lowercase();
    matches!(
        host.as_str(),
        "microsoft.com" | "www.microsoft.com" | "login.microsoftonline.com" | "login.microsoft.com" | "aka.ms"
    )
}

pub(super) fn open_pending(prompt: &Mutex<Option<DeviceCodePrompt>>) -> Result<()> {
    open_with(prompt, launch)
}

fn open_with(
    prompt: &Mutex<Option<DeviceCodePrompt>>,
    launcher: impl FnOnce(&str) -> io::Result<ExitStatus>,
) -> Result<()> {
    let url = prompt
        .lock()
        .ok()
        .and_then(|pending| pending.as_ref().map(|pending| pending.verification_uri.clone()))
        .filter(|url| allowed(url))
        .ok_or_else(|| Error::not_found(message!("ui.sign_in_dialog.no_pending")))?;
    opened(launcher(&url))
}

fn is_executable_file(path: &Path) -> bool {
    let Ok(metadata) = std::fs::metadata(path) else {
        return false;
    };
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        metadata.is_file() && metadata.permissions().mode() & 0o111 != 0
    }
    #[cfg(not(unix))]
    {
        metadata.is_file()
    }
}

fn filter_absolute_path(inherited: Option<&OsStr>) -> Option<OsString> {
    let paths: Vec<PathBuf> =
        inherited.into_iter().flat_map(std::env::split_paths).filter(|dir| dir.is_absolute()).collect();
    if paths.is_empty() { None } else { std::env::join_paths(paths).ok() }
}

fn resolve_executable_in(names: &[&str], inherited_path: Option<&OsStr>, extra_dirs: &[PathBuf]) -> Option<PathBuf> {
    let mut dirs: Vec<PathBuf> =
        inherited_path.into_iter().flat_map(std::env::split_paths).filter(|dir| dir.is_absolute()).collect();
    for dir in extra_dirs {
        if dir.is_absolute() && !dirs.contains(dir) {
            dirs.push(dir.clone());
        }
    }
    dirs.iter()
        .flat_map(|dir| names.iter().map(move |name| dir.join(name)))
        .find(|candidate| is_executable_file(candidate))
}

fn resolve_browser_opener(inherited_path: Option<&OsStr>, env: impl Fn(&str) -> Option<OsString>) -> Option<PathBuf> {
    if cfg!(target_os = "macos") {
        let fixed = PathBuf::from("/usr/bin/open");
        is_executable_file(&fixed).then_some(fixed)
    } else if cfg!(windows) {
        ["SystemRoot", "WINDIR"]
            .into_iter()
            .filter_map(env)
            .map(PathBuf::from)
            .filter(|root| root.is_absolute())
            .map(|root| root.join("explorer.exe"))
            .find(|candidate| is_executable_file(candidate))
    } else {
        let fixed = [PathBuf::from("/usr/bin"), PathBuf::from("/bin"), PathBuf::from("/usr/local/bin")];
        resolve_executable_in(&["xdg-open"], inherited_path, &fixed)
    }
}

#[allow(clippy::disallowed_types, reason = "synchronous desktop browser launcher for Microsoft device login")]
fn launch(url: &str) -> io::Result<ExitStatus> {
    let inherited_path = std::env::var_os("PATH");
    let program = resolve_browser_opener(inherited_path.as_deref(), |name| std::env::var_os(name))
        .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "browser opener unavailable"))?;
    // One direct argument, no shell. status owns and waits for the existing launcher; no detached worker or retry.
    // Browser interaction uses its GUI. Launcher output is not forwarded to Culprit's input/output streams, and
    // its environment is restricted to non-secret GUI/session variables (with relative PATH entries dropped).
    let mut command = Command::new(program);
    command.env_clear();
    if let Some(safe_path) = filter_absolute_path(inherited_path.as_deref()) {
        command.env("PATH", safe_path);
    }
    for name in [
        "HOME",
        "USER",
        "TMPDIR",
        "TEMP",
        "TMP",
        "LANG",
        "LC_ALL",
        "DISPLAY",
        "WAYLAND_DISPLAY",
        "XAUTHORITY",
        "DBUS_SESSION_BUS_ADDRESS",
        "XDG_RUNTIME_DIR",
        "XDG_DATA_DIRS",
        "XDG_CONFIG_DIRS",
        "XDG_CURRENT_DESKTOP",
        "DESKTOP_SESSION",
        "SystemRoot",
        "WINDIR",
        "USERPROFILE",
        "APPDATA",
        "LOCALAPPDATA",
    ] {
        if let Some(value) = std::env::var_os(name) {
            command.env(name, value);
        }
    }
    command.arg(url).stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null()).status()
}

fn opened(result: io::Result<ExitStatus>) -> Result<()> {
    let status = result
        .map_err(|error| Error::internal(message!("ui.sign_in_dialog.browser_error", error = error.to_string())))?;
    if status.success() {
        return Ok(());
    }
    let reason = match status.code() {
        Some(code) => message!("ui.sign_in_dialog.browser_exit", code = format::digits(code.to_string())),
        None => message!("ui.sign_in_dialog.browser_stopped"),
    };
    Err(Error::internal(reason))
}

#[cfg(test)]
mod tests;
