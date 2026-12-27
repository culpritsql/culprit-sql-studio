//! Only the address of an active Entra device prompt can reach the operating system.
use culprit_auth::{DeviceCodePrompt, SignInEvent};
use culprit_model::{
    error::{Error, ErrorCode, Result},
    i18n::MessageValue,
    message,
};
use culprit_process::{
    Command, StatusError, TIMEOUT, absolute_search_paths, command, is_executable_file, resolve_executable,
    run_status_within,
};
use culprit_workspace::BlockingPool;
use std::{
    ffi::{OsStr, OsString},
    future::Future,
    path::PathBuf,
    process::ExitStatus,
    time::Duration,
};
use tokio::{
    sync::watch,
    time::{Instant, sleep_until, timeout_at},
};

type LaunchResult = std::result::Result<ExitStatus, StatusError>;

/// Each new prompt, including a repeated address, retires outstanding work for the previous one.
pub(crate) struct SignIn {
    pending: watch::Sender<Option<PendingPage>>,
}

impl Default for SignIn {
    fn default() -> Self {
        Self { pending: watch::Sender::new(None) }
    }
}

#[derive(Clone)]
struct PendingPage {
    address: String,
    expires_at: Instant,
}

impl PendingPage {
    fn attach_to(self, mut opener: Command) -> Command {
        opener.arg(self.address);
        opener
    }

    fn from_prompt(prompt: &DeviceCodePrompt) -> Option<Self> {
        if prompt.expires_in_secs == 0 || !allowed(&prompt.verification_uri) {
            return None;
        }
        let expires_at = Instant::now().checked_add(Duration::from_secs(prompt.expires_in_secs))?;
        Some(Self { address: prompt.verification_uri.clone(), expires_at })
    }
}

/// A device verification page must never carry a user code, redirect, query or fragment.
/// Match the entire address, including the fixed path on the short-link host.
fn allowed(url: &str) -> bool {
    let Some(rest) = url.strip_prefix("https://") else { return false };
    let Some((host, path)) = rest.split_once('/') else { return false };
    match host.to_ascii_lowercase().as_str() {
        "microsoft.com" | "www.microsoft.com" => matches!(path, "" | "devicelogin" | "devicelogin/"),
        "login.microsoftonline.com" | "login.microsoft.com" => matches!(path, "" | "common" | "devicelogin"),
        "aka.ms" => path == "devicelogin",
        _ => false,
    }
}

impl SignIn {
    pub(crate) fn update(&self, event: &SignInEvent) {
        let next = match event {
            SignInEvent::Code { prompt } => PendingPage::from_prompt(prompt),
            SignInEvent::Done | SignInEvent::Failed { .. } => None,
        };
        self.pending.send_replace(next);
    }

    pub(crate) fn cancel(&self) {
        self.pending.send_replace(None);
    }

    pub(crate) async fn open_pending(&self, pool: &BlockingPool) -> Result<()> {
        self.open_with(|request| request.launch(pool.run(|| Ok(browser_command())))).await
    }

    async fn open_with<F: Future<Output = LaunchResult>>(
        &self,
        launcher: impl FnOnce(LaunchRequest) -> F,
    ) -> Result<()> {
        let mut changes = self.pending.subscribe();
        let page = changes
            .borrow_and_update()
            .clone()
            .filter(|page| page.expires_at > Instant::now())
            .ok_or_else(no_pending)?;
        opened(launcher(LaunchRequest { page, changes }).await)
    }
}

struct LaunchRequest {
    page: PendingPage,
    changes: watch::Receiver<Option<PendingPage>>,
}

impl LaunchRequest {
    async fn retired(mut changes: watch::Receiver<Option<PendingPage>>, expires_at: Instant) {
        tokio::select! {
            _ = changes.changed() => {},
            () = sleep_until(expires_at) => {},
        }
    }

    /// The same deadline covers waiting for the workspace's disk worker and running the opener.
    /// Queued disk work never owns an address or a child, even if cancellation wins during lookup.
    async fn launch(self, lookup: impl Future<Output = Result<Option<Command>>>) -> LaunchResult {
        let deadline = Instant::now() + TIMEOUT;
        let retired = Self::retired(self.changes, self.page.expires_at);
        tokio::pin!(retired);
        let opener = tokio::select! {
            biased;
            () = &mut retired => return Err(StatusError::Cancelled),
            result = timeout_at(deadline, lookup) => result
                .map_err(|_| StatusError::TimedOut)?
                .map_err(|_| StatusError::Unavailable)?
                .ok_or(StatusError::Unavailable)?,
        };
        let now = Instant::now();
        if self.page.expires_at <= now {
            return Err(StatusError::Cancelled);
        }
        run_status_within(self.page.attach_to(opener), deadline.saturating_duration_since(now), retired).await
    }
}

fn filter_absolute_path(inherited: Option<&OsStr>) -> Option<OsString> {
    let paths = absolute_search_paths(inherited, &[]);
    if paths.is_empty() { None } else { std::env::join_paths(paths).ok() }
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
        resolve_executable(&["xdg-open"], inherited_path, &fixed)
    }
}

// Deliberately narrower than a CLI environment. In particular no proxy, credential or browser override variables.
const GUI_ENV: &[&str] = &[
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
];

fn browser_command() -> Option<Command> {
    let path = std::env::var_os("PATH");
    let program = resolve_browser_opener(path.as_deref(), |name| std::env::var_os(name))?;
    let mut opener = command(program, GUI_ENV);
    if let Some(safe_path) = filter_absolute_path(path.as_deref()) {
        opener.env("PATH", safe_path);
    }
    Some(opener)
}

fn no_pending() -> Error {
    Error::not_found(message!("ui.sign_in_dialog.no_pending"))
}

fn opened(result: LaunchResult) -> Result<()> {
    let status = match result {
        Ok(status) => status,
        Err(StatusError::Unavailable) => {
            return Err(Error::internal(message!("ui.sign_in_dialog.browser_unavailable")));
        }
        Err(StatusError::Stopped) => return Err(Error::internal(message!("ui.sign_in_dialog.browser_stopped"))),
        Err(StatusError::TimedOut) => {
            return Err(Error::new(ErrorCode::Timeout, message!("ui.sign_in_dialog.browser_timeout")));
        }
        Err(StatusError::Cancelled) => return Err(no_pending()),
    };
    if status.success() {
        return Ok(());
    }
    let reason = match status.code() {
        Some(code) => message!("ui.sign_in_dialog.browser_exit", code = MessageValue::Digits(code.to_string())),
        None => message!("ui.sign_in_dialog.browser_stopped"),
    };
    Err(Error::internal(reason))
}

#[cfg(test)]
mod tests;
