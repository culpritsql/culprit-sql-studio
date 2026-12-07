//! Owned child process trees with bounded output capture, cleared environments, and process-group teardown.
//!
//! Commands are always spawned directly with an argument vector, never through a shell.
//! Environments start cleared and copy only an explicit caller allow-list so parent secrets never
//! leak into child processes. Stdout and stderr are bounded while streaming and never logged or
//! placed into error messages.
use culprit_auth::CommandRunner;
use culprit_model::{Error, ErrorCode, Result, error_detail::DeliveryProblem, t};
#[cfg(windows)]
use process_wrap::tokio::JobObject;
#[cfg(unix)]
use process_wrap::tokio::ProcessGroup;
use process_wrap::tokio::{ChildWrapper, CommandWrap, KillOnDrop};
use std::ffi::{OsStr, OsString};
use std::path::{Path, PathBuf};
use std::process::{CommandArgs, CommandEnvs, ExitStatus, Output, Stdio};
use std::time::Duration;
use tokio::io::AsyncReadExt;

/// A child-process command guaranteed to start with a cleared environment and explicit allow-list.
#[allow(clippy::disallowed_types, reason = "culprit-process is the sole child-process spawn wrapper")]
pub struct Command(tokio::process::Command);

impl Command {
    pub fn arg(&mut self, arg: impl AsRef<OsStr>) -> &mut Self {
        self.0.arg(arg);
        self
    }

    pub fn args<I, S>(&mut self, args: I) -> &mut Self
    where
        I: IntoIterator<Item = S>,
        S: AsRef<OsStr>,
    {
        self.0.args(args);
        self
    }

    pub fn env(&mut self, key: impl AsRef<OsStr>, val: impl AsRef<OsStr>) -> &mut Self {
        self.0.env(key, val);
        self
    }

    pub fn envs<I, K, V>(&mut self, vars: I) -> &mut Self
    where
        I: IntoIterator<Item = (K, V)>,
        K: AsRef<OsStr>,
        V: AsRef<OsStr>,
    {
        self.0.envs(vars);
        self
    }

    pub fn env_remove(&mut self, key: impl AsRef<OsStr>) -> &mut Self {
        self.0.env_remove(key);
        self
    }

    pub fn current_dir(&mut self, dir: impl AsRef<Path>) -> &mut Self {
        self.0.current_dir(dir);
        self
    }

    pub fn stdin(&mut self, cfg: impl Into<Stdio>) -> &mut Self {
        self.0.stdin(cfg);
        self
    }

    pub fn stdout(&mut self, cfg: impl Into<Stdio>) -> &mut Self {
        self.0.stdout(cfg);
        self
    }

    pub fn stderr(&mut self, cfg: impl Into<Stdio>) -> &mut Self {
        self.0.stderr(cfg);
        self
    }

    pub fn get_program(&self) -> &OsStr {
        self.0.as_std().get_program()
    }

    pub fn get_args(&self) -> CommandArgs<'_> {
        self.0.as_std().get_args()
    }

    pub fn get_envs(&self) -> CommandEnvs<'_> {
        self.0.as_std().get_envs()
    }
}

/// The most stdout bytes a bounded child process call may return.
pub const MAX_OUTPUT: usize = 2 * 1024 * 1024;
/// The most stderr bytes kept from a bounded child process call.
pub const MAX_STDERR: usize = 16 * 1024;
/// Default wall-clock limit for one cloud CLI call; the process group is killed when it elapses.
pub const TIMEOUT: Duration = Duration::from_secs(15);
/// Upper bound spent reaping a killed child process group after timeout or cancellation.
const REAP_TIMEOUT: Duration = Duration::from_secs(5);

/// Non-secret OS, locale, and CA-bundle environment variables safe to forward to CLI children.
/// Proxy URLs (`HTTP_PROXY`, `HTTPS_PROXY`, and lower-case forms) are excluded because they often
/// carry `user:pass@` credentials; callers that need proxy routing must validate them with
/// [`forward_validated_proxy_env`].
pub const BASE_ENV: &[&str] = &[
    "HOME",
    "USER",
    "LOGNAME",
    "TMPDIR",
    "TMP",
    "TEMP",
    "LANG",
    "LC_ALL",
    "LC_CTYPE",
    "TZ",
    "XDG_CONFIG_HOME",
    "XDG_CACHE_HOME",
    "XDG_DATA_HOME",
    "XDG_RUNTIME_DIR",
    "SSL_CERT_FILE",
    "SSL_CERT_DIR",
    "SystemRoot",
    "WINDIR",
    "COMSPEC",
    "USERPROFILE",
    "HOMEDRIVE",
    "HOMEPATH",
    "APPDATA",
    "LOCALAPPDATA",
    "ProgramData",
    "PATHEXT",
];

/// Proxy URL environment variables that may only be forwarded after rejecting embedded credentials.
pub const PROXY_ENV: &[&str] = &["HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "http_proxy", "https_proxy", "all_proxy"];

/// Proxy bypass list variables forwarded only alongside validated proxy settings.
pub const NO_PROXY_ENV: &[&str] = &["NO_PROXY", "no_proxy"];

/// Non-secret AWS CLI configuration, profile, region, and federation-file path variables.
pub const AWS_CLI_ENV: &[&str] = &[
    "AWS_PROFILE",
    "AWS_DEFAULT_PROFILE",
    "AWS_REGION",
    "AWS_DEFAULT_REGION",
    "AWS_CONFIG_FILE",
    "AWS_SHARED_CREDENTIALS_FILE",
    "AWS_CA_BUNDLE",
    "AWS_STS_REGIONAL_ENDPOINTS",
    "AWS_EC2_METADATA_DISABLED",
    "AWS_CONTAINER_CREDENTIALS_RELATIVE_URI",
    "AWS_CONTAINER_CREDENTIALS_FULL_URI",
    "AWS_CONTAINER_AUTHORIZATION_TOKEN_FILE",
    "AWS_ROLE_ARN",
    "AWS_WEB_IDENTITY_TOKEN_FILE",
    "AWS_ROLE_SESSION_NAME",
    "AWS_SDK_LOAD_CONFIG",
];

/// Non-secret Azure CLI configuration, cloud, tenant, and CA-bundle path variables.
pub const AZURE_CLI_ENV: &[&str] = &[
    "AZURE_CONFIG_DIR",
    "AZURE_CLOUD_NAME",
    "AZURE_TENANT_ID",
    "AZURE_SUBSCRIPTION_ID",
    "REQUESTS_CA_BUNDLE",
    "CURL_CA_BUNDLE",
];

/// Non-secret OpenSSH agent and ticket-cache location variables.
pub const SSH_ENV: &[&str] = &["SSH_AUTH_SOCK", "KRB5CCNAME"];

/// Return whether `path` is a regular file with execute permission (or any regular file on Windows).
pub fn is_executable_file(path: &Path) -> bool {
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

/// Collect absolute search directories from an inherited `PATH` followed by `extra_dirs`, dropping
/// relative entries and duplicates so the current working directory can never hijack child launches.
pub fn absolute_search_paths(inherited_path: Option<&OsStr>, extra_dirs: &[PathBuf]) -> Vec<PathBuf> {
    let mut paths: Vec<PathBuf> =
        inherited_path.into_iter().flat_map(std::env::split_paths).filter(|path| path.is_absolute()).collect();
    for dir in extra_dirs {
        if dir.is_absolute() && !paths.contains(dir) {
            paths.push(dir.clone());
        }
    }
    paths
}

/// Resolve the first executable matching any name in `names` within `absolute_search_paths`.
pub fn resolve_executable(names: &[&str], inherited_path: Option<&OsStr>, extra_dirs: &[PathBuf]) -> Option<PathBuf> {
    let paths = absolute_search_paths(inherited_path, extra_dirs);
    paths
        .iter()
        .flat_map(|dir| names.iter().map(move |name| dir.join(name)))
        .find(|candidate| is_executable_file(candidate))
}

/// Build a command with a cleared environment containing only the explicitly allow-listed parent variables.
pub fn command(program: impl AsRef<OsStr>, allow_inherited_env: &[&str]) -> Command {
    command_with_env_sets(program, &[allow_inherited_env])
}

/// Build a command with a cleared environment containing only parent variables from the given allow-list sets.
#[allow(clippy::disallowed_types, reason = "culprit-process is the sole child-process spawn wrapper")]
pub fn command_with_env_sets(program: impl AsRef<OsStr>, allow_inherited_env: &[&[&str]]) -> Command {
    let mut command = tokio::process::Command::new(program);
    command.env_clear();
    for set in allow_inherited_env {
        for &name in *set {
            if let Some(value) = std::env::var_os(name) {
                command.env(name, value);
            }
        }
    }
    Command(command)
}

fn invalid_proxy_error() -> Error {
    DeliveryProblem::InvalidContract.error()
}

fn is_valid_dns_host(host: &str) -> bool {
    if host.is_empty() || host.len() > 253 || host.starts_with('.') || host.ends_with('.') {
        return false;
    }
    let mut last = "";
    for label in host.split('.') {
        if label.is_empty()
            || label.len() > 63
            || label.starts_with('-')
            || label.ends_with('-')
            || !label.bytes().all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
        {
            return false;
        }
        last = label;
    }
    !last.bytes().all(|byte| byte.is_ascii_digit())
}

fn parse_proxy_port(port: &str) -> Result<u16> {
    if port.is_empty() || !port.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err(invalid_proxy_error());
    }
    port.parse::<u16>().ok().filter(|&p| p > 0).ok_or_else(invalid_proxy_error)
}

/// Validate a proxy URL from an environment variable, refusing embedded userinfo (`user:pass@`),
/// queries, fragments, non-root paths, malformed schemes/authorities, and control characters
/// without echoing the URL in the error.
pub fn validate_proxy_url(raw: &str) -> Result<&str> {
    if raw.is_empty() || raw.bytes().any(|byte| byte <= 0x20 || byte >= 0x7f) || raw.contains('\\') {
        return Err(invalid_proxy_error());
    }
    let (scheme, rest) = raw.split_once("://").ok_or_else(invalid_proxy_error)?;
    if !matches!(scheme.to_ascii_lowercase().as_str(), "http" | "https" | "socks4" | "socks4a" | "socks5" | "socks5h") {
        return Err(invalid_proxy_error());
    }
    if rest.contains('?') || rest.contains('#') {
        return Err(invalid_proxy_error());
    }
    let authority = match rest.split_once('/') {
        Some((authority, "")) => authority,
        Some(_) => return Err(invalid_proxy_error()),
        None => rest,
    };
    if authority.is_empty() || authority.contains('@') || authority.contains('%') {
        return Err(invalid_proxy_error());
    }
    if let Some(ipv6_rest) = authority.strip_prefix('[') {
        let (addr, tail) = ipv6_rest.split_once(']').ok_or_else(invalid_proxy_error)?;
        if addr.parse::<std::net::Ipv6Addr>().is_err() {
            return Err(invalid_proxy_error());
        }
        if !tail.is_empty() {
            let port = tail.strip_prefix(':').ok_or_else(invalid_proxy_error)?;
            parse_proxy_port(port)?;
        }
    } else {
        let host = match authority.split_once(':') {
            Some((host, port)) => {
                if port.contains(':') {
                    return Err(invalid_proxy_error());
                }
                parse_proxy_port(port)?;
                host
            }
            None => authority,
        };
        if host.parse::<std::net::Ipv4Addr>().is_err() && !is_valid_dns_host(host) {
            return Err(invalid_proxy_error());
        }
    }
    Ok(raw)
}

/// Validate a `NO_PROXY`/`no_proxy` bypass list without echoing its contents on error.
pub fn validate_no_proxy(raw: &str) -> Result<&str> {
    if raw.bytes().any(|byte| byte < 0x20 || byte >= 0x7f)
        || raw.contains('@')
        || raw.contains('%')
        || raw.contains('?')
        || raw.contains('#')
        || raw.contains('\\')
        || raw.contains("://")
    {
        return Err(invalid_proxy_error());
    }
    for entry in raw.split(',') {
        let entry = entry.trim();
        if entry.is_empty() || entry == "*" {
            continue;
        }
        if entry.bytes().any(|byte| byte.is_ascii_whitespace())
            || entry.contains("//")
            || !entry.bytes().all(|byte| {
                byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'-' | b':' | b'[' | b']' | b'*' | b'/')
            })
        {
            return Err(invalid_proxy_error());
        }
    }
    Ok(raw)
}

/// Forward validated proxy URL variables from the parent process environment onto `command`.
/// Refuses any proxy URL carrying userinfo or invalid syntax without echoing the URL in the error.
pub fn forward_validated_proxy_env(command: &mut Command) -> Result<()> {
    forward_validated_proxy_env_from(command, |name| std::env::var_os(name))
}

/// Forward validated proxy URL variables supplied by `env` onto `command`.
pub fn forward_validated_proxy_env_from(command: &mut Command, env: impl Fn(&str) -> Option<OsString>) -> Result<()> {
    for &name in PROXY_ENV {
        let Some(value) = env(name) else {
            continue;
        };
        let text = value.to_str().ok_or_else(invalid_proxy_error)?;
        if text.is_empty() {
            continue;
        }
        let validated = validate_proxy_url(text)?;
        command.env(name, validated);
    }
    for &name in NO_PROXY_ENV {
        let Some(value) = env(name) else {
            continue;
        };
        let text = value.to_str().ok_or_else(invalid_proxy_error)?;
        if text.is_empty() {
            continue;
        }
        let validated = validate_no_proxy(text)?;
        command.env(name, validated);
    }
    Ok(())
}

/// Child process wrapped in a kill-on-drop process group (Unix) or job object (Windows).
pub struct OwnedChild {
    pub child: Box<dyn ChildWrapper>,
    pub finished: bool,
}

impl OwnedChild {
    #[allow(clippy::disallowed_types, reason = "culprit-process is the sole child-process spawn wrapper")]
    pub fn spawn(command: Command) -> std::io::Result<Self> {
        let command = command.0;
        #[cfg(windows)]
        let command = {
            let mut command = command;
            command.creation_flags(0x08000000); // CREATE_NO_WINDOW for desktop launches.
            command
        };
        let mut command = CommandWrap::from(command);
        command.wrap(KillOnDrop);
        #[cfg(unix)]
        command.wrap(ProcessGroup::leader());
        #[cfg(windows)]
        command.wrap(JobObject);
        Ok(Self { child: command.spawn()?, finished: false })
    }

    /// Kill the owned process group (or job object) and reap the child within a bounded timeout.
    pub async fn terminate_and_reap(&mut self) -> std::io::Result<Option<ExitStatus>> {
        if self.finished {
            return Ok(None);
        }
        let _ = self.child.start_kill();
        match tokio::time::timeout(REAP_TIMEOUT, self.child.wait()).await {
            Ok(Ok(status)) => {
                self.finished = true;
                Ok(Some(status))
            }
            Ok(Err(error)) => {
                self.finished = true;
                Err(error)
            }
            Err(_) => Ok(None),
        }
    }
}

impl Drop for OwnedChild {
    fn drop(&mut self) {
        if !self.finished {
            let _ = self.child.start_kill();
        }
    }
}

async fn read_bounded(reader: impl tokio::io::AsyncRead + Unpin, limit: usize) -> Result<Vec<u8>> {
    let mut bytes = Vec::new();
    reader
        .take((limit + 1) as u64)
        .read_to_end(&mut bytes)
        .await
        .map_err(|_| Error::new(ErrorCode::ConnectionFailed, t!("engine.cloud_cli.unreadable")))?;
    if bytes.len() > limit {
        return Err(Error::new(ErrorCode::QueryFailed, t!("engine.cloud_cli.too_large"))
            .with_hint(t!("engine.cloud_cli.too_large_hint")));
    }
    Ok(bytes)
}

/// Run a child process directly with bounded stdout/stderr and the default timeout.
pub async fn run_output(command: Command) -> Result<Output> {
    run_output_within(command, TIMEOUT).await
}

/// Run a child process directly with bounded stdout/stderr and an explicit timeout.
///
/// The child is spawned before the deadline starts. On error or timeout the owned process tree
/// is killed and reaped within a bounded wait. Captured stdout/stderr bytes are never logged or
/// copied into error messages.
pub async fn run_output_within(mut command: Command, timeout: Duration) -> Result<Output> {
    command.stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::piped());
    let mut child = OwnedChild::spawn(command).map_err(|error| {
        Error::new(
            if error.kind() == std::io::ErrorKind::NotFound {
                ErrorCode::NotFound
            } else {
                ErrorCode::ConnectionFailed
            },
            t!("engine.cloud_cli.start_failed"),
        )
    })?;
    let Some(stdout) = child.child.stdout().take() else {
        let _ = child.terminate_and_reap().await;
        return Err(Error::new(ErrorCode::ConnectionFailed, t!("engine.cloud_cli.unreadable")));
    };
    let Some(stderr) = child.child.stderr().take() else {
        let _ = child.terminate_and_reap().await;
        return Err(Error::new(ErrorCode::ConnectionFailed, t!("engine.cloud_cli.unreadable")));
    };
    let outcome = tokio::time::timeout(timeout, async {
        tokio::try_join!(read_bounded(stdout, MAX_OUTPUT), read_bounded(stderr, MAX_STDERR), async {
            child
                .child
                .wait()
                .await
                .map_err(|_| Error::new(ErrorCode::ConnectionFailed, t!("engine.cloud_cli.stopped")))
        })
    })
    .await;
    match outcome {
        Ok(Ok((stdout, stderr, status))) => {
            child.finished = true;
            Ok(Output { stdout, stderr, status })
        }
        Ok(Err(error)) => {
            let _ = child.terminate_and_reap().await;
            Err(error)
        }
        Err(_) => {
            let _ = child.terminate_and_reap().await;
            Err(Error::new(ErrorCode::Timeout, t!("engine.cloud_cli.timeout"))
                .with_hint(t!("engine.cloud_cli.timeout_hint")))
        }
    }
}

/// Direct-execution `CommandRunner` that spawns an executable with an explicit argument vector.
pub struct ProgramRunner {
    build: Box<dyn Fn() -> Result<Command> + Send + Sync>,
}

impl ProgramRunner {
    /// Run a fixed executable name directly with a cleared environment and explicit inherited allow-list sets.
    pub fn program(executable: &'static str, allow_inherited_env: &'static [&'static [&'static str]]) -> Self {
        Self::with_builder(move || Ok(command_with_env_sets(executable, allow_inherited_env)))
    }

    /// Run a command constructed by the caller's executable resolver.
    pub fn with_builder(build: impl Fn() -> Result<Command> + Send + Sync + 'static) -> Self {
        Self { build: Box::new(build) }
    }
}

#[async_trait::async_trait]
impl CommandRunner for ProgramRunner {
    async fn output(&self, arguments: &[&str], environment: &[(&str, &str)]) -> Result<Output> {
        let mut command = (self.build)()?;
        command.args(arguments).envs(environment.iter().copied());
        run_output(command).await
    }
}

#[cfg(test)]
mod tests {
    use super::{
        BASE_ENV, Command, MAX_OUTPUT, MAX_STDERR, OwnedChild, ProgramRunner, absolute_search_paths, command,
        command_with_env_sets, forward_validated_proxy_env_from, read_bounded, resolve_executable, run_output,
        run_output_within, validate_proxy_url,
    };
    use culprit_auth::CommandRunner;
    use culprit_model::ErrorCode;
    use std::path::PathBuf;
    use std::process::Stdio;
    use std::time::Duration;

    const TEST_RUNTIME_ENV: &[&str] = &["PATH", "LD_LIBRARY_PATH", "DYLD_LIBRARY_PATH"];

    fn test_child(test: &str) -> Command {
        let mut cmd = command_with_env_sets(std::env::current_exe().unwrap(), &[BASE_ENV, TEST_RUNTIME_ENV]);
        cmd.args(["--exact", test, "--nocapture"]);
        cmd.env("LLVM_PROFILE_FILE", if cfg!(windows) { "NUL" } else { "/dev/null" });
        cmd
    }

    #[tokio::test]
    async fn output_limits_are_enforced_while_reading() {
        assert_eq!(read_bounded(&b"1234"[..], 4).await.unwrap(), b"1234");
        assert_eq!(read_bounded(&b"12345"[..], 4).await.unwrap_err().code, ErrorCode::QueryFailed);
    }

    #[test]
    fn child_fixture() {
        use std::io::Write;
        match std::env::var("CULPRIT_TEST_PROCESS_CHILD").as_deref() {
            Ok("large") => {
                let _ = std::io::stdout().write_all(&vec![b'x'; MAX_OUTPUT + 1]);
            }
            Ok("large-stderr") => {
                let _ = std::io::stderr().write_all(&b"private-cli-diagnostic".repeat(MAX_STDERR));
            }
            Ok("stdin") => {
                use std::io::Read;
                let mut input = Vec::new();
                std::io::stdin().read_to_end(&mut input).unwrap();
                assert!(input.is_empty());
                println!("CLI stdin reached EOF");
            }
            Ok("wrapper") => {
                let mut cmd = test_child("tests::child_fixture").0.into_std();
                cmd.env("CULPRIT_TEST_PROCESS_CHILD", "wait");
                if let Some(marker) = std::env::var_os("CULPRIT_TEST_PROCESS_MARKER") {
                    cmd.env("CULPRIT_TEST_PROCESS_MARKER", marker);
                }
                let _ = cmd.spawn().unwrap().wait();
            }
            Ok("wait") => {
                let path = std::path::PathBuf::from(std::env::var("CULPRIT_TEST_PROCESS_MARKER").unwrap());
                std::fs::write(path.with_extension("ready"), b"ready").unwrap();
                std::thread::sleep(Duration::from_secs(1));
                std::fs::write(path, b"finished").unwrap();
            }
            Ok("ignore-term") => {
                let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
                runtime.block_on(async {
                    #[cfg(unix)]
                    let _sigterm = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()).unwrap();
                    let path = std::path::PathBuf::from(std::env::var("CULPRIT_TEST_PROCESS_MARKER").unwrap());
                    std::fs::write(path.with_extension("ready"), b"ready").unwrap();
                    tokio::time::sleep(Duration::from_secs(2)).await;
                    std::fs::write(path, b"finished").unwrap();
                });
            }
            Ok("echo-env") => {
                let value = std::env::var("CULPRIT_TEST_LITERAL").unwrap_or_default();
                let _ = writeln!(std::io::stdout(), "LITERAL={value}");
            }
            Ok("env-parent") => {
                let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
                let output = runtime
                    .block_on(async {
                        let mut grandchild = command_with_env_sets(
                            std::env::current_exe().unwrap(),
                            &[BASE_ENV, TEST_RUNTIME_ENV, &["CULPRIT_TEST_ALLOWED"]],
                        );
                        grandchild
                            .args(["--exact", "tests::child_fixture", "--nocapture"])
                            .env("LLVM_PROFILE_FILE", if cfg!(windows) { "NUL" } else { "/dev/null" })
                            .env("CULPRIT_TEST_PROCESS_CHILD", "env-grandchild");
                        run_output(grandchild).await
                    })
                    .unwrap();
                let _ = std::io::stdout().write_all(&output.stdout);
            }
            Ok("env-grandchild") => {
                let allowed = std::env::var("CULPRIT_TEST_ALLOWED").unwrap_or_default();
                let secret = std::env::var("CULPRIT_TEST_PARENT_SECRET").unwrap_or_default();
                let http_proxy = std::env::var("HTTP_PROXY").unwrap_or_default();
                let https_proxy = std::env::var("https_proxy").unwrap_or_default();
                let _ = writeln!(
                    std::io::stdout(),
                    "ALLOWED={allowed};SECRET={secret};HTTP_PROXY={http_proxy};https_proxy={https_proxy}"
                );
            }
            _ => {}
        }
    }

    fn child(kind: &str) -> Command {
        let mut cmd = test_child("tests::child_fixture");
        cmd.env("CULPRIT_TEST_PROCESS_CHILD", kind);
        cmd
    }

    #[tokio::test]
    async fn a_large_cli_response_is_stopped_before_full_buffering() {
        assert_eq!(run_output(child("large")).await.unwrap_err().code, ErrorCode::QueryFailed);
    }

    #[tokio::test]
    async fn excessive_stderr_is_bounded_without_including_its_contents_in_the_error() {
        let error = run_output(child("large-stderr")).await.unwrap_err();
        assert_eq!(error.code, ErrorCode::QueryFailed);
        assert!(!serde_json::to_string(&error).unwrap().contains("private-cli-diagnostic"));
    }

    #[tokio::test]
    async fn cli_processes_cannot_wait_for_input() {
        let mut cmd = child("stdin");
        cmd.stdin(Stdio::piped());
        let output = run_output(cmd).await.unwrap();
        assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
        assert!(String::from_utf8_lossy(&output.stdout).contains("CLI stdin reached EOF"));
    }

    #[tokio::test]
    async fn program_runner_passes_arguments_and_environment_without_a_shell() {
        let runner = ProgramRunner::with_builder(|| {
            Ok(command_with_env_sets(std::env::current_exe().unwrap(), &[BASE_ENV, TEST_RUNTIME_ENV]))
        });
        let metacharacters = "$(echo shell); & | > /dev/null";
        let output = runner
            .output(
                &["--exact", "tests::child_fixture", "--nocapture"],
                &[
                    ("LLVM_PROFILE_FILE", if cfg!(windows) { "NUL" } else { "/dev/null" }),
                    ("CULPRIT_TEST_PROCESS_CHILD", "echo-env"),
                    ("CULPRIT_TEST_LITERAL", metacharacters),
                ],
            )
            .await
            .unwrap();
        assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
        assert!(String::from_utf8_lossy(&output.stdout).contains(&format!("LITERAL={metacharacters}")));
    }

    #[tokio::test]
    async fn cleared_environment_strips_parent_secrets_and_forwards_only_allowlist() {
        let mut parent = child("env-parent");
        parent
            .env("CULPRIT_TEST_PARENT_SECRET", "top-secret-parent-credential")
            .env("CULPRIT_TEST_ALLOWED", "expected-allowlist-value");
        let output = run_output(parent).await.unwrap();
        assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
        let stdout = String::from_utf8_lossy(&output.stdout);
        assert!(stdout.contains("ALLOWED=expected-allowlist-value;SECRET="), "unexpected child output: {stdout}");
        assert!(!stdout.contains("top-secret-parent-credential"));
        // Verify direct constructor clears env by default.
        let bare = command("example-binary", &[]);
        assert!(bare.get_envs().next().is_none());
    }

    #[tokio::test]
    async fn base_env_never_forwards_proxy_urls_with_credentials() {
        for var in ["HTTP_PROXY", "HTTPS_PROXY", "http_proxy", "https_proxy"] {
            assert!(!BASE_ENV.contains(&var), "BASE_ENV must not blindly forward {var}");
        }
        let mut parent = child("env-parent");
        parent
            .env("HTTP_PROXY", "http://alice:canary-proxy-pass@proxy.example.invalid:8080")
            .env("https_proxy", "https://bob:canary-https-pass@proxy.example.invalid:8443");
        let output = run_output(parent).await.unwrap();
        assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
        let stdout = String::from_utf8_lossy(&output.stdout);
        assert!(stdout.contains("HTTP_PROXY=;https_proxy="), "proxy env leaked into child: {stdout}");
        assert!(!stdout.contains("canary-proxy-pass") && !stdout.contains("canary-https-pass"));
    }

    #[test]
    fn validated_proxy_env_accepts_credential_free_urls_and_refuses_userinfo_without_echoing_url() {
        for ok in [
            "http://proxy.example.test:8080",
            "https://proxy.example.test",
            "http://[::1]:3128",
            "socks5://127.0.0.1:1080",
            "socks5h://proxy.internal:1080/",
        ] {
            assert_eq!(validate_proxy_url(ok).unwrap(), ok, "expected valid proxy {ok}");
        }

        let mut cmd = command("example-binary", &[]);
        forward_validated_proxy_env_from(&mut cmd, |name| match name {
            "HTTPS_PROXY" => Some("https://proxy.example.test:8443".into()),
            "HTTP_PROXY" => Some("".into()),
            _ => None,
        })
        .unwrap();
        let forwarded: Vec<_> = cmd
            .get_envs()
            .map(|(k, v)| (k.to_string_lossy().into_owned(), v.map(|v| v.to_string_lossy().into_owned())))
            .collect();
        assert_eq!(forwarded, vec![("HTTPS_PROXY".into(), Some("https://proxy.example.test:8443".into()))]);

        for bad in [
            "http://alice:canary-proxy-secret@proxy.example.test:8080",
            "https://canary-token@proxy.example.test",
            "http://alice%40proxy.example.test:8080",
            "http://alice:canary-pw\\@proxy.example.test:8080",
            "ftp://proxy.example.test:21",
            "http://proxy.example.test:0",
            "http://proxy.example.test:99999",
            "http://proxy.example.test\r\nX-Inject: canary",
            "not-a-proxy-url",
        ] {
            let err = validate_proxy_url(bad).unwrap_err();
            assert_eq!(err.code, ErrorCode::InvalidInput, "bad={bad}");
            let serialized = serde_json::to_string(&err).unwrap();
            assert!(!serialized.contains(bad), "error echoed proxy URL: {serialized}");
            assert!(!serialized.contains("canary"), "error leaked proxy secret: {serialized}");

            let mut cmd = command("example-binary", &[]);
            let err = forward_validated_proxy_env_from(&mut cmd, |name| (name == "HTTP_PROXY").then(|| bad.into()))
                .unwrap_err();
            assert_eq!(err.code, ErrorCode::InvalidInput);
            assert!(!serde_json::to_string(&err).unwrap().contains("canary"));
        }
    }

    #[test]
    fn base_env_excludes_no_proxy_and_proxy_validation_rejects_paths_queries_and_bad_hosts() {
        for var in ["NO_PROXY", "no_proxy", "ALL_PROXY", "all_proxy"] {
            assert!(!BASE_ENV.contains(&var), "BASE_ENV must not blindly forward {var}");
        }
        assert_eq!(validate_proxy_url("socks5h://proxy.internal:1080/").unwrap(), "socks5h://proxy.internal:1080/");
        for bad in [
            "socks5h://proxy.internal:1080/path",
            "http://proxy.example.test:8080/secret?k=canary",
            "http://proxy.example.test:8080?q=canary",
            "http://proxy.example.test:8080#canary",
            "http://.:8080",
            "http://..:8080",
            "http://-bad.example.test:8080",
            "http://bad-.example.test:8080",
            "http://a..b.example.test:8080",
            "http://.proxy.example.test:8080",
            "http://proxy.example.test.:8080",
            "http://proxy.example.test:+8080",
            "http://999.999.999.999:8080",
            "http://proxy%2f.example.test:8080",
        ] {
            let err = validate_proxy_url(bad).unwrap_err();
            assert_eq!(err.code, ErrorCode::InvalidInput, "expected rejection for {bad}");
            let serialized = serde_json::to_string(&err).unwrap();
            assert!(!serialized.contains("canary"), "error leaked canary for {bad}: {serialized}");
            assert!(!serialized.contains(bad), "error echoed proxy URL for {bad}: {serialized}");
        }

        let mut cmd = command("example-binary", &[]);
        forward_validated_proxy_env_from(&mut cmd, |name| match name {
            "NO_PROXY" => Some("localhost,127.0.0.1,.corp.example".into()),
            _ => None,
        })
        .unwrap();
        let envs: Vec<_> = cmd
            .get_envs()
            .map(|(k, v)| (k.to_string_lossy().into_owned(), v.map(|v| v.to_string_lossy().into_owned())))
            .collect();
        assert_eq!(envs, vec![("NO_PROXY".into(), Some("localhost,127.0.0.1,.corp.example".into()))]);

        for bad_no_proxy in ["localhost\r\nX-Inject: canary", "http://user:canary@proxy.test:8080", "a@b"] {
            let mut cmd = command("example-binary", &[]);
            let err =
                forward_validated_proxy_env_from(&mut cmd, |name| (name == "NO_PROXY").then(|| bad_no_proxy.into()))
                    .unwrap_err();
            assert_eq!(err.code, ErrorCode::InvalidInput, "bad_no_proxy={bad_no_proxy}");
            assert!(!serde_json::to_string(&err).unwrap().contains("canary"));
        }
    }

    async fn assert_child_stopped(timeout: bool) {
        let path = std::env::temp_dir().join(format!(
            "culprit-process-child-{}-{:?}",
            std::process::id(),
            std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos()
        ));
        let ready = path.with_extension("ready");
        let mut cmd = child("wrapper");
        cmd.env("CULPRIT_TEST_PROCESS_MARKER", &path);
        let task = tokio::spawn(async move { run_output_within(cmd, Duration::from_secs(120)).await });
        for _ in 0..500 {
            if ready.exists() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert!(ready.exists(), "The owned test child did not start");
        if timeout {
            tokio::time::pause();
            tokio::time::advance(Duration::from_secs(121)).await;
            let error = task.await.unwrap().unwrap_err();
            tokio::time::resume();
            assert_eq!(error.code, ErrorCode::Timeout);
        } else {
            task.abort();
            assert!(task.await.unwrap_err().is_cancelled());
        }
        tokio::time::sleep(Duration::from_millis(1200)).await;
        assert!(!path.exists(), "A retired CLI child continued running");
        let _ = std::fs::remove_file(ready);
    }

    #[tokio::test]
    async fn caller_cancellation_kills_the_child() {
        assert_child_stopped(false).await;
    }

    #[tokio::test]
    async fn deadline_kills_the_child() {
        assert_child_stopped(true).await;
    }

    #[tokio::test]
    async fn timeout_kills_and_reaps_child_ignoring_sigterm() {
        let path = std::env::temp_dir().join(format!(
            "culprit-process-ignore-term-{}-{:?}",
            std::process::id(),
            std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos()
        ));
        let ready = path.with_extension("ready");
        let mut cmd = child("ignore-term");
        cmd.env("CULPRIT_TEST_PROCESS_MARKER", &path);
        let error = run_output_within(cmd, Duration::from_millis(300)).await.unwrap_err();
        assert_eq!(error.code, ErrorCode::Timeout);
        tokio::time::sleep(Duration::from_millis(2200)).await;
        assert!(!path.exists(), "Child ignoring SIGTERM was not killed on timeout");
        let _ = std::fs::remove_file(&ready);

        // Also assert OwnedChild::terminate_and_reap explicitly reaps a child that ignores SIGTERM.
        let path2 = path.with_extension("reap");
        let ready2 = path2.with_extension("ready");
        let mut cmd2 = child("ignore-term");
        cmd2.env("CULPRIT_TEST_PROCESS_MARKER", &path2)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        let mut owned = OwnedChild::spawn(cmd2).unwrap();
        for _ in 0..500 {
            if ready2.exists() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert!(ready2.exists(), "SIGTERM-ignoring child did not start");
        let status = owned.terminate_and_reap().await.unwrap();
        assert!(status.is_some(), "terminate_and_reap must reap the killed process");
        assert!(!status.unwrap().success());
        assert!(owned.finished);
        let _ = std::fs::remove_file(&ready2);
        let _ = std::fs::remove_file(&path2);
    }

    #[test]
    fn resolve_executable_drops_relative_path_entries() {
        let dir = std::env::temp_dir().join(format!(
            "culprit-process-resolve-{}-{}",
            std::process::id(),
            std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let tool = dir.join("sample-tool");
        std::fs::write(&tool, b"#!/bin/sh\n").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&tool, std::fs::Permissions::from_mode(0o755)).unwrap();
        }
        let relative = std::env::join_paths([PathBuf::from("."), PathBuf::from("relative-dir")]).unwrap();
        assert_eq!(resolve_executable(&["sample-tool"], Some(&relative), &[]), None);
        assert_eq!(resolve_executable(&["sample-tool"], Some(&relative), std::slice::from_ref(&dir)), Some(tool));
        assert_eq!(absolute_search_paths(Some(&relative), std::slice::from_ref(&dir)), vec![dir.clone()]);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
