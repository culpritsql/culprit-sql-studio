//! Lazy OpenSSH forwarding. Culprit owns loopback listeners continuously; each database TCP session owns an `ssh -W`
//! process tree. The last provider releases the listeners, their sessions and children. No background SSH master is
//! created, no database hostname is rewritten, and there is no direct-network fallback after an SSH failure.
mod command;
mod config;
#[cfg(test)]
mod tests;

use std::collections::HashMap;
use std::process::Stdio;
use std::sync::{Arc, Mutex, OnceLock, Weak};
use std::time::Duration;

use culprit_core::{
    ConnectionAttempt, ConnectionEndpoint, ConnectionSpec, ConnectionTransport, EngineId, Error, ErrorCode, Result,
    SshConfig, t,
};
use culprit_protocol::{RecoveryLabel, RecoveryTransport};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Notify, Semaphore};
use tokio::task::JoinHandle;

use config::{Target, normalize_in};
use culprit_process::{Command, OwnedChild};

/// Show the selected jump or OpenSSH alias without retaining its login or identity file.
pub(crate) fn recovery_transport(ssh: Option<&SshConfig>, draft: bool) -> RecoveryTransport {
    let Some(ssh) = ssh else { return RecoveryTransport::Direct { draft } };
    let parsed = config::jump(&ssh.destination, ssh.port).ok();
    let jump = parsed.as_ref().and_then(|jump| RecoveryLabel::from_configured(jump.host));
    RecoveryTransport::Ssh {
        draft,
        jump: jump.unwrap_or(RecoveryLabel::Masked),
        port: parsed.and_then(|jump| jump.port),
    }
}

/// SSH routes one workspace keeps; a dial past it fails before creating a listener or task.
const MAX_ROUTES: usize = 16;
/// Database sessions, pending or connected, through one route.
const MAX_ROUTE_SESSIONS: usize = 8;
/// Database sessions, pending or connected, across all of a workspace's routes.
const MAX_SESSIONS: usize = 32;
/// The most of OpenSSH's error output kept to diagnose a failed route.
const MAX_STDERR: usize = 16 * 1024;
/// How long a stopping SSH child gets to exit and report before it is killed.
const STOP_TIMEOUT: Duration = Duration::from_secs(1);
/// After the client closes its side, how long the final response may stay idle before the route closes, so a gone
/// client can't keep an SSH process alive.
const DRAIN_IDLE_TIMEOUT: Duration = Duration::from_secs(1);

type Factory = Arc<dyn Fn(&SshConfig, &Target) -> Result<Command> + Send + Sync>;
struct Attempt {
    error: Arc<OnceLock<Error>>,
    canceled: Arc<Notify>,
}

impl ConnectionAttempt for Attempt {
    fn failure(&self) -> Option<Error> {
        self.error.get().cloned()
    }
}

impl Drop for Attempt {
    fn drop(&mut self) {
        self.canceled.notify_one();
    }
}

pub(crate) fn validate_spec_in(
    spec: &mut ConnectionSpec,
    admitted: Option<culprit_core::ResolvedEngine>,
) -> Result<()> {
    if let Some(ssh) = spec.ssh.take() {
        let engine = spec.engine.as_ref().ok_or_else(|| Error::invalid(t!("engine.ssh.no_engine")))?;
        let admitted =
            admitted.filter(|owner| &owner.id() == engine).ok_or(culprit_core::EngineRefusal::InvalidSource)?;
        let ssh = normalize_in(ssh, admitted.spec())?;
        spec.host = Target::new(&spec.host, spec.port.unwrap_or(1))?.host;
        spec.ssh = Some(ssh);
    }
    Ok(())
}

#[derive(PartialEq, Eq, Hash)]
struct Key {
    engine: Option<EngineId>,
    host: String,
    port: u16,
    options: Vec<(String, String)>,
    ssh: SshConfig,
}

pub(crate) struct Manager {
    routes: Mutex<HashMap<Key, Weak<Route>>>,
    sessions: Arc<Semaphore>,
    factory: Factory,
}

impl Default for Manager {
    fn default() -> Self {
        Self {
            routes: Mutex::new(HashMap::new()),
            sessions: Arc::new(Semaphore::new(MAX_SESSIONS)),
            factory: Arc::new(command::command),
        }
    }
}

impl Manager {
    pub fn attach_in(&self, spec: &mut ConnectionSpec, engine: Option<culprit_core::ResolvedEngine>) -> Result<()> {
        validate_spec_in(spec, engine)?;
        let Some(ssh) = spec.ssh.clone() else { return Ok(()) };
        let admitted = engine
            .filter(|owner| spec.engine.as_ref().is_some_and(|id| id == &owner.id()))
            .ok_or(culprit_core::EngineRefusal::InvalidSource)?;
        let configured_port = spec
            .port
            .or_else(|| admitted.spec().default_port())
            .ok_or_else(|| Error::invalid(t!("engine.ssh.bad_target")))?;
        let configured = Target::new(spec.host.trim(), configured_port)?;
        // Fail before database credentials are requested when OpenSSH is missing. This constructs a command only.
        (self.factory)(&ssh, &configured)?;
        let options: Vec<(String, String)> =
            spec.options.iter().map(|(k, v)| (k.clone(), v.clone())).collect();
        let key = Key {
            engine: spec.engine.clone(),
            host: configured.host.clone(),
            port: configured.port,
            options: options.clone(),
            ssh: ssh.clone(),
        };
        let mut routes = self.routes.lock().map_err(|_| Error::internal(t!("engine.ssh.registry_unavailable")))?;
        routes.retain(|_, route| route.strong_count() > 0);
        let route = if let Some(route) = routes.get(&key).and_then(Weak::upgrade) {
            route
        } else {
            if routes.len() >= MAX_ROUTES {
                return Err(busy(&t!("engine.ssh.too_many_routes")));
            }
            let route = Arc::new(Route {
                ssh: ssh.clone(),
                configured,
                engine_profile: admitted.spec(),
                options,
                state: tokio::sync::Mutex::new(Vec::new()),
                sessions: self.sessions.clone(),
                local_sessions: Arc::new(Semaphore::new(MAX_ROUTE_SESSIONS)),
                factory: self.factory.clone(),
            });
            routes.insert(key, Arc::downgrade(&route));
            route
        };
        spec.ssh = Some(ssh);
        spec.transport = Some(route);
        Ok(())
    }
}

struct Route {
    ssh: SshConfig,
    configured: Target,
    engine_profile: &'static culprit_core::Profile,
    options: Vec<(String, String)>,
    state: tokio::sync::Mutex<Vec<Forwarder>>,
    sessions: Arc<Semaphore>,
    local_sessions: Arc<Semaphore>,
    factory: Factory,
}

fn is_forbidden_v4(v4: std::net::Ipv4Addr) -> bool {
    v4.is_loopback() || v4.is_link_local() || v4.is_unspecified()
}

fn is_non_canonical_numeric_ip(host: &str) -> bool {
    let bare = host.strip_suffix('.').unwrap_or(host);
    !bare.is_empty()
        && bare.split('.').all(|label| {
            !label.is_empty()
                && (label.bytes().all(|b| b.is_ascii_digit())
                    || label
                        .strip_prefix("0x")
                        .or_else(|| label.strip_prefix("0X"))
                        .is_some_and(|hex| !hex.is_empty() && hex.bytes().all(|b| b.is_ascii_hexdigit())))
        })
}

fn is_forbidden_redirect_host(host: &str) -> bool {
    let trimmed = host.trim();
    let unbracketed = trimmed.strip_prefix('[').and_then(|rest| rest.strip_suffix(']')).unwrap_or(trimmed);
    if let Ok(ip) = unbracketed.parse::<std::net::IpAddr>() {
        return match ip {
            std::net::IpAddr::V4(v4) => is_forbidden_v4(v4),
            std::net::IpAddr::V6(v6) => {
                v6.is_loopback()
                    || v6.is_unspecified()
                    || (v6.segments()[0] & 0xffc0) == 0xfe80
                    || v6.to_ipv4_mapped().is_some_and(is_forbidden_v4)
                    || v6.to_ipv4().is_some_and(is_forbidden_v4)
            }
        };
    }
    if unbracketed.ends_with("..") || is_non_canonical_numeric_ip(unbracketed) {
        return true;
    }
    let bare = unbracketed.strip_suffix('.').unwrap_or(unbracketed).to_ascii_lowercase();
    bare == "localhost" || bare.ends_with(".localhost")
}

impl Route {
    fn validate_endpoint(&self, target: &Target) -> Result<()> {
        if target.port == self.configured.port && target.host.eq_ignore_ascii_case(&self.configured.host) {
            return Ok(());
        }
        if is_forbidden_redirect_host(&target.host) {
            return Err(Error::new(ErrorCode::ConnectionFailed, t!("engine.ssh.target_refused")));
        }
        let option_refs: Vec<(&str, &str)> = self.options.iter().map(|(k, v)| (k.as_str(), v.as_str())).collect();
        if !self.engine_profile.allows_redirect_target(
            &self.configured.host,
            &target.host,
            target.port,
            &option_refs,
        ) {
            return Err(Error::new(ErrorCode::ConnectionFailed, t!("engine.ssh.target_refused")));
        }
        Ok(())
    }
}

struct Forwarder {
    task: JoinHandle<()>,
}

impl Drop for Forwarder {
    fn drop(&mut self) {
        self.task.abort();
    }
}

#[async_trait::async_trait]
impl ConnectionTransport for Route {
    async fn endpoint(&self, host: &str, port: u16) -> Result<ConnectionEndpoint> {
        let target = Target::new(host, port)?;
        self.validate_endpoint(&target)?;
        let mut state = self.state.lock().await;
        state.retain(|forwarder| !forwarder.task.is_finished());
        // Reserve capacity before binding or creating a waiting task. Every endpoint accepts exactly one socket.
        let local =
            self.local_sessions.clone().try_acquire_owned().map_err(|_| busy(&t!("engine.ssh.too_many_sessions")))?;
        let global =
            self.sessions.clone().try_acquire_owned().map_err(|_| busy(&t!("engine.ssh.too_many_sessions")))?;
        let listener = TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))
            .await
            .map_err(|_| Error::new(ErrorCode::ConnectionFailed, t!("engine.ssh.bind_failed")))?;
        let address = listener.local_addr().map_err(|_| Error::internal(t!("engine.ssh.no_address")))?;
        let attempt = Arc::new(Attempt { error: Arc::new(OnceLock::new()), canceled: Arc::new(Notify::new()) });
        let (error, canceled) = (attempt.error.clone(), attempt.canceled.clone());
        let (ssh, factory) = (self.ssh.clone(), self.factory.clone());
        let task = tokio::spawn(async move {
            let _permits = (local, global);
            let accepted = tokio::select! {
                biased;
                _ = canceled.notified() => return,
                accepted = accept(&listener) => accepted,
            };
            drop(listener);
            let result = match accepted {
                Ok(mut stream) => {
                    let result = forward(&mut stream, &ssh, &target, &factory).await;
                    // Publish this attempt's diagnosis before the driver sees TCP EOF.
                    if let Err(failure) = result {
                        let _ = error.set(failure);
                    }
                    return;
                }
                Err(_) => Error::new(ErrorCode::ConnectionFailed, t!("engine.ssh.listener_stopped")),
            };
            let _ = error.set(result);
        });
        state.push(Forwarder { task });
        Ok(ConnectionEndpoint { address, attempt: Some(attempt) })
    }
}

fn busy(message: &str) -> Error {
    Error::new(ErrorCode::ConnectionFailed, message).with_hint(t!("engine.ssh.busy_hint"))
}

async fn accept(listener: &TcpListener) -> std::io::Result<TcpStream> {
    for retry in 0..5 {
        match listener.accept().await {
            Ok((stream, _)) => return Ok(stream),
            Err(error) if retry == 4 => return Err(error),
            // A transient accept/resource error belongs to this pending dial, never to already running sessions.
            Err(_) => tokio::time::sleep(Duration::from_millis(20 << retry)).await,
        }
    }
    unreachable!()
}

async fn diagnostics(reader: impl AsyncRead + Unpin) -> Result<Vec<u8>> {
    let mut bytes = Vec::new();
    reader.take((MAX_STDERR + 1) as u64).read_to_end(&mut bytes).await.map_err(|_| command::failure(&[]))?;
    if bytes.len() > MAX_STDERR {
        return Err(Error::new(ErrorCode::ConnectionFailed, t!("engine.ssh.diagnostics_too_large"))
            .with_hint(t!("engine.ssh.diagnostics_too_large_hint")));
    }
    Ok(bytes)
}

async fn relay(
    mut input: impl AsyncRead + Unpin,
    mut output: impl AsyncWrite + Unpin,
    bytes: &mut u64,
    progress: Option<&Notify>,
) -> std::io::Result<()> {
    let mut buffer = [0; 8192];
    loop {
        let read = input.read(&mut buffer).await?;
        if read == 0 {
            return Ok(());
        }
        *bytes += read as u64;
        output.write_all(&buffer[..read]).await?;
        if let Some(progress) = progress {
            progress.notify_one();
        }
    }
}

async fn forward(stream: &mut TcpStream, ssh: &SshConfig, target: &Target, factory: &Factory) -> Result<()> {
    let _ = stream.set_nodelay(true);
    let mut command = factory(ssh, target)?;
    command.stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped());
    let mut child = OwnedChild::spawn(command).map_err(|error| {
        Error::new(
            if error.kind() == std::io::ErrorKind::NotFound {
                ErrorCode::NotFound
            } else {
                ErrorCode::ConnectionFailed
            },
            t!("engine.ssh.start_failed"),
        )
        .with_hint(t!("engine.ssh.start_failed_hint"))
    })?;
    let Some(stdin) = child.child.stdin().take() else {
        let _ = child.terminate_and_reap().await;
        return Err(Error::internal(t!("engine.ssh.stdin_unavailable")));
    };
    let Some(stdout) = child.child.stdout().take() else {
        let _ = child.terminate_and_reap().await;
        return Err(Error::internal(t!("engine.ssh.stdout_unavailable")));
    };
    let Some(stderr) = child.child.stderr().take() else {
        let _ = child.terminate_and_reap().await;
        return Err(Error::internal(t!("engine.ssh.stderr_unavailable")));
    };
    let (read, write) = stream.split();
    let (mut sent, mut received) = (0, 0);
    let diagnostics = diagnostics(stderr);
    tokio::pin!(diagnostics);
    let mut stderr = None;
    let mut remote_closed = false;
    {
        let progress = Notify::new();
        let outgoing = relay(read, stdin, &mut sent, None);
        let incoming = relay(stdout, write, &mut received, Some(&progress));
        let drain = tokio::time::sleep(DRAIN_IDLE_TIMEOUT);
        tokio::pin!(drain);
        let mut half_closed = false;
        tokio::pin!(outgoing, incoming);
        loop {
            tokio::select! {
                biased;
                bytes = &mut diagnostics, if stderr.is_none() => {
                    let failed = bytes.is_err();
                    stderr = Some(bytes);
                    if failed { break }
                    // Closing stderr does not close stdout: retain every pending database byte.
                },
                result = &mut outgoing, if !half_closed => {
                    if result.is_err() { break }
                    half_closed = true;
                    drain.as_mut().reset(tokio::time::Instant::now() + DRAIN_IDLE_TIMEOUT);
                },
                _ = progress.notified(), if half_closed => {
                    drain.as_mut().reset(tokio::time::Instant::now() + DRAIN_IDLE_TIMEOUT);
                },
                _ = &mut incoming => { remote_closed = true; break },
                _ = &mut drain, if half_closed => break,
            }
        }
    };
    // Kill the whole owned group/job and reap the leader; pipes may also be held by ProxyCommand descendants.
    let _ = child.terminate_and_reap().await;
    let stderr = match stderr {
        Some(bytes) => bytes,
        None => tokio::time::timeout(STOP_TIMEOUT, &mut diagnostics)
            .await
            .map_err(|_| command::failure(&[]))
            .and_then(|bytes| bytes),
    };
    // Once any database byte arrives, handshake/protocol diagnostics belong to the driver, even if ssh logs EOF.
    if received == 0 {
        let stderr = stderr?;
        if !stderr.is_empty() || remote_closed {
            return Err(command::failure(&stderr));
        }
    }
    Ok(())
}
