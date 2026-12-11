use std::io::{self, BufRead, IsTerminal, Write};

use culprit_core::{Error, Result, Secret, t};

pub(super) enum PasswordInput {
    Line(Secret),
    Interrupted(u8),
}

pub(super) async fn read(prompt: &str) -> Result<PasswordInput> {
    if !std::io::stdin().is_terminal() {
        return read_line(io::stdin().lock()).map(PasswordInput::Line).map_err(|_| password_read_error());
    }

    // Poll signals first so their handlers are installed before hiding input. Dropping the prompt branch restores
    // the mode, even when the OS is still waiting for a line of input.
    let result = tokio::select! {
        biased;
        status = interruption() => status.map(PasswordInput::Interrupted),
        password = read_hidden(prompt) => password.map(PasswordInput::Line),
    };
    let _ = writeln!(io::stderr());
    result
}

#[cfg(unix)]
async fn interruption() -> Result<u8> {
    use tokio::signal::unix::{SignalKind, signal};
    let mut interrupt = signal(SignalKind::interrupt()).map_err(|_| terminal_error())?;
    let mut terminate = signal(SignalKind::terminate()).map_err(|_| terminal_error())?;
    let mut hangup = signal(SignalKind::hangup()).map_err(|_| terminal_error())?;
    let (received, kind) = tokio::select! {
        event = interrupt.recv() => (event, SignalKind::interrupt()),
        event = terminate.recv() => (event, SignalKind::terminate()),
        event = hangup.recv() => (event, SignalKind::hangup()),
    };
    received.ok_or_else(terminal_error)?;
    Ok(128 + kind.as_raw_value() as u8)
}

#[cfg(not(unix))]
async fn interruption() -> Result<u8> {
    tokio::signal::ctrl_c().await.map(|()| 130).map_err(|_| terminal_error())
}

async fn read_hidden(prompt: &str) -> Result<Secret> {
    let terminal_failed = terminal_error();
    let read_failed = password_read_error();
    let restore_help = t!("cli.password_restore_echo");
    // Release aborts on panic and skips Drop, so use only fallible I/O and avoid panicking while this guard owns echo.
    let _echo = EchoGuard::hide(&terminal_failed, restore_help)?;
    write!(io::stderr(), "{prompt} ").map_err(|_| terminal_failed.clone())?;
    io::stderr().flush().map_err(|_| terminal_failed.clone())?;

    // A Tokio blocking task would keep the runtime alive on Ctrl-C. The CLI exits after this command, so the
    // reader can be detached on cancellation while the prompt still owns and restores the terminal mode.
    let (sender, receiver) = tokio::sync::oneshot::channel();
    std::thread::Builder::new()
        .spawn(move || {
            let _ = sender.send(read_line(io::stdin().lock()));
        })
        .map_err(|_| terminal_failed.clone())?;
    receiver.await.map_err(|_| terminal_failed)?.map_err(|_| read_failed)
}

fn read_line(mut input: impl BufRead) -> io::Result<Secret> {
    let mut line = String::new();
    input.read_line(&mut line)?;
    line.truncate(line.trim_end_matches(['\r', '\n']).len());
    Ok(line.into())
}

fn password_read_error() -> Error {
    Error::invalid(t!("cli.password_read_failed"))
}

fn terminal_error() -> Error {
    Error::internal(t!("cli.password_terminal_failed"))
}

#[cfg(unix)]
struct EchoGuard {
    mode: String,
    restore_help: String,
}

#[cfg(unix)]
fn is_executable_file(path: &std::path::Path) -> bool {
    use std::os::unix::fs::PermissionsExt;
    std::fs::metadata(path).is_ok_and(|metadata| metadata.is_file() && metadata.permissions().mode() & 0o111 != 0)
}

#[cfg(unix)]
fn resolve_stty_in(inherited_path: Option<&std::ffi::OsStr>, fixed_dirs: &[std::path::PathBuf]) -> std::path::PathBuf {
    let mut dirs: Vec<std::path::PathBuf> = fixed_dirs.iter().filter(|dir| dir.is_absolute()).cloned().collect();
    for dir in inherited_path.into_iter().flat_map(std::env::split_paths).filter(|dir| dir.is_absolute()) {
        if !dirs.contains(&dir) {
            dirs.push(dir);
        }
    }
    dirs.into_iter()
        .map(|dir| dir.join("stty"))
        .find(|candidate| is_executable_file(candidate))
        .unwrap_or_else(|| std::path::PathBuf::from("/usr/bin/stty"))
}

#[cfg(unix)]
impl EchoGuard {
    #[allow(clippy::disallowed_types, reason = "synchronous TTY echo toggle in Drop cannot run async culprit-process")]
    fn stty() -> std::process::Command {
        use std::process::{Command, Stdio};
        let inherited = std::env::var_os("PATH");
        let fixed = [std::path::PathBuf::from("/bin"), std::path::PathBuf::from("/usr/bin")];
        let program = resolve_stty_in(inherited.as_deref(), &fixed);
        let mut command = Command::new(program);
        command.env_clear();
        command.stdin(Stdio::inherit()).stderr(Stdio::null());
        command
    }

    fn hide(error: &Error, restore_help: String) -> Result<Self> {
        let saved = Self::stty().arg("-g").output().map_err(|_| error.clone())?;
        if !saved.status.success() {
            return Err(error.clone());
        }
        let mode = String::from_utf8(saved.stdout).map_err(|_| error.clone())?;
        let guard = Self { mode: mode.trim_end().to_owned(), restore_help };
        if !Self::set("-echo") {
            return Err(error.clone());
        }
        Ok(guard)
    }

    fn set(mode: &str) -> bool {
        Self::stty().arg(mode).stdout(std::process::Stdio::null()).status().is_ok_and(|status| status.success())
    }
}

#[cfg(unix)]
impl Drop for EchoGuard {
    fn drop(&mut self) {
        if !Self::set(&self.mode) {
            let _ = writeln!(io::stderr(), "{}", self.restore_help);
        }
    }
}

#[cfg(windows)]
struct EchoGuard {
    input: windows_sys::Win32::Foundation::HANDLE,
    mode: windows_sys::Win32::System::Console::CONSOLE_MODE,
    restore_help: String,
}

#[cfg(windows)]
impl EchoGuard {
    fn hide(error: &Error, restore_help: String) -> Result<Self> {
        use windows_sys::Win32::System::Console::{
            ENABLE_ECHO_INPUT, GetConsoleMode, GetStdHandle, STD_INPUT_HANDLE, SetConsoleMode,
        };
        let mut mode = 0;
        // SAFETY: GetConsoleMode checks the returned handle and writes to the live mode variable. The standard
        // handle stays owned by the process and we only set a mode after confirming that it is a console input.
        unsafe {
            let input = GetStdHandle(STD_INPUT_HANDLE);
            if GetConsoleMode(input, &mut mode) == 0 || SetConsoleMode(input, mode & !ENABLE_ECHO_INPUT) == 0 {
                return Err(error.clone());
            }
            Ok(Self { input, mode, restore_help })
        }
    }
}

#[cfg(windows)]
impl Drop for EchoGuard {
    fn drop(&mut self) {
        use windows_sys::Win32::System::Console::SetConsoleMode;
        // SAFETY: restore the mode saved from the same process-owned console input handle.
        if unsafe { SetConsoleMode(self.input, self.mode) } == 0 {
            let _ = writeln!(io::stderr(), "{}", self.restore_help);
        }
    }
}

#[cfg(not(any(unix, windows)))]
struct EchoGuard;

#[cfg(not(any(unix, windows)))]
impl EchoGuard {
    fn hide(error: &Error, _restore_help: String) -> Result<Self> {
        Err(error.clone())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_one_password_line_preserving_its_spaces() {
        assert!(read_line(" demo password \r\nsecond line".as_bytes()).unwrap().expose_secret() == " demo password ");
        assert!(read_line(&b"no terminator"[..]).unwrap().expose_secret() == "no terminator");
        assert!(read_line(&b"\xff\n"[..]).is_err());
    }

    #[test]
    fn an_unterminated_password_longer_than_the_cap_is_refused_without_reading_the_rest() {
        /// No outer `BufReader`: `Read::read` never returns more than `buf.len()`, so `take(cap)` stops at the cap.
        struct Stream {
            left: u64,
            consumed: u64,
            staged: Vec<u8>,
            pos: usize,
        }
        impl Stream {
            fn stage(&mut self) {
                if self.pos < self.staged.len() || self.left == 0 {
                    return;
                }
                let n = (8 * 1024).min(self.left as usize);
                self.staged.clear();
                self.staged.resize(n, b'a');
                self.pos = 0;
                self.left -= n as u64;
                self.consumed += n as u64;
            }
        }
        impl std::io::Read for Stream {
            fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
                if buf.is_empty() || self.left == 0 {
                    return Ok(0);
                }
                let n = (buf.len() as u64).min(self.left) as usize;
                buf[..n].fill(b'a');
                self.left -= n as u64;
                self.consumed += n as u64;
                Ok(n)
            }
        }
        impl std::io::BufRead for Stream {
            fn fill_buf(&mut self) -> io::Result<&[u8]> {
                self.stage();
                Ok(&self.staged[self.pos..])
            }

            fn consume(&mut self, amt: usize) {
                self.pos += amt;
            }
        }
        let mut stream = Stream { left: 100 * 1024 * 1024, consumed: 0, staged: Vec::new(), pos: 0 };
        let result = read_line(&mut stream);
        assert!(result.is_err(), "a password with no newline past the cap must be refused");
        assert!(stream.consumed <= 64 * 1024 + 1, "read {} bytes", stream.consumed);
    }

    #[cfg(unix)]
    #[test]
    fn stty_command_uses_absolute_path_and_does_not_forward_path() {
        let command = EchoGuard::stty();
        assert!(
            std::path::Path::new(command.get_program()).is_absolute(),
            "stty must resolve to an absolute path, got {:?}",
            command.get_program()
        );
        assert!(command.get_envs().all(|(key, _)| key != "PATH"), "stty must not inherit PATH");

        let relative =
            std::env::join_paths([std::path::PathBuf::from("."), std::path::PathBuf::from("relative-bin")]).unwrap();
        let resolved = resolve_stty_in(Some(&relative), &[]);
        assert!(resolved.is_absolute(), "relative PATH entries must never yield a relative stty path");
    }
}
