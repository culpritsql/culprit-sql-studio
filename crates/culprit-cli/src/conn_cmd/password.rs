use std::io::{self, IsTerminal, Read, Write};

use culprit_model::{
    Secret,
    error::{Error, Result},
    t,
};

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

const MAX_PASSWORD_BYTES: usize = 64 * 1024;

/// One reader for a prompted line and for `--password-stdin`. The buffer is reserved up front and wiped on drop.
/// A line stops at the first newline; stdin reads through EOF. Both refuse more than 64 KiB before the rest is read.
fn read_capped(input: impl Read, until_newline: bool) -> io::Result<Secret> {
    let mut raw = zeroize::Zeroizing::new(Vec::<u8>::with_capacity(MAX_PASSWORD_BYTES + 1));
    let mut limited = input.take((MAX_PASSWORD_BYTES as u64) + 1);
    if until_newline {
        let mut byte = [0u8; 1];
        while raw.len() <= MAX_PASSWORD_BYTES {
            if limited.read(&mut byte)? == 0 {
                break;
            }
            raw.push(byte[0]);
            if byte[0] == b'\n' {
                break;
            }
        }
    } else {
        limited.read_to_end(&mut raw)?;
    }
    if raw.len() > MAX_PASSWORD_BYTES {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "password exceeds 64 KiB"));
    }
    let mut text = match String::from_utf8(std::mem::take(&mut *raw)) {
        Ok(text) => zeroize::Zeroizing::new(text),
        Err(err) => {
            let _bytes = zeroize::Zeroizing::new(err.into_bytes());
            return Err(io::Error::new(io::ErrorKind::InvalidData, "password is not utf-8"));
        }
    };
    let end = text.trim_end_matches(['\r', '\n']).len();
    text.truncate(end);
    Ok(std::mem::take(&mut *text).into())
}

fn read_line(input: impl Read) -> io::Result<Secret> {
    read_capped(input, true)
}

pub(super) fn read_to_end(input: impl Read) -> Result<Secret> {
    read_capped(input, false).map_err(|_| password_read_error())
}

fn password_read_error() -> Error {
    Error::invalid(t!("cli.password_read_failed"))
}

fn terminal_error() -> Error {
    Error::internal(t!("cli.password_terminal_failed"))
}

#[cfg(unix)]
use nix::sys::termios::{self, LocalFlags, SetArg, Termios};

#[cfg(unix)]
struct EchoGuard {
    terminal: std::os::fd::OwnedFd,
    saved: Termios,
    restore_help: String,
}

#[cfg(unix)]
impl EchoGuard {
    fn hide(error: &Error, restore_help: String) -> Result<Self> {
        Self::hide_on(io::stdin(), restore_help).map_err(|_| error.clone())
    }

    fn hide_on(input: impl std::os::fd::AsFd, restore_help: String) -> io::Result<Self> {
        // Keep the original terminal open even if the input descriptor is replaced before cancellation.
        let terminal = input.as_fd().try_clone_to_owned()?;
        let saved = termios::tcgetattr(&terminal)?;
        let mut hidden = saved.clone();
        let echo = LocalFlags::ECHO | LocalFlags::ECHONL;
        hidden.local_flags.remove(echo);
        let guard = Self { terminal, saved, restore_help };
        termios::tcsetattr(&guard.terminal, SetArg::TCSANOW, &hidden)?;
        if termios::tcgetattr(&guard.terminal)?.local_flags.intersects(echo) {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        Ok(guard)
    }
}

#[cfg(unix)]
impl Drop for EchoGuard {
    fn drop(&mut self) {
        if termios::tcsetattr(&self.terminal, SetArg::TCSANOW, &self.saved).is_err() {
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
        /// `Read::read` never returns more than `buf.len()`, so `take(cap)` stops at the cap.
        struct Stream {
            left: u64,
            consumed: u64,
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
        let mut stream = Stream { left: 100 * 1024 * 1024, consumed: 0 };
        let result = read_line(&mut stream);
        assert!(result.is_err(), "a password with no newline past the cap must be refused");
        assert!(stream.consumed <= 64 * 1024 + 1, "read {} bytes", stream.consumed);
    }

    #[cfg(unix)]
    #[test]
    fn echo_is_hidden_on_the_original_terminal_and_restored_when_the_prompt_is_cancelled() {
        let tty = nix::pty::openpty(None, None).unwrap();
        let mut original = termios::tcgetattr(&tty.slave).unwrap();
        let echo = LocalFlags::ECHO | LocalFlags::ECHONL;
        for enabled in [true, false] {
            original.local_flags.set(echo, enabled);
            termios::tcsetattr(&tty.slave, SetArg::TCSANOW, &original).unwrap();
            let saved = termios::tcgetattr(&tty.slave).unwrap();
            let guard = EchoGuard::hide_on(tty.slave.try_clone().unwrap(), String::new()).unwrap();
            assert!(!termios::tcgetattr(&tty.slave).unwrap().local_flags.intersects(echo));
            drop(guard);
            assert_eq!(termios::tcgetattr(&tty.slave).unwrap(), saved);
        }
    }

    #[cfg(unix)]
    #[test]
    fn a_nonterminal_refuses_to_prompt_without_opening_a_replacement() {
        let file = tempfile::tempfile().unwrap();
        assert!(EchoGuard::hide_on(&file, String::new()).is_err());
    }
}
