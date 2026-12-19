use super::{Command, REAP_TIMEOUT};
use culprit_model::{Error, Result, t};
#[cfg(windows)]
use process_wrap::tokio::JobObject;
#[cfg(unix)]
use process_wrap::tokio::ProcessGroup;
use process_wrap::tokio::{ChildWrapper, CommandWrap, KillOnDrop};
use std::{io, process::ExitStatus};
use tokio::process::{ChildStderr, ChildStdin, ChildStdout};

/// Child process wrapped in a kill-on-drop process group (Unix) or job object (Windows).
pub struct OwnedChild {
    child: Box<dyn ChildWrapper>,
    exit: Option<ExitStatus>,
}

impl OwnedChild {
    pub fn spawn(command: Command) -> std::io::Result<Self> {
        Self::spawn_with_group(command, |wrapped| {
            #[cfg(unix)]
            wrapped.wrap(ProcessGroup::leader());
            #[cfg(windows)]
            wrapped.wrap(JobObject);
        })
    }

    #[allow(clippy::disallowed_types, reason = "culprit-process is the sole child-process spawn wrapper")]
    pub(super) fn spawn_with_group(
        command: Command,
        configure_group: impl FnOnce(&mut CommandWrap),
    ) -> std::io::Result<Self> {
        let command = command.0;
        #[cfg(windows)]
        let command = {
            let mut command = command;
            command.creation_flags(0x08000000); // CREATE_NO_WINDOW for desktop launches.
            command
        };
        let mut command = CommandWrap::from(command);
        command.wrap(KillOnDrop);
        configure_group(&mut command);
        Ok(Self { child: command.spawn()?, exit: None })
    }

    pub fn take_stdin(&mut self) -> Option<ChildStdin> {
        self.child.stdin().take()
    }

    pub fn take_stdout(&mut self) -> Option<ChildStdout> {
        self.child.stdout().take()
    }

    pub fn take_stderr(&mut self) -> Option<ChildStderr> {
        self.child.stderr().take()
    }

    pub fn try_wait(&mut self) -> io::Result<Option<ExitStatus>> {
        if self.exit.is_none() {
            self.exit = self.child.try_wait()?;
        }
        Ok(self.exit)
    }

    /// Only a confirmed exit disarms the fallback group kill in Drop.
    pub async fn wait(&mut self) -> io::Result<ExitStatus> {
        if let Some(status) = self.exit {
            return Ok(status);
        }
        let status = self.child.wait().await?;
        self.exit = Some(status);
        Ok(status)
    }

    /// Kill the owned process group or job, then bound the wait for confirmation.
    pub async fn terminate_and_reap(&mut self) -> io::Result<Option<ExitStatus>> {
        if self.exit.is_some() {
            return Ok(self.exit);
        }
        let kill = self.child.start_kill();
        match tokio::time::timeout(REAP_TIMEOUT, self.wait()).await {
            Ok(result) => result.map(Some),
            Err(_) => kill.map(|()| None),
        }
    }

    pub async fn shutdown(&mut self) -> ChildShutdown {
        match self.terminate_and_reap().await {
            Ok(Some(_)) => ChildShutdown::Confirmed,
            Ok(None) => ChildShutdown::TimedOut,
            Err(_) => ChildShutdown::Failed,
        }
    }
}

impl Drop for OwnedChild {
    fn drop(&mut self) {
        if self.exit.is_none() {
            let _ = self.child.start_kill();
        }
    }
}

/// Public cleanup outcomes contain no command arguments or native diagnostics.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[must_use]
pub enum ChildShutdown {
    Confirmed,
    TimedOut,
    Failed,
}

impl ChildShutdown {
    /// Preserve the primary failure, its classification and recovery instructions if cleanup also failed.
    pub fn finish<T>(self, result: Result<T>) -> Result<T> {
        let warning = match self {
            Self::Confirmed => return result,
            Self::TimedOut => t!("engine.program.reap_timeout"),
            Self::Failed => t!("engine.program.reap_failed"),
        };
        match result {
            Ok(_) => Err(Error::internal(warning)),
            Err(error) => {
                let hint = error.hint.as_ref().map_or_else(|| warning.clone(), |hint| format!("{warning}\n{hint}"));
                Err(error.with_hint(hint))
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        future::Future,
        pin::Pin,
        sync::{
            Arc,
            atomic::{AtomicUsize, Ordering},
        },
    };

    #[derive(Debug)]
    struct Unconfirmed {
        wait_hangs: bool,
        kill_attempts: Arc<AtomicUsize>,
    }

    impl ChildWrapper for Unconfirmed {
        fn inner(&self) -> &dyn ChildWrapper {
            unreachable!()
        }
        fn inner_mut(&mut self) -> &mut dyn ChildWrapper {
            unreachable!()
        }
        fn into_inner(self: Box<Self>) -> Box<dyn ChildWrapper> {
            unreachable!()
        }

        fn try_wait(&mut self) -> io::Result<Option<ExitStatus>> {
            Err(io::Error::other("private wait error"))
        }

        fn wait(&mut self) -> Pin<Box<dyn Future<Output = io::Result<ExitStatus>> + Send + '_>> {
            Box::pin(async move {
                if self.wait_hangs { std::future::pending().await } else { Err(io::Error::other("private wait error")) }
            })
        }

        fn start_kill(&mut self) -> io::Result<()> {
            self.kill_attempts.fetch_add(1, Ordering::SeqCst);
            Ok(())
        }
    }

    #[tokio::test(start_paused = true)]
    async fn failed_and_timed_out_waits_leave_drop_cleanup_armed() {
        for (wait_hangs, expected) in [(false, ChildShutdown::Failed), (true, ChildShutdown::TimedOut)] {
            let kill_attempts = Arc::new(AtomicUsize::new(0));
            let mut child = OwnedChild {
                child: Box::new(Unconfirmed { wait_hangs, kill_attempts: kill_attempts.clone() }),
                exit: None,
            };
            assert!(child.try_wait().is_err());
            let shutdown = child.shutdown().await;
            assert_eq!(shutdown, expected);
            assert_eq!(kill_attempts.load(Ordering::SeqCst), 1);
            drop(child);
            assert_eq!(kill_attempts.load(Ordering::SeqCst), 2);

            let primary = Error::invalid("primary failure").with_hint("original hint");
            let reported = shutdown.finish::<()>(Err(primary.clone())).unwrap_err();
            assert_eq!(reported.code, primary.code);
            assert_eq!(reported.message, primary.message);
            let standalone = shutdown.finish(Ok(())).unwrap_err();
            assert_eq!(reported.hint.unwrap(), format!("{}\noriginal hint", standalone.message));
            assert!(!standalone.message.contains("private wait error"));
        }
    }
}
