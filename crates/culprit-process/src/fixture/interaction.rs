//! Interactive tests own capped pipes and a single deadline from launch through exit.
use super::{FIXTURE_TIMEOUT, Fixture, blocking};
use crate::{MAX_OUTPUT, MAX_STDERR, OwnedChild, read_bounded};
use std::io;
use std::process::{Output, Stdio};
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader, Take};
use tokio::process::{ChildStdin, ChildStdout};

enum Completion {
    CloseInput,
    KeepInput,
    Terminate,
}

/// A fixture interaction cannot outlive the bounded child operation.
pub struct Interaction {
    input: Option<ChildStdin>,
    output: BufReader<Take<ChildStdout>>,
    completion: Completion,
}

impl Interaction {
    pub async fn send(&mut self, bytes: &[u8]) -> io::Result<()> {
        self.input.as_mut().ok_or(io::ErrorKind::BrokenPipe)?.write_all(bytes).await
    }

    pub fn close_input(&mut self) {
        self.input = None;
    }

    pub async fn read_line(&mut self, line: &mut String) -> io::Result<usize> {
        let count = self.output.read_line(line).await?;
        self.check_output()?;
        Ok(count)
    }

    /// Simulate a crash while the child's input pipe is still held open.
    pub fn terminate_on_return(&mut self) {
        self.completion = Completion::Terminate;
    }

    fn check_output(&self) -> io::Result<()> {
        if self.output.get_ref().limit() == 0 {
            return Err(io::Error::other("fixture stdout exceeded its bound"));
        }
        Ok(())
    }

    async fn finish(&mut self, child: &mut OwnedChild) -> io::Result<Output> {
        let mut stdout = Vec::new();
        let status = match self.completion {
            Completion::Terminate => child.terminate_and_reap().await?.ok_or(io::ErrorKind::TimedOut)?,
            Completion::CloseInput | Completion::KeepInput => {
                if matches!(self.completion, Completion::CloseInput) {
                    self.close_input();
                }
                self.output.read_to_end(&mut stdout).await?;
                self.check_output()?;
                child.child.wait().await?
            }
        };
        Ok(Output { status, stdout, stderr: Vec::new() })
    }
}

impl Fixture {
    /// Return the exchange result and any unread stdout together with stderr and status.
    /// Both pipe limits and the deadline apply even if the child never closes a stream.
    pub async fn interact<T>(
        mut self,
        timeout: Duration,
        exchange: impl AsyncFnOnce(&mut Interaction) -> io::Result<T>,
    ) -> io::Result<(T, Output)> {
        self.0.stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped());
        let mut child = OwnedChild::spawn(self.0)?;
        let result = tokio::time::timeout(timeout, async {
            let input = child.child.stdin().take().ok_or(io::ErrorKind::BrokenPipe)?;
            let output = child.child.stdout().take().ok_or(io::ErrorKind::BrokenPipe)?;
            let stderr = child.child.stderr().take().ok_or(io::ErrorKind::BrokenPipe)?;
            let mut channel = Interaction {
                input: Some(input),
                output: BufReader::new(output.take(MAX_OUTPUT as u64 + 1)),
                completion: Completion::CloseInput,
            };
            let ((reply, mut output), stderr) = tokio::try_join!(
                async {
                    let reply = exchange(&mut channel).await?;
                    let output = channel.finish(&mut child).await?;
                    Ok((reply, output))
                },
                async { read_bounded(stderr, MAX_STDERR).await.map_err(|error| io::Error::other(error.message)) }
            )?;
            output.stderr = stderr;
            Ok((reply, output))
        })
        .await;
        match result {
            Ok(Ok(reply)) => {
                child.finished = true;
                Ok(reply)
            }
            failed => {
                child.terminate_and_reap().await?;
                failed.unwrap_or_else(|_| Err(io::ErrorKind::TimedOut.into()))
            }
        }
    }

    pub fn output_with_input(self, input: &[u8]) -> io::Result<Output> {
        let bytes = input.to_vec();
        blocking(move |runtime| {
            let (_, output) =
                runtime.block_on(self.interact(FIXTURE_TIMEOUT, async move |io| io.send(&bytes).await))?;
            Ok(output)
        })
    }

    pub fn output_with_open_input(self, timeout: Duration) -> io::Result<Output> {
        blocking(move |runtime| {
            let (_, output) = runtime.block_on(self.interact(timeout, async |io| {
                io.completion = Completion::KeepInput;
                Ok(())
            }))?;
            Ok(output)
        })
    }
}
