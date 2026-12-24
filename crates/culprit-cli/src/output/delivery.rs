//! An output belongs to a single command. A failed stream is never used for another
//! fragment, and success requires a final flush, including for non-JSON documents.
use std::io::{self, IsTerminal, Write};
use std::sync::Mutex;

use culprit_model::{Error, Result, t};

type Writer = Box<dyn Write + Send>;

pub(super) struct Delivery(Mutex<Option<Writer>>);

/// Keep console encoding and terminal behavior. For a redirect, Stdout can silently
/// accept a bad descriptor. A duplicate owned by this command preserves write errors
/// without borrowing or closing the process's standard stream.
fn stdout_writer() -> io::Result<Writer> {
    let output = io::stdout();
    if output.is_terminal() {
        return Ok(Box::new(output));
    }
    #[cfg(unix)]
    let descriptor = std::os::fd::AsFd::as_fd(&output).try_clone_to_owned()?;
    #[cfg(windows)]
    let descriptor = std::os::windows::io::AsHandle::as_handle(&output).try_clone_to_owned()?;
    #[cfg(any(unix, windows))]
    {
        Ok(Box::new(io::LineWriter::new(std::fs::File::from(descriptor))))
    }
    #[cfg(not(any(unix, windows)))]
    Ok(Box::new(output))
}

pub(super) fn output_failed() -> Error {
    Error::internal(t!("cli.output_failed"))
}

impl Delivery {
    pub fn stdout() -> Self {
        Self(Mutex::new(stdout_writer().ok()))
    }

    #[cfg(test)]
    pub fn capture(writer: impl Write + Send + 'static) -> Self {
        Self(Mutex::new(Some(Box::new(writer))))
    }

    /// Keep a terminal failure while the command completes any remaining cleanup.
    pub fn deliver<T>(&self, render: impl FnOnce(&mut dyn Write) -> Result<T>) -> Result<T> {
        let mut destination = self.0.lock().unwrap_or_else(|error| error.into_inner());
        let writer = destination.as_deref_mut().ok_or_else(output_failed)?;
        let result = render(writer);
        if result.is_err() {
            *destination = None;
        }
        result
    }

    pub fn write(&self, render: impl FnOnce(&mut dyn Write) -> io::Result<()>) -> Result<()> {
        self.deliver(|writer| render(writer).map_err(|_| output_failed()))
    }

    pub fn flush(&self) -> Result<()> {
        self.write(|writer| writer.flush())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::output::{Format, Out};
    use serde::Serialize;

    struct LimitedWriter {
        remaining: usize,
        fail_flush: bool,
    }

    impl Write for LimitedWriter {
        fn write(&mut self, data: &[u8]) -> io::Result<usize> {
            if self.remaining == 0 {
                return Err(io::Error::other("write failed"));
            }
            let accepted = data.len().min(self.remaining);
            self.remaining -= accepted;
            Ok(accepted)
        }

        fn flush(&mut self) -> io::Result<()> {
            if self.fail_flush { Err(io::Error::other("flush failed")) } else { Ok(()) }
        }
    }

    fn destination(remaining: usize, fail_flush: bool) -> Out {
        Out { format: Format::Json, color: false, delivery: Delivery::capture(LimitedWriter { remaining, fail_flush }) }
    }

    #[test]
    fn output_requires_a_complete_write_and_a_successful_flush() {
        for (limit, fail_flush) in [(0, false), (3, false), (usize::MAX, true)] {
            let out = destination(limit, fail_flush);
            out.value(&serde_json::json!({"status": "ready"}));
            assert_eq!(out.flush().unwrap_err().message, t!("cli.output_failed"));
            out.document(|_| panic!("a failed document cannot resume"));
        }
    }

    #[test]
    fn streamed_events_fail_before_a_new_event_can_start() {
        let out = destination(usize::MAX, true);
        assert!(out.event("first").is_err());
        assert!(out.event("another").is_err());
        assert!(out.flush().is_err());
    }

    #[test]
    fn encoding_errors_are_reported_without_echoing_the_payload() {
        struct Invalid;
        impl Serialize for Invalid {
            fn serialize<S: serde::Serializer>(&self, _: S) -> std::result::Result<S::Ok, S::Error> {
                Err(serde::ser::Error::custom("unpublished value"))
            }
        }

        let out = destination(usize::MAX, false);
        out.json(&Invalid);
        assert_eq!(out.flush().unwrap_err().message, t!("cli.output_failed"));
    }

    #[test]
    fn complete_documents_keep_their_exact_bytes() {
        let mut file = tempfile::tempfile().unwrap();
        let out = Out::plain(Format::Json, Some(file.try_clone().unwrap()));
        out.value(&serde_json::json!({"count": 4}));
        out.flush().unwrap();
        use io::{Read, Seek};
        file.rewind().unwrap();
        let mut actual = String::new();
        file.read_to_string(&mut actual).unwrap();
        assert_eq!(actual, "{\n  \"count\": 4\n}\n");
    }
}
