use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
};
use std::time::{Duration, Instant};

use crate::{Error, ErrorCode, Result, error_detail::CollectionStop, format};

pub fn timeout_error() -> Error {
    Error::new(ErrorCode::Timeout, crate::message!("model.limits.timeout"))
        .with_hint(crate::message!("model.limits.timeout_hint"))
}

/// One observation (live sessions, a plan read, a catalog, a session action), and a session's statement timeout.
pub const OBSERVE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(10);
/// Rows a result keeps. Providers still drain the rest, so a failure after the last kept row is reported.
pub const MAX_RESULT_ROWS: usize = 10_000;
/// Cell data a result keeps, counted by the result budget before display values are allocated.
pub const MAX_RESULT_BYTES: usize = 8 * 1024 * 1024;

#[derive(Clone)]
pub struct OperationHandle {
    /// `None` if the work has a limit of its own.
    deadline: Option<Instant>,
    cancelled: Arc<AtomicBool>,
}

impl OperationHandle {
    pub fn is_cancelled(&self) -> bool {
        self.cancelled.load(Ordering::Acquire)
    }

    pub fn stopped(&self) -> bool {
        self.is_cancelled() || self.remaining().is_zero()
    }

    pub fn remaining(&self) -> Duration {
        self.deadline.map_or(Duration::MAX, |deadline| deadline.saturating_duration_since(Instant::now()))
    }

    pub fn check(&self) -> Result<()> {
        if self.is_cancelled() {
            Err(CollectionStop::Cancelled.error())
        } else if self.stopped() {
            Err(timeout_error())
        } else {
            Ok(())
        }
    }
}

/// Keep this in the async caller, and clone its handle into native work. Dropping the caller cancels that work.
pub struct OperationGuard(OperationHandle);

impl OperationGuard {
    pub fn new(timeout: Duration) -> Result<Self> {
        let deadline = Instant::now()
            .checked_add(timeout)
            .ok_or_else(|| Error::invalid(crate::message!("model.limits.timeout_too_large")))?;
        Ok(Self::with(Some(deadline)))
    }

    /// Only the caller ends it. How long the work may take, the work's own limit says.
    pub fn until_dropped() -> Self {
        Self::with(None)
    }

    fn with(deadline: Option<Instant>) -> Self {
        Self(OperationHandle { deadline, cancelled: Arc::new(AtomicBool::new(false)) })
    }

    pub fn handle(&self) -> OperationHandle {
        self.0.clone()
    }
}

impl Drop for OperationGuard {
    fn drop(&mut self) {
        self.0.cancelled.store(true, Ordering::Release);
    }
}

/// The largest eligible page of native capture rows.
pub const MAX_CAPTURE_ROWS: u32 = 100_000;

/// One query or measured plan, from connection setup and server validation to its last row. A person's credential
/// sign-in happens before this deadline starts.
pub const QUERY_TIMEOUT: Duration = Duration::from_secs(30);
/// A table preview, enforced by the engine itself where it can (statement or session timeout, SQLite's progress
/// handler, SQL Server's Attention).
pub const PREVIEW_TIMEOUT: Duration = Duration::from_secs(5);
/// How long a provider waits for the server to confirm that a statement it stopped no longer runs.
pub const STOP_CONFIRMATION_TIMEOUT: Duration = Duration::from_secs(5);
/// How much longer than a statement's limit its caller waits for the provider, which stops the statement and gets the
/// confirmation in that time. A caller that leaves at the limit itself can never know whether the statement stopped.
pub const SETTLEMENT_ALLOWANCE: Duration = STOP_CONFIRMATION_TIMEOUT.saturating_add(Duration::from_secs(3));

/// Retained display rows, independent of the driver's buffering. A rejected row ends retention, never execution:
/// network drivers must still drain completion and errors before a write can be reported as successful.
pub struct ResultBudget {
    rows: usize,
    bytes: usize,
    used_rows: usize,
    used_bytes: usize,
    truncated: bool,
    byte_limit: bool,
}

impl ResultBudget {
    pub fn new(requested_rows: usize) -> Self {
        Self {
            rows: requested_rows.min(MAX_RESULT_ROWS),
            bytes: MAX_RESULT_BYTES,
            used_rows: 0,
            used_bytes: 0,
            truncated: false,
            byte_limit: false,
        }
    }

    pub fn retain(&mut self, bytes: usize) -> bool {
        if self.truncated || self.used_rows >= self.rows {
            self.truncated = true;
            return false;
        }
        if bytes > self.bytes.saturating_sub(self.used_bytes) {
            self.truncated = true;
            self.byte_limit = true;
            return false;
        }
        self.used_rows += 1;
        self.used_bytes += bytes;
        true
    }

    pub fn truncated(&self) -> bool {
        self.truncated
    }

    pub fn notice(&self) -> Option<String> {
        if self.byte_limit {
            Some(crate::t!("model.limits.result_bytes"))
        } else if self.truncated {
            Some(crate::t!("model.limits.result_rows", rows = format::digits(self.rows.to_string())))
        } else {
            None
        }
    }
}

/// Include the retained JSON cell storage, plus string data. Provider result cells are scalar values.
pub fn row_bytes(cells: usize, text_bytes: usize) -> usize {
    cells.saturating_mul(std::mem::size_of::<serde_json::Value>()).saturating_add(text_bytes)
}

/// Bound lossy UTF-8 conversion before allocating its result. Valid text keeps its actual size.
pub fn text_bytes(bytes: &[u8]) -> usize {
    if std::str::from_utf8(bytes).is_ok() { bytes.len() } else { bytes.len().saturating_mul(3) }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn work_with_a_limit_of_its_own_ends_only_with_its_caller() {
        let guard = OperationGuard::until_dropped();
        let work = guard.handle();
        assert_eq!(work.remaining(), Duration::MAX);
        assert!(!work.stopped() && work.check().is_ok());
        drop(guard);
        assert!(work.is_cancelled() && work.stopped() && work.check().is_err());
        assert!(OperationGuard::new(Duration::ZERO).unwrap().handle().stopped());
    }

    #[test]
    fn limits_messages_come_from_catalog_and_preserve_english_wording() {
        let timeout = timeout_error();
        assert_eq!(timeout.code, ErrorCode::Timeout);
        assert_eq!(timeout.message, "This took longer than its time limit, so Culprit stopped it.");
        assert_eq!(
            timeout.hint.as_deref(),
            Some(
                "Use a more selective query or try again. If this statement changes data, check its outcome before retrying."
            )
        );
        assert!(timeout.message_source().is_translatable());
        assert!(timeout.hint_source().is_some_and(|hint| hint.is_translatable()));

        let too_large = OperationGuard::new(Duration::MAX).err().unwrap();
        assert_eq!(too_large.code, ErrorCode::InvalidInput);
        assert_eq!(too_large.message, "The execution timeout is too large");
        assert!(too_large.message_source().is_translatable());

        let mut row_budget = ResultBudget::new(1000);
        for _ in 0..1000 {
            assert!(row_budget.retain(1));
        }
        assert!(!row_budget.retain(1));
        assert_eq!(row_budget.notice().as_deref(), Some("stopped at 1000"));

        let mut byte_budget = ResultBudget::new(1000);
        assert!(!byte_budget.retain(MAX_RESULT_BYTES + 1));
        assert_eq!(byte_budget.notice().as_deref(), Some("results limited to 8 MiB"));
    }

    #[test]
    fn native_work_observes_caller_drop_and_expired_deadlines() {
        let guard = OperationGuard::new(QUERY_TIMEOUT).unwrap();
        let handle = guard.handle();
        assert!(!handle.stopped());
        drop(guard);
        assert_eq!(CollectionStop::from_error(&handle.check().unwrap_err()), CollectionStop::Cancelled);
        let late = OperationGuard::new(Duration::ZERO).unwrap();
        assert_eq!(CollectionStop::from_error(&late.handle().check().unwrap_err()), CollectionStop::TimedOut);
        assert!(OperationGuard::new(Duration::MAX).is_err());
    }

    #[test]
    fn result_limits_keep_a_prefix_without_overflow_or_resuming_after_rejection() {
        let mut budget = ResultBudget::new(usize::MAX);
        assert!(budget.retain(MAX_RESULT_BYTES));
        assert!(!budget.retain(1));
        assert!(!budget.retain(0));
        assert!(budget.notice().unwrap().contains("8 MiB"));
        let mut budget = ResultBudget::new(usize::MAX);
        for _ in 0..MAX_RESULT_ROWS {
            assert!(budget.retain(0));
        }
        assert!(!budget.retain(0));
        let mut budget = ResultBudget::new(0);
        assert!(!budget.retain(0));
        assert_eq!(row_bytes(usize::MAX, usize::MAX), usize::MAX);
        assert_eq!(text_bytes("hello 🦀".as_bytes()), "hello 🦀".len());
        assert_eq!(text_bytes(&[0xff, 0xff]), 6);
    }
}
