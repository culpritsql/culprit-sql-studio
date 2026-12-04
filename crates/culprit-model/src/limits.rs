use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
};
use std::time::{Duration, Instant};

use crate::{Error, ErrorCode, Result};

pub fn timeout_error() -> Error {
    Error::new(ErrorCode::Timeout, "The database operation was cancelled or reached its execution deadline").with_hint(
        "Use a more selective query or try again. If this statement changes data, check its outcome before retrying.",
    )
}

/// One observation (live sessions, a plan read, a catalog, a session action), and a session's statement timeout.
pub const OBSERVE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(10);
/// Rows a result keeps. Providers still drain the rest, so a failure after the last kept row is reported.
pub const MAX_RESULT_ROWS: usize = 10_000;
/// Cell data a result keeps, counted by the result budget before display values are allocated.
pub const MAX_RESULT_BYTES: usize = 8 * 1024 * 1024;

#[derive(Clone)]
pub struct OperationHandle {
    deadline: Instant,
    cancelled: Arc<AtomicBool>,
}

impl OperationHandle {
    pub fn is_cancelled(&self) -> bool {
        self.cancelled.load(Ordering::Acquire)
    }

    pub fn stopped(&self) -> bool {
        self.is_cancelled() || Instant::now() >= self.deadline
    }

    pub fn remaining(&self) -> Duration {
        self.deadline.saturating_duration_since(Instant::now())
    }

    pub fn check(&self) -> Result<()> {
        if self.stopped() { Err(timeout_error()) } else { Ok(()) }
    }
}

/// Keep this in the async caller, and clone its handle into native work. Dropping the caller cancels that work.
pub struct OperationGuard(OperationHandle);

impl OperationGuard {
    pub fn new(timeout: Duration) -> Result<Self> {
        let deadline =
            Instant::now().checked_add(timeout).ok_or_else(|| Error::invalid("The execution timeout is too large"))?;
        Ok(Self(OperationHandle { deadline, cancelled: Arc::new(AtomicBool::new(false)) }))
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
