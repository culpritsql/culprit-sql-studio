use crate::{Error, ErrorCode};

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
