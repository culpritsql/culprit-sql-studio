use crate::{Error, ErrorCode};

pub fn timeout_error() -> Error {
    Error::new(ErrorCode::Timeout, "The database operation was cancelled or reached its execution deadline").with_hint(
        "Use a more selective query or try again. If this statement changes data, check its outcome before retrying.",
    )
}
