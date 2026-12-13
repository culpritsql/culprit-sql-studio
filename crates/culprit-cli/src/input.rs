//! Shared file and stdin admission for local commands.

use culprit_admission::durable_fs;
use culprit_model::error::{Error, ErrorCode, Result};
use std::path::Path;

pub const MAX_SQL_BYTES: u64 = 16 * 1024 * 1024;

pub fn sql(path: &Path) -> Result<String> {
    durable_fs::read_regular_string_bounded(path, MAX_SQL_BYTES).map_err(|error| invalid_file(path, error))
}

pub fn bytes_or_stdin(path: &Path, max_bytes: u64) -> Result<Vec<u8>> {
    let result = if path.as_os_str() == "-" {
        durable_fs::read_bounded(std::io::stdin().lock(), max_bytes)
    } else {
        durable_fs::read_regular_bounded(path, max_bytes)
    };
    result.map_err(|error| invalid_file(path, error))
}

pub fn invalid_file(path: &Path, cause: std::io::Error) -> Error {
    Error::file(ErrorCode::InvalidInput, path, &cause)
}

#[cfg(test)]
mod tests {
    use culprit_model::error::ErrorCode;

    use super::*;

    #[test]
    fn unreadable_sql_keeps_the_path_out_of_agent_errors() {
        let marker = "CANARY_SQL_INPUT_7b43";
        let missing = std::env::temp_dir().join(format!("{marker}-{}", std::process::id())).join("query.sql");
        let failure = sql(&missing).unwrap_err();
        assert_eq!(failure.code, ErrorCode::InvalidInput);
        assert!(!serde_json::to_string(&failure).unwrap().contains(marker));
        assert!(failure.diagnostic().unwrap().class.is_some());
    }
}
