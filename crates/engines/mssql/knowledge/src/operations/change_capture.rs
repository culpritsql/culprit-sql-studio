use super::{
    cdc::{
        MAX_MSSQL_CDC_ERROR_ROWS, MAX_MSSQL_CDC_SCAN_ROWS, MSSQL_CDC_ERRORS_SOURCE, MSSQL_CDC_SCANS_SOURCE,
        MSSQL_CDC_STATUS_SOURCE,
    },
    change_feed::{
        MAX_MSSQL_CHANGE_FEED_ERROR_ROWS, MAX_MSSQL_CHANGE_FEED_SCAN_ROWS, MSSQL_CHANGE_FEED_ERRORS_SOURCE,
        MSSQL_CHANGE_FEED_SCANS_SOURCE, MSSQL_CHANGE_FEED_STATUS_SOURCE,
    },
    valid_counter,
};
use crate::dataset::MssqlDataset;
use culprit_model::StateSourceCoverage;

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum MssqlChangeCaptureFamily {
    Cdc,
    ChangeFeed,
}
impl MssqlChangeCaptureFamily {
    pub fn dataset(self) -> MssqlDataset {
        match self {
            Self::Cdc => MssqlDataset::Cdc,
            Self::ChangeFeed => MssqlDataset::ChangeFeed,
        }
    }
    pub fn source(self) -> &'static str {
        match self {
            Self::Cdc => "mssql-cdc",
            Self::ChangeFeed => "mssql-change-feed",
        }
    }
    pub fn sources(self) -> [&'static str; 3] {
        match self {
            Self::Cdc => [MSSQL_CDC_STATUS_SOURCE, MSSQL_CDC_SCANS_SOURCE, MSSQL_CDC_ERRORS_SOURCE],
            Self::ChangeFeed => {
                [MSSQL_CHANGE_FEED_STATUS_SOURCE, MSSQL_CHANGE_FEED_SCANS_SOURCE, MSSQL_CHANGE_FEED_ERRORS_SOURCE]
            }
        }
    }
    pub fn maximum(self, population: usize) -> usize {
        match (self, population) {
            (_, 0) => 1,
            (Self::Cdc, 1) => MAX_MSSQL_CDC_SCAN_ROWS,
            (Self::Cdc, 2) => MAX_MSSQL_CDC_ERROR_ROWS,
            (Self::ChangeFeed, 1) => MAX_MSSQL_CHANGE_FEED_SCAN_ROWS,
            (Self::ChangeFeed, 2) => MAX_MSSQL_CHANGE_FEED_ERROR_ROWS,
            _ => 0,
        }
    }
    pub fn has_valid_coverage(self, coverage: &[StateSourceCoverage]) -> bool {
        coverage.len() == 3
            && self.sources().iter().enumerate().all(|(index, name)| {
                coverage.iter().any(|source| source.source == *name && source.records as usize <= self.maximum(index))
            })
    }
}

pub(super) fn counter(value: &Option<String>) -> bool {
    value.as_deref().is_none_or(valid_counter)
}
pub(super) fn local_time(value: &Option<String>) -> bool {
    value.as_deref().is_none_or(culprit_model::time::valid_local_time)
}
pub(super) fn lsn(value: &Option<String>) -> bool {
    value.as_ref().is_none_or(|value| {
        !value.is_empty() && value.len() <= 23 && value.bytes().all(|byte| byte.is_ascii_hexdigit() || byte == b':')
    })
}
