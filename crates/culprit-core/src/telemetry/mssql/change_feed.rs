use super::{CollectionDescription, valid_change_capture_header};
use culprit_model::SourceContinuity;
pub use culprit_mssql::operations::change_feed::{
    MAX_MSSQL_CHANGE_FEED_ERROR_ROWS, MAX_MSSQL_CHANGE_FEED_SCAN_ROWS, MSSQL_CHANGE_FEED_ERRORS_SOURCE,
    MSSQL_CHANGE_FEED_SCANS_SOURCE, MSSQL_CHANGE_FEED_STATUS_SOURCE, MssqlChangeFeedAvailability, MssqlChangeFeedData,
    MssqlChangeFeedError, MssqlChangeFeedObservation, MssqlChangeFeedScanSession,
};
use culprit_mssql_portable::capture::MssqlChangeCaptureFamily;

pub fn change_feed_point_fits_source(point: &MssqlChangeFeedObservation, source: &CollectionDescription) -> bool {
    source.continuity == SourceContinuity::Unverified
        && source.observation.snapshot().is_some_and(|header| {
            valid_change_capture_header(MssqlChangeCaptureFamily::ChangeFeed, header)
                && point.fits_original(&source.target, &source.partition, &header.observed_from, &header.observed_until)
        })
}

#[cfg(test)]
mod tests;
