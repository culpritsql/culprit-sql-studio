use super::{CollectionDescription, valid_change_capture_header};
use culprit_model::SourceContinuity;
use culprit_mssql::operations::change_feed::MssqlChangeFeedObservation;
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
