use super::CollectionDescription;
use culprit_model::SourceContinuity;
use culprit_mssql::operations::change_capture::ChangeCaptureSource;
use culprit_mssql::operations::change_feed::MssqlChangeFeedObservation;
use culprit_mssql_portable::capture::MssqlChangeCaptureFamily;

pub fn change_feed_point_fits_source(point: &MssqlChangeFeedObservation, source: &CollectionDescription) -> bool {
    source.continuity == SourceContinuity::Unverified
        && source.observation.snapshot().is_some_and(|header| {
            MssqlChangeCaptureFamily::ChangeFeed.accepts_header(header)
                && point.fits_original(&source.target, &source.partition, &header.observed_from, &header.observed_until)
        })
}

#[cfg(test)]
mod tests;
