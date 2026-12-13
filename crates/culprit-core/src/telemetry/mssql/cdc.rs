use super::CollectionDescription;
use crate::telemetry::StateSnapshotDescription;
use culprit_model::SourceContinuity;
use culprit_mssql::operations::cdc::MssqlCdcObservation;
use culprit_mssql::operations::change_capture::ChangeCaptureSource;
use culprit_mssql_portable::capture::MssqlChangeCaptureFamily;

pub fn cdc_point_fits_source(point: &MssqlCdcObservation, source: &CollectionDescription) -> bool {
    source.continuity == SourceContinuity::Unverified
        && source.observation.snapshot().is_some_and(|header| {
            MssqlChangeCaptureFamily::Cdc.accepts_header(header)
                && point.fits_original(&source.target, &source.partition, &header.observed_from, &header.observed_until)
        })
}

pub fn cdc_header_is_valid(header: &StateSnapshotDescription) -> bool {
    MssqlChangeCaptureFamily::Cdc.accepts_header(header)
}

#[cfg(test)]
mod tests;
