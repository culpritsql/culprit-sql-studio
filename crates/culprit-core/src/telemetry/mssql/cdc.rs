use super::{CollectionDescription, valid_change_capture_header};
use crate::telemetry::StateSnapshotDescription;
use culprit_model::SourceContinuity;
pub use culprit_mssql::operations::cdc::{
    MAX_MSSQL_CDC_ERROR_ROWS, MAX_MSSQL_CDC_SCAN_ROWS, MSSQL_CDC_ERRORS_SOURCE, MSSQL_CDC_SCANS_SOURCE,
    MSSQL_CDC_STATUS_SOURCE, MssqlCdcData, MssqlCdcError, MssqlCdcObservation, MssqlCdcPermission, MssqlCdcScanSession,
    MssqlCdcStatus,
};
use culprit_mssql_portable::capture::MssqlChangeCaptureFamily;

pub fn cdc_point_fits_source(point: &MssqlCdcObservation, source: &CollectionDescription) -> bool {
    source.continuity == SourceContinuity::Unverified
        && source.observation.snapshot().is_some_and(|header| {
            valid_change_capture_header(MssqlChangeCaptureFamily::Cdc, header)
                && point.fits_original(&source.target, &source.partition, &header.observed_from, &header.observed_until)
        })
}

pub fn cdc_header_is_valid(header: &StateSnapshotDescription) -> bool {
    valid_change_capture_header(MssqlChangeCaptureFamily::Cdc, header)
}

#[cfg(test)]
mod tests;
