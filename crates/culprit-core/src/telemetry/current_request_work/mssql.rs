//! Bind the qualified SQL Server request observation to its original typed read.
use super::{CollectionDescription, CurrentRequestWorkProfile, request_work_fits_source};
use culprit_model::error::Result;
use culprit_protocol::CollectionStop;

use culprit_mssql::request_work::original::MssqlCurrentRequestWorkObservation;

pub fn mssql_request_work_fits_source(
    point: &MssqlCurrentRequestWorkObservation,
    source: &CollectionDescription,
) -> bool {
    request_work_fits_source(CurrentRequestWorkProfile::MssqlRequest, source, point)
}

pub fn mssql_request_work_observation(
    point: MssqlCurrentRequestWorkObservation,
    source: impl Into<culprit_protocol::ObservedSourceId>,
) -> Result<crate::Observation> {
    let key = point.key()?;
    let obs = crate::Observation::engine_sample(
        source,
        key,
        crate::facts::EngineFact::Mssql(crate::facts::MssqlFact::CurrentRequestWork(Box::new(point))),
    );
    if !obs.is_valid() {
        return Err(culprit_model::locate_error!(CollectionStop::InvalidPage.error()));
    }
    Ok(obs)
}
