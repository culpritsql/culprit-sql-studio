//! Bind the qualified SQL Server request observation to its original typed read.
use culprit_model::error::Result;

use culprit_mssql::request_work::original::MssqlCurrentRequestWorkObservation;

pub fn mssql_request_work_observation(
    point: MssqlCurrentRequestWorkObservation,
    source: impl Into<culprit_protocol::ObservedSourceId>,
) -> Result<crate::Observation> {
    crate::Observation::checked_engine_sample(
        source,
        point.key()?,
        crate::facts::MssqlFact::CurrentRequestWork(Box::new(point)),
    )
}
