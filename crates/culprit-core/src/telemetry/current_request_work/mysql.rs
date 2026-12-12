//! Native MySQL Performance Schema statement and stage events retain parentage without implying completion.
use super::{CollectionDescription, CurrentRequestWorkProfile, request_work_fits_source};
use crate::Result;

pub use culprit_mysql_knowledge::request_work::{
    MysqlCurrentRequestWork, MysqlCurrentRequestWorkObservation, MysqlStageEvent, MysqlStageObservation,
    MysqlStageUnavailable,
};

pub fn mysql_request_work_fits_source(
    point: &MysqlCurrentRequestWorkObservation,
    source: &CollectionDescription,
) -> bool {
    request_work_fits_source(CurrentRequestWorkProfile::MysqlStatementEvent, source, point)
}

pub fn bind_mysql_request_work(
    point: MysqlCurrentRequestWorkObservation,
    source: impl Into<crate::SourceId>,
) -> Result<crate::Observation> {
    crate::Observation::checked_engine_sample(
        source,
        point.key()?,
        crate::facts::MysqlFact::CurrentRequestWork(Box::new(point)),
    )
}
