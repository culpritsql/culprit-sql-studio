//! Native MySQL Performance Schema statement and stage events retain parentage without implying completion.
use culprit_model::error::Result;

use culprit_mysql_knowledge::request_work::MysqlCurrentRequestWorkObservation;

pub fn bind_mysql_request_work(
    point: MysqlCurrentRequestWorkObservation,
    source: impl Into<culprit_protocol::ObservedSourceId>,
) -> Result<crate::Observation> {
    crate::Observation::checked_engine_sample(
        source,
        point.key()?,
        crate::facts::MysqlFact::CurrentRequestWork(Box::new(point)),
    )
}
