//! Bind original catalog telemetry to the owner's native interpretation.
use crate::telemetry::{
    CapturedOperationalRead, CollectionDescription, RecordedOperationalRead, SourceObservation, galera_context,
};
use culprit_model::error_detail::CollectionStop;
use culprit_model::{Result, locate_error};
use culprit_mysql_knowledge::replication_reports::galera::GaleraReport;
use culprit_mysql_knowledge::replication_reports::galera::unavailable;
use culprit_mysql_knowledge::replication_reports::{MemberRead, MemberRow, galera as owner};

pub struct GaleraEvidence<'a> {
    pub source: &'a CollectionDescription,
    pub observations: &'a [&'a crate::Observation],
    pub read_complete: bool,
}
pub fn explain_captured(read: &CapturedOperationalRead) -> Result<GaleraReport> {
    if !read.is_valid() {
        return Err(locate_error!(invalid()));
    }
    explain(GaleraEvidence {
        source: &read.description,
        observations: &read.observations.iter().collect::<Vec<_>>(),
        read_complete: read.read_complete,
    })
}
pub fn explain(evidence: GaleraEvidence<'_>) -> Result<GaleraReport> {
    let context = galera_context(evidence.source)?;
    let SourceObservation::Snapshot {
        snapshot,
        header: None,
        scope: Some(crate::facts::EngineFact::Mysql(crate::facts::MysqlFact::GaleraScope { metadata })),
    } = &evidence.source.observation
    else {
        return Err(locate_error!(invalid()));
    };
    let observations = evidence
        .observations
        .iter()
        .map(|row| {
            let crate::ObservationBody::Engine(crate::facts::EngineFact::Mysql(
                crate::facts::MysqlFact::MariadbGalera(point),
            )) = &row.body
            else {
                return Err(locate_error!(invalid()));
            };
            if !row.is_valid() {
                return Err(locate_error!(invalid()));
            }
            Ok(MemberRow { source: row.source.as_str(), key: &row.key, point: point.as_ref() })
        })
        .collect::<Result<Vec<_>>>()?;
    owner::explain(MemberRead {
        context,
        metadata,
        sources: &snapshot.sources,
        native_rows: snapshot.records,
        observations: &observations,
        read_complete: evidence.read_complete,
    })
}
pub fn explain_recorded(recorded: &RecordedOperationalRead) -> Result<GaleraReport> {
    match recorded {
        RecordedOperationalRead::Captured { read } => explain_captured(read),
        RecordedOperationalRead::Unavailable { reason } => Ok(unavailable(reason)),
    }
}
fn invalid() -> culprit_model::error::Error {
    CollectionStop::InvalidPage.error()
}
#[cfg(test)]
mod tests;
