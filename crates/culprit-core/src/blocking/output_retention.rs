//! Bind the saved lock union to its native dependency and the selected engine's wait semantics.
use super::NativeLockEvidence;
use crate::telemetry::ActivityFrameEvidence;
use culprit_model::{Result, blocking::OutputBlockingIssue, error_detail::CollectionStop};
use culprit_postgres_knowledge::secondary_recovery::PostgresRelationLockTag;
use culprit_protocol::ActivityWaitOwner;
use culprit_protocol::blocking::output::{self, OutputLock, OutputPoint};

pub type OutputBlockingDependency = output::OutputBlockingDependency<PostgresRelationLockTag>;
pub type OutputBlockingCase = output::OutputBlockingCase<PostgresRelationLockTag>;
pub type OutputBlockingEvidence = output::OutputBlockingEvidence<PostgresRelationLockTag>;

impl OutputLock for NativeLockEvidence {
    type Relation = PostgresRelationLockTag;
    fn output_for(
        &self,
        owner: &ActivityWaitOwner,
    ) -> std::result::Result<Option<OutputPoint<'_, Self::Relation>>, OutputBlockingIssue> {
        match self {
            Self::Postgres(point) => point.output_for(owner),
            Self::MssqlBlockingSession(point) => Ok(point.output_for(owner)),
            Self::MssqlObject(_) | Self::MysqlMetadata(_) => Ok(None),
        }
    }
}

pub fn output_blocking(frame: &ActivityFrameEvidence<'_>) -> Result<OutputBlockingEvidence> {
    output_blocking_for_owner(frame, frame.source().target.engine())
}

pub fn output_blocking_in(
    frame: &ActivityFrameEvidence<'_>,
    engine: culprit_model::Engine,
) -> Result<OutputBlockingEvidence> {
    let id = engine.id();
    if id != frame.source().target.engine() {
        return Err(invalid_output());
    }
    output_blocking_for_owner(frame, id)
}

fn output_blocking_for_owner(
    frame: &ActivityFrameEvidence<'_>,
    id: culprit_model::EngineId,
) -> Result<OutputBlockingEvidence> {
    let result = frame.source().activity_blocking_result().ok_or_else(invalid_output)?;
    let rules = crate::engines::native_spec_for_id(&id).wait_rules();
    culprit_checks::blocking::output_blocking(&frame.blocking_frame(), &result.focus.original.key, rules)
}

fn invalid_output() -> culprit_model::error::Error {
    CollectionStop::InvalidPage.error()
}
