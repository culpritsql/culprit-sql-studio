use super::{EngineFact, ask};
use crate::redact::SourceLabels;
use crate::telemetry::{ActivityCaptureHeader, SourceObservation, SourceReadExecutionScope, publication};
use culprit_model::error_detail::DeliveryProblem;
use culprit_model::{Result, locate_error};
use culprit_protocol::required_answers::{ReplacedPart, RequiredAnswers};
use publication::serialize;
use serde_json::Value;

impl EngineFact {
    pub(crate) fn project_observation(&self, source: &SourceObservation) -> Result<Value> {
        let invalid = || locate_error!(DeliveryProblem::Integrity.error(), "evidence.publication_context.native_fact");
        match (self, source) {
            (Self::Mssql(fact), SourceObservation::SampleHistory { header, .. }) => {
                serialize(fact.published_history(header)?)
            }
            (
                Self::Postgres(fact),
                SourceObservation::Activity {
                    snapshot,
                    header: Some(ActivityCaptureHeader::FocusedBlocking { result }),
                    ..
                },
            ) if fact.publishes_blocking_context() => serialize(result.published_context(snapshot)?),
            (
                Self::Mysql(fact),
                SourceObservation::Activity {
                    snapshot, header: Some(ActivityCaptureHeader::SourceRead(header)), ..
                },
            ) => {
                let question = source.source_read_question().ok_or_else(invalid)?;
                let execution = SourceReadExecutionScope::from_context(question, &header.execution)?;
                let context = fact.metadata_lock_context().ok_or_else(invalid)?;
                let keys = header.published_keys(execution.key()?)?;
                serialize(context.published_context(snapshot, keys)?)
            }
            (_, SourceObservation::Snapshot { snapshot, header: None, .. }) => match self {
                Self::Clickhouse(fact) => serialize(fact.published_investigation(snapshot)?.ok_or_else(invalid)?),
                Self::Mssql(fact) => serialize(fact.published_snapshot(snapshot)?.ok_or_else(invalid)?),
                Self::Mysql(fact) => serialize(fact.published_snapshot(snapshot).ok_or_else(invalid)?),
                Self::Postgres(fact) => serialize(fact.published_snapshot(snapshot).ok_or_else(invalid)?),
                _ => Err(invalid()),
            },
            _ => Err(invalid()),
        }
    }

    pub(crate) fn replaced_parts(&self) -> Result<Vec<ReplacedPart>> {
        ask!(every, self, |fact| RequiredAnswers::<SourceLabels>::replaced_parts(fact))
    }
}
