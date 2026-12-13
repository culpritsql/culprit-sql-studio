//! Target representation only: native recovery records remain unchanged and own every full payload.

use culprit_mssql::resources::performance::PERFORMANCE_COUNTER_PROFILE_PROPERTY;

use culprit_evidence::analytical::{
    payloads::PreparedPayloads,
    schema::{ProjectedRow, cell, facts},
};
mod mssql;
pub(crate) use mssql::MssqlPreparedFact;
mod postgres;
use crate::telemetry::{
    MssqlCurrentExecutionProfilePoint, MssqlReadableSecondaryRecoveryPoint, MssqlWorkerStarvationPoint,
    PostgresReadableSecondaryRecoveryPoint, SourceReadExecutionScope, SourceReadQuestion, TelemetryRecord,
};
use culprit_model::Result;
use culprit_model::error_detail::DeliveryProblem;
use culprit_model::locate_error;
pub(crate) use postgres::prepare_publication as prepare_postgres_publication;
use serde_json::{Value, json};

/// Opaque detail references are assembled with the native row. A projector
/// that replaces a private subtree must withdraw its locators before publication.
pub(crate) struct PreparedNative {
    pub(super) document: Value,
    pub(super) payloads: PreparedPayloads,
}

impl PreparedNative {
    pub(super) fn from_record(record: &TelemetryRecord) -> Result<Self> {
        let mut document = match record {
            TelemetryRecord::Activity(_)
            | TelemetryRecord::Operational(_)
            | TelemetryRecord::Replication(_)
            | TelemetryRecord::Tuning(_)
            | TelemetryRecord::ObjectDefinition(_) => json!({"record": cell(record)?}),
            _ => Value::Null,
        };
        let payloads = PreparedPayloads::prepare(&mut document, record.definition_payloads())?;
        Ok(Self { document, payloads })
    }

    pub(super) fn fact(&self, source: &str, key: &str, output: &mut ProjectedRow) -> Result<()> {
        facts::NativeFact::from_tagged(&self.document["record"]["data"]["fact"], source, key)?.append_to(output)
    }
}

pub(super) fn operational(
    native: &mut PreparedNative,
    row: &crate::Observation,
    output: &mut ProjectedRow,
) -> Result<()> {
    use crate::ObservationBody;
    if let Some(fact) = row.body.engine_fact() {
        fact.prepare_publication(native)?;
    }
    let input = &mut native.document;
    if let ObservationBody::CounterSet(sample) = &row.body
        && culprit_mssql::publication_references::uses_database_performance_identity(
            sample.properties.get(PERFORMANCE_COUNTER_PROFILE_PROPERTY).map(String::as_str),
        )
    {
        *input
            .pointer_mut("/record/data/body/data/identity")
            .ok_or_else(|| locate_error!(invalid(), "evidence.operational_projection.counter_identity"))? =
            culprit_mssql::publication_references::database_reference(
                &sample.identity,
                crate::telemetry::catalog::local_time,
            )?;
    }
    if let ObservationBody::DiagnosticRevision(revision) = &row.body {
        // The authenticated recovery description owns every original native scope. This opaque reference also
        // preserves older replica epochs without duplicating private database or compute-member identity.
        *input
            .pointer_mut("/record/data/body/data/episode/scope")
            .ok_or_else(|| locate_error!(invalid(), "evidence.operational_projection.diagnostic_scope"))? =
            json!({"key": revision.episode.scope.key()?});
        let stages = revision
            .episode
            .source_reads
            .iter()
            .map(|stage| super::investigations::source_stage(&revision.episode, stage))
            .collect::<Result<Vec<_>>>()?;
        *input
            .pointer_mut("/record/data/body/data/episode/source_reads")
            .ok_or_else(|| locate_error!(invalid(), "evidence.operational_projection.source_reads"))? =
            Value::Array(stages);
        if let Some(investigation) = &revision.investigation {
            *input
                .pointer_mut("/record/data/body/data/investigation")
                .ok_or_else(|| locate_error!(invalid(), "evidence.operational_projection.investigation"))? =
                super::investigations::event(investigation)?;
        }
    }
    let envelope = if row.identity.is_none() && row.window.is_none() && row.coverage.is_none() {
        Value::Null
    } else {
        json!({"identity": &row.identity, "window": &row.window, "coverage": &row.coverage})
    };

    facts::Operational::from_tagged(&input["record"]["data"]["body"], &row.source, &row.scope, &row.key, envelope)?
        .append_to(output)
}
fn invalid() -> culprit_model::Error {
    DeliveryProblem::Integrity.error()
}
