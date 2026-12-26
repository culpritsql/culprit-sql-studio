//! Target representation only: native recovery records remain unchanged and own every full payload.

use crate::telemetry::{CollectionDescription, TelemetryRecord};
use culprit_evidence::analytical::{
    payloads::{PayloadRetention, PreparedPayloads},
    schema::{ProjectedRow, cell, facts},
};
use culprit_model::Result;
use culprit_model::error_detail::DeliveryProblem;
use culprit_model::locate_error;
use culprit_protocol::required_answers::ReplacedPart;
use serde_json::{Value, json};

/// Opaque detail references are assembled with the native row. A projector
/// that replaces a private subtree must withdraw its locators before publication.
pub(crate) struct PreparedNative {
    pub(super) document: Value,
    pub(super) payloads: PreparedPayloads,
}

impl PreparedNative {
    pub(super) fn from_record(record: &TelemetryRecord, source: &CollectionDescription) -> Result<Self> {
        let mut document = match record {
            TelemetryRecord::Operational(_)
            | TelemetryRecord::Replication(_)
            | TelemetryRecord::Tuning(_)
            | TelemetryRecord::ObjectDefinition(_) => json!({"record": cell(record)?}),
            _ => Value::Null,
        };
        let retention = PayloadRetention::for_stream(record.stream(), source.query_history());
        let payloads = PreparedPayloads::prepare(&mut document, record.definition_payloads(), retention)?;
        Ok(Self { document, payloads })
    }

    /// The definitions below a replaced part are withheld too, whichever engine it's from.
    fn replace(&mut self, part: ReplacedPart) -> Result<()> {
        let place = format!("/record/data/body/data/fact/data/{}", part.place);
        self.payloads.withhold_subtree(&place);
        *self
            .document
            .pointer_mut(&place)
            .ok_or_else(|| locate_error!(invalid(), "evidence.operational_projection.replaced_part"))? = part.instead;
        Ok(())
    }

    pub(super) fn fact(&self, source: &str, key: &str, output: &mut ProjectedRow) -> Result<()> {
        facts::NativeFact::from_tagged(&self.document["record"]["data"]["fact"], source, key)?.append_to(output)
    }
}

pub(super) fn operational(
    native: &mut PreparedNative,
    row: &crate::Observation,
    source: &CollectionDescription,
    output: &mut ProjectedRow,
) -> Result<()> {
    use crate::ObservationBody;
    if let Some(fact) = row.body.engine_fact() {
        fact.replaced_parts()?.into_iter().try_for_each(|part| native.replace(part))?;
    }
    let input = &mut native.document;
    crate::engines::native_spec_for_id(&source.target.engine()).publication().prepare(row, input)?;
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
