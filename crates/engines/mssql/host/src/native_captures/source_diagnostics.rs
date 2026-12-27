//! Owned-fixture observation only: delegates the same source and structurally checks rows with its real lease.

use culprit_core::telemetry::*;
use culprit_model::error::Result;
use culprit_model::{CaptureIdentity, error_detail::CollectionStop, plan::DefinitionPayload};
use culprit_native_collector::collector::analytical::test_support::native_capture;
use culprit_portable_roster::engine_ids;
use culprit_protocol::{
    NativeRecordIdentity, SourceShutdown, TelemetryStream, own_cached_statements::OwnCachedStatements as _,
};
use serde_json::{Value, json};
use std::collections::HashSet;

const MAX_FAILURE_SAMPLES: usize = 4;
struct SourceDiagnostics {
    inner: Box<TelemetrySource>,
    capture: CaptureIdentity,
    description: Option<Box<CollectionDescription>>,
    seen: HashSet<NativeRecordIdentity>,
    failure_samples: usize,
}
pub(super) fn source(inner: Box<TelemetrySource>, capture: CaptureIdentity) -> Box<TelemetrySource> {
    Box::new(SourceDiagnostics { inner, capture, description: None, seen: HashSet::new(), failure_samples: 0 })
}
impl SourceDiagnostics {
    fn inspect(&mut self, records: &[TelemetryRecord]) {
        let roster = culprit_portable_roster::builtin_roster();
        let Some(source) = self.description.as_deref() else { return };
        for record in records {
            let duplicate = !self.seen.insert(record.native_identity());
            let exported = ExportedRecord::new_in(
                source,
                &self.capture,
                record.clone(),
                roster.require(&source.target.engine()).unwrap(),
            );
            if (!duplicate && exported.is_ok()) || self.failure_samples == MAX_FAILURE_SAMPLES {
                continue;
            }
            self.failure_samples += 1;
            let error = exported.as_ref().err();
            eprintln!(
                "owned capture returned-row boundary: {}",
                json!({
                    "sample":self.failure_samples,
                    "duplicate_native_key":duplicate,
                    "export_succeeded":exported.is_ok(),
                    "export_error_code":error.map(|error|error.code),
                    "export_stop":error.map(CollectionStop::from_error),
                    "facts":row_facts(source,record),
                })
            );
        }
    }
}
fn row_facts(source: &CollectionDescription, record: &TelemetryRecord) -> Value {
    let kind = match record {
        TelemetryRecord::ObjectDefinition(row) => match &row.fact {
            ObjectDefinitionFact::Engine(culprit_core::facts::EngineFact::Mssql(
                culprit_core::facts::MssqlFact::MssqlRetainedPlan(_),
            )) => "mssql-retained-plan",
            _ => "other-object-definition",
        },
        _ => "other-record",
    };
    let source_fit = match record {
        TelemetryRecord::ObjectDefinition(row) => {
            source.observation.accepts_snapshot_record(record.stream(), &row.source)
        }
        _ => false,
    };
    let roster = culprit_portable_roster::builtin_roster();
    let owner = roster.require(&engine_ids::MSSQL).unwrap();
    let retained = match record {
        TelemetryRecord::ObjectDefinition(row) => match &row.fact {
            ObjectDefinitionFact::Engine(culprit_core::facts::EngineFact::Mssql(
                fact @ culprit_core::facts::MssqlFact::MssqlRetainedPlan(value),
            )) => Some(json!({
                "context_valid":value.context.is_valid(),
                "statement_valid":value.statement.is_valid(),
                "plan_valid":value.batch_plan.is_valid(),
                "has_relational_proof":value.relational_input_proof.is_some(),
                "has_parameter_proof":value.parameter_context_proof.is_some(),
                "proofs_match_source":fact.cached_statement(source).is_ok(),
                "statement_redaction_stable":stable(&value.statement.payload, |payload| payload.clone_redacted_for_grammar(owner.grammar())),
                "plan_redaction_stable":stable(&value.batch_plan.payload, |payload| match payload {
                    DefinitionPayload::Available { text, .. } => culprit_plans::redact::plan_in(text, owner.plan_policy()),
                    unavailable => unavailable.clone(),
                }),
            })),
            _ => None,
        },
        _ => None,
    };
    json!({
        "kind":kind,
        "stream":record.stream(),
        "source_fit":source_fit,
        "record_valid":record.is_valid(),
        "payloads_valid":record.definition_payloads().all(|field|field.payload.is_valid()),
        "source_partition_consistent":source.partition_is_consistent(),
        "source_partition_qualified":source.is_partition_qualified(),
        "retained":retained,
    })
}
fn stable(payload: &DefinitionPayload, redact: impl FnOnce(&DefinitionPayload) -> DefinitionPayload) -> Option<bool> {
    match payload {
        DefinitionPayload::Available { .. } => Some(&redact(payload) == payload),
        DefinitionPayload::Unavailable { .. } => None,
    }
}
#[async_trait::async_trait]
impl CaptureSource<BuiltinCaptureFiles> for SourceDiagnostics {
    async fn describe(&mut self) -> Result<CollectionDescription> {
        let description = self
            .inner
            .describe()
            .await
            .inspect_err(|error| native_capture::report_failure("source-describe", error))?;
        self.description = Some(Box::new(description.clone()));
        Ok(description)
    }
    fn query_count(&self) -> u32 {
        self.inner.query_count()
    }
    fn read_metrics(&self) -> Option<ReadWorkMetrics> {
        self.inner.read_metrics()
    }
    fn stopped_read(&self) -> Option<culprit_model::error::StoppedRead> {
        self.inner.stopped_read()
    }
    async fn read_page(&mut self, stream: TelemetryStream, cursor: Option<&str>) -> Result<CollectionRead> {
        let result = self
            .inner
            .read_page(stream, cursor)
            .await
            .inspect_err(|error| native_capture::report_failure("source-page", error));
        if let Ok(CollectionRead::Page { records, .. }) = &result {
            self.inspect(records)
        }
        result
    }
    async fn finish(&mut self) -> Result<SourceCompletion> {
        self.inner.finish().await.inspect_err(|error| native_capture::report_failure("source-finish", error))
    }
    async fn close(&mut self) -> SourceShutdown {
        self.inner.close().await
    }
}

#[cfg(test)]
mod tests;
