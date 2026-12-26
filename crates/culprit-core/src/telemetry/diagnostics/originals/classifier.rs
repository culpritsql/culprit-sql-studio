//! Some native conditions need the rest of their capture to qualify an individual row.
use super::{
    CollectionDescription, DiagnosticOriginalCondition, DiagnosticSourceKind, ProviderIncident, ProviderIncidentSource,
    Result, TelemetryRecord,
};
use crate::facts::EngineFact;
use crate::telemetry::{ActivityEvidence, RuntimeMeasurement, StorageWaitObservation};
use culprit_check_kit::incident_limit::Extent;
use culprit_clickhouse_knowledge::evidence::ClickHouseInsertFailures;
use culprit_model::NativeActivityIdentity;
use culprit_mssql::query_store::failure::FailedRuns;
use culprit_postgres_knowledge::diagnostic_incident::PostgresDiagnosticIncident;
use culprit_postgres_knowledge::incident_history::PostgresIncidentFamily;
use culprit_postgres_knowledge::retention::cleanup::CleanupRoster;
use culprit_protocol::DiagnosticOriginals;
use culprit_yugabyte_knowledge::storage_wait::YsqlStorageWaitEvidence;
use std::collections::BTreeSet;

pub(in crate::telemetry) struct OriginalCaptureClassifier<'a> {
    kind: DiagnosticSourceKind,
    source: &'a CollectionDescription,
    context: CaptureContext<'a>,
}

enum CaptureContext<'a> {
    IndependentRows,
    NativeFailures(crate::facts::NativeFailureRead<'a>),
    Cleanup(Option<CleanupRoster<'a>>),
    AsyncInserts(Option<ClickHouseInsertFailures>),
    TemporaryAllocations(BTreeSet<NativeActivityIdentity>),
    FailedRuns(FailedRuns<'a>),
}

fn query_runtime(row: &TelemetryRecord) -> Option<&RuntimeMeasurement> {
    let TelemetryRecord::QueryRuntime(row) = row else { return None };
    Some(row)
}

impl<'a> OriginalCaptureClassifier<'a> {
    pub(super) fn single(kind: DiagnosticSourceKind, source: &'a CollectionDescription) -> Result<Self> {
        let context = match kind {
            DiagnosticSourceKind::NativeFailures => CaptureContext::NativeFailures(
                crate::facts::NativeFailureRead::bind(source)
                    .ok_or_else(|| culprit_protocol::CollectionStop::InvalidPage.error())?,
            ),
            _ => CaptureContext::IndependentRows,
        };
        Ok(Self { kind, source, context })
    }

    pub(in crate::telemetry) fn new(
        kind: DiagnosticSourceKind,
        originals: &DiagnosticOriginals<'a, TelemetryRecord>,
    ) -> Result<Self> {
        let source = originals.source();
        let rows = originals.rows();
        let context = match kind {
            DiagnosticSourceKind::Provider(ProviderIncidentSource::Postgres(PostgresIncidentFamily::Cleanup)) => {
                CaptureContext::Cleanup(
                    source
                        .cleanup_capture()
                        .and_then(|capture| capture.qualify(rows.iter().map(|row| row.record.cleanup_row()))),
                )
            }
            DiagnosticSourceKind::ClickHouseOperational => {
                CaptureContext::AsyncInserts(culprit_clickhouse_knowledge::health::original::repeated_insert_context(
                    &source.source,
                    rows.iter().filter_map(|row| row.record.clickhouse_observation()),
                ))
            }
            DiagnosticSourceKind::TaskSpace => {
                CaptureContext::TemporaryAllocations(ActivityEvidence::observed_session_generation_refusals_for_engine(
                    rows.iter().filter_map(|row| row.record.operational()?.body.task_allocation()?.request.as_ref()),
                    &source.target.engine(),
                )?)
            }
            DiagnosticSourceKind::QueryHistory => CaptureContext::FailedRuns(FailedRuns::of(
                &source.target.engine(),
                &source.source,
                rows.iter().filter_map(|row| query_runtime(row.record)),
            )),
            _ => return Self::single(kind, source),
        };
        Ok(Self { kind, source, context })
    }

    /// How far a trouble goes in all rows of the read that show it.
    pub(in crate::telemetry) fn extent(&self, rows: &[&TelemetryRecord]) -> Extent {
        if let CaptureContext::FailedRuns(runs) = &self.context {
            let row = rows.first().and_then(|row| query_runtime(row));
            return row.map_or_else(Extent::default, |row| {
                runs.extent(&self.source.target.engine(), &self.source.source, row)
            });
        }
        rows.iter().filter_map(|row| row.operational()).fold(Extent::default(), |all, row| {
            // The body of these two is a plain set of counters, which has no engine.
            let storage = || Some(Extent::lasting(YsqlStorageWaitEvidence::from_original(self.source, row)?.lasts()));
            let group = || row.recorded_thread_group(self.source.observation.snapshot()?);
            let engine = || row.body.engine_fact().map_or_else(Extent::default, EngineFact::incident_extent);
            all.and(storage().or_else(|| Some(Extent::times(group()?.queued))).unwrap_or_else(engine))
        })
    }

    pub(in crate::telemetry) fn condition(&self, row: &TelemetryRecord) -> Option<DiagnosticOriginalCondition> {
        match &self.context {
            CaptureContext::NativeFailures(read) => return read.incident(row),
            CaptureContext::Cleanup(roster) => {
                let pin = roster.as_ref()?.pin(row.cleanup_row()?)?;
                return Some(DiagnosticOriginalCondition::Provider {
                    incident: ProviderIncident::Postgres(PostgresDiagnosticIncident::PostgresCleanupHorizon {
                        pin: Box::new(pin),
                    }),
                });
            }
            CaptureContext::AsyncInserts(Some(failures))
                if row.clickhouse_observation().is_some_and(|p| failures.is_represented(p)) =>
            {
                return None;
            }
            _ => {}
        }
        let condition = DiagnosticOriginalCondition::from_qualified_record(self.kind, self.source, row)?;
        if let (CaptureContext::TemporaryAllocations(refused), DiagnosticOriginalCondition::Mssql(native)) =
            (&self.context, &condition)
            && native.temporary_allocation_session().is_some_and(|session| refused.contains(session))
        {
            return None;
        }
        Some(condition)
    }
}
