//! Some native conditions need the rest of their capture to qualify an individual row.
use super::{
    CollectionDescription, DiagnosticOriginalCondition, DiagnosticSourceKind, ProviderIncident, ProviderIncidentSource,
    Result, TelemetryRecord,
};
use crate::facts::EngineFact;
use crate::telemetry::ActivityEvidence;
use culprit_check_kit::incident_limit::Extent;
use culprit_clickhouse_knowledge::evidence::ClickHouseInsertFailures;
use culprit_model::NativeActivityIdentity;
use culprit_postgres_knowledge::diagnostic_incident::PostgresDiagnosticIncident;
use culprit_postgres_knowledge::incident_history::PostgresIncidentFamily;
use culprit_postgres_knowledge::retention::cleanup::CleanupRoster;
use culprit_protocol::DiagnosticOriginals;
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
            _ => return Self::single(kind, source),
        };
        Ok(Self { kind, source, context })
    }

    /// How far a trouble goes in all rows of the read that show it.
    pub(in crate::telemetry) fn extent(&self, rows: &[&TelemetryRecord]) -> Extent {
        let owner = crate::engines::native_spec_for_id(&self.source.target.engine()).pressure();
        rows.iter().filter_map(|row| row.operational()).fold(Extent::default(), |all, row| {
            // The body of these can be a plain set of counters, which has no engine.
            let storage = || row.storage_wait_extent(self.source);
            let group = || row.recorded_thread_group(self.source.observation.snapshot()?);
            let engine = || row.body.engine_fact().map_or_else(Extent::default, EngineFact::incident_extent);
            let measured =
                storage().or_else(|| Some(Extent::times(group()?.queued))).or_else(|| owner.waiting_for_a_worker(row));
            all.and(measured.unwrap_or_else(engine))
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
