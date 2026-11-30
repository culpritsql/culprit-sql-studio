//! Some native conditions need the rest of their capture to qualify an individual row.
use super::*;

pub(in crate::telemetry) struct OriginalCaptureClassifier<'a> {
    kind: DiagnosticSourceKind,
    source: &'a CollectionDescription,
    context: CaptureContext,
}

enum CaptureContext {
    IndependentRows,
    Cleanup(Option<PostgresCleanupRoster>),
    AsyncInserts(ClickHouseInsertFailures),
    TemporaryAllocations(BTreeSet<NativeActivityIdentity>),
}

impl<'a> OriginalCaptureClassifier<'a> {
    pub(in crate::telemetry) fn new(
        kind: DiagnosticSourceKind,
        source: &'a CollectionDescription,
        rows: &[DiagnosticOriginalRow<'_>],
    ) -> Result<Self> {
        let context = match kind {
            DiagnosticSourceKind::Provider(ProviderIncidentSource::PostgresCleanup) => {
                CaptureContext::Cleanup(PostgresCleanupRoster::new(source, rows))
            }
            DiagnosticSourceKind::ClickHouseOperational if source.source == CLICKHOUSE_OPERATIONAL_SOURCE => {
                CaptureContext::AsyncInserts(ClickHouseInsertFailures::from_capture(
                    rows.iter().filter_map(|row| row.record.clickhouse_observation()),
                ))
            }
            DiagnosticSourceKind::TaskSpace => CaptureContext::TemporaryAllocations(
                ActivityEvidence::observed_session_generation_refusals(rows.iter().filter_map(|row| {
                    let TelemetryRecord::Operational(crate::Observation {
                        body:
                            crate::ObservationBody::Engine(crate::facts::EngineFact::Mssql(
                                crate::facts::MssqlFact::TaskSpace(task),
                            )),
                        ..
                    }) = row.record
                    else {
                        return None;
                    };
                    task.request.as_ref()
                }))?,
            ),
            _ => CaptureContext::IndependentRows,
        };
        Ok(Self { kind, source, context })
    }

    pub(in crate::telemetry) fn condition(&self, row: &TelemetryRecord) -> Option<DiagnosticOriginalCondition> {
        match &self.context {
            CaptureContext::Cleanup(roster) => return roster.as_ref()?.condition(self.source, row),
            CaptureContext::AsyncInserts(failures)
                if row.clickhouse_observation().is_some_and(|p| failures.is_represented(p)) =>
            {
                return None;
            }
            _ => {}
        }
        let condition = DiagnosticOriginalCondition::from_qualified_record(self.kind, self.source, row)?;
        if let (
            CaptureContext::TemporaryAllocations(refused),
            DiagnosticOriginalCondition::MssqlTemporarySpace { request, .. },
        ) = (&self.context, &condition)
            && refused.contains(&request.session)
        {
            return None;
        }
        Some(condition)
    }
}
