//! Some native conditions need the rest of their capture to qualify an individual row.
use super::{
    ByRow, CollectionDescription, DiagnosticOriginalCondition, DiagnosticSourceKind, ProviderIncident, Result,
    TelemetryRecord, shared_extent,
};
use crate::facts::EngineFact;
use crate::telemetry::ActivityEvidence;
use culprit_check_kit::incident_limit::Extent;
use culprit_clickhouse_knowledge::evidence::ClickHouseInsertFailures;
use culprit_model::NativeActivityIdentity;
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
    /// What only all rows together show.
    OfAllRows(ByRow<'a>),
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
            DiagnosticSourceKind::Provider(family) => {
                let records: Vec<_> = rows.iter().map(|row| row.record).collect();
                match family.incidents_of_all(source, &records) {
                    Some(incidents) => CaptureContext::OfAllRows(incidents),
                    None => return Self::single(kind, source),
                }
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
        rows.iter().filter_map(|row| row.operational()).fold(Extent::default(), |all, row| {
            all.and(
                shared_extent(self.source, row).unwrap_or_else(|| {
                    row.body.engine_fact().map_or_else(Extent::default, EngineFact::incident_extent)
                }),
            )
        })
    }

    pub(in crate::telemetry) fn condition(&self, row: &TelemetryRecord) -> Option<DiagnosticOriginalCondition> {
        match &self.context {
            CaptureContext::NativeFailures(read) => return read.incident(row),
            CaptureContext::OfAllRows(incidents) => {
                let row = row.operational()?;
                let incident =
                    ProviderIncident::Engine(incidents.get(&(row.source.as_str(), row.key.as_str()))?.clone());
                return Some(DiagnosticOriginalCondition::Provider { incident });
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
