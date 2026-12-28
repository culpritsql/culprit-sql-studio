//! Some native conditions need the rest of their capture to qualify an individual row.
use super::{
    ByRow, CollectionDescription, DiagnosticOriginalCondition, DiagnosticSourceKind, ProviderIncident, Result,
    TelemetryRecord, shared_extent,
};
use crate::facts::EngineFact;
use culprit_check_kit::incident_limit::Extent;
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
    /// The source and the key of the rows that show nothing by themselves.
    LeftOut(BTreeSet<(&'a str, &'a str)>),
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
        let records: Vec<_> = originals.rows().iter().map(|row| row.record).collect();
        let context = match kind {
            DiagnosticSourceKind::Provider(family) => match family.incidents_of_all(source, &records) {
                Some(incidents) => CaptureContext::OfAllRows(incidents),
                None => return Self::single(kind, source),
            },
            DiagnosticSourceKind::Engine(family) => CaptureContext::LeftOut(family.left_out(source, &records)?),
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
                    incidents.get(&(row.source.as_str(), row.key.as_str())).cloned().map(ProviderIncident::Engine)?;
                return Some(DiagnosticOriginalCondition::Provider { incident });
            }
            CaptureContext::LeftOut(rows)
                if row.operational().is_some_and(|row| rows.contains(&(row.source.as_str(), row.key.as_str()))) =>
            {
                return None;
            }
            CaptureContext::LeftOut(_) | CaptureContext::IndependentRows => {}
        }
        DiagnosticOriginalCondition::from_qualified_record(self.kind, self.source, row)
    }
}
