//! Retained job results and current policy definitions have independent clocks and original receipts.
use super::super::{
    Explanation, IncidentHistoryEvidence, OriginalProjection, Result, TelemetryRecord, append_paragraph, invalid,
};
use crate::evidence::NativeProjection;
use crate::telemetry::{SourceObservation, timescale_metadata_accepts};
use culprit_model::locate_error;
use culprit_postgres_knowledge::synthesis::timescale::TimescalePolicyCatalog;
use culprit_postgres_knowledge::timescale::jobs::evidence::{
    TIMESCALE_CONTINUOUS_AGGREGATES_SOURCE, TIMESCALE_JOBS_SOURCE,
};

pub struct PolicyCatalog<'a>(TimescalePolicyCatalog<'a>);

impl<'a> PolicyCatalog<'a> {
    pub fn new(originals: &[&'a dyn OriginalProjection<NativeProjection>]) -> Self {
        let mut catalog = TimescalePolicyCatalog::default();
        for &original in originals {
            let SourceObservation::Snapshot {
                snapshot,
                header: None,
                scope:
                    Some(crate::facts::EngineFact::Postgres(crate::facts::PostgresFact::TimescaleJobsScope { metadata })),
            } = &original.source().observation
            else {
                continue;
            };
            if !original.is_read_complete()
                || !snapshot.sources.iter().any(|coverage| {
                    coverage.source == TIMESCALE_JOBS_SOURCE
                        && coverage.state == culprit_model::coverage::SourceState::Collected
                        && coverage.complete_scope
                })
            {
                continue;
            }
            let aggregates_complete = snapshot
                .sources
                .iter()
                .any(|source| source.source == TIMESCALE_CONTINUOUS_AGGREGATES_SOURCE && source.complete_scope);
            for (position, row) in original.records().iter().enumerate() {
                let TelemetryRecord::Operational(row) = &row.row().record else { continue };
                if !timescale_metadata_accepts(metadata, snapshot, row) {
                    continue;
                }
                let manifest = original.capture_manifest_sha256();
                if let crate::ObservationBody::Engine(crate::facts::EngineFact::Postgres(
                    crate::facts::PostgresFact::TimescaleContinuousAggregate(point),
                )) = &row.body
                {
                    if aggregates_complete && point.key().is_ok_and(|key| row.key == key) {
                        catalog.insert_aggregate(manifest, point, position);
                    }
                } else if let crate::ObservationBody::Engine(crate::facts::EngineFact::Postgres(
                    crate::facts::PostgresFact::TimescaleJobState(state),
                )) = &row.body
                    && state.key().is_ok_and(|key| row.key == key)
                {
                    catalog.insert_definition(manifest, state, position);
                }
            }
        }
        Self(catalog)
    }

    pub fn annotate_failed_run(
        &self,
        original: &dyn OriginalProjection<NativeProjection>,
        position: usize,
        answer: &mut Explanation,
    ) -> Result<()> {
        let TelemetryRecord::Operational(row) = &original.records()[position].row().record else {
            return Err(locate_error!(invalid()));
        };
        let crate::ObservationBody::Engine(crate::facts::EngineFact::Postgres(
            crate::facts::PostgresFact::TimescaleJobRun(run),
        )) = &row.body
        else {
            return Ok(());
        };
        let annotation = self.0.annotate_failed_run(original.capture_manifest_sha256(), run);
        for paragraph in annotation.mechanism_paragraphs {
            append_paragraph(&mut answer.mechanism, Some(paragraph));
        }
        for citation in annotation.citations {
            let reference = original.reference(citation.position)?;
            answer.context_evidence.push(IncidentHistoryEvidence {
                label: citation.label,
                capture: reference.capture_ref(),
                reference: Some(reference),
                availability: citation.availability,
            });
        }
        if let Some(advice) = annotation.action {
            answer.action = Some(advice);
        }
        Ok(())
    }
}
