//! Retained job results and current policy definitions have independent clocks and original receipts.
use super::super::{
    EngineFact, Explanation, IncidentHistoryEvidence, OriginalProjection, Result, TelemetryRecord, append_paragraph,
    invalid,
};
use crate::evidence::NativeProjection;
use crate::t;
use crate::telemetry::{
    SourceObservation, TIMESCALE_CONTINUOUS_AGGREGATES_SOURCE, TIMESCALE_JOBS_SOURCE, TimescaleContinuousAggregate,
    TimescaleJobProcedure, TimescaleJobProcedureOrigin, TimescaleJobState, TimescaleReportedJobProcedure,
    timescale_metadata_accepts,
};
use culprit_model::locate_error;
use std::collections::BTreeMap;

pub struct PolicyCatalog<'a> {
    definitions: BTreeMap<(&'a str, &'a str), Option<Definition<'a>>>,
    aggregates: BTreeMap<(&'a str, &'a str, &'a str), Option<Aggregate<'a>>>,
}

struct Definition<'a> {
    state: &'a TimescaleJobState,
    position: usize,
}

struct Aggregate<'a> {
    point: &'a TimescaleContinuousAggregate,
    position: usize,
}

impl<'a> PolicyCatalog<'a> {
    pub fn new(originals: &[&'a dyn OriginalProjection<NativeProjection>]) -> Self {
        let mut definitions = BTreeMap::new();
        let mut aggregates = BTreeMap::new();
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
                        && coverage.state == crate::SourceState::Collected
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
                        let key = (manifest, point.view.schema.as_str(), point.view.name.as_str());
                        aggregates
                            .entry(key)
                            .and_modify(|value| *value = None)
                            .or_insert(Some(Aggregate { point, position }));
                    }
                } else if let crate::ObservationBody::Engine(crate::facts::EngineFact::Postgres(
                    crate::facts::PostgresFact::TimescaleJobState(state),
                )) = &row.body
                    && state.key().is_ok_and(|key| row.key == key)
                {
                    let key = (manifest, state.job_id.as_str());
                    definitions
                        .entry(key)
                        .and_modify(|value| *value = None)
                        .or_insert(Some(Definition { state, position }));
                }
            }
        }
        Self { definitions, aggregates }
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
        let historical_advice = run.procedure.as_ref().and_then(|reported| {
            append_paragraph(&mut answer.mechanism, Some(reported_procedure(reported)));
            (reported.origin == TimescaleJobProcedureOrigin::Stored).then(|| policy(&reported.label)).flatten()
        });
        let current =
            self.definitions.get(&(original.capture_manifest_sha256(), run.job_id.as_str())).and_then(Option::as_ref);
        let current_advice = if let Some(definition) = current {
            definition.attach(original, answer)?;
            if is_refresh(&definition.state.procedure)
                && let Some(view) = &definition.state.hypertable
                && let Some(Some(aggregate)) =
                    self.aggregates.get(&(original.capture_manifest_sha256(), &view.schema, &view.name))
            {
                aggregate.attach_pending(original, answer)?;
            }
            policy(&definition.state.procedure)
                .map(|advice| t!("incident.timescale.policy.current_advice", advice = advice))
        } else {
            None
        };
        if let Some(advice) = historical_advice.or(current_advice) {
            answer.action = Some(advice);
        }
        Ok(())
    }
}

impl Aggregate<'_> {
    fn attach_pending(
        &self,
        original: &dyn OriginalProjection<NativeProjection>,
        answer: &mut Explanation,
    ) -> Result<()> {
        let Some(state) = &self.point.materialization else { return Ok(()) };
        let Some(range) = &state.pending else { return Ok(()) };
        append_paragraph(
            &mut answer.mechanism,
            Some(t!(
                "incident.timescale.policy.pending_range",
                schema = &self.point.view.schema,
                view = &self.point.view.name,
                observed = &self.point.observed_at,
                from = &range.from,
                through = &range.through,
                boundary = &state.boundary
            )),
        );
        let reference = original.reference(self.position)?;
        answer.context_evidence.push(IncidentHistoryEvidence {
            label: t!("view.jobs.continuous_aggregates.pending"),
            capture: reference.capture_ref(),
            reference: Some(reference),
            availability: t!("incident.timescale.policy.range_evidence"),
        });
        Ok(())
    }
}

impl Definition<'_> {
    fn attach(&self, original: &dyn OriginalProjection<NativeProjection>, explanation: &mut Explanation) -> Result<()> {
        let state = self.state;
        let detail = match &state.hypertable {
            Some(table) => t!(
                "incident.timescale.policy.current_table",
                job = &state.job_id,
                at = &state.observed_at,
                name = qualified(&state.procedure),
                table = qualified(table)
            ),
            None => t!(
                "incident.timescale.policy.current",
                job = &state.job_id,
                at = &state.observed_at,
                name = qualified(&state.procedure)
            ),
        };
        append_paragraph(&mut explanation.mechanism, Some(detail));
        let reference = original.reference(self.position)?;
        explanation.context_evidence.push(IncidentHistoryEvidence {
            label: t!("view.jobs.metric.procedure"),
            capture: reference.capture_ref(),
            reference: Some(reference),
            availability: t!("incident.timescale.policy.definition_evidence"),
        });
        Ok(())
    }
}

fn reported_procedure(reported: &TimescaleReportedJobProcedure) -> String {
    let name = qualified(&reported.label);
    match reported.origin {
        TimescaleJobProcedureOrigin::Stored => t!("incident.timescale.policy.stored", name = name),
        TimescaleJobProcedureOrigin::StoredOrCurrent => t!("incident.timescale.policy.coalesced", name = name),
        TimescaleJobProcedureOrigin::Unknown => t!("incident.timescale.policy.unknown", name = name),
    }
}

fn qualified(procedure: &TimescaleJobProcedure) -> String {
    format!("{}.{}", procedure.schema, procedure.name)
}

fn is_refresh(procedure: &TimescaleJobProcedure) -> bool {
    extension_policy(procedure) && procedure.name == "policy_refresh_continuous_aggregate"
}

fn extension_policy(procedure: &TimescaleJobProcedure) -> bool {
    matches!(procedure.schema.as_str(), "_timescaledb_functions" | "_timescaledb_internal")
}

fn policy(procedure: &TimescaleJobProcedure) -> Option<String> {
    if !extension_policy(procedure) {
        return None;
    }
    Some(match procedure.name.as_str() {
        "policy_refresh_continuous_aggregate" => t!("incident.timescale.policy.refresh"),
        "policy_retention" => t!("incident.timescale.policy.retention"),
        "policy_reorder" => t!("incident.timescale.policy.reorder"),
        "policy_compression" | "policy_recompression" | "policy_compaction" => t!("incident.timescale.policy.storage"),
        _ => return None,
    })
}
