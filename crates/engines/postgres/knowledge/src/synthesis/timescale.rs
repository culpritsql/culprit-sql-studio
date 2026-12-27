//! Retained Timescale policy definitions and continuous-aggregate pending ranges over typed points.
use culprit_check_kit::own_incidents::CaptureContext;
use culprit_model::Result;
use culprit_model::i18n::MessageValue;
use culprit_model::{derived_diagnosis::DerivedClaimKind, i18n::Message, message};
use culprit_protocol::{DiagnosticEvidenceRef, derived_diagnosis::explanation::IncidentExplanation};
use std::collections::BTreeMap;

use crate::timescale::jobs::evidence::{
    SchedulerIncident, SchedulerRow, TIMESCALE_CONTINUOUS_AGGREGATES_SOURCE, TIMESCALE_JOBS_SOURCE,
    TimescaleContinuousAggregate, TimescaleJobPoint, TimescaleJobProcedure, TimescaleJobProcedureOrigin,
    TimescaleJobRun, TimescaleJobState, TimescaleOriginal, TimescaleReportedJobProcedure,
};

struct Definition<'a> {
    state: &'a TimescaleJobState,
    position: usize,
}

struct Aggregate<'a> {
    point: &'a TimescaleContinuousAggregate,
    position: usize,
}

/// The index belongs to one admitted scheduler snapshot. A duplicate key
/// withholds the ambiguous definition without losing historical run details.
pub struct TimescalePolicyCatalog<'a> {
    failed: BTreeMap<usize, &'a TimescaleJobRun>,
    definitions: BTreeMap<&'a str, Option<Definition<'a>>>,
    aggregates: BTreeMap<(&'a str, &'a str), Option<Aggregate<'a>>>,
}

impl<'a> TimescaleOriginal<'a> {
    pub fn policy_catalog<Row: SchedulerRow + 'a>(
        self,
        read_complete: bool,
        rows: impl Iterator<Item = (usize, &'a Row)>,
    ) -> TimescalePolicyCatalog<'a> {
        let mut catalog = TimescalePolicyCatalog {
            failed: BTreeMap::new(),
            definitions: BTreeMap::new(),
            aggregates: BTreeMap::new(),
        };
        let definitions_complete = read_complete && self.collected(TIMESCALE_JOBS_SOURCE);
        let aggregates_complete = definitions_complete && self.collected(TIMESCALE_CONTINUOUS_AGGREGATES_SOURCE);
        for (position, row) in rows {
            if let Some(SchedulerIncident::JobFailed { run, .. }) = self.incident(row) {
                catalog.failed.insert(position, run);
            }
            match self.accepted(row) {
                Some(TimescaleJobPoint::State(state)) if definitions_complete => {
                    catalog
                        .definitions
                        .entry(&state.job_id)
                        .and_modify(|value| *value = None)
                        .or_insert(Some(Definition { state, position }));
                }
                Some(TimescaleJobPoint::Aggregate(point)) if aggregates_complete => {
                    catalog
                        .aggregates
                        .entry((&point.view.schema, &point.view.name))
                        .and_modify(|value| *value = None)
                        .or_insert(Some(Aggregate { point, position }));
                }
                _ => {}
            }
        }
        catalog
    }
}

impl CaptureContext for TimescalePolicyCatalog<'_> {
    fn explain(
        &self,
        position: usize,
        out: &mut IncidentExplanation,
        reference: &dyn Fn(usize) -> Result<DiagnosticEvidenceRef>,
    ) -> Result<()> {
        let Some(run) = self.failed.get(&position) else { return Ok(()) };
        let historical_advice = run.procedure.as_ref().and_then(|reported| {
            out.claim(DerivedClaimKind::Observed, reported_procedure(reported));
            (reported.origin == TimescaleJobProcedureOrigin::Stored).then(|| policy(&reported.label)).flatten()
        });
        let current = self.definitions.get(run.job_id.as_str()).and_then(Option::as_ref);
        let current_advice = if let Some(definition) = current {
            definition.attach(out, reference(definition.position)?);
            if is_refresh(&definition.state.procedure)
                && let Some(view) = &definition.state.hypertable
                && let Some(Some(aggregate)) = self.aggregates.get(&(view.schema.as_str(), view.name.as_str()))
            {
                aggregate.attach_pending(out, reference)?;
            }
            policy(&definition.state.procedure)
                .map(|advice| message!("incident.timescale.policy.current_advice", advice = advice))
        } else {
            None
        };
        if let Some(advice) = historical_advice.or(current_advice) {
            out.action = Some(advice);
        }
        Ok(())
    }
}

impl Aggregate<'_> {
    fn attach_pending(
        &self,
        out: &mut IncidentExplanation,
        reference: impl FnOnce(usize) -> Result<DiagnosticEvidenceRef>,
    ) -> Result<()> {
        let Some(state) = &self.point.materialization else { return Ok(()) };
        let Some(range) = &state.pending else { return Ok(()) };
        let receipt = reference(self.position)?;
        let pending = message!(
            "incident.timescale.policy.pending_range",
            schema = &self.point.view.schema,
            view = &self.point.view.name,
            observed = MessageValue::Timestamp(self.point.observed_at.clone()),
            from = MessageValue::Timestamp(range.from.clone()),
            through = MessageValue::Timestamp(range.through.clone()),
            boundary = MessageValue::Timestamp(state.boundary.clone())
        );
        out.claim(DerivedClaimKind::Observed, pending);
        out.cite(
            receipt,
            message!("view.jobs.continuous_aggregates.pending"),
            message!("incident.timescale.policy.range_evidence"),
        );
        Ok(())
    }
}

impl Definition<'_> {
    fn attach(&self, out: &mut IncidentExplanation, receipt: DiagnosticEvidenceRef) {
        let state = self.state;
        let detail = match &state.hypertable {
            Some(table) => message!(
                "incident.timescale.policy.current_table",
                job = &state.job_id,
                at = MessageValue::Timestamp(state.observed_at.clone()),
                name = qualified(&state.procedure),
                table = qualified(table)
            ),
            None => message!(
                "incident.timescale.policy.current",
                job = &state.job_id,
                at = MessageValue::Timestamp(state.observed_at.clone()),
                name = qualified(&state.procedure)
            ),
        };
        out.claim(DerivedClaimKind::Observed, detail);
        out.cite(
            receipt,
            message!("view.jobs.metric.procedure"),
            message!("incident.timescale.policy.definition_evidence"),
        );
    }
}

fn reported_procedure(reported: &TimescaleReportedJobProcedure) -> Message {
    let name = qualified(&reported.label);
    match reported.origin {
        TimescaleJobProcedureOrigin::Stored => message!("incident.timescale.policy.stored", name = name),
        TimescaleJobProcedureOrigin::StoredOrCurrent => message!("incident.timescale.policy.coalesced", name = name),
        TimescaleJobProcedureOrigin::Unknown => message!("incident.timescale.policy.unknown", name = name),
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

fn policy(procedure: &TimescaleJobProcedure) -> Option<Message> {
    if !extension_policy(procedure) {
        return None;
    }
    Some(match procedure.name.as_str() {
        "policy_refresh_continuous_aggregate" => message!("incident.timescale.policy.refresh"),
        "policy_retention" => message!("incident.timescale.policy.retention"),
        "policy_reorder" => message!("incident.timescale.policy.reorder"),
        "policy_compression" | "policy_recompression" | "policy_compaction" => {
            message!("incident.timescale.policy.storage")
        }
        _ => return None,
    })
}

#[cfg(test)]
mod tests {
    use super::{is_refresh, policy, qualified};
    use crate::timescale::jobs::evidence::TimescaleJobProcedure;

    #[test]
    fn recognizes_extension_policy_procedures_only_in_timescale_schemas() {
        let refresh = TimescaleJobProcedure {
            schema: "_timescaledb_internal".into(),
            name: "policy_refresh_continuous_aggregate".into(),
        };
        assert_eq!(qualified(&refresh), "_timescaledb_internal.policy_refresh_continuous_aggregate");
        assert!(is_refresh(&refresh));
        assert!(policy(&refresh).is_some());

        let user_proc =
            TimescaleJobProcedure { schema: "app".into(), name: "policy_refresh_continuous_aggregate".into() };
        assert!(!is_refresh(&user_proc));
        assert!(policy(&user_proc).is_none());
    }
}

#[cfg(test)]
mod scheduler_tests;
