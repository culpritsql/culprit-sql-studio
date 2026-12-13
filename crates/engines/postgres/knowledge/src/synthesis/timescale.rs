//! Retained Timescale policy definitions and continuous-aggregate pending ranges over typed points.
use culprit_model::i18n::MessageValue;
use culprit_model::i18n::ReportText;
use culprit_model::{i18n::Message, message};
use std::collections::BTreeMap;

use crate::timescale::jobs::evidence::{
    TimescaleContinuousAggregate, TimescaleJobProcedure, TimescaleJobProcedureOrigin, TimescaleJobRun,
    TimescaleJobState, TimescaleReportedJobProcedure,
};

/// One original-capture row citation emitted alongside a Timescale failed-run annotation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TimescaleEvidenceCitation {
    pub position: usize,
    pub label: ReportText,
    pub availability: ReportText,
}

/// Pure explanation additions for one retained Timescale failed job run.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct TimescaleRunAnnotation {
    pub mechanism_paragraphs: Vec<Message>,
    pub action: Option<Message>,
    pub citations: Vec<TimescaleEvidenceCitation>,
}

struct Definition<'a> {
    state: &'a TimescaleJobState,
    position: usize,
}

struct Aggregate<'a> {
    point: &'a TimescaleContinuousAggregate,
    position: usize,
}

/// Same-manifest index of unambiguous Timescale policy definitions and continuous aggregates.
#[derive(Default)]
pub struct TimescalePolicyCatalog<'a> {
    definitions: BTreeMap<(&'a str, &'a str), Option<Definition<'a>>>,
    aggregates: BTreeMap<(&'a str, &'a str, &'a str), Option<Aggregate<'a>>>,
}

impl<'a> TimescalePolicyCatalog<'a> {
    pub fn insert_definition(&mut self, manifest: &'a str, state: &'a TimescaleJobState, position: usize) {
        let key = (manifest, state.job_id.as_str());
        self.definitions.entry(key).and_modify(|value| *value = None).or_insert(Some(Definition { state, position }));
    }

    pub fn insert_aggregate(&mut self, manifest: &'a str, point: &'a TimescaleContinuousAggregate, position: usize) {
        let key = (manifest, point.view.schema.as_str(), point.view.name.as_str());
        self.aggregates.entry(key).and_modify(|value| *value = None).or_insert(Some(Aggregate { point, position }));
    }

    /// Build the mechanism paragraphs, policy advice, and same-manifest row citations for `run`.
    pub fn annotate_failed_run(&self, manifest: &str, run: &TimescaleJobRun) -> TimescaleRunAnnotation {
        let mut out = TimescaleRunAnnotation::default();
        let historical_advice = run.procedure.as_ref().and_then(|reported| {
            out.mechanism_paragraphs.push(reported_procedure(reported));
            (reported.origin == TimescaleJobProcedureOrigin::Stored).then(|| policy(&reported.label)).flatten()
        });
        let current = self.definitions.get(&(manifest, run.job_id.as_str())).and_then(Option::as_ref);
        let current_advice = if let Some(definition) = current {
            definition.attach(&mut out);
            if is_refresh(&definition.state.procedure)
                && let Some(view) = &definition.state.hypertable
                && let Some(Some(aggregate)) = self.aggregates.get(&(manifest, &view.schema, &view.name))
            {
                aggregate.attach_pending(&mut out);
            }
            policy(&definition.state.procedure)
                .map(|advice| message!("incident.timescale.policy.current_advice", advice = advice))
        } else {
            None
        };
        out.action = historical_advice.or(current_advice);
        out
    }
}

impl Aggregate<'_> {
    fn attach_pending(&self, out: &mut TimescaleRunAnnotation) {
        let Some(state) = &self.point.materialization else { return };
        let Some(range) = &state.pending else { return };
        out.mechanism_paragraphs.push(message!(
            "incident.timescale.policy.pending_range",
            schema = &self.point.view.schema,
            view = &self.point.view.name,
            observed = MessageValue::Timestamp(self.point.observed_at.clone()),
            from = &range.from,
            through = &range.through,
            boundary = &state.boundary
        ));
        out.citations.push(TimescaleEvidenceCitation {
            position: self.position,
            label: message!("view.jobs.continuous_aggregates.pending").into(),
            availability: message!("incident.timescale.policy.range_evidence").into(),
        });
    }
}

impl Definition<'_> {
    fn attach(&self, out: &mut TimescaleRunAnnotation) {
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
        out.mechanism_paragraphs.push(detail);
        out.citations.push(TimescaleEvidenceCitation {
            position: self.position,
            label: message!("view.jobs.metric.procedure").into(),
            availability: message!("incident.timescale.policy.definition_evidence").into(),
        });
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
