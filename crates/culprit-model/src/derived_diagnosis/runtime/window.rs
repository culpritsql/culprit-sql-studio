//! Recombine disjoint, authenticated fragments. The caller establishes the source, native
//! query identity and interval membership before any arithmetic, and binds the selected
//! plan to its original definition after ranking.
use crate::{
    Result,
    derived_diagnosis::{CollectedAnalysisLimit, CollectedAnalysisLimitation, LimitedPart, runtime::RuntimeSummary},
    error_detail::DeliveryProblem,
    locate_error,
    workload::{PlanVariant, QueryStat},
};
use std::{cmp::Ordering, collections::BTreeMap};

type QueryFragment<P, C, R, W> = QueryStat<P, C, PlanVariant<R>, W>;

pub struct QueryWindow<R> {
    pub runtime: RuntimeSummary,
    pub plans: Vec<PlanVariant<R>>,
}

/// Missing measurements stay unknown. Standard deviations and remote-page observations
/// apply to a single population and cannot be copied to a combined one.
pub fn combine_disjoint<P, C, R: Clone, W>(
    id: &str,
    queries: &[QueryFragment<P, C, R, W>],
    limitations: &mut Vec<CollectedAnalysisLimitation>,
) -> Result<Option<QueryWindow<R>>> {
    let first = queries.first().ok_or_else(|| locate_error!(DeliveryProblem::Integrity.error()))?;
    if queries.iter().any(|query| {
        query.id != id
            || query.native_identity != first.native_identity
            || query.text != first.text
            || query.variant_family != first.variant_family
    }) {
        return Err(locate_error!(DeliveryProblem::Integrity.error()));
    }
    let Some(stats) = RuntimeSummary::combine(queries.iter().map(|query| {
        (
            query.executions,
            query.total_time_ms,
            query.spread.as_ref().and_then(|spread| spread.min_ms),
            query.max_time_ms,
        )
    })) else {
        admit_limit(
            limitations,
            CollectedAnalysisLimitation::new(
                Some(LimitedPart::Query(id.into())),
                CollectedAnalysisLimit::CounterPrecision,
            ),
        );
        return Ok(None);
    };
    if stats.known_runtime().is_none() {
        return Ok(None);
    }
    let stddev = if queries.len() == 1 {
        first.stddev_time_ms
    } else {
        admit_limit(
            limitations,
            CollectedAnalysisLimitation::new(
                Some(LimitedPart::Query(id.into())),
                CollectedAnalysisLimit::MetricNotProjected,
            ),
        );
        None
    };
    let runtime = RuntimeSummary {
        stats,
        stddev,
        cpu: optional_sum(queries.iter().map(|query| query.cpu_time_ms)),
        rows: optional_sum(queries.iter().map(|query| query.rows)),
        logical_reads: optional_sum(queries.iter().map(|query| query.logical_reads)),
        physical_reads: optional_sum(queries.iter().map(|query| query.physical_reads)),
        first: endpoint(queries.iter().map(|query| query.first_seen.as_deref()), Ordering::Less)?,
        last: endpoint(queries.iter().map(|query| query.last_seen.as_deref()), Ordering::Greater)?,
    };
    let plans = plans(queries.iter().flat_map(|query| &query.plans), limitations)?;
    Ok(Some(QueryWindow { runtime, plans }))
}

fn plans<'a, R: Clone + 'a>(
    fragments: impl Iterator<Item = &'a PlanVariant<R>>,
    limitations: &mut Vec<CollectedAnalysisLimitation>,
) -> Result<Vec<PlanVariant<R>>> {
    let mut selected = BTreeMap::<&str, Vec<&PlanVariant<R>>>::new();
    for plan in fragments {
        selected.entry(&plan.id).or_default().push(plan);
    }
    let mut output = Vec::new();
    for (id, parts) in selected {
        let first = parts.first().ok_or_else(|| locate_error!(DeliveryProblem::Integrity.error()))?;
        if parts.iter().any(|plan| plan.native_identity != first.native_identity) {
            return Err(locate_error!(DeliveryProblem::Integrity.error()));
        }
        let Some(total) = RuntimeSummary::combine(
            parts.iter().map(|plan| (plan.executions, plan.total_time_ms, plan.min_time_ms, plan.max_time_ms)),
        ) else {
            admit_limit(
                limitations,
                CollectedAnalysisLimitation::new(
                    Some(LimitedPart::Query(id.into())),
                    CollectedAnalysisLimit::CounterPrecision,
                ),
            );
            continue;
        };
        let mut plan = (**first).clone();
        let Some((executions, total_time_ms, mean_time_ms)) = total.known_runtime() else { continue };
        plan.executions = executions;
        plan.total_time_ms = total_time_ms;
        plan.mean_time_ms = mean_time_ms;
        plan.min_time_ms = total.min_ms;
        plan.max_time_ms = total.max_ms;
        plan.cpu_time_ms = optional_sum(parts.iter().map(|plan| plan.cpu_time_ms));
        plan.logical_reads = optional_sum(parts.iter().map(|plan| plan.logical_reads));
        plan.first_seen = endpoint(parts.iter().map(|plan| plan.first_seen.as_deref()), Ordering::Less)?;
        plan.last_seen = endpoint(parts.iter().map(|plan| plan.last_seen.as_deref()), Ordering::Greater)?;
        if parts.len() > 1 {
            plan.stddev_time_ms = None;
            plan.page_server_reads = None;
            admit_limit(
                limitations,
                CollectedAnalysisLimitation::new(
                    Some(LimitedPart::Query(id.into())),
                    CollectedAnalysisLimit::MetricNotProjected,
                ),
            );
        }
        if parts.iter().any(|part| part.compiled != first.compiled) {
            plan.compiled = None;
        }
        if parts.iter().any(|part| part.is_forced != first.is_forced) {
            plan.is_forced = None;
        }
        output.push(plan);
    }
    output.sort_by(|a, b| b.total_time_ms.total_cmp(&a.total_time_ms).then_with(|| a.id.cmp(&b.id)));
    Ok(output)
}
fn optional_sum(values: impl IntoIterator<Item = Option<f64>>) -> Option<f64> {
    values.into_iter().try_fold(0.0, |sum, value| super::finite_sum(Some(sum), value))
}

fn endpoint<'a>(values: impl IntoIterator<Item = Option<&'a str>>, order: Ordering) -> Result<Option<String>> {
    let mut selected = None;
    let mut complete = true;
    for value in values {
        let Some(value) = value else {
            complete = false;
            continue;
        };
        let at = super::time(value)?;
        if selected.as_ref().is_none_or(|(known, _)| at.cmp(known) == order) {
            selected = Some((at, value));
        }
    }
    Ok(selected.filter(|_| complete).map(|(_, value)| value.to_owned()))
}

pub fn admit_limit(limits: &mut Vec<CollectedAnalysisLimitation>, next: CollectedAnalysisLimitation) {
    if !limits.iter().any(|known| known.about == next.about && known.reason == next.reason) {
        limits.push(next);
    }
}

#[cfg(test)]
mod tests {
    use super::{admit_limit, endpoint, plans};
    use crate::{
        derived_diagnosis::{CollectedAnalysisLimit, CollectedAnalysisLimitation, LimitedPart},
        identity::{NativePlanIdentity, NativeQueryIdentity},
        workload::PlanVariant,
    };
    use std::cmp::Ordering;

    #[test]
    fn only_a_repeated_reason_for_the_same_query_is_folded_together() {
        use CollectedAnalysisLimit::{CounterPrecision, MetricNotProjected};

        let query = |id: &str| Some(LimitedPart::Query(id.into()));
        let expected = [
            (query("orders"), CounterPrecision),
            (query("orders"), MetricNotProjected),
            (query("invoices"), CounterPrecision),
        ];
        let mut limitations = Vec::new();
        for (about, reason) in expected.iter().cloned().chain([expected[0].clone()]) {
            admit_limit(&mut limitations, CollectedAnalysisLimitation::new(about, reason));
        }
        let kept = limitations.into_iter().map(|limit| (limit.about, limit.reason)).collect::<Vec<_>>();
        assert_eq!(kept, expected);
    }

    fn fragment() -> PlanVariant<u64> {
        PlanVariant {
            native_identity: Some(NativePlanIdentity {
                plan_id: "native-id".into(),
                query: NativeQueryIdentity { query_id: "native-query".into(), qualifiers: Default::default() },
                qualifiers: Default::default(),
            }),
            id: "plan".into(),
            executions: 2.0,
            total_time_ms: 6.0,
            mean_time_ms: 3.0,
            first_seen: Some("2025-01-03T08:30:00+02:00".into()),
            last_seen: Some("2025-01-03T08:45:00+02:00".into()),
            is_forced: Some(false),
            min_time_ms: Some(1.0),
            max_time_ms: Some(5.0),
            stddev_time_ms: Some(2.0),
            compiled: Some("local".into()),
            cpu_time_ms: Some(0.0),
            logical_reads: Some(6.0),
            page_server_reads: Some(Box::new(0)),
        }
    }

    #[test]
    fn disjoint_windows_keep_known_zeros_and_drop_only_unproven_metrics() {
        let first = fragment();
        let mut last = fragment();
        last.logical_reads = None;
        last.is_forced = Some(true);
        last.compiled = None;
        last.first_seen = Some("2025-01-03T07:00:00Z".into());
        last.last_seen = Some("2025-01-03T07:10:00Z".into());
        let mut limits = Vec::new();
        let single = plans([&first].into_iter(), &mut limits).unwrap();
        assert_eq!(single[0].page_server_reads.as_deref(), Some(&0));
        assert!(limits.is_empty());
        let combined = plans([&last, &first].into_iter(), &mut limits).unwrap();
        let plan = &combined[0];
        assert_eq!(plan.first_seen, first.first_seen);
        assert_eq!(plan.last_seen, last.last_seen);
        assert_eq!((plan.executions, plan.mean_time_ms, plan.total_time_ms), (4.0, 3.0, 12.0));
        assert_eq!(plan.cpu_time_ms, Some(0.0));
        assert_eq!(plan.logical_reads, None);
        assert_eq!((plan.is_forced, plan.stddev_time_ms), (None, None));
        assert!(plan.compiled.is_none() && plan.page_server_reads.is_none());
        assert_eq!(limits.len(), 1);
        assert_eq!(limits[0].reason, CollectedAnalysisLimit::MetricNotProjected);
    }

    #[test]
    fn an_unknown_endpoint_cannot_hide_a_malformed_timestamp() {
        assert!(endpoint([Some("2025-01-03T07:00:00.0010000001Z")], Ordering::Greater).is_err());
        let valid = Some("2025-01-03T07:00:00Z");
        assert_eq!(endpoint([None, valid], Ordering::Less).unwrap(), None);
        assert!(endpoint([None, Some("invalid")], Ordering::Greater).is_err());
    }

    #[test]
    fn a_reused_label_is_not_proof_of_native_plan_identity() {
        let first = fragment();
        let mut other = fragment();
        other.native_identity.as_mut().unwrap().plan_id = "another".into();
        assert!(plans([&first, &other].into_iter(), &mut Vec::new()).is_err());
    }
}
