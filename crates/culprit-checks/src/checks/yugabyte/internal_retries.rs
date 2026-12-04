//! A cumulative per-statement retry count confirms repeated work, without dating a burst.
use crate::checks::pressure::kit::{self, ScanEvidence};
use crate::checks::queries::*;
use crate::evidence::{QueryMeasure, Requirement as Evidence};
use culprit_check_kit::{
    Applicability, CheckDecl, Decision, Diagnosis, Evidence as CheckEvidence, Scan, Tense, Verdict, Wording, Words,
    evidence::{RateBasis, Requirement, query_stopped},
};
use culprit_core::statement_work_report::StatementRetryCounts;
use culprit_model::{
    CheckId, Counter, EngineRefusal, NativeQueryIdentity, Result, SharedResourceIdentity, finding::Actionability,
    workload::Workload,
};
use std::sync::LazyLock;

const ID: &str = "internal-retries";
static DECLARATION: LazyLock<CheckDecl> = LazyLock::new(|| {
    let mut declaration = CheckDecl::new(CheckId::parse(ID).expect("a valid check id"), Category::Queries);
    declaration.applicability = Applicability::Engines(&[culprit_core::engine_ids::YUGABYTE]);
    // The upper evidence assessment verifies per-query native coverage. Absence of the local payload is not a clean result.
    declaration.requires = &[Requirement::Observed(|_| false)];
    declaration
});

const MIN_CALLS: u64 = 10;
const MIN_RETRIES: u64 = 10;
const CALLS_PER_RETRY: u64 = 2;

pub fn internal_retries_info() -> CheckInfo {
    CheckInfo {
        id: culprit_model::CheckId::parse(ID).expect("declared check ID"),
        title: t!("check.internal_retries.info.title"),
        category: Category::Queries,
        engines: vec![culprit_core::engine_ids::YUGABYTE],
        requires: vec![],
        description: t!("check.internal_retries.info.description"),
    }
}
check!(InternalRetriesCheck: internal_retries_info, decide = frequent_retries, policy = admitted, render = render, case<'s> = RetriedStatement<'s>, evidence = &[Evidence::Query(QueryMeasure::InternalRetries)]);

/// The exact native retry counts for one original query position and member.
pub(crate) struct RetryReading {
    pub query_position: usize,
    pub identity: NativeQueryIdentity,
    pub member: SharedResourceIdentity,
    pub counts: RetryCounts,
}

pub(crate) struct RetryCounts {
    pub total: Option<Counter>,
    pub conflicts: Option<Counter>,
    pub read_restarts: Option<Counter>,
}

fn checked_total(
    total: Option<Counter>,
    conflicts: Option<Counter>,
    read_restarts: Option<Counter>,
) -> Option<Counter> {
    let total = total?;
    let known = conflicts.map_or(0, Counter::get).checked_add(read_restarts.map_or(0, Counter::get))?;
    (known <= total.get()).then_some(total)
}

pub(crate) struct InternalRetriesDiagnosis<'s> {
    pub evidence: &'s ScanEvidence<Vec<RetryReading>>,
}

impl Diagnosis for InternalRetriesDiagnosis<'_> {
    type Case<'s> = RetriedStatement<'s>;

    fn declaration(&self) -> &CheckDecl {
        &DECLARATION
    }

    fn decide<'s>(&self, scan: &Scan<'s>) -> Result<Vec<Decision<Self::Case<'s>>>> {
        let rows = self.evidence.open(scan)?;
        let fields = scan.base().fields();
        let Some(workload) = fields.workload.as_ref() else {
            return if rows.is_empty() { Ok(Vec::new()) } else { Err(EngineRefusal::InvalidSource.into()) };
        };
        let owner = scan.engine().id();
        let complete = kit::complete_workload(workload, &fields.sources);
        let mut previous = None;
        let mut decisions = Vec::new();
        for row in rows {
            let query = workload.queries.get(row.query_position).ok_or(EngineRefusal::InvalidSource)?;
            if previous.is_some_and(|position| position >= row.query_position)
                || row.member.engine != owner
                || !row.member.is_valid()
                || !row.identity.is_valid()
                || query.native_identity.as_ref() != Some(&row.identity)
                || query.id != row.identity.query_id
                || culprit_core::native_spec(scan.engine()).statement_counter_member(&row.identity).as_ref()
                    != Some(&row.member)
            {
                return Err(EngineRefusal::InvalidSource.into());
            }
            previous = Some(row.query_position);
            if let Some(case) =
                qualify(query, &row.counts, &row.member, workload, query_stopped(workload, query, complete).is_some())
            {
                decisions.push(decision(case));
            }
        }
        Ok(decisions)
    }

    fn verdict(&self, case: &Self::Case<'_>) -> Verdict {
        verdict(case)
    }

    fn word(&self, _: &Wording<'_>, case: &Self::Case<'_>) -> Words {
        words(case)
    }
}

culprit_check_kit::diagnose!(InternalRetriesDiagnosis<'_>);

pub struct RetriedStatement<'a> {
    query: &'a QueryStat,
    calls: u64,
    retries: Counter,
    conflicts: Option<Counter>,
    read_restarts: Option<Counter>,
    node: String,
    stopped: bool,
    totals: Option<&'a Workload>,
}

fn frequent(calls: u64, retries: Counter) -> bool {
    calls >= MIN_CALLS && retries.get() >= MIN_RETRIES && retries.get() >= calls.div_ceil(CALLS_PER_RETRY)
}

fn qualify<'a>(
    query: &'a QueryStat,
    counts: &RetryCounts,
    member: &SharedResourceIdentity,
    workload: &'a Workload,
    stopped: bool,
) -> Option<RetriedStatement<'a>> {
    let retries = checked_total(counts.total, counts.conflicts, counts.read_restarts)?;
    if query.executions.fract() != 0.0 || !(MIN_CALLS as f64..(1u64 << 53) as f64).contains(&query.executions) {
        return None;
    }
    let calls = query.executions as u64;
    frequent(calls, retries).then(|| RetriedStatement {
        query,
        calls,
        retries,
        conflicts: counts.conflicts,
        read_restarts: counts.read_restarts,
        node: member.native.id.clone(),
        stopped,
        totals: workload.scans_of(query).filter(|span| !span.is_recent(query)).map(|_| workload),
    })
}

fn legacy_counts(counts: StatementRetryCounts) -> RetryCounts {
    let count = |value: Option<String>| value.as_deref().and_then(|value| Counter::parse(value).ok());
    RetryCounts {
        total: count(counts.total),
        conflicts: count(counts.conflicts),
        read_restarts: count(counts.read_restarts),
    }
}

pub(crate) fn retry_reading(
    engine: culprit_core::Engine,
    query_position: usize,
    query: &QueryStat,
) -> Option<RetryReading> {
    let (member, counts) = culprit_core::native_spec(engine).query_retries(query)?;
    Some(RetryReading {
        query_position,
        identity: query.native_identity.clone()?,
        member,
        counts: legacy_counts(counts),
    })
}

fn frequent_retries(snapshot: &Snapshot, access: culprit_core::EngineAccess) -> Vec<RetriedStatement<'_>> {
    let Some(workload) = snapshot.workload.as_ref() else { return Vec::new() };
    let native = culprit_core::native_spec(access.resolved().expect("check access is admitted"));
    app_queries_in(snapshot, access)
        .filter_map(|query| {
            let (member, counts) = native.query_retries(query)?;
            qualify(query, &legacy_counts(counts), &member, workload, crate::all_stopped(snapshot, &[query]))
        })
        .collect()
}

fn decision(case: RetriedStatement<'_>) -> Decision<RetriedStatement<'_>> {
    Decision {
        subject_key: case.query.id.clone(),
        subject: subject(SubjectKind::Query, &case.query.id),
        evidence: CheckEvidence { queries: query_refs(&[case.query]), ..Default::default() },
        facts: Default::default(),
        rate_basis: RateBasis::ObservedTotal,
        tense: if case.stopped { Tense::Historical } else { Tense::Current },
        case,
    }
}

fn verdict(case: &RetriedStatement<'_>) -> Verdict {
    Verdict {
        severity: Severity::Low,
        confidence: Confidence::High,
        actionability: if case.stopped { Actionability::History } else { Actionability::Information },
        category: Category::Queries,
    }
}

fn words(case: &RetriedStatement<'_>) -> Words {
    let mut summary = vec![t!(
        "check.internal_retries.summary",
        retries = format::digits(case.retries.get().to_string()),
        calls = format::digits(case.calls.to_string()),
        node = &case.node
    )];
    if let Some(count) = case.conflicts {
        summary.push(t!("check.internal_retries.reasons.conflict", count = format::digits(count.get().to_string())));
    }
    if let Some(count) = case.read_restarts {
        summary.push(t!("check.internal_retries.reasons.restart", count = format::digits(count.get().to_string())));
    }
    Words {
        title: t!("check.internal_retries.title", query = capitalize(&query_handle(case.query))),
        summary: summary.join(" "),
        caveats: case
            .totals
            .map(|workload| t!("check.temporary_work.totals_basis", basis = workload.window_phrase()))
            .into_iter()
            .collect(),
        fix: Some(Fix { summary: t!("check.internal_retries.fix"), sql: None, cost: None }),
        verify: vec![t!("check.internal_retries.verify")],
        ..Default::default()
    }
}

fn render(_: &Snapshot, case: RetriedStatement<'_>) -> Finding {
    let verdict = verdict(&case);
    let words = words(&case);
    kit::legacy(&DECLARATION, decision(case), verdict, words)
}

#[cfg(test)]
mod tests {
    use super::*;
    use culprit_core::{signals::DocdbStatementMetrics, telemetry::NativeQueryIdentity};

    #[test]
    fn frequent_recorded_retries_require_an_exact_local_query_and_sufficient_attempts_and_calls() {
        let mut query = crate::support::tests::sample();
        query.id = "-42".into();
        query.text = "UPDATE orders SET amount = amount + 1 WHERE id = 1".into();
        query.native_identity = Some(NativeQueryIdentity {
            query_id: query.id.clone(),
            qualifiers: [("database_oid", "16384"), ("node", "0123456789abcdef0123456789abcdef"), ("userid", "10")]
                .map(|(k, v)| (k.into(), v.into()))
                .into(),
        });
        for (calls, total, expected) in [
            (240., Some(culprit_model::Counter::new(1352)), true),
            (240., Some(culprit_model::Counter::new(0)), false),
            (21., Some(culprit_model::Counter::new(10)), false),
            (20., Some(culprit_model::Counter::new(10)), true),
            (9., Some(culprit_model::Counter::new(30)), false),
            (20., None, false),
        ] {
            query.executions = calls;
            query.costs = Some(culprit_core::QueryCosts {
                docdb: Some(DocdbStatementMetrics { retries: total, ..Default::default() }),
                ..Default::default()
            });
            let mut snapshot = crate::waits::snapshot_with(culprit_core::engine_ids::YUGABYTE);
            snapshot.workload.as_mut().unwrap().queries = vec![query.clone()];
            assert_eq!(
                !frequent_retries(&snapshot, crate::signals::test_access(&snapshot)).is_empty(),
                expected,
                "{calls} / {total:?}"
            );
            snapshot.workload.as_mut().unwrap().queries[0].native_identity = None;
            assert!(frequent_retries(&snapshot, crate::signals::test_access(&snapshot)).is_empty());
            snapshot.workload.as_mut().unwrap().queries = vec![query.clone()];
            snapshot.server.engine = culprit_core::engine_ids::POSTGRES;
            assert!(frequent_retries(&snapshot, crate::signals::test_access(&snapshot)).is_empty());
        }
    }
}

#[cfg(test)]
mod exact_retry_counts {
    use super::*;

    #[test]
    fn reasons_are_exact_and_missing_totals_do_not_become_zero() {
        let measured_total = Counter::new(9_007_199_254_740_993);
        let measured_reason = Counter::new(9_007_199_254_740_992);
        assert_eq!(
            checked_total(Some(measured_total), Some(measured_reason), Some(Counter::new(1))),
            Some(measured_total)
        );
        assert_eq!(checked_total(Some(measured_reason), Some(measured_total), None), None);
        assert_eq!(
            checked_total(Some(Counter::new(u64::MAX)), Some(Counter::new(u64::MAX)), Some(Counter::new(1))),
            None
        );
        assert_eq!(checked_total(None, Some(Counter::new(0)), None), None);
        assert_eq!(checked_total(Some(Counter::new(0)), None, None), Some(Counter::new(0)));
        assert!(frequent(20, measured_total));
        assert!(!frequent(20, Counter::new(0)));
    }
}
