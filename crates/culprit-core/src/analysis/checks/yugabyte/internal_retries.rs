//! A cumulative per-statement retry count confirms repeated work, without dating a burst.
use crate::analysis::checks::pressure::kit::{self, ScanEvidence};
use crate::analysis::checks::queries::*;
use crate::analysis::evidence::{QueryMeasure, Requirement as Evidence};
use crate::statement_work_report::StatementRetryCounts;
use culprit_check_kit::{
    Applicability, CheckDecl, Decision, Diagnosis, Evidence as CheckEvidence, Scan, Tense, Verdict, Wording, Words,
    evidence::{RateBasis, Requirement, query_stopped},
};
use culprit_model::{
    CheckId, Counter, EngineRefusal, NativeQueryIdentity, Result, SharedResourceIdentity, i18n::Message,
    workload::Workload,
};
use culprit_yugabyte_knowledge::retries::{
    RetryCounts, exact_calls, frequent, retry_recommendation, retry_summary, retry_title, retry_verdict,
};
use std::sync::LazyLock;

const ID: &str = "internal-retries";
static DECLARATION: LazyLock<CheckDecl> = LazyLock::new(|| {
    let mut declaration = CheckDecl::new(CheckId::parse(ID).expect("a valid check id"), Category::Queries);
    declaration.applicability = Applicability::Engines(&[crate::engine_ids::YUGABYTE]);
    // The upper evidence assessment verifies per-query native coverage. Absence of the local payload is not a clean result.
    declaration.requires = &[Requirement::Observed(|_| false)];
    declaration
});

pub fn internal_retries_info() -> CheckInfo {
    CheckInfo {
        id: culprit_model::CheckId::parse(ID).expect("declared check ID"),
        title: t!("check.internal_retries.info.title"),
        category: Category::Queries,
        engines: vec![crate::engine_ids::YUGABYTE],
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
                || crate::native_spec(scan.engine()).statement_counter_member(&row.identity).as_ref()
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
    query_id: &'a str,
    query_handle: Handle,
    calls: u64,
    retries: Counter,
    conflicts: Option<Counter>,
    read_restarts: Option<Counter>,
    node: String,
    stopped: bool,
    totals: Option<Message>,
}

fn qualify<'a, P, C, V, W, T>(
    query: &'a culprit_model::workload::QueryStat<P, C, V, W, T>,
    counts: &RetryCounts,
    member: &SharedResourceIdentity,
    workload: &Workload<P, C, V, W, T>,
    stopped: bool,
) -> Option<RetriedStatement<'a>> {
    let retries = counts.checked_total()?;
    let calls = exact_calls(query.executions)?;
    frequent(calls, retries).then(|| RetriedStatement {
        query_id: &query.id,
        query_handle: query_handle_of(query),
        calls,
        retries,
        conflicts: counts.conflicts,
        read_restarts: counts.read_restarts,
        node: member.native.id.clone(),
        stopped,
        totals: workload.scans_of(query).filter(|span| !span.is_recent(query)).map(|_| workload.window_message()),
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

pub(crate) fn retry_reading(engine: crate::Engine, query_position: usize, query: &QueryStat) -> Option<RetryReading> {
    let (member, counts) = crate::native_spec(engine).query_retries(query)?;
    Some(RetryReading {
        query_position,
        identity: query.native_identity.clone()?,
        member,
        counts: legacy_counts(counts),
    })
}

fn frequent_retries(snapshot: &Snapshot, access: crate::EngineAccess) -> Vec<RetriedStatement<'_>> {
    let Some(workload) = snapshot.workload.as_ref() else { return Vec::new() };
    let native = crate::native_spec(access.resolved().expect("check access is admitted"));
    app_queries_in(snapshot, access)
        .filter_map(|query| {
            let (member, counts) = native.query_retries(query)?;
            qualify(query, &legacy_counts(counts), &member, workload, crate::analysis::all_stopped(snapshot, &[query]))
        })
        .collect()
}

fn decision(case: RetriedStatement<'_>) -> Decision<RetriedStatement<'_>> {
    Decision {
        subject_key: case.query_id.to_owned(),
        subject: subject(SubjectKind::Query, case.query_id),
        evidence: CheckEvidence {
            queries: vec![QueryRef { id: case.query_id.to_owned(), plan_node: None, note: None }],
            ..Default::default()
        },
        facts: Default::default(),
        rate_basis: RateBasis::ObservedTotal,
        tense: if case.stopped { Tense::Historical } else { Tense::Current },
        case,
    }
}

fn verdict(case: &RetriedStatement<'_>) -> Verdict {
    let (severity, confidence, actionability) = retry_verdict(case.stopped);
    Verdict { severity, confidence, actionability, category: Category::Queries }
}

fn words(case: &RetriedStatement<'_>) -> Words {
    let (fix, verify) = retry_recommendation();
    Words {
        title: retry_title(&capitalize(&case.query_handle.words())),
        summary: retry_summary(case.calls, case.retries, case.conflicts, case.read_restarts, &case.node),
        caveats: case
            .totals
            .as_ref()
            .map(|basis| t!("check.temporary_work.totals_basis", basis = basis.render()))
            .into_iter()
            .collect(),
        fix: Some(Fix { summary: fix, sql: None, cost: None }),
        verify: vec![verify],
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
    use crate::{signals::DocdbStatementMetrics, telemetry::NativeQueryIdentity};

    #[test]
    fn frequent_recorded_retries_require_an_exact_local_query_and_sufficient_attempts_and_calls() {
        let mut query = crate::analysis::support::tests::sample();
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
            query.costs = Some(crate::QueryCosts {
                docdb: Some(DocdbStatementMetrics { retries: total, ..Default::default() }),
                ..Default::default()
            });
            let mut snapshot = crate::analysis::waits::snapshot_with(crate::engine_ids::YUGABYTE);
            snapshot.workload.as_mut().unwrap().queries = vec![query.clone()];
            assert_eq!(
                !frequent_retries(&snapshot, crate::analysis::signals::test_access(&snapshot)).is_empty(),
                expected,
                "{calls} / {total:?}"
            );
            snapshot.workload.as_mut().unwrap().queries[0].native_identity = None;
            assert!(frequent_retries(&snapshot, crate::analysis::signals::test_access(&snapshot)).is_empty());
            snapshot.workload.as_mut().unwrap().queries = vec![query.clone()];
            snapshot.server.engine = crate::engine_ids::POSTGRES;
            assert!(frequent_retries(&snapshot, crate::analysis::signals::test_access(&snapshot)).is_empty());
        }
    }
}
