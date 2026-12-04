//! A retained cache entry can show grant/use imbalance without identifying a current memory-pressure cause.
use std::sync::LazyLock;

use super::kit;
use culprit_check_kit::{CheckDecl, Decision, Verdict, Words, evidence::Requirement};

use crate::checks::pressure::*;
use crate::{
    evidence::Requirement as Evidence,
    views::statement_grants::{self, GrantCase, GrantUse},
};
use culprit_core::{StatementGrantReference, source_id};
use culprit_model::finding::{Actionability, VerificationBasis, WorkloadDependency};
use std::collections::BTreeSet;

const ID: &str = "memory-grant";
static DECLARATION: LazyLock<CheckDecl> = LazyLock::new(|| {
    kit::declaration(
        ID,
        Category::Queries,
        &[],
        &[Requirement::Source(source_id::GRANTS), Requirement::Observed(|_| false)],
    )
});

kit::native_diagnosis!(
    MemoryGrantCheck, case<'native> = RecordedImbalance<'native>, declaration = DECLARATION,
    decide = |input| recorded_imbalances(input.snapshot).into_iter().map(decision).collect(),
    verdict = verdict, word = words,
);

pub fn memory_grant_info() -> CheckInfo {
    CheckInfo {
        id: culprit_model::CheckId::parse(ID).expect("declared check ID"),
        title: t!("check.memory_grant.info.title"),
        category: Category::Queries,
        engines: vec![culprit_core::engine_ids::MSSQL],
        requires: vec![],
        description: t!("check.memory_grant.info.description"),
    }
}

check!(
    MemoryGrantCheck: memory_grant_info,
    decide = recorded_imbalances,
    render = memory_grant_finding,
    case<'s> = RecordedImbalance<'s>,
    evidence = &[Evidence::Source(source_id::GRANTS), Evidence::Incomplete(key!("evidence.statement_grants_historical"))],
);

#[cfg(test)]
pub(crate) fn memory_grant(snapshot: &Snapshot) -> Vec<Finding> {
    {
        let snapshot: &culprit_core::SnapshotDraft = snapshot;
        let roster = culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
        let owner = roster.require(&snapshot.server.engine).unwrap();
        culprit_core::Check::run_in(
            &MemoryGrantCheck,
            snapshot,
            culprit_core::EngineAccess::admitted(owner),
            culprit_core::CheckEngines::Admitted(&roster).plans(),
        )
    }
}

pub struct RecordedImbalance<'s> {
    grant: GrantCase<'s>,
    source: Option<&'s culprit_core::SourceOutcome>,
    recorded_difference_kibibytes: f64,
}

const MAX_RECORDED_IMBALANCES: usize = 5;

fn recorded_imbalances(snapshot: &Snapshot) -> Vec<RecordedImbalance<'_>> {
    let Some(pressure) = pressure(snapshot) else { return Vec::new() };
    let mut cases: Vec<_> = pressure
        .grants
        .iter()
        .filter_map(|read| statement_grants::read_cases(read, true).ok())
        .flatten()
        .filter(|case| !case.row.context.origin.is_culprit())
        .filter_map(|grant| match grant.usage {
            GrantUse::RecordedImbalance(averages) => Some(RecordedImbalance {
                recorded_difference_kibibytes: averages.granted_kibibytes - averages.used_kibibytes,
                grant,
                source: snapshot.source_outcome(source_id::GRANTS),
            }),
            _ => None,
        })
        .collect();
    // Rank individual recorded differences, never sum overlapping reads or charge them as elapsed-time impact.
    cases.sort_by(|left, right| {
        right.recorded_difference_kibibytes.total_cmp(&left.recorded_difference_kibibytes).then_with(|| {
            (&left.grant.entry_key, &left.grant.snapshot_key).cmp(&(&right.grant.entry_key, &right.grant.snapshot_key))
        })
    });
    let mut entries = BTreeSet::new();
    cases.retain(|case| entries.insert(case.grant.entry_key.clone()));
    cases.truncate(MAX_RECORDED_IMBALANCES);
    cases
}

fn verdict(_: &RecordedImbalance<'_>) -> Verdict {
    Verdict {
        actionability: Actionability::Information,
        ..kit::verdict(Category::Queries, Severity::Low, Confidence::High)
    }
}

fn metrics(case: &RecordedImbalance<'_>) -> Vec<culprit_check_kit::MetricEvidence> {
    let GrantUse::RecordedImbalance(averages) = case.grant.usage else { unreachable!("qualified grant imbalance") };
    let mut metrics = vec![
        kit::metric(key!("check.memory_grant.metric.reserved"), averages.granted_kibibytes * 1024.0, Unit::Bytes),
        kit::metric(key!("check.memory_grant.metric.used"), averages.used_kibibytes * 1024.0, Unit::Bytes),
    ];
    let row = case.grant.row;
    if let Some(executions) = &row.executions {
        metrics.push(kit::text_metric(key!("check.memory_grant.metric.runs"), executions));
    }
    for (key, value) in [
        (key!("view.statement_grants.metric.total_grant"), &row.total_grant_kibibytes),
        (key!("view.statement_grants.metric.total_used"), &row.total_used_kibibytes),
        (key!("view.statement_grants.metric.last_grant"), &row.last_grant_kibibytes),
        (key!("view.statement_grants.metric.last_used"), &row.last_used_kibibytes),
        (key!("view.statement_grants.metric.min_grant"), &row.min_grant_kibibytes),
        (key!("view.statement_grants.metric.min_used"), &row.min_used_kibibytes),
        (key!("view.statement_grants.metric.max_grant"), &row.max_grant_kibibytes),
        (key!("view.statement_grants.metric.max_used"), &row.max_used_kibibytes),
    ] {
        if let Some(value) = value {
            metrics.push(kit::text_metric(key, value));
        }
    }
    metrics
}

fn decision(case: RecordedImbalance<'_>) -> Decision<RecordedImbalance<'_>> {
    let key = case.grant.entry_key.clone();
    let mut decided = kit::decision(case, &key, SubjectKind::Query, &key);
    decided.evidence.metrics = metrics(&decided.case);
    decided.evidence.verification_basis = VerificationBasis::CounterChange;
    decided.facts.focuses_plan_view = true;
    decided.facts.workload_dependency = Some(WorkloadDependency::Independent);
    decided.tense = culprit_check_kit::Tense::Historical;
    decided
}

fn words(case: &RecordedImbalance<'_>) -> Words {
    let grant = &case.grant;
    let caveats = statement_grants::limitations(
        std::slice::from_ref(grant.snapshot),
        case.source.map(std::slice::from_ref).unwrap_or(&[]),
    );
    let entry = statement_grants::render(GrantCase {
        snapshot: grant.snapshot,
        row: grant.row,
        snapshot_key: grant.snapshot_key.clone(),
        observation_key: grant.observation_key.clone(),
        entry_key: grant.entry_key.clone(),
        usage: grant.usage,
    });
    let (metric_labels, metric_texts) = entry.metrics.into_iter().map(|metric| (metric.label, metric.text)).unzip();
    Words {
        title: entry.title.render(),
        summary: entry.explanation.render(),
        fix: Some(Fix { summary: entry.investigation.render(), sql: None, cost: None }),
        verify: vec![entry.verify.render()],
        caveats: caveats.iter().map(culprit_core::i18n::Message::render).collect(),
        impact_label_key: key!("check.memory_grant.impact.recorded").into(),
        impact_label: t!("check.memory_grant.impact.recorded"),
        metric_labels,
        metric_texts,
        ..Default::default()
    }
}

fn memory_grant_finding(_: &Snapshot, case: RecordedImbalance<'_>) -> Finding {
    let reference = StatementGrantReference {
        snapshot_key: case.grant.snapshot_key.clone(),
        observation_key: case.grant.observation_key.clone(),
        capture: case.grant.snapshot.capture.clone(),
        identity: case.grant.row.context.identity.clone(),
    };
    let words = words(&case);
    let verdict = verdict(&case);
    let mut finding = kit::legacy(&DECLARATION, decision(case), verdict, words);
    finding.facts.statement_grant = Some(reference);
    finding
}

#[cfg(test)]
mod scope_tests;
