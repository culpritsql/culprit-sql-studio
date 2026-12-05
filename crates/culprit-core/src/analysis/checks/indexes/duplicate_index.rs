//! The `duplicate-index` check: Indexes with the same keys as another index, or whose keys are a leading part of a wider one.

use super::*;
use crate::analysis::checks::indexes::diagnosis::{
    IndexCase, IndexDecision, IndexMetric, index_diagnosis, legacy_finding, set_label,
};
use crate::analysis::evidence::Requirement as Evidence;
use culprit_check_kit::{Applicability, CheckDecl, Decision, ScoreBasis, Words};
use culprit_model::t;

pub fn duplicate_index_info(engines: crate::CheckEngines<'_>) -> CheckInfo {
    let crate::CheckEngines::Admitted(roster) = engines;
    declaration().info(
        roster.engines(),
        t!("check.duplicate_index.info.title"),
        t!("check.duplicate_index.info.description"),
    )
}

check!(
    DuplicateIndexCheck: duplicate_index_info, select = roster,
    decide = duplicate_indexes, policy = admitted,
    render = duplicate_index_finding,
    case<'s> = DuplicateIndex<'s>,
    evidence = &[Evidence::IndexCatalog],
);

/// The duplicate-index findings of `snapshot`: its cases, each worded.
#[cfg(test)]
pub(crate) fn duplicate_index(snapshot: &Snapshot) -> Vec<Finding> {
    {
        let snapshot: &crate::SnapshotDraft = snapshot;
        let roster = culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
        let owner = roster.require(&snapshot.server.engine).unwrap();
        crate::Check::run_in(
            &DuplicateIndexCheck,
            snapshot,
            crate::EngineAccess::admitted(owner),
            crate::CheckEngines::Admitted(&roster).plans(),
        )
    }
}

/// An index another one makes redundant ([`redundant_indexes`]), and what its finding concludes.
pub struct DuplicateIndex<'s> {
    drop_sql: String,
    /// The index to drop.
    index: &'s IndexStat,
    /// The index that serves its queries, and stays.
    keeper: &'s IndexStat,
    /// The same keys as the keeper's, rather than a leading part of them.
    exact: bool,
    size: f64,
    /// Its reads, once the usage counters have counted a week, with the days they counted.
    reads: Option<(f64, Option<f64>)>,
    severity: Severity,
    score: f64,
    confidence: Confidence,
}

fn duplicate_indexes(snapshot: &Snapshot, engine: crate::EngineAccess) -> Vec<DuplicateIndex<'_>> {
    redundant_indexes_in(snapshot, engine)
        .into_iter()
        .map(|(index, keeper)| {
            let exact = same_keys(index, keeper);
            let size = index.size_bytes.unwrap_or(0.0);
            let severity = if size >= 512.0 * 1024.0 * 1024.0 { Severity::Medium } else { Severity::Low };
            DuplicateIndex {
                drop_sql: drop_index_for_snapshot_in(
                    snapshot,
                    &index.schema,
                    &index.table,
                    &index.name,
                    engine.profile(),
                ),
                index,
                keeper,
                exact,
                size,
                // Usage counters a few seconds old say nothing about reads ("0" after a restart): the count is shown
                // once they have counted for a week, with how long.
                reads: index
                    .reads
                    .filter(|_| watched_long_enough_in(snapshot, engine.profile()))
                    .map(|r| (r, watched_days_in(snapshot, engine.profile()))),
                severity,
                score: base_score(severity) + (size / (1024.0 * 1024.0 * 1024.0)).min(8.0),
                confidence: if exact { Confidence::High } else { Confidence::Medium },
            }
        })
        .collect()
}

fn declaration() -> CheckDecl {
    let mut declaration =
        CheckDecl::new(culprit_model::CheckId::parse("duplicate-index").expect("literal check id"), Category::Indexes);
    declaration.applicability = Applicability::Where(|engine| engine.spec().check_support().btree_duplicate_or_fk);
    declaration.index_advice = Some(crate::IndexAdviceRole::Cleanup);
    declaration.capabilities = &[Capability::TableStats];
    declaration.requires = &[culprit_check_kit::evidence::Requirement::Observed(
        crate::analysis::checks::indexes::diagnosis::has_index_catalog,
    )];
    declaration
}

index_diagnosis!(
    DuplicateIndexDiagnosis,
    DuplicateIndex,
    declaration,
    duplicate_indexes,
    duplicate_index_finding_decision,
    word_duplicate,
    admitted
);

pub(crate) fn duplicate_index_finding_id(index: &IndexStat) -> Option<crate::FindingId> {
    crate::FindingId::new(&declaration().id, &super::diagnosis::index_subject_key(index)).ok()
}

fn duplicate_index_finding(snapshot: &Snapshot, case: DuplicateIndex<'_>) -> Finding {
    legacy_finding(&declaration(), duplicate_index_finding_decision(snapshot, case), word_duplicate)
}

fn duplicate_index_finding_decision<'s>(
    _snapshot: &'s Snapshot,
    d: DuplicateIndex<'s>,
) -> Decision<IndexCase<DuplicateIndex<'s>>> {
    let (a, b) = (d.index, d.keeper);
    let table_name = format!("{}.{}", a.schema, a.table);
    let index_name = super::diagnosis::index_subject_key(a);
    let mut decision = IndexDecision::new(&index_name, subject(SubjectKind::Index, &index_name));
    decision.severity = d.severity;
    decision.confidence = d.confidence;
    decision.evidence.impact.score = ScoreBasis::Explicit(d.score);
    decision.metrics.push(IndexMetric::said(crate::key!("common.metric.size"), d.size, Unit::Bytes));
    if let Some((reads, days)) = d.reads {
        decision.metrics.push(IndexMetric::unkeyed(
            crate::message!("common.metric.reads_of", index = &a.name),
            reads,
            Unit::Count,
        ));
        if let Some(days) = days {
            decision.metrics.push(IndexMetric::said(crate::key!("common.metric.counting_for"), days, Unit::Days));
        }
    }
    decision.facts.table = Some(table_name.clone());
    decision.facts.catalog_refs = vec![
        crate::CatalogObjectRef::Index { schema: a.schema.clone(), table: a.table.clone(), index: a.name.clone() },
        crate::CatalogObjectRef::Index { schema: b.schema.clone(), table: b.table.clone(), index: b.name.clone() },
        crate::CatalogObjectRef::Table { schema: a.schema.clone(), table: a.table.clone() },
    ];
    decision.facts.advice.disappears_after_rescan = true;
    decision.facts.fix_kind = Some(crate::FixActionKind::DropIndex);
    decision.finish(d)
}

fn word_duplicate(d: &DuplicateIndex<'_>) -> Words {
    let (a, b) = (d.index, d.keeper);
    let table_name = format!("{}.{}", a.schema, a.table);
    let mut words = Words {
        title: if d.exact {
            t!("check.duplicate_index.title.same_keys", index = &a.name, keeper = &b.name, table = &a.table)
        } else {
            t!("check.duplicate_index.title.covered", index = &a.name, keeper = &b.name, table = &a.table)
        },
        ..Words::default()
    };
    words.summary = [
        t!(
            "check.duplicate_index.summary.keys",
            index = &a.name,
            keys = a.columns.join(", "),
            keeper = &b.name,
            keeper_keys = b.columns.join(", ")
        ),
        if d.exact {
            t!("check.duplicate_index.summary.same_keys")
        } else {
            t!("check.duplicate_index.summary.covered", index = &a.name, keeper = &b.name)
        },
        t!("check.duplicate_index.summary.upkeep", table = &table_name),
    ]
    .join(" ");
    set_label(&mut words, t!("check.duplicate_index.impact", size = format::bytes(d.size)));
    words.fix = Some(Fix {
        summary: t!("check.duplicate_index.fix", index = &a.name, keeper = &b.name),
        sql: Some(d.drop_sql.clone()),
        cost: Some(t!("check.duplicate_index.fix_cost", size = format::bytes(d.size))),
    });
    words.verify = vec![
        t!("check.duplicate_index.verify.gone", index = &a.name, keeper = &b.name),
        t!("check.duplicate_index.verify.timing", table = &table_name),
    ];
    if !d.exact {
        words.caveats.push(t!("check.duplicate_index.caveat.narrower", index = &a.name));
    }
    words
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn docdb_hash_groups_are_not_equivalent_to_ranges_or_longer_hash_groups() {
        let mut snapshot: Snapshot =
            serde_json::from_str(include_str!("../../../../../../fixtures/postgres-demo.json")).unwrap();
        snapshot.server.engine = crate::engine_ids::YUGABYTE;
        let mut a = snapshot.indexes[0].clone();
        a.kind = "lsm".into();
        a.columns = vec!["tenant_id".into()];
        a.docdb = Some(crate::signals::DocdbIndex { hash_columns: vec!["tenant_id".into()], tablets: Some(3) });
        a.is_primary_key = false;
        a.is_unique = false;
        a.is_clustered = false;
        a.is_disabled = false;
        let mut b = a.clone();
        b.name = format!("{}_second", a.name);
        b.docdb.as_mut().unwrap().hash_columns.clear();
        snapshot.indexes = vec![a, b];
        assert!(
            {
                let snapshot: &crate::SnapshotDraft = &snapshot;
                let roster =
                    culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
                let owner = roster.require(&snapshot.server.engine).unwrap();
                crate::analysis::checks::indexes::redundant_indexes_in(snapshot, crate::EngineAccess::admitted(owner))
            }
            .is_empty(),
            "HASH and ASC serve different access paths"
        );
        snapshot.indexes[1].columns.push("id".into());
        snapshot.indexes[1].docdb.as_mut().unwrap().hash_columns = vec!["tenant_id".into(), "id".into()];
        assert!(
            {
                let snapshot: &crate::SnapshotDraft = &snapshot;
                let roster =
                    culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
                let owner = roster.require(&snapshot.server.engine).unwrap();
                crate::analysis::checks::indexes::redundant_indexes_in(snapshot, crate::EngineAccess::admitted(owner))
            }
            .is_empty(),
            "the entire composite hash needs equality"
        );
        assert!(!snapshot.indexes[1].can_seek(&["tenant_id".into()]));
        assert!(snapshot.indexes[1].can_seek(&["tenant_id".into(), "id".into()]));
        snapshot.indexes[1].docdb.as_mut().unwrap().hash_columns.pop();
        assert_eq!(
            {
                let snapshot: &crate::SnapshotDraft = &snapshot;
                let roster =
                    culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
                let owner = roster.require(&snapshot.server.engine).unwrap();
                crate::analysis::checks::indexes::redundant_indexes_in(snapshot, crate::EngineAccess::admitted(owner))
            }
            .len(),
            1,
            "the same hash plus ordered suffix can cover a prefix"
        );
        snapshot.indexes[1].docdb = None;
        assert!(
            {
                let snapshot: &crate::SnapshotDraft = &snapshot;
                let roster =
                    culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
                let owner = roster.require(&snapshot.server.engine).unwrap();
                crate::analysis::checks::indexes::redundant_indexes_in(snapshot, crate::EngineAccess::admitted(owner))
            }
            .is_empty(),
            "missing native metadata cannot prove equivalence"
        );
    }

    #[test]
    fn removing_a_duplicate_checks_the_retained_index_and_query_performance() {
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../fixtures/mssql-demo.json");
        let snapshot: Snapshot = serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap();
        let findings = duplicate_index(&snapshot);
        let covered = findings.iter().find(|f| f.id == "duplicate-index:shop.orders.ix_orders_status").unwrap();
        assert!(covered.verify[0].contains("ix_orders_status_created should still exist"), "{:?}", covered.verify);
        assert!(covered.verify[1].contains("time per run should stay the same or drop"), "{:?}", covered.verify);
        assert!(covered.verify[1].contains("If a query gets slower, check its plan"), "{:?}", covered.verify);
        assert!(findings.iter().all(|f| !f.verify.is_empty()));
    }
}
