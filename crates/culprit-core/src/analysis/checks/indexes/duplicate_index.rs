#[cfg(test)]
use super::Snapshot;
use super::{Capability, Category, CheckInfo, Finding, IndexStat};
use crate::analysis::checks::indexes::diagnosis::{catalog_check, index_subject_key};
use crate::analysis::evidence::Requirement as Evidence;
use culprit_checks::indexes::CatalogRule;
use culprit_model::t;

const ID: &str = "duplicate-index";

pub(crate) fn duplicate_index_declaration() -> culprit_check_kit::CheckDecl {
    CatalogRule::Duplicate.declaration(culprit_model::CheckId::parse(ID).expect("declared check ID"))
}

pub fn duplicate_index_info(engines: crate::CheckEngines<'_>) -> CheckInfo {
    let crate::CheckEngines::Admitted(roster) = engines;
    let declaration = duplicate_index_declaration();
    CheckInfo {
        id: culprit_model::CheckId::parse(ID).expect("declared check ID"),
        title: t!("check.duplicate_index.info.title"),
        category: Category::Indexes,
        engines: roster.engines().filter(|owner| declaration.applies(*owner)).map(|owner| owner.id()).collect(),
        requires: vec![Capability::TableStats],
        description: t!("check.duplicate_index.info.description"),
    }
}

check!(
    DuplicateIndexCheck: duplicate_index_info,
    kit = run,
    evidence = &[Evidence::IndexCatalog],
);

fn run(
    source: crate::ResolvedSnapshot<'_>,
    scan: &culprit_check_kit::Scan<'_>,
) -> culprit_model::error::Result<Vec<Finding>> {
    catalog_check(source, scan, CatalogRule::Duplicate, duplicate_index_declaration())
}

pub(crate) fn duplicate_index_finding_id(index: &IndexStat) -> Option<culprit_model::FindingId> {
    culprit_model::FindingId::new(&duplicate_index_declaration().id, &index_subject_key(index)).ok()
}

/// The duplicate-index findings of `snapshot`: its cases, each worded.
#[cfg(test)]
pub(crate) fn duplicate_index(snapshot: &Snapshot) -> Vec<Finding> {
    {
        let snapshot: &crate::SnapshotDraft = snapshot;
        let roster = culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
        let owner = roster.require(&snapshot.server.engine).unwrap();
        crate::analysis::checks::indexes::diagnosis::run_registered(
            "duplicate-index",
            snapshot,
            culprit_model::engine_access::EngineAccess::admitted(owner),
            crate::CheckEngines::Admitted(&roster).plans(),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::{Snapshot, duplicate_index};

    #[test]
    fn docdb_hash_groups_are_not_equivalent_to_ranges_or_longer_hash_groups() {
        let mut snapshot: Snapshot =
            serde_json::from_str(include_str!("../../../../../../fixtures/postgres-demo.json")).unwrap();
        snapshot.server.engine = culprit_portable_roster::engine_ids::YUGABYTE;
        let mut a = snapshot.indexes[0].clone();
        a.kind = "lsm".into();
        a.columns = vec!["tenant_id".into()];
        a.docdb = Some(culprit_yugabyte_knowledge::catalog_scan::DocdbIndex {
            hash_columns: vec!["tenant_id".into()],
            tablets: Some(3),
        });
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
                crate::analysis::checks::indexes::redundant_indexes_in(
                    snapshot,
                    culprit_model::engine_access::EngineAccess::admitted(owner),
                )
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
                crate::analysis::checks::indexes::redundant_indexes_in(
                    snapshot,
                    culprit_model::engine_access::EngineAccess::admitted(owner),
                )
            }
            .is_empty(),
            "the entire composite hash needs equality"
        );
        assert!(!snapshot.indexes[1].key_layout().can_seek(&["tenant_id".into()]));
        assert!(snapshot.indexes[1].key_layout().can_seek(&["tenant_id".into(), "id".into()]));
        snapshot.indexes[1].docdb.as_mut().unwrap().hash_columns.pop();
        assert_eq!(
            {
                let snapshot: &crate::SnapshotDraft = &snapshot;
                let roster =
                    culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
                let owner = roster.require(&snapshot.server.engine).unwrap();
                crate::analysis::checks::indexes::redundant_indexes_in(
                    snapshot,
                    culprit_model::engine_access::EngineAccess::admitted(owner),
                )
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
                crate::analysis::checks::indexes::redundant_indexes_in(
                    snapshot,
                    culprit_model::engine_access::EngineAccess::admitted(owner),
                )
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
