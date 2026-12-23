//! Each check of this package needs a scan that makes it report, or it could stop reporting unnoticed.

use culprit_check_kit::{
    index_definition::KeyLayout,
    test_support::{FixtureScan, checks_without_a_scan, profile},
};
use culprit_model::{
    PlanNodeNames, PlanRelationName, Severity, SqlIdent,
    finding::Actionability,
    plan::{NodeKind, PlanKind, PlanNode, PortablePlan},
};

use crate::{
    indexes::{AdmittedCatalog, CatalogFacts, catalog::Usage, filter_groups::PreparedScans},
    pipeline::finalize_and_rank_findings,
};

mod indexes;
mod plans;
mod posture;
pub(crate) mod queries;
mod regression;
mod server;
mod workload;

/// The fixture's catalog, read in full, with ordered indexes whose reads were counted for `watched_days`.
fn admitted_catalog(fixture: &FixtureScan, watched_days: f64) -> AdmittedCatalog<'_> {
    let facts = CatalogFacts {
        catalog_available: true,
        layouts: vec![KeyLayout::Ordered; fixture.base().fields().indexes.len()],
        usage: Usage { all_read_members: true, watched_days: Some(watched_days) },
    };
    AdmittedCatalog::admit(&fixture.scan(), &fixture.contributed(facts)).unwrap()
}

/// An estimated plan whose only step works on `app.<table>`.
pub(crate) fn one_step_plan(table: &str, kind: NodeKind, change: impl FnOnce(&mut PlanNode)) -> PortablePlan {
    let mut root = PlanNode {
        id: 0,
        names: PlanNodeNames {
            relation: Some(PlanRelationName {
                catalog: None,
                schema: Some(SqlIdent::new("app").unwrap()),
                relation: SqlIdent::new(table).unwrap(),
            }),
            ..Default::default()
        },
        op: format!("{kind:?}"),
        kind,
        detail: None,
        object: Some(format!("app.{table}")),
        index: None,
        seek_predicate: None,
        predicate: None,
        est_rows: 1.0,
        est_executions: 1.0,
        act_rows: None,
        act_executions: None,
        rows_read: None,
        table_rows: None,
        subtree_cost: 1.0,
        self_cost: 1.0,
        act_time_ms: None,
        runtime: None,
        warnings: Vec::new(),
        props: Default::default(),
        facts: Default::default(),
        children: Vec::new(),
    };
    change(&mut root);
    PortablePlan {
        engine: profile::ID,
        kind: PlanKind::Estimated,
        statement: None,
        total_cost: 1.0,
        root,
        warnings: Vec::new(),
        index_hints: Vec::new(),
        props: Default::default(),
        facts: Default::default(),
        raw: None,
        insights: None,
        view: None,
    }
}

/// The full scans of that catalog, with an index to look for on every table.
fn prepared_scans(fixture: &FixtureScan) -> PreparedScans<'_> {
    let catalog = admitted_catalog(fixture, 10.0);
    PreparedScans::admit(catalog, &fixture.scan(), fixture.roster(), |_, _| true).unwrap()
}

#[test]
fn every_check_has_a_scan_that_makes_it_report() {
    assert_eq!(checks_without_a_scan(env!("CARGO_MANIFEST_DIR")), [""; 0], "a check without `assert_reports`");
}

/// A small improvement can wait. What is graded higher needs attention, whatever its check said.
#[test]
fn only_a_low_improvement_stays_optional() {
    for (severity, kept) in [
        (Severity::Low, Actionability::OptionalImprovement),
        (Severity::Medium, Actionability::NeedsAttention),
        (Severity::High, Actionability::NeedsAttention),
    ] {
        let mut found = workload::spill(1.0);
        found[0].severity = severity;
        found[0].actionability = Actionability::OptionalImprovement;
        finalize_and_rank_findings(&mut found, |finding| finding, |finding| finding);
        assert_eq!(found[0].actionability, kept, "{severity:?}");
    }
}
