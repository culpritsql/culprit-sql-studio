use culprit_check_kit::test_support::ScanFixture;
use culprit_model::{
    AdviceSql, Fix, SuggestedSql,
    catalog::{READ_ONLY_SETTING, REPLICA_SETTING},
    finding::{CatalogObjectRef, Category, FixActionKind, IndexAdviceRole, SubjectKind},
    refinement::{RefinementOutcome, WhereToChange},
};

use super::super::{RefineContext, RefineHost, RefineSnapshot, RefinementInputs, test_support};

const PRIMARY: &str = "This scan read a replica. Make the change on the primary. The replica then gets it too.";
const WRITABLE: &str = "This database is read-only. If it is a snapshot, change the database it was made from. \
                        Otherwise, make it writable first.";

struct Proposal {
    kind: Option<FixActionKind>,
    index: Option<IndexAdviceRole>,
    sql: Option<SuggestedSql>,
}

impl Proposal {
    fn of(kind: FixActionKind) -> Self {
        Self { kind: Some(kind), index: None, sql: None }
    }
}

/// What the fix says after a scan with this setting, and what the rule reports.
fn said(setting: Option<&str>, proposal: Proposal) -> (String, Option<RefinementOutcome>) {
    let scan = ScanFixture::healthy();
    let scan = match setting {
        Some(name) => scan.setting(name, "on"),
        None => scan,
    };
    let scan = scan.admit();
    let subject = test_support::subject(SubjectKind::Table, "orders");
    let mut finding = test_support::finding("some-check", "orders", Category::Indexes, subject);
    finding.fix = Some(Fix { summary: "Change it.".into(), sql: proposal.sql, cost: None });
    (finding.facts.fix_kind, finding.facts.index_advice) = (proposal.kind, proposal.index);
    finding.facts.catalog_refs = vec![CatalogObjectRef::Table { schema: "app".into(), table: "orders".into() }];
    let inputs = RefinementInputs::default();
    let snapshot = RefineSnapshot::from_base(scan.base());
    let context = RefineContext::new(snapshot, scan.engine().spec(), None, &inputs, RefineHost::portable());
    let mut findings = vec![finding];
    let mut trace = super::apply(&context, &mut findings);
    let decision = trace.pop();
    assert!(trace.is_empty());
    assert!(decision.iter().all(|one| one.tables == ["app.orders"]), "{decision:?}");
    (findings.remove(0).fix.unwrap().summary, decision.map(|one| one.outcome))
}

fn advice() -> Option<SuggestedSql> {
    let mut sql = AdviceSql::builder();
    sql.number(1);
    Some(SuggestedSql::advice(sql.build()))
}

#[test]
fn a_change_to_the_data_of_a_replica_happens_on_its_primary() {
    for (setting, place, sentence) in [
        (REPLICA_SETTING, WhereToChange::Primary, PRIMARY),
        (READ_ONLY_SETTING, WhereToChange::WritableDatabase, WRITABLE),
    ] {
        let expected = (format!("{sentence} Change it."), Some(RefinementOutcome::FixElsewhere { place }));
        for kind in [
            FixActionKind::CreateIndex,
            FixActionKind::DropIndex,
            FixActionKind::AlterIndex,
            FixActionKind::RefreshStatistics,
            FixActionKind::PinPlan,
        ] {
            assert_eq!(said(Some(setting), Proposal::of(kind)), expected, "{kind:?}");
        }
        for index in [IndexAdviceRole::Add, IndexAdviceRole::Cleanup] {
            assert_eq!(said(Some(setting), Proposal { kind: None, index: Some(index), sql: None }), expected);
        }
        for kind in [Some(FixActionKind::ChangeSetting), Some(FixActionKind::Upkeep), None] {
            assert_eq!(said(Some(setting), Proposal { kind, index: None, sql: advice() }), expected, "{kind:?}");
        }
    }
}

#[test]
fn what_changes_no_data_and_a_scan_of_the_primary_keep_their_fix() {
    let kept = ("Change it.".to_owned(), None);
    for kind in [FixActionKind::EndSession, FixActionKind::RewriteQuery, FixActionKind::Diagnostic] {
        assert_eq!(said(Some(REPLICA_SETTING), Proposal { sql: advice(), ..Proposal::of(kind) }), kept, "{kind:?}");
    }
    let statement = Some(SuggestedSql::user_statement("SELECT 1"));
    for sql in [None, statement] {
        assert_eq!(said(Some(REPLICA_SETTING), Proposal { kind: None, index: None, sql }), kept);
    }
    assert_eq!(said(None, Proposal::of(FixActionKind::CreateIndex)), kept);
}
