use culprit_check_kit::test_support::{ScanFixture, profile::PROFILE};
use culprit_model::{
    AdviceSql, Fix, IndexState, IndexStep, Profile, SuggestedSql, UnfinishedIndexOperation,
    finding::{CatalogObjectRef, Category, Finding, FixActionKind, SubjectKind},
    profile::CatalogProfile,
    refinement::BeforeFix,
};

use super::super::{RefineContext, RefineHost, RefineSnapshot, RefinementInputs, test_support};

static ASKED: Profile = Profile {
    catalog: &CatalogProfile {
        before_an_index_change: |_, step| {
            Some(match step {
                IndexStep::Create => "Look for a build.".into(),
                IndexStep::Rebuild => "Look for a rebuild.".into(),
                IndexStep::DropInvalid { indexes, .. } => format!("Look for {}.", indexes.join(", ")).as_str().into(),
                IndexStep::Change { table, unfinished, .. } => {
                    format!("End {} on {table}.", unfinished.index).as_str().into()
                }
            })
        },
        ..*PROFILE.catalog
    },
    ..PROFILE
};

const SCHEMA: &str = "app";
const TABLE: &str = "orders";

fn paused_operation() -> UnfinishedIndexOperation {
    let started_at = ScanFixture::TAKEN_AT.to_owned();
    UnfinishedIndexOperation { index: "by_day".into(), paused: true, started_at, percent_done: 40 }
}

fn index_ref(name: &str) -> CatalogObjectRef {
    CatalogObjectRef::Index { schema: SCHEMA.into(), table: TABLE.into(), index: name.into() }
}

fn proposal(kind: Option<FixActionKind>, sql: Option<SuggestedSql>, refs: Vec<CatalogObjectRef>) -> Finding {
    let mut finding =
        test_support::finding("some-check", TABLE, Category::Indexes, test_support::subject(SubjectKind::Table, TABLE));
    finding.fix = Some(Fix { summary: "Change it.".into(), sql, cost: None });
    finding.verify = vec!["Look again.".into()];
    (finding.facts.fix_kind, finding.facts.catalog_refs) = (kind, refs);
    finding
}

/// What the rule adds to a finding about `orders`, which has two invalid indexes, `left` and `other`.
fn said(finding: Finding, unfinished: bool) -> (String, Vec<String>, usize) {
    let scan = ScanFixture::of(&ASKED)
        .table(TABLE, |table| {
            table.unfinished_index_operation = unfinished.then(paused_operation);
        })
        .index(TABLE, "left", &["day"], |index| index.state = Some(IndexState::Invalid))
        .index(TABLE, "other", &["day"], |index| index.state = Some(IndexState::Invalid))
        .index(TABLE, "used", &["day"], |_| {})
        .admit();
    let inputs = RefinementInputs::default();
    let snapshot = RefineSnapshot::from_base(scan.base());
    let context = RefineContext::new(snapshot, scan.engine().spec(), None, &inputs, RefineHost::portable());
    let mut findings = vec![finding];
    let trace = super::apply(&context, &mut findings);
    let finding = findings.remove(0);
    (finding.fix.map(|fix| fix.summary).unwrap_or_default(), finding.verify, trace.len())
}

fn sql(text: &str) -> Option<SuggestedSql> {
    Some(SuggestedSql::user_statement(text))
}

#[test]
fn a_person_looks_for_a_build_right_before_the_statement() {
    let table = || vec![CatalogObjectRef::Table { schema: SCHEMA.into(), table: TABLE.into() }];
    let steps = |kind, refs| {
        let (fix, verify, rules) = said(proposal(Some(kind), sql("SELECT 1"), refs), false);
        assert_eq!((fix.as_str(), rules), ("Change it.", verify.len() - 1));
        verify[..verify.len() - 1].join(" ")
    };
    assert_eq!(steps(FixActionKind::CreateIndex, table()), "Look for a build.");
    assert_eq!(steps(FixActionKind::DropIndex, vec![index_ref("left"), index_ref("used")]), "Look for left.");
    assert_eq!(steps(FixActionKind::DropIndex, table()), "Look for left, other.", "it names no index");
    assert_eq!(steps(FixActionKind::DropIndex, vec![index_ref("used")]), "", "that one was built long ago");
    assert_eq!(steps(FixActionKind::AlterIndex, table()), "");
    assert_eq!(steps(FixActionKind::RefreshStatistics, table()), "");
}

/// Advice to add an index can also say to widen one, or to bring back one that is turned off.
#[test]
fn a_person_looks_for_another_rebuild_before_their_own() {
    let looks = |role, kind| {
        let mut finding = proposal(kind, sql("ALTER INDEX used ON orders REBUILD"), vec![index_ref("left")]);
        finding.facts.index_advice = role;
        let (_, verify, _) = said(finding, false);
        verify[..verify.len() - 1].join(" ")
    };
    use culprit_model::finding::IndexAdviceRole::{Add, Cleanup};
    assert_eq!(looks(Some(Add), None), "Look for a rebuild.");
    assert_eq!(looks(Some(Add), Some(FixActionKind::AlterIndex)), "Look for a rebuild.");
    assert_eq!(looks(Some(Cleanup), Some(FixActionKind::AlterIndex)), "", "turning one off builds nothing");
    assert_eq!(looks(Some(Cleanup), None), "Look for left.", "it can drop one of several");
    assert_eq!(looks(None, None), "");

    let parts = sql("CREATE INDEX a ON part_1 (day); ALTER INDEX used ATTACH PARTITION a");
    let mut finished = proposal(Some(FixActionKind::AlterIndex), parts, vec![index_ref("used")]);
    finished.facts.index_advice = Some(Add);
    assert_eq!(said(finished, false).1[0], "Look for a build.", "its new parts are indexes of their own");
}

/// Every change of the table's indexes fails until then, so a step at the end would come too late.
#[test]
fn an_operation_that_hasnt_ended_comes_before_the_fix() {
    let table = || vec![CatalogObjectRef::Table { schema: SCHEMA.into(), table: TABLE.into() }];
    for kind in [FixActionKind::CreateIndex, FixActionKind::AlterIndex, FixActionKind::DropIndex] {
        let (fix, verify, rules) = said(proposal(Some(kind), sql("SELECT 1"), table()), true);
        assert_eq!((fix.as_str(), verify.len(), rules), ("End by_day on orders. Change it.", 1, 1), "{kind:?}");
    }
    let other = vec![CatalogObjectRef::Table { schema: SCHEMA.into(), table: "customers".into() }];
    let elsewhere = said(proposal(Some(FixActionKind::DropIndex), sql("SELECT 1"), other), true);
    assert_eq!(elsewhere.0, "Change it.");
}

/// Some findings only carry the statement of a plan hint, without saying what it changes.
#[test]
fn a_statement_that_creates_an_index_says_so_itself() {
    let looks = |sql| said(proposal(None, sql, Vec::new()), false).2 == 1;
    assert!(looks(sql("CREATE UNIQUE INDEX by_day ON orders (day)")));
    assert!(!looks(sql("DROP INDEX by_day")) && !looks(None));
    let advice = |words: &[&'static str]| {
        let mut builder = AdviceSql::builder();
        for word in words {
            builder.fragment(culprit_model::AdviceFragment::__from_registry(word));
        }
        builder.identifier("index", Default::default());
        Some(SuggestedSql::advice(builder.build()))
    };
    assert!(looks(advice(&["CREATE ", "UNIQUE ", "INDEX "])));
    assert!(!looks(advice(&["CREATE "])), "a name isn't a word of the statement");
}

#[test]
fn the_trace_says_which_of_the_two_came_first() {
    use culprit_model::refinement::RefinementOutcome;
    let first = |unfinished: bool| {
        let refs = vec![CatalogObjectRef::Table { schema: SCHEMA.into(), table: TABLE.into() }];
        let finding = proposal(Some(FixActionKind::CreateIndex), sql("SELECT 1"), refs);
        let scan = ScanFixture::of(&ASKED)
            .table(TABLE, |table| {
                table.unfinished_index_operation = unfinished.then(paused_operation);
            })
            .admit();
        let inputs = RefinementInputs::default();
        let context = RefineContext::from_base(scan.base(), scan.engine().spec(), None, &inputs);
        super::apply(&context, &mut [finding]).remove(0).outcome
    };
    assert_eq!(first(true), RefinementOutcome::BeforeFix { first: BeforeFix::EndIndexOperation });
    assert_eq!(first(false), RefinementOutcome::BeforeFix { first: BeforeFix::LookForBuild });
}
