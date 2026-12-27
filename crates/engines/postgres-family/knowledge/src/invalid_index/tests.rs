use super::*;
use culprit_check_kit::{CheckText, Finding, SharedCheck, counter_period::CounterWindow, test_support::ScanFixture};
use culprit_model::{AttachedIndexPart, RelationName, finding::Category};
use culprit_protocol::derived_diagnosis::responsibility::Responsibility;
use std::sync::LazyLock;

static DECLARATION: LazyLock<CheckDecl> = LazyLock::new(|| {
    CheckDecl::new(SharedCheck::UnusedIndex, Category::Indexes, Responsibility::ItsSubject, &[], || CheckText {
        title: t!("check.unused_index.info.title"),
        description: t!("check.unused_index.info.description"),
    })
});

fn diagnose(watched_a_week: bool, change: impl FnOnce(&mut IndexStat)) -> Vec<Finding> {
    let fixture = ScanFixture::of(&culprit_yugabyte_portable::PROFILE)
        .table("events", |_| {})
        .index("events", "events_kind", &["kind"], |index| {
            index.is_disabled = true;
            index.state = Some(IndexState::Invalid);
            change(index);
        })
        .admit();
    let scan = fixture.scan();
    let facts = fixture.contributed(IndexUse {
        catalog_available: true,
        watched_a_week,
        reading: CounterWindow::on_scan(&scan),
        covered_or_rebuilt: Vec::new(),
    });
    InvalidIndexCheck::bind(fixture.base(), facts, &DECLARATION).run(&scan).unwrap().listed
}

fn named(name: &str) -> RelationName {
    RelationName { schema: "public".into(), name: name.into() }
}

#[test]
fn an_engine_with_a_different_inactive_state_does_not_diagnose_failed_builds() {
    let other = ScanFixture::healthy().admit();
    assert!(!supports_invalid_indexes(&other.scan()));
}

#[test]
fn dropping_a_failed_build_requires_a_week_and_never_targets_a_primary_key() {
    assert!(diagnose(false, |_| {}).is_empty());
    assert!(diagnose(true, |index| index.is_primary_key = true).is_empty());
    assert!(diagnose(true, |index| index.is_disabled = false).is_empty());
    for bytes in [None, Some(32768.0)] {
        let findings = diagnose(true, |index| index.size_bytes = bytes);
        let [invalid] = findings.as_slice() else { panic!("expected one invalid index") };
        assert_eq!(invalid.facts.fix_kind, Some(FixActionKind::DropIndex));
        let fix = invalid.fix.as_ref().unwrap();
        assert!(fix.sql.is_some());
        assert_eq!(fix.cost.is_some(), bytes.is_some());
    }
}

#[test]
fn a_primary_key_missing_parts_is_actionable_from_the_first_scan() {
    let findings = diagnose(false, |index| {
        index.is_primary_key = true;
        index.state = Some(IndexState::Incomplete);
        index.missing_parts = Some(MissingIndexParts { count: 1, ..MissingIndexParts::default() });
    });
    let [incomplete] = findings.as_slice() else { panic!("expected a missing part") };
    assert!(incomplete.title.contains("not every partition has its part"));
    assert_eq!(incomplete.facts.fix_kind, None);
}

#[test]
fn reattaching_a_finished_part_is_distinct_from_a_foreign_partition_that_cannot_have_one() {
    let findings = diagnose(false, |index| {
        index.state = Some(IndexState::Incomplete);
        index.missing_parts = Some(MissingIndexParts {
            attach_again: Some(AttachedIndexPart { part: named("events_part"), part_of: named("events_kind") }),
            ..MissingIndexParts::default()
        });
    });
    let [reattach] = findings.as_slice() else { panic!("expected a reattachment") };
    assert!(reattach.title.contains("has all its parts"));
    assert_eq!(reattach.facts.fix_kind, None);
    assert!(
        diagnose(true, |index| {
            index.state = Some(IndexState::Incomplete);
            index.missing_parts =
                Some(MissingIndexParts { foreign: Some(named("events_foreign")), ..MissingIndexParts::default() });
        })
        .is_empty()
    );
}

#[test]
fn an_incomplete_index_without_a_known_gap_does_not_escalate_on_size_alone() {
    let unknown = |index: &mut IndexStat| {
        index.state = Some(IndexState::Incomplete);
        index.missing_parts = Some(MissingIndexParts::default());
        index.size_bytes = Some(2_000_000_000.0);
    };
    assert!(diagnose(false, unknown).is_empty());
    let findings = diagnose(true, unknown);
    let [unchecked] = findings.as_slice() else { panic!("expected an unverified index") };
    assert_eq!(unchecked.severity, Severity::Low);
    assert_eq!(unchecked.confidence, Confidence::Medium);
    assert_eq!(unchecked.facts.fix_kind, None);
}
