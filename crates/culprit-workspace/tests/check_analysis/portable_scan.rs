use std::sync::atomic::{AtomicUsize, Ordering};

use culprit_check_kit::CheckDecl;
use culprit_model::finding::Category;

use culprit_check_kit::{Check, Contributions, Findings, Scan};
use culprit_checks::{analyze, open_scan};
use culprit_model::{Result, Roster};

culprit_check_kit::check_list! {
    enum ReplayCheck {
        Counted = "test-replay",
    }
}

struct CountedCheck {
    declaration: CheckDecl,
    calls: AtomicUsize,
}

impl CountedCheck {
    fn new() -> Self {
        CountedCheck {
            declaration: CheckDecl::new(
                ReplayCheck::Counted,
                Category::Queries,
                culprit_check_kit::who::MEASURED_STATEMENT,
                &[culprit_check_kit::evidence::requirements::Requirement::Unknown],
                || culprit_check_kit::CheckText {
                    title: "Replay".into(),
                    description: "Counts executions of the embedded check.".into(),
                },
            ),
            calls: AtomicUsize::new(0),
        }
    }
}

impl Check for CountedCheck {
    fn declaration(&self) -> &CheckDecl {
        &self.declaration
    }

    fn run(&self, _: &Scan<'_>) -> Result<Findings> {
        self.calls.fetch_add(1, Ordering::Relaxed);
        Ok(Findings::default())
    }
}

#[test]
fn only_the_first_registration_of_a_check_id_runs() {
    let wire: culprit_core::Snapshot =
        serde_json::from_str(include_str!("../../../../fixtures/mssql-demo.json")).unwrap();
    let base = wire.base();
    let roster = culprit_portable_roster::builtin_subset(std::slice::from_ref(&base.fields().server.engine)).unwrap();
    let contributions = Contributions::default();
    let scan = open_scan(&roster, base, &contributions, culprit_core::engines::builtin_analysis_policies()).unwrap();
    let elected = CountedCheck::new();
    let duplicate = CountedCheck::new();
    analyze(&scan, &roster, &[&elected, &duplicate]).unwrap();
    assert_eq!(elected.calls.load(Ordering::Relaxed), 1);
    assert_eq!(duplicate.calls.load(Ordering::Relaxed), 0);
}

#[test]
fn replay_checks_run_only_after_the_supplied_roster_admits_the_snapshot() {
    let wire: culprit_core::Snapshot =
        serde_json::from_str(include_str!("../../../../fixtures/mssql-demo.json")).unwrap();
    let base = wire.base();
    let owner = &base.fields().server.engine;
    let admitted = culprit_portable_roster::builtin_subset(std::slice::from_ref(owner)).unwrap();
    let excluded = Roster::new([], &[]).unwrap();
    let contributions = Contributions::default();
    let check = CountedCheck::new();

    assert!(open_scan(&excluded, base, &contributions, culprit_core::engines::builtin_analysis_policies()).is_err());
    assert_eq!(check.calls.load(Ordering::Relaxed), 0);
    let scan = open_scan(&admitted, base, &contributions, culprit_core::engines::builtin_analysis_policies()).unwrap();
    analyze(&scan, &admitted, &[&check]).unwrap();
    assert_eq!(check.calls.load(Ordering::Relaxed), 1);
}
