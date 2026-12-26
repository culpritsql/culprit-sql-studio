//! An input whose analysis fails for a reason that nobody planned for costs only itself, over every restart.
use super::{
    beside::{poll, reopened},
    *,
};
use crate::collector::{
    capture::test_capture_admission,
    diagnostics::{DiagnosticPolicies, Inputs, analyze_next},
    outbox::{Outbox, pass},
};
use culprit_collector::failing::{Failing, Stage};
use culprit_protocol::collector_fleet::ActivityPolicy;
use std::{collections::BTreeSet, path::Path, time::Duration};
use tokio_util::sync::CancellationToken;

fn policies() -> DiagnosticPolicies {
    DiagnosticPolicies::for_activity("fixture", CollectionSubject::Database, ActivityPolicy::default()).unwrap()
}

/// A new process that analyzes whatever it may, each minute.
async fn run_for(path: &Path, minutes: u32) -> Outbox {
    let mut outbox = reopened(path).await;
    let cancellation = CancellationToken::new();
    for minute in 0..=minutes {
        if minute > 0 {
            pass(Duration::from_secs(60)).await;
        }
        for _ in 0..20 {
            if !analyze_next(&mut outbox, &policies(), &cancellation, Inputs::All, None).await.unwrap() {
                break;
            }
        }
    }
    outbox
}

pub(super) async fn waiting(outbox: &Outbox) -> BTreeSet<String> {
    let find = |files: &mut Files| {
        let conn = files.journal.test_conn();
        let mut found = conn.prepare("SELECT observation_id FROM diagnostic_inputs WHERE acknowledged=0").unwrap();
        Ok(found.query_map([], |row| row.get(0)).unwrap().map(std::result::Result::unwrap).collect())
    };
    outbox.files.run(|| find).await.unwrap()
}

fn tries(failing: &Failing) -> Vec<(&str, u32)> {
    let now = culprit_collector::clock::now().timestamp_millis();
    failing.resting(Stage::Analysis, now).map(|(piece, why)| (piece, why.failures)).collect()
}

#[tokio::test]
async fn an_input_that_always_fails_rests_and_is_given_up_while_the_other_databases_go_on() {
    for damage in [
        // Its result can't be saved.
        "CREATE TRIGGER broken BEFORE INSERT ON diagnostic_steps WHEN new.input_id='{id}'
         BEGIN SELECT RAISE(ABORT,'nobody planned for this'); END",
        // It can't even be loaded.
        "UPDATE diagnostic_inputs SET source_json='{}' WHERE observation_id='{id}'",
    ] {
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("outbox");
        let mut files = Files::create(test_capture_admission(), &path, OutboxLimits::default()).unwrap();
        let first = baseline(&mut files, vec![activity("42")], true, 0).observation_id;
        let template = files.diagnostic_input(&first, DIAGNOSTIC_CONTROLLER_VERSION).unwrap().source;
        let broken = poll(&mut files, &template, "broken");
        let behind = poll(&mut files, &template, "broken");
        let other = poll(&mut files, &template, "other");
        let damage = damage.replace("{id}", &broken);
        files.journal.test_conn().execute_batch(&damage).unwrap();
        drop(files);
        let kept = path.join("captures").join(&broken);
        let is_known = !damage.starts_with("UPDATE");

        let outbox = run_for(&path, 0).await;
        let left = waiting(&outbox).await;
        assert!(left.contains(&broken) && !left.contains(&first) && !left.contains(&other), "{damage}: {left:?}");
        assert_eq!(left.contains(&behind), is_known, "one of the same database waits for it: {damage}");
        assert_eq!(tries(&outbox.records().failing()), [(broken.as_str(), 1)], "{damage}");
        let told = outbox.records().take_untold();
        assert!(told.len() == 1 && told[0].piece == broken && !told[0].given_up, "{told:?}");
        drop(outbox);

        // The next start doesn't begin with it. It is tried after one minute and after two more.
        let outbox = run_for(&path, 0).await;
        assert_eq!(tries(&outbox.records().failing()), [(broken.as_str(), 1)], "{damage}");
        drop(outbox);
        let outbox = run_for(&path, 5).await;
        assert_eq!(tries(&outbox.records().failing()), [(broken.as_str(), 3)], "{damage}");
        assert!(outbox.records().take_untold().is_empty(), "the log has it already");
        drop(outbox);

        let outbox = run_for(&path, 5).await;
        let failing = outbox.records().failing();
        assert_eq!((tries(&failing), failing.given_up_in_all(Stage::Analysis)), (vec![], 1), "{damage}");
        assert_eq!(waiting(&outbox).await, BTreeSet::new(), "{damage}");
        let told = outbox.records().take_untold();
        assert!(told.len() == 1 && told[0].piece == broken && told[0].given_up, "{told:?}");
        assert!(kept.is_dir(), "nothing else may have a copy: {damage}");
    }
}

/// Then the inputs are not to blame, and none of them may be lost.
#[tokio::test]
async fn when_no_result_can_be_saved_nothing_is_given_up_until_it_works_again() {
    let root = tempfile::tempdir().unwrap();
    let path = root.path().join("outbox");
    let mut files = Files::create(test_capture_admission(), &path, OutboxLimits::default()).unwrap();
    let first = baseline(&mut files, vec![activity("42")], true, 0).observation_id;
    let template = files.diagnostic_input(&first, DIAGNOSTIC_CONTROLLER_VERSION).unwrap().source;
    for database in ["b", "c", "d", "e"] {
        poll(&mut files, &template, database);
    }
    let broken = "CREATE TRIGGER broken BEFORE INSERT ON diagnostic_steps
                  BEGIN SELECT RAISE(ABORT,'nobody planned for this'); END";
    files.journal.test_conn().execute_batch(broken).unwrap();
    drop(files);
    let now = || culprit_collector::clock::now().timestamp_millis();
    for minutes in [30, 30] {
        let outbox = run_for(&path, minutes).await;
        let failing = outbox.records().failing();
        assert!(failing.broken(Stage::Analysis, now()).is_some(), "{failing:?}");
        assert_eq!((waiting(&outbox).await.len(), failing.given_up_in_all(Stage::Analysis)), (5, 0));
    }
    let files = Files::open(test_capture_admission(), &path).unwrap();
    files.journal.test_conn().execute_batch("DROP TRIGGER broken").unwrap();
    drop(files);
    let outbox = run_for(&path, 20).await;
    assert_eq!(outbox.records().failing().broken(Stage::Analysis, now()), None);
    assert_eq!(waiting(&outbox).await, BTreeSet::new());
}
