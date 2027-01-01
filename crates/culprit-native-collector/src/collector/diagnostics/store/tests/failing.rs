//! An input whose analysis fails for a reason that nobody planned for costs only itself, over every restart.
use super::{
    beside::{poll, poll_of, reopened, target},
    *,
};
use crate::collector::{
    capture::test_capture_admission,
    diagnostics::{DiagnosticPolicies, Inputs, analyze_next},
    outbox::{Outbox, pass},
};
use culprit_collector::failing::{Failing, Stage};
use culprit_protocol::{collector_fleet::ActivityPolicy, diagnostic_revision::RevisionSignal as _};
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
        assert_eq!(told[0].connection.as_deref(), Some("fixture"), "also if nobody can read what it is about");
        assert_eq!(told[0].read_at.is_some(), is_known, "{damage}");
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

/// One database, where no other one can show that the analysis works, and three, where it seems to be broken at once.
#[tokio::test]
async fn polls_whose_findings_can_never_be_saved_cost_only_their_findings_and_the_next_ones_go_on() {
    for databases in [&["a"][..], &["a", "b", "c"]] {
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("outbox");
        let mut files = Files::create(test_capture_admission(), &path, OutboxLimits::default()).unwrap();
        let first = baseline(&mut files, vec![activity("42")], true, 0).observation_id;
        let template = files.diagnostic_input(&first, DIAGNOSTIC_CONTROLLER_VERSION).unwrap().source;
        let mut polls = || -> Vec<String> {
            let of = |name: &&str| poll_of(&mut files, &template, name, focus::page_activity());
            databases.iter().map(of).collect()
        };
        let bad: BTreeSet<String> = (0..4).flat_map(|_| polls()).collect();
        let good = polls();
        cannot_be_saved(&mut files, &bad);
        drop(files);

        let outbox = run_for(&path, 0).await;
        let now = culprit_collector::clock::now().timestamp_millis();
        let failing = outbox.records().failing();
        assert_eq!(failing.broken(Stage::Analysis, now).is_some(), databases.len() == 3, "{failing:?}");
        assert_eq!(failing.given_up_in_all(Stage::Analysis), 0);
        let mut told = outbox.records().take_untold();
        drop(outbox);

        let outbox = run_for(&path, 60).await;
        assert_eq!(waiting(&outbox).await, BTreeSet::new(), "{:?}", outbox.records().failing());
        assert_eq!(outbox.records().failing().given_up_in_all(Stage::Analysis), bad.len() as u64);
        told.extend(outbox.records().take_untold());
        for given_up in [false, true] {
            let named = told.iter().filter(|work| work.given_up == given_up).map(|work| work.piece.clone());
            assert_eq!(named.collect::<Vec<_>>().len(), bad.len(), "each of them once: {told:?}");
        }
        assert!(told.iter().all(|work| bad.contains(&work.piece)), "{told:?}");
        for (name, good) in databases.iter().zip(good) {
            let saved = outbox.diagnostic_checkpoint(&target(name), DIAGNOSTIC_CONTROLLER_VERSION).await.unwrap();
            let saved = saved.unwrap();
            assert!(saved.input.capture.observation_id == good && saved.episodes.len() == 1, "{saved:?}");
        }
    }
}

/// Their result can be saved only without findings.
fn cannot_be_saved(files: &mut Files, polls: &BTreeSet<String>) {
    let polls = polls.iter().map(|poll| format!("'{poll}'")).collect::<Vec<_>>().join(",");
    let broken = format!(
        "CREATE TRIGGER broken BEFORE INSERT ON diagnostic_steps
         WHEN new.input_id IN({polls}) AND new.update_json NOT LIKE '%\"revisions\":[]%'
         BEGIN SELECT RAISE(ABORT,'nobody planned for this'); END"
    );
    files.journal.test_conn().execute_batch(&broken).unwrap();
}

/// The third poll saw another request at another page, and not the first one. But nobody has evaluated it, so it's a gap:
/// it opens no incident and ends none.
#[tokio::test]
async fn a_poll_that_ended_without_findings_is_a_gap_and_is_named_with_its_database_and_its_time() {
    let root = tempfile::tempdir().unwrap();
    let path = root.path().join("outbox");
    let poll = |files: &mut Files, minute, page| {
        let coverage = StateSourceCoverage::observed("activity".into(), 1, true).from_only_writer(true);
        let source = opened_apart::poll_at(minute, Some("startup"), coverage);
        opened_apart::sealed(files, source, &[page]).observation_id
    };
    let open = |outbox: Outbox| async move {
        let saved = outbox.diagnostic_checkpoint(&opened_apart::database(), DIAGNOSTIC_CONTROLLER_VERSION).await;
        let saved = saved.unwrap().unwrap();
        let open = saved.episodes.iter().filter(|incident| !incident.lifecycle.has_ended());
        let open: BTreeSet<_> = open.map(|incident| (incident.signal.opened_by(), incident.id.clone())).collect();
        (saved.input.capture.observation_id, open)
    };
    let mut files = Files::create(test_capture_admission(), &path, OutboxLimits::default()).unwrap();
    let first = [0, 1].map(|minute| poll(&mut files, minute, 1));
    drop(files);
    let before = open(run_for(&path, 0).await).await;
    assert!(before.0 == first[1] && before.1.len() == 2, "a wait for a page and a long request: {before:?}");

    let mut files = Files::open(test_capture_admission(), &path).unwrap();
    let (lost, next) = (poll(&mut files, 2, 2), poll(&mut files, 3, 1));
    cannot_be_saved(&mut files, &BTreeSet::from([lost.clone()]));
    drop(files);
    let outbox = run_for(&path, 30).await;
    assert_eq!(waiting(&outbox).await, BTreeSet::new());
    let told = outbox.records().take_untold();
    let given_up = told.iter().find(|work| work.given_up).unwrap();
    let read_at = culprit_model::UtcInstant::parse(given_up.read_at.as_deref().unwrap()).unwrap();
    assert_eq!((given_up.piece.as_str(), given_up.connection.as_deref()), (lost.as_str(), Some("fixture")));
    let sampled_at = culprit_model::UtcInstant::parse(&polled_at(121)).unwrap();
    assert_eq!(read_at, sampled_at, "when it was read, not when it was lost");
    let failed = Outbox::inspect(&path, 50, None).await.unwrap().failed_work.remove(0);
    let example = failed.example.clone().unwrap();
    assert_eq!(
        (example.piece, example.connection, example.read_at),
        (lost, given_up.connection.clone(), given_up.read_at.clone())
    );
    for words in [given_up.sentence(), culprit_collector::failing::sentence(&failed).unwrap()] {
        assert!(words.contains("fixture") && words.contains(given_up.read_at.as_deref().unwrap()), "{words}");
    }
    assert_eq!(open(outbox).await, (next, before.1));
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
