//! What the queue remembers of one capture is damaged. The capture itself isn't, and neither is any other one.
use super::*;
use crate::capture_fixtures::{
    commit_pipeline::{CommitPipelineCase, commit_pipeline_fixture},
    galera::{GaleraCase, galera_evidence},
    replication::read_at,
    table_temporal::TableTemporalCase,
};
use culprit_model::ErrorDetail;

/// Neither can say what its capture is about.
const BROKEN: [&str; 2] = ["source_json='{}'", "family_key=replace(hex(zeroblob(32)),'0','a')"];

fn refused(capture: &DiagnosticCaptureRef) -> (DiagnosticCaptureRef, Option<ErrorDetail>, bool) {
    (capture.clone(), Some(ErrorDetail::Outbox(OutboxProblem::Integrity)), false)
}

/// What the analysis of a capture got.
fn of(seen: &Arc<Mutex<Vec<Seen>>>, primary: &DiagnosticCaptureRef) -> Seen {
    seen.lock().unwrap().iter().find(|seen| seen.primary == *primary).unwrap().clone()
}

#[tokio::test]
async fn an_analysis_goes_without_a_capture_that_the_queue_describes_wrong_and_keeps_the_others() {
    for change in BROKEN {
        let temporary = tempfile::tempdir().unwrap();
        let (root, mut outbox) = box_at(&temporary);
        let seen = Arc::new(Mutex::new(vec![]));
        let observer = automatic(seen.clone(), None);
        install(&mut outbox, &observer).await;
        let mut captures = Vec::new();
        for fixture in commit_pipeline_fixture(CommitPipelineCase::Exact).originals {
            captures.push(original(&root, &captured_fixture(&mut outbox, fixture.source, fixture.records).await));
        }
        let [judged, broken, others @ ..] = captures.as_slice() else { panic!() };
        change_entry(&outbox, broken, change).await;
        assert!(turns(&outbox, &observer).await > 0);
        let judged = of(&seen, judged);
        assert_eq!(judged.refused, [refused(broken)], "{change}");
        assert!(judged.issues.contains(&SynthesisContextIssue::UnavailableOriginal { capture: broken.clone() }));
        assert_eq!(judged.context.len(), others.len(), "{change}");
        assert!(others.iter().all(|other| judged.context.contains(other)), "{change}");
        // It has an analysis of its own, because nothing is wrong with the capture.
        assert!(of(&seen, broken).refused.is_empty(), "{change}");
    }
}

/// An entry only has a copy of the name.
#[tokio::test]
async fn a_capture_whose_name_is_damaged_in_the_list_is_still_found() {
    let temporary = tempfile::tempdir().unwrap();
    let (root, mut outbox) = box_at(&temporary);
    let seen = Arc::new(Mutex::new(vec![]));
    let observer = automatic(seen.clone(), None);
    install(&mut outbox, &observer).await;
    let mut captures = Vec::new();
    for fixture in commit_pipeline_fixture(CommitPipelineCase::Exact).originals {
        captures.push(original(&root, &captured_fixture(&mut outbox, fixture.source, fixture.records).await));
    }
    let [judged, renamed, ..] = captures.as_slice() else { panic!() };
    change_entry(&outbox, renamed, "capture_json='{}'").await;
    assert!(turns(&outbox, &observer).await > 0);
    let judged = of(&seen, judged);
    assert!(judged.refused.is_empty());
    assert!(judged.context.contains(renamed));
}

/// The older version is still a catalog of this database, and the answer names the newer one that it goes without.
#[tokio::test]
async fn a_broken_catalog_leaves_the_version_before_it() {
    let temporary = tempfile::tempdir().unwrap();
    let (root, mut outbox) = box_at(&temporary);
    let seen = Arc::new(Mutex::new(vec![]));
    let observer = automatic(seen.clone(), None);
    install(&mut outbox, &observer).await;
    let mut catalogs = Vec::new();
    let mut history = source();
    for _ in 0..2 {
        let (source, rows) = catalog_with_native_incarnation(TableTemporalCase::SystemVersioned);
        history.target = source.target.clone();
        catalogs.push(original(&root, &captured_fixture(&mut outbox, source, rows).await));
    }
    let [older, newer] = catalogs.as_slice() else { panic!() };
    change_entry(&outbox, newer, BROKEN[0]).await;
    let native = original(&root, &captured_fixture(&mut outbox, history.clone(), history_rows(&history)).await);
    assert_eq!(turns(&outbox, &observer).await, 3);
    let native = of(&seen, &native);
    assert_eq!((native.context, native.refused), (vec![older.clone()], vec![refused(newer)]));
    // It was collected later, so an analysis of the older one never misses it.
    assert!(of(&seen, older).refused.is_empty());
}

/// Nobody knows whether the member was restarted in the capture that can't be used. So nothing is subtracted across it, and the
/// queue goes on saving.
#[tokio::test]
async fn nothing_is_compared_across_a_broken_entry_and_the_next_captures_are_saved() {
    let temporary = tempfile::tempdir().unwrap();
    let (root, mut outbox) = box_at(&temporary);
    let seen = Arc::new(Mutex::new(vec![]));
    let observer = automatic(seen.clone(), None);
    install(&mut outbox, &observer).await;
    let mut captures = Vec::new();
    for index in 0..4 {
        let (source, rows) = read_at(galera_evidence(GaleraCase::Queued), &format!("12:{index}0"));
        captures.push(original(&root, &captured_fixture(&mut outbox, source, rows).await));
        if index == 1 {
            change_entry(&outbox, &captures[1], BROKEN[0]).await;
        }
    }
    let [first, broken, next, last] = captures.as_slice() else { panic!() };
    assert!(turns(&outbox, &observer).await > 0);
    for (capture, context, missing) in [
        (first, vec![], vec![]),
        (next, vec![], vec![refused(broken)]),
        (last, vec![next.clone()], vec![refused(broken)]),
    ] {
        let seen = of(&seen, capture);
        assert_eq!((seen.context, seen.refused), (context, missing));
    }
}

/// This says nothing about any capture, so there is no answer that goes without one.
#[tokio::test]
async fn a_list_that_nobody_can_read_ends_the_analysis() {
    let temporary = tempfile::tempdir().unwrap();
    let (root, mut outbox) = box_at(&temporary);
    let seen = Arc::new(Mutex::new(vec![]));
    let observer = automatic(seen.clone(), None);
    install(&mut outbox, &observer).await;
    let mut captures = Vec::new();
    for fixture in commit_pipeline_fixture(CommitPipelineCase::Exact).originals {
        captures.push(captured_fixture(&mut outbox, fixture.source, fixture.records).await);
    }
    let gone = "ALTER TABLE synthesis_context_heads RENAME COLUMN goes_first TO unreadable";
    let renamed = outbox.files.run(move || move |files| Ok(files.journal.test_conn().execute(gone, []).unwrap()));
    renamed.await.unwrap();
    let SynthesisTurn::Failed { primary, .. } = turn(&outbox, &observer).await else { panic!("an answer") };
    assert_eq!(primary, original(&root, &captures[0]));
    assert!(seen.lock().unwrap().is_empty());
}
