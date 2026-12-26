use super::*;
use crate::outbox::{
    fixture::FixtureCaptures,
    repository::{CaptureJournal, pins},
};
use culprit_model::{CaptureIdentity, CaptureRevision, ComponentVersion, ErrorCode, plan::digest};
use culprit_protocol::OutboxLimits;

fn rules(version: &str) -> SynthesisRegistration {
    let analyzer = ComponentVersion::package("fixture-analysis", "1", None);
    SynthesisRegistration::new(analyzer, version, None).unwrap()
}

fn capture(sequence: u32) -> DiagnosticCaptureRef {
    let revision =
        CaptureRevision { outbox_id: "a".repeat(32), owner_epoch: "1".into(), sequence: sequence.to_string() };
    DiagnosticCaptureRef {
        capture: CaptureIdentity { observation_id: format!("{sequence:032x}"), revision: Some(revision) },
        manifest_sha256: digest(&sequence.to_le_bytes()).into(),
        source_scope_id: digest(b"orders"),
    }
}

fn id(sequence: u32) -> String {
    capture(sequence).capture.observation_id
}

fn job(sequence: u32, version: &str) -> Job<()> {
    Job { primary: capture(sequence), policy: rules(version).key().unwrap(), plan: None }
}

struct Queue {
    journal: CaptureJournal<FixtureCaptures>,
    _root: tempfile::TempDir,
}
impl Queue {
    fn new() -> Self {
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("journal.sqlite3");
        Self { journal: CaptureJournal::create(&path, &"a".repeat(32), OutboxLimits::default()).unwrap(), _root: root }
    }

    fn write<T>(&mut self, work: impl FnOnce(&CaptureTx<'_>) -> Result<T>) -> T {
        self.journal.with_tx(work).unwrap()
    }

    fn installs(&mut self, version: &str) -> bool {
        self.write(|tx| install(tx, &rules(version)))
    }

    /// What waits, with the version of the rules that will make it.
    fn waiting(&mut self) -> Vec<(String, String, Option<String>)> {
        self.write(|tx| {
            let mut query = tx.db().prepare("SELECT primary_id,policy_key,plan_json FROM synthesis_jobs").unwrap();
            let rows = query.query_map([], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?))).unwrap();
            Ok(rows.collect::<rusqlite::Result<_>>().unwrap())
        })
    }

    fn held(&mut self, owner: &str) -> Vec<String> {
        self.write(|tx| pins::targets(tx, owner, None, 10))
    }

    fn enrolls(&mut self, sequence: u32, version: &str) {
        let policy = rules(version).key().unwrap();
        self.write(|tx| enroll(tx, &policy, &capture(sequence)));
    }
}

#[test]
fn other_rules_take_over_what_waits_and_let_go_only_what_the_old_plan_held() {
    let mut queue = Queue::new();
    assert!(!queue.installs("one"), "nobody was there before");
    let (plain, planned, parent, beside) = (id(1), id(2), id(3), id(4));
    queue.enrolls(1, "one");
    // What a capture refers to can leave its first owner before the analysis is made.
    queue.write(|tx| pins::pin(tx, &pins::derived_owner(&planned), &parent));
    queue.enrolls(2, "one");
    queue.write(|tx| pins::unpin_owner(tx, &pins::derived_owner(&planned)));
    queue.write(|tx| store_plan(tx, &job(2, "one"), "{}", &[capture(3), capture(4)]));
    assert_eq!(queue.held(&plan_owner(&planned)), [parent.clone(), beside]);

    assert!(queue.installs("two"));
    let two = rules("two").key().unwrap();
    assert_eq!(queue.waiting(), [(plain.clone(), two.clone(), None), (planned.clone(), two, None)]);
    assert_eq!(queue.held(&plan_owner(&planned)), [""; 0]);
    assert_eq!(queue.held(&job_owner(&planned)), [planned.clone(), parent]);
    assert_eq!(queue.held(&job_owner(&plain)), [plain]);
    assert!(!queue.installs("two"), "a restart changes nothing");

    let job = job(2, "two");
    queue.write(|tx| failed(tx, &job, ErrorCode::Internal));
    assert_eq!(queue.held(&job_owner(&planned)), [""; 0]);
}

#[test]
fn rules_that_come_back_make_only_what_they_have_not_made() {
    let mut queue = Queue::new();
    queue.installs("one");
    queue.enrolls(1, "one");
    let job = job(1, "one");
    queue.write(|tx| complete(tx, &job, &capture(9)));
    queue.installs("two");
    for sequence in [1, 2] {
        queue.enrolls(sequence, "two");
    }
    assert_eq!(queue.waiting().len(), 2, "other rules make another analysis of the first one");

    assert!(queue.installs("one"));
    assert_eq!(queue.waiting(), [(id(2), rules("one").key().unwrap(), None)]);
    assert_eq!(queue.held(&job_owner(&id(1))), [""; 0]);
    queue.enrolls(1, "one");
    assert_eq!(queue.waiting().len(), 1);
}

/// The collector can end after an analysis is written and before the queue knows it.
#[test]
fn rules_that_come_back_dont_make_again_what_they_had_written_before_the_queue_knew_it() {
    let mut queue = Queue::new();
    let one = rules("one").key().unwrap();
    queue.installs("one");
    for sequence in [1, 2] {
        queue.enrolls(sequence, "one");
    }
    let (written, begun) = (capture(9), capture(10));
    queue.write(|tx| {
        outputs::enroll(tx, None, &written.capture, "written", &id(1), Some(&one), "digest")?;
        outputs::complete(tx, "written", &written)?;
        outputs::enroll(tx, None, &begun.capture, "begun", &id(2), Some(&one), "digest")
    });
    queue.installs("two");
    assert_eq!(queue.waiting().len(), 2, "other rules make an analysis of their own of each");
    queue.installs("one");
    assert_eq!(queue.waiting(), [(id(2), one, None)], "one that was only begun is still to be made");
}

/// It's done with it like with any other capture, although no analysis came of it.
#[test]
fn a_capture_that_says_nothing_new_neither_waits_nor_failed_and_isnt_enrolled_again() {
    let mut queue = Queue::new();
    queue.installs("one");
    queue.enrolls(1, "one");
    let silent = job(1, "one");
    queue.write(|tx| nothing_new(tx, &silent));
    queue.enrolls(1, "one");
    assert!(queue.waiting().is_empty());
    assert_eq!(queue.held(&job_owner(&id(1))), [""; 0], "it may leave the queue");
    let backlog = queue.write(|tx| backlog(tx, 1, &|| Ok(())));
    assert_eq!((backlog.pending, backlog.failed), (0, 0));
}

/// The numbers of failures are about the rules of today, and each capture counts once, whoever analysed it before.
#[test]
fn the_backlog_counts_each_capture_once_however_many_rules_have_failed_at_it() {
    let mut queue = Queue::new();
    for version in ["one", "two", "three"] {
        queue.installs(version);
        for sequence in [1, 2] {
            queue.enrolls(sequence, version);
            let job = job(sequence, version);
            queue.write(|tx| failed(tx, &job, ErrorCode::Internal));
        }
        let backlog = queue.write(|tx| backlog(tx, 2, &|| Ok(())));
        assert_eq!((backlog.pending, backlog.failed), (0, 2));
    }
    queue.installs("four");
    let state = queue.write(|tx| backlog(tx, 2, &|| Ok(())));
    assert_eq!((state.failed, state.failure_watermark.total), (0, 6), "what failed once stays counted");
    queue.write(|tx| before_remove(tx, &id(1)));
    let left: u32 = queue
        .write(|tx| Ok(tx.db().query_row("SELECT count(*) FROM synthesis_processed", [], |row| row.get(0)).unwrap()));
    assert_eq!(left, 3, "all results of a capture go together with it");
}

/// Another version can choose the context by other rules, or save its registration in another form.
#[test]
fn a_registration_that_this_version_cant_read_is_taken_over_too() {
    let mut queue = Queue::new();
    queue.installs("one");
    queue.enrolls(1, "one");
    for registration in [r#"{"context_policy":3}"#, "of another form"] {
        queue.write(|tx| {
            let change = "UPDATE synthesis_configuration SET policy_key='another',registration_json=?1";
            tx.db().execute(change, [registration]).unwrap();
            tx.db().execute("UPDATE synthesis_jobs SET policy_key='another'", []).unwrap();
            Ok(())
        });
        assert!(queue.installs("one"));
        assert_eq!(queue.waiting(), [(id(1), rules("one").key().unwrap(), None)]);
    }
}
