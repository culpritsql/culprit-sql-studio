use super::super::StoreLifecycle;
use super::super::fixture::{FixtureCaptures, REQUEST, journal, reserve};
use super::super::records::{connection_control, diagnostics, file_feeds, service};
use super::*;
use culprit_model::{ErrorDetail, error_detail::CollectionStop};
use culprit_protocol::{FileFeedPosition, FileFeedRange, TelemetryRange};

const PENDING: &str = r#"{"attempt":"owed"}"#;
#[test]
fn source_enrollment_and_revision_commit_only_when_the_final_charge_fits() {
    let charge = u64::from(REQUEST) + CAPTURE_ALLOWANCE + REQUEST.to_string().len() as u64;
    let total = charge + PENDING.len() as u64;
    for admitted in [false, true] {
        let root = tempfile::tempdir().unwrap();
        let mut journal = journal(root.path(), total - u64::from(!admitted));
        let result = journal.commit_reservation(
            "fixture",
            &REQUEST,
            None,
            None,
            |_, space, _| {
                assert_eq!(space.charge, charge);
                Ok(())
            },
            |tx, identity| connection_control::enroll(tx, &identity.observation_id, PENDING),
        );
        let pins: u32 = journal.conn.query_row("SELECT count(*) FROM diagnostic_pins", [], |row| row.get(0)).unwrap();
        match result {
            Ok((capture, epoch)) => {
                assert!(admitted);
                assert_eq!((epoch, pins), (1, 1));
                assert_eq!(journal.status(10, None).unwrap().charged_bytes, total);
                let id = &capture.identity.observation_id;
                assert_eq!(journal.capture(id).unwrap().request, REQUEST);
                let pending = journal.with_conn(|conn| connection_control::pending(conn, id)).unwrap();
                assert_eq!(pending.as_deref(), Some(PENDING));
            }
            Err(error) => {
                assert!(!admitted);
                assert_eq!(error.detail, Some(ErrorDetail::Outbox(OutboxProblem::BytesFull)));
                let allocated: (u32, i64, i64) = journal
                    .conn
                    .query_row("SELECT (SELECT count(*) FROM captures),owner_epoch,sequence FROM metadata", [], |row| {
                        Ok((row.get(0)?, row.get(1)?, row.get(2)?))
                    })
                    .unwrap();
                assert_eq!((allocated, pins), ((0, 0, 0), 0));
            }
        }
    }
}

fn read_to(offset: u64, previous: Option<FileFeedPosition>) -> FileFeedRange {
    let anchor = digest(&offset.to_le_bytes());
    let end = FileFeedPosition { segment: 0, file_id: digest(b"file"), offset, anchor, sealed: false, began: None };
    FileFeedRange { feed_id: digest(b"feed"), previous, from: None, end }
}

#[test]
fn a_file_feed_moves_only_with_the_capture_that_holds_its_page() {
    let root = tempfile::tempdir().unwrap();
    let mut journal = journal(root.path(), 1 << 30);
    let first = read_to(3, None);
    let position =
        |journal: &CaptureJournal<_>| journal.with_conn(|conn| file_feeds::position(conn, &first.feed_id)).unwrap();
    let lost = reserve(&mut journal, |_, _| Ok(())).unwrap();
    let id = &lost.identity.observation_id;
    journal.with_tx(|tx| file_feeds::reserve(tx, &first.feed_id, None, id)).unwrap();
    // The page's handles are closed, so a crash from here on leaves no source work to confirm.
    assert_eq!(journal.capture(id).unwrap().source_work, SourceWorkState::Quiescent);
    let other = "b".repeat(32);
    assert!(journal.with_tx(|tx| file_feeds::reserve(tx, &first.feed_id, None, &other)).is_err());
    let lost = journal.capture(id).unwrap();
    journal.commit_terminal(&lost, OutboxCaptureState::Interrupted, None, 0, None, None, |_| Ok(())).unwrap();
    assert_eq!(position(&journal), None);

    let kept = reserve(&mut journal, |_, _| Ok(())).unwrap();
    let id = &kept.identity.observation_id;
    journal.with_tx(|tx| file_feeds::reserve(tx, &first.feed_id, None, id)).unwrap();
    let elsewhere = FileFeedRange { feed_id: digest(b"other feed"), ..first.clone() };
    for wrong in [None, Some(&elsewhere), Some(&read_to(9, Some(first.end.clone())))] {
        assert!(journal.with_tx(|tx| file_feeds::accept(tx, id, wrong)).is_err());
    }
    assert_eq!(position(&journal), None);
    journal.with_tx(|tx| file_feeds::accept(tx, id, Some(&first))).unwrap();
    assert_eq!(position(&journal), Some(first.end.clone()));
}

/// Its source still has a session to close, so the capture doesn't count as settled yet.
#[test]
fn a_log_that_comes_through_a_connection_belongs_to_one_capture_until_that_one_ends() {
    let root = tempfile::tempdir().unwrap();
    let mut journal = journal(root.path(), 1 << 30);
    journal.set_limits(&OutboxLimits { max_bytes: 1 << 30, max_captures: 8 }).unwrap();
    let first = read_to(3, None);
    let feed = &first.feed_id;
    let begin = |journal: &mut CaptureJournal<_>| reserve(journal, |_, _| Ok(())).unwrap();
    let go_on = |journal: &mut CaptureJournal<_>, id: &str| journal.with_tx(|tx| file_feeds::go_on(tx, feed, id));
    let end = |journal: &mut CaptureJournal<_>, id: &str| {
        let capture = journal.capture(id).unwrap();
        journal.commit_terminal(&capture, OutboxCaptureState::Incomplete, None, 0, None, None, |_| Ok(())).unwrap();
    };
    let failed = begin(&mut journal).identity.observation_id;
    for _ in 0..2 {
        assert_eq!(go_on(&mut journal, &failed).unwrap(), None, "a source may ask again");
    }
    assert_eq!(journal.capture(&failed).unwrap().source_work, SourceWorkState::NotStarted);
    let busy = go_on(&mut journal, &"b".repeat(32)).unwrap_err();
    assert_eq!(CollectionStop::from_error(&busy), CollectionStop::SourceNotReady);
    end(&mut journal, &failed);

    let kept = begin(&mut journal).identity.observation_id;
    assert_eq!(go_on(&mut journal, &kept).unwrap(), None, "the failed one moved nothing");
    journal.with_tx(|tx| file_feeds::accept(tx, &kept, Some(&first))).unwrap();
    end(&mut journal, &kept);
    let next = begin(&mut journal).identity.observation_id;
    assert_eq!(go_on(&mut journal, &next).unwrap(), Some(first.end.clone()));
    end(&mut journal, &next);
    let after = begin(&mut journal).identity.observation_id;
    assert_eq!(go_on(&mut journal, &after).unwrap(), Some(first.end), "a failed one keeps the place");
}

#[test]
fn an_archived_position_restores_an_empty_feed_also_in_a_full_queue_and_never_moves_a_local_one_back() {
    let root = tempfile::tempdir().unwrap();
    let mut journal = journal(root.path(), 1 << 30);
    reserve(&mut journal, |_, _| Ok(())).unwrap();
    let max_bytes = journal.status(1, None).unwrap().charged_bytes;
    journal.set_limits(&OutboxLimits { max_bytes, max_captures: 1 }).unwrap();
    let [early, late] = [3, 9].map(|offset| read_to(offset, None));
    let feed = &early.feed_id;
    for archived in [&late.end, &early.end, &late.end] {
        journal.with_tx(|tx| file_feeds::restore(tx, feed, archived)).unwrap();
        assert_eq!(journal.with_conn(|conn| file_feeds::position(conn, feed)).unwrap().as_ref(), Some(&late.end));
    }
    let ahead = read_to(12, None).end;
    let diverged = journal.with_tx(|tx| file_feeds::restore(tx, feed, &ahead)).unwrap_err();
    assert_eq!(diverged.detail, Some(ErrorDetail::Delivery(DeliveryProblem::Conflict)));
}

/// The body of a sample that came back from the archive counts once, and a sample of the new run is never taken for one.
#[test]
fn a_restored_sample_charges_what_it_adds_and_is_refused_after_the_first_read() {
    const ROWS: &str = r#"[[1,"row"]]"#;
    let root = tempfile::tempdir().unwrap();
    let mut journal = journal(root.path(), 1 << 30);
    let ids = ["lost", "local", "later", "too late", "evidence"];
    let revisions = ids.into_iter().zip((1..).map(|number| numbered(1, number))).collect::<BTreeMap<_, _>>();
    let input = |id: &'static str| diagnostics::NewInput {
        observation_id: id,
        revision: revisions.get(id),
        version: 1,
        parent_json: "parent",
        source_json: "source",
        connection: "fixture",
        investigation: None,
    };
    let mut lifecycle = StoreLifecycle::initial();
    let mut restore = |lifecycle: StoreLifecycle, id, evidence_only| {
        journal.with_tx(|tx| {
            if id == "local" && diagnostics::acknowledgement(tx, id)?.is_none() {
                diagnostics::enroll_input(tx, input(id), None)?;
            }
            let before = used(tx)?.bytes;
            let body = diagnostics::RestoredBody { metadata: input(id), encoded: ROWS, checksum: "sum", evidence_only };
            let added = diagnostics::restore_input(tx, lifecycle, body, |_, _| Ok(()))?;
            assert_eq!(used(tx)?.bytes, before + added);
            Ok(added)
        })
    };
    let whole = restore(lifecycle, "lost", false).unwrap();
    assert!(whole > ROWS.len() as u64, "it brings its description as well");
    assert_eq!(restore(lifecycle, "local", false).unwrap(), ROWS.len() as u64);
    assert_eq!(restore(lifecycle, "local", false).unwrap(), 0);

    lifecycle.enter_diagnostic_epoch(7);
    assert_eq!(restore(lifecycle, "later", false).unwrap(), whole);
    lifecycle.enter_remote_epoch(7);
    lifecycle.record_reservation(7, false);
    let refused = restore(lifecycle, "too late", false).unwrap_err();
    assert_eq!(refused.detail, Some(ErrorDetail::Delivery(DeliveryProblem::Conflict)));
    assert_eq!(restore(lifecycle, "evidence", true).unwrap(), whole);
}

/// The analysis goes on where the last one ended, so the order of the reads counts and not that of their arrival.
#[test]
fn an_input_that_comes_back_late_goes_before_the_reads_that_came_after_it() {
    let root = tempfile::tempdir().unwrap();
    let mut journal = journal(root.path(), 1 << 30);
    let mut lifecycle = StoreLifecycle::initial();
    lifecycle.restores(true);
    let arrived =
        [("other owner", 3, 1, false), ("third", 2, 9, false), ("first", 1, u32::MAX, true), ("second", 2, 8, true)];
    for (id, epoch, sequence, restored) in arrived {
        let revision = numbered(epoch, sequence);
        let input = diagnostics::NewInput {
            observation_id: id,
            revision: Some(&revision),
            version: 1,
            parent_json: "parent",
            source_json: "source",
            connection: "fixture",
            investigation: None,
        };
        let added = journal.with_tx(|tx| {
            if !restored {
                return diagnostics::enroll_input(tx, input, None);
            }
            let body =
                diagnostics::RestoredBody { metadata: input, encoded: "[]", checksum: "sum", evidence_only: false };
            diagnostics::restore_input(tx, lifecycle, body, |_, _| Ok(())).map(drop)
        });
        added.unwrap();
    }
    let (mut order, mut after) = (vec![], 0);
    while let Some((place, id)) = journal.with_conn(|conn| diagnostics::next_input(conn, 1, after)).unwrap() {
        order.push(id);
        after = place;
    }
    assert_eq!(order, ["first", "second", "third", "other owner"]);
    let unnumbered = [None, Some(CaptureRevision { sequence: "4294967296".into(), ..numbered(1, 1) })];
    for revision in unnumbered {
        let refused = diagnostics::place(revision.as_ref()).unwrap_err();
        assert_eq!(refused.detail, Some(ErrorDetail::Outbox(OutboxProblem::Integrity)));
    }
}

fn numbered(epoch: u64, sequence: u32) -> CaptureRevision {
    CaptureRevision { outbox_id: "outbox".into(), owner_epoch: epoch.to_string(), sequence: sequence.to_string() }
}

#[test]
fn a_journal_error_names_the_statement_that_failed() {
    let root = tempfile::tempdir().unwrap();
    let journal = journal(root.path(), 1 << 30);
    journal.conn.execute_batch("PRAGMA foreign_keys=OFF; DROP TABLE captures").unwrap();
    let step = |error: culprit_model::Error| error.diagnostic().unwrap().locator_in_test().unwrap().to_owned();
    let [count, next] = [
        step(journal.with_conn(connection_control::pending_count).unwrap_err()),
        step(journal.with_conn(connection_control::next).unwrap_err()),
    ];
    assert!(count.starts_with("culprit_collector_host::outbox::records::connection_control:"), "{count}");
    assert_ne!(count, next);
    let seal = step(journal.manifest_seal(&"b".repeat(32)).unwrap_err());
    assert_eq!(seal, "outbox.receipt.manifest_digest_read");
}

/// The fields a commit stores. Only the end of the capture matters to these tests.
struct Finished(i64);
impl VerifiedArtifact for Finished {
    fn range(&self) -> Result<CapturedRange> {
        let range = TelemetryRange::Current;
        Ok(CapturedRange { scope_id: digest(b"scope"), range })
    }
    fn files(&self) -> &[culprit_protocol::CollectedFile] {
        &[]
    }
    fn manifest_sha(&self) -> &str {
        "fixture"
    }
    fn bytes(&self) -> u64 {
        0
    }
    fn collected_until_ms(&self) -> Result<i64> {
        Ok(self.0)
    }
    fn is_partition_qualified(&self) -> bool {
        false
    }
}

#[test]
fn the_oldest_capture_the_archive_lacks_is_counted_from_its_end_and_read_from_the_index_alone() {
    let root = tempfile::tempdir().unwrap();
    let mut journal = journal(root.path(), 1 << 30);
    let waiting = |journal: &CaptureJournal<_>| {
        let status = journal.status(1, None).unwrap();
        (status.unarchived, status.oldest_unarchived_ms)
    };
    assert_eq!(waiting(&journal), (0, None));
    // The one that ended first was reserved last, so the order of the queue can't stand in for the clock.
    let mut ids = vec![];
    for end in [2_000, 1_000] {
        let capture = reserve(&mut journal, |_, _| Ok(())).unwrap();
        let id = capture.identity.observation_id.clone();
        assert_eq!(waiting(&journal).0 as usize, ids.len(), "a capture that still runs isn't waiting for the archive");
        for work in [SourceWorkState::Active, SourceWorkState::Quiescent] {
            journal.source_work(&capture, work).unwrap();
        }
        let capture = journal.capture(&id).unwrap();
        journal.prepare_capture_commit(&capture, &Finished(end), |_, _| Ok(())).unwrap().commit().unwrap();
        ids.push(id);
    }
    assert_eq!(waiting(&journal), (2, Some(1_000)));
    for (id, left) in [(&ids[1], (1, Some(2_000))), (&ids[0], (0, None))] {
        journal.commit_archive(id, "range", "digest", |_| Ok(())).unwrap();
        assert_eq!(waiting(&journal), left);
    }
    assert_eq!(journal.status(1, None).unwrap().ready, 2, "an archived capture stays in the queue for a while");
    let mut plan = journal.test_conn().prepare(&format!("EXPLAIN QUERY PLAN {UNARCHIVED_QUERY}")).unwrap();
    let plan: String = plan.query_row([""], |row| row.get(3)).unwrap();
    assert!(plan.contains("COVERING INDEX capture_state (state=? AND archive_range=?)"), "{plan}");
}

/// These run for each capture, however many wait for the archive.
#[test]
fn a_long_queue_answers_from_an_index_without_sorting_what_waits() {
    let root = tempfile::tempdir().unwrap();
    let journal = journal(root.path(), 1 << 30);
    let unneeded_inputs = retention::free_query(diagnostics::retirement::INPUTS, retention::REQUIRED);
    for (query, answered_by, parameters) in [
        (NEXT_ARCHIVE_QUERY, "SCAN captures USING INDEX capture_unarchived", 2),
        (selection::READY_AFTER_QUERY, "((epoch,sequence)>(?,?))", 4),
        (connection_control::NEXT_ARCHIVED_QUERY, "SEARCH c USING INDEX capture_state (state=?)", 4),
        (queue::WITHOUT_RESULT_QUERY, "USING INDEX synthesis_without_result (policy_key=?)", 1),
        (&unneeded_inputs, "SEARCH c USING INDEX sqlite_autoindex_captures_1 (observation_id=?)", 1),
        ("SELECT 1 FROM batches WHERE observation_id=?1", "INDEX batch_capture", 1),
        ("SELECT 1 FROM range_heads WHERE observation_id=?1", "INDEX range_head_capture", 1),
    ] {
        let mut plan = journal.test_conn().prepare(&format!("EXPLAIN QUERY PLAN {query}")).unwrap();
        let plan = plan.query_map(rusqlite::params_from_iter(vec![1; parameters]), |row| row.get::<_, String>(3));
        let plan = plan.unwrap().collect::<rusqlite::Result<Vec<_>>>().unwrap().join("\n");
        assert!(plan.contains(answered_by), "{query}: {plan}");
        // Few reads fail, so those may be sorted.
        assert!(!plan.contains("TEMP B-TREE") || query == connection_control::NEXT_ARCHIVED_QUERY, "{query}: {plan}");
    }
}

/// The limits of the queue ask the totals and never the rows.
#[test]
fn the_totals_follow_each_row_that_is_added_changed_replaced_removed_or_rolled_back() {
    let root = tempfile::tempdir().unwrap();
    let mut journal = journal(root.path(), 1 << 30);
    let counted = |journal: &CaptureJournal<FixtureCaptures>| {
        let total = |conn: &JournalRead<'_>| {
            charges::assert_counted(conn);
            used(conn)
        };
        journal.with_conn(total).unwrap()
    };
    assert_eq!(counted(&journal), Space::default());
    let capture = reserve(&mut journal, |_, _| Ok(())).unwrap();
    let reserved = counted(&journal);
    assert_eq!(reserved, Space::capture(capture.charged_bytes));

    for (value, bytes) in [("1", 1), ("{\"long\":1}", 10), ("22", 2)] {
        // This statement replaces the row before it.
        journal.with_tx(|tx| service::write(tx, "work", value)).unwrap();
        assert_eq!(counted(&journal).bytes, reserved.bytes + "work".len() as u64 + bytes);
    }
    let before = counted(&journal);
    let failed: Result<()> = journal.with_tx(|tx| {
        service::write(tx, "other", "3")?;
        Err(problem(OutboxProblem::Storage))
    });
    assert!(failed.is_err());
    assert_eq!(counted(&journal), before);

    journal.commit_terminal(&capture, OutboxCaptureState::Incomplete, None, 7, None, None, |_| Ok(())).unwrap();
    assert_eq!(counted(&journal).bytes, before.bytes - capture.charged_bytes + 7);
    journal.test_conn().execute_batch("DELETE FROM captures; DELETE FROM service_records").unwrap();
    assert_eq!(counted(&journal), Space::default());
}

#[test]
fn only_a_transaction_that_changed_something_counts_as_a_write() {
    let root = tempfile::tempdir().unwrap();
    let mut journal = journal(root.path(), 1 << 30);
    let id = reserve(&mut journal, |_, _| Ok(())).unwrap().identity.observation_id;
    let writes = journal.writes().clone();
    let before = writes.so_far();
    let set = |tx: &CaptureTx<'_>, id: &str| {
        Ok(tx.db().execute("UPDATE captures SET charged_bytes=charged_bytes+1 WHERE observation_id=?1", [id]).unwrap())
    };
    assert_eq!(journal.with_tx(|tx| set(tx, "nobody")).unwrap(), 0);
    assert_eq!(journal.with_accounted_tx(|tx| set(tx, "nobody")).unwrap(), 0);
    journal.contents(1).unwrap();
    assert_eq!(writes.so_far(), before);
    assert_eq!(journal.with_tx(|tx| set(tx, &id)).unwrap(), 1);
    assert_eq!(writes.so_far(), before + 1);
    assert_eq!(journal.with_accounted_tx(|tx| set(tx, &id)).unwrap(), 1);
    assert_eq!(writes.so_far(), before + 2);
}

#[test]
fn what_waits_for_an_operator_is_counted_for_each_connection() {
    let root = tempfile::tempdir().unwrap();
    let mut journal = journal(root.path(), 1 << 30);
    journal.set_limits(&OutboxLimits { max_bytes: 1 << 30, max_captures: 5 }).unwrap();
    assert!(journal.held().unwrap().is_empty());
    let (failed, stopped) = (OutboxCaptureState::Quarantined, OutboxCaptureState::Interrupted);
    for (connection, state, work) in [
        ("orders", failed, SourceWorkState::Quiescent),
        ("orders", failed, SourceWorkState::Unconfirmed),
        ("stock", stopped, SourceWorkState::Unconfirmed),
        ("done", stopped, SourceWorkState::Quiescent),
        ("busy", OutboxCaptureState::Capturing, SourceWorkState::Active),
    ] {
        let reserved = journal.commit_reservation(connection, &REQUEST, None, None, |_, _, _| Ok(()), |_, _| Ok(()));
        let id = reserved.unwrap().0.identity.observation_id;
        let change = "UPDATE captures SET state=?2,source_work=?3 WHERE observation_id=?1";
        journal.conn.execute(change, params![id, encode(&state).unwrap(), encode(&work).unwrap()]).unwrap();
    }
    let held = |unconfirmed, quarantined| HeldCaptures { unconfirmed, quarantined };
    let expected = [("orders".to_owned(), held(1, 2)), ("stock".to_owned(), held(1, 0))];
    assert_eq!(journal.held().unwrap(), expected.into());
    assert_eq!(journal.status(1, None).unwrap().unconfirmed_sources, 2);
}

#[test]
fn an_existing_queue_takes_new_limits_as_long_as_they_hold_what_is_in_it() {
    let root = tempfile::tempdir().unwrap();
    let path = root.path().join("journal.sqlite3");
    let mut journal = journal(root.path(), 1 << 30);
    reserve(&mut journal, |_, _| Ok(())).unwrap();
    let held = journal.status(1, None).unwrap().charged_bytes;
    // The file grew beyond everything that the lowest limits allow, and most of it is free again.
    journal
        .conn
        .execute_batch("CREATE TABLE grown(bytes BLOB); INSERT INTO grown VALUES(zeroblob(32<<20)); DROP TABLE grown;")
        .unwrap();
    let reopened = |max_bytes, max_captures| {
        let limits = OutboxLimits { max_bytes, max_captures };
        let journal = CaptureJournal::<FixtureCaptures>::open(&path, &"a".repeat(32), true).unwrap();
        assert_eq!(*journal.limits(), limits);
        assert_eq!(journal.status(1, None).unwrap().captures, 1);
        journal
    };
    for (max_bytes, max_captures) in [(1 << 31, 8192), (held, 1)] {
        journal.set_limits(&OutboxLimits { max_bytes, max_captures }).unwrap();
        drop(journal);
        journal = reopened(max_bytes, max_captures);
    }

    let error = journal.set_limits(&OutboxLimits { max_bytes: held - 1, max_captures: 1 }).unwrap_err();
    assert_eq!(error.detail, Some(ErrorDetail::Outbox(OutboxProblem::InvalidLimits)));
    assert_eq!(error.diagnostic().unwrap().locator_in_test(), Some("outbox.limits.hold_the_queue"));
    drop(journal);
    reopened(held, 1);
}

#[test]
fn only_a_file_of_this_version_is_opened_and_another_one_says_what_to_do() {
    let root = tempfile::tempdir().unwrap();
    let path = root.path().join("journal.sqlite3");
    let id = "a".repeat(32);
    let set = |name: &str, value: i64| Connection::open(&path).unwrap().pragma_update(None, name, value).unwrap();
    let refused = || CaptureJournal::<FixtureCaptures>::open(&path, &id, true).err();
    drop(journal(root.path(), 1 << 20));
    assert!(refused().is_none());
    for version in [JOURNAL_VERSION - 1, JOURNAL_VERSION + 1] {
        set("user_version", version);
        let error = refused().unwrap();
        assert_eq!(error.detail, Some(ErrorDetail::Outbox(OutboxProblem::UnsupportedFormat)));
        assert_eq!(error.message, crate::journal_open::other_version(&path, version, JOURNAL_VERSION).render());
    }
    set("user_version", JOURNAL_VERSION);
    set("application_id", APPLICATION_ID + 1);
    let error = refused().unwrap();
    assert_eq!(error.message, OutboxProblem::UnsupportedFormat.error().message, "no version of Culprit wrote it");
}

#[test]
fn begin_retirement_is_transactional_and_never_corrupts_state_when_a_pin_or_state_change_races() {
    let root = tempfile::tempdir().unwrap();
    let path = root.path().join("journal.sqlite3");
    let mut journal: CaptureJournal<FixtureCaptures> = CaptureJournal::create(
        &path,
        &"a".repeat(32),
        culprit_protocol::OutboxLimits { max_bytes: 1 << 30, max_captures: 16 },
    )
    .unwrap();

    let make_retirable = |journal: &mut CaptureJournal<FixtureCaptures>| {
        let capture = reserve(journal, |_, _| Ok(())).unwrap();
        let id = capture.identity.observation_id.clone();
        journal.commit_terminal(&capture, OutboxCaptureState::Incomplete, None, 0, None, None, |_| Ok(())).unwrap();
        journal
            .conn
            .execute("UPDATE captures SET connection_output='archived-output' WHERE observation_id=?1", [&id])
            .unwrap();
        id
    };

    let first = make_retirable(&mut journal);
    let second = make_retirable(&mut journal);

    // 1. In-transaction guard: if a candidate becomes pinned or transitions state/source_work before the
    //    retirement UPDATE executes, `retire_candidate` refuses to overwrite its state.
    {
        let tx = journal.conn.transaction().unwrap();
        assert_eq!(connection_control::next_archived(&JournalRead(&tx)).unwrap().as_deref(), Some(first.as_str()));
        pins::pin_new(&CaptureTx::new(&tx), "attempt:race", &first).unwrap();
        assert!(!CaptureJournal::<FixtureCaptures>::retire_candidate(&tx, &first).unwrap());
        pins::unpin_owner(&CaptureTx::new(&tx), "attempt:race").unwrap();

        tx.execute(
            "UPDATE captures SET state=?1 WHERE observation_id=?2",
            params![encode(&OutboxCaptureState::Quarantined).unwrap(), &first],
        )
        .unwrap();
        assert!(!CaptureJournal::<FixtureCaptures>::retire_candidate(&tx, &first).unwrap());
        tx.rollback().unwrap();
    }
    assert_eq!(journal.capture(&first).unwrap().state, OutboxCaptureState::Incomplete);

    // 2. Concurrent connection race: another connection pins `first` and transitions `second` to Quarantined;
    //    `begin_retirement` sees a consistent transactional snapshot and leaves both captures untouched.
    let third = make_retirable(&mut journal);
    let peer = Connection::open(&path).unwrap();
    peer.busy_timeout(std::time::Duration::from_secs(5)).unwrap();
    peer.execute("INSERT INTO diagnostic_pins(owner,observation_id) VALUES('attempt:peer',?1)", [&first]).unwrap();
    peer.execute(
        "UPDATE captures SET state=?1 WHERE observation_id=?2",
        params![encode(&OutboxCaptureState::Quarantined).unwrap(), &second],
    )
    .unwrap();

    assert_eq!(journal.begin_retirement().unwrap().as_deref(), Some(third.as_str()));
    assert_eq!(journal.capture(&first).unwrap().state, OutboxCaptureState::Incomplete);
    assert_eq!(journal.capture(&second).unwrap().state, OutboxCaptureState::Quarantined);
    assert_eq!(journal.capture(&third).unwrap().state, OutboxCaptureState::Evicting);
    assert_eq!(journal.begin_retirement().unwrap(), None);

    peer.execute("DELETE FROM diagnostic_pins WHERE owner='attempt:peer'", []).unwrap();
    assert_eq!(journal.begin_retirement().unwrap().as_deref(), Some(first.as_str()));
    assert_eq!(journal.capture(&first).unwrap().state, OutboxCaptureState::Evicting);
    assert_eq!(journal.begin_retirement().unwrap(), None);
}

#[test]
fn status_reads_page_entries_without_per_row_lookups_and_held_diagnoses_use_pin_prefix_index() {
    use std::sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    };

    let root = tempfile::tempdir().unwrap();
    let mut journal: CaptureJournal<FixtureCaptures> = CaptureJournal::create(
        &root.path().join("journal.sqlite3"),
        &"a".repeat(32),
        culprit_protocol::OutboxLimits { max_bytes: 1 << 30, max_captures: 16 },
    )
    .unwrap();
    let mut created = Vec::new();
    for index in 0..5 {
        let capture = reserve(&mut journal, |_, _| Ok(())).unwrap();
        let id = capture.identity.observation_id.clone();
        journal
            .commit_terminal(&capture, OutboxCaptureState::Incomplete, None, 100 + index, None, None, |_| Ok(()))
            .unwrap();
        created.push(id);
    }

    journal
        .with_tx(|tx| {
            pins::pin_new(tx, &format!("{}one", super::super::records::diagnostics::INPUT_OWNER), &created[0])?;
            pins::pin_new(tx, &format!("{}two", queue::JOB_OWNER), &created[1])?;
            pins::pin_new(tx, &format!("{}three", queue::PLAN_OWNER), &created[2])?;
            pins::pin_new(tx, "focus:unrelated", &created[3])?;
            Ok(())
        })
        .unwrap();

    let held = journal.with_conn(held_for_diagnoses).unwrap();
    assert_eq!((held.captures, held.bytes), (3, 100 + 101 + 102));

    let plan_rows: Vec<String> = journal
        .test_conn()
        .prepare(
            "EXPLAIN QUERY PLAN SELECT observation_id FROM diagnostic_pins
             WHERE (owner>=?1 AND owner<?2) OR (owner>=?3 AND owner<?4) OR (owner>=?5 AND owner<?6)",
        )
        .unwrap()
        .query_map(
            params!["input:", "input;", "synthesis:job:", "synthesis:job;", "synthesis:plan:", "synthesis:plan;"],
            |row| row.get(3),
        )
        .unwrap()
        .collect::<std::result::Result<_, _>>()
        .unwrap();
    let plan = plan_rows.join("\n");
    assert!(plan.contains("COVERING INDEX"), "{plan}");
    assert!(!plan.contains("SCAN diagnostic_pins"), "{plan}");

    let count_request_reads = |journal: &mut CaptureJournal<FixtureCaptures>, limit: u32| {
        let capture_reads = Arc::new(AtomicUsize::new(0));
        let counter = capture_reads.clone();
        journal
            .conn
            .authorizer(Some(move |context: rusqlite::hooks::AuthContext<'_>| {
                if let rusqlite::hooks::AuthAction::Read { table_name: "captures", column_name: "request_json" } =
                    context.action
                {
                    counter.fetch_add(1, Ordering::SeqCst);
                }
                rusqlite::hooks::Authorization::Allow
            }))
            .unwrap();
        let page = journal.status(limit, None).unwrap();
        journal
            .conn
            .authorizer(None::<fn(rusqlite::hooks::AuthContext<'_>) -> rusqlite::hooks::Authorization>)
            .unwrap();
        (page, capture_reads.load(Ordering::SeqCst))
    };
    let (first_page, reads_for_3) = count_request_reads(&mut journal, 3);
    let (_, reads_for_5) = count_request_reads(&mut journal, 5);
    // SQLite authorizes `request_json` at statement compile time (O(1)), not once per returned row.
    assert!(reads_for_5 > 0 && reads_for_5 <= 2, "expected single-query authorization, got {reads_for_5}");
    assert_eq!(reads_for_3, reads_for_5);
    assert_eq!(
        first_page.entries.iter().map(|entry| entry.identity.observation_id.as_str()).collect::<Vec<_>>(),
        [created[4].as_str(), created[3].as_str(), created[2].as_str()]
    );
    let second_page = journal.status(3, first_page.next_cursor.as_deref()).unwrap();
    assert_eq!(
        second_page.entries.iter().map(|entry| entry.identity.observation_id.as_str()).collect::<Vec<_>>(),
        [created[1].as_str(), created[0].as_str()]
    );
    assert!(second_page.next_cursor.is_none());
}
