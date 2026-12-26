use super::*;
use culprit_model::{ErrorDetail, error_detail::OutboxProblem};

const READ: Space = Space::capture(1_000_000);

fn queue(limits: Space) -> QueueRoom {
    QueueRoom {
        limits: OutboxLimits { max_captures: limits.captures, max_bytes: limits.bytes },
        used: Space { captures: 10, bytes: 10_000_000 },
        records: 2,
        undiagnosed: 3,
        analyses: true,
        poll: READ.and(RECORD),
        returning: Space::default(),
    }
}

fn refusal(queue: &QueueRoom, entrant: Entrant) -> Option<OutboxProblem> {
    queue.fits(entrant, READ).err().map(|error| match error.detail {
        Some(ErrorDetail::Outbox(problem)) => problem,
        other => panic!("{other:?}"),
    })
}

/// Every entrant with exactly the room it needs: itself, what the queue already owes, and what it will owe.
fn needs() -> [(Entrant, Space); 6] {
    let used = queue(Space::default()).used.and(READ);
    let records = used.and_each(2, RECORD);
    let analysis = records.and(ANALYSIS);
    let diagnosis = analysis.and(DIAGNOSIS).and_each(3, CHECKPOINT);
    let poll = diagnosis.and(RECORD);
    [
        (Entrant::Record, used),
        (Entrant::Analysis, records),
        (Entrant::Diagnosis, analysis),
        (Entrant::Manual, diagnosis),
        (Entrant::Poll, poll),
        (Entrant::Background, poll.and(READ).and(RECORD)),
    ]
}

/// Six samples in six slots would wait for a seventh for good.
#[test]
fn a_queue_is_finished_with_room_for_one_diagnosis_and_its_analysis_beside_what_waits_for_them() {
    let held = Space { captures: 6, bytes: 6_000_000 };
    let needs = |undiagnosed, analyses, held| QueueRoom { undiagnosed, analyses, ..queue(held) }.to_finish(held);
    let diagnosis = held.and(DIAGNOSIS);
    assert_eq!(needs(3, true, held), diagnosis.and(ANALYSIS));
    assert_eq!(needs(3, true, held).captures, 8);
    assert_eq!(needs(3, false, held), diagnosis);
    assert_eq!(needs(0, true, held), held.and(ANALYSIS));
    let nothing = Space { captures: 0, bytes: 5_000 };
    for (analyses, held) in [(false, held), (false, nothing), (true, nothing)] {
        assert_eq!(needs(0, analyses, held), held, "nothing in it waits for anything");
    }
}

#[test]
fn each_limit_alone_refuses_whatever_would_take_the_room_of_work_before_it() {
    for (entrant, exact) in needs() {
        assert_eq!(refusal(&queue(exact), entrant), None, "{entrant:?}");
        let few_captures = Space { captures: exact.captures - 1, ..exact };
        assert_eq!(refusal(&queue(few_captures), entrant), Some(OutboxProblem::CapturesFull), "{entrant:?}");
        let few_bytes = Space { bytes: exact.bytes - 1, ..exact };
        assert_eq!(refusal(&queue(few_bytes), entrant), Some(OutboxProblem::BytesFull), "{entrant:?}");
    }
}

#[test]
fn a_filling_queue_refuses_background_reads_before_polls_and_polls_before_its_own_work() {
    let needs = needs();
    for (position, (_, limits)) in needs.iter().enumerate() {
        let admitted = needs.map(|(entrant, _)| refusal(&queue(*limits), entrant).is_none());
        assert_eq!(admitted, std::array::from_fn(|entrant| entrant <= position), "{:?}", needs[position].0);
    }
}

#[test]
fn limits_that_no_empty_queue_could_satisfy_are_told_apart_from_a_full_queue() {
    let mut queue = queue(needs()[5].1);
    queue.used = Space { captures: u32::MAX, bytes: u64::MAX };
    assert_eq!(refusal(&queue, Entrant::Background), Some(OutboxProblem::CapturesFull));
    assert!(queue.could_admit(Entrant::Background, READ));
    queue.limits.max_bytes = DIAGNOSIS.bytes;
    assert!(!queue.could_admit(Entrant::Poll, READ));
}

/// A damaged capture stays until somebody discards it. In a queue with room for just one large read it would be the last.
#[test]
fn limits_that_one_damaged_capture_would_use_up_are_refused_with_the_least_that_is_enough() {
    let small = Space::capture(1_000);
    let reads = [(Entrant::Background, READ), (Entrant::Poll, small)];
    let with = |limits| QueueRoom { returning: READ, ..queue(limits) };
    let alone = READ.and(ANALYSIS).and(DIAGNOSIS).and(RECORD).and(READ).and(RECORD);
    let least = alone.and(READ);
    assert_eq!(least.captures, 7);
    assert!(with(least).require_reads(reads).is_ok(), "what waits in the queue now leaves again");
    let few_bytes = Space { bytes: least.bytes - 1, ..least };
    for few in [alone, few_bytes] {
        assert!(with(few).could_admit(Entrant::Background, READ), "it would stop only once a capture is damaged");
        let error = with(few).require_reads(reads).unwrap_err();
        assert_eq!(error.detail, Some(ErrorDetail::Outbox(OutboxProblem::InvalidLimits)));
        assert!(error.message.contains("at least 7 captures"), "{}", error.message);
    }
    assert!(with(Space::default()).require_reads([]).is_ok());
}

#[test]
fn polls_and_deadlocks_go_before_every_other_collected_read() {
    type Read = TelemetryCollection<crate::outbox::fixture::FixtureDataset>;
    for (collection, entrant) in [
        (Read::Activity, Entrant::Poll),
        (Read::DeadlockHistory, Entrant::Poll),
        (Read::QueryHistory, Entrant::Background),
        (Read::ResourceHistory, Entrant::Background),
    ] {
        assert_eq!(Entrant::collected(collection), entrant);
        assert_eq!(Entrant::local(collection), Entrant::Manual);
    }
    assert_eq!(Entrant::local(Read::CollectorConnections), Entrant::Record);
    assert_eq!(Entrant::local(Read::Diagnostics), Entrant::Diagnosis);
    assert_eq!(Entrant::local(Read::DerivedDiagnosis), Entrant::Analysis);
}

/// An archive that is away for an hour leaves many samples without a diagnosis. Reads go on as long as one fits.
#[test]
fn a_poll_needs_the_same_room_however_many_samples_of_its_database_wait() {
    let mut queue = queue(needs()[4].1);
    assert_eq!(refusal(&queue, Entrant::Poll), None);
    queue.undiagnosed += 1;
    assert_eq!(refusal(&queue, Entrant::Poll), Some(OutboxProblem::BytesFull), "each database keeps a checkpoint");
}

/// After a diagnosis was written and archived, only its checkpoint is left, and the next one fits as well.
#[test]
fn the_room_a_read_leaves_is_enough_for_the_diagnoses_of_all_databases() {
    let mut queue = queue(needs()[4].1);
    queue.used = queue.used.and(READ).and_each(3, RECORD);
    (queue.records, queue.undiagnosed) = (0, 4);
    for _ in 0..4 {
        queue.admit_diagnosis().unwrap();
        let with_diagnosis = QueueRoom { used: queue.used.and(DIAGNOSIS), ..queue.clone() };
        with_diagnosis.fits(Entrant::Analysis, ANALYSIS).unwrap();
        queue.used = queue.used.and(CHECKPOINT);
        queue.undiagnosed -= 1;
    }
}

/// Nothing but its own diagnosis lets it leave again. A read outside the schedule may owe none.
#[test]
fn a_restored_sample_leaves_the_room_of_a_diagnosis_even_if_no_other_waits() {
    let mut queue = queue(Space { captures: u32::MAX, bytes: u64::MAX });
    for undiagnosed in [0, 3] {
        queue.undiagnosed = undiagnosed;
        let work = queue.used.and(READ).and_each(2, RECORD).and(ANALYSIS).and(DIAGNOSIS);
        let exact = work.and_each(undiagnosed, CHECKPOINT);
        queue.limits = OutboxLimits { max_captures: exact.captures, max_bytes: exact.bytes };
        assert_eq!(refusal(&queue, Entrant::Restored), None);
        queue.limits.max_bytes -= 1;
        assert_eq!(refusal(&queue, Entrant::Restored), Some(OutboxProblem::BytesFull));
        assert_eq!(refusal(&queue, Entrant::Manual).is_none(), undiagnosed == 0);
        queue.limits = OutboxLimits { max_captures: exact.captures - 1, max_bytes: exact.bytes };
        assert_eq!(refusal(&queue, Entrant::Restored), Some(OutboxProblem::CapturesFull));
    }
    queue.limits = OutboxLimits { max_captures: 10, max_bytes: READ.and(DIAGNOSIS).and(ANALYSIS).bytes };
    assert!(queue.could_admit(Entrant::Restored, READ), "it waits for this queue to empty");
    queue.limits.max_bytes -= 1;
    assert!(!queue.could_admit(Entrant::Restored, READ), "it would wait for ever");
}

/// The newer samples of its database can't leave before it. The work that lets anything leave doesn't wait for it.
#[test]
fn every_read_leaves_the_room_of_a_sample_that_the_archive_still_has() {
    let returning = Space { captures: 0, bytes: 4_000_000 };
    for (entrant, exact) in needs() {
        let needs_more = [Entrant::Manual, Entrant::Poll, Entrant::Background].contains(&entrant);
        let limits = if needs_more { exact.and(returning) } else { exact };
        assert_eq!(refusal(&QueueRoom { returning, ..queue(limits) }, entrant), None, "{entrant:?}");
        let short = QueueRoom { returning, ..queue(limits.without(Space { captures: 0, bytes: 1 })) };
        assert_eq!(refusal(&short, entrant), Some(OutboxProblem::BytesFull), "{entrant:?}");
        assert!(short.could_admit(entrant, READ), "the sample is back after a while");
    }
}

#[test]
fn a_queue_is_ample_while_as_much_again_fits_beside_everything_that_it_owes() {
    let held = queue(Space::default()).used;
    let (_, background) = needs()[5];
    // The largest need above counts one read. This one counts what the queue holds.
    let exact =
        Space { captures: background.captures - 1 + held.captures, bytes: background.bytes - READ.bytes + held.bytes };
    assert!(queue(exact).is_ample());
    assert!(!queue(Space { captures: exact.captures - 1, ..exact }).is_ample());
    assert!(!queue(Space { bytes: exact.bytes - 1, ..exact }).is_ample());

    let short = queue(Space { captures: exact.captures - 1, bytes: exact.bytes - 1 });
    assert!(!short.is_ample_without(Space { captures: 1, bytes: 0 }), "the bytes are still missing");
    assert!(!short.is_ample_without(Space { captures: 0, bytes: 1 }), "the slot is still missing");
    assert!(short.is_ample_without(Space { captures: 1, bytes: 1 }));
}
