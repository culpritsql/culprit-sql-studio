//! An incident that goes on for hours is seen at every poll. Its answer has to stay small and keep what each look taught.
use crate::{
    blocking::made_up_engine::{self, ANYBODY, Point},
    case::{
        Case, CaseExplanation, JudgedCase, JudgedExplanation, Originals, Role, Statement, Status,
        tests::{FIRST, OWN_TRANSACTION, case, edge, job_of, look, native, proven_for, row, with},
    },
};
use culprit_model::{
    Counter, NativeIdentity,
    plan::{DefinitionPayload, PayloadUnavailable, digest},
    serialization::json_size,
    wait_resources::{ObservedWaitResource, WaitResourceKind},
};
use culprit_protocol::{
    DiagnosticEvidenceRef, batch_id,
    blocking::Contended,
    derived_diagnosis::{
        explanation::IncidentExplanation,
        participants::{
            DerivedParticipant, DerivedReason, DerivedRelation, DerivedSharedWait, DerivedStatement,
            DerivedStatementProof, DerivedStatementSupport, DerivedTransaction, DerivedUnproven, DerivedWaitCount,
            DerivedWaitEdge, DerivedWaitResource, MAX_PARTICIPANT_BYTES, MAX_PARTICIPANTS, MAX_WAIT_EDGES,
        },
    },
};
use std::collections::BTreeSet;

/// The time of a poll, one each minute.
fn minute(at: u32) -> String {
    format!("2026-11-13T{:02}:{:02}:00Z", at / 60, at % 60)
}

/// Each poll is a capture of its own.
fn receipt(session: &str, at: u32) -> DiagnosticEvidenceRef {
    let mut row = made_up_engine::receipt(&row(session));
    row.capture.observation_id = format!("poll-{at}");
    row.manifest_sha256 = digest(format!("poll-{at}").as_bytes()).into();
    row.batch_id = batch_id(&row.capture.observation_id, row.stream).unwrap();
    row
}

/// A session as the poll of that minute saw it. Its text could be read or not.
fn polled(session: &str, role: Role, at: u32, has_text: bool) -> DerivedParticipant {
    let unread = DefinitionPayload::Unavailable { reason: PayloadUnavailable::NotCollected };
    let text = DefinitionPayload::from_redacted_text("UPDATE shop.items SET state = 1".into());
    let row = Point { statement: if has_text { text } else { unread }, ..row(session) };
    let waited = !matches!(role, Role::HeadBlocker);
    DerivedParticipant::from_activity(&row, [role], &minute(at), Some(waited), receipt(session, at))
}

fn page(id: &str) -> DerivedWaitResource {
    let resource = ObservedWaitResource { kind: WaitResourceKind::MemoryPage, native: NativeIdentity::new(id) };
    DerivedWaitResource::Identified { resource }
}

fn waits(waiter: &str, blocker: &str, at: u32, on: &str) -> DerivedWaitEdge {
    let evidence = vec![receipt(waiter, at)];
    let elapsed = u64::from(at + 1) * 60_000;
    DerivedWaitEdge { observed_at: minute(at), resource: Some(page(on)), evidence, ..edge(waiter, blocker, elapsed) }
}

fn in_transaction(mut entry: DerivedParticipant, id: &str) -> DerivedParticipant {
    entry.sightings[0].transaction = Some(DerivedTransaction { id: Some(id.into()), ..Default::default() });
    entry
}

/// Everybody waits for a page that session 61 has. At every poll another session waits as well.
fn poll(at: u32, transaction: &str) -> Case {
    let mut head = in_transaction(polled("61", Role::HeadBlocker, at, false), transaction);
    let passing = (1_000 + at).to_string();
    head.evidence = vec![receipt("75", at), receipt(&passing, at)];
    let mut poll = case([head, polled("75", Role::Affected, at, false), polled(&passing, Role::Affected, at, false)]);
    for waiter in ["75", &passing] {
        poll.connect(waits(waiter, "61", at, "7")).unwrap();
    }
    poll
}

/// The one read that could say which statement has the page.
fn proof(at: u32, transaction: &str) -> Statement {
    let relation =
        DerivedRelation { transaction: Some(transaction.into()), held: Some(page("7")), ..look(&minute(at)) };
    proven_for(relation, native("statement-61"), OWN_TRANSACTION)
}

fn answer(case: Case) -> IncidentExplanation {
    IncidentExplanation { participants: case.participants, ..IncidentExplanation::default() }
}

/// The answer after each poll starts with the one before it.
fn go_on(before: Option<JudgedExplanation>, poll: Case) -> JudgedExplanation {
    let mut next = match before {
        Some(before) => {
            CaseExplanation::after(before.explanation, before.verdict.impact, Originals::AllAreHere).unwrap()
        }
        None => CaseExplanation::default(),
    };
    next.add(answer(poll)).unwrap();
    let judged = next.judge(ANYBODY);
    let taken = &judged.explanation.participants;
    assert!(taken.is_valid() && taken.allows(judged.verdict.status), "{taken:#?}");
    judged
}

fn size(answer: &JudgedExplanation) -> usize {
    json_size(&answer.explanation.participants, MAX_PARTICIPANT_BYTES).unwrap()
}

#[test]
fn an_incident_of_a_whole_day_keeps_its_proof_its_text_and_its_size() {
    let mut told: Option<JudgedExplanation> = None;
    let mut sizes = Vec::new();
    for at in 0..24 * 60 {
        let mut now = poll(at, "900");
        if at == 5 {
            let with_text = in_transaction(polled("61", Role::HeadBlocker, at, true), "900");
            now.merge(case([with(with_text, proof(at, "900"))]).participants).unwrap();
        }
        told = Some(go_on(told, now));
        sizes.push(size(told.as_ref().unwrap()));
    }
    // Once 32 took part, nothing is added any more but what replaces something else.
    let (early, late) = (sizes[100], sizes[24 * 60 - 1]);
    assert!(late < early + 200, "{early} bytes after a hundred polls, {late} after a day");
    assert!(late < MAX_PARTICIPANT_BYTES * 3 / 4, "{late}");

    let JudgedExplanation { explanation, verdict } = told.unwrap();
    assert_eq!(verdict.status, Status::StatementConfirmed);
    let taken = &explanation.participants;
    assert_eq!(taken.entries.len(), MAX_PARTICIPANTS, "nobody has to go because of the size");
    let head = taken.get("61").unwrap();
    let texts = head.statements.iter().filter(|known| known.statement().sql.is_available()).count();
    assert!(texts >= 2, "what was proven, and what only the sixth poll could read: {:?}", head.statements);
    assert_eq!(head.roles.first().unwrap().when.until(), Some(&*minute(0)));
    assert_eq!(head.roles.last().unwrap().when.until(), Some(&*minute(24 * 60 - 1)));
    // Each poll had two who waited, and the last one saw the longest wait.
    let waiting = verdict.impact.waiting.unwrap();
    assert_eq!((waiting.requests, waiting.longest_ms), (2, Some(Counter::new(24 * 60 * 60_000))));
    let looks = culprit_model::message!("view.synthesis.limit.looks");
    assert!(taken.omits_looks && explanation.limitations.contains(&looks));
}

/// The number is told as "at least", and it would grow with every answer if one person was counted in each of them.
#[test]
fn who_is_left_out_again_and_again_is_counted_once() {
    let crowd = |at: u32| {
        let mut crowd = Case::default();
        crowd.add(polled("61", Role::HeadBlocker, at, true)).unwrap();
        for waiter in 100..140 {
            crowd.add(polled(&waiter.to_string(), Role::Affected, at, true)).unwrap();
            crowd.connect(waits(&waiter.to_string(), "61", at, "7")).unwrap();
        }
        crowd
    };
    let mut told = go_on(None, crowd(0));
    for at in 1..5 {
        told = go_on(Some(told), crowd(at));
        let taken = &told.explanation.participants;
        assert_eq!(taken.entries.len() + taken.omitted_entries as usize, 41, "after poll {at}");
        assert!(taken.entries.len() > 24, "after poll {at}: {}", taken.entries.len());
        let waiting = told.verdict.impact.waiting.as_ref().unwrap();
        assert_eq!(waiting.requests, 40, "all of them waited, also those who aren't listed");
    }
    // It ends with one who still waits. What it cost before stays.
    let mut last = case([polled("61", Role::HeadBlocker, 5, true), polled("139", Role::Affected, 5, true)]);
    last.connect(waits("139", "61", 5, "7")).unwrap();
    let after = go_on(Some(told.clone()), last);
    let waiting = after.verdict.impact.waiting.as_ref().unwrap();
    assert_eq!((waiting.requests, waiting.observed_at.clone()), (40, told.verdict.impact.waiting.unwrap().observed_at));
    assert_eq!(waiting.longest_ms, Some(Counter::new(6 * 60_000)));
    assert!(after.verdict.impact.score >= told.verdict.impact.score);
}

/// A proof is never carried over the time between two looks. The same transaction has to be there again.
#[test]
fn another_transaction_in_between_ends_what_a_proof_says() {
    let looks = [(0, "900"), (1, "900"), (2, "901"), (3, "901"), (4, "900")];
    let mut told: Option<JudgedExplanation> = None;
    for (at, transaction) in looks {
        let mut now = poll(at, transaction);
        if at == 1 {
            let head = in_transaction(polled("61", Role::HeadBlocker, at, true), transaction);
            now.merge(case([with(head, proof(at, transaction))]).participants).unwrap();
        }
        told = Some(go_on(told, now));
    }
    let mut last = Case::default();
    last.merge(told.unwrap().explanation.participants).unwrap();
    let head = last.participants.get("61").unwrap();
    let proven: Vec<(Option<&str>, bool)> = head
        .roles
        .iter()
        .map(|at| (at.when.until(), !last.known_at(head, &at.when, Role::HeadBlocker).proven.is_empty()))
        .collect();
    let of = |at: u32| minute(at);
    for (at, is_proven) in [(0, true), (4, true)] {
        assert!(proven.contains(&(Some(&*of(at)), is_proven)), "{proven:?}");
    }
    for at in [2, 3] {
        assert!(!proven.contains(&(Some(&*of(at)), true)), "{proven:?}");
    }
}

/// What the case looks like after somebody judged it.
fn judged(looks: impl IntoIterator<Item = Case>) -> JudgedCase {
    let mut all = Case::default();
    for look in looks {
        all.merge(look.participants).unwrap();
    }
    all.judge(ANYBODY)
}

fn times(entry: &DerivedParticipant) -> Vec<String> {
    entry.roles.iter().filter_map(|at| at.when.until().map(Into::into)).collect()
}

fn minutes(of: &[u32]) -> Vec<String> {
    of.iter().map(|at| minute(*at)).collect()
}

#[test]
fn the_first_and_the_last_look_at_each_part_stay() {
    let part = |at: u32| if (3..6).contains(&at) { Role::IntermediateBlocker } else { Role::HeadBlocker };
    let looks = |last: u32| judged((0..last).map(|at| case([polled("61", part(at), at, true)])));
    let entry = |judged: &JudgedCase| judged.participants.entries[0].clone();
    assert_eq!(times(&entry(&looks(2))), minutes(&[0, 1]));
    assert!(!looks(2).participants.omits_looks && looks(3).participants.omits_looks);
    let entry = entry(&looks(9));
    assert_eq!(times(&entry), minutes(&[0, 3, 5, 8]));
    let seen: Vec<_> = entry.sightings.iter().map(|seen| seen.observed_at.clone()).collect();
    assert_eq!(seen, minutes(&[0, 3, 5, 8]), "each look has its row");
    assert!(entry.evidence.is_empty(), "no row is listed twice: {:?}", entry.evidence);
}

#[test]
fn a_look_with_a_longer_wait_another_text_or_a_reason_stays_too() {
    let mut looks: Vec<Case> = (0..9).map(|at| case([polled("61", Role::HeadBlocker, at, false)])).collect();
    looks[2] = case([polled("61", Role::HeadBlocker, 2, true)]);
    looks[4] = case([polled("61", Role::HeadBlocker, 4, false).unproven_because(DerivedUnproven::Ended)]);
    let kept = judged(looks);
    let entry = &kept.participants.entries[0];
    assert_eq!(times(entry), minutes(&[0, 2, 4, 8]));
    assert_eq!(entry.unproven[0].when.len(), 1);
    assert!(entry.statements.iter().any(|known| known.statement().sql.is_available()));

    let waited = |at: u32, elapsed: u64| {
        let mut entry = polled("75", Role::Affected, at, true);
        let wait = culprit_protocol::derived_diagnosis::participants::DerivedSightingWait {
            wait_type: None,
            resources: vec![],
            elapsed_ms: Some(Counter::new(elapsed)),
        };
        entry.sightings[0].wait = Some(wait);
        case([entry])
    };
    let kept = judged((0..9).map(|at| waited(at, if at == 6 { 90_000 } else { 1_000 })));
    assert_eq!(times(&kept.participants.entries[0]), minutes(&[0, 6, 8]));
}

/// The worker of a job has to be there at a look at which it held up the others.
#[test]
fn a_look_at_which_a_job_was_at_work_stays() {
    let mut looks: Vec<Case> = (0..9).map(|at| case([polled("61", Role::HeadBlocker, at, true)])).collect();
    for at in 3..=5 {
        let mut worked = Case::default();
        worked.add(polled("61", Role::HeadBlocker, at, true)).unwrap();
        let when = vec![culprit_protocol::derived_diagnosis::participants::DerivedWhen::look(minute(at))];
        let participant = "61".into();
        let proof =
            culprit_protocol::derived_diagnosis::participants::DerivedPartProof::RanAsParticipant { participant, when };
        worked.blame(job_of("61").proven_by(proof).unwrap()).unwrap();
        looks[at as usize] = worked;
    }
    let kept = judged(looks);
    assert_eq!(kept.verdict.status, Status::PartConfirmed);
    assert_eq!(times(&kept.participants.entries[0]), minutes(&[0, 3, 5, 8]));
    let culprit_protocol::derived_diagnosis::participants::DerivedPartProof::RanAsParticipant { when, .. } =
        kept.participants.parts[0].proof()
    else {
        panic!("{:?}", kept.participants.parts)
    };
    assert_eq!(when.iter().filter_map(|when| when.until()).collect::<Vec<_>>(), minutes(&[3, 5]));
}

#[test]
fn a_reason_that_every_look_gives_again_is_kept_for_the_first_and_the_last() {
    let because = |at: u32| {
        let why = DerivedStatementSupport::SeenOnObject { observed_at: minute(at), evidence: vec![receipt("61", at)] };
        let statement = DerivedStatement {
            identity: Some(native("s")),
            ..DerivedStatement::new(DefinitionPayload::from_redacted_text("DELETE FROM a".into()))
        };
        let support = vec![DerivedReason { why, relations: vec![look(&minute(at))] }];
        case([with(polled("61", Role::HeadBlocker, at, false), Statement::Supported { statement, support })])
    };
    let kept = judged((0..9).map(because));
    let known = kept.participants.entries[0].statements.iter().find_map(|known| match known {
        Statement::Supported { support, .. } => Some(support),
        _ => None,
    });
    let [first, last] = &known.unwrap()[..] else { panic!("{known:?}") };
    assert_eq!([first, last].map(|reason| reason.relations.clone()), [0, 8].map(|at| vec![look(&minute(at))]));
    assert_eq!(kept.verdict.status, Status::CandidatesOnly);
}

/// Rows of looks that are no longer listed show nothing here, and a proof always has one.
#[test]
fn the_rows_of_the_looks_that_went_are_forgotten() {
    let kept = judged((0..30).map(|at| poll(at, "900")));
    let rows: BTreeSet<_> = kept.participants.evidence().map(|row| row.capture.observation_id.clone()).collect();
    let listed: BTreeSet<_> = kept
        .participants
        .entries
        .iter()
        .flat_map(|entry| &entry.sightings)
        .map(|seen| seen.evidence.capture.observation_id.clone())
        .collect();
    assert_eq!(rows, listed);
    assert!(kept.participants.entries.iter().all(|entry| entry.receipts().next().is_some()));
    let listed: Vec<_> = kept.participants.evidence().collect();
    assert_eq!(listed.len(), listed.iter().collect::<std::collections::HashSet<_>>().len(), "each row once");
}

#[test]
fn the_wait_that_a_proof_is_about_is_the_last_to_go() {
    let mut full = Case::default();
    let head = in_transaction(polled("61", Role::HeadBlocker, 3, true), "900");
    full.add(with(head, proof(3, "900"))).unwrap();
    for waiter in 100..130 {
        full.add(polled(&waiter.to_string(), Role::Affected, 3, true)).unwrap();
    }
    // The one that waits for the page has waited the shortest. All others wait for something else.
    full.connect(DerivedWaitEdge { elapsed_ms: Some(Counter::new(1)), ..waits("129", "61", 3, "7") }).unwrap();
    // Of each pair the first, the longest and the last wait would stay.
    for waiter in 100..129_u32 {
        for (at, minutes) in [(3, 1), (4, 9), (5, 2)] {
            let elapsed_ms = Some(Counter::new(minutes * 60_000));
            full.connect(DerivedWaitEdge { elapsed_ms, ..waits(&waiter.to_string(), "61", at, "8") }).unwrap();
        }
    }
    let kept = full.judge(ANYBODY);
    assert_eq!((kept.participants.edges.len(), kept.participants.omitted_edges), (MAX_WAIT_EDGES, 24));
    assert_eq!(kept.verdict.status, Status::StatementConfirmed);
}

#[test]
fn all_waits_of_a_ring_stay_together() {
    let ring = |at: u32| {
        let member = |id: &str| polled(id, Role::IntermediateBlocker, at, true);
        let mut ring = case([member("61"), member("62"), member("63")]);
        for (waiter, blocker) in [("61", "62"), ("62", "63"), ("63", "61")] {
            ring.connect(waits(waiter, blocker, at, "7")).unwrap();
        }
        ring
    };
    let outside = |at: u32| {
        let member = |id: &str| polled(id, Role::IntermediateBlocker, at, true);
        let mut chain = case([member("61"), member("62")]);
        chain.connect(waits("61", "62", at, "7")).unwrap();
        chain
    };
    let kept = judged([outside(0), outside(1), ring(2), ring(3), ring(4), outside(5), outside(6)]);
    assert_eq!(kept.verdict.status, Status::CandidatesOnly);
    let at =
        |minute_of: u32| kept.participants.edges.iter().filter(|edge| edge.observed_at == minute(minute_of)).count();
    assert_eq!([0, 1, 2, 3, 4, 5, 6].map(at), [1, 0, 3, 0, 3, 0, 1]);
}

#[test]
fn of_one_page_the_first_the_last_and_the_largest_crowd_are_counted() {
    let waited = |at: u32, waiters: u32| DerivedSharedWait {
        observed_at: minute(at),
        waited_for: Contended::Resource(ObservedWaitResource {
            kind: WaitResourceKind::MemoryPage,
            native: NativeIdentity::new("7"),
        }),
        object: None,
        object_kind: None,
        being_changed: None,
        object_seen_at: None,
        by_type: vec![DerivedWaitCount { wait_type: "shared".into(), waiters }],
        longest_ms: None,
        evidence: vec![receipt("75", at)],
    };
    let mut known = Case::default();
    for (at, waiters) in [(0, 3), (1, 5), (2, 40), (3, 40), (4, 2)] {
        known.share(waited(at, waiters)).unwrap();
    }
    let kept = known.judge(ANYBODY).participants.shared_waits;
    let mut counted: Vec<_> = kept.iter().map(|wait| (wait.observed_at.clone(), wait.by_type[0].waiters)).collect();
    counted.sort();
    assert_eq!(counted, [(minute(0), 3), (minute(2), 40), (minute(4), 2)]);
}

#[test]
fn a_moment_with_more_digits_is_no_earlier_one() {
    let at = |at: &str| culprit_protocol::derived_diagnosis::participants::DerivedWhen::look(at);
    let (exact, a_little_later) = (at(FIRST), at("2026-11-13T11:00:00.1Z"));
    assert!(exact.in_order(&a_little_later).is_lt() && a_little_later.in_order(&exact).is_gt());
}

#[test]
fn a_running_task_is_proven_for_each_look_by_itself() {
    let ran = |at: u32| {
        let proof = proven_for(look(&minute(at)), native("s"), DerivedStatementProof::RunningTask);
        case([with(polled("61", Role::HeadBlocker, at, false), proof)])
    };
    let kept = judged((0..9).map(ran));
    let named = kept.participants.entries[0].statements.iter().find_map(|known| match known {
        Statement::Responsible { statement } => Some(statement.relations().to_vec()),
        _ => None,
    });
    let times: Vec<_> = named.unwrap().into_iter().map(|relation| relation.when).collect();
    assert_eq!(times, [look(&minute(0)).when, look(&minute(8)).when]);
    assert_eq!(kept.verdict.status, Status::StatementConfirmed);
}
