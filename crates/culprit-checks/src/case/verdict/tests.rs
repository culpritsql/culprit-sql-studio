use super::{MOST_REASONS, Waits};
use crate::{
    blocking::made_up_engine::{self, ANYBODY},
    case::{
        Case, JudgedCase, Role, Status,
        holders::tests::{amount, likely},
        tests::{
            FIRST, LATER, OWN_TRANSACTION, affected, case, edge, head, job_of, native, part, responsible, saved, seen,
            sql, supported, with,
        },
        who, words,
    },
};
use culprit_model::{
    Counter, NativeIdentity,
    derived_diagnosis::{DerivedPartKind, DerivedWaitBasis},
    finding::Confidence,
    message,
    plan::ActivityClient,
};
use culprit_protocol::blocking::{ClientWait, Contended, KnownClient};
use culprit_protocol::derived_diagnosis::{
    participants::{
        DerivedActor, DerivedEndCount, DerivedHolding, DerivedPartProof, DerivedParticipant,
        DerivedParticipantStatement as Statement, DerivedSharedWait, DerivedSightingWait, DerivedStatement,
        DerivedStatementProof, DerivedUnproven, DerivedWaitCount, DerivedWhen, ResponsiblePart,
    },
    responsibility::{NamedSession, Responsibility, SeenSession, SeenStatement, StatementEvidence, Suspect, WhenItRan},
};
use culprit_protocol::{
    DiagnosticEvidenceRef, EvidenceOrigin,
    activity::{CountedWaiters, UnknownWaitOwner},
};

fn waited(session: &str, at: &str, elapsed_ms: Option<u64>) -> DerivedParticipant {
    let mut entry = seen(session, Role::Affected, at, Some(true));
    let elapsed_ms = elapsed_ms.map(Counter::new);
    entry.sightings[0].wait = Some(DerivedSightingWait { wait_type: None, resources: vec![], elapsed_ms });
    entry
}

/// How many waited at once, the longest wait, and the score.
fn cost(case: &Case) -> (Option<u32>, Option<u64>, f64) {
    let found = Waits::of(&case.participants, Default::default(), None, &[]).impact;
    let waiting = found.waiting.as_ref();
    (waiting.map(|one| one.requests), waiting.and_then(|one| one.longest_ms).map(Counter::get), found.score.round())
}

/// The server counted so many who waited for this head.
fn counted(mut head: DerivedParticipant, at_least: u32, longest_ms: Option<u64>) -> DerivedParticipant {
    head.sightings[0].waiters = Some(CountedWaiters { at_least, longest_ms: longest_ms.map(Counter::new) });
    head
}

/// The server counted these for one memory page, each number under a wait type of its own.
fn shared(waiters: &[u32]) -> DerivedSharedWait {
    DerivedSharedWait {
        observed_at: FIRST.into(),
        waited_for: Contended::Resource(culprit_model::wait_resources::ObservedWaitResource {
            kind: culprit_model::wait_resources::WaitResourceKind::MemoryPage,
            native: culprit_model::NativeIdentity::new("7"),
        }),
        object: None,
        object_kind: None,
        being_changed: None,
        object_seen_at: None,
        by_type: waiters.iter().map(|n| DerivedWaitCount { wait_type: "shared".into(), waiters: *n }).collect(),
        longest_ms: Some(Counter::new(3_000)),
        evidence: vec![made_up_engine::receipt(&made_up_engine::request("75"))],
    }
}

fn headline(judged: &JudgedCase) -> Option<String> {
    judged.verdict.headline.as_ref().map(saved)
}

#[test]
fn the_waiting_of_one_moment_is_added_up_and_five_minutes_are_the_most_that_counts() {
    assert_eq!(cost(&case([waited("75", FIRST, Some(3_000))])), (Some(1), Some(3_000), 10.0));
    let two = case([waited("75", FIRST, Some(1_000)), waited("76", FIRST, Some(2_000))]);
    assert_eq!(cost(&two), (Some(2), Some(2_000), 10.0));
    // The same wait at the next look has only become longer.
    let mut later = waited("75", FIRST, Some(1_000));
    later.sightings.extend(waited("75", LATER, Some(3_000)).sightings);
    assert_eq!(cost(&case([later])), (Some(1), Some(3_000), 10.0));
    assert_eq!(cost(&case([waited("75", FIRST, Some(300_000))])).2, 100.0);
    assert_eq!(cost(&case([waited("75", FIRST, Some(900_000))])).2, 100.0);
    assert!(cost(&case([waited("75", FIRST, Some(299_000))])).2 >= 99.0);
}

#[test]
fn a_wait_that_nobody_measured_is_no_short_wait() {
    let unmeasured = case([waited("75", FIRST, None)]);
    assert_eq!(cost(&unmeasured), (Some(1), None, 22.0));
    assert_eq!(cost(&case([waited("75", FIRST, Some(0))])), (Some(1), Some(0), 0.0));
    assert_eq!(cost(&case([head("61")])), (None, None, 22.0));
}

#[test]
fn a_request_with_several_edges_in_one_moment_waited_once() {
    let mut blocked = case([affected("75"), head("61"), head("62")]);
    for (blocker, elapsed_ms) in [("61", 3_000), ("62", 2_000)] {
        blocked.connect(edge("75", blocker, elapsed_ms)).unwrap();
    }
    assert_eq!(cost(&blocked), (Some(1), Some(3_000), 10.0));
    let mut chain = case([affected("75"), seen("70", Role::IntermediateBlocker, FIRST, Some(true)), head("61")]);
    chain.connect(edge("75", "70", 1_000)).unwrap();
    chain.connect(edge("70", "61", 2_000)).unwrap();
    assert_eq!(cost(&chain), (Some(2), Some(2_000), 10.0), "who blocks and waits is held up as well");
}

#[test]
fn the_moment_with_most_waiters_is_told_and_the_worst_one_is_scored() {
    let mut entry = waited("75", FIRST, Some(1_000));
    entry.sightings.extend(waited("75", LATER, Some(12_000)).sightings);
    let crowd = case([entry, waited("76", FIRST, Some(500))]);
    let found = Waits::of(&crowd.participants, Default::default(), None, &[]).impact;
    let waiting = found.waiting.unwrap();
    assert_eq!((waiting.observed_at.as_str(), waiting.requests), (FIRST, 2));
    assert_eq!((waiting.longest_ms, found.score.round()), (Some(Counter::new(12_000)), 20.0));
}

#[test]
fn waits_of_one_page_count_everybody_and_nobody_twice() {
    let mut page = case([waited("75", FIRST, Some(1_000)), waited("76", FIRST, Some(1_000))]);
    page.share(shared(&[3, 4])).unwrap();
    assert_eq!(cost(&page), (Some(7), Some(3_000), 10.0));
    let mut few = case([waited("75", FIRST, Some(1_000)), waited("76", FIRST, Some(1_000))]);
    few.share(shared(&[1])).unwrap();
    assert_eq!(cost(&few), (Some(2), Some(3_000), 10.0));
}

/// The server counted everybody who waits, or named them without the one they wait for.
#[test]
fn a_long_queue_says_how_many_wait_and_why_nobody_knows_who_has_the_lock() {
    let counted = |reason, waiters: u32, longest_ms: Option<u64>| {
        let mut queue = Case::default();
        let evidence = vec![made_up_engine::receipt(&made_up_engine::request("75"))];
        queue
            .share(DerivedSharedWait {
                observed_at: FIRST.into(),
                waited_for: Contended::Unnamed(reason),
                object: None,
                object_kind: None,
                being_changed: None,
                object_seen_at: None,
                by_type: vec![DerivedWaitCount { wait_type: "ROW_LOCK".into(), waiters }],
                longest_ms: longest_ms.map(Counter::new),
                evidence,
            })
            .unwrap();
        queue.judge(ANYBODY)
    };
    let judged = counted(UnknownWaitOwner::LongQueue, 480, Some(12_000));
    assert_eq!(judged.verdict.status, Status::Unestablished);
    let said = headline(&judged).unwrap();
    assert_eq!(said, "480 sessions wait for a lock. The longest had waited 12.0 s. Who has the lock isn't known.");
    let not_asked = "So many sessions waited that asking the server who had the lock would have made everybody else wait \
                     too. Culprit doesn't ask then.";
    let reasons =
        |judged: &JudgedCase| judged.verdict.confidence.reasons.iter().map(ToString::to_string).collect::<Vec<_>>();
    assert!(reasons(&judged).iter().any(|reason| reason == not_asked), "{:?}", reasons(&judged));

    let judged = counted(UnknownWaitOwner::LongQueueAndNoRight, 480, None);
    assert_eq!(headline(&judged).unwrap(), "480 sessions wait for a lock. Who has it isn't known.");
    let no_right = "this login may not read it. The missing parts of this reading name the right that it needs.";
    let said = reasons(&judged);
    assert!(said.iter().any(|reason| reason.starts_with(not_asked) && reason.ends_with(no_right)), "{said:?}");
}

/// One of the requests whose rows nobody takes.
fn of_client(session: &str, application: &str, host: &str, statement: &str) -> DerivedParticipant {
    let mut entry = waited(session, FIRST, Some(1_900));
    // The row of the fixture runs a statement of its own.
    entry.statements = vec![Statement::Suffered {
        statement: DerivedStatement { identity: Some(native(statement)), ..DerivedStatement::new(sql("SELECT 1")) },
    }];
    entry.client = Some(ActivityClient {
        application: Some(application.into()),
        user: Some("shop".into()),
        host: Some(host.into()),
    });
    entry
}

#[test]
fn a_case_about_a_client_says_which_name_its_connections_give_and_from_which_hosts_they_came() {
    let told = |client: &KnownClient, waiters: u32, entries: Vec<DerivedParticipant>| {
        let mut untaken = case(entries);
        let evidence = vec![made_up_engine::receipt(&made_up_engine::request("75"))];
        let client = ClientWait { wait_type: "SENDS_ROWS".into(), client: client.clone() };
        untaken
            .share(DerivedSharedWait {
                observed_at: FIRST.into(),
                waited_for: Contended::Client(client),
                object: None,
                object_kind: None,
                being_changed: None,
                object_seen_at: None,
                by_type: vec![DerivedWaitCount { wait_type: "SENDS_ROWS".into(), waiters }],
                longest_ms: None,
                evidence,
            })
            .unwrap();
        let judged = untaken.judge(ANYBODY);
        assert_eq!(judged.verdict.status, Status::Unestablished, "the client, its host or the network can be slow");
        assert_eq!(judged.verdict.impact.waiting.as_ref().unwrap().requests, waiters);
        headline(&judged).unwrap()
    };
    let shop = KnownClient::Program { login: "shop".into(), application: "shop-api".into() };
    let of = |session: &str, host: &str| of_client(session, "shop-api", host, "s");
    let others = "480 requests with the application name shop-api waited at the same moment because their clients \
                  didn't take the rows.";
    // Somebody who waits for a lock of the client isn't one of its requests.
    let two = vec![of("75", "app-1"), of("76", "app-2"), of("77", "app-1"), of_client("78", "reports", "app-9", "t")];
    assert_eq!(told(&shop, 480, two), format!("{others} The connections came from app-1 and app-2."));
    let five = (1..=5).map(|id| of(&(74 + id).to_string(), &format!("app-{id}"))).collect();
    let more = "The connections came from app-1, app-2, app-3 and 2 more.";
    assert_eq!(told(&shop, 480, five), format!("{others} {more}"));
    // Two programs can both give the name of their driver. The answer doesn't call them one application.
    let programs = vec![of("75", "app-1"), of_client("76", "shop-api", "app-2", "t")];
    let both = "The connections came from app-1 and app-2. The requests ran at least 2 different statements.";
    assert_eq!(told(&shop, 480, programs), format!("{others} {both}"));
    let alone = "1 request with the application name shop-api waited because its client didn't take the rows.";
    assert_eq!(told(&shop, 1, vec![of("75", "")]), alone, "the server doesn't know the host");

    let unnamed = KnownClient::Statement { id: NativeIdentity::new("s") };
    let mut entry = of_client("75", "", "app-1", "s");
    entry.client.as_mut().unwrap().application = None;
    assert_eq!(
        told(&unnamed, 3, vec![entry]),
        "3 requests with the same statement waited at the same moment because their client didn't take the rows. It \
         isn't known which application that is. The connections came from app-1."
    );
}

#[test]
fn a_cut_case_says_that_more_of_them_waited() {
    let judged = |n: u32| {
        let judged = case((0..n).map(|at| waited(&(100 + at).to_string(), FIRST, Some(1_000)))).judge(ANYBODY);
        let waiting = judged.verdict.impact.waiting.unwrap();
        (waiting.requests, waiting.at_least)
    };
    assert_eq!(judged(32), (32, false));
    assert_eq!(judged(40), (40, false), "they were counted before some of them were left out");
}

/// A list of the server says that they did what can be the reason, so they are named, and never as the ones who did it.
#[test]
fn whoever_only_likely_had_a_part_is_named_and_not_called_responsible() {
    let likely = |name: &str| {
        let evidence = vec![made_up_engine::receipt(&made_up_engine::request("75"))];
        ResponsiblePart::new(DerivedPartKind::Login, name, DerivedPartProof::Likely, evidence).unwrap()
    };
    let blaming = |mut case: Case, parts: &[ResponsiblePart]| {
        parts.iter().for_each(|part| case.blame(part.clone()).unwrap());
        case.judge(ANYBODY).verdict
    };
    let two = blaming(case([affected("75")]), &[likely("shop"), likely("batch")]);
    assert_eq!((two.status, two.confidence.level), (Status::CandidatesOnly, Confidence::Medium));
    assert_eq!(two.headline.unwrap().render(), "The login shop likely had a part in it.");
    let reasons: Vec<_> = two.confidence.reasons.iter().map(|reason| reason.message().render()).collect();
    assert_eq!(reasons, ["Who or what likely had a part in it is known. Nothing confirms that it was the reason."]);
    // Whoever is known comes first, and so does a part that is proven.
    let known = blaming(case([head("61")]), &[likely("shop")]);
    assert_eq!(known.status, Status::ActorOnly);
    assert!(known.headline.unwrap().render().contains("61"));
    let proven = part(DerivedPartKind::ServiceLimit, DerivedPartProof::ReachedLimit);
    let limit = blaming(case([affected("75")]), &[likely("shop"), proven]);
    assert_eq!((limit.status, limit.confidence.level), (Status::PartConfirmed, Confidence::High));
    assert!(limit.headline.unwrap().render().starts_with("A limit of the service is responsible"));
}

#[test]
fn how_sure_the_answer_is_follows_what_is_proven() {
    let transaction = with(head("61"), responsible(native("s"), OWN_TRANSACTION));
    let mut by_job = case([head("61")]);
    by_job.blame(job_of("61")).unwrap();
    let cases = [
        (case([transaction]), Status::StatementConfirmed, Confidence::High),
        (by_job, Status::PartConfirmed, Confidence::High),
        (case([with(head("61"), supported("s"))]), Status::CandidatesOnly, Confidence::Medium),
        (case([head("61")]), Status::ActorOnly, Confidence::Medium),
        (case([affected("75")]), Status::Unestablished, Confidence::Low),
    ];
    for (case, status, level) in cases {
        let verdict = case.judge(ANYBODY).verdict;
        assert_eq!((verdict.status, verdict.confidence.level), (status, level));
        let first = verdict.confidence.reasons[0].message();
        assert_eq!(first.render(), crate::case::words::status(status).render());
    }
}

/// Its measured work makes a statement responsible for this work. In the same case, others can still have waited for it.
#[test]
fn a_statement_with_measured_work_is_responsible_for_that_and_the_answer_says_what_it_leaves_open() {
    let worked = || {
        let work = responsible(native("w"), DerivedStatementProof::MeasuredWork);
        with(seen("61", Role::Contributor, FIRST, Some(false)), work)
    };
    let said = |case: Case| {
        let verdict = case.judge(ANYBODY).verdict;
        assert_eq!((verdict.status, verdict.confidence.level), (Status::StatementConfirmed, Confidence::High));
        verdict.confidence.reasons.iter().map(|reason| reason.text().to_owned()).collect::<Vec<_>>()
    };
    let work = "The statement that did this work is known. It is responsible for this work, which the server measured.";
    let nobody_waited = "That doesn't say that others had to wait because of it.";
    assert_eq!(said(case([worked()])), [work, nobody_waited]);

    let mut at_a_page = case([worked()]);
    at_a_page.share(shared(&[12])).unwrap();
    let by_the_server = case([counted(worked(), 3, None)]);
    // The server ended its request, and nobody had looked at whether it waited.
    let ended = case([worked(), seen("75", Role::Ended, FIRST, None)]);
    for others in [
        case([worked(), waited("75", FIRST, Some(3_000))]),
        case([worked(), affected("75")]),
        at_a_page,
        by_the_server,
        ended,
    ] {
        let said = said(others);
        assert_eq!(said[0], work);
        assert!(!said.iter().any(|sentence| sentence == nobody_waited), "somebody waited: {said:?}");
    }

    let lock = said(case([with(head("61"), responsible(native("s"), OWN_TRANSACTION))]));
    assert_eq!(lock[0], "The responsible statement is known.");
    assert!(lock[1].starts_with("This statement is responsible."), "others waited for it: {lock:?}");
}

/// A session that wrote much of a log or keeps old rows had a part in it. Whether it is the reason isn't known.
#[test]
fn a_session_that_only_contributed_is_never_called_responsible() {
    let first = |entries: Vec<DerivedParticipant>| {
        let verdict = case(entries).judge(ANYBODY).verdict;
        assert_eq!((verdict.status, verdict.confidence.level), (Status::ActorOnly, Confidence::Medium));
        verdict.confidence.reasons[0].text().to_owned()
    };
    let contributed = |id: &str| seen(id, Role::Contributor, FIRST, Some(false));
    let one = first(vec![contributed("61")]);
    assert_eq!(one, "One session is known to have contributed. Which of its statements did isn't known.");
    let two = first(vec![contributed("61"), contributed("62")]);
    assert_eq!(two, "2 sessions are known to have contributed. Which of their statements did isn't known.");
    let known = crate::case::words::status(Status::ActorOnly).render();
    let mut both = contributed("61");
    both.roles[0].roles.insert(Role::Holder);
    for named in [vec![head("61")], vec![head("61"), contributed("62")], vec![both]] {
        assert_eq!(first(named), known);
    }
}

/// The server had counted 40, and the list has room for a few. That number belongs to one look and to what they did there.
#[test]
fn a_count_of_contributors_is_told_only_for_the_look_at_which_they_were_seen() {
    for (role, at, said) in [
        (Role::Contributor, FIRST, "40 sessions are known to have contributed."),
        (Role::Contributor, LATER, "One session is known to have contributed."),
        (Role::Holder, FIRST, "One session is known to have contributed."),
    ] {
        let known = seen("61", Role::Contributor, FIRST, Some(false)).holding(amount(1_812));
        let mut found = case([known, seen("62", role, at, Some(false)).holding(likely(900))]);
        found.participants.counted_ends = vec![DerivedEndCount {
            when: DerivedWhen::look(at),
            role,
            count: 40,
            together: None,
            at_least: false,
            most_unlisted: None,
        }];
        let reasons = found.judge(ANYBODY).verdict.confidence.reasons;
        assert!(reasons[0].text().starts_with(said), "{role:?} at {at}: {}", reasons[0].text());
    }
}

/// A view can show a crowd at one page without any of the sessions in it. It's still one look and no total.
#[test]
fn a_crowd_without_a_session_is_one_look_as_well() {
    let on_screen = |mut receipt: DiagnosticEvidenceRef| {
        receipt.origin = EvidenceOrigin::LiveView;
        receipt
    };
    let mut work = DerivedParticipant::new(None, DerivedWhen::look(FIRST), [Role::Contributor]);
    work.statements.push(responsible(native("w"), DerivedStatementProof::MeasuredWork));
    work.evidence = vec![on_screen(made_up_engine::receipt(&made_up_engine::request("61")))];
    let says = |case: Case, sentence: &str| {
        let reasons = case.judge(ANYBODY).verdict.confidence.reasons;
        reasons.iter().any(|reason| reason.text().starts_with(sentence))
    };
    let alone = || case([work.clone()]);
    let mut at_a_page = alone();
    at_a_page.share(shared(&[12])).unwrap();
    assert!(says(alone(), "One scan has only the totals"));
    assert!(says(at_a_page, "This is one look at the server."));
}

/// Most of those who have memory for a query are running. Nothing in the answer blames them, but it names them at once.
#[test]
fn whoever_had_some_of_what_ran_short_is_named_if_nobody_held_the_others_up() {
    let had = |id: &str, kib| seen(id, Role::Contributor, FIRST, Some(false)).holding(amount(kib));
    let waiting = waited("75", FIRST, Some(3_000));
    let two = headline(&case([had("61", 1_812), had("62", 600), waiting.clone()]).judge(ANYBODY)).unwrap();
    assert!(two.contains("61") && two.contains("62"), "{two}");
    let said =
        " had some of what 1 request waited for. The longest had waited 3.0 s. Together they held 2.4 MB of 1.0 GB.";
    assert!(two.ends_with(said), "{two}");
    let alone = headline(&case([had("61", 1_812)]).judge(ANYBODY)).unwrap();
    assert!(alone.ends_with(" had some of what ran short. It held 1.8 MB of 1.0 GB."), "{alone}");
    // Who only wrote much of a log has no measured part of it.
    let unmeasured = seen("63", Role::Contributor, FIRST, Some(false));
    assert_eq!(headline(&case([unmeasured, waiting.clone()]).judge(ANYBODY)), None);
    // Somebody who stands still has to act, however little it holds.
    let idle = seen("64", Role::Holder, FIRST, Some(false)).holding(amount(600));
    let held = headline(&case([had("61", 1_812), idle, waiting]).judge(ANYBODY)).unwrap();
    assert!(held.contains("64") && !held.contains("61") && held.contains("kept 1 request waiting"), "{held}");
}

/// The poll saw one session with the memory. When the next read came, another one had it.
#[test]
fn whoever_was_seen_with_it_at_another_time_only_stays_in_the_answer() {
    let had = |id: &str, at, kib| seen(id, Role::Contributor, at, Some(false)).holding(amount(kib));
    let waiting = |at| waited("75", at, Some(3_000));
    let mut both = case([had("61", FIRST, 1_812), waiting(FIRST)]);
    both.merge(case([had("62", LATER, 1_812), waiting(LATER)]).participants).unwrap();
    let judged = both.judge(ANYBODY);
    let said = headline(&judged).unwrap();
    let (now, before) = said.split_once(" Session 61").expect("the one of the poll stays");
    assert!(now.contains("Session 62") && before.contains(" had some of it at "), "{said}");
    let seen_at = |id: &str| judged.participants.get(id).unwrap().sightings[0].observed_at.clone();
    assert_eq!((seen_at("61"), seen_at("62")), (FIRST.to_owned(), LATER.to_owned()));
    // Two had it at the time of the poll, so the answer names both.
    let mut three = case([had("61", FIRST, 1_812), had("63", FIRST, 1_812), waiting(FIRST)]);
    let at_work = (64..67).map(|id| had(&id.to_string(), LATER, 1_812));
    three.merge(case(at_work.chain([waiting(LATER), waited("76", LATER, Some(3_000))])).participants).unwrap();
    let said = headline(&three.judge(ANYBODY)).unwrap();
    let (_, before) = said.split_once(" Session 61").expect("the first one of the poll stays");
    assert!(before.contains("Session 63") && before.contains(" had some of it at "), "{said}");
    // The next read confirms the first one.
    let mut same = case([had("61", FIRST, 1_812), waiting(FIRST)]);
    same.merge(case([had("61", LATER, 1_812), waiting(LATER)]).participants).unwrap();
    let said = headline(&same.judge(ANYBODY)).unwrap();
    assert!(!said.contains(" at "), "{said}");
}

/// The server doesn't name the queue, so the answer says what it's based on, and never that it's known.
#[test]
fn whoever_only_likely_had_some_of_it_is_named_with_the_reason_and_not_as_known() {
    let had = |id: &str, role, held| seen(id, role, FIRST, Some(false)).holding(held);
    let waiting = |at| waited("75", at, Some(3_000));
    let words = |judged: &JudgedCase| {
        let verdict = &judged.verdict;
        assert_eq!((verdict.status, verdict.confidence.level), (Status::ActorOnly, Confidence::Medium));
        let reasons = verdict.confidence.reasons.iter().map(|reason| reason.text().to_owned()).collect::<Vec<_>>();
        (headline(judged).unwrap(), reasons.join(" "))
    };
    let certain = "is likely, not certain.";
    let is_likely = |(said, reasons): &(String, String)| {
        assert!(said.contains("61") && said.contains(certain), "{said}");
        assert!(reasons.contains("likely contributed") && reasons.contains("Culprit concluded it"), "{reasons}");
        assert!(!reasons.contains("known to have") && !reasons.contains("Who is responsible is known"), "{reasons}");
    };
    is_likely(&words(&case([had("61", Role::Contributor, likely(1_812)), waiting(FIRST)]).judge(ANYBODY)));
    // Also if it keeps the memory because its client doesn't take the rows.
    is_likely(&words(&case([had("61", Role::Holder, likely(1_812)), waiting(FIRST)]).judge(ANYBODY)));
    let (said, reasons) = words(&case([had("61", Role::Contributor, amount(1_812)), waiting(FIRST)]).judge(ANYBODY));
    assert!(!said.contains(certain) && !reasons.contains("likely"), "{said} {reasons}");

    // At the next look the server named the queue. That answer comes first, and the other one stays with its time.
    let mut both = case([had("61", Role::Contributor, likely(9_000)), waiting(FIRST)]);
    let named = seen("62", Role::Contributor, LATER, Some(false)).holding(amount(1_812));
    both.merge(case([named, waiting(LATER)]).participants).unwrap();
    let (said, reasons) = words(&both.judge(ANYBODY));
    let (now, before) = said.split_once(" Session 61").expect("the first one stays");
    assert!(now.contains("Session 62") && !now.contains(certain), "{said}");
    assert!(before.contains(" likely had some of it at "), "{said}");
    assert!(reasons.contains("One session is known to have contributed"), "{reasons}");
}

/// Two sessions write to the same table, and a row of one of them is in the way.
#[test]
fn of_several_at_the_same_object_each_is_named_and_none_is_called_the_one() {
    let there = |id: &str| seen(id, Role::Contributor, FIRST, Some(false)).holding(DerivedHolding::OnAffectedObject);
    let judged = |sessions: &[&str]| {
        let judged = case(sessions.iter().copied().map(there).collect::<Vec<_>>()).judge(ANYBODY);
        assert_eq!((judged.verdict.status, judged.verdict.confidence.level), (Status::ActorOnly, Confidence::Medium));
        assert_eq!(judged.participants.entries.len(), sessions.len(), "nobody is left out");
        for entry in &judged.participants.entries {
            let part: Vec<_> = words::part_in_case(entry).iter().map(|said| said.render()).collect();
            assert_eq!(
                part,
                ["It was at work on the same object at that time. Nothing proves that the trouble there came from it."]
            );
        }
        let reasons = &judged.verdict.confidence.reasons;
        reasons.iter().map(|reason| reason.text().to_owned()).collect::<Vec<_>>()
    };
    let why = "The server shows who was at work on the same object at that time. It doesn't say who caused the trouble there.";
    assert_eq!(
        judged(&["61"]),
        ["One session likely contributed. Which of its statements did isn't known.", why],
        "the amount of nobody is told"
    );
    assert_eq!(judged(&["61", "62"]), ["One of these 2 sessions likely contributed. Which one isn't known.", why]);
}

#[test]
fn the_reasons_name_what_speaks_for_a_statement_and_why_a_proof_is_missing() {
    let reasons = |entry: DerivedParticipant| case([entry]).judge(ANYBODY).verdict.confidence.reasons;
    let current = reasons(head("61"));
    assert_eq!(current.len(), 1, "what it runs now is no reason: {current:?}");
    let said = reasons(with(head("61"), supported("s")).unproven_because(DerivedUnproven::Ended));
    assert!(said.len() > 2 && said.len() <= MOST_REASONS, "{said:?}");
    let ended = crate::case::words::unproven(&DerivedUnproven::Ended).render();
    assert_eq!(said.last().unwrap().text(), ended);
    // Many heads with the same reasons are told once, and never more than six sentences.
    let heads = (0..9).map(|at| with(head(&(61 + at).to_string()), supported("s")));
    let many = case(heads).judge(ANYBODY).verdict.confidence.reasons;
    assert!(many.len() <= MOST_REASONS, "{many:?}");
    let mut once: Vec<_> = many.iter().map(|reason| reason.text()).collect();
    once.dedup();
    assert_eq!(once.len(), many.len());
}

#[test]
fn the_headline_names_who_kept_others_waiting_and_how_long() {
    let mut blocked = case([head("61"), affected("75")]);
    blocked.connect(edge("75", "61", 40_000)).unwrap();
    let said = headline(&blocked.judge(ANYBODY)).unwrap();
    assert!(said.contains("Session 61 kept 1 request waiting") && said.contains("40"), "{said}");
    let unmeasured = case([head("61"), waited("75", FIRST, None)]).judge(ANYBODY);
    assert!(headline(&unmeasured).unwrap().ends_with("kept 1 request waiting."), "{unmeasured:?}");
    let holder = case([seen("61", Role::Holder, FIRST, Some(false))]).judge(ANYBODY);
    assert_eq!(headline(&holder).unwrap(), "Others waited for Session 61.");
    assert_eq!(headline(&case([affected("75")]).judge(ANYBODY)), None);
}

/// The statement is proven for the first look, and that one is named first. The wait went on after it.
#[test]
fn the_longest_wait_of_all_looks_is_told_and_never_that_of_somebody_else() {
    let two_looks = |later_head: &str| {
        let mut blocked =
            case([with(head("61"), responsible(native("s"), OWN_TRANSACTION)), waited("75", FIRST, Some(4_000))]);
        blocked.merge(case([seen(later_head, Role::HeadBlocker, LATER, Some(false))]).participants).unwrap();
        blocked.merge(case([waited("75", LATER, Some(300_000))]).participants).unwrap();
        headline(&blocked.judge(ANYBODY)).unwrap()
    };
    assert_eq!(two_looks("61"), "Session 61 kept 1 request waiting. The longest had waited 5 min.");
    assert_eq!(two_looks("62"), "Session 61 kept 1 request waiting. The longest had waited 4.0 s.");
}

/// A poll sees three waiters. The question after it follows one of them to the blocker and proves its statement.
#[test]
fn a_question_that_followed_one_waiter_never_makes_the_others_disappear() {
    let two_looks = |blocker_of_the_poll: &str| {
        let others = [waited("76", FIRST, Some(3_000)), waited("77", FIRST, Some(2_000))];
        let mut polled = case(others.into_iter().chain([affected("75"), head(blocker_of_the_poll)]));
        polled.connect(edge("75", blocker_of_the_poll, 4_000)).unwrap();
        let named = with(seen("61", Role::HeadBlocker, LATER, Some(false)), responsible(native("s"), OWN_TRANSACTION));
        polled.merge(case([named, waited("75", LATER, Some(9_000))]).participants).unwrap();
        let judged = polled.judge(ANYBODY);
        (headline(&judged).unwrap(), judged.verdict.impact.waiting.unwrap().requests)
    };
    let all = "Session 61 kept 3 requests waiting. The longest had waited 9.0 s.";
    assert_eq!(two_looks("61"), (all.into(), 3), "the sentence says the same number as the field");
    // Somebody else held them up at the poll. The three are told as waiting for that one, never for session 61.
    let other = "Session 62 kept 3 requests waiting. The longest had waited 4.0 s.";
    assert_eq!(two_looks("62"), (other.into(), 3));
}

#[test]
fn a_blocker_that_may_have_waited_itself_is_named_with_that_doubt() {
    let judged =
        case([seen("61", Role::LastKnownBlocker, FIRST, None), waited("75", FIRST, Some(2_000))]).judge(ANYBODY);
    assert_eq!(judged.verdict.status, Status::Unestablished);
    let said = headline(&judged).unwrap();
    assert!(said.contains("Session 61") && said.contains("isn't known"), "{said}");
    let known = case([seen("61", Role::LastKnownBlocker, FIRST, None), head("62"), waited("75", FIRST, Some(2_000))])
        .judge(ANYBODY);
    let said = headline(&known).unwrap();
    assert!(said.contains("Session 62") && !said.contains("Session 61"), "{said}");
}

#[test]
fn a_headline_names_three_and_counts_the_rest() {
    let named = |n: usize| {
        let heads = (0..n).map(|at| head(&(61 + at).to_string()));
        headline(&case(heads.chain([waited("75", FIRST, None)])).judge(ANYBODY)).unwrap()
    };
    let three = named(3);
    assert!(three.contains("Session 63") && !three.contains("more"), "{three}");
    let five = named(5);
    assert!(five.contains("2 more") && !five.contains("Session 64"), "{five}");
}

#[test]
fn a_responsible_part_is_the_headline_before_its_worker() {
    let mut job = case([head("61")]);
    job.blame(job_of("61")).unwrap();
    assert!(headline(&job.judge(ANYBODY)).unwrap().contains("nightly"));
    let mut limit = case([affected("75")]);
    limit.blame(part(DerivedPartKind::ServiceLimit, DerivedPartProof::ReachedLimit)).unwrap();
    assert!(headline(&limit.judge(ANYBODY)).unwrap().contains("nightly"));
}

/// Its check or its signal has to say what is missing. "Nobody knows" alone helps nobody.
#[test]
fn as_long_as_nobody_is_known_the_declared_sentence_says_what_is_missing() {
    let said = |entries: Vec<DerivedParticipant>, rule: Responsibility| -> Vec<String> {
        let reasons = case(entries).judge(rule).verdict.confidence.reasons;
        reasons.iter().map(|reason| reason.text().to_owned()).collect()
    };
    let missing = message!("view.case.who.lock").render();
    let unknown = said(vec![affected("75")], who::LOCK_HOLDER);
    assert_eq!(unknown, [words::status(Status::Unestablished).render(), missing.clone()]);
    let known = said(vec![affected("75"), head("61")], who::LOCK_HOLDER);
    assert!(!known.contains(&missing), "{known:?}");
    let nobody = Responsibility::Nobody { reason: || message!("view.case.who.deadlock") };
    assert_eq!(said(vec![affected("75")], nobody), [message!("view.case.who.deadlock").render()]);
    assert!(said(vec![affected("75")], Responsibility::ItsSubject).is_empty(), "its title names what has to change");
}

/// A sequence without numbers has to change itself. A reader who sees a low confidence would look for somebody else.
#[test]
fn a_title_that_names_what_has_to_change_is_no_uncertain_answer() {
    let level = |rule| case([]).judge(rule).verdict.confidence.level;
    assert_eq!(level(Responsibility::ItsSubject), Confidence::High);
    assert_eq!(level(who::LOCK_HOLDER), Confidence::Low, "somebody is responsible, and nobody knows who");
    assert_eq!(level(Responsibility::Nobody { reason: || message!("view.case.who.deadlock") }), Confidence::Low);
}

#[test]
fn what_nobody_declared_confirms_nothing() {
    const ONLY_WORK: Responsibility = who::MEASURED_STATEMENT;
    let proven = case([with(head("61"), responsible(native("61"), OWN_TRANSACTION))]);
    assert_eq!(proven.clone().judge(who::LOCK_HOLDER).verdict.status, Status::StatementConfirmed);
    let judged = proven.judge(ONLY_WORK);
    assert_eq!(judged.verdict.status, Status::ActorOnly);
    let [now, proven] = judged.participants.entries[0].statements.as_slice() else { panic!("{judged:?}") };
    assert!(matches!(now, Statement::Current { .. }));
    assert!(matches!(proven, Statement::Previous { .. }), "what it ran is still shown");
    let mut limit = case([affected("75")]);
    limit.blame(part(DerivedPartKind::ServiceLimit, DerivedPartProof::ReachedLimit)).unwrap();
    assert_eq!(limit.clone().judge(ANYBODY).verdict.status, Status::PartConfirmed);
    let judged = limit.judge(ONLY_WORK);
    assert_eq!((judged.verdict.status, judged.participants.parts.len()), (Status::Unestablished, 0));
}

/// Nobody waits for a session that only keeps old data, so it can't be told as the end of a wait.
#[test]
fn whoever_the_row_of_an_incident_names_is_responsible_with_the_program_and_the_whole_transaction() {
    const KEEPS_ROWS: Responsibility = Responsibility::OneOf {
        who: &[Suspect::Statement(StatementEvidence::StatementTransaction), Suspect::Session(Role::Retainer)],
        unknown: || message!("view.case.who.cleanup"),
    };
    let row = made_up_engine::receipt(&made_up_engine::request("61"));
    let judged = |ran: WhenItRan, rule| {
        let session = SeenSession {
            actor: DerivedActor::Activity(made_up_engine::idle_session::<()>("61").key),
            client: Some(ActivityClient { application: Some("nightly-report".into()), user: None, host: None }),
            state: None,
            native_state: None,
            database: None,
            transaction_age_ms: Some(Counter::new(1_800_000)),
            statement: Some(SeenStatement { identity: NativeIdentity::new("last"), ran, row: None }),
        };
        let named = NamedSession { role: Role::Retainer, session };
        case([DerivedParticipant::of_a_row(named, FIRST, row.clone(), None).unwrap()]).judge(rule)
    };
    let whole = judged(WhenItRan::WholeTransaction, KEEPS_ROWS);
    assert_eq!(whole.verdict.status, Status::StatementConfirmed);
    assert_eq!(headline(&whole).unwrap(), "Session 61 keeps the server from cleaning up.");
    let program = whole.participants.entries[0].client.as_ref().and_then(|client| client.application.as_deref());
    assert_eq!(program, Some("nightly-report"));
    let why = whole.verdict.confidence.reasons.iter().map(ToString::to_string).collect::<Vec<_>>();
    assert!(why.contains(&message!("view.case.proof.whole_transaction").render()), "{why:?}");
    for ran in [WhenItRan::Then, WhenItRan::Before] {
        assert_eq!(judged(ran, KEEPS_ROWS).verdict.status, Status::ActorOnly, "{ran:?} proves no statement");
    }
}

#[test]
fn those_whom_the_server_only_counted_are_part_of_the_cost_and_of_the_headline() {
    let nameless = case([counted(head("61"), 14, Some(40_000))]);
    assert_eq!(cost(&nameless), (Some(14), Some(40_000), cost(&case([waited("75", FIRST, Some(40_000))])).2));
    let judged = nameless.judge(ANYBODY);
    assert_eq!((judged.verdict.status, judged.verdict.confidence.level), (Status::ActorOnly, Confidence::Medium));
    assert!(judged.verdict.impact.waiting.as_ref().unwrap().at_least);
    let said = headline(&judged).unwrap();
    assert!(said.starts_with("Session 61 kept at least 14 requests waiting. The longest had waited 40"), "{said}");
    let untimed = headline(&case([counted(head("61"), 1, None)]).judge(ANYBODY)).unwrap();
    assert_eq!(untimed, "Session 61 kept at least 1 request waiting.");
}

/// The later look has everybody, and it can't say who else waited at the first one.
#[test]
fn a_look_that_missed_some_of_those_who_waited_never_states_an_exact_number() {
    let look = |misses_waiters| {
        let mut look = case([head("61"), waited("75", FIRST, Some(3_000))]);
        look.participants.misses_waiters = misses_waiters;
        look
    };
    let said = |judged: &JudgedCase| {
        (
            headline(judged).unwrap().contains("at least 1 request"),
            judged.verdict.impact.waiting.clone().unwrap().at_least,
        )
    };
    assert_eq!(said(&look(false).judge(ANYBODY)), (false, false));
    assert_eq!(said(&look(true).judge(ANYBODY)), (true, true));
    let mut both = look(true);
    both.merge(case([waited("75", LATER, Some(63_000))]).participants).unwrap();
    assert_eq!(said(&both.judge(ANYBODY)), (true, true));
}

#[test]
fn a_named_waiter_is_one_of_the_counted_ones_and_is_never_added_to_them() {
    let with_names = |count: u32, longest: u64| {
        let found = case([counted(head("61"), count, Some(longest)), waited("75", FIRST, Some(3_000)), affected("76")]);
        let found = found.judge(ANYBODY);
        let waiting = found.verdict.impact.waiting.clone().unwrap();
        (waiting.requests, waiting.longest_ms.unwrap().get(), waiting.at_least)
    };
    assert_eq!(with_names(14, 9_000), (14, 9_000, true));
    assert_eq!(with_names(1, 1_000), (2, 3_000, true));
    let nobody = case([counted(head("61"), 0, None), waited("75", FIRST, Some(3_000))]).judge(ANYBODY);
    assert!(!nobody.verdict.impact.waiting.as_ref().unwrap().at_least);
    assert!(headline(&nobody).unwrap().starts_with("Session 61 kept 1 request waiting"));
    assert_eq!(cost(&case([counted(head("61"), 0, None)])), (None, None, 22.0));
}

/// Its statement is known for certain. That the others waited for it isn't, so nobody calls it responsible.
#[test]
fn a_blocker_that_only_follows_from_the_others_is_never_more_than_supported() {
    let judged = |bases: &[DerivedWaitBasis], count: Option<u32>| {
        let end = with(head("61"), responsible(native("s"), OWN_TRANSACTION));
        let end = match count {
            Some(count) => counted(end, count, None),
            None => end,
        };
        let mut blocked = case([end, affected("75"), affected("76")]);
        for (waiter, basis) in ["75", "76"].into_iter().zip(bases) {
            blocked
                .connect(culprit_protocol::derived_diagnosis::participants::DerivedWaitEdge {
                    basis: *basis,
                    ..edge(waiter, "61", 2_000)
                })
                .unwrap();
        }
        let verdict = blocked.judge(ANYBODY).verdict;
        let reasons = verdict.confidence.reasons.iter().map(|reason| reason.message().render());
        let said = reasons.filter(|reason| reason.contains("didn't name the blocker of this wait itself")).count();
        (verdict.status, verdict.confidence.level, said)
    };
    use DerivedWaitBasis::{Concluded, EngineReported};
    let supported = (Status::CandidatesOnly, Confidence::Medium, 1);
    assert_eq!(judged(&[Concluded], None), supported);
    assert_eq!(judged(&[Concluded, Concluded], None), supported, "the same reason is told once");
    assert_eq!(judged(&[Concluded], Some(0)), supported);
    let confirmed = |said| (Status::StatementConfirmed, Confidence::High, said);
    assert_eq!(judged(&[Concluded, EngineReported], None), confirmed(1), "the server named it for one of them");
    assert_eq!(judged(&[Concluded], Some(1)), confirmed(1), "the server counted somebody who waits for it");
    assert_eq!((judged(&[EngineReported], None), judged(&[], None)), (confirmed(0), confirmed(0)));
}

/// The server's list can lack a lock, so the only one in it that can be in the way may be innocent.
#[test]
fn the_only_candidate_is_named_as_likely_and_nothing_about_it_is_called_known() {
    let judged = |statement: bool, bases: &[DerivedWaitBasis]| {
        let end = if statement { with(head("61"), responsible(native("s"), OWN_TRANSACTION)) } else { head("61") };
        let mut blocked = case([end, affected("75"), affected("76")]);
        for (waiter, basis) in ["75", "76"].into_iter().zip(bases) {
            blocked
                .connect(culprit_protocol::derived_diagnosis::participants::DerivedWaitEdge {
                    basis: *basis,
                    ..edge(waiter, "61", 2_000)
                })
                .unwrap();
        }
        let found = blocked.judge(ANYBODY);
        let said = headline(&found).unwrap();
        assert!(said.starts_with("Session 61 kept "), "{said}");
        let reasons = found.verdict.confidence.reasons.iter().map(|reason| reason.message().render());
        let explained = reasons.filter(|reason| reason.contains("a lock of Session 61, but not whether")).count();
        (found.verdict.status, found.verdict.confidence.level, said.contains("is likely, not certain"), explained)
    };
    use DerivedWaitBasis::{EngineReported, OnlyCandidate};
    assert_eq!(judged(false, &[OnlyCandidate]), (Status::Unestablished, Confidence::Low, true, 1));
    assert_eq!(judged(false, &[OnlyCandidate, OnlyCandidate]), (Status::Unestablished, Confidence::Low, true, 1));
    assert_eq!(judged(true, &[OnlyCandidate]), (Status::CandidatesOnly, Confidence::Medium, true, 1));
    let named_for_another = (Status::ActorOnly, Confidence::Medium, false, 1);
    assert_eq!(judged(false, &[OnlyCandidate, EngineReported]), named_for_another);
}
