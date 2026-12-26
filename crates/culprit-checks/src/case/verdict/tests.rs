use super::{MOST_NAMES, MOST_REASONS, Waits};
use crate::{
    blocking::made_up_engine,
    case::{
        Case, JudgedCase, Role, Status,
        tests::{
            FIRST, LATER, OWN_TRANSACTION, affected, case, edge, head, job_of, native, part, responsible, seen,
            supported, with,
        },
    },
};
use culprit_model::{Counter, derived_diagnosis::DerivedPartKind, finding::Confidence, i18n::Message};
use culprit_protocol::derived_diagnosis::participants::{
    DerivedPartProof, DerivedParticipant, DerivedSharedWait, DerivedSightingWait, DerivedUnproven, DerivedWaitCount,
};

fn waited(session: &str, at: &str, elapsed_ms: Option<u64>) -> DerivedParticipant {
    let mut entry = seen(session, Role::Affected, at, Some(true));
    let elapsed_ms = elapsed_ms.map(Counter::new);
    entry.sightings[0].wait = Some(DerivedSightingWait { wait_type: None, resources: vec![], elapsed_ms });
    entry
}

/// How many waited at once, the longest wait, and the score.
fn cost(case: &Case) -> (Option<u32>, Option<u64>, f64) {
    let found = Waits::of(&case.participants, Default::default(), None).impact;
    let waiting = found.waiting.as_ref();
    (waiting.map(|one| one.requests), waiting.and_then(|one| one.longest_ms).map(Counter::get), found.score.round())
}

fn headline(judged: &JudgedCase) -> Option<String> {
    judged.verdict.headline.as_ref().map(Message::render)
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
    let found = Waits::of(&crowd.participants, Default::default(), None).impact;
    let waiting = found.waiting.unwrap();
    assert_eq!((waiting.observed_at.as_str(), waiting.requests), (FIRST, 2));
    assert_eq!((waiting.longest_ms, found.score.round()), (Some(Counter::new(12_000)), 20.0));
}

#[test]
fn waits_of_one_page_count_everybody_and_nobody_twice() {
    let shared = |waiters: &[u32]| DerivedSharedWait {
        observed_at: FIRST.into(),
        resource: culprit_model::wait_resources::ObservedWaitResource {
            kind: culprit_model::wait_resources::WaitResourceKind::MemoryPage,
            native: culprit_model::NativeIdentity::new("7"),
        },
        object: None,
        object_kind: None,
        being_changed: None,
        object_seen_at: None,
        by_type: waiters.iter().map(|n| DerivedWaitCount { wait_type: "shared".into(), waiters: *n }).collect(),
        longest_ms: Some(Counter::new(3_000)),
        evidence: vec![made_up_engine::receipt(&made_up_engine::request("75"))],
    };
    let mut page = case([waited("75", FIRST, Some(1_000)), waited("76", FIRST, Some(1_000))]);
    page.share(shared(&[3, 4])).unwrap();
    assert_eq!(cost(&page), (Some(7), Some(3_000), 10.0));
    let mut few = case([waited("75", FIRST, Some(1_000)), waited("76", FIRST, Some(1_000))]);
    few.share(shared(&[1])).unwrap();
    assert_eq!(cost(&few), (Some(2), Some(3_000), 10.0));
}

#[test]
fn a_cut_case_says_that_more_of_them_waited() {
    let judged = |n: u32| {
        let judged = case((0..n).map(|at| waited(&(100 + at).to_string(), FIRST, Some(1_000)))).judge();
        let waiting = judged.verdict.impact.waiting.unwrap();
        (waiting.requests, waiting.at_least)
    };
    assert_eq!(judged(32), (32, false));
    assert_eq!(judged(40), (40, false), "they were counted before some of them were left out");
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
        let verdict = case.judge().verdict;
        assert_eq!((verdict.status, verdict.confidence.level), (status, level));
        let first = verdict.confidence.reasons[0].message();
        assert_eq!(first.render(), crate::case::words::status(status).render());
    }
}

/// A session that wrote much of a log or keeps old rows had a part in it. Whether it is the reason isn't known.
#[test]
fn a_session_that_only_contributed_is_never_called_responsible() {
    let first = |entries: Vec<DerivedParticipant>| {
        let verdict = case(entries).judge().verdict;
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

#[test]
fn the_reasons_name_what_speaks_for_a_statement_and_why_a_proof_is_missing() {
    let reasons = |entry: DerivedParticipant| case([entry]).judge().verdict.confidence.reasons;
    let current = reasons(head("61"));
    assert_eq!(current.len(), 1, "what it runs now is no reason: {current:?}");
    let said = reasons(with(head("61"), supported("s")).unproven_because(DerivedUnproven::Ended));
    assert!(said.len() > 2 && said.len() <= MOST_REASONS, "{said:?}");
    let ended = crate::case::words::unproven(&DerivedUnproven::Ended).render();
    assert_eq!(said.last().unwrap().text(), ended);
    // Many heads with the same reasons are told once, and never more than six sentences.
    let heads = (0..9).map(|at| with(head(&(61 + at).to_string()), supported("s")));
    let many = case(heads).judge().verdict.confidence.reasons;
    assert!(many.len() <= MOST_REASONS, "{many:?}");
    let mut once: Vec<_> = many.iter().map(|reason| reason.text()).collect();
    once.dedup();
    assert_eq!(once.len(), many.len());
}

#[test]
fn the_headline_names_who_kept_others_waiting_and_how_long() {
    let mut blocked = case([head("61"), affected("75")]);
    blocked.connect(edge("75", "61", 40_000)).unwrap();
    let said = headline(&blocked.judge()).unwrap();
    assert!(said.contains("Session 61 kept 1 request waiting") && said.contains("40"), "{said}");
    let unmeasured = case([head("61"), waited("75", FIRST, None)]).judge();
    assert!(headline(&unmeasured).unwrap().ends_with("kept 1 request waiting."), "{unmeasured:?}");
    let holder = case([seen("61", Role::Holder, FIRST, Some(false))]).judge();
    assert_eq!(headline(&holder).unwrap(), "Others waited for Session 61.");
    assert_eq!(headline(&case([affected("75")]).judge()), None);
}

#[test]
fn a_blocker_that_may_have_waited_itself_is_named_with_that_doubt() {
    let judged = case([seen("61", Role::LastKnownBlocker, FIRST, None), waited("75", FIRST, Some(2_000))]).judge();
    assert_eq!(judged.verdict.status, Status::Unestablished);
    let said = headline(&judged).unwrap();
    assert!(said.contains("Session 61") && said.contains("isn't known"), "{said}");
    let known =
        case([seen("61", Role::LastKnownBlocker, FIRST, None), head("62"), waited("75", FIRST, Some(2_000))]).judge();
    let said = headline(&known).unwrap();
    assert!(said.contains("Session 62") && !said.contains("Session 61"), "{said}");
}

#[test]
fn a_headline_names_three_and_counts_the_rest() {
    let named = |n: usize| {
        let heads = (0..n).map(|at| head(&(61 + at).to_string()));
        headline(&case(heads.chain([waited("75", FIRST, None)])).judge()).unwrap()
    };
    assert_eq!(MOST_NAMES, 3);
    let three = named(3);
    assert!(three.contains("Session 63") && !three.contains("more"), "{three}");
    let five = named(5);
    assert!(five.contains("2 more") && !five.contains("Session 64"), "{five}");
}

#[test]
fn a_responsible_part_is_the_headline_before_its_worker() {
    let mut job = case([head("61")]);
    job.blame(job_of("61")).unwrap();
    assert!(headline(&job.judge()).unwrap().contains("nightly"));
    let mut limit = case([affected("75")]);
    limit.blame(part(DerivedPartKind::ServiceLimit, DerivedPartProof::ReachedLimit)).unwrap();
    assert!(headline(&limit.judge()).unwrap().contains("nightly"));
}
