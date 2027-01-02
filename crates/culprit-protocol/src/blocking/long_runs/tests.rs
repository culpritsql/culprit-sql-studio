use super::*;
use culprit_model::NativeActivityIdentity;

pub(in crate::blocking) fn long_request() -> LongRequest {
    let named = |id: &str| NativeActivityIdentity { id: id.into(), generation: "first".into() };
    LongRequest {
        request: ActivityKey { session: named("42"), request: Some(named("0")), transaction: None },
        keys: vec![],
        longest_ms: Counter::new(90_000),
        locked_ms: Counter::new(60_000),
        seen_at: UtcInstant::parse("2026-11-13T10:00:00Z").unwrap(),
        usual: None,
        always_in: None,
    }
}

/// Otherwise an incident says that a request always waited for the same, although no poll saw that, or that it waited for
/// longer than it ran.
#[test]
fn a_remembered_request_waited_no_longer_than_it_ran_and_every_wait_was_seen() {
    let request = long_request();
    assert!(request.is_valid());
    assert!(!LongRequest { locked_ms: Counter::new(90_001), ..request.clone() }.is_valid());
    for (wait_type, polls, is_valid) in [("LOCK", 1, true), ("LOCK", 0, false), ("", 1, false), ("", 0, false)] {
        let always_in = Some(SameWait { wait_type: wait_type.into(), polls });
        let remembered = LongRequest { always_in, ..request.clone() };
        assert_eq!(remembered.is_valid(), is_valid, "{wait_type:?} in {polls} polls");
    }
}

fn usual(longest_ms: u64, limit_ms: u32) -> UsualRun {
    let extent = WorkExtent::Exact;
    UsualRun { longest_ms: Counter::new(longest_ms), extent, of: UsualRunOf::Work, limit_ms }
}

fn statement(hash: &str) -> RunKey {
    RunKey::Statement { hash: hash.into() }
}

/// The next poll compares its requests with these. An idle session among them would become a long run.
#[test]
fn a_remembered_request_is_one_that_ran_and_that_few_keys_recognize() {
    let valid = |change: fn(&mut LongRequest)| {
        let mut one = LongRequest { usual: Some(usual(1_000, 30_000)), ..long_request() };
        one.keys = (0..MAX_RUN_KEYS).map(|number| statement(&format!("A{number}"))).collect();
        change(&mut one);
        one.is_valid()
    };
    assert!(valid(|_| {}));
    assert!(!valid(|one| one.request.session.id.clear()));
    assert!(!valid(|one| one.request.request = None), "an idle session");
    assert!(!valid(|one| one.keys.push(statement("B"))), "one key too many");
    assert!(!valid(|one| one.keys[0] = statement("")));
    assert!(!valid(|one| one.usual = Some(usual(0, 30_000))), "an earlier run that took no time");
    assert!(!valid(|one| one.usual = Some(usual(1_000, 0))), "every run would take too long");
}

fn long_runs() -> LongRuns {
    let run = |session: &str, longest_ms| {
        let LongRequest { mut request, seen_at, .. } = long_request();
        request.session.id = session.into();
        LongRun { request, longest_ms: Counter::new(longest_ms), seen_at }
    };
    LongRuns {
        keys: vec![statement("A")],
        usual: Some(usual(1_000, 30_000)),
        runs: vec![run("42", 90_000), run("43", 60_000)],
        left_out: 1,
        last: WatchMark { polls: 3, covered_ms: Counter::new(30_000) },
    }
}

/// The case lists them, and says how much longer than usual they took.
#[test]
fn a_case_of_long_runs_names_requests_that_a_poll_saw_and_as_many_as_fit() {
    let valid = |change: fn(&mut LongRuns)| {
        let mut runs = long_runs();
        change(&mut runs);
        runs.is_valid()
    };
    assert!(valid(|_| {}) && valid(|runs| runs.usual = None));
    assert!(!valid(|runs| runs.keys = vec![statement("A"); MAX_RUN_KEYS + 1]));
    assert!(!valid(|runs| runs.keys.push(statement(""))));
    assert!(!valid(|runs| runs.usual = Some(usual(1_000, 0))));
    assert!(!valid(|runs| runs.runs.clear()), "a case about nobody");
    assert!(valid(|runs| runs.runs = vec![runs.runs[0].clone(); MAX_LISTED_RUNS]));
    assert!(!valid(|runs| runs.runs = vec![runs.runs[0].clone(); MAX_LISTED_RUNS + 1]));
    assert!(!valid(|runs| runs.runs[1].request.session.id.clear()));
    assert!(!valid(|runs| runs.runs[1].request.request = None));
    assert!(!valid(|runs| runs.last.polls = 0), "no poll saw them");
}

/// Otherwise a run that took too long could be missing from the case as soon as the next poll saw another one.
#[test]
fn a_case_of_long_runs_forgets_none_of_them() {
    let fits = |seen_again, change: fn(&mut LongRuns)| {
        let mut next = long_runs();
        change(&mut next);
        long_runs().may_become(&next, seen_again)
    };
    assert!(fits(false, |_| {}) && fits(true, |_| {}));
    assert!(!fits(false, |next| next.runs[0].longest_ms = Counter::new(95_000)), "no poll saw it");
    assert!(fits(true, |next| next.runs[0].longest_ms = Counter::new(95_000)));
    assert!(!fits(true, |next| next.runs[0].longest_ms = Counter::new(89_999)), "it can't have run for less");
    assert!(!fits(true, |next| next.usual = None), "what they were compared with");
    assert!(!fits(true, |next| next.keys = vec![statement("B")]));
    assert!(fits(true, |next| next.keys.push(statement("B"))));
    let forgets = |next: &mut LongRuns| drop(next.runs.remove(0));
    assert!(!fits(true, forgets));
    assert!(
        !fits(true, |next| {
            next.runs[0].request.session.id = "44".into();
        }),
        "another one stands in its place"
    );
    let counts = |next: &mut LongRuns| {
        next.runs.remove(0);
        next.left_out += 1;
    };
    assert!(fits(true, counts));
    assert!(!fits(true, |next| next.left_out = 0));
}
