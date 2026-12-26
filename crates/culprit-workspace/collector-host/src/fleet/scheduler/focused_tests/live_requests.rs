//! Which of many questions about live requests goes first, and how soon the next one follows.
use super::super::tests::pools;
use super::*;
use culprit_model::MeasurementScope;

const KIND: &str = "execution-profile";

/// A request that has run since `since` and that a poll found too slow at `seen`.
fn slow(since: i64, seen: i64, statement: Option<&str>) -> LiveRequest {
    let statement = statement.map(|name| digest(name.as_bytes()));
    LiveRequest { first_seen_at: wall(seen), runs_since: Some(wall(since)), statement, before_polls: false }
}

fn ask(fleet: &FleetInventory, seed: &str, live: LiveRequest) -> FocusedJob {
    FocusedJob { live: Some(live), ..job(fleet, seed, KIND) }
}

fn done(question: &FocusedJob) -> Outcome {
    Outcome::FocusedComplete { result: result(&question.key) }
}

/// The names of the questions in the order in which they are asked, each answered after a second.
fn order(questions: &[(&str, LiveRequest)], from: u64) -> Vec<(String, u64)> {
    let fleet = single_target(3_600);
    let (mut scheduler, mut state) = initialize(&fleet);
    baseline(&mut scheduler, &mut state, 0);
    let named = questions.iter().map(|(name, live)| (ask(&fleet, name, live.clone()), *name)).collect::<Vec<_>>();
    for (question, _) in &named {
        enqueue(&mut scheduler, &mut state, question.clone(), from);
    }
    let (mut now, mut turns) = (from, vec![]);
    while turns.len() < named.len() {
        now += scheduler.wait(seconds(now)).as_secs_f64().ceil() as u64;
        let Work::Focused(next) = reserve(&mut scheduler, &mut state, now) else { panic!("no poll is due") };
        let name = named.iter().find(|(question, _)| question.key == next.key).unwrap().1;
        turns.push((name.to_owned(), now));
        now += 1;
        finish(&mut scheduler, &mut state, now, done(&next));
    }
    turns
}

fn names(turns: &[(String, u64)]) -> Vec<&str> {
    turns.iter().map(|(name, _)| name.as_str()).collect()
}

#[test]
fn the_newest_wait_goes_first_and_then_what_has_run_longest() {
    let turns = order(
        &[
            ("short run", slow(200, 300, None)),
            ("old wait", seen_waiting(299)),
            ("long run", slow(100, 300, None)),
            ("new wait", seen_waiting(300)),
        ],
        301,
    );
    assert_eq!(names(&turns), ["new wait", "old wait", "long run", "short run"]);
    assert!(turns.windows(2).all(|pair| pair[1].1 - pair[0].1 == 16), "a second and fifteen of rest: {turns:?}");
}

/// Ten sessions often run the same statement. The next one tells little, so it lets a statement go first that nobody
/// has looked at.
#[test]
fn a_statement_that_had_an_answer_lets_the_others_go_first() {
    let turns = order(
        &[
            ("first", slow(100, 300, Some("report"))),
            ("same", slow(110, 300, Some("report"))),
            ("other", slow(200, 300, Some("import"))),
            ("unnamed", slow(210, 300, None)),
        ],
        301,
    );
    assert_eq!(names(&turns), ["first", "other", "unnamed", "same"]);
}

/// An answer from long ago says little about a run of today, and one about another kind of question says nothing.
#[test]
fn a_statement_counts_as_known_for_ten_minutes_and_only_to_the_same_kind_of_question() {
    let known = cadence::STATEMENT_KNOWN_FOR.as_secs();
    for (kind, later, first) in
        [(KIND, known - 1, "import"), (KIND, known, "report"), ("current-work", known - 1, "report")]
    {
        let fleet = single_target(3_600);
        let (mut scheduler, mut state) = initialize(&fleet);
        baseline(&mut scheduler, &mut state, 0);
        let before = FocusedJob { live: Some(slow(0, 1, Some("report"))), ..job(&fleet, "before", kind) };
        enqueue(&mut scheduler, &mut state, before.clone(), 100);
        reserve(&mut scheduler, &mut state, 101);
        finish(&mut scheduler, &mut state, 102, done(&before));
        let at = 102 + later;
        for (statement, since) in [("report", 10), ("import", 20)] {
            enqueue(&mut scheduler, &mut state, ask(&fleet, statement, slow(since, 30, Some(statement))), at);
        }
        let Work::Focused(next) = reserve(&mut scheduler, &mut state, at) else { panic!("no poll is due") };
        assert_eq!(next.key, job(&fleet, first, KIND).key, "{kind} after {later} s");
    }
}

/// The load may still be too high when the rest is over. Until a read has measured it, a first question waits a minute
/// like every other one.
#[test]
fn after_a_refusal_the_short_pause_comes_back_only_when_the_load_was_measured_as_low_enough() {
    let measured = LoadCheck { refused_by: None, passed: vec![MeasurementScope::Database] };
    for (load, pause) in [(LoadCheck::default(), 60), (measured, 15)] {
        let fleet = single_target(3_600);
        let (mut scheduler, mut state) = initialize(&fleet);
        baseline(&mut scheduler, &mut state, 0);
        for (name, since) in [("first", 0), ("second", 1)] {
            enqueue(&mut scheduler, &mut state, ask(&fleet, name, slow(since, 2, None)), 100);
        }
        reserve(&mut scheduler, &mut state, 100);
        let refused = LoadCheck { refused_by: Some(MeasurementScope::Database), passed: vec![] };
        let pressed = Outcome::FocusedRetry {
            reason: FocusRetry::Pressure,
            attempt: None,
            source_work: SourceWorkState::Quiescent,
        };
        settle(&mut scheduler, &mut state, 101, pressed, &refused);
        assert!(scheduler.take(seconds(160)).unwrap().is_none(), "a minute after the refusal");
        let Work::Focused(first) = reserve(&mut scheduler, &mut state, 161) else { panic!("no poll is due") };
        assert_eq!(first.key, job(&fleet, "first", KIND).key, "nothing was asked, so it kept its place");
        settle(&mut scheduler, &mut state, 162, done(&first), &load);
        assert!(scheduler.take(seconds(162 + pause - 1)).unwrap().is_none(), "{load:?}");
        assert!(scheduler.take(seconds(162 + pause)).unwrap().is_some(), "{load:?}");
    }
}

struct Busy {
    /// How many seconds after the statements were seen each question was asked.
    asked: Vec<u64>,
    /// The large reads that came before the last question.
    large_reads: usize,
    /// The longest time from one start of a poll to its next one.
    longest_gap: u64,
}

/// Two, two and one databases share three pools. A poll holds the slot for 3 s and the large read of each database for
/// 20 s, as on a slow disk. At `began`, a poll finds ten slow statements in one database.
fn ten_slow_statements(began: u64) -> Busy {
    const POLL: u64 = 3;
    const LARGE_READ: u64 = 20;
    const QUESTION: u64 = 8;
    let member = |(index, pool)| {
        let mut target = pools::pool_member(index, pool);
        target.schedules.truncate(3);
        let history = &mut target.schedules[2];
        assert!(matches!(history.collection, ScheduledCollection::QueryHistory { .. }));
        (history.id, history.every_seconds) = ("large".into(), 900);
        history.budget.total_timeout_ms = 30_000;
        target
    };
    let pools = ["west", "west", "north", "north", "east"];
    let fleet = FleetInventory { targets: pools.into_iter().enumerate().map(member).collect() };
    let (mut scheduler, mut state) = initialize(&fleet);
    let mut polls = BTreeMap::<String, u64>::new();
    let mut seen = Busy { asked: vec![], large_reads: 0, longest_gap: 0 };
    let (mut now, mut are_there) = (0, false);
    while now < began + 1_800 {
        if now >= began && !are_there {
            for index in 0..10 {
                let question = ask(&fleet, &format!("slow-{index}"), slow(100 + index, began as i64, None));
                enqueue(&mut scheduler, &mut state, question, now);
            }
            are_there = true;
        }
        let wait = scheduler.wait(seconds(now)).as_secs_f64().ceil() as u64;
        if wait > 0 {
            now += wait.min(5);
            continue;
        }
        match reserve(&mut scheduler, &mut state, now) {
            Work::Focused(question) => {
                seen.asked.push(now - began);
                now += QUESTION;
                finish(&mut scheduler, &mut state, now, done(&question));
            }
            Work::Scheduled(read) if read.schedule.id == "large" => {
                seen.large_reads += usize::from(are_there && seen.asked.len() < 10);
                now += LARGE_READ;
                finish(&mut scheduler, &mut state, now, Outcome::Complete);
            }
            Work::Scheduled(poll) => {
                let last = polls.insert(poll.key, now).filter(|last| *last > 300);
                seen.longest_gap = seen.longest_gap.max(last.map_or(0, |last| now - last));
                now += POLL;
                finish(&mut scheduler, &mut state, now, Outcome::Complete);
            }
        }
    }
    seen
}

#[test]
fn ten_slow_statements_beside_large_reads_leave_every_poll_in_time() {
    let mut large_reads = 0;
    // The large reads are due again from about 900 s on.
    for began in (840..=1_020).step_by(20) {
        let Busy { asked, large_reads: beside, longest_gap } = ten_slow_statements(began);
        println!("from {began} s: asked after {asked:?} s beside {beside} large reads, longest gap {longest_gap} s");
        assert!(longest_gap <= 75, "{longest_gap} s without a poll");
        assert_eq!(asked.len(), 10);
        large_reads += beside;
    }
    assert!(large_reads > 0, "no large read came between them");
}
