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

/// By now each database has had its first large read. Before that, the scheduler can't know how long one takes.
const SETTLED: u64 = 700;

/// How many seconds everything holds the slot, and what the polls find when.
struct Row {
    poll: u64,
    question: u64,
    large_read: u64,
    /// At this time a poll finds so many statements in the first database that need an answer.
    began: u64,
    statements: i64,
    until: u64,
}

struct Busy {
    /// When each question was asked.
    asked: Vec<u64>,
    /// When each database had its large read.
    large_reads: BTreeMap<String, Vec<u64>>,
    /// The longest time from one start of a poll to its next one.
    longest_gap: u64,
}

impl Busy {
    fn large_reads_in(&self, during: std::ops::Range<u64>) -> usize {
        self.large_reads.values().flatten().filter(|at| during.contains(*at)).count()
    }

    fn last_question(&self) -> u64 {
        self.asked[self.asked.len() - 1]
    }
}

/// Two, two and one databases share three pools. The large read of each database is due every 15 minutes.
fn play(row: &Row) -> Busy {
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
    let mut seen = Busy { asked: vec![], large_reads: BTreeMap::new(), longest_gap: 0 };
    let (mut now, mut are_there) = (0, false);
    while now < row.until {
        if now >= row.began && !are_there {
            for index in 0..row.statements {
                let found = ask(&fleet, &format!("slow-{index}"), slow(100 + index, row.began as i64, None));
                enqueue(&mut scheduler, &mut state, found, now);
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
                seen.asked.push(now);
                now += row.question;
                finish(&mut scheduler, &mut state, now, done(&question));
            }
            Work::Scheduled(read) if read.schedule.id == "large" => {
                seen.large_reads.entry(read.target).or_default().push(now);
                now += row.large_read;
                finish(&mut scheduler, &mut state, now, Outcome::Complete);
            }
            Work::Scheduled(poll) => {
                let last = polls.insert(poll.key, now).filter(|last| *last >= SETTLED);
                seen.longest_gap = seen.longest_gap.max(last.map_or(0, |last| now - last));
                now += row.poll;
                finish(&mut scheduler, &mut state, now, Outcome::Complete);
            }
        }
    }
    seen
}

#[test]
fn ten_slow_statements_beside_large_reads_leave_every_poll_in_time() {
    // The first large reads are done from 510 to 670 s, so they are due again from 1,410 s on.
    for began in (1_380..=1_540).step_by(20) {
        let row = Row { poll: 3, question: 8, large_read: 20, began, statements: 10, until: began + 1_800 };
        let busy = play(&row);
        let beside = busy.large_reads_in(began..busy.last_question());
        println!(
            "from {began} s: asked at {:?} s, {beside} large reads, longest gap {} s",
            busy.asked, busy.longest_gap
        );
        assert!(busy.longest_gap <= 75, "{} s without a poll", busy.longest_gap);
        assert_eq!(busy.asked.len(), 10);
        assert!(beside > 0, "no large read came between them");
    }
}

/// There is always a next statement. The pool of its database rests after each question for as long as that took, which
/// leaves no time for a large read before the next one.
#[test]
fn a_row_of_slow_statements_that_never_ends_keeps_no_database_from_its_large_reads() {
    for [poll, question, large_read] in [[3, 8, 20], [3, 20, 20], [2, 8, 29]] {
        let until = 7_000;
        let busy = play(&Row { poll, question, large_read, began: 1_000, statements: 240, until });
        let (reads, gap) = (&busy.large_reads, busy.longest_gap);
        println!("{poll}/{question}/{large_read} s: {} asked, {reads:?}, longest gap {gap} s", busy.asked.len());
        assert_eq!(reads.len(), 5);
        for (database, turns) in reads {
            let waited = super::first_followups::longest_gap(turns, until);
            assert!(waited <= 1_800, "{poll}/{question}/{large_read} s: {database} waited {waited} s");
        }
        assert!(gap <= 75, "{poll}/{question}/{large_read} s: {gap} s without a poll");
        assert!((50..240).contains(&busy.asked.len()), "there is always a next one");
        let rows = busy.asked.windows(2).map(|pair| busy.large_reads_in(pair[0]..pair[1]));
        assert_eq!(rows.max(), Some(1), "{poll}/{question}/{large_read} s: one read, then a question again");
    }
}

/// Polls of 5 s leave no opening, so each large read goes before them when its pool has waited too long.
#[test]
fn a_new_question_waits_for_the_read_that_has_begun_and_for_no_second_one() {
    let row = |poll, began| Row { poll, question: 8, large_read: 29, began, statements: 1, until: began + 600 };
    for poll in [3, 5] {
        let mut longest = 0;
        for began in (1_400..2_600).step_by(30) {
            let busy = play(&row(poll, began));
            let [asked] = busy.asked[..] else { panic!("one question") };
            longest = longest.max(asked - began);
            assert_eq!(
                busy.large_reads_in(began..asked),
                0,
                "polls of {poll} s, found at {began} s, asked at {asked} s"
            );
        }
        println!("polls of {poll} s: asked after {longest} s at most");
    }
}
