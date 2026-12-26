//! An event says how long the pool rested before a question, and what for.
use super::{super::cadence::Spacing, *};

const CPU: ReadCost = ReadCost { statements: 0, bytes: None, cpu_ms: Some(245), logical_reads: None };

/// The rest before a question that was found at this second, after a poll with this cost had ended in the first one. A
/// restart in between changes nothing.
fn rest_before(cost: ReadCost, found: u64) -> Option<(u64, RestReason)> {
    let mut fleet = single_target(600);
    fleet.targets[0].schedules[0].budget.total_timeout_ms = 15_000;
    let (mut scheduler, mut state) = initialize(&fleet);
    reserve(&mut scheduler, &mut state, 0);
    finish_with_cost(&mut scheduler, &mut state, 1, Outcome::Complete, cost);
    let question = job(&fleet, "question", "blocker");
    enqueue(&mut scheduler, &mut state, question.clone(), found);
    let mut resumed = Scheduler::new(&fleet, "one").unwrap();
    resumed.restore(state, Duration::ZERO, wall(found as i64)).unwrap();
    let [rest, after_restart] =
        [(&mut scheduler, seconds(found)), (&mut resumed, Duration::ZERO)].map(|(run, found)| {
            let at = run.focus_ready_at(&run.focused[&question.key]).max(found);
            assert!(matches!(run.take(at).unwrap(), Some(Work::Focused(_))));
            run.rested().map(|rest| (rest.ms, rest.reason))
        });
    assert_eq!(rest, after_restart);
    rest
}

#[test]
fn an_event_says_how_long_the_pool_rested_before_a_question_and_what_for() {
    assert_eq!(rest_before(CPU, 1), Some((13_000, RestReason::Cpu)));
    assert_eq!(rest_before(ReadCost::default(), 1), Some((2_000, RestReason::Pause)));
}

#[test]
fn only_the_rest_after_a_question_was_found_counts() {
    assert_eq!(rest_before(CPU, 5), Some((9_000, RestReason::Cpu)));
    assert_eq!(rest_before(CPU, 14), None);
}

#[test]
fn the_longest_rest_that_a_read_asks_for_names_the_reason() {
    let budget = single_target(600).targets[0].schedules[0].budget.clone();
    let budget = CollectionBudget { total_timeout_ms: 15_000, ..budget };
    let nothing = ReadCost::default;
    for (took, cost, rest) in [
        (1, nothing(), (2, RestReason::Pause)),
        (5, nothing(), (5, RestReason::Duration)),
        (1, ReadCost { statements: 80, ..nothing() }, (8, RestReason::Statements)),
        (1, ReadCost { bytes: Some(80 * 1024 * 1024), ..nothing() }, (10, RestReason::Bytes)),
        (5, CPU, (13, RestReason::Cpu)),
        (20, CPU, (20, RestReason::Duration)),
        (1, ReadCost { logical_reads: Some(50_000), ..nothing() }, (10, RestReason::LogicalReads)),
        (1, ReadCost { cpu_ms: Some(10_000), ..nothing() }, (60, RestReason::Cpu)),
    ] {
        let spacing = Spacing::focused(&budget, seconds(took), cost, Duration::ZERO);
        assert_eq!((spacing.batch, spacing.reason), (seconds(rest.0), rest.1), "{cost:?}");
    }
}
