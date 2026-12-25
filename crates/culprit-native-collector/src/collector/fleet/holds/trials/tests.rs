use super::*;

const MINUTE: Duration = Duration::from_secs(60);

fn waits(trials: &Trials, now: Duration) -> Vec<(&str, Duration)> {
    trials.waiting(now).map(|(group, at)| (group.as_str(), at)).collect()
}

#[test]
fn a_group_without_a_hold_that_ended_by_time_never_waits() {
    let mut trials = Trials::default();
    for minute in 0..10 {
        assert_eq!(trials.read("pool", "first", false, minute * MINUTE), None);
    }
    assert!(waits(&trials, Duration::ZERO).is_empty() && trials.losses("pool") == 0);
}

#[test]
fn a_complete_read_lets_the_group_go_on_as_before() {
    let mut trials = Trials::default();
    trials.begin("pool".into(), 5 * MINUTE, MINUTE);
    assert!(waits(&trials, MINUTE).is_empty(), "the first read goes at once");
    assert_eq!(trials.read("pool", "first", false, 2 * MINUTE), None);
    assert_eq!(waits(&trials, 2 * MINUTE), [("pool", 3 * MINUTE)]);
    assert!(waits(&trials, 3 * MINUTE).is_empty());
    assert_eq!((trials.read("pool", "first", true, 3 * MINUTE), trials.losses("pool")), (None, 0));
    assert_eq!(trials.read("pool", "first", false, 4 * MINUTE), None);
    assert!(waits(&trials, 4 * MINUTE).is_empty());
}

/// Otherwise a server that never answers completely would get a read every minute, forever.
#[test]
fn after_three_incomplete_reads_the_group_waits_as_long_as_after_a_new_loss_of_contact() {
    let mut trials = Trials::default();
    trials.begin("pool".into(), 5 * MINUTE, Duration::ZERO);
    let (mut now, mut pauses) = (Duration::ZERO, Vec::new());
    for _ in 0..6 {
        for _ in 0..2 {
            assert_eq!(trials.read("pool", "first", false, now), None);
            now += MINUTE;
            assert!(trials.over(now).is_empty(), "nobody heard of a wait");
        }
        let paused = trials.read("pool", "second", false, now).expect("a long wait begins");
        assert_eq!((&*paused.group, &*paused.connection, paused.resumes), ("pool", "second", paused.next));
        let wait = paused.next.unwrap();
        assert_eq!(waits(&trials, now), [("pool", now + wait)]);
        assert!(trials.over(now + wait - MINUTE).is_empty());
        now += wait;
        let over = trials.over(now);
        assert_eq!((over.len(), over[0].next), (1, None));
        assert!(trials.over(now).is_empty(), "the end of a wait is reported once");
        pauses.push(wait.as_secs() / 60);
    }
    assert_eq!(pauses, [10, 20, 40, 60, 60, 60]);
}

#[test]
fn contact_that_is_lost_again_counts_for_the_next_hold() {
    let mut trials = Trials::default();
    for losses in 1..4 {
        trials.begin("pool".into(), 5 * MINUTE, Duration::ZERO);
        assert_eq!((trials.losses("pool"), trials.losses("server")), (losses, 0));
    }
    // The count of incomplete reads begins again with each hold.
    trials.read("pool", "first", false, Duration::ZERO);
    trials.read("pool", "first", false, MINUTE);
    trials.begin("pool".into(), 5 * MINUTE, 2 * MINUTE);
    assert!(waits(&trials, 2 * MINUTE).is_empty());
    assert_eq!(trials.read("pool", "first", false, 2 * MINUTE), None);
}
