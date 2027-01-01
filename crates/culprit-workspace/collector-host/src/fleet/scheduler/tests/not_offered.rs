use super::*;

const HOUR: Duration = Duration::from_secs(3_600);

/// One database with a poll every minute, and with a history that not every server has.
fn with_a_history() -> FleetInventory {
    let mut fleet = inventory();
    fleet.targets.truncate(1);
    let collection = ScheduledCollection::ResourceHistory { window_seconds: 300, overlap_seconds: 30 };
    let history = FleetSchedule { id: "history".into(), collection, ..fleet.targets[0].schedules[0].clone() };
    fleet.targets[0].schedules.push(history);
    fleet
}

#[test]
fn what_a_server_doesnt_have_is_asked_once_until_it_starts_again_or_becomes_the_primary() {
    let mut scheduler = Scheduler::new(&with_a_history(), "one").unwrap();
    let mut now = Duration::ZERO;
    let hours = [
        ("monday", false, 1),
        ("monday", false, 0),
        ("tuesday", false, 1),
        ("tuesday", false, 0),
        ("tuesday", true, 1),
        ("tuesday", true, 0),
    ];
    for (hour, (start, writable, expected)) in (1..).zip(hours) {
        let (mut asked, mut polls) = (0, 0);
        while now < HOUR * hour {
            now += scheduler.wait(now);
            let job = scheduled(scheduler.take(now).unwrap().expect("wait must identify runnable work"));
            now += seconds(2);
            if job.schedule.id == "history" {
                asked += 1;
                scheduler.finish(now, Outcome::NotOffered).unwrap();
            } else {
                polls += 1;
                scheduler.finish(now, Outcome::Complete).unwrap();
                scheduler.answered_by(&job, AnsweredBy { started: Some(start.into()), writable: Some(writable) });
            }
        }
        assert_eq!(asked, expected, "hour {hour}");
        assert!(polls > 40, "hour {hour}: {polls}");
    }
}

#[test]
fn a_run_has_nothing_left_to_do_once_no_server_offers_any_of_its_reads() {
    let mut fleet = with_a_history();
    fleet.targets[0].schedules.remove(0);
    let mut scheduler = Scheduler::new(&fleet, "one").unwrap();
    assert!(!scheduler.is_nothing_offered());
    scheduler.take(Duration::ZERO).unwrap().unwrap();
    scheduler.finish(seconds(1), Outcome::NotOffered).unwrap();
    assert!(scheduler.is_nothing_offered());
    assert!(scheduler.take(HOUR).unwrap().is_none());
}
