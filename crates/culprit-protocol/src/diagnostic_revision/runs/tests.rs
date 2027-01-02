use super::*;
use crate::diagnostic_revision::Recorded;
use std::collections::BTreeMap;

/// Hours after midnight of the first day.
fn at(hours: i64) -> UtcInstant {
    let first = UtcInstant::parse("2026-10-01T00:00:00Z").unwrap().datetime();
    UtcInstant::from_datetime(first + TimeDelta::hours(hours)).unwrap()
}

fn run(hours: i64) -> Moment {
    Moment::at(&at(hours))
}

fn failed(hours: &[i64]) -> Vec<Moment> {
    hours.iter().copied().map(run).collect()
}

fn listed(hours: &[i64]) -> Vec<GoodRun> {
    hours.iter().copied().map(run).map(GoodRun::Listed).collect()
}

/// Whether the failures that a read shows after the known one are news. The read has these failures and good runs.
fn is_news(known: i64, repaired: Option<i64>, failures: &[i64], went_well: &[GoodRun]) -> Option<bool> {
    let failed = failed(failures);
    let later = &failed[failed.partition_point(|moment| moment.mark <= run(known).mark)..];
    Runs { failed: &failed, went_well }.fail_after_a_success(&run(known), repaired.map(run).as_ref(), later)
}

#[test]
fn a_nightly_job_that_was_repaired_and_failed_the_next_night_is_news() {
    assert_eq!(is_news(3, None, &[3, 27], &listed(&[9])), Some(true));
    assert_eq!(is_news(3, Some(9), &[27], &[]), Some(true), "an earlier read showed the good run");
    assert_eq!(is_news(3, None, &[3, 27], &[]), Some(false), "nobody repaired it");
    assert_eq!(is_news(3, Some(28), &[27], &listed(&[28])), None, "it went well only after that");
}

#[test]
fn a_job_that_never_goes_well_stays_one_incident_however_long_it_fails() {
    let nights: Vec<_> = (0..30).map(|night| 3 + night * 24).collect();
    assert_eq!(is_news(3, None, &nights, &[]), Some(false));
    assert_eq!(is_news(3, None, &nights[1..], &[GoodRun::Never]), Some(false));
}

#[test]
fn a_job_that_goes_on_and_off_is_no_news_each_time() {
    let day: Vec<_> = (0..24).collect();
    let half_past = |hour: &i64| UtcInstant::from_datetime(at(*hour).datetime() + TimeDelta::minutes(30)).unwrap();
    let good: Vec<_> = day.iter().map(|hour| GoodRun::Listed(Moment::at(&half_past(hour)))).collect();
    assert_eq!(is_news(0, None, &day, &good), Some(false));
    assert_eq!(is_news(3, None, &[3, 14], &listed(&[9])), Some(false), "eleven hours are too few");
    assert_eq!(is_news(3, None, &[3, 15], &listed(&[9])), Some(true), "twelve are enough");
    // One of the pauses was long enough, whatever came after it.
    assert_eq!(is_news(3, None, &[3, 27, 28], &listed(&[9])), Some(true));
}

#[test]
fn nobody_knows_of_a_good_run_that_the_list_of_the_server_does_not_reach() {
    assert_eq!(is_news(3, None, &[27], &listed(&[26, 28])), Some(true));
    assert_eq!(is_news(3, None, &[27], &listed(&[28])), None, "the list begins after the failure before");
    assert_eq!(is_news(3, None, &[3, 27], &[GoodRun::Unlisted]), None, "it has only the failures");
    let last = |hours: i64, all_listed: bool| [GoodRun::Last { at: run(hours), all_listed }];
    assert_eq!(is_news(3, None, &[3, 27], &last(2, false)), Some(false), "the last good run was before both");
    assert_eq!(is_news(3, None, &[3, 27], &last(9, false)), Some(true));
    assert_eq!(is_news(3, None, &[3, 27], &last(28, false)), None, "the one before that isn't known");
    assert_eq!(is_news(3, None, &[3, 27], &last(28, true)), Some(false), "the list would have it");
}

const JOBS: &str = "jobs";

fn digest(name: &str) -> String {
    culprit_model::Digest::sha256(name.as_bytes()).into_string()
}

fn failure(scope: &str, work: &str, hours: i64) -> FailedWork {
    let (scope, work, listed_in) = (digest(scope), digest(work), JOBS.to_owned());
    FailedWork { scope, work, listed_in, failed: run(hours), went_well: None, read_at: at(hours) }
}

/// A read of this server at this hour, with its jobs and the hours at which each of them went well.
fn follow(all: &mut Vec<FailedWork>, scope: &str, hour: i64, is_complete: bool, jobs: &[(&str, &[i64])]) {
    let seen: BTreeMap<_, _> = jobs
        .iter()
        .map(|(job, went_well)| (digest(job), Work { is_listed: true, went_well: listed(went_well) }))
        .collect();
    let has_all_of = |source: &str| is_complete && source == JOBS;
    FailedWork::follow(all, &digest(scope), &at(hour), has_all_of, |work| seen.get(work));
}

fn repaired(all: &[FailedWork], scope: &str, work: &str, hours: i64) -> Option<Moment> {
    FailedWork::repaired(all, &digest(scope), &digest(work), &run(hours)).cloned()
}

#[test]
fn the_first_good_run_after_a_failure_is_remembered_until_the_next_failure() {
    let mut all = Vec::new();
    FailedWork::fail(&mut all, failure("one", "backup", 3));
    follow(&mut all, "one", 4, true, &[("backup", &[1, 2])]);
    assert_eq!(repaired(&all, "one", "backup", 3), None, "it went well only before that");
    follow(&mut all, "one", 11, true, &[("backup", &[10, 9])]);
    follow(&mut all, "one", 13, true, &[("backup", &[12])]);
    assert_eq!(repaired(&all, "one", "backup", 3), Some(run(9)));
    assert_eq!(repaired(&all, "one", "backup", 2), None, "that is another failure");
    // The same failure is read again and again, and changes nothing.
    FailedWork::fail(&mut all, failure("one", "backup", 3));
    assert_eq!(repaired(&all, "one", "backup", 3), Some(run(9)));
    FailedWork::fail(&mut all, failure("one", "backup", 27));
    assert_eq!((all.len(), repaired(&all, "one", "backup", 27)), (1, None));
    assert!(FailedWork::are_valid(all.iter()));
    all[0].went_well = Some(run(26));
    assert!(!FailedWork::are_valid(all.iter()), "a good run before the failure repaired nothing");
}

#[test]
fn two_jobs_of_the_same_name_on_two_servers_are_two() {
    let mut all = Vec::new();
    FailedWork::fail(&mut all, failure("one", "backup", 3));
    FailedWork::fail(&mut all, failure("other", "backup", 3));
    follow(&mut all, "one", 10, true, &[("backup", &[9])]);
    assert_eq!(repaired(&all, "one", "backup", 3), Some(run(9)));
    assert_eq!(repaired(&all, "other", "backup", 3), None);
    follow(&mut all, "one", 11, true, &[]);
    assert_eq!(all, [failure("other", "backup", 3)], "only one of them was deleted");
}

#[test]
fn a_job_that_was_deleted_is_forgotten_and_one_that_a_read_could_not_see_is_not() {
    let mut all = Vec::new();
    for job in ["backup", "cleanup"] {
        FailedWork::fail(&mut all, failure("one", job, 3));
    }
    follow(&mut all, "one", 4, false, &[("cleanup", &[])]);
    assert_eq!(all.len(), 2, "the list isn't complete");
    follow(&mut all, "one", 5, true, &[("cleanup", &[])]);
    assert_eq!(all, [failure("one", "cleanup", 3)]);
}

#[test]
fn only_the_newest_failures_are_remembered_and_none_for_longer_than_it_counts() {
    let all_of = |hours: std::ops::Range<i64>| hours.map(|hour| failure("one", &hour.to_string(), hour));
    let mut all = Vec::new();
    let most = MAX_FAILED_WORK as i64;
    let read_at = most + 1;
    // The last failure is added first, and each read shows the old ones again.
    for _ in 0..3 {
        for one in all_of(0..most + 1).rev() {
            FailedWork::fail(&mut all, FailedWork { read_at: at(read_at), ..one });
        }
        follow(&mut all, "one", read_at, false, &[]);
    }
    let kept: Vec<_> = all.iter().map(|one| one.failed.clone()).collect();
    let recent = most + 1 - HOURS_TO_COME_BACK..most + 1;
    assert_eq!(kept.iter().min_by(|one, other| one.mark.cmp(&other.mark)), Some(&run(recent.start)));
    assert_eq!(kept.len(), recent.count(), "what was long over at the first read isn't remembered");

    let mut all: Vec<_> = (0..=MAX_FAILED_WORK).map(|number| failure("one", &number.to_string(), 3)).collect();
    all[MAX_FAILED_WORK] = failure("one", "the oldest", 2);
    follow(&mut all, "one", 4, false, &[]);
    assert!(FailedWork::are_valid(all.iter()));
    assert!(all.len() == MAX_FAILED_WORK && all.iter().all(|one| one.failed == run(3)), "the oldest one went");

    follow(&mut all, "other", 3 + HOURS_TO_COME_BACK, true, &[]);
    assert_eq!(all.len(), MAX_FAILED_WORK);
    follow(&mut all, "other", 4 + HOURS_TO_COME_BACK, true, &[]);
    assert!(all.is_empty(), "also those of a server that nobody reads any more");
}

#[test]
fn failed_work_is_known_by_its_scope_its_name_its_list_and_its_time() {
    let valid = |change: fn(&mut FailedWork)| {
        let mut one = FailedWork { went_well: Some(run(9)), ..failure("one", "backup", 3) };
        change(&mut one);
        let one = Recorded::FailedWork(Box::new(one));
        Recorded::are_valid(std::slice::from_ref(&one)) && Recorded::are_valid(&vec![one; MAX_FAILED_WORK])
    };
    assert!(valid(|_| {}) && valid(|one| one.went_well = None));
    assert!(!valid(|one| one.scope = "one".into()));
    assert!(!valid(|one| one.work = "backup".into()));
    assert!(!valid(|one| one.listed_in.clear()));
    assert!(!valid(|one| one.failed.mark.clear()));
    assert!(!valid(|one| one.went_well.as_mut().unwrap().mark.clear()));
    assert!(!valid(|one| one.went_well = Some(run(3))), "the failure itself repaired nothing");
    let all = vec![Recorded::FailedWork(Box::new(failure("one", "backup", 3))); MAX_FAILED_WORK + 1];
    assert!(!Recorded::are_valid(&all));
}
