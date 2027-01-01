use super::*;
use culprit_check_kit::test_support::{ScanFixture, assert_reports, findings, profile::PROFILE};
use culprit_model::request_code::NameLookup;
use culprit_model::{
    MonitoringProfile, Profile,
    finding::Finding,
    profile::ReportingProfile,
    workload::{
        RecordedTotals, RecordedWaits,
        family::{RecordedWork, UnreadWork},
        share::{EarlierHours, ShareOf},
    },
};

fn work(calls: f64, elapsed_ms: f64, lock_ms: f64) -> RecordedWork {
    let waits = RecordedWaits { known_ms: [(WaitClass::Lock, lock_ms)].into(), unassigned_ms: 0.0 };
    let totals = RecordedTotals { waits: Some(waits), ..RecordedTotals::nothing() };
    RecordedWork { calls, elapsed_ms: Some(elapsed_ms), cpu_ms: None, totals, ..RecordedWork::nothing() }
}

const UPDATE: &str = "UPDATE app.orders SET state = 1 WHERE id = 7";

/// The hour at 04:00 of the second case: nearly all lock waits, and very little time.
fn locks() -> ScanFixture {
    ScanFixture::healthy()
        .query("update", UPDATE, |_| {})
        .recorded_statement("0A", &[("update", work(1_014.0, 6_000.0, 4_849.0))])
        .recorded_elsewhere(&work(50_000.0, 1_240_205.0, 106.0))
}

fn found(scan: ScanFixture) -> Vec<Finding> {
    findings(&scan.admit(), &WorkShareDiagnosis)
}

#[test]
fn a_statement_with_nearly_all_lock_waits_is_named_with_how_little_time_it_is() {
    let findings = found(locks());
    let [finding] = findings.as_slice() else { panic!("{findings:#?}") };
    // The ID says which statement it is, and not which of its queries the hour lists. It must never change.
    assert_reports("work-share:0A-e41a19cf5f8b9755", Severity::Low, findings.clone());
    assert_eq!(finding.subject.name, "update");
    assert!(finding.title.contains("98% of all recorded lock waits (4.8 s of 5.0 s)"), "{}", finding.title);
    for said in ["1.0K times", "4.8 ms for each run", "6.0 s, <1% of all recorded run time"] {
        assert!(finding.summary.contains(said), "{said}: {}", finding.summary);
    }
    assert!(finding.summary.contains("Earlier hours weren't compared"), "{}", finding.summary);
    assert_eq!(finding.impact.db_time_share, None, "a share of the lock waits isn't one of the time");
    assert!(finding.fix.as_ref().unwrap().summary.contains("doesn't say who held the locks"));
    let recorded = finding.facts.recorded_statement.as_ref().unwrap();
    assert_eq!((recorded.shares.len(), recorded.shares[0].own), (1, 4_849.0));
}

#[test]
fn a_share_of_all_rows_that_have_a_number_says_how_many_have_none() {
    let lock = WorkMeasure::Wait { class: WaitClass::Lock };
    let unread = |measure, known| UnreadWork { measure, rows: 2, known };
    let elsewhere = |unread| RecordedWork { unread, ..work(50_000.0, 1_240_205.0, 106.0) };
    let summary = |unread| {
        let scan = ScanFixture::healthy()
            .query("update", UPDATE, |_| {})
            .recorded_statement("0A", &[("update", work(1_014.0, 6_000.0, 4_849.0))])
            .recorded_elsewhere(&elsewhere(unread));
        let [finding] = &found(scan)[..] else { panic!("one finding") };
        assert!(finding.title.contains("98% of all recorded lock waits"), "{}", finding.title);
        finding.summary.clone()
    };
    let told = |summary: &str| summary.matches("2 rows have no usable number for this.").count();
    assert_eq!(told(&summary(vec![])), 0);
    assert_eq!(told(&summary(vec![unread(lock, 106.0)])), 1);
    // The run time is only told beside the lock waits, and its whole can be larger too.
    let both = summary(vec![unread(WorkMeasure::Elapsed, 1_240_205.0), unread(lock, 106.0)]);
    assert_eq!(told(&both), 2, "{both}");
}

#[test]
fn every_wait_is_judged_that_says_what_a_statement_waited_for() {
    let judged = |class| MEASURES.contains(&WorkMeasure::Wait { class });
    let others: Vec<_> = WaitClass::ALL.iter().copied().filter(|&class| !judged(class)).collect();
    assert_eq!(others, [WaitClass::Cpu, WaitClass::Other]);
}

#[test]
fn half_of_a_second_is_the_least_that_is_named() {
    let of = |own: f64, rest: f64| {
        found(
            ScanFixture::healthy()
                .query("update", UPDATE, |_| {})
                .recorded_statement("0A", &[("update", work(10.0, 2_000.0, own))])
                .recorded_elsewhere(&work(10.0, 90_000.0, rest)),
        )
        .len()
    };
    assert_eq!((of(1_000.0, 1_000.0), of(999.0, 10.0), of(1_000.0, 1_001.0)), (1, 0, 0));
}

#[test]
fn every_share_of_one_statement_is_in_one_finding() {
    let both = ScanFixture::healthy()
        .query("update", UPDATE, |_| {})
        .recorded_statement("0A", &[("update", work(100.0, 60_000.0, 50_000.0))])
        .recorded_elsewhere(&work(100.0, 40_000.0, 10_000.0));
    let findings = found(both);
    let [finding] = findings.as_slice() else { panic!("{findings:#?}") };
    assert!(finding.title.contains("83% of all recorded lock waits"), "{}", finding.title);
    assert!(
        finding.summary.contains("It also has 60% of all recorded run time (1 min of 2 min)"),
        "{}",
        finding.summary
    );
    assert!(!finding.summary.contains("All its runs together"), "the time is said once: {}", finding.summary);
}

#[test]
fn a_hash_without_a_text_is_named_after_a_proven_statement_with_the_same_share() {
    let half = |hash: &str, id: &str, scan: ScanFixture, proven: bool| {
        let members = [(id, work(10.0, 2_000.0, 2_000.0))];
        if proven { scan.recorded_statement(hash, &members) } else { scan.recorded_hash(hash, &members) }
    };
    let scan = half("0A", "gone", ScanFixture::healthy().query("update", UPDATE, |_| {}), false);
    let findings = found(half("0B", "update", scan, true));
    let named: Vec<_> = findings.iter().map(|finding| finding.subject.name.as_str()).collect();
    assert_eq!(named, ["update", "0A"]);
    assert_eq!((findings[0].confidence, findings[1].confidence), (Confidence::High, Confidence::Medium));
    assert!(findings[1].title.starts_with("The statement with the hash 0A"), "{}", findings[1].title);
    assert!(findings[0].caveats.is_empty() && findings[1].caveats[0].contains("can be different statements"));
}

#[test]
fn a_statement_that_others_call_says_that_its_time_is_in_theirs_too() {
    let called = |also_in_callers| {
        let scan = ScanFixture::healthy().query("update", UPDATE, |_| {});
        let change = |family: &mut StatementFamily| family.also_in_callers = also_in_callers;
        found(scan.recorded_family("0A", &[("update", work(10.0, 9_000.0, 0.0))], change))
    };
    let says = |findings: Vec<Finding>| findings[0].summary.contains("Other statements call it");
    assert!(says(called(true)) && !says(called(false)));
}

/// Its `server` schema shows what the server itself does.
static SHOWS_ITSELF: Profile = Profile {
    reporting: &ReportingProfile {
        monitoring: MonitoringProfile { schemas: &["server"], ..MonitoringProfile::EMPTY },
        ..*PROFILE.reporting
    },
    ..PROFILE
};

/// Culprit's own statements aren't here at all. Their capture says which they are, and nobody ranks them.
#[test]
fn a_read_of_what_the_server_does_is_left_out() {
    let reads = |text: &str| {
        let scan = ScanFixture::of(&SHOWS_ITSELF).query("one", text, |_| {});
        found(scan.recorded_statement("0A", &[("one", work(10.0, 9_000.0, 0.0))]))
    };
    assert_eq!(reads("SELECT state FROM app.sessions").len(), 1);
    assert!(reads("SELECT state FROM server.sessions").is_empty());
}

#[test]
fn a_finding_says_whether_so_much_is_normal_for_the_statement() {
    let locks_after = |compared, read, highest| {
        let earlier = EarlierHours { compared, hours: 24, read, in_incident: 0, so_far: None, highest, last: None };
        let lock = WorkMeasure::Wait { class: WaitClass::Lock };
        let [finding] = &found(locks().compared(lock, earlier))[..] else { panic!("one finding") };
        assert!(!finding.summary.contains("weren't compared"), "{}", finding.summary);
        finding.summary.clone()
    };
    for (compared, read, highest, said) in [
        (
            HourCompared::Unusual,
            20,
            900.0,
            "far more than before: in the 24 hours before, it had at most 900 ms in one hour",
        ),
        (HourCompared::Unusual, 24, 0.0, "In all 24 hours before, it had none of this, so it's new."),
        (HourCompared::Unusual, 21, 0.0, "Culprit read 21 of the 24 hours before, and it had none of this in them."),
        (
            HourCompared::Usual,
            23,
            8_000.0,
            "isn't far more than before: in the 24 hours before, it had up to 8.0 s in one hour",
        ),
        (HourCompared::TooFewHours, 2, 0.0, "Culprit read only 2 of the 24 hours before"),
    ] {
        let summary = locks_after(compared, read, highest);
        assert!(summary.contains(said), "{said}: {summary}");
        assert_eq!(summary.contains(&format!("Culprit read {read} of these hours")), highest > 0.0);
    }
}

#[test]
fn a_finding_names_the_last_time_and_tells_a_job_from_a_problem() {
    let summary = |compared, highest| {
        let last = Some(UtcInstant::parse("2030-04-26T11:00:00Z").unwrap());
        let earlier = EarlierHours { compared, hours: 24, read: 24, in_incident: 0, so_far: None, highest, last };
        let lock = WorkMeasure::Wait { class: WaitClass::Lock };
        let [finding] = &found(locks().compared(lock, earlier))[..] else { panic!("one finding") };
        let last = "It last had about as much in the hour that started at 2030-04-26";
        assert!(finding.summary.contains(last), "{}", finding.summary);
        finding.summary.clone()
    };
    let came_back = summary(HourCompared::Unusual, 0.0);
    assert!(came_back.contains("it had none of this. It last had"), "nothing new: {came_back}");
    assert!(summary(HourCompared::Unusual, 900.0).contains("far more than before"));
    let planned = summary(HourCompared::Scheduled, 900.0);
    assert!(planned.contains("looks like a planned job"), "{planned}");
}

#[test]
fn a_finding_of_a_running_hour_says_first_how_much_there_is_so_far() {
    let summary = |so_far| {
        let (compared, last) = (HourCompared::Unusual, None);
        let earlier = EarlierHours { compared, hours: 24, read: 24, in_incident: 0, so_far, highest: 900.0, last };
        let lock = WorkMeasure::Wait { class: WaitClass::Lock };
        let [finding] = &found(locks().compared(lock, earlier))[..] else { panic!("one finding") };
        finding.summary.clone()
    };
    let running = summary(Some(8_000.0));
    assert!(running.contains("In this hour so far, it had 8.0 s. That's far more than before"), "{running}");
    assert!(!summary(None).contains("so far"));
}

#[test]
fn a_finding_tells_a_daily_job_and_the_hours_of_an_incident() {
    let summary = |compared, read, in_incident, last: Option<&str>| {
        let last = last.map(|last| UtcInstant::parse(last).unwrap());
        let earlier = EarlierHours { compared, hours: 24, read, in_incident, so_far: None, highest: 900.0, last };
        let lock = WorkMeasure::Wait { class: WaitClass::Lock };
        let [finding] = &found(locks().compared(lock, earlier))[..] else { panic!("one finding") };
        finding.summary.clone()
    };
    let daily = summary(HourCompared::Daily, 20, 0, Some("2030-05-05T02:00:00Z"));
    assert!(daily.contains("it's a daily pattern") && daily.contains("last at 2030-05-05"), "{daily}");
    assert!(!daily.contains("It last had about as much"), "the time is said once: {daily}");
    let one = summary(HourCompared::Unusual, 23, 1, None);
    assert!(one.contains("1 more hour isn't compared, because an incident"), "{one}");
    let several = summary(HourCompared::Unusual, 20, 4, None);
    assert!(several.contains("far more than before") && several.contains("4 more hours aren't compared"), "{several}");
    let too_few = summary(HourCompared::TooFewHours, 2, 22, None);
    assert!(too_few.contains("An incident of this statement was open in 22 hours of the day before."), "{too_few}");
    assert!(!too_few.contains("Culprit read only"), "{too_few}");
    let read_too_few = summary(HourCompared::TooFewHours, 2, 0, None);
    assert!(!read_too_few.contains("incident"), "{read_too_few}");
}

/// Over seven hours, of which the last one is that of the finding.
fn day(measure: WorkMeasure, own: f64, whole: f64) -> RecordedShare {
    RecordedShare {
        measure,
        own,
        own_extent: WorkExtent::Exact,
        of: ShareOf::RecordedStatements,
        whole,
        whole_extent: WorkExtent::Exact,
        whole_unread: None,
        from: "2026-10-11T04:00:00Z".into(),
        until: "2026-10-11T11:00:00Z".into(),
        periods: 6,
        expected_periods: 7,
        calls: Some(84_184.0),
        also_in_callers: false,
        earlier: None,
    }
}

#[test]
fn a_finding_has_the_share_of_the_day_beside_that_of_the_hour() {
    let usual = EarlierHours {
        compared: HourCompared::Usual,
        hours: 24,
        read: 6,
        in_incident: 0,
        so_far: None,
        highest: 900.0,
        last: None,
    };
    let locks_of = |elapsed: RecordedShare| {
        let lock = WorkMeasure::Wait { class: WaitClass::Lock };
        let scan = locks().compared(lock, usual.clone()).over_day(day(lock, 38_518.0, 39_650.0));
        let [finding] = &found(scan.compared(WorkMeasure::Elapsed, usual.clone()).over_day(elapsed))[..] else {
            panic!("one finding")
        };
        let recorded = finding.facts.recorded_statement.clone().unwrap();
        assert_eq!((recorded.shares.len(), recorded.shares[0].own), (1, 4_849.0), "the hour stays as it is");
        let days: Vec<_> = recorded.over_day.iter().map(|share| share.own).collect();
        (finding.summary.clone(), days)
    };
    let (summary, days) = locks_of(day(WorkMeasure::Elapsed, 2_736_669.0, 4_970_067.0));
    assert_eq!(days, [38_518.0, 2_736_669.0], "the largest share first");
    for said in [
        "Over the last 7 hours, it had 97% of all recorded lock waits (38.5 s of 39.6 s). Culprit read 6 of these hours.",
        "it had 55% of all recorded run time (46 min of 1 h 23 min)",
    ] {
        assert!(summary.contains(said), "{said}: {summary}");
    }
    // It has less than half of the time in the hour and in the day, so nobody needs to read that.
    let (summary, days) = locks_of(day(WorkMeasure::Elapsed, 2_000_000.0, 4_970_067.0));
    assert_eq!(days, [38_518.0]);
    assert!(!summary.contains("40% of all recorded run time"), "{summary}");
    let least =
        RecordedShare { own_extent: WorkExtent::AtLeast, ..day(WorkMeasure::Elapsed, 3_000_000.0, 4_970_067.0) };
    assert!(locks_of(least).0.contains("it had at least 60% of all recorded run time"));
}

#[test]
fn hours_of_another_kind_of_work_say_nothing_about_this_one() {
    let earlier = EarlierHours {
        compared: HourCompared::Unusual,
        hours: 24,
        read: 24,
        in_incident: 0,
        so_far: None,
        highest: 1.0,
        last: None,
    };
    let [finding] = &found(locks().compared(WorkMeasure::Elapsed, earlier))[..] else { panic!("one finding") };
    assert!(finding.summary.contains("Earlier hours weren't compared"), "{}", finding.summary);
}

#[test]
fn a_procedure_whose_name_is_hidden_is_told_once_with_the_right_that_shows_it() {
    let told = |change: fn(&mut StatementFamily)| {
        let members = [("41", work(9_391.0, 400_000.0, 0.0)), ("42", work(2.0, 1.0, 0.0))];
        let scan = ScanFixture::healthy()
            .query("41", UPDATE, |_| {})
            .recorded_family("0A", &members, change)
            .recorded_elsewhere(&work(9.0, 10.0, 0.0));
        found(scan).remove(0).caveats
    };
    let hidden = |statement: &mut StatementFamily| {
        for member in &mut statement.members {
            let command = format!("NAME OF {}", member.query.query_id);
            member.object_lookup = Some(NameLookup { command, permission: "SEE NAMES".into() });
        }
    };
    let said = "Query 41 is in a procedure or another module whose name wasn't read. \
                NAME OF 41 shows it to a login with the right SEE NAMES.";
    assert_eq!(told(hidden).iter().filter(|caveat| *caveat == said).count(), 1);
    assert!(!told(|_| ()).iter().any(|caveat| caveat.contains("shows it")));
}

#[test]
fn equal_counts_are_told_as_counts_and_not_as_a_proof() {
    let told = |others: &[(&str, RecordedWork)], change: fn(&mut StatementFamily)| {
        let members = [&[("41", work(9_391.0, 400_000.0, 0.0))], others].concat();
        let scan = ScanFixture::healthy()
            .query("41", UPDATE, |_| {})
            .recorded_family("0A", &members, change)
            .equal_calls("41", 7, 3_187.0)
            .recorded_elsewhere(&work(9.0, 10.0, 0.0));
        let [finding] = &found(scan)[..] else { panic!("one finding") };
        assert!(finding.summary.contains("equal counts don't prove it"), "{}", finding.summary);
        let pattern = finding.facts.recorded_statement.as_ref().unwrap().call_pattern.as_ref().unwrap();
        assert_eq!((pattern.query.query_id.as_str(), pattern.hours), ("41", 7));
        finding.summary.clone()
    };
    let run = |calls| work(calls, 1.0, 0.0);
    let summary = told(&[("42", run(9_389.0)), ("43", run(2.0))], |statement| {
        statement.members[0].object = Some("app.expand".into());
    });
    let said = "In each of the last 7 hours that can be compared, query 41 (app.expand) ran as often as \
                query 42 and query 43 together, at least 3.2K times an hour.";
    assert!(summary.contains(said), "{summary}");
    let summary = told(&[("42", run(9_391.0))], |_| ());
    assert!(summary.contains("query 41 ran as often as query 42, at least"), "{summary}");
    let four = ["42", "43", "44", "45"].map(|id| (id, run(1.0)));
    assert!(told(&four, |_| ()).contains("as often as its 4 other queries together"));
}
