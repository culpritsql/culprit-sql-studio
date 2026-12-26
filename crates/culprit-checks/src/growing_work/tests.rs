use super::*;
use culprit_check_kit::test_support::{ScanFixture, assert_reports, findings};
use culprit_model::{
    UtcInstant,
    finding::Finding,
    workload::{
        family::{RecordedWork, StatementId},
        share::{CallsCompared, GrownDay},
    },
};

const MINUTE: f64 = 60_000.0;
const SELECT: &str = "SELECT total FROM app.orders ORDER BY total";

fn recorded() -> ScanFixture {
    ScanFixture::healthy().query("orders", SELECT, |_| {}).recorded_hash("0A", &[("orders", RecordedWork::nothing())])
}

fn known() -> StatementId {
    recorded().admit().base().fields().workload.as_ref().unwrap().contributors.as_ref().unwrap().statements[0]
        .id
        .clone()
}

/// Three days, each with an hour of run time after half an hour a week before.
fn growing(statement: Option<StatementId>, calls: Option<(f64, f64)>) -> GrowingWork {
    let day = GrownDay {
        until: UtcInstant::parse("2026-10-01T12:00:00Z").unwrap(),
        read: 24,
        elapsed_ms: 60.0 * MINUTE,
        week_before_ms: 30.0 * MINUTE,
    };
    let calls = calls.map(|(now, week_before)| CallsCompared { now, week_before });
    GrowingWork { statement, days: vec![day; 3], calls }
}

fn found(work: GrowingWork) -> Finding {
    let mut found = findings(&recorded().growing(vec![work]).admit(), &GrowingWorkDiagnosis);
    assert_eq!(found.len(), 1);
    found.remove(0)
}

#[test]
fn a_statement_that_grows_is_named_with_its_runs() {
    let finding = found(growing(Some(known()), Some((36_000.0, 18_000.0))));
    assert_reports("growing-work:orders", Severity::Medium, vec![finding.clone()]);
    assert!(finding.title.contains("orders") && finding.title.contains("2.0×"), "{}", finding.title);
    for said in [
        "On the last 3 days, it ran for 3 h. In the same hours a week before, that was 1 h 30 min.",
        "at least 1.5× as much as the same day in every known week before",
        "It ran 36,000 times instead of 18,000, for 300 ms each instead of 300 ms.",
    ] {
        assert!(finding.summary.contains(said), "{said}: {}", finding.summary);
    }
    assert!(!finding.summary.contains("Culprit could compare"), "{}", finding.summary);
    let expected = Outlook::GrowsEachWeek { elapsed_ms: 180.0 * MINUTE, week_before_ms: 90.0 * MINUTE, days: 3 };
    assert_eq!(finding.facts.outlook, Some(expected));
    assert_eq!(finding.impact.time_ms_per_day, Some(60.0 * MINUTE));
}

#[test]
fn the_advice_says_whether_it_runs_more_often_or_longer() {
    let advice = |calls| found(growing(Some(known()), calls)).fix.unwrap().summary;
    assert!(advice(Some((200.0, 100.0))).contains("more often"));
    assert!(advice(Some((100.0, 100.0))).contains("plan"));
    let unknown = advice(None);
    assert_eq!(unknown, advice(Some((5.0, 0.0))));
    assert!(unknown.contains("First find out"), "{unknown}");
}

#[test]
fn all_statements_together_are_one_finding_about_the_database() {
    let mut work = growing(None, None);
    work.days[1].read = 20;
    let finding = found(work);
    assert_eq!((finding.id.as_str(), finding.subject.kind), ("growing-work:all", SubjectKind::Database));
    assert!(finding.queries.is_empty());
    for said in ["No single statement stands out", "Culprit could compare 68 of these 72 hours."] {
        assert!(finding.summary.contains(said), "{said}: {}", finding.summary);
    }
}

#[test]
fn nothing_is_said_without_growth_or_without_hours() {
    assert!(findings(&recorded().growing(vec![]).admit(), &GrowingWorkDiagnosis).is_empty());
    assert!(!recorded().admit().scan().is_for(&DECLARATION), "a scan has no hours to judge");
    assert!(recorded().contended(24, MINUTE, vec![]).admit().scan().is_for(&DECLARATION));
}
