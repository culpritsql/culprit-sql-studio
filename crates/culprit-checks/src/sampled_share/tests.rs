use super::*;
use culprit_check_kit::test_support::{ScanFixture, assert_reports, findings};
use culprit_model::{
    UtcInstant,
    finding::Finding,
    workload::{
        sampled::SampledTime,
        share::{EarlierHours, HourCompared},
    },
};

fn hour(highest_ms: f64) -> SampledHour {
    SampledHour {
        statement: StatementId::HashOnly { hash: "42".into(), schema: None },
        from: UtcInstant::parse("2026-10-01T12:00:00Z").unwrap(),
        watched_seconds: 3_600,
        own: SampledTime { estimated_ms: 1_200_000.0, samples: 1_180 },
        whole: SampledTime { estimated_ms: 2_400_000.0, samples: 2_360 },
        earlier: EarlierHours {
            compared: HourCompared::Unusual,
            hours: 24,
            read: 23,
            in_incident: 0,
            so_far: None,
            highest: highest_ms,
            last: None,
        },
    }
}

fn found(hour: SampledHour) -> Vec<Finding> {
    findings(&ScanFixture::healthy().admit().with_sampled_hours([hour]), &SampledShareDiagnosis)
}

#[test]
fn it_says_that_the_time_is_an_estimate_and_what_the_hours_before_had() {
    let findings = found(hour(120_000.0));
    assert_reports("sampled-share:42", Severity::Medium, findings.clone());
    let [finding] = findings.as_slice() else { panic!("{findings:#?}") };
    assert_eq!(finding.title, "Query 42 was active for about 20 min in one hour, much longer than before");
    for said in ["50%", "Culprit watched 23 of the 24 hours before", "2 min", "an estimate from 1,180 samples"] {
        assert!(finding.summary.contains(said), "{said}: {}", finding.summary);
    }
    assert!(!finding.summary.contains("of this hour"), "all of it was watched: {}", finding.summary);
    assert_eq!(finding.facts.sampled_hour.as_deref(), Some(&hour(120_000.0)));
    // An estimate must never be ranked against measured time.
    assert_eq!((finding.impact.db_time_share, finding.impact.time_ms_per_day), (None, None));
}

#[test]
fn it_says_when_no_hour_before_had_the_statement_and_when_a_part_wasnt_watched() {
    let mut new = hour(0.0);
    new.watched_seconds = 3_000;
    let findings = found(new);
    let summary = &findings[0].summary;
    assert!(summary.contains("Culprit watched 23 of the 24 hours before, and no sample showed it."), "{summary}");
    assert!(summary.contains("Culprit watched 50 min of this hour."), "{summary}");
}

#[test]
fn a_query_of_the_scan_is_named_by_its_text() {
    let scan = ScanFixture::healthy().query("42", "SELECT total FROM app.orders ORDER BY total", |_| {}).admit();
    let findings = findings(&scan.with_sampled_hours([hour(120_000.0)]), &SampledShareDiagnosis);
    assert!(findings[0].title.contains("orders"), "{}", findings[0].title);
    assert_eq!(findings[0].queries[0].id, "42");
}

#[test]
fn a_scan_has_no_hours_to_judge() {
    assert!(!ScanFixture::healthy().admit().scan().is_for(&DECLARATION));
}
