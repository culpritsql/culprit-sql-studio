use culprit_check_kit::{
    evidence::requirements::assess_in,
    test_support::{ScanFixture, findings, profile::PROFILE},
};
use culprit_model::{
    Profile,
    check_evidence::CheckEvidence,
    coverage::{SourceState, sources},
    engine_access::EngineAccess,
    finding::Finding,
    profile::ReportingProfile,
};

use super::*;

const MINUTE: f64 = 60_000.0;

static COUNTS_VALUE_LISTS: Profile = Profile {
    reporting: &ReportingProfile {
        query_family_grouping: Some(QueryFamilyGrouping::NormalizedValueLists),
        retains_statement_family_entries: true,
        ..*PROFILE.reporting
    },
    ..PROFILE
};

/// Twenty copies of a lookup, two of which the scan listed.
fn family(texts: [&str; 2], change: impl FnOnce(&mut QueryFamily)) -> ScanFixture {
    let mut family = QueryFamily {
        key: "orders-by-id".into(),
        sample: "SELECT total FROM app.orders WHERE id = 7".into(),
        variants: 20.0,
        executions: 400.0,
        total_time_ms: 10.0,
        cached_bytes: None,
        query_ids: vec!["one".into(), "two".into(), "unlisted".into()],
    };
    change(&mut family);
    ScanFixture::healthy()
        .query("one", texts[0], |_| {})
        .query("two", texts[1], |_| {})
        .other_work(100.0 * MINUTE)
        .with(|fields| fields.query_families.push(family))
}

const LITERALS: [&str; 2] = ["SELECT total FROM app.orders WHERE id = 7", "SELECT total FROM app.orders WHERE id = 8"];
const SAME: [&str; 2] = [LITERALS[0], LITERALS[0]];

fn reported(scan: ScanFixture, split: fn(&str) -> Option<SampleSplit>) -> Option<Finding> {
    let policy = FamilyPolicy { sample_split: split, ..FamilyPolicy::OBSERVED_ONLY };
    findings(&scan.admit(), &QueryFamilyDiagnosis::new(policy)).pop()
}

fn literals(change: impl FnOnce(&mut QueryFamily)) -> Finding {
    reported(family(LITERALS, change), |_| None).expect("a family")
}

#[test]
fn copies_matter_by_their_number_or_by_their_time() {
    let severity = |variants: f64| literals(|family| family.variants = variants).severity;
    assert_eq!((severity(20.0), severity(999.0), severity(1_000.0)), (Severity::Low, Severity::Low, Severity::Medium));
    assert!(reported(family(LITERALS, |family| family.variants = 19.0), |_| None).is_none());

    // A tenth of the database time, and more than a minute of it a day.
    let timed = |share: f64, minutes_a_day: f64| {
        let total = minutes_a_day * MINUTE * 10.0;
        let scan = family(LITERALS, |family| family.total_time_ms = total)
            .workload(|workload| workload.total_time_ms = total / share);
        reported(scan, |_| None).unwrap().severity
    };
    assert_eq!(timed(0.1, 5.0), Severity::Medium);
    assert_eq!(timed(0.099, 5.0), Severity::Low);
    assert_eq!(timed(0.5, 0.5), Severity::Low, "a large share of little time");
}

#[test]
fn a_family_says_its_share_of_the_time_when_there_is_any() {
    let told = |total: f64| {
        let scan = family(LITERALS, |family| family.total_time_ms = 10.0 * MINUTE)
            .workload(|workload| workload.total_time_ms = total);
        let found = reported(scan, |_| None).unwrap();
        (found.summary.contains("of database time"), found.impact.db_time_share)
    };
    assert_eq!(told(100.0 * MINUTE), (true, Some(0.1)));
    assert_eq!(told(0.0), (false, None));
    let idle = literals(|family| family.total_time_ms = 0.0);
    assert_eq!((idle.summary.contains("for 0% of database time"), idle.impact.db_time_share), (true, None));
}

#[test]
fn a_familys_plan_cache_is_said_from_a_megabyte() {
    let said = |bytes: Option<f64>| {
        let found = literals(|family| family.cached_bytes = bytes);
        (found.summary.contains("of plan cache"), found.metrics.len())
    };
    assert_eq!(said(None), (false, 2));
    assert_eq!(said(Some(1_048_575.0)), (false, 3));
    assert_eq!(said(Some(1_048_576.0)), (true, 3));
}

#[test]
fn a_family_lists_the_statements_the_scan_kept() {
    let ids: Vec<_> = literals(|_| ()).queries.into_iter().map(|query| query.id).collect();
    assert_eq!(ids, ["one", "two"]);
}

/// Copies of one text are split by who ran them or where their names resolved, which no parameter fixes.
#[test]
fn what_the_copies_differ_in_decides_the_fix() {
    let split = |texts: [&str; 2], declared: [Option<&'static str>; 2]| {
        let scan = family(texts, |_| ()).workload(|workload| {
            for (query, declared) in workload.queries.iter_mut().zip(declared) {
                query.parameters = declared.map(Into::into);
            }
        });
        reported(scan, |_| None).map(|found| (found.title, found.confidence))
    };
    let (title, confidence) = split(LITERALS, [None, None]).unwrap();
    assert!(title.ends_with("only in literal values") && confidence == Confidence::High, "{title}");
    assert!(split(SAME, [None, None]).is_none());
    let commented = [LITERALS[0], "/* page */ SELECT total  FROM app.orders -- all\n WHERE id = 7"];
    assert!(split(commented, [None, None]).is_none());
    assert!(split(SAME, [Some("@id int"), Some("@id int")]).is_none());
    assert!(split(SAME, [Some("@id int"), None]).is_none());
    let (title, confidence) = split(SAME, [Some("@id varchar(3)"), Some("@id varchar(4)")]).unwrap();
    assert!(title.ends_with("how their parameters are declared") && confidence == Confidence::High, "{title}");
}

/// With one text to go by, the owner says what its copies differ in and the finding says it is inferred.
#[test]
fn one_text_leaves_the_difference_inferred() {
    let told = |split: fn(&str) -> Option<SampleSplit>| {
        let found = reported(family(SAME, |family| family.query_ids = vec!["one".into()]), split)?;
        Some((found.confidence, found.caveats.iter().any(|caveat| caveat.contains("is inferred from it"))))
    };
    let (seen, inferred) = (Some((Confidence::High, false)), Some((Confidence::Medium, true)));
    assert_eq!(told(|_| None), None);
    assert_eq!(told(|_| Some(SampleSplit::Values)), seen);
    assert_eq!(told(|_| Some(SampleSplit::Unknown)), inferred);
    assert_eq!(told(|_| Some(SampleSplit::Declarations(vec!["@id varchar(3)".into()]))), inferred);
    assert_eq!(told(|_| Some(SampleSplit::Declarations(vec!["@id varchar(3)".into(), "@id varchar(4)".into()]))), seen);
}

#[test]
fn value_lists_of_other_lengths_count_from_five_copies() {
    let lists = |variants: f64| {
        let scan = ScanFixture::of(&COUNTS_VALUE_LISTS)
            .query("one", LITERALS[0], |_| {})
            .query("two", LITERALS[1], |_| {})
            .with(|fields| {
                fields.query_families.push(QueryFamily {
                    key: "orders-by-id".into(),
                    sample: String::new(),
                    variants,
                    executions: 400.0,
                    total_time_ms: 10.0,
                    cached_bytes: None,
                    query_ids: vec!["one".into(), "two".into()],
                });
            });
        reported(scan, |_| None)
    };
    assert!(lists(4.0).is_none());
    let found = lists(5.0).unwrap();
    assert!(found.title.contains("is tracked as 5 separate statements"), "{}", found.title);
    assert!(found.verify[0].contains("keeps an entry for each copy"), "{}", found.verify[0]);
    assert!(found.caveats.is_empty(), "no text to quote");
}

/// Statements and a cache of single-use plans can still show copies, so the check has to run.
#[test]
fn copies_that_nobody_read_are_not_an_all_clear() {
    let scan = ScanFixture::healthy().query("one", LITERALS[0], |_| {});
    let evidence = |scan: ScanFixture| {
        let scan = scan.admit();
        assess_in(DECLARATION.requires, scan.base(), EngineAccess::admitted(scan.engine()))
    };
    assert!(matches!(evidence(scan.clone()), CheckEvidence::Queries { reason: None, .. }));
    let unread = [SourceState::Partial, SourceState::Unavailable, SourceState::NotApplicable]
        .map(|state| scan.clone().source(sources::QUERY_FAMILIES, state));
    for scan in unread.into_iter().chain([scan.unread(sources::QUERY_FAMILIES)]) {
        assert!(matches!(evidence(scan), CheckEvidence::Insufficient(_)));
    }
}

/// A report lists the worst families only. The others aren't gone.
#[test]
fn a_family_past_the_worst_ones_is_known_as_not_listed() {
    let unlisted = |time_of_the_last: f64| {
        let families = (0..=MOST_FAMILIES).map(|n| QueryFamily {
            key: format!("family-{n}"),
            sample: LITERALS[0].into(),
            variants: 100.0 - n as f64,
            executions: 400.0,
            total_time_ms: if n == MOST_FAMILIES { time_of_the_last } else { 10.0 },
            cached_bytes: None,
            query_ids: Vec::new(),
        });
        let scan = ScanFixture::healthy()
            .query("one", LITERALS[0], |_| {})
            .other_work(100.0 * MINUTE)
            .with(|fields| fields.query_families.extend(families))
            .admit();
        let policy = FamilyPolicy { sample_split: |_| Some(SampleSplit::Values), ..FamilyPolicy::OBSERVED_ONLY };
        let found = culprit_check_kit::Check::run(&QueryFamilyDiagnosis::new(policy), &scan.scan()).unwrap();
        assert_eq!(found.listed.len(), MOST_FAMILIES);
        found.unlisted.into_iter().map(|id| id.to_string()).collect::<Vec<_>>()
    };
    assert_eq!(unlisted(10.0), ["query-family:family-15"]);
    assert_eq!(unlisted(40.0 * MINUTE), ["query-family:family-14"], "fewer copies, but much of the time");
}
