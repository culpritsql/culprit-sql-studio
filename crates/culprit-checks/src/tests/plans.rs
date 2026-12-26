//! Checks that read a captured plan.

use culprit_check_kit::{
    plan_warnings::NativeWarnings,
    test_support::{ScanFixture, assert_reports, findings, findings_prepared, run, severity},
};
use culprit_model::{
    EngineId, Fix, Severity,
    finding::Finding,
    i18n::{Message, ReportText},
    plan::{InsightArea, NoNativePlanFacts, PlanInsight, PlanRegistration, PlanWarning, PortablePlanRule},
};

use super::prepared_scans;
use crate::{
    indexes::{
        filtered_scan::{FilteredCheck, Measurements},
        scan_heavy::ScanHeavyCheck,
    },
    plan_insights::{PlanInsightReading, PlanInsightsDiagnosis},
    plan_warnings::{PlanWarningsDiagnosis, WarningRead},
};

const TABLE_ROWS: f64 = 100_000.0;

/// A statement whose captured plan reads all of `app.orders` and keeps `kept` rows.
fn full_scan(kept: f64, total_ms: f64, other_work: f64) -> ScanFixture {
    ScanFixture::healthy()
        .table("orders", |table| {
            table.rows = Some(TABLE_ROWS);
            table.seq_scans = Some(1_000.0);
            table.seq_rows_read = Some(1_000.0 * TABLE_ROWS);
        })
        .column("orders", "status", "text")
        .full_scan("q1", "orders", "status = 'open'", |query| {
            query.total_time_ms = total_ms;
            query.plan.as_mut().unwrap().root.set_stated_rows(Some(kept));
        })
        .other_work(other_work)
}

/// Nothing is too large to carry in the new index, and there is no disabled index to rebuild.
struct SmallColumns;

impl Measurements for SmallColumns {
    fn omit_large(&self, _: &str, _: &str, _: &mut Vec<String>) -> Option<Message> {
        None
    }

    fn restore(&self, _: usize, _: &[String]) -> Fix {
        unreachable!("no index is disabled")
    }
}

#[test]
fn a_full_scan_that_an_index_would_replace_reports() {
    let filtered = |kept, total_ms, other_work| {
        let fixture = full_scan(kept, total_ms, other_work).admit();
        findings_prepared(&fixture, |fixture| {
            run(fixture, &FilteredCheck::bind(&prepared_scans(fixture), fixture.policies(), SmallColumns))
        })
    };
    assert_reports("filtered-scan:app.orders(status)", Severity::High, filtered(100.0, 100_000_000.0, 0.0));

    assert_eq!(severity(filtered(10_000.0, 100_000_000.0, 0.0)), Some(Severity::High));
    assert_eq!(severity(filtered(10_001.0, 100_000_000.0, 0.0)), None, "it keeps more than a tenth of the table");
    assert_eq!(severity(filtered(100.0, 6_000_000.0, 0.0)), Some(Severity::High), "ten minutes a day");
    assert_eq!(severity(filtered(100.0, 5_999_999.0, 0.0)), Some(Severity::Medium));
    assert_eq!(severity(filtered(100.0, 599_999.0, 0.0)), Some(Severity::Low), "less than a minute a day");
    assert_eq!(severity(filtered(100.0, 15_000_000.0, 85_000_000.0)), Some(Severity::High), "15% of the time");
    assert_eq!(severity(filtered(100.0, 14_999_999.0, 85_000_001.0)), Some(Severity::Medium));
    assert_eq!(severity(filtered(100.0, 2_999_999.0, 97_000_001.0)), Some(Severity::Low));
    assert_eq!(severity(filtered(100.0, 499_999.0, 99_500_001.0)), None, "half a percent of the time");
}

/// The scan keeps most of the table, so no filter explains it, and the statement's plan says whose time it takes. Where
/// that is less than a minute a day, only many rows make it worth a look.
#[test]
fn full_reads_are_graded_by_the_time_of_the_statement_behind_them() {
    let read = |rows_a_day: f64, total_ms, other_work| {
        let scan = full_scan(TABLE_ROWS, total_ms, other_work).with(|fields| {
            let table = &mut fields.tables[0];
            (table.seq_scans, table.seq_rows_read) = (Some(rows_a_day * 10.0 / TABLE_ROWS), Some(rows_a_day * 10.0));
        });
        let fixture = scan.admit();
        severity(findings_prepared(&fixture, |fixture| run(fixture, &ScanHeavyCheck::bind(&prepared_scans(fixture)))))
    };
    let (few, many) = (5e6, 1e8);
    for rows in [few, many] {
        assert_eq!(read(rows, 6_000_000.0, 0.0), Some(Severity::High), "ten minutes a day");
        assert_eq!(read(rows, 5_999_999.0, 0.0), Some(Severity::Medium));
        assert_eq!(read(rows, 600_000.0, 0.0), Some(Severity::Medium), "a minute a day");
        assert_eq!(read(rows, 14_999_999.0, 85_000_001.0), Some(Severity::Medium));
    }
    for (total_ms, other_work) in [(599_999.0, 0.0), (2_999_999.0, 97_000_001.0)] {
        assert_eq!(read(many, total_ms, other_work), Some(Severity::Low));
        assert_eq!(read(99_900_000.0, total_ms, other_work), None);
    }
    assert_eq!(read(4_900_000.0, 0.99e7, 0.0), None, "49 full reads a day");
}

#[test]
fn what_a_plan_shows_is_graded_by_the_time_of_its_statement() {
    let misestimate = |shown, total_ms, other_work| {
        let fixture = full_scan(TABLE_ROWS, total_ms, other_work).admit();
        let said = || ReportText::from(culprit_model::message!("check.plan_insights.verify.rescan"));
        let insight = PlanInsight {
            rule: PortablePlanRule::Misestimate.id(),
            area: InsightArea::Statistics,
            severity: shown,
            impact: 1.0,
            fixed_weight: false,
            nodes: vec![1],
            title: said(),
            detail: said(),
            fix: said(),
            fix_sql: None,
            verify: said(),
            index_hint: None,
            scan_context: None,
        };
        let plan = fixture.base().queries()[0].plan.as_ref().unwrap();
        let readings =
            PlanInsightReading::from_plan(fixture.engine(), fixture.policies(), 0, plan, || vec![(insight, None)]);
        findings(&fixture, &PlanInsightsDiagnosis::bind(fixture.contributed(readings.collect())))
    };
    let high = Severity::High;
    assert_reports("plan-insights:misestimate:app.orders", Severity::High, misestimate(high, 100_000_000.0, 0.0));

    assert_eq!(severity(misestimate(Severity::Low, 100_000_000.0, 0.0)), None);
    assert_eq!(severity(misestimate(Severity::Medium, 100_000_000.0, 0.0)), Some(Severity::Medium));
    assert_eq!(severity(misestimate(high, 6_000_000.0, 0.0)), Some(Severity::High), "ten minutes a day");
    assert_eq!(severity(misestimate(high, 5_999_999.0, 0.0)), Some(Severity::Medium));
    assert_eq!(severity(misestimate(high, 599_999.0, 0.0)), Some(Severity::Low));
    assert_eq!(severity(misestimate(high, 299_999_999.0, 9_700_000_001.0)), Some(Severity::Medium), "under 3%");
    assert_eq!(severity(misestimate(high, 99_999_999.0, 9_900_000_001.0)), None, "under 1%");
}

#[test]
fn a_join_that_pairs_every_row_reports() {
    let joined = |text: &str, total_ms, other_work| -> Vec<Finding> {
        let fixture = full_scan(TABLE_ROWS, total_ms, other_work)
            .workload(|workload| {
                let query = &mut workload.queries[0];
                query.text = text.into();
                query.plan.as_mut().unwrap().warnings = vec![PlanWarning::NoJoinPredicate];
            })
            .admit();
        let queries = fixture.native_queries::<NoNativePlanFacts>();
        let registrations: &[PlanRegistration<NoNativePlanFacts, EngineId>] = &[];
        let reads =
            WarningRead::from_query(fixture.engine(), 0, &queries[0], fixture.plans(), registrations, |_, _| {
                NativeWarnings::default()
            });
        findings(&fixture, &PlanWarningsDiagnosis::bind(fixture.contributed(reads.collect())))
    };
    const NO_CONDITION: &str = "SELECT * FROM app.orders o, app.customers c";
    let unmatched = |total_ms, other_work| severity(joined(NO_CONDITION, total_ms, other_work));
    assert_reports("plan-warnings:q1:no-join-predicate", Severity::High, joined(NO_CONDITION, 100_000_000.0, 0.0));

    assert_eq!(unmatched(6_000_000.0, 0.0), Some(Severity::High), "ten minutes a day");
    assert_eq!(unmatched(5_999_999.0, 0.0), Some(Severity::Medium));
    assert_eq!(unmatched(599_999.0, 0.0), Some(Severity::Low));
    assert_eq!(unmatched(499_999.0, 99_500_001.0), None, "half a percent of the time");
    let on_purpose = joined("SELECT * FROM app.orders CROSS JOIN app.customers", 100_000_000.0, 0.0);
    assert_eq!(severity(on_purpose), Some(Severity::Low));
}
