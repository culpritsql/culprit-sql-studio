//! Each check of this package needs a scan that makes it report, or it could stop reporting unnoticed.

use culprit_check_kit::{
    SharedCheck,
    index_definition::KeyLayout,
    test_support::{FixtureScan, ScanFixture, checks_without_a_scan, profile::PROFILE},
};
use culprit_model::{
    Engine, EngineId, PlanPolicy, Profile, ReadUnit, Severity,
    catalog::IndexUsageScope,
    finding::Actionability,
    plan::{NoNativePlanFacts, PlanContributions, PlanRegistration},
    profile::{ReportingProfile, StatementMetricValues},
    workload::{QueryTrend, Timeline, TimelineSource},
};

use crate::{
    indexes::{AdmittedCatalog, CatalogFacts, catalog::Usage, filter_groups::PreparedScans},
    pipeline::finalize_and_rank_findings,
};

mod indexes;
mod plans;
mod posture;
pub(crate) mod queries;
mod regression;
mod server;
mod workload;
pub(crate) mod writing;

/// An engine that counts the rows each statement examined instead of the pages it read.
pub(crate) static COUNTS_ROWS_EXAMINED: Profile = Profile {
    reporting: &ReportingProfile {
        statement_metrics: StatementMetricValues {
            reads: ReadUnit::RowsExamined,
            ..PROFILE.reporting.statement_metrics
        },
        ..*PROFILE.reporting
    },
    ..PROFILE
};

/// The fixture's catalog, read in full, with ordered indexes whose reads were counted for `watched_days`.
pub(crate) fn admitted_catalog(fixture: &FixtureScan, watched_days: f64) -> AdmittedCatalog<'_> {
    catalog_counted_on(fixture, IndexUsageScope::AllReadMembers, watched_days)
}

/// The same catalog, with the reads counted on these servers only.
pub(crate) fn catalog_counted_on(
    fixture: &FixtureScan,
    scope: IndexUsageScope,
    watched_days: f64,
) -> AdmittedCatalog<'_> {
    let facts = CatalogFacts {
        catalog_available: true,
        layouts: vec![KeyLayout::Ordered; fixture.base().fields().indexes.len()],
        usage: Usage { scope: Some(scope), watched_days: Some(watched_days) },
    };
    AdmittedCatalog::admit(&fixture.scan(), &fixture.contributed(facts)).unwrap()
}

/// The full scans of that catalog, with an index to look for on every table.
pub(crate) fn prepared_scans(fixture: &FixtureScan) -> PreparedScans<'_> {
    let catalog = admitted_catalog(fixture, 10.0);
    PreparedScans::admit(catalog, &fixture.scan(), fixture.roster(), |_, _| true).unwrap()
}

/// What the engine has installed for its plans: no reader, and these additions to what a plan says.
pub(crate) fn plan_registrations(
    engine: Engine,
    hooks: Option<&'static PlanContributions<NoNativePlanFacts>>,
) -> [PlanRegistration<NoNativePlanFacts, EngineId>; 1] {
    let policy: &'static PlanPolicy = Box::leak(Box::new(engine.plan_policy()));
    [PlanRegistration { id: policy.id, policy, codecs: &[], deadlocks: &[], events: &[], hooks }]
}

/// The first statement as Culprit's own scans of the last day measured it, beside `others` milliseconds of other work.
/// Its source keeps running totals.
pub(crate) fn over_a_day_of_scans(scan: ScanFixture, runs: f64, mean_ms: f64, others: f64) -> ScanFixture {
    scan.workload(|workload| {
        let time = runs * mean_ms;
        workload.windowed = false;
        workload.queries[0].trend =
            Some(QueryTrend { time_ms: vec![Some(time)], executions: vec![Some(runs)], ..Default::default() });
        workload.timeline = Some(Timeline {
            source: TimelineSource::Scans,
            starts: vec!["2026-10-10T12:00:00Z".into()],
            end: ScanFixture::TAKEN_AT.into(),
            time_ms: vec![Some(time + others)],
            executions: vec![Some(runs + 1.0)],
            unknown: None,
        });
    })
}

#[test]
fn every_check_has_a_scan_that_makes_it_report() {
    // The engine that has the evidence decides these two, so its package needs the scan.
    let elsewhere = [SharedCheck::Config, SharedCheck::TableBloat];
    let own: Vec<_> = SharedCheck::ALL.iter().copied().filter(|check| !elsewhere.contains(check)).collect();
    let silent = checks_without_a_scan(env!("CARGO_MANIFEST_DIR"), &own, &[]);
    assert_eq!(silent, [""; 0], "a check without `assert_reports`");
}

/// A small improvement can wait. What is graded higher needs attention, whatever its check said.
#[test]
fn only_a_low_improvement_stays_optional() {
    for (severity, kept) in [
        (Severity::Low, Actionability::OptionalImprovement),
        (Severity::Medium, Actionability::NeedsAttention),
        (Severity::High, Actionability::NeedsAttention),
    ] {
        let mut found = workload::spill(1.0);
        found[0].severity = severity;
        found[0].actionability = Actionability::OptionalImprovement;
        finalize_and_rank_findings(&mut found, |finding| finding, |finding| finding, |_| false);
        assert_eq!(found[0].actionability, kept, "{severity:?}");
    }
}
