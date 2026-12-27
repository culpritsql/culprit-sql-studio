use super::*;
use crate::{
    capture_dataset::MysqlCaptureDataset,
    own_reports::captures::{Body, Capture, Fact, Row, context, instance, redacted},
    runtime_distribution_report::tests::population,
    session_memory::tests::observation,
};
use culprit_check_kit::presentation::text::BRIEF_FINDING_LIMIT;
use culprit_model::{
    LocalizedText, MeasurementScope, SourceId, SourceOutcome, SourceState, StateSourceCoverage, i18n,
    i18n::ReportText,
    identity::{DatabaseIdentity, NativeIdentity},
    t,
    time::ResetMarker,
    workload::StatementRuntimeDistribution,
};
use culprit_mysql_portable::reports::RuntimeDistributionExplanation;
use culprit_protocol::{CollectionTarget, ObservedSourceId, SourcePartition, saved_report::Kept};

fn row(point: StatementRuntimeDistribution) -> Row {
    Row {
        source: ObservedSourceId::new(&point.distribution.source),
        key: point.key().unwrap(),
        body: Body::Distribution(Box::new(point)),
    }
}

/// The summary and the histogram of one digest, each from its own table.
fn capture() -> Capture {
    let rows = vec![row(population("summary", false)), row(population("histogram", true))];
    let mut context = context(instance("server", "uuid"));
    context.target = CollectionTarget::Database(DatabaseIdentity::server(crate::ID, "orders", "server", 3306, None));
    context.partition = SourcePartition::Target;
    Capture {
        context,
        source: "runtime-distributions",
        dataset: MysqlCaptureDataset::RuntimeDistributions,
        measured: MeasurementScope::Database,
        scope: None,
        sources: ["summary", "histogram"].map(|source| StateSourceCoverage::collected(source.into(), 1)).into(),
        records: rows.len() as u32,
        rows,
    }
}

fn read(capture: &Capture, kept: Kept<'_>) -> Result<RuntimeDistributionReport> {
    capture.read(kept, saved).map(|made| {
        let MysqlReport::RuntimeDistributions(report) = made else { panic!("another report") };
        *report
    })
}

#[test]
fn a_saved_capture_keeps_each_population_and_each_source_apart() {
    let report = read(&capture(), Kept::Everything).unwrap();
    assert_eq!(report.entries.len(), 2);
    assert_ne!(report.entries[0].observed_at, report.entries[1].observed_at);
    assert_eq!(report.sources.iter().map(|source| source.state).collect::<Vec<_>>(), [SourceState::Collected; 2]);
}

#[test]
fn a_population_of_another_time_another_scope_or_another_kind_breaks_the_saved_capture() {
    let whole = |change: &dyn Fn(&mut StatementRuntimeDistribution)| {
        let mut point = population("histogram", true);
        change(&mut point);
        let mut capture = capture();
        capture.rows[1] = row(point);
        read(&capture, Kept::Everything)
    };
    assert!(whole(&|_| {}).is_ok());
    let late = culprit_model::UtcInstant::parse("2020-01-01T00:00:02Z").unwrap();
    assert!(whole(&|point| point.observed_at = late.clone()).is_err());
    assert!(whole(&|point| point.scope = MeasurementScope::Server).is_err());
    let mut foreign = capture();
    foreign.rows[1].body = Body::Own(Box::new(Fact::SessionMemory(Box::new(observation("thread-1")))));
    assert!(read(&foreign, Kept::Everything).is_err(), "a row of another kind");
}

#[test]
fn a_lost_row_makes_its_source_partial_and_says_so_in_the_limits() {
    let mut cut = capture();
    cut.rows.truncate(1);
    let report = read(&cut, Kept::Unproven).unwrap();
    assert_eq!(report.entries.len(), 1);
    assert!(report.sources.iter().all(|source| source.state == SourceState::Partial));
    assert!(report.limitations.contains(&t!("view.runtime_distributions.limit.coverage")));
}

fn long_report() -> RuntimeDistributionReport {
    let source = |name: &str, state, reason| SourceOutcome { source: SourceId::parse(name).unwrap(), state, reason };
    let hidden = LocalizedText::engine("Histogram visibility was not established.");
    RuntimeDistributionReport {
        sources: vec![
            source("native-summary", SourceState::Collected, None),
            source("native-histogram", SourceState::Unavailable, Some(hidden)),
        ],
        title: ReportText::display_only("Recorded distributions"),
        summary: "The summary and histogram have separate populations.".into(),
        limitations: vec!["These points establish neither a complete history nor a cause.".into()],
        entries: (0..ENTRY_LIMIT + 1)
            .map(|index| RuntimeDistributionExplanation {
                observation_key: format!("private-record-{index}"),
                identity: NativeIdentity::new("private-native-identity"),
                observed_at: "2026-11-14T00:00:00Z".into(),
                reset: ResetMarker::Unknown,
                title: "x".repeat(1000),
                explanation: "private detailed evidence".into(),
                metrics: vec![],
                investigation: "private investigation details".into(),
                verify: "private verification details".into(),
            })
            .collect(),
    }
}

#[test]
fn distribution_output_keeps_independent_source_coverage_and_bounds_details() {
    let mut report = long_report();
    let brief = text(&report);
    for (key, source) in [
        ("evidence.cli.native_source.collected", "native-summary"),
        ("evidence.cli.native_source.unavailable", "native-histogram"),
    ] {
        assert!(brief.contains(&i18n::t(key, &[("source", source.into())])));
    }
    assert!(brief.contains(report.sources[1].reason_text().unwrap()));
    assert!(brief.contains(&report.limitations[0]));
    assert_eq!(brief.matches('•').count(), BRIEF_FINDING_LIMIT);
    assert!(!brief.contains("private-"));
    assert!(!brief.contains("private detailed"));

    report.sources.clear();
    assert!(text(&report).contains(&t!("evidence.cli.source_unknown")));
}

#[test]
fn a_reader_gets_the_first_populations_and_never_the_native_identity_or_an_unmasked_reason() {
    let report = long_report();
    let shown = shown(&report, redacted());
    assert_eq!(shown["entries_retained"], ENTRY_LIMIT + 1);
    assert_eq!(shown["entries"].as_array().unwrap().len(), ENTRY_LIMIT);
    assert_eq!(shown["sources"][1]["state"], "unavailable");
    assert!(shown["sources"][1]["reason"].is_null());
    assert!(!shown.to_string().contains("private-native-identity"));
}
