use super::{
    BTreeMap, CollectedQueryPopulation, CollectedQueryWindowAnalysis, CollectedRuntimeTimeTotal,
    CollectedWindowSection, Gap, Limit, WindowPopulationComparison, compare_populations,
};
use culprit_model::{
    CaptureIdentity, ComponentVersion, NativeIdentity, TelemetryInterval,
    analysis_provenance::{AnalysisOrigin, AnalysisProvenance, PipelineProvenance},
    changes::ChangeStatus,
    derived_diagnosis::{CollectedAnalysisLimitation, CollectedQueryRuntimeTotals},
};
use culprit_portable_roster::{builtin_roster, engine_ids as ids};
use culprit_protocol::{
    CollectedWindowInput, DiagnosticCaptureRef, PublishedResourceWindow,
    collected_analysis::CollectedQueryAnalysisResult, collected_window::CollectedWindowComparison,
};
use serde_json::json;

const MORNING: (&str, &str) = ("2026-03-01T04:00:00Z", "2026-03-01T05:00:00Z");
const NEXT_HOUR: (&str, &str) = ("2026-03-01T05:00:00Z", "2026-03-01T06:00:00Z");

/// A statement's number, its text, its runs and their total time.
type Measured = (&'static str, &'static str, f64, f64);

fn section(owner: &str, (from, until): (&str, &str), queries: &[Measured]) -> CollectedWindowSection {
    let observed = PublishedResourceWindow { from: from.into(), until: until.into() };
    let population = CollectedQueryPopulation::Population { identity: NativeIdentity::new(owner) };
    let (runs, total_ms) = queries.iter().fold((0.0, 0.0), |sum, query| (sum.0 + query.2, sum.1 + query.3));
    let statistics = queries.iter().map(|(id, text, runs, total)| {
        json!({ "id": id, "text": text, "executions": runs, "total_time_ms": total, "mean_time_ms": total / runs,
                "plans": [], "waits": [] })
    });
    CollectedWindowSection {
        engine: ids::MSSQL,
        analysis_id: "a".repeat(64),
        scope_id: "b".repeat(64),
        native_scope_qualified: true,
        population: population.clone(),
        inputs: vec![CollectedWindowInput {
            original: DiagnosticCaptureRef {
                capture: CaptureIdentity { observation_id: from.into(), revision: None },
                source_scope_id: "b".repeat(64),
                manifest_sha256: "c".repeat(64).into(),
            },
            interval: TelemetryInterval { native_id: from.into(), from: from.into(), until: until.into() },
            runtime_rows: Some(1),
            wait_rows: None,
            read_complete: true,
            queries: vec![],
        }],
        observed,
        catalog_inputs: vec![],
        context_issues: vec![],
        plan_references: BTreeMap::new(),
        analysis: CollectedQueryAnalysisResult {
            runtime_totals: Some(CollectedQueryRuntimeTotals {
                executions: runs.to_string(),
                query_identities: queries.len().to_string(),
                duration: CollectedRuntimeTimeTotal::Complete { total_ms },
                cpu: CollectedRuntimeTimeTotal::Incomplete,
            }),
            population,
            query_inputs: vec![],
            workload: serde_json::from_value(json!({
                "source": "query-store", "windowed": true, "total_time_ms": total_ms, "total_executions": runs,
                "query_count": queries.len(), "queries": statistics.collect::<Vec<_>>(),
            }))
            .unwrap(),
            findings: vec![],
            assessments: vec![],
            locked: vec![],
            limitations: vec![],
            provenance: AnalysisProvenance {
                analyzer: ComponentVersion::unknown("window-comparison-fixture"),
                pipeline: PipelineProvenance { prepare: vec![], checks: vec![], refine: vec![] },
                extensions: vec![],
                origin: AnalysisOrigin::ArchivedTelemetry,
                collection: None,
                previous_analyzer: None,
                baselines: vec![],
            },
        },
        comparison: CollectedWindowComparison {
            rules_version: "1".into(),
            baseline_inputs: vec![],
            recent_inputs: vec![],
            changes: None,
            gaps: vec![],
        },
    }
}

fn window(sections: Vec<CollectedWindowSection>) -> CollectedQueryWindowAnalysis {
    CollectedQueryWindowAnalysis {
        rules_version: "1".into(),
        requested: PublishedResourceWindow { from: MORNING.0.into(), until: NEXT_HOUR.1.into() },
        sections,
        superseded: vec![],
        gaps: vec![],
    }
}

fn compare(before: Vec<CollectedWindowSection>, after: Vec<CollectedWindowSection>) -> Vec<WindowPopulationComparison> {
    compare_populations(&window(before), &window(after), &builtin_roster()).unwrap()
}

/// A slower statement of the archive meets the bar a slower statement of a live connection does.
#[test]
fn a_statement_got_slower_by_the_rule_that_compares_two_periods() {
    let before =
        [("seldom", "SELECT 1", 6.0, 60.0), ("tiny", "SELECT 2", 20.0, 2.0), ("slow", "SELECT 3", 20.0, 200.0)];
    let after = [("seldom", "SELECT 1", 6.0, 78.0), ("tiny", "SELECT 2", 20.0, 4.0), ("slow", "SELECT 3", 20.0, 400.0)];
    let [compared] = &compare(vec![section("a", MORNING, &before)], vec![section("a", MORNING, &after)])[..] else {
        panic!("one execution population")
    };
    let told: BTreeMap<_, _> = compared
        .queries
        .as_ref()
        .unwrap()
        .iter()
        .map(|query| (query.query_id.as_str(), (query.status, query.ratio)))
        .collect();
    assert_eq!(told["seldom"].0, ChangeStatus::LowSample);
    assert_eq!(told["tiny"].0, ChangeStatus::Unchanged);
    assert_eq!(told["slow"], (ChangeStatus::Regressed, Some(2.0)));
    assert!(compared.gaps.is_empty());
}

/// Two databases of one server, or two members of a cluster, can use one statement number for different work.
#[test]
fn a_statement_is_judged_inside_its_own_population() {
    let quick = [("7", "SELECT 1", 20.0, 200.0)];
    let slow = [("7", "SELECT 1", 20.0, 2000.0)];
    let hour = |first: &str, second: &str| vec![section(first, MORNING, &quick), section(second, MORNING, &slow)];
    let compared = compare(hour("a", "b"), hour("a", "b"));
    assert_eq!(compared.len(), 2);
    for population in &compared {
        let [query] = population.queries.as_ref().unwrap().as_slice() else { panic!("one statement") };
        assert_eq!(query.status, ChangeStatus::Unchanged);
    }
}

#[test]
fn a_number_given_to_other_sql_is_not_the_same_statement() {
    let before = section("a", MORNING, &[("7", "SELECT 1", 20.0, 200.0)]);
    let after = section("a", MORNING, &[("7", "DELETE FROM orders", 20.0, 2000.0)]);
    let [compared] = &compare(vec![before], vec![after])[..] else { panic!("one execution population") };
    let queries = compared.queries.as_ref().unwrap();
    assert_eq!(queries.len(), 2);
    assert!(queries.iter().all(|query| query.status == ChangeStatus::NotComparable && query.ratio.is_none()));
    assert!(matches!(
        compared.gaps.as_slice(),
        [Gap::QueryMissingFromPeriod { .. }, Gap::QueryMissingFromPeriod { .. }]
    ));
}

/// What wasn't compared says so. An empty list would read as "nothing got slower".
#[test]
fn windows_that_do_not_establish_the_same_work_are_not_compared() {
    let one = || section("a", MORNING, &[("7", "SELECT 1", 20.0, 200.0)]);
    let refused = |before: Vec<CollectedWindowSection>, after: Vec<CollectedWindowSection>| {
        let [compared] = &mut compare(before, after)[..] else { panic!("one execution population") };
        assert!(compared.queries.is_none());
        std::mem::take(&mut compared.gaps)
    };
    assert!(matches!(refused(vec![], vec![one()])[..], [Gap::PopulationMissingFromWindow]));
    assert!(matches!(refused(vec![one()], vec![])[..], [Gap::PopulationMissingFromWindow]));

    let mut unqualified = one();
    unqualified.native_scope_qualified = false;
    assert!(matches!(refused(vec![one()], vec![unqualified])[..], [Gap::UnqualifiedScope]));
    let mut unknown = [one(), one()];
    unknown.iter_mut().for_each(|section| section.population = CollectedQueryPopulation::Unknown);
    let [before, after] = unknown;
    assert!(matches!(refused(vec![before], vec![after])[..], [Gap::UnknownPopulation]));
    let mut incomplete = one();
    incomplete.inputs[0].read_complete = false;
    assert!(matches!(refused(vec![incomplete], vec![one()])[..], [Gap::IncompleteOriginal]));
    let mut unmeasured = one();
    unmeasured.analysis.runtime_totals.as_mut().unwrap().duration = CollectedRuntimeTimeTotal::Incomplete;
    assert!(matches!(refused(vec![one()], vec![unmeasured])[..], [Gap::MissingRuntimeDenominator]));
    assert!(matches!(refused(vec![one(), one()], vec![one()])[..], [Gap::TooFewIntervals]));
}

#[test]
fn separate_sections_of_one_window_add_up_and_a_statement_left_out_is_told() {
    let hour = |time, total| section("a", time, &[("7", "SELECT 1", 10.0, total)]);
    let mut late = hour(NEXT_HOUR, 300.0);
    late.analysis.limitations =
        vec![CollectedAnalysisLimitation { record_id: None, reason: Limit::MissingQueryDefinition }];
    let [compared] = &compare(vec![hour(MORNING, 100.0)], vec![hour(MORNING, 100.0), late])[..] else {
        panic!("one execution population")
    };
    let [query] = compared.queries.as_ref().unwrap().as_slice() else { panic!("one statement") };
    assert_eq!((query.status, query.ratio), (ChangeStatus::Regressed, Some(2.0)));
    assert_eq!(query.recent.as_ref().unwrap().executions, Some(20.0));
    assert!(matches!(compared.gaps.as_slice(), [Gap::IncompleteQueryProjection]));
}
