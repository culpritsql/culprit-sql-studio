use culprit_model::Counter;
use culprit_mssql::query_store::compilation::baseline::{CompilationBaseline, CompilationCounterPoint};

fn point() -> CompilationCounterPoint {
    let native = super::super::tests::observation();
    let row = crate::Observation::sample(
        culprit_mssql::read_sources::query_store::QUERY_COMPILATION.id,
        native.key().unwrap(),
        crate::ObservationBody::Engine(crate::facts::EngineFact::Mssql(
            crate::facts::MssqlFact::MssqlQueryCompilation(Box::new(native)),
        )),
    );
    CompilationCounterPoint::from_row(&row).unwrap()
}

#[test]
fn compact_baselines_preserve_native_average_and_wide_count_without_sql_or_memory() {
    let point = point();
    assert!(point.is_valid());
    assert_eq!(point.compilations, Counter::new(9_007_199_254_740_993));
    assert_eq!(point.average_duration_us, 1500.5);
    let json = serde_json::to_value(&point).unwrap();
    assert_eq!(json["average_duration_us"], 1500.5);
    assert!(json.get("statement").is_none() && json.get("memory").is_none());
    assert_eq!(serde_json::from_value::<CompilationCounterPoint>(json).unwrap(), point);
}

#[test]
fn native_mean_is_required_and_invalid_means_never_turn_into_a_zero_baseline() {
    for average in [f64::NAN, f64::INFINITY, f64::NEG_INFINITY, -1.0] {
        let mut point = point();
        point.average_duration_us = average;
        assert!(!point.is_valid());
    }
    let mut json = serde_json::to_value(point()).unwrap();
    json.as_object_mut().unwrap().remove("average_duration_us");
    assert!(serde_json::from_value::<CompilationCounterPoint>(json).is_err());
    let mut point = point();
    point.average_duration_us = 0.0;
    assert!(point.is_valid(), "native zero remains distinct from unavailable or invalid metadata");
}

#[test]
fn measured_empty_compilation_baseline_still_claims_sql_server() {
    let owner = culprit_portable_roster::builtin_subset(&[culprit_portable_roster::engine_ids::MSSQL]).unwrap();
    let foreign = culprit_portable_roster::builtin_subset(&[culprit_portable_roster::engine_ids::POSTGRES]).unwrap();
    let baseline = CompilationBaseline::from_rows::<crate::Observation>(
        "original-compiler-read",
        None,
        Some(culprit_model::coverage::SourceState::Empty),
        &[],
        None,
    )
    .unwrap();
    assert!(baseline.is_valid());
    assert!(owner.admit_value(&baseline).is_ok());
    assert!(foreign.admit_value(&baseline).is_err());
}
