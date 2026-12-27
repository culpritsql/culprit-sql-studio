use culprit_core::telemetry::{DiagnosticOriginalCondition, TelemetryRecord};
use culprit_model::MeasurementScope;

#[test]
fn replay_requires_the_original_sample_envelope() {
    let (source, rows) = crate::capture_fixtures::diagnostic_originals::ysql_storage_wait_evidence();
    let [TelemetryRecord::Operational(row)] = rows.as_slice() else { panic!() };
    let accepts = |sample: &culprit_core::Observation| {
        DiagnosticOriginalCondition::from_record(&source, &TelemetryRecord::Operational(sample.clone())).is_some()
    };
    assert!(accepts(row));
    assert!(!accepts(&row.clone().with_scope(MeasurementScope::Database)));
    assert!(!accepts(&row.clone().with_identity(culprit_model::NativeIdentity::new("other"))));
    let mut wrong = row.clone();
    wrong.key.push('0');
    assert!(!accepts(&wrong));
}
