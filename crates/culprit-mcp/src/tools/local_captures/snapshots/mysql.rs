use super::*;
use culprit_core::local_capture_analysis::MysqlSnapshotReport;
use culprit_workspace::presentation::waits::wire::member_replication;

/// Associate each displayed entry with the qualified original key.
pub(super) fn report_value(analysis: &LocalSnapshotAnalysis, report: &MysqlSnapshotReport) -> Value {
    let view = match report {
        MysqlSnapshotReport::GroupReplication(report) => report.public_view(),
        MysqlSnapshotReport::Galera(report) => report.public_view(),
    };
    let original_entries = view.entries;
    let mut value = member_replication::value(view);
    if let Some(entries) = value["entries"].as_array_mut() {
        for (entry, original) in entries.iter_mut().zip(original_entries) {
            entry["reference"] = json!(super::reference(analysis, &original.reference.observation_key));
        }
    }
    value
}
