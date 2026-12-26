//! Current source families and authenticated originals remain independent; no join uses current labels.
use super::admit_explanation;
use crate::SnapshotDraft as Snapshot;
pub(crate) fn explain(snapshot: &mut Snapshot) -> Vec<crate::IndexConfigurationReport> {
    let mut reports = Vec::new();
    for (dataset, source) in [
        (crate::telemetry::SnapshotDataset::Indexes, culprit_model::coverage::sources::INDEXES),
        (crate::telemetry::SnapshotDataset::Tables, culprit_model::coverage::sources::TABLES),
    ] {
        match crate::analysis::index_configuration::explain_snapshot(snapshot, dataset) {
            Ok(Some(report)) => reports.push(report),
            Ok(None) => {}
            Err(error) => {
                let _ = admit_explanation(
                    snapshot,
                    source.into(),
                    culprit_model::message!("view.index_configuration.invalid"),
                    Err::<(), _>(error),
                );
            }
        }
    }
    if let Some(originals) = super::recorded_operational::explain(
        culprit_mssql::facts::scan::SavedOriginals::IndexConfigurations.iter(snapshot),
        crate::analysis::index_configuration::explain_recorded,
        culprit_mssql::catalog::indexes::configuration_report::unavailable,
        culprit_model::message!("view.index_configuration.invalid"),
        |shown, total| {
            culprit_model::message!("view.index_configuration.presentation_limited", shown = shown, total = total)
        },
    ) {
        reports.extend(originals);
    }
    reports
}
