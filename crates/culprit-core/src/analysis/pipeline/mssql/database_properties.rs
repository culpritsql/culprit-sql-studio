use super::admit_explanation;
use crate::SnapshotDraft as Snapshot;

pub(crate) fn explain(
    snapshot: &mut Snapshot,
    access: crate::EngineAccess,
) -> Option<Box<crate::DatabasePropertiesReport>> {
    match crate::analysis::database_properties::explain_snapshot_in(snapshot, access) {
        Ok(report) => report.map(Box::new),
        Err(error) => admit_explanation(
            snapshot,
            crate::telemetry::DATABASE_PROPERTIES_SOURCE.into(),
            crate::message!("view.database_properties.invalid"),
            Err(error),
        ),
    }
}
