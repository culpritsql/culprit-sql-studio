use super::*;
use culprit_core::facts::PostgresFact;
use culprit_model::locate_error;

#[derive(Serialize)]
#[serde(tag = "kind", content = "data", rename_all = "kebab-case")]
enum PublicObservation<'a> {
    Jobs { snapshot: &'a StateSnapshotDescription, metadata: &'a TimescaleJobsMetadata },
}

pub(super) fn project(value: &SourceObservation, fact: &PostgresFact) -> Result<Value> {
    let projected = match (value, fact) {
        (
            SourceObservation::Activity {
                snapshot,
                header: Some(ActivityCaptureHeader::FocusedBlocking { result }),
                ..
            },
            PostgresFact::BlockingMaintenanceProgress(_),
        ) => return focused_blocking(snapshot, result),
        (SourceObservation::Snapshot { snapshot, header: None, .. }, PostgresFact::TimescaleJobsScope { metadata }) => {
            PublicObservation::Jobs { snapshot, metadata }
        }
        _ => {
            return Err(locate_error!(
                DeliveryProblem::Integrity.error(),
                "evidence.publication_context.postgres_fact"
            ));
        }
    };
    serialize(projected)
}
