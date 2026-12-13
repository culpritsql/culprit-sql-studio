use super::{OriginalProjection, Result};
use crate::evidence::NativeProjection;
use crate::retained_synthesis::checks_synthesis::invalid;
use crate::telemetry::NativeDataset;
use crate::telemetry::{
    PostgresTransactionMetadata, SnapshotCaptureHeader, SnapshotDataset, SourceObservation, TelemetryRecord,
};
use culprit_evidence::original_projection::references::resolve;
use culprit_model::locate_error;
use culprit_postgres_knowledge::transaction_metadata::TransactionMetadataAnswer;
use culprit_postgres_portable::capture::PostgresDataset;

pub(super) fn slru_inputs<'a>(
    originals: &[&'a dyn OriginalProjection<NativeProjection>],
) -> Result<Vec<crate::analysis::transaction_metadata::SlruOriginal<'a>>> {
    let mut inputs = Vec::new();
    for original in originals.iter().copied().filter(|original| {
        matches!(
            &original.source().observation,
            SourceObservation::Snapshot {
                snapshot,
                header: Some(SnapshotCaptureHeader::SourceRead(_)),
                scope: Some(_),
            } if snapshot.dataset == SnapshotDataset::Native(NativeDataset::Postgres(PostgresDataset::TransactionMetadata))
        )
    }) {
        for (position, row) in original.records().iter().enumerate() {
            if !matches!(
                row.row().record,
                TelemetryRecord::Operational(crate::Observation {
                    body: crate::ObservationBody::Engine(crate::facts::EngineFact::Postgres(
                        crate::facts::PostgresFact::PostgresTransactionMetadata(_)
                    )),
                    ..
                })
            ) {
                return Err(locate_error!(invalid()));
            }
            inputs.push(culprit_core::analysis::transaction_metadata::SlruOriginal {
                source: original.source(),
                reference: original.reference(position)?,
                record: &row.row().record,
                read_complete: original.is_read_complete(),
            });
        }
    }
    Ok(inputs)
}

pub(super) fn resolved_point<'a>(
    originals: &[&'a dyn OriginalProjection<NativeProjection>],
    answer: &TransactionMetadataAnswer,
) -> Result<Option<&'a PostgresTransactionMetadata>> {
    let selected = answer.observation.as_ref().map(|reference| resolve(originals, reference)).transpose()?.flatten();
    let point = selected
        .map(|(original, position)| {
            if original.original() != &answer.result
                || original.source().observation.execution_context() != Some(&answer.result_context)
            {
                return Err(locate_error!(invalid()));
            }
            let TelemetryRecord::Operational(crate::Observation {
                body:
                    crate::ObservationBody::Engine(crate::facts::EngineFact::Postgres(
                        crate::facts::PostgresFact::PostgresTransactionMetadata(point),
                    )),
                ..
            }) = &original.records()[position].row().record
            else {
                return Err(locate_error!(invalid()));
            };
            if !crate::telemetry::transaction_metadata_fits_source(point, original.source()) {
                return Err(locate_error!(invalid()));
            }
            Ok(point.as_ref())
        })
        .transpose()?;
    Ok(point)
}
