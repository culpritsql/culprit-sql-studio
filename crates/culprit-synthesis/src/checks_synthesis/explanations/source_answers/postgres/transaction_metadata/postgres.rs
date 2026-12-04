use super::*;
use culprit_core::evidence::NativeProjection;
use culprit_core::telemetry::PostgresDataset;
use culprit_model::locate_error;

pub(super) fn slru_inputs<'a>(
    originals: &[&'a dyn OriginalProjection<NativeProjection>],
) -> Result<Vec<culprit_checks::transaction_metadata::SlruOriginal<'a>>> {
    let mut inputs = Vec::new();
    for original in originals.iter().copied().filter(|original| {
        matches!(
            &original.source().observation,
            SourceObservation::Snapshot {
                snapshot,
                header: Some(SnapshotCaptureHeader::SourceRead(_)),
                scope: Some(_),
            } if snapshot.dataset == SnapshotDataset::Postgres(PostgresDataset::TransactionMetadata)
        )
    }) {
        for (position, row) in original.records().iter().enumerate() {
            if !matches!(
                row.row().record,
                TelemetryRecord::Operational(culprit_core::Observation {
                    body: culprit_core::ObservationBody::Engine(culprit_core::facts::EngineFact::Postgres(
                        culprit_core::facts::PostgresFact::PostgresTransactionMetadata(_)
                    )),
                    ..
                })
            ) {
                return Err(locate_error!(invalid()));
            }
            inputs.push(culprit_checks::transaction_metadata::SlruOriginal {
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
            let TelemetryRecord::Operational(culprit_core::Observation {
                body:
                    culprit_core::ObservationBody::Engine(culprit_core::facts::EngineFact::Postgres(
                        culprit_core::facts::PostgresFact::PostgresTransactionMetadata(point),
                    )),
                ..
            }) = &original.records()[position].row().record
            else {
                return Err(locate_error!(invalid()));
            };
            if !point.fits_source_scope(original.source()) {
                return Err(locate_error!(invalid()));
            }
            Ok(point.as_ref())
        })
        .transpose()?;
    Ok(point)
}
