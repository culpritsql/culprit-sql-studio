//! Replay the preserved native admission facts without borrowing a workload population or the scan's host clock.
use super::admit_explanation;
use crate::SnapshotDraft as Snapshot;
use culprit_model::t;

pub(crate) fn explain(
    snapshot: &mut Snapshot,
) -> Option<culprit_mssql_portable::reports::admission::CompilerAdmissionReport> {
    let captured = crate::facts::mssql::compiler_admission(snapshot)?;
    let source_id = captured.source.clone();
    let source = snapshot.sources.iter().find(|source| *source.source == *source_id);
    let result = if captured.fits_database(&snapshot.server.database) {
        crate::analysis::compiler_admission::explain(captured, source)
    } else {
        Err(culprit_model::error::Error::invalid(t!("view.compiler_admission.invalid")))
    };
    admit_explanation(snapshot, source_id, culprit_model::message!("view.compiler_admission.invalid"), result)
}
