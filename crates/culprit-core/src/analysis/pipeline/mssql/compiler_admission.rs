//! Replay the preserved native admission facts without borrowing a workload population or the scan's host clock.
use super::admit_explanation;
use crate::SnapshotDraft as Snapshot;
use culprit_model::t;

pub(crate) fn explain(snapshot: &mut Snapshot) -> Option<crate::CompilerAdmissionReport> {
    let captured = crate::facts::mssql::compiler_admission(snapshot)?;
    let source_id = captured.source.clone();
    let source = snapshot.sources.iter().find(|source| *source.source == *source_id);
    let result = if captured.observations.iter().all(|row| match &row.body {
        crate::ObservationBody::Engine(crate::facts::EngineFact::Mssql(crate::facts::MssqlFact::CompilerWaiter(
            waiter,
        ))) => waiter.request.database_context_is_consistent(&snapshot.server.database),
        _ => true,
    }) {
        crate::analysis::compiler_admission::explain(captured, source)
    } else {
        Err(crate::Error::invalid(t!("view.compiler_admission.invalid")))
    };
    admit_explanation(snapshot, source_id, crate::message!("view.compiler_admission.invalid"), result)
}
