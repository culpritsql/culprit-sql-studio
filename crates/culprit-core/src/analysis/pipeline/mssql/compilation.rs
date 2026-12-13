use super::admit_explanation;
use crate::SnapshotDraft as Snapshot;

pub(crate) fn explain(
    snapshot: &mut Snapshot,
    engine: culprit_model::engine_access::EngineAccess,
) -> Option<culprit_mssql::query_store::compilation::report::CompilationReport> {
    let captured = crate::facts::mssql::query_compilation(snapshot)?;
    let mut source = snapshot.sources.iter().find(|source| *source.source == *captured.source).cloned();
    // The source can also expose database-wide totals. The validated point independently establishes its own
    // selected row set, including an empty one; a failed or partial read is never upgraded by that projection.
    if captured.observations.is_empty()
        && let Some(source) =
            source.as_mut().filter(|source| source.state == culprit_model::coverage::SourceState::Collected)
    {
        source.state = culprit_model::coverage::SourceState::Empty;
    }
    let result = if captured.is_valid() && captured.fits_database(&snapshot.database_identity()) {
        let rows: Vec<_> = captured.observations.iter().collect();
        let evidence = crate::analysis::compilation::CompilationEvidence {
            engine,
            context: captured.context.as_ref(),
            observations: &rows,
            source: source.as_ref(),
            definitions: None,
        };
        crate::analysis::compilation::explain(evidence).and_then(|mut report| {
            if let Some(baseline) = &snapshot.compilations_before {
                report.comparison = Some(crate::analysis::compilation::compare(evidence, baseline)?);
            }
            Ok(report)
        })
    } else {
        Err(culprit_model::error::Error::invalid(culprit_model::t!("view.compilation.invalid")))
    };
    let source_id = captured.source.clone();
    admit_explanation(snapshot, source_id, culprit_model::message!("view.compilation.invalid"), result)
}
