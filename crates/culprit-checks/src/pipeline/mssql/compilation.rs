use super::*;

pub(crate) fn explain(
    snapshot: &mut Snapshot,
    engine: culprit_core::EngineAccess,
) -> Option<culprit_core::CompilationReport> {
    let captured = culprit_core::facts::mssql::query_compilation(snapshot)?;
    let mut source = snapshot.sources.iter().find(|source| source.source == captured.source).cloned();
    // The source can also expose database-wide totals. The validated point independently establishes its own
    // selected row set, including an empty one; a failed or partial read is never upgraded by that projection.
    if captured.observations.is_empty()
        && let Some(source) = source.as_mut().filter(|source| source.state == culprit_core::SourceState::Collected)
    {
        source.state = culprit_core::SourceState::Empty;
    }
    let result = if captured.is_valid() && captured.fits_database(&snapshot.database_identity()) {
        let rows: Vec<_> = captured.observations.iter().collect();
        let evidence = crate::compilation::CompilationEvidence {
            engine,
            context: captured.context.as_ref(),
            observations: &rows,
            source: source.as_ref(),
            definitions: None,
        };
        crate::compilation::explain(evidence).and_then(|mut report| {
            if let Some(baseline) = &snapshot.compilations_before {
                report.comparison = Some(crate::compilation::compare(evidence, baseline)?);
            }
            Ok(report)
        })
    } else {
        Err(culprit_core::Error::invalid(culprit_core::t!("view.compilation.invalid")))
    };
    let source_id = captured.source.clone();
    admit_explanation(snapshot, source_id, culprit_core::message!("view.compilation.invalid"), result)
}
