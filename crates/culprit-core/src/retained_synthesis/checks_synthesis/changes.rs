//! Bind the selected configuration originals to the installed native history evaluator.
use super::{DerivedChange, EngineAccess, OutputBudget, Result, RetainedAccess};
use crate::evidence::NativeProjection;
use culprit_evidence::original_projection::settings::Comparison;
use culprit_protocol::{IncidentDatabaseSelector, derived_diagnosis::DerivedDiagnosisDescription};

pub(super) fn project_in(
    comparison: Comparison<'_, NativeProjection>,
    description: &DerivedDiagnosisDescription,
    pipeline: &dyn crate::retained_synthesis::report_parts::ReportPartsBuilder,
    engine: RetainedAccess<'_>,
    budget: &mut OutputBudget,
) -> Result<Vec<DerivedChange>> {
    let (previous, before, observed_after) = comparison.before();
    let (current, after, observed_until) = comparison.after();
    let roster = engine.roster();
    let previous = crate::retained_synthesis::collected_evidence::settings_snapshot_in(
        previous,
        before,
        observed_after,
        pipeline,
        roster,
    )?;
    let current = crate::retained_synthesis::collected_evidence::settings_snapshot_in(
        current,
        after,
        observed_until,
        pipeline,
        roster,
    )?;
    let database = current.identity.as_ref().map(IncidentDatabaseSelector::from_route).transpose()?;
    let mut output = Vec::new();
    let owner = engine.owner();
    let access = EngineAccess::admitted(owner);
    access.require_owner(previous.server.engine.clone())?;
    access.require_owner(current.server.engine.clone())?;
    let changes = culprit_core::analysis::history_diff::diff_in(Some(&previous), &current, vec![], access);
    for change in changes {
        let inputs = comparison.references(change.object.as_deref())?;
        let mut row = DerivedChange {
            analysis_id: description.analysis_id.clone(),
            database: database.clone(),
            display: description.display.clone(),
            change,
            inputs,
        };
        row.redact_for_grammar(owner.grammar());
        budget.admit(&row)?;
        output.push(row);
    }
    Ok(output)
}
