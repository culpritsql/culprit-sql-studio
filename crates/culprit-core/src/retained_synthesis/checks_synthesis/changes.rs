//! Bind the selected configuration originals to the installed native history evaluator.
use super::{
    DerivedChange, EngineAccess, EngineId, OutputBudget, Result, RetainedAccess, SettingNature, SnapshotDataset,
    TelemetryRecord,
};
use crate::evidence::NativeProjection;
use crate::retained_synthesis::collected_evidence::catalogs;
use culprit_evidence::original_projection::state::complete_catalog;
use culprit_evidence::original_projection::{
    OriginalProjection, SelectedOriginals,
    settings::{Comparison, ComparisonPlan, Configurations, Selection, SettingsSource},
};
use culprit_model::derived_diagnosis::DerivedContextIssue;
use culprit_protocol::{IncidentDatabaseSelector, derived_diagnosis::DerivedDiagnosisDescription};

pub(super) fn select<'a>(
    selection: &SelectedOriginals<'a, NativeProjection>,
    engine: RetainedAccess<'_>,
) -> Result<ComparisonPlan<'a, NativeProjection>> {
    let selected = Selection::select(selection, |original| {
        let source = original.source();
        let header = catalogs::selection::catalog_snapshot(source)
            .filter(|header| header.dataset == SnapshotDataset::Settings)?;
        Some(SettingsSource {
            name: &source.source,
            partition: &source.partition,
            observed_from: &header.observed_from,
            observed_until: &header.observed_until,
            qualified: catalogs::selection::same_scope_with(selection.primary(), original, engine),
        })
    })?;
    for endpoint in selected.endpoints() {
        crate::retained_synthesis::original_projection::verified_range(endpoint)?;
    }
    Ok(selected.compare(|original| configurations(original, engine.id())))
}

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

fn configurations(
    original: &dyn OriginalProjection<NativeProjection>,
    engine: EngineId,
) -> std::result::Result<Configurations, DerivedContextIssue> {
    if !complete_catalog(original) {
        return Err(DerivedContextIssue::PartialCatalog);
    }
    let mut settings = Configurations::default();
    for (position, row) in original.records().iter().enumerate() {
        let TelemetryRecord::Setting(value) = &row.row().record else {
            return Err(DerivedContextIssue::PartialCatalog);
        };
        match value.nature {
            SettingNature::State | SettingNature::Measurement => continue,
            SettingNature::Unknown => return Err(DerivedContextIssue::PartialCatalog),
            SettingNature::Configuration => {}
        }
        let setting = catalogs::settings::project_with_owner(original, value, engine.clone())?;
        settings.record(position, &value.source, &value.namespace, &value.name, value.scope, setting)?;
    }
    Ok(settings)
}
