//! Archive authentication permits archive reads. It supplies no live query grant.

use culprit_core::{EngineId, EngineRefusal, Error, Plan, Result, Roster, WarehouseDefinitionArtifact, t};
use culprit_model::disclosure::{SqlDisclosure, publish_plan};
use culprit_model::plan::{WireDepth, WireShape};
use culprit_plans::{CompareCatalogs, PlanDiff, compare_in, export_plan_in};

use crate::{ExportDiffBody, ExportFormat, ExportOptions, ExportPlanBody, decode_plan_pair, exported_at, plan_scope};

pub(crate) fn plan(plan: &Plan, roster: &Roster) -> Result<Plan> {
    let scope = plan_scope(roster);
    let admitted = scope.open(plan)?;
    publish_plan(plan, SqlDisclosure::redacted(admitted.policy()))
}

pub(crate) fn artifact_plans(
    artifacts: &mut [WarehouseDefinitionArtifact],
    owner: &EngineId,
    roster: &Roster,
) -> Result<()> {
    roster.require(owner)?;
    for stored in artifacts.iter_mut().filter_map(|artifact| artifact.plan.as_deref_mut()) {
        if stored.engine_id() != owner {
            return Err(EngineRefusal::InvalidSource.into());
        }
        *stored = plan(stored, roster)?;
    }
    Ok(())
}

pub(crate) fn diff(diff: PlanDiff, a: &Plan, roster: &Roster) -> Result<PlanDiff> {
    let scope = plan_scope(roster);
    let policy = SqlDisclosure::redacted(scope.open(a)?.policy());
    Ok(diff_for_publication(diff, policy))
}

fn diff_for_publication(mut diff: PlanDiff, policy: SqlDisclosure) -> PlanDiff {
    for line in &mut diff.headlines {
        *line = policy.opaque(line).into();
    }
    for change in &mut diff.changes {
        change.title = policy.opaque(&change.title).into();
        change.detail = change.detail.as_deref().map(|text| policy.opaque(text).into());
    }
    for scenario in &mut diff.scenarios {
        scenario.title = policy.opaque(&scenario.title).into();
        scenario.detail = scenario.detail.as_deref().map(|text| policy.opaque(text).into());
    }
    diff
}

fn projected_options(mut options: ExportOptions, policy: SqlDisclosure) -> ExportOptions {
    for note in &mut options.notes {
        note.title = policy.opaque(&note.title).into();
        note.detail = note.detail.as_deref().map(|text| policy.opaque(text).into());
        note.fix = note.fix.as_deref().map(|text| policy.opaque(text).into());
    }
    // The input is already a publication projection. Do not run original-plan
    // analysis or the raw-codec redactor on that projection.
    options.redact = false;
    options
}

pub(crate) fn export_plan(request: ExportPlanBody, roster: &Roster) -> Result<crate::ExportFile> {
    let scope = plan_scope(roster);
    let input = WireShape::new(request.plan.get().as_bytes(), WireDepth::Saved)?.decode_input_in(&scope, None)?;
    let plan = culprit_plans::finish_in(input, scope)?;
    let admitted = scope.open(&plan)?;
    if request.format == ExportFormat::Native {
        return Err(Error::invalid(t!("engine.share.no_native")).with_hint(t!("engine.share.no_native_hint")));
    }
    let policy = SqlDisclosure::redacted(admitted.policy());
    let published = publish_plan(&plan, policy)?;
    export_plan_in(
        &published,
        policy.opaque(&request.title),
        request.format,
        &projected_options(request.options, policy),
        &exported_at(),
        scope,
    )
}

pub(crate) fn export_diff(request: ExportDiffBody, roster: &Roster) -> Result<crate::ExportFile> {
    use culprit_plans::export::markdown::{change_word, footer, redaction_note, text};
    use std::fmt::Write as _;

    let scope = plan_scope(roster);
    let [before_plan, after_plan] = decode_plan_pair(&scope, &request.a, &request.b)?;
    let [a, b] = scope.open_pair(&before_plan, &after_plan)?;
    if request.format == ExportFormat::Native {
        return Err(Error::invalid(t!("engine.share.no_native")).with_hint(t!("engine.share.no_native_hint")));
    }
    let a_policy = SqlDisclosure::redacted(a.policy());
    let b_policy = SqlDisclosure::redacted(b.policy());
    let before = a_policy.opaque(&request.name_a);
    let after = b_policy.opaque(&request.name_b);
    let diff = compare_in((&before_plan, before), (&after_plan, after), CompareCatalogs::default(), scope)?;
    let diff = diff_for_publication(diff, a_policy);
    let title = t!("engine.export.plan_comparison", a = before, b = after);
    let mut document = format!("## {}\n\n", text(&title));
    redaction_note(&mut document, &ExportOptions::default());
    for headline in &diff.headlines {
        let _ = writeln!(document, "- {}", text(headline));
    }
    if !diff.changes.is_empty() {
        let _ = writeln!(document, "\n### {}\n", t!("engine.export.what_changed"));
        for change in &diff.changes {
            let _ = writeln!(document, "- {} · {}", change_word(change.kind), text(&change.title));
        }
    }
    for note in projected_options(request.options, a_policy).notes {
        let _ = writeln!(document, "- {}", text(&note.title));
    }
    footer(&mut document, None, &exported_at());
    let (name, contents) = match request.format {
        ExportFormat::Html => (
            "plan-comparison.html".into(),
            format!(
                "<!doctype html><meta charset=\"utf-8\"><title>{}</title><pre>{}</pre>",
                culprit_plans::export::svg::escape(&title),
                culprit_plans::export::svg::escape(&document),
            ),
        ),
        _ => ("plan-comparison.md".into(), document),
    };
    Ok(crate::ExportFile { name, contents, format: request.format })
}

pub(crate) fn schema(schema: &mut culprit_core::WindowSchemaCatalog) {
    // The projected catalog has lost its authenticated grammar. Withhold the
    // complete expression rather than guessing how to tokenize it.
    for column in &mut schema.columns {
        column.default = column.default.as_ref().map(|_| "?".into());
    }
    for index in &mut schema.indexes {
        index.filter = index.filter.as_ref().map(|_| "?".into());
    }
}
