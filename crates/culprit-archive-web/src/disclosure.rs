//! Archive authentication permits archive reads. It supplies no live query grant.

use culprit_core::WarehouseDefinitionArtifact;
use culprit_model::disclosure::{SqlDisclosure, publish_plan};
use culprit_model::plan::WireShape;
use culprit_model::{
    EngineId, EngineRefusal, Roster,
    error::{Error, Result},
    t,
};
use culprit_plans::export::{
    html::page,
    markdown::{change_word, footer, redaction_note, text},
    svg::escape,
};
use culprit_plans::{CompareCatalogs, PlanDiff, compare_in, export_plan_in};
use culprit_portable_roster::BuiltinPlan as Plan;
use std::fmt::Write as _;

use crate::{ExportDiffBody, ExportPlanBody, decode_plan_pair, exported_at, plan_scope};
use culprit_model::plan::export::{ExportFormat, ExportOptions};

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

pub(crate) fn export_plan(request: ExportPlanBody, roster: &Roster) -> Result<culprit_model::plan::export::ExportFile> {
    let scope = plan_scope(roster);
    let plan = scope.rebuild_returned(WireShape::returned(request.plan.get())?)?;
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

pub(crate) fn export_diff(request: ExportDiffBody, roster: &Roster) -> Result<culprit_model::plan::export::ExportFile> {
    let scope = plan_scope(roster);
    let [before_plan, after_plan] = decode_plan_pair(&scope, &request.a, &request.b)?;
    let [a, b] = scope.open_pair(&before_plan, &after_plan)?;
    type Render = fn(&ComparisonSummary, &str) -> String;
    let (name, render): (&str, Render) = match request.format {
        ExportFormat::Html => ("plan-comparison.html", ComparisonSummary::html),
        ExportFormat::Markdown => ("plan-comparison.md", ComparisonSummary::markdown),
        ExportFormat::Native => {
            return Err(Error::invalid(t!("engine.share.no_native")).with_hint(t!("engine.share.no_native_hint")));
        }
    };
    let a_policy = SqlDisclosure::redacted(a.policy());
    let b_policy = SqlDisclosure::redacted(b.policy());
    let before = a_policy.opaque(&request.name_a);
    let after = b_policy.opaque(&request.name_b);
    let diff = compare_in((&before_plan, before), (&after_plan, after), CompareCatalogs::default(), scope)?;
    let diff = diff_for_publication(diff, a_policy);
    let summary = ComparisonSummary {
        title: t!("engine.export.plan_comparison", a = before, b = after),
        headlines: diff.headlines,
        changes: diff
            .changes
            .into_iter()
            .map(|change| format!("{} · {}", change_word(change.kind), change.title))
            .collect(),
        notes: request.options.notes.iter().map(|note| a_policy.opaque(&note.title).to_owned()).collect(),
    };
    Ok(culprit_model::plan::export::ExportFile {
        name: name.into(),
        contents: render(&summary, &exported_at()),
        format: request.format,
    })
}

/// Archive exports display only published text. Rendering never needs the two source plans.
struct ComparisonSummary {
    title: String,
    headlines: Vec<String>,
    changes: Vec<String>,
    notes: Vec<String>,
}

impl ComparisonSummary {
    fn markdown(&self, now: &str) -> String {
        let mut document = format!("## {}\n\n", text(&self.title));
        redaction_note(&mut document, &ExportOptions::default());
        for headline in &self.headlines {
            let _ = writeln!(document, "- {}", text(headline));
        }
        if !self.changes.is_empty() {
            let _ = writeln!(document, "\n### {}\n", t!("engine.export.what_changed"));
        }
        for item in self.changes.iter().chain(&self.notes) {
            let _ = writeln!(document, "- {}", text(item));
        }
        footer(&mut document, None, now);
        document
    }

    fn html(&self, now: &str) -> String {
        let mut body = format!("<h1>{}</h1>", escape(&self.title));
        for headline in &self.headlines {
            let _ = write!(body, "<p>{}</p>", escape(headline));
        }
        for (heading, items) in
            [(t!("engine.export.what_changed"), &self.changes), (t!("engine.export.insights"), &self.notes)]
        {
            if items.is_empty() {
                continue;
            }
            let _ = write!(body, "<h2>{}</h2><ul>", escape(&heading));
            for item in items {
                let _ = write!(body, "<li>{}</li>", escape(item));
            }
            body.push_str("</ul>");
        }
        page(&self.title, &[], &body, &ExportOptions::default(), now)
    }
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
