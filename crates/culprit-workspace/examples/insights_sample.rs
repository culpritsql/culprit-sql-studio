//! Regenerate the browser's plan insights from the reports in the same folder.
#[path = "support/recordings.rs"]
mod recordings;

use std::collections::BTreeMap;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    culprit_model::i18n::scope("en", generate)
}

fn generate() -> Result<(), Box<dyn std::error::Error>> {
    let fixtures = recordings::folder();
    let mut paths =
        std::fs::read_dir(&fixtures)?.map(|entry| entry.map(|entry| entry.path())).collect::<Result<Vec<_>, _>>()?;
    paths.retain(|path| path.file_name().is_some_and(|name| name.to_string_lossy().ends_with(".report.json")));
    paths.sort();
    let roster = culprit_portable_roster::builtin_roster();
    let mut insights = BTreeMap::new();
    for path in paths {
        let report = culprit_workspace::reading::open_in(&path, &roster)?;
        let report_owner = roster.require(&report.snapshot.server.engine)?;
        let mut queries = BTreeMap::new();
        for query in report.snapshot.workload.iter().flat_map(|workload| &workload.queries) {
            if let Some(plan) = &query.plan {
                let view = culprit_portable_roster::PlanView::resolve(plan, &roster)
                    .map_err(culprit_model::error::Error::from)?;
                let set = culprit_core::analysis::query_plan_insights_in(
                    &report.snapshot,
                    query,
                    culprit_core::analysis::plan_presentation::PlanInput::from_view(view),
                    Some(culprit_model::engine_access::EngineAccess::admitted(report_owner)),
                );
                let presented = culprit_model::present_json_for_engine(
                    &set,
                    roster.require(&plan.engine)?,
                    &roster,
                    culprit_model::AdviceDisclosure::Granted,
                )?;
                queries.insert(query.id.clone(), presented);
            }
        }
        insights.insert(report.snapshot.connection.clone(), queries);
    }
    let text = serde_json::to_string_pretty(&insights)?;
    std::fs::write(fixtures.join("insights.sample.json"), text + "\n")?;
    Ok(())
}
