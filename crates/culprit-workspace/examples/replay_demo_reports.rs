//! Replay checked-in inputs and project browser data under the admitted report owner.
use std::io;
use std::path::Path;

use culprit_core::{Report, ResolvedReport};
use culprit_model::Roster;
use culprit_model::{AdviceDisclosure, present_json_for_engine};

#[derive(serde::Serialize)]
struct DemoReport {
    wire: Report,
    browser: serde_json::Value,
    views: Option<serde_json::Value>,
}

#[derive(serde::Serialize)]
struct BrowserViews {
    dashboard: culprit_model::reports::dashboard::Dashboard,
    indexes: culprit_model::reports::advice::IndexAdvice,
    waits: Option<culprit_model::waits::WaitsReport>,
}

fn present_views(report: &ResolvedReport<'_>) -> culprit_model::error::Result<serde_json::Value> {
    let views = BrowserViews {
        dashboard: culprit_workspace::dashboard_report_in(report)?,
        indexes: culprit_workspace::index_advice_in(report)?,
        waits: report.snapshot().waits(),
    };
    present_json_for_engine(&views, report.snapshot().engine(), report.snapshot().roster(), AdviceDisclosure::Granted)
}

fn replay(path: &Path, roster: &Roster, project_only: bool) -> Result<DemoReport, Box<dyn std::error::Error>> {
    let mut wire = if project_only {
        let bytes = std::fs::read(path)?;
        culprit_model::with_roster_advice_fragments(roster, None, || serde_json::from_slice::<Report>(&bytes))?
    } else {
        culprit_workspace::reading::open_in(path, roster)?
    };
    if !project_only {
        let engine = roster.require(&wire.snapshot.server.engine)?;
        if let Some(graphs) = wire.snapshot.deadlocks.as_mut() {
            for graph in &mut graphs.deadlocks {
                // Stored stories are derived. Rebuild them from the original captured graph.
                culprit_model::deadlock::classify_in(engine.spec(), graph);
            }
        }
    }
    wire.evidence = None;
    let admitted = ResolvedReport::resolve(&wire, roster).map_err(culprit_model::error::Error::from)?;
    let browser = present_json_for_engine(&wire, admitted.snapshot().engine(), roster, AdviceDisclosure::Granted)?;
    let views = (!project_only).then(|| present_views(&admitted)).transpose()?;
    Ok(DemoReport { wire, browser, views })
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let roster = culprit_portable_roster::builtin_roster();
    let mut paths = std::env::args_os().skip(1).peekable();
    // Hand-curated operational section reports preserve their original payloads.
    let project_only = paths.next_if(|arg| arg == "--project-only").is_some();
    let reports = culprit_model::i18n::scope("en", || {
        paths.map(|path| replay(Path::new(&path), &roster, project_only)).collect::<Result<Vec<_>, _>>()
    })?;
    serde_json::to_writer(io::stdout().lock(), &reports)?;
    Ok(())
}
