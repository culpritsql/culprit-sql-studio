//! Saved analysis and derived report views. This service can read the report store and run checks, but has no
//! provider, connection configuration or secret store. Workload windows and exact report ids stay part of each read.

use crate::{ReportSummary, analysis, export, reports, store::Paths, trends};
use culprit_core::{Check, CheckEngines, CheckPlans, Drift, EngineAccess, Error, Report, Result, t};
use std::sync::Arc;

pub(crate) struct Reports<'a> {
    pub paths: &'a Paths,
    pub store: &'a crate::store::Store,
    pub roster: &'a Arc<culprit_core::Roster>,
    pub checks: &'a [Arc<dyn Check>],
}

impl Reports<'_> {
    pub(crate) fn reports_dir(&self, name: &str) -> std::path::PathBuf {
        match self.store.get_optional(name) {
            Ok(Some(stored)) => self.paths.reports_dir(&stored.id),
            _ => self.paths.reports_dir(name),
        }
    }

    pub(crate) async fn background<T: Send + 'static>(
        &self,
        read: impl for<'a> FnOnce(Reports<'a>) -> Result<T> + Send + 'static,
    ) -> Result<T> {
        let paths = Paths { config: self.paths.config.clone(), data: self.paths.data.clone() };
        let checks = self.checks.to_vec();
        let roster = self.roster.clone();
        crate::run_blocking(move || {
            let store = crate::store::Store::new(&paths);
            read(Reports { paths: &paths, store: &store, roster: &roster, checks: &checks })
        })
        .await
    }

    /// Re-run the checks on a snapshot or report file, so improved checks apply to old scans and shared snapshots.
    pub(crate) fn analyze_file(&self, path: &std::path::Path) -> Result<Report> {
        let mut input = reports::load_analysis_input(path)?;
        let engine = self.roster.require(&input.snapshot.server.engine)?;
        if let Some(dir) = path.parent() {
            reports::rebase_on_scans_in(dir, &mut input.snapshot, engine);
        }
        analysis::admitted(input, self.checks, self.roster, engine)
    }

    fn view_scope(&self, report: &Report) -> Result<(EngineAccess, CheckPlans<'_>)> {
        let engine = self.roster.require(&report.snapshot.server.engine)?;
        Ok((EngineAccess::admitted(engine), CheckEngines::Admitted(self.roster).plans()))
    }

    /// A saved scan with its checks run again, so a fix to a check reaches the scans saved before it: what a person
    /// reads is what a scan taken now would say about the same data.
    fn reread(&self, input: analysis::Input) -> Report {
        analysis::reread(input, self.checks)
    }

    /// The newest saved report, or the newest one scanned with a window of `window_minutes` when given, read the way a
    /// scan taken now would read the same data ([`crate::Workspace::analyze_file`]).
    pub(crate) fn latest_report(&self, name: &str, window_minutes: Option<u32>) -> Result<Option<Report>> {
        self.latest_population_report(name, window_minutes, None)
    }

    pub(crate) fn latest_population_report(
        &self,
        name: &str,
        window_minutes: Option<u32>,
        population: Option<&culprit_core::telemetry::NativeIdentity>,
    ) -> Result<Option<Report>> {
        self.latest_in(&self.reports_dir(name), window_minutes, population)
    }

    pub(crate) fn latest_in(
        &self,
        directory: &std::path::Path,
        window_minutes: Option<u32>,
        population: Option<&culprit_core::telemetry::NativeIdentity>,
    ) -> Result<Option<Report>> {
        let Some(summary) = reports::latest_selected_summary(directory, window_minutes, population)? else {
            return Ok(None);
        };
        self.analyze_file(&directory.join(format!("{}.json", summary.id))).map(Some)
    }

    /// The newest saved snapshot for `name`, without re-parsing execution plans or re-running the check pipeline.
    pub(crate) fn latest_snapshot(&self, name: &str) -> Result<Option<culprit_core::Snapshot>> {
        let dir = self.reports_dir(name);
        let Some(summary) = reports::latest_summary(&dir, None) else { return Ok(None) };
        reports::load_snapshot(&dir.join(format!("{}.json", summary.id))).map(Some)
    }

    pub(crate) fn report_history(&self, name: &str) -> Result<Vec<ReportSummary>> {
        reports::list(&self.reports_dir(name))
    }

    /// The digest of a scan: `report` (a report or snapshot file) or the connection's latest saved scan, compared with
    /// `since` (a file) or the saved scan before it. Both are re-checked with the current checks, so a finding means
    /// the same thing on each side. `top` caps each list; `top_queries` is how many of the heaviest queries it lists.
    pub(crate) fn digest(
        &self,
        name: Option<&str>,
        report: Option<&std::path::Path>,
        since: Option<&std::path::Path>,
        top: usize,
        top_queries: usize,
    ) -> Result<culprit_core::Digest> {
        // A digest is posted where the database's data must not go: every report it reads is checked again from its
        // redacted snapshot, so titles, headlines and details can only quote SQL the lexer has already redacted.
        let recheck = |input: analysis::Input| analysis::shared(input, self.checks);
        let load = |name: &str, id: &str| {
            let dir = self.reports_dir(name);
            reports::load_analysis_input(&dir.join(format!("{id}.json"))).map(|mut input| {
                reports::rebase_on_scans(&dir, &mut input.snapshot);
                input
            })
        };
        let load_file = |path: &std::path::Path| -> Result<analysis::Input> {
            let mut input = reports::load_analysis_input(path)?;
            if let Some(dir) = path.parent() {
                reports::rebase_on_scans(dir, &mut input.snapshot);
            }
            Ok(input)
        };
        let history = match (name, report) {
            (Some(name), None) => reports::list(&self.reports_dir(name))?
                .into_iter()
                .filter(|summary| summary.workload_population.is_none())
                .collect(),
            _ => Vec::new(),
        };
        let mut current = match (report, name) {
            (Some(path), _) => load_file(path)?,
            (None, Some(name)) => {
                let latest = history.first().ok_or_else(|| no_saved_report(name))?;
                load(name, &latest.id)?
            }
            (None, None) => {
                return Err(Error::invalid(t!("engine.reporting.digest_nothing"))
                    .with_hint(t!("engine.reporting.digest_nothing_hint")));
            }
        };
        // Explicit comparisons replace any implicit saved-scan baseline.
        let unbased = current.snapshot.escalations_before.is_none();
        // A previous digest is the baseline a scheduled job keeps: it holds finding ids and titles, no statement text.
        if let Some(path) = since
            && let Some(previous) = read_digest(path)?
        {
            // A digest has table totals but no per-index native owner/reset proof. It cannot establish recent
            // escalations, and an explicit digest must not silently borrow an unrelated saved-scan baseline.
            current.snapshot.escalations_before = None;
            let current = recheck(current);
            return Ok(with_details(&current, culprit_checks::digest_since(&current, &previous, top, top_queries)));
        }
        // The scan before, over the same window: a 7-day scan next to a 24-hour one would show findings coming and
        // going that only the window explains.
        let previous = match (since, name, report) {
            (Some(path), _, _) => Some(recheck(load_file(path)?)),
            (None, Some(name), None) => {
                let window = history.first().and_then(|r| r.window_minutes);
                match history.iter().skip(1).find(|r| r.window_minutes == window) {
                    Some(summary) => Some(recheck(load(name, &summary.id)?)),
                    None => None,
                }
            }
            _ => None,
        };
        if let Some(previous) = &previous {
            // `previous` has been through the redaction: its location only equals this scan's redacted one.
            let redacted = culprit_core::redact::redact_snapshot(&current.snapshot);
            if unbased || since.is_some() {
                current.snapshot.escalations_before = previous
                    .snapshot
                    .report_comparison(&redacted)
                    .allows_comparison()
                    .then(|| culprit_core::EscalationBaseline::from_scan(&previous.snapshot, &redacted))
                    .flatten();
            }
            if current.snapshot.evictions_before.is_none() {
                current.snapshot.evictions_before =
                    culprit_core::CountBaseline::from_setting(&previous.snapshot, &redacted, trends::EVICTIONS_SETTING);
            }
        }
        let current = recheck(current);
        Ok(with_details(&current, culprit_checks::digest(&current, previous.as_ref(), top, top_queries)))
    }

    /// The index advisor's plan for a connection, from its latest saved report re-checked with the current checks (so
    /// advice from an older report still links to today's findings).
    pub(crate) fn index_advice(&self, name: &str) -> Result<culprit_core::IndexAdvice> {
        let report = self.latest_report(name, None)?.ok_or_else(|| no_saved_report(name))?;
        let (engine, plans) = self.view_scope(&report)?;
        culprit_checks::index_advice_in(&report, engine, plans)
    }

    /// The index advisor's plan for a report already in hand (a saved file, a fixture).
    pub(crate) fn index_advice_for(&self, report: Report) -> culprit_core::IndexAdvice {
        culprit_checks::index_advice(&self.reread(report.into()))
    }

    /// Advice for the exact scan displayed by a client, including its workload window. Never falls back to a
    /// different scan; ids must belong to this connection's report directory.
    pub(crate) fn index_advice_at(&self, name: &str, report_id: &str) -> Result<culprit_core::IndexAdvice> {
        let report = self.report_at(name, report_id)?;
        let (engine, plans) = self.view_scope(&report)?;
        culprit_checks::index_advice_in(&report, engine, plans)
    }

    pub(crate) fn report_at(&self, name: &str, report_id: &str) -> Result<Report> {
        self.report_at_in(&self.reports_dir(name), name, report_id)
    }

    pub(crate) fn report_at_in(&self, directory: &std::path::Path, name: &str, report_id: &str) -> Result<Report> {
        if !reports::report_ids(directory).iter().any(|id| id == report_id) {
            return Err(Error::not_found(t!("engine.reporting.no_report_id", id = report_id, name = name)));
        }
        self.analyze_file(&directory.join(format!("{report_id}.json")))
    }

    /// What differs between the latest scans of two connections: tables, columns, indexes, settings, version.
    pub(crate) fn drift(&self, a: &str, b: &str) -> Result<Drift> {
        let load = |name: &str| -> Result<Report> {
            let mut report = self.latest_report(name, None)?.ok_or_else(|| no_saved_report(name))?;
            report.snapshot.connection = name.to_string();
            Ok(report)
        };
        let (a, b) = (load(a)?, load(b)?);
        let (a_engine, _) = self.view_scope(&a)?;
        let (b_engine, _) = self.view_scope(&b)?;
        require_same_drift_engine(&a, &b, || (a_engine.profile().label(), b_engine.profile().label()))?;
        Ok(culprit_checks::drift_in(&a, &b, a_engine, b_engine))
    }

    pub(crate) fn plan_report(&self, name: &str, report_id: Option<&str>) -> Result<Option<Report>> {
        let mut report = match report_id {
            Some(id) => self.report_at(name, id).map(Some),
            None => self.latest_report(name, None),
        }?;
        // Contextualizing a plan needs the prepared picture, not retained copies held across a database await.
        if let Some(report) = &mut report {
            report.evidence = None;
        }
        Ok(report)
    }

    /// Where the latest scan's database time went, by wait category, with the queries behind each. `None` when the scan
    /// recorded no waits (PostgreSQL without track_io_timing, logins that can't read wait statistics).
    pub(crate) fn waits(&self, name: &str, window_minutes: Option<u32>) -> Result<Option<culprit_core::WaitsReport>> {
        self.waits_for(name, window_minutes, None)
    }

    /// Where the displayed scan's database time went (`report_id` when given, otherwise `latest_report` for `window_minutes`).
    pub(crate) fn waits_for(
        &self,
        name: &str,
        window_minutes: Option<u32>,
        report_id: Option<&str>,
    ) -> Result<Option<culprit_core::WaitsReport>> {
        let report = match report_id {
            Some(id) => self.report_at(name, id)?,
            None => self.latest_report(name, window_minutes)?.ok_or_else(|| {
                Error::not_found(t!("engine.reporting.no_report_yet", name = name))
                    .with_hint(t!("engine.reporting.no_report_yet_hint"))
            })?,
        };
        let (engine, _) = self.view_scope(&report)?;
        Ok(culprit_checks::waits::explain_in(&report.snapshot, engine))
    }
}

/// `name` has no saved scan.
pub(crate) fn no_saved_report(name: &str) -> Error {
    Error::not_found(t!("engine.no_saved_report", name = name)).with_hint(t!("engine.scan_first", name = name))
}

/// Each top finding in full, for a consumer that posts the details (a thread per finding). `report` is checked from a
/// redacted snapshot (see [`Reports::digest`]).
fn with_details(report: &Report, mut digest: culprit_core::Digest) -> culprit_core::Digest {
    for item in &mut digest.top {
        item.detail =
            report.findings.iter().find(|f| f.id == item.id).map(|f| export::finding_detail_shared(report, f));
    }
    digest
}

/// `path` as a digest (`culprit digest` output), or `None` when it is a report or snapshot instead.
fn read_digest(path: &std::path::Path) -> Result<Option<culprit_core::Digest>> {
    let bytes = std::fs::read(path).map_err(|e| Error::not_found(format!("{}: {e}", path.display())))?;
    let value: serde_json::Value =
        serde_json::from_slice(&bytes).map_err(|e| reports::malformed_report(path, &bytes, &e))?;
    if value.get("snapshot").is_some() || value.get("counts").is_none() || value.get("findings").is_none() {
        return Ok(None);
    }
    serde_json::from_value(value).map(Some).map_err(|e| {
        Error::invalid(t!("engine.reporting.not_a_digest", file = path.display().to_string(), why = e.to_string()))
    })
}

pub(crate) fn drift_reports(a: &Report, b: &Report) -> Result<Drift> {
    require_same_drift_engine(a, b, || (a.snapshot.server.engine.label(), b.snapshot.server.engine.label()))?;
    Ok(culprit_checks::drift(a, b))
}

fn require_same_drift_engine(
    a: &Report,
    b: &Report,
    labels: impl FnOnce() -> (&'static str, &'static str),
) -> Result<()> {
    let (ea, eb) = (a.snapshot.server.engine, b.snapshot.server.engine);
    if ea != eb {
        let (engine_a, engine_b) = labels();
        return Err(Error::invalid(t!(
            "engine.reporting.drift_engines",
            a = &a.snapshot.connection,
            engine_a = engine_a,
            b = &b.snapshot.connection,
            engine_b = engine_b
        )));
    }
    Ok(())
}

/// The dashboard for a report already in hand (a saved file, a fixture), without a live read.
pub(crate) fn dashboard_report(report: &Report) -> culprit_core::Dashboard {
    culprit_checks::dashboard(report)
}

/// Where a snapshot's database time went, by wait category with the queries behind each (saved files, fixtures).
pub(crate) fn explain_waits(snapshot: &culprit_core::Snapshot) -> Option<culprit_core::WaitsReport> {
    culprit_checks::waits::explain(snapshot)
}

#[cfg(test)]
mod tests;
