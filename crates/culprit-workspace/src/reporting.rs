//! Saved analysis and derived report views. Replay binds the selected report to saved metadata
//! and optional redaction keys. It never opens a provider.

use crate::{ReportSummary, analysis, export, redaction_ingress::RedactionIngress, reports, store::Paths};
use culprit_core::analysis::DigestView;
use culprit_core::{Check, Report, ResolvedReport, ResolvedSnapshot, SnapshotDraft as Snapshot};
use culprit_model::reports::advice::IndexAdvice;
use culprit_model::reports::drift::Drift;
use culprit_model::{
    CheckEngines, Engine, EngineRefusal, Roster,
    engine_access::{CheckPlans, EngineAccess},
    error::{Error, Result},
    t,
};
use std::sync::Arc;

mod digest_baseline;
mod digest_publication;
use crate::presentation::mask::IdentityMasker;
use digest_baseline::{PriorInput, read_digest};

/// A trusted owner's selection of a saved row, regardless of its agent access.
pub struct LocalSavedReport<'a> {
    workspace: &'a crate::Workspace,
    route: crate::connection::SavedRoute,
}

impl LocalSavedReport<'_> {
    /// Derive only from this admitted route. A later alias lookup must never
    /// choose the key used to publish an earlier read.
    pub fn identity_masker(&self) -> Result<IdentityMasker<'static>> {
        self.require_current()?;
        let masker = self.workspace.identity_masker_for_route(&self.route)?;
        self.require_current()?;
        Ok(masker)
    }

    pub fn engine(&self) -> Result<Engine> {
        self.workspace.roster().require(&self.route.stored.engine)
    }

    /// The folder that holds this connection's reports.
    pub fn reports_directory(&self) -> std::path::PathBuf {
        self.workspace.paths().reports_dir(&self.route.stored.id)
    }

    pub async fn changes(&self, request: &crate::changes::ChangeRequest) -> Result<culprit_core::Changes> {
        self.workspace.timeline().changes_on(&self.route, request).await
    }

    pub async fn cloud(&self, request: &crate::EventsRequest) -> Result<culprit_model::cloud::CloudSignals> {
        self.workspace.timeline().cloud_on(&self.route, request).await
    }

    pub async fn deadlocks(&self, since_hours: f64) -> Result<culprit_model::plan::DeadlockReport> {
        self.workspace.execution().deadlocks_on(&self.route, since_hours).await
    }

    pub async fn query_progress(&self, session: &str, with_plan: bool) -> Result<culprit_core::QueryProgress> {
        self.workspace.execution().query_progress_on(self.route.clone(), session, with_plan).await
    }

    /// The plan of `sql` on this connection. Refused if the connection has changed since it was looked up.
    pub async fn explain(
        &self,
        sql: &str,
        mode: culprit_model::interactive::ExplainMode,
        confirmed: bool,
    ) -> Result<culprit_portable_roster::BuiltinPlan> {
        self.workspace.execution().explain_on(&self.route, sql, mode, confirmed).await
    }

    /// The estimated plan of `sql` with one or more virtual indexes (`CREATE INDEX ...`).
    pub async fn explain_hypothetical(
        &self,
        sql: &str,
        indexes: &[String],
    ) -> Result<culprit_portable_roster::BuiltinPlan> {
        self.workspace.execution().explain_hypothetical_on(&self.route, sql, indexes).await
    }

    pub fn report(&self) -> Result<Option<Report>> {
        self.workspace
            .connections()
            .while_current(&self.route, || self.workspace.reports().report_on(&self.route, None, None, None))
    }

    pub fn require_current(&self) -> Result<()> {
        self.workspace.connections().require_current_route(&self.route).map_err(|error| {
            if error.detail == Some(culprit_model::error::ErrorDetail::SessionActionChanged) {
                crate::store::connection_not_found(&self.route.name)
            } else {
                error
            }
        })
    }

    pub async fn scan<'r>(
        &mut self,
        request: impl Into<crate::ScanRequest<'r>>,
        observation: crate::ProviderOperationObservation,
    ) -> Result<crate::ProviderCall<Box<Report>>> {
        let crate::ScanRequest { options, query_log } = request.into();
        let (call, successor) =
            Box::pin(self.workspace.scan_observation_and_route(&self.route, options, query_log, None, observation))
                .await?;
        self.route = successor;
        call.map(crate::provider_reads::requested_call)
    }

    /// A scan that also takes in an original from the local journal.
    #[cfg(feature = "collector")]
    pub fn capture_local_scan(&self, attachment: crate::ScanAttachment) -> crate::LocalCaptureScan<'_> {
        crate::LocalCaptureScan::on(self.workspace, self.route.clone(), attachment)
    }

    pub async fn dashboard(&self, window_minutes: Option<u32>, live: bool) -> Result<crate::PreparedDashboard> {
        self.workspace.execution().dashboard_on(&self.route, window_minutes, live).await
    }

    pub fn select<T>(&self, select: impl FnOnce(ReportSelection<'_>) -> Result<T>) -> Result<Option<(Report, T)>> {
        self.workspace
            .connections()
            .while_current(&self.route, || self.workspace.reports().select_from_route(&self.route, None, None, select))
    }
}

impl crate::Workspace {
    /// Bind the alias and the displayed endpoint to the same row used for replay or provider admission.
    pub(crate) fn saved_report_route(
        &self,
        alias: &str,
        preference_scope: &str,
    ) -> Result<crate::connection::SavedRoute> {
        let route = self
            .connections()
            .optional_saved_route(alias)?
            .ok_or_else(|| culprit_model::error_detail::CollectionStop::SourceChanged.error())?;
        route.stored.require_scope(preference_scope)?;
        Ok(route)
    }

    /// Only a latest selection may return no report. An exact selection requires the named report.
    pub fn report_for_target(
        &self,
        alias: &str,
        preference_scope: &str,
        target: ReportTarget<'_>,
    ) -> Result<Option<Report>> {
        let route = self.saved_report_route(alias, preference_scope)?;
        let (selection, options) = match target {
            ReportTarget::Latest(options) => (RouteSelection::CachedLatest, options),
            ReportTarget::Exact(id) => (RouteSelection::Exact(id), ReportOptions::default()),
        };
        let report = self.reports().replay_on(&route, selection, options);
        self.connections().require_current_route(&route)?;
        report
    }

    /// A saved report as the app's window receives it. Nothing is hidden from the person at this computer.
    pub fn report_for_app(
        &self,
        alias: &str,
        preference_scope: &str,
        target: ReportTarget<'_>,
    ) -> Result<Option<culprit_model::PresentedJson>> {
        self.report_for_target(alias, preference_scope, target)?
            .map(|report| present_report_for_app(self.roster(), report))
            .transpose()
    }

    pub fn require_local_saved_report(&self, alias: &str) -> Result<LocalSavedReport<'_>> {
        self.local_saved_report(alias)?.ok_or_else(|| crate::store::connection_not_found(alias))
    }

    /// What differs between the latest scans of two connections: tables, columns, indexes, settings, version.
    pub fn drift(
        &self,
        a: &crate::connection::SelectedConnection<'_>,
        b: &crate::connection::SelectedConnection<'_>,
    ) -> Result<Drift> {
        let load = |route: &crate::connection::SavedRoute| -> Result<Report> {
            let saved =
                self.connections().while_current(route, || self.reports().report_on(route, None, None, None))?;
            saved.ok_or_else(|| no_saved_report(&route.name))
        };
        let (a, b) = (load(&a.route()?)?, load(&b.route()?)?);
        let (a_engine, _) = self.reports().view_scope(&a)?;
        let (b_engine, _) = self.reports().view_scope(&b)?;
        require_same_drift_engine(&a, &b, || (a_engine.profile().label(), b_engine.profile().label()))?;
        Ok(culprit_core::analysis::drift_in(&a, &b, a_engine, b_engine))
    }

    /// Capture an exact saved alias before deciding whether the input is a local report file.
    pub fn local_saved_report(&self, alias: &str) -> Result<Option<LocalSavedReport<'_>>> {
        let route = self.connections().optional_saved_route(alias)?;
        Ok(route.map(|route| LocalSavedReport { workspace: self, route }))
    }
}

const ROUTE_REPORT_DENIED: &str = "workspace.report.route_denied";

pub(crate) fn report_route_denied(name: &str) -> Error {
    culprit_model::locate_error!(crate::store::connection_not_found(name), "workspace.report.route_denied")
}

impl crate::agent::AgentRead<'_> {
    /// Distinguish an unavailable saved owner from an invalid selected report or missing selector.
    pub fn report_scope_denied(error: &Error) -> bool {
        error.diagnostic().and_then(|d| d.locator()) == Some(ROUTE_REPORT_DENIED)
    }
}

/// The identifiers needed to select an item before the complete replayed report is admitted.
pub struct ReportSelection<'a>(&'a Report);

impl<'a> ReportSelection<'a> {
    pub(crate) fn new(report: &'a Report) -> Self {
        Self(report)
    }

    /// Trusted local callers may use either the original ID or the one a redacted export printed.
    pub fn finding_index(&self, id: &str) -> Option<usize> {
        self.select_finding(id, true)
    }

    /// Select only the ID that publication of this replay would issue.
    pub fn finding_index_as_published(&self, id: &str) -> Option<usize> {
        self.select_finding(id, false)
    }

    fn select_finding(&self, id: &str, allows_original: bool) -> Option<usize> {
        let masker = IdentityMasker::for_report(self.0);
        crate::presentation::mask::unique_finding_match(&self.0.findings, id, allows_original, &masker)
            .map(|(index, _)| index)
    }

    /// `None` means there is no query history. Only a unique, nonblank ID selects a query.
    pub fn contains_query(&self, id: &str) -> Option<bool> {
        self.0.snapshot.workload.as_ref().map(|workload| workload.query(id).is_some())
    }
}

/// Select the saved scan for one workload population and window.
/// A missing population selects the ordinary scan, independently of native population scans.
#[derive(Clone, Copy, Debug, Default)]
pub struct ReportOptions<'a> {
    pub window_minutes: Option<u32>,
    pub population: Option<&'a culprit_model::identity::NativeIdentity>,
}

impl ReportOptions<'_> {
    pub fn window(window_minutes: Option<u32>) -> Self {
        Self { window_minutes, population: None }
    }

    fn latest_path(self, directory: &std::path::Path) -> Result<Option<std::path::PathBuf>> {
        let window = crate::window::validate_optional_minutes(self.window_minutes)?;
        reports::latest_selected_summary(directory, window, self.population)?
            .map(|summary| reports::report_path(directory, &summary.id))
            .transpose()
    }
}

/// A displayed scan is an exact selection. A newer report must never replace it.
#[derive(Clone, Copy, Debug)]
pub enum ReportTarget<'a> {
    Latest(ReportOptions<'a>),
    Exact(&'a str),
}

impl Default for ReportTarget<'_> {
    fn default() -> Self {
        Self::Latest(ReportOptions::default())
    }
}

/// A digest compares an explicit file or the latest saved connection report with an optional baseline.
#[derive(Clone, Copy, Debug)]
pub struct DigestOptions<'a> {
    pub name: Option<&'a str>,
    pub report: Option<&'a std::path::Path>,
    pub since: Option<&'a std::path::Path>,
    pub top: usize,
    pub top_queries: usize,
}

pub struct Reports<'a> {
    pub(crate) blocking: crate::BlockingPool,
    pub(crate) paths: &'a Paths,
    pub(crate) store: &'a crate::store::Store,
    pub(crate) roster: &'a Arc<culprit_model::Roster>,
    pub(crate) checks: &'a [Arc<dyn Check>],
    pub(crate) secrets: Option<&'a Arc<dyn crate::secrets::SecretStore>>,
}

/// Only an interactive cache lookup can pass over a previous endpoint's latest pointer.
/// Explicit selections and granted reads keep their original refusal behavior.
#[derive(Clone, Copy)]
enum RouteSelection<'a> {
    Exact(&'a str),
    Latest,
    CachedLatest,
}

impl<'a> RouteSelection<'a> {
    fn requested(id: Option<&'a str>) -> Self {
        id.map_or(Self::Latest, Self::Exact)
    }
}

/// A saved report keeps the connection's name and environment from the day of the scan. A reader needs the ones it has
/// today: a brief says which command to run, and after a rename the old name finds nothing.
fn known_today(mut report: Report, name: &str, row: Option<&crate::store::StoredConnection>) -> Report {
    report.snapshot.connection = name.to_owned();
    if let Some(row) = row {
        report.snapshot.environment = row.environment;
    }
    report
}

struct RouteReportInput {
    path: std::path::PathBuf,
    input: analysis::Input,
    collected: Option<reports::DeferredCollection>,
}

impl Reports<'_> {
    /// Resolve a saved connection's immutable directory or the directory for an independent replay.
    pub fn directory(&self, name: &str) -> Result<std::path::PathBuf> {
        self.try_reports_target(name).map(|(dir, _)| dir)
    }

    fn try_reports_target(&self, name: &str) -> Result<(std::path::PathBuf, Option<crate::store::StoredConnection>)> {
        #[cfg(any(test, feature = "test-support"))]
        self.store.record_name_lookup(name);
        let saved = self.store.list()?;
        if let Some((_, row)) = saved.iter().find(|(alias, _)| alias == name) {
            return Ok((self.paths.reports_dir(&row.id), Some(row.clone())));
        }
        Ok((self.unclaimed_reports_dir(name, &saved)?, None))
    }

    fn unclaimed_reports_dir(
        &self,
        name: &str,
        saved: &[(String, crate::store::StoredConnection)],
    ) -> Result<std::path::PathBuf> {
        let key = crate::store::report_key(name);
        if saved.iter().any(|(alias, row)| alias == name || crate::store::report_key(&row.id) == key) {
            return Err(crate::store::connection_not_found(name));
        }
        Ok(self.paths.reports_dir(name))
    }

    /// Reissue stamps only for a verified owner. A missing key on an owned report
    /// is an error, never a request to reinterpret the report as a detached file.
    fn bind_saved_input(
        &self,
        input: &mut analysis::Input,
        owner: Option<&crate::store::StoredConnection>,
    ) -> Result<()> {
        let ingress = match owner {
            Some(row) => {
                let store = self.secrets.ok_or(crate::redaction_ingress::RedactionKeyUnavailable)?;
                Some(RedactionIngress::for_connection(&self.paths.config, store.as_ref(), row)?)
            }
            None => None,
        };
        input.bind_redaction(ingress.map(Arc::new));
        Ok(())
    }

    fn analyze_saved_file(
        &self,
        path: &std::path::Path,
        name: &str,
        row: Option<&crate::store::StoredConnection>,
    ) -> Result<Report> {
        let (mut input, owned) = reports::load_saved_input_in(path, row, Some(self.roster))?;
        input.validate_retained_binding()?;
        self.bind_saved_input(&mut input, row.filter(|_| owned))?;
        Ok(known_today(self.replay_route_input(path, input)?, name, row))
    }

    pub(crate) async fn background<T: Send + 'static>(
        &self,
        read: impl for<'a> FnOnce(Reports<'a>) -> Result<T> + Send + 'static,
    ) -> Result<T> {
        let paths = Paths { config: self.paths.config.clone(), data: self.paths.data.clone() };
        let checks = self.checks.to_vec();
        let roster = self.roster.clone();
        let secrets = self.secrets.cloned();
        let blocking = self.blocking.clone();
        self.blocking
            .run(move || {
                let store = crate::store::Store::new(&paths);
                read(Reports {
                    blocking,
                    paths: &paths,
                    store: &store,
                    roster: &roster,
                    checks: &checks,
                    secrets: secrets.as_ref(),
                })
            })
            .await
    }

    /// Re-run the checks on a snapshot or report file, so improved checks apply to old scans and shared snapshots.
    pub fn analyze_file(&self, path: &std::path::Path) -> Result<Report> {
        analyze_file_in(path, self.roster, self.checks)
    }

    fn view_scope(&self, report: &Report) -> Result<(EngineAccess, CheckPlans<'_>)> {
        let engine = self.roster.require(&report.snapshot.server.engine)?;
        Ok((EngineAccess::admitted(engine), CheckEngines::Admitted(self.roster).plans()))
    }

    /// Re-run the current checks on the latest saved scan for this selection.
    pub fn latest(&self, name: &str, options: ReportOptions<'_>) -> Result<Option<Report>> {
        let (directory, row) = self.try_reports_target(name)?;
        let Some(path) = options.latest_path(&directory)? else { return Ok(None) };
        self.analyze_saved_file(&path, name, row.as_ref()).map(Some)
    }

    pub(crate) fn report_on(
        &self,
        route: &crate::connection::SavedRoute,
        report_id: Option<&str>,
        window: Option<u32>,
        population: Option<&culprit_model::identity::NativeIdentity>,
    ) -> Result<Option<Report>> {
        self.replay_on(
            route,
            RouteSelection::requested(report_id),
            ReportOptions { window_minutes: window, population },
        )
    }

    fn replay_on(
        &self,
        route: &crate::connection::SavedRoute,
        selection: RouteSelection<'_>,
        options: ReportOptions<'_>,
    ) -> Result<Option<Report>> {
        let Some(RouteReportInput { path, input, .. }) =
            self.route_report_input(route, selection, options, reports::ReplayPurpose::Analyze)?
        else {
            return Ok(None);
        };
        Ok(Some(known_today(self.replay_route_input(&path, input)?, &route.name, Some(&route.stored))))
    }

    fn route_report_input(
        &self,
        route: &crate::connection::SavedRoute,
        selection: RouteSelection<'_>,
        options: ReportOptions<'_>,
        purpose: reports::ReplayPurpose,
    ) -> Result<Option<RouteReportInput>> {
        let window = crate::window::validate_optional_minutes(options.window_minutes)?;
        let population = options.population;
        let directory = self.paths.reports_dir(&route.stored.id);
        let summary;
        let selected = match selection {
            RouteSelection::Exact(id) => id,
            RouteSelection::Latest | RouteSelection::CachedLatest => {
                let latest = if matches!(selection, RouteSelection::CachedLatest) {
                    reports::latest_for_connection(&directory, &route.stored, window, population)?
                } else {
                    reports::latest_selected_summary(&directory, window, population)?
                };
                let Some(latest) = latest else { return Ok(None) };
                summary = latest;
                &summary.id
            }
        };
        let path = report_path_at(&directory, &route.name, selected, Some(route))?;
        let (mut input, collected, owned) = reports::load_route_input(&path, selected, route, self.roster, purpose)?;
        self.bind_saved_input(&mut input, owned.then_some(&route.stored))?;
        if !matches!(selection, RouteSelection::Exact(_))
            && (window.is_some_and(|window| {
                input.snapshot.options.as_ref().map(|options| options.window_in_minutes()) != Some(window)
            }) || population.is_some_and(|population| {
                input.snapshot.options.as_ref().and_then(|options| options.workload_population.as_ref())
                    != Some(population)
            }))
        {
            return Err(EngineRefusal::InvalidSource.into());
        }
        let engine = self.roster.require(&route.stored.engine).map_err(|error| {
            if route.agent_requirement().is_some() { report_route_denied(&route.name) } else { error }
        })?;
        let owner = EngineAccess::admitted(engine);
        owner.require_owner(&input.snapshot.server.engine)?;
        if let Some(collected) = &input.retained.collected {
            owner.require_owner(&collected.server.engine)?;
        }
        Ok(Some(RouteReportInput { path, input, collected }))
    }

    fn replay_route_input(&self, path: &std::path::Path, input: analysis::Input) -> Result<Report> {
        let (input, engine) = rebase_input(path, input, self.roster)?;
        analysis::admitted(input, self.checks, self.roster, engine)
    }

    /// Select an item before processing any retained evidence unrelated to it.
    pub fn select_from_latest<T>(
        &self,
        name: &str,
        options: ReportOptions<'_>,
        select: impl FnOnce(ReportSelection<'_>) -> Result<T>,
    ) -> Result<Option<(Report, T)>> {
        let (directory, row) = self.try_reports_target(name)?;
        let Some(path) = options.latest_path(&directory)? else { return Ok(None) };
        self.select_from_saved_file(&path, name, row.as_ref(), select).map(Some)
    }

    pub fn select_from_file<T>(
        &self,
        path: &std::path::Path,
        select: impl FnOnce(ReportSelection<'_>) -> Result<T>,
    ) -> Result<(Report, T)> {
        let mut input = reports::load_selection_input(path, self.roster)?;
        input.detach_redaction_tokens();
        self.select_from_input(path, input, select)
    }

    fn select_from_saved_file<T>(
        &self,
        path: &std::path::Path,
        name: &str,
        row: Option<&crate::store::StoredConnection>,
        select: impl FnOnce(ReportSelection<'_>) -> Result<T>,
    ) -> Result<(Report, T)> {
        let (mut input, owned) = reports::load_saved_selection_input(path, row, self.roster)?;
        self.bind_saved_input(&mut input, row.filter(|_| owned))?;
        let (report, selected) = self.select_from_input(path, input, select)?;
        Ok((known_today(report, name, row), selected))
    }

    pub(crate) fn select_from_route<T>(
        &self,
        route: &crate::connection::SavedRoute,
        window_minutes: Option<u32>,
        report_id: Option<&str>,
        select: impl FnOnce(ReportSelection<'_>) -> Result<T>,
    ) -> Result<Option<(Report, T)>> {
        let Some(RouteReportInput { path, input, collected }) = self.route_report_input(
            route,
            RouteSelection::requested(report_id),
            ReportOptions::window(window_minutes),
            reports::ReplayPurpose::SelectRoute,
        )?
        else {
            return Ok(None);
        };
        let (mut report, selected) = self.select_from_input(&path, input, select)?;
        if let Some(collected) = collected {
            reports::attach_selected_collection(&path, &mut report, collected, self.roster)?;
        }
        Ok(Some((known_today(report, &route.name, Some(&route.stored)), selected)))
    }

    fn select_from_input<T>(
        &self,
        path: &std::path::Path,
        input: analysis::Input,
        select: impl FnOnce(ReportSelection<'_>) -> Result<T>,
    ) -> Result<(Report, T)> {
        let retained_binding = input.validate_retained_binding();
        let (input, engine) = rebase_input(path, input, self.roster)?;
        let (report, selected) = analysis::admitted_selection(input, self.checks, self.roster, engine, |view| {
            let selected = select(view)?;
            retained_binding?;
            Ok(selected)
        })?;
        resolve_report(&report, self.roster)?;
        Ok((report, selected))
    }

    pub fn select_at<T>(
        &self,
        name: &str,
        report_id: &str,
        select: impl FnOnce(ReportSelection<'_>) -> Result<T>,
    ) -> Result<(Report, T)> {
        let (directory, row) = self.try_reports_target(name)?;
        let path = report_path_at(&directory, name, report_id, None)?;
        self.select_from_saved_file(&path, name, row.as_ref(), select)
    }

    /// The brief the app copies for a coding agent. `culprit show` and MCP print the same one, as far as they may.
    pub fn finding_brief(&self, name: &str, report_id: &str, finding_id: &str) -> Result<String> {
        let (report, at) = self.select_at(name, report_id, |report| {
            report.finding_index(finding_id).ok_or_else(|| {
                Error::not_found(culprit_model::message!("engine.brief.no_finding", id = finding_id.to_owned()))
            })
        })?;
        culprit_core::analysis::agent_brief_in(&resolve_report(&report, self.roster)?, &report.findings[at])
    }

    pub(crate) fn latest_comparison_report(&self, route: &crate::connection::SavedRoute) -> Result<Option<Report>> {
        let directory = self.paths.reports_dir(&route.stored.id);
        let Some(summary) = reports::latest_plan_summary(&directory)? else { return Ok(None) };
        #[cfg(test)]
        comparison_read_test::after_summary();
        let report = self.plan_report_on(route, Some(&summary.id))?;
        if report.as_ref().is_some_and(|report| report.snapshot.id != summary.id) {
            return Err(EngineRefusal::InvalidSource.into());
        }
        Ok(report)
    }

    pub(crate) fn comparison_snapshot(
        &self,
        name: &str,
        report_id: &str,
        route: Option<&crate::connection::SavedRoute>,
        source: Option<&crate::PlanComparisonSource>,
    ) -> Result<culprit_core::SnapshotDraft> {
        let directory = self.paths.reports_dir(route.map_or(name, |route| route.stored.id.as_str()));
        let path = report_path_at(&directory, name, report_id, route)?;
        let snapshot = match source {
            Some(source) => reports::decode_comparison_snapshot(
                &path,
                self.roster,
                source,
                route.map(|route| &route.stored.engine),
            )?,
            None => reports::decode_snapshot_in(&path, Some(self.roster))?,
        };
        if snapshot.id != report_id || route.is_some_and(|route| route.stored.engine != snapshot.server.engine) {
            return Err(EngineRefusal::InvalidSource.into());
        }
        Ok(snapshot)
    }

    /// The newest saved snapshot for `name`, without re-parsing execution plans or re-running the check pipeline.
    pub fn latest_snapshot(&self, name: &str) -> Result<Option<culprit_core::SnapshotDraft>> {
        let (dir, row) = self.try_reports_target(name)?;
        let Some(summary) = reports::latest_summary(&dir, None) else { return Ok(None) };
        let path = reports::report_path(&dir, &summary.id)?;
        let snapshot = reports::load_snapshot_for_history(&path, self.roster)?;
        reports::require_saved_owner(&snapshot, row.as_ref())?;
        resolve_snapshot(&snapshot, self.roster)?;
        Ok(Some(snapshot))
    }

    pub fn history(&self, name: &str) -> Result<Vec<ReportSummary>> {
        reports::list(&self.directory(name)?)
    }

    /// Re-run the checks for both inputs before comparing findings and queries.
    pub fn digest(&self, options: DigestOptions<'_>) -> Result<culprit_model::reports::digest::Digest> {
        self.digest_with_owner(options).map(|(digest, _)| digest)
    }

    /// The current scan owns all copyable advice in a public digest, including mixed-engine comparisons.
    pub fn digest_json(&self, options: DigestOptions<'_>) -> Result<serde_json::Value> {
        let (digest, owner) = self.digest_with_owner(options)?;
        culprit_model::present_json_for_engine(&digest, owner, self.roster, culprit_model::AdviceDisclosure::Redacted)
    }

    fn digest_with_owner(
        &self,
        options: DigestOptions<'_>,
    ) -> Result<(culprit_model::reports::digest::Digest, culprit_model::Engine)> {
        let DigestOptions { name, report, since, top, top_queries } = options;
        let analyze = |(input, engine)| analysis::digest_source(input, self.checks, self.roster, engine);
        // Offline replay is limited to explicit files. It detaches all incoming
        // tokens and never acquires the identity of a saved connection.
        if self.secrets.is_none() && report.is_none() && name.is_some() {
            return Err(crate::redaction_ingress::RedactionKeyUnavailable.into());
        }
        let target = name.filter(|_| report.is_none()).map(|name| self.try_reports_target(name)).transpose()?;
        let directory = target.as_ref().map(|(dir, _)| dir.as_path());
        let row = target.as_ref().and_then(|(_, row)| row.as_ref());
        let history: Vec<_> = directory
            .map(reports::list)
            .transpose()?
            .unwrap_or_default()
            .into_iter()
            .filter(|summary| summary.workload_population.is_none())
            .collect();
        let current_path = match (report, name) {
            (Some(path), _) => path.to_path_buf(),
            (None, Some(name)) => {
                let latest = history.first().ok_or_else(|| no_saved_report(name))?;
                reports::report_path(directory.expect("selected saved directory"), &latest.id)?
            }
            (None, None) => {
                return Err(Error::invalid(t!("engine.reporting.digest_nothing"))
                    .with_hint(t!("engine.reporting.digest_nothing_hint")));
            }
        };
        // A scheduled job can keep a digest as its baseline. Decode current and then prior JSON
        // before any plan or engine admission. Never reread a file after identifying its shape.
        let current_document = reports::read_saved_document(&current_path)?;
        let (previous_digest, previous_scan) = if let Some(path) = since {
            match read_digest(path)? {
                PriorInput::Digest(digest) => (Some(*digest), None),
                PriorInput::Scan(value) => (None, Some((path.to_owned(), value))),
            }
        } else {
            let window = history.first().and_then(|r| r.window_minutes);
            let previous = history
                .iter()
                .skip(1)
                .find(|r| r.window_minutes == window)
                .map(|summary| {
                    let path = reports::report_path(directory.expect("selected saved directory"), &summary.id)?;
                    let value = reports::read_saved_document(&path)?;
                    Ok::<_, Error>((path, value))
                })
                .transpose()?;
            (None, previous)
        };
        let admit = |path: &std::path::Path, value, owner| {
            reports::decode_saved_document(path, value, owner, Some(self.roster), reports::ReplayPurpose::Analyze)
        };
        let (current, current_owned) = admit(&current_path, current_document, row)?;
        let (previous_input, previous_owned) = previous_scan
            .map(|(path, value)| {
                let (input, owned) = admit(&path, value, row.filter(|_| since.is_none()))?;
                Ok::<_, Error>(((path, input), owned))
            })
            .transpose()?
            .map_or((None, true), |(input, owned)| (Some(input), owned));
        current.validate_retained_baselines()?;
        ResolvedSnapshot::check_structure(&current.snapshot).map_err(admission_error)?;
        if let Some((_, previous)) = &previous_input {
            previous.validate_retained_baselines()?;
            ResolvedSnapshot::check_structure(&previous.snapshot).map_err(admission_error)?;
        }
        let (mut current, current_engine) = rebase_digest_input(&current_path, current, self.roster)?;
        let unbased = current.snapshot.mssql().is_some_and(|facts| facts.escalations_before.is_none());
        if let Some(previous) = &previous_digest {
            self.roster.admit_value(previous).map_err(|error| {
                // A baseline's engine tag is untrusted. Keep the refusal without quoting that tag.
                let mut error = Error::from(error);
                error.hint = None;
                error
            })?;
        }
        let mut previous_rebased =
            previous_input.map(|(path, input)| rebase_digest_input(&path, input, self.roster)).transpose()?;
        // Compare both sides under one key. An imported baseline never gets to mint a saved
        // connection's tokens, even if its own provenance claims that connection.
        let verified_owner = row.filter(|_| current_owned && previous_owned);
        let ingress = self
            .secrets
            .map(|store| store.as_ref())
            .map(|store| match verified_owner {
                Some(row) => RedactionIngress::for_connection(&self.paths.config, store, row),
                None => {
                    // Consecutive scheduled scans use different file names in the same source directory.
                    // Never let a document's connection alias choose this detached key.
                    let source = directory.or_else(|| current_path.parent()).unwrap_or(&current_path);
                    RedactionIngress::for_detached_digest(&self.paths.config, store, source)
                }
            })
            .transpose()?
            .map(Arc::new);

        if let Some((input, _)) = &mut previous_rebased {
            input.bind_redaction(ingress.clone());
        }
        current.bind_redaction(ingress);
        let previous = previous_rebased.map(analyze).transpose()?;
        if previous_digest.is_some() {
            // An imported digest has no native proof for a per-index baseline.
            if let Some(facts) = current.snapshot.mssql_mut() {
                facts.escalations_before = None;
            }
        } else if let Some(previous) = &previous {
            if unbased || since.is_some() {
                let escalations = previous
                    .snapshot
                    .report_comparison(&current.snapshot)
                    .allows_comparison()
                    .then(|| current.snapshot.index_baselines_from(&previous.snapshot).escalations)
                    .flatten();
                if let Some(facts) = current.snapshot.mssql_mut() {
                    facts.escalations_before = escalations;
                }
            }
            if current.snapshot.evictions_before.is_none() {
                current.snapshot.evictions_before =
                    culprit_core::analysis::history::eviction_comparison(&previous.snapshot, &current.snapshot);
            }
        }
        let current = analyze((current, current_engine))?;
        let source = resolve_report(&current, self.roster)?;
        let view = digest_view(&source)?;
        let digest = if let Some(mut baseline) = previous_digest {
            digest_publication::resolve_prior_ids(&mut baseline, &current, view.snapshot())?;
            let mut digest = view.since(&baseline, top, top_queries)?;
            digest_baseline::publish_fixed(&mut digest, self.roster);
            digest
        } else {
            let previous =
                previous.as_ref().map(|report| digest_view(&resolve_report(report, self.roster)?)).transpose()?;
            view.digest(previous.as_ref(), top, top_queries)?
        };
        let digest = with_details_in(&source, &view, digest, previous.as_ref())?;
        Ok((digest, current_engine))
    }

    /// Run the advisor against the selected saved scan. Exact display selections include query previews.
    pub fn index_advice(&self, name: &str, target: ReportTarget<'_>) -> Result<IndexAdvice> {
        let report = self.selected(name, target)?.ok_or_else(|| no_saved_report(name))?;
        let admitted = resolve_report(&report, self.roster)?;
        let mut advice = crate::index_advice_in(&admitted);
        if matches!(target, ReportTarget::Exact(_)) {
            crate::presentation::disclosure::advice_query_previews(
                &mut advice,
                admitted.snapshot().engine().grammar(),
                |text| text.into(),
            );
        }
        Ok(advice)
    }

    /// The index advisor's plan for a report already in hand (a saved file, a fixture).
    pub fn index_advice_for_report(&self, report: Report) -> Result<IndexAdvice> {
        resolve_report(&report, self.roster)?;
        let input: analysis::Input = report.into();
        let engine = self.roster.require(&input.snapshot.server.engine)?;
        let report = analysis::admitted(input, self.checks, self.roster, engine)?;
        Ok(crate::index_advice_in(&resolve_report(&report, self.roster)?))
    }

    /// Open exactly this connection's saved scan or return the selection error.
    pub fn at(&self, name: &str, report_id: &str) -> Result<Report> {
        let (directory, row) = self.try_reports_target(name)?;
        let path = report_path_at(&directory, name, report_id, None)?;
        self.analyze_saved_file(&path, name, row.as_ref())
    }

    fn selected(&self, name: &str, target: ReportTarget<'_>) -> Result<Option<Report>> {
        match target {
            ReportTarget::Latest(options) => self.latest(name, options),
            ReportTarget::Exact(id) => self.at(name, id).map(Some),
        }
    }

    pub(crate) fn plan_report_on(
        &self,
        route: &crate::connection::SavedRoute,
        report_id: Option<&str>,
    ) -> Result<Option<Report>> {
        let mut report = self.report_on(route, report_id, None, None)?;
        // Context only needs the replayed snapshot, not another retained copy across a database await.
        if let Some(report) = &mut report {
            report.evidence = None;
        }
        Ok(report)
    }

    /// Wait categories and their queries. A selected report can have no recorded waits.
    pub fn waits(&self, name: &str, target: ReportTarget<'_>) -> Result<Option<culprit_model::waits::WaitsReport>> {
        let report = self.selected(name, target)?.ok_or_else(|| {
            Error::not_found(t!("engine.reporting.no_report_yet", name = name))
                .with_hint(t!("engine.reporting.no_report_yet_hint"))
        })?;
        Ok(resolve_snapshot(&report.snapshot, self.roster)?.waits())
    }
}

#[cfg(test)]
pub(crate) mod comparison_read_test {
    thread_local! {
        static AFTER_SUMMARY: std::cell::Cell<Option<Box<dyn FnOnce()>>> = const { std::cell::Cell::new(None) };
    }

    pub(crate) fn replace_once(replace: impl FnOnce() + 'static) {
        assert!(AFTER_SUMMARY.replace(Some(Box::new(replace))).is_none());
    }

    pub(super) fn after_summary() {
        if let Some(replace) = AFTER_SUMMARY.take() {
            replace();
        }
    }
}

pub(crate) fn analyze_file_in(path: &std::path::Path, roster: &Roster, checks: &[Arc<dyn Check>]) -> Result<Report> {
    let mut input = reports::load_analysis_input_in(path, Some(roster))?;
    input.validate_retained_binding()?;
    input.detach_redaction_tokens();
    let (input, engine) = rebase_input(path, input, roster)?;
    analysis::admitted(input, checks, roster, engine)
}

pub(crate) fn no_saved_report_id(name: &str, id: &str) -> Error {
    Error::not_found(t!("engine.reporting.no_report_id", id = id, name = name))
}

fn report_path_at(
    directory: &std::path::Path,
    name: &str,
    report_id: &str,
    route: Option<&crate::connection::SavedRoute>,
) -> Result<std::path::PathBuf> {
    let path = reports::report_path(directory, report_id)?;
    if !reports::report_ids(directory).iter().any(|id| id == report_id) {
        let public_id = route.map_or(report_id, |bound| bound.selector_for_error(report_id));
        return Err(no_saved_report_id(name, public_id));
    }
    Ok(path)
}

fn rebase_input(
    path: &std::path::Path,
    input: analysis::Input,
    roster: &Roster,
) -> Result<(analysis::Input, culprit_model::Engine)> {
    let engine = resolve_snapshot(&input.snapshot, roster)?.engine();
    Ok((rebase_admitted_input(path, input, roster, engine)?, engine))
}

fn rebase_digest_input(
    path: &std::path::Path,
    input: analysis::Input,
    roster: &Roster,
) -> Result<(analysis::Input, culprit_model::Engine)> {
    let engine = roster.require(&input.snapshot.server.engine)?;
    ResolvedSnapshot::open_prioritizing_plan_owners(&input.snapshot, roster, engine)?;
    Ok((rebase_admitted_input(path, input, roster, engine)?, engine))
}

fn rebase_admitted_input(
    path: &std::path::Path,
    mut input: analysis::Input,
    roster: &Roster,
    engine: culprit_model::Engine,
) -> Result<analysis::Input> {
    if let Some(dir) = path.parent() {
        reports::rebase_on_scans_in(dir, &mut input.snapshot, roster, engine)?;
    }
    Ok(input)
}

fn admission_error(refusal: EngineRefusal) -> Error {
    culprit_plans::admission::PlanReadError::from(refusal).into_error()
}

/// Admit the saved snapshot and the owners of its captured plans.
pub fn resolve_snapshot<'a>(snapshot: &'a Snapshot, roster: &'a Roster) -> Result<ResolvedSnapshot<'a>> {
    ResolvedSnapshot::resolve(snapshot, roster).map_err(admission_error)
}

/// Admit the report and the owners of any captured plans that travel with it.
pub fn resolve_report<'a>(report: &'a Report, roster: &'a Roster) -> Result<ResolvedReport<'a>> {
    ResolvedReport::resolve(report, roster).map_err(admission_error)
}

pub(crate) fn scope(engine: culprit_model::Engine, roster: &Roster) -> (EngineAccess, CheckPlans<'_>) {
    (EngineAccess::admitted(engine), CheckEngines::Admitted(roster).plans())
}

/// `name` has no saved scan.
pub(crate) fn no_saved_report(name: &str) -> Error {
    Error::not_found(t!("engine.no_saved_report", name = name)).with_hint(t!("engine.scan_first", name = name))
}

/// Preserve private join keys through comparison and issue the public selectors
/// only after the advisory rows, top queries and finding details have been joined.
pub(crate) fn digest_view<'a>(source: &ResolvedReport<'a>) -> Result<DigestView<'a>> {
    DigestView::for_publication(source, crate::presentation::disclosure::project_advice_messages)
}

/// Render the selected original findings with the same disclosure policy as an export.
fn with_details_in(
    source: &ResolvedReport<'_>,
    view: &DigestView<'_>,
    mut digest: culprit_model::reports::digest::Digest,
    previous: Option<&Report>,
) -> Result<culprit_model::reports::digest::Digest> {
    for item in &mut digest.top {
        item.detail = Some(export::finding_detail_shared_in(view, &item.id, source.snapshot())?);
    }
    digest_publication::project(&mut digest, source.wire(), source.snapshot().engine(), previous)?;
    Ok(digest)
}

pub(crate) fn drift_reports_in(a: &ResolvedReport<'_>, b: &ResolvedReport<'_>) -> Result<Drift> {
    let a_engine = a.snapshot().engine();
    let b_engine = b.snapshot().engine();
    require_same_drift_engine(a.wire(), b.wire(), || (a_engine.label(), b_engine.label()))?;
    Ok(culprit_core::analysis::drift_with_policies(
        a.wire(),
        b.wire(),
        EngineAccess::admitted(a_engine),
        EngineAccess::admitted(b_engine),
        a.policies(),
    ))
}

fn require_same_drift_engine(
    a: &Report,
    b: &Report,
    labels: impl FnOnce() -> (&'static str, &'static str),
) -> Result<()> {
    let (ea, eb) = (&a.snapshot.server.engine, &b.snapshot.server.engine);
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

pub fn present_report_for_app(roster: &Roster, report: Report) -> Result<culprit_model::PresentedJson> {
    let display = report_for_ui(report)?;
    let owner = resolve_report(&display, roster)?.snapshot().engine();
    culprit_model::present_json_for_engine(&display, owner, roster, culprit_model::AdviceDisclosure::Granted)
        .map(culprit_model::PresentedJson)
}

/// Strip replay evidence and raw plan XML/JSON and pre-render population labels for UI transport (`D10`).
pub fn report_for_ui(mut report: Report) -> Result<Report> {
    fn population_labels_for_ui(catalog: &mut culprit_model::workload::RuntimePopulationCatalog) {
        for population in &mut catalog.populations {
            population.label = culprit_model::i18n::Message::Text { text: population.label.render() };
        }
    }

    report.evidence = None;
    if let Some(catalog) = &mut report.snapshot.runtime_populations {
        population_labels_for_ui(catalog);
    }
    if let Some(workload) = report.snapshot.workload.as_mut() {
        if let Some(catalog) = &mut workload.population_catalog {
            population_labels_for_ui(catalog);
        }
        for query in &mut workload.queries {
            let retained = query.plan_history.as_mut().and_then(|history| history.captured_plan.as_mut());
            for plan in query.plan.iter_mut().chain(retained) {
                plan.edit_portable(|plan| {
                    plan.raw = None;
                    Ok(())
                })?;
            }
        }
    }
    Ok(report)
}

#[cfg(test)]
mod tests;
