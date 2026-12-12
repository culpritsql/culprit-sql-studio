//! Saved analysis and derived report views. Replay binds the selected report to saved metadata
//! and optional redaction keys. It never opens a provider.

use crate::{ReportSummary, analysis, export, redaction_ingress::RedactionIngress, reports, store::Paths, trends};
use culprit_core::{
    Check, CheckEngines, CheckPlans, Drift, EngineAccess, EngineRefusal, Error, Report, ResolvedReport,
    ResolvedSnapshot, Result, Roster, SnapshotDraft as Snapshot, t,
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
    pub fn report(&self) -> Result<Option<Report>> {
        let connections = self.workspace.connection_service();
        connections.require_current_route(&self.route)?;
        let result = self.workspace.report_service().report_on(&self.route, None, None, None);
        connections.require_current_route(&self.route)?;
        result
    }

    pub fn require_current(&self) -> Result<()> {
        self.workspace.connection_service().require_current_route(&self.route).map_err(|error| {
            if error.detail == Some(culprit_core::ErrorDetail::SessionActionChanged) {
                crate::store::connection_not_found(&self.route.name)
            } else {
                error
            }
        })
    }

    pub async fn scan(
        &mut self,
        options: &culprit_core::SnapshotOptions,
        observation: culprit_core::ProviderOperationObservation,
    ) -> Result<culprit_core::ProviderCall<Box<Report>>> {
        let (call, successor) =
            self.workspace.scan_observation_and_route(&self.route, options, None, None, observation).await?;
        self.route = successor;
        Ok(call?.map(|reports| reports.requested))
    }

    pub async fn dashboard(&self, window_minutes: Option<u32>, live: bool) -> Result<culprit_core::Dashboard> {
        self.workspace.execution_service().dashboard_on(&self.route, window_minutes, live).await
    }

    pub fn index_advice(&self) -> Result<culprit_core::IndexAdvice> {
        let report = self.report()?.ok_or_else(|| no_saved_report(&self.route.name))?;
        let admitted = resolve_report(&report, self.workspace.roster())?;
        crate::index_advice_in(&admitted)
    }

    pub fn select<T>(&self, select: impl FnOnce(ReportSelection<'_>) -> Result<T>) -> Result<Option<(Report, T)>> {
        let connections = self.workspace.connection_service();
        connections.require_current_route(&self.route)?;
        let result = self.workspace.report_service().select_from_route(&self.route, None, None, select);
        connections.require_current_route(&self.route)?;
        result
    }
}

impl crate::Workspace {
    pub fn require_local_saved_report(&self, alias: &str) -> Result<LocalSavedReport<'_>> {
        self.local_saved_report(alias)?.ok_or_else(|| crate::store::connection_not_found(alias))
    }

    /// Capture an exact saved alias before deciding whether the input is a local report file.
    pub fn local_saved_report(&self, alias: &str) -> Result<Option<LocalSavedReport<'_>>> {
        let route = self.connection_service().optional_saved_route(alias)?;
        Ok(route.map(|route| LocalSavedReport { workspace: self, route }))
    }
}

const ROUTE_REPORT_DENIED: &str = "workspace.report.route_denied";

pub(crate) fn report_route_denied(name: &str) -> Error {
    culprit_core::locate_error!(crate::store::connection_not_found(name), "workspace.report.route_denied")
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
        let masker = crate::presentation::mask::IdentityMasker::from_snapshot(&self.0.snapshot);
        self.finding_index_with_masker(id, true, masker)
    }

    /// Select the finding whose published id is `id`. Publication is always redacted, so a raw database id does not match.
    pub fn finding_index_as_published(&self, id: &str) -> Option<usize> {
        let masker = crate::presentation::mask::IdentityMasker::from_snapshot(&self.0.snapshot);
        self.finding_index_with_masker(id, false, masker)
    }

    pub fn finding_index_with_masker(
        &self,
        id: &str,
        allows_original: bool,
        masker: crate::presentation::mask::IdentityMasker<'_>,
    ) -> Option<usize> {
        let masker = masker.with_findings(&self.0.findings);
        crate::presentation::mask::unique_finding_match(&self.0.findings, id, allows_original, &masker)
            .map(|(index, _)| index)
    }

    /// `None` means there is no query history. Otherwise, whether that history contains the id.
    pub fn contains_query(&self, id: &str) -> Option<bool> {
        self.0.snapshot.workload.as_ref().map(|workload| workload.query(id).is_some())
    }
}

pub struct Reports<'a> {
    pub(crate) paths: &'a Paths,
    pub(crate) store: &'a crate::store::Store,
    pub(crate) roster: &'a Arc<culprit_core::Roster>,
    pub(crate) checks: &'a [Arc<dyn Check>],
    pub(crate) secrets: Option<&'a Arc<dyn crate::secrets::SecretStore>>,
}

struct RouteReportInput {
    path: std::path::PathBuf,
    input: analysis::Input,
    collected: Option<reports::DeferredCollection>,
}

impl Reports<'_> {
    /// Legacy timeline resolver. Named report readers use `try_reports_dir`.
    pub(crate) fn reports_dir(&self, name: &str) -> std::path::PathBuf {
        self.try_reports_dir(name).unwrap_or_else(|_| self.paths.removed_reports_dir().join(".unresolved"))
    }

    pub(crate) fn try_reports_dir(&self, name: &str) -> Result<std::path::PathBuf> {
        self.try_reports_target(name).map(|(dir, _)| dir)
    }

    fn try_reports_target(&self, name: &str) -> Result<(std::path::PathBuf, Option<crate::store::StoredConnection>)> {
        let saved = self.store.list()?;
        if let Some((_, row)) = saved.iter().find(|(alias, _)| alias == name) {
            return Ok((self.paths.reports_dir(&row.id), Some(row.clone())));
        }
        Ok((self.unclaimed_reports_dir(name, &saved)?, None))
    }

    pub(crate) fn standalone_reports_dir(&self, name: &str) -> Result<std::path::PathBuf> {
        self.unclaimed_reports_dir(name, &self.store.list()?)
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

    /// Derive fresh stamps for this saved route, including reports written before stamps were
    /// connection-scoped. Detached evidence and a missing workspace key grant no token authority.
    fn bind_saved_input(
        &self,
        input: &mut analysis::Input,
        owner: Option<&crate::store::StoredConnection>,
        secrets: Option<&dyn crate::secrets::SecretStore>,
    ) {
        let ingress = owner
            .zip(secrets)
            .and_then(|(row, store)| RedactionIngress::for_connection(&self.paths.config, store, row).ok());
        input.bind_saved_owner(ingress);
    }

    fn analyze_saved_file(
        &self,
        path: &std::path::Path,
        row: Option<&crate::store::StoredConnection>,
        secrets: Option<&dyn crate::secrets::SecretStore>,
    ) -> Result<Report> {
        let (mut input, owned) = reports::load_saved_input_in(path, row, Some(self.roster))?;
        input.validate_retained_binding()?;
        self.bind_saved_input(&mut input, row.filter(|_| owned), secrets);
        self.replay_route_input(path, input)
    }

    pub(crate) async fn background<T: Send + 'static>(
        &self,
        read: impl for<'a> FnOnce(Reports<'a>) -> Result<T> + Send + 'static,
    ) -> Result<T> {
        let paths = Paths { config: self.paths.config.clone(), data: self.paths.data.clone() };
        let checks = self.checks.to_vec();
        let roster = self.roster.clone();
        let secrets = self.secrets.cloned();
        crate::run_blocking(move || {
            let store = crate::store::Store::new(&paths);
            read(Reports { paths: &paths, store: &store, roster: &roster, checks: &checks, secrets: secrets.as_ref() })
        })
        .await
    }

    /// Re-run the checks on a snapshot or report file, so improved checks apply to old scans and shared snapshots.
    pub(crate) fn analyze_file(&self, path: &std::path::Path) -> Result<Report> {
        analyze_file_in(path, self.roster, self.checks)
    }

    fn view_scope(&self, report: &Report) -> Result<(EngineAccess, CheckPlans<'_>)> {
        let engine = self.roster.require(&report.snapshot.server.engine)?;
        Ok((EngineAccess::admitted(engine), CheckEngines::Admitted(self.roster).plans()))
    }

    /// A saved scan with its checks run again, so a fix to a check reaches the scans saved before it: what a person
    /// reads is what a scan taken now would say about the same data.
    /// The newest saved report, or the newest one scanned with a window of `window_minutes` when given, read the way a
    /// scan taken now would read the same data ([`crate::Workspace::analyze_file`]).
    pub fn latest_report(&self, name: &str, window_minutes: Option<u32>) -> Result<Option<Report>> {
        self.latest_report_with_secrets(name, window_minutes, self.secrets.map(|store| store.as_ref()))
    }

    pub(crate) fn latest_report_with_secrets(
        &self,
        name: &str,
        window_minutes: Option<u32>,
        secrets: Option<&dyn crate::secrets::SecretStore>,
    ) -> Result<Option<Report>> {
        let (directory, row) = self.try_reports_target(name)?;
        self.latest_saved_in(&directory, row.as_ref(), secrets, window_minutes, None)
    }

    pub(crate) fn latest_population_report(
        &self,
        name: &str,
        window_minutes: Option<u32>,
        population: Option<&culprit_core::telemetry::NativeIdentity>,
    ) -> Result<Option<Report>> {
        let (directory, row) = self.try_reports_target(name)?;
        self.latest_saved_in(
            &directory,
            row.as_ref(),
            self.secrets.map(|store| store.as_ref()),
            window_minutes,
            population,
        )
    }

    fn latest_saved_in(
        &self,
        directory: &std::path::Path,
        row: Option<&crate::store::StoredConnection>,
        secrets: Option<&dyn crate::secrets::SecretStore>,
        window_minutes: Option<u32>,
        population: Option<&culprit_core::telemetry::NativeIdentity>,
    ) -> Result<Option<Report>> {
        let window_minutes = crate::window::validate_optional_minutes(window_minutes)?;
        let Some(summary) = reports::latest_selected_summary(directory, window_minutes, population)? else {
            return Ok(None);
        };
        let path = reports::report_path(directory, &summary.id)?;
        self.analyze_saved_file(&path, row, secrets).map(Some)
    }

    pub(crate) fn report_on(
        &self,
        route: &crate::connection::SavedRoute,
        report_id: Option<&str>,
        window: Option<u32>,
        population: Option<&culprit_core::telemetry::NativeIdentity>,
    ) -> Result<Option<Report>> {
        let Some(RouteReportInput { path, input, .. }) =
            self.route_report_input(route, report_id, window, population, reports::ReplayPurpose::Analyze)?
        else {
            return Ok(None);
        };
        self.replay_route_input(&path, input).map(Some)
    }

    fn route_report_input(
        &self,
        route: &crate::connection::SavedRoute,
        report_id: Option<&str>,
        window: Option<u32>,
        population: Option<&culprit_core::telemetry::NativeIdentity>,
        purpose: reports::ReplayPurpose,
    ) -> Result<Option<RouteReportInput>> {
        let window = crate::window::validate_optional_minutes(window)?;
        let directory = self.paths.reports_dir(&route.stored.id);
        let summary;
        let selected = match report_id {
            Some(id) => id,
            None => {
                let Some(latest) = reports::latest_selected_summary(&directory, window, population)? else {
                    return Ok(None);
                };
                summary = latest;
                &summary.id
            }
        };
        let path = report_path_at(&directory, &route.name, selected, Some(route))?;
        let (mut input, collected, owned) = reports::load_route_input(&path, selected, route, self.roster, purpose)?;
        self.bind_saved_input(&mut input, owned.then_some(&route.stored), self.secrets.map(|store| store.as_ref()));
        if report_id.is_none()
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

    pub(crate) fn select_from_latest<T>(
        &self,
        name: &str,
        window_minutes: Option<u32>,
        select: impl FnOnce(ReportSelection<'_>) -> Result<T>,
    ) -> Result<Option<(Report, T)>> {
        let (directory, row) = self.try_reports_target(name)?;
        let window_minutes = crate::window::validate_optional_minutes(window_minutes)?;
        let Some(summary) = reports::latest_selected_summary(&directory, window_minutes, None)? else {
            return Ok(None);
        };
        self.select_from_saved_file(&reports::report_path(&directory, &summary.id)?, row.as_ref(), select).map(Some)
    }

    pub(crate) fn select_from_file<T>(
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
        row: Option<&crate::store::StoredConnection>,
        select: impl FnOnce(ReportSelection<'_>) -> Result<T>,
    ) -> Result<(Report, T)> {
        let (mut input, owned) = reports::load_saved_selection_input(path, row, self.roster)?;
        self.bind_saved_input(&mut input, row.filter(|_| owned), self.secrets.map(|store| store.as_ref()));
        self.select_from_input(path, input, select)
    }

    pub(crate) fn select_from_route<T>(
        &self,
        route: &crate::connection::SavedRoute,
        window_minutes: Option<u32>,
        report_id: Option<&str>,
        select: impl FnOnce(ReportSelection<'_>) -> Result<T>,
    ) -> Result<Option<(Report, T)>> {
        let Some(RouteReportInput { path, input, collected }) =
            self.route_report_input(route, report_id, window_minutes, None, reports::ReplayPurpose::SelectRoute)?
        else {
            return Ok(None);
        };
        let (mut report, selected) = self.select_from_input(&path, input, select)?;
        if let Some(collected) = collected {
            reports::attach_selected_collection(&path, &mut report, collected, self.roster)?;
        }
        Ok(Some((report, selected)))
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

    pub(crate) fn select_from_report_at<T>(
        &self,
        name: &str,
        report_id: &str,
        select: impl FnOnce(ReportSelection<'_>) -> Result<T>,
    ) -> Result<(Report, T)> {
        let (directory, row) = self.try_reports_target(name)?;
        self.select_from_saved_file(&report_path_at(&directory, name, report_id, None)?, row.as_ref(), select)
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
    pub(crate) fn latest_snapshot(&self, name: &str) -> Result<Option<culprit_core::SnapshotDraft>> {
        let (dir, row) = self.try_reports_target(name)?;
        let Some(summary) = reports::latest_summary(&dir, None) else { return Ok(None) };
        let path = reports::report_path(&dir, &summary.id)?;
        let snapshot = reports::load_snapshot_for_history(&path, self.roster)?;
        reports::require_saved_owner(&snapshot, row.as_ref())?;
        resolve_snapshot(&snapshot, self.roster)?;
        Ok(Some(snapshot))
    }

    pub(crate) fn report_history(&self, name: &str) -> Result<Vec<ReportSummary>> {
        reports::list(&self.try_reports_dir(name)?)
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
        self.digest_with_owner(name, report, since, top, top_queries).map(|(digest, _)| digest)
    }

    /// The public digest contains copyable SQL strings. Only the current scan owns its advice,
    /// even when the previous scan or an embedded plan was produced by a different engine.
    pub fn digest_json(
        &self,
        name: Option<&str>,
        report: Option<&std::path::Path>,
        since: Option<&std::path::Path>,
        top: usize,
        top_queries: usize,
    ) -> Result<serde_json::Value> {
        let (digest, owner) = self.digest_with_owner(name, report, since, top, top_queries)?;
        culprit_model::present_json_for_engine(&digest, owner, self.roster, culprit_model::AdviceDisclosure::Redacted)
    }

    fn digest_with_owner(
        &self,
        name: Option<&str>,
        report: Option<&std::path::Path>,
        since: Option<&std::path::Path>,
        top: usize,
        top_queries: usize,
    ) -> Result<(culprit_core::Digest, culprit_core::ResolvedEngine)> {
        // A digest is posted where the database's data must not go: every report it reads is checked again from its
        // redacted snapshot, so titles, headlines and details can only quote SQL the lexer has already redacted.
        let recheck = |(input, engine)| analysis::shared_in(input, self.checks, self.roster, engine);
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
        let (engine, plans) = scope(current_engine, self.roster);
        let unbased = current.snapshot.escalations_before.is_none();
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
            .transpose()?;

        current.bind_redaction_tokens(ingress.as_ref());
        if let Some((input, _)) = &mut previous_rebased {
            input.bind_redaction_tokens(ingress.as_ref());
        }
        let masker = ingress.map(IdentityMasker::keyed);
        let finish = |report: &Report, digest, previous: Option<&Report>| {
            with_details_in(report, digest, self.roster, current_engine, masker.as_ref(), previous)
                .map(|digest| (digest, current_engine))
        };
        if let Some(mut previous) = previous_digest {
            // A digest has no per-index native owner/reset proof and must not borrow a saved scan's baseline.
            current.snapshot.escalations_before = None;
            let current = recheck((current, current_engine))?;
            digest_publication::resolve_prior_ids(&mut previous, &current, masker.as_ref())?;
            let mut digest =
                culprit_core::analysis::digest_since_in(&current, &previous, top, top_queries, engine, plans)?;
            digest_baseline::publish_fixed(&mut digest, self.roster);
            return finish(&current, digest, None);
        }
        let previous = previous_rebased.map(recheck).transpose()?;
        if let Some(previous) = &previous {
            // `previous` has been through the redaction: its location only equals this scan's redacted one.
            current.validate_retained_baselines()?;
            let snapshot =
                ResolvedSnapshot::open_prioritizing_plan_owners(&current.snapshot, self.roster, current_engine)?;
            let mut redacted = culprit_core::redact::redact_snapshot_in(&snapshot)?;
            if unbased || since.is_some() {
                redacted.escalations_before = previous
                    .snapshot
                    .report_comparison(&redacted)
                    .allows_comparison()
                    .then(|| culprit_core::EscalationBaseline::from_scan(&previous.snapshot, &redacted))
                    .flatten();
            }
            if redacted.evictions_before.is_none() {
                redacted.evictions_before =
                    culprit_core::CountBaseline::from_setting(&previous.snapshot, &redacted, trends::EVICTIONS_SETTING);
            }
            let current = analysis::admitted_shared(current, redacted, self.checks, self.roster, current_engine)?;
            let digest = culprit_core::analysis::digest_in(&current, Some(previous), top, top_queries, engine, plans)?;
            return finish(&current, digest, Some(previous));
        }
        let current = recheck((current, current_engine))?;
        let digest = culprit_core::analysis::digest_in(&current, None, top, top_queries, engine, plans)?;
        finish(&current, digest, None)
    }

    /// The index advisor's plan for a connection, from its latest saved report re-checked with the current checks (so
    /// advice from an older report still links to today's findings).
    pub fn index_advice(&self, name: &str) -> Result<culprit_core::IndexAdvice> {
        let report = self.latest_report(name, None)?.ok_or_else(|| no_saved_report(name))?;
        let (engine, plans) = self.view_scope(&report)?;
        culprit_core::analysis::index_advice_in(&report, engine, plans)
    }

    /// The index advisor's plan for a report already in hand (a saved file, a fixture).
    pub(crate) fn index_advice_for_in(&self, report: Report) -> Result<culprit_core::IndexAdvice> {
        resolve_report(&report, self.roster)?;
        let input: analysis::Input = report.into();
        let engine = self.roster.require(&input.snapshot.server.engine)?;
        let report = analysis::admitted(input, self.checks, self.roster, engine)?;
        let (engine, plans) = scope(engine, self.roster);
        culprit_core::analysis::index_advice_in(&report, engine, plans)
    }

    /// Advice for the exact scan displayed by a client, including its workload window. Never falls back to a
    /// different scan; ids must belong to this connection's report directory.
    pub(crate) fn index_advice_at(&self, name: &str, report_id: &str) -> Result<culprit_core::IndexAdvice> {
        let report = self.report_at(name, report_id)?;
        let (engine, plans) = self.view_scope(&report)?;
        let mut advice = culprit_core::analysis::index_advice_in(&report, engine, plans)?;
        crate::presentation::disclosure::advice_query_previews(&mut advice, engine.grammar(), |text| text.into());
        Ok(advice)
    }

    pub fn report_at(&self, name: &str, report_id: &str) -> Result<Report> {
        self.report_at_with_secrets(name, report_id, self.secrets.map(|store| store.as_ref()))
    }

    pub(crate) fn report_at_with_secrets(
        &self,
        name: &str,
        report_id: &str,
        secrets: Option<&dyn crate::secrets::SecretStore>,
    ) -> Result<Report> {
        let (directory, row) = self.try_reports_target(name)?;
        let path = report_path_at(&directory, name, report_id, None)?;
        self.analyze_saved_file(&path, row.as_ref(), secrets)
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
        Ok(culprit_core::analysis::drift_in(&a, &b, a_engine, b_engine))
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
        Ok(culprit_core::analysis::waits::explain_in(&report.snapshot, engine))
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
) -> Result<(analysis::Input, culprit_core::ResolvedEngine)> {
    let engine = resolve_snapshot(&input.snapshot, roster)?.engine();
    Ok((rebase_admitted_input(path, input, roster, engine), engine))
}

fn rebase_digest_input(
    path: &std::path::Path,
    input: analysis::Input,
    roster: &Roster,
) -> Result<(analysis::Input, culprit_core::ResolvedEngine)> {
    let engine = roster.require(&input.snapshot.server.engine)?;
    ResolvedSnapshot::open_prioritizing_plan_owners(&input.snapshot, roster, engine)?;
    Ok((rebase_admitted_input(path, input, roster, engine), engine))
}

fn rebase_admitted_input(
    path: &std::path::Path,
    mut input: analysis::Input,
    roster: &Roster,
    engine: culprit_core::ResolvedEngine,
) -> analysis::Input {
    if let Some(dir) = path.parent() {
        reports::rebase_on_scans_in(dir, &mut input.snapshot, roster, engine);
    }
    input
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

pub(crate) fn scope(engine: culprit_core::ResolvedEngine, roster: &Roster) -> (EngineAccess, CheckPlans<'_>) {
    (EngineAccess::admitted(engine), CheckEngines::Admitted(roster).plans())
}

/// `name` has no saved scan.
pub(crate) fn no_saved_report(name: &str) -> Error {
    Error::not_found(t!("engine.no_saved_report", name = name)).with_hint(t!("engine.scan_first", name = name))
}

/// Each top finding in full, for a consumer that posts the details (a thread per finding). `report` is checked from a
/// redacted snapshot (see [`Reports::digest`]).
fn with_details_in(
    report: &Report,
    mut digest: culprit_core::Digest,
    roster: &Roster,
    engine: culprit_core::ResolvedEngine,
    masker: Option<&IdentityMasker<'_>>,
    previous: Option<&Report>,
) -> Result<culprit_core::Digest> {
    let snapshot = ResolvedSnapshot::open(&report.snapshot, roster, engine)?;
    for item in &mut digest.top {
        item.detail = report
            .findings
            .iter()
            .find(|f| f.id == item.id.as_str())
            .map(|finding| export::finding_detail_shared_in(report, finding, &snapshot))
            .transpose()?;
    }
    digest_publication::project(&mut digest, report, engine, masker, previous)?;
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

#[cfg(test)]
mod tests;
