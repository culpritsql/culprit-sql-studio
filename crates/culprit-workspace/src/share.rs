//! Sharing and the verify loop on top of the workspace: compare plans with what the latest scan knows, export findings,
//! reports, plans and comparisons, and check whether fixes worked.

use crate::plan_io;
use crate::reporting::ReportSource;
use culprit_core::compare_reports;
use culprit_model::reports::verification::Verification;
use culprit_model::{
    error::{Error, Result},
    snapshot_options::SnapshotOptions,
    t,
};
use culprit_plans::PlanReadError;
use culprit_plans::{CompareCatalog, CompareCatalogs, PlanDiff};
use culprit_portable_roster::BuiltinPlan as Plan;
use culprit_portable_roster::PlanView;

use crate::Workspace;
use crate::connection::SavedRoute;
use crate::export;
use crate::presentation::disclosed::Disclosed;
use culprit_model::plan::export::{ExportFile, ExportFormat, ExportOptions};

/// Reproduce the selected scan's native population and workload window.
/// An empty finding list verifies every finding in that scan.
#[derive(Clone, Copy, Debug, Default)]
pub struct VerifyOptions<'a> {
    pub report_id: Option<&'a str>,
    pub finding_ids: &'a [String],
}

/// Select the stored operand. The associated wire plan can check selection drift and supply redacted presentation.
#[derive(Clone, Debug, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PlanComparisonSource {
    pub target: PlanComparisonTarget,
    pub report_id: String,
    pub query_id: String,
    pub plan_id: Option<String>,
}

/// Only callers working directly on local files can select an unclaimed archive.
/// A window always supplies the identity displayed when the plan was opened.
#[derive(Clone, Debug, Eq, PartialEq, serde::Deserialize)]
#[serde(untagged)]
pub enum PlanComparisonTarget {
    Displayed {
        name: String,
        preference_scope: String,
    },
    #[serde(skip)]
    Archive(String),
}

impl PlanComparisonTarget {
    pub(crate) fn name(&self) -> &str {
        match self {
            Self::Displayed { name, .. } | Self::Archive(name) => name,
        }
    }
}

/// A stored comparison operand paired with the saved connection resolved for its displayed target, if any.
pub struct SelectedComparisonSource<'a> {
    pub source: &'a PlanComparisonSource,
    pub connection: Option<crate::SelectedConnection<'a>>,
}

impl<'a> SelectedComparisonSource<'a> {
    pub fn select(connections: &'a crate::Connections<'_>, source: &'a PlanComparisonSource) -> Result<Self> {
        let connection = match &source.target {
            PlanComparisonTarget::Displayed { name, preference_scope } => {
                Some(connections.displayed_target(name, preference_scope)?)
            }
            PlanComparisonTarget::Archive(_) => None,
        };
        Ok(Self { source, connection })
    }

    pub fn select_pair(
        connections: &'a crate::Connections<'_>,
        sources: [Option<&'a PlanComparisonSource>; 2],
    ) -> Result<[Option<Self>; 2]> {
        let first = sources[0].map(|source| Self::select(connections, source)).transpose()?;
        let same_target = sources[0].zip(sources[1]).is_some_and(|(a, b)| a.target == b.target);
        let second = match (same_target, sources[1]) {
            (_, None) => None,
            (true, Some(source)) => {
                let connection = first
                    .as_ref()
                    .and_then(|first| first.connection.as_ref())
                    .map(crate::SelectedConnection::duplicate);
                Some(Self { source, connection })
            }
            (false, Some(source)) => Some(Self::select(connections, source)?),
        };
        Ok([first, second])
    }
}

/// A query-plan selection bound to the saved route used to acquire it.
pub struct SelectedPlanComparison {
    route: SavedRoute,
    operand: SelectedOperand,
}

enum SelectedOperand {
    Provider(Box<Plan>),
    Report { source: PlanComparisonSource, snapshot: Box<culprit_core::SnapshotDraft> },
}

impl SelectedPlanComparison {
    pub fn plan(&self) -> &Plan {
        match &self.operand {
            SelectedOperand::Provider(plan) => plan,
            SelectedOperand::Report { source, snapshot } => {
                required_comparison_plan(snapshot, source).expect("the selected plan is held immutably")
            }
        }
    }
}

pub enum ComparisonOperand<'a> {
    Submitted(&'a Plan),
    Selected(&'a SelectedPlanComparison),
}

impl ComparisonOperand<'_> {
    fn plan(&self) -> &Plan {
        match self {
            Self::Submitted(plan) => plan,
            Self::Selected(selected) => selected.plan(),
        }
    }

    fn route(&self) -> Option<&SavedRoute> {
        match self {
            Self::Submitted(_) => None,
            Self::Selected(selected) => Some(&selected.route),
        }
    }
}

impl Workspace {
    /// Use the query-plan selector, retaining catalog provenance only for an operand acquired from the report.
    pub async fn query_plan_for_comparison(
        &self,
        connection: &str,
        query_id: &str,
        plan_id: Option<&str>,
    ) -> Result<SelectedPlanComparison> {
        let connections = self.connections();
        let selected = connections.select(connection)?;
        self.query_plan_for_comparison_for(&selected, query_id, plan_id).await
    }

    pub async fn query_plan_for_comparison_for(
        &self,
        connection: &crate::SelectedConnection<'_>,
        query_id: &str,
        plan_id: Option<&str>,
    ) -> Result<SelectedPlanComparison> {
        let execution = self.execution();
        let route = connection.route()?;
        execution.connections.require_current_route(&route)?;
        let captured = route.clone();
        let report = execution.reports.background(move |reports| reports.latest_comparison_report(&captured)).await?;
        let selected = execution.select_query_plan_on(&route, report.as_ref(), query_id, plan_id).await?;
        let operand = if selected.from_report {
            let report = report.ok_or(culprit_model::EngineRefusal::InvalidSource)?;
            let source = PlanComparisonSource {
                target: PlanComparisonTarget::Displayed {
                    name: route.name.clone(),
                    preference_scope: route.stored.preference_scope(),
                },
                report_id: report.snapshot.id.clone(),
                query_id: query_id.into(),
                plan_id: plan_id.map(str::to_owned),
            };
            let snapshot = Box::new(report.snapshot);
            required_comparison_plan(&snapshot, &source)?;
            SelectedOperand::Report { source, snapshot }
        } else {
            SelectedOperand::Provider(Box::new(selected.plan))
        };
        Ok(SelectedPlanComparison { route, operand })
    }

    fn with_comparison_catalogs<T>(
        &self,
        [before, after]: [&Plan; 2],
        sources: [Option<&SelectedComparisonSource<'_>>; 2],
        preserve_operands: bool,
        render: impl FnOnce([PlanView<'_>; 2], CompareCatalogs<'_>) -> Result<T>,
    ) -> Result<T> {
        let connections = self.connections();
        let route_of = |selected: Option<&SelectedComparisonSource<'_>>| -> Result<Option<SavedRoute>> {
            let Some(selected) = selected else { return Ok(None) };
            match (&selected.source.target, &selected.connection) {
                (PlanComparisonTarget::Displayed { name, preference_scope }, Some(connection))
                    if connection.name() == name && connection.stored().preference_scope() == *preference_scope =>
                {
                    connection.route().map(Some)
                }
                (PlanComparisonTarget::Archive(_), None) => Ok(None),
                _ => Err(culprit_protocol::SessionActionTarget::changed()),
            }
        };
        let a_route = route_of(sources[0])?;
        let same_target = sources[0].zip(sources[1]).is_some_and(|(a, b)| {
            a.source.target == b.source.target
                && a.connection.as_ref().map(|c| &c.stored().id) == b.connection.as_ref().map(|c| &c.stored().id)
        });
        let b_route = if same_target { a_route.clone() } else { route_of(sources[1])? };
        let sources = sources.map(|selected| selected.map(|selected| selected.source));
        let load = |source: &PlanComparisonSource, route: Option<&SavedRoute>| {
            self.reports().comparison_snapshot(source.target.name(), &source.report_id, route, Some(source))
        };
        let mut first = sources[0].map(|source| load(source, a_route.as_ref())).transpose()?;
        let same_report = same_target && sources[0].zip(sources[1]).is_some_and(|(a, b)| a.report_id == b.report_id);
        let mut second =
            if same_report { None } else { sources[1].map(|source| load(source, b_route.as_ref())).transpose()? };
        let next = if same_report { first.as_ref() } else { second.as_ref() };
        for (source, snapshot) in [sources[0].zip(first.as_ref()), sources[1].zip(next)].into_iter().flatten() {
            required_comparison_plan(snapshot, source)?;
        }
        let [before, after] = plan_io::open_pair(before, after, self.roster())?;
        // Complete all ownership checks before wording recorded messages on either side.
        self.bind_comparison_catalog(before, sources[0].zip(first.as_ref()))?;
        self.bind_comparison_catalog(after, sources[1].zip(next))?;
        let recheck = || {
            for route in [a_route.as_ref(), b_route.as_ref()].into_iter().flatten() {
                connections.require_current_route(route)?;
            }
            Ok::<_, Error>(())
        };
        if preserve_operands {
            let result = render([before, after], CompareCatalogs::default())?;
            recheck()?;
            return Ok(result);
        }
        for snapshot in [&mut first, &mut second].into_iter().filter_map(Option::as_mut) {
            snapshot.render_recorded_messages();
        }
        let next = if same_report { first.as_ref() } else { second.as_ref() };
        let (selected_before, left) = self.bind_comparison_catalog(before, sources[0].zip(first.as_ref()))?;
        let (selected_after, right) = self.bind_comparison_catalog(after, sources[1].zip(next))?;
        let result = render([selected_before, selected_after], CompareCatalogs::new(left, right))?;
        recheck()?;
        Ok(result)
    }

    fn bind_comparison_catalog<'a>(
        &'a self,
        supplied: PlanView<'a>,
        source: Option<(&PlanComparisonSource, &'a culprit_core::SnapshotDraft)>,
    ) -> Result<(PlanView<'a>, Option<CompareCatalog<'a>>)> {
        let Some((source, snapshot)) = source else { return Ok((supplied, None)) };
        let invalid = || Error::from(culprit_model::EngineRefusal::InvalidSource);
        let stored = required_comparison_plan(snapshot, source)?;
        let (stored, catalog) = self.admit_comparison_catalog(stored, snapshot)?;
        // Check consistency of the request. The stored selection, rather than equal plan contents,
        // is the authority for the catalog and the operand that can use it.
        if !same_comparison_body(supplied.wire(), stored.wire()) {
            return Err(invalid());
        }
        Ok((stored, Some(catalog)))
    }

    fn admit_comparison_catalog<'a>(
        &'a self,
        plan: &'a Plan,
        snapshot: &'a culprit_core::SnapshotDraft,
    ) -> Result<(PlanView<'a>, CompareCatalog<'a>)> {
        let snapshot = crate::resolve_snapshot(snapshot, self.roster())?;
        let stored = PlanView::resolve(plan, self.roster())?;
        let catalog = culprit_core::analysis::plan_catalog::compare_catalog_in(stored, snapshot)?;
        Ok((stored, catalog))
    }

    /// Bind a plan to its own engine in this workspace's roster.
    pub fn plan_view<'p>(&self, plan: &'p Plan) -> Result<PlanView<'p>> {
        PlanView::resolve(plan, self.roster()).map_err(|error| PlanReadError::from(error).into_error())
    }

    /// Compare plans admitted by this workspace's roster, with separately selected catalogs.
    pub fn diff_plans_in(
        &self,
        a: PlanView<'_>,
        name_a: &str,
        b: PlanView<'_>,
        name_b: &str,
        sources: [Option<&SelectedComparisonSource<'_>>; 2],
    ) -> Result<PlanDiff> {
        self.with_comparison_catalogs([a.wire(), b.wire()], sources, false, |[a, b], catalogs| {
            plan_io::compare((a.wire(), name_a), (b.wire(), name_b), catalogs, self.roster())
        })
    }

    /// Export a bound plan using the workspace's share timestamp.
    pub fn export_plan_in(
        &self,
        plan: PlanView<'_>,
        title: &str,
        format: ExportFormat,
        options: &ExportOptions,
    ) -> Result<Disclosed<ExportFile>> {
        culprit_plans::export_plan_in(
            plan.wire(),
            title,
            format,
            options,
            &export::exported_at(),
            plan_io::scope(self.roster()),
        )
        .map(Disclosed::exported)
    }

    /// Export a comparison computed from these plans and their separately selected catalogs.
    pub fn export_diff_in(
        &self,
        before: (PlanView<'_>, &str),
        after: (PlanView<'_>, &str),
        sources: [Option<&SelectedComparisonSource<'_>>; 2],
        format: ExportFormat,
        options: &ExportOptions,
    ) -> Result<Disclosed<ExportFile>> {
        self.export_diff_from_plans((before.0.wire(), before.1), (after.0.wire(), after.1), sources, format, options)
    }

    pub fn export_diff_from_plans(
        &self,
        before: (&Plan, &str),
        after: (&Plan, &str),
        sources: [Option<&SelectedComparisonSource<'_>>; 2],
        format: ExportFormat,
        options: &ExportOptions,
    ) -> Result<Disclosed<ExportFile>> {
        self.with_comparison_catalogs([before.0, after.0], sources, options.redacts(), |[a, b], catalogs| {
            culprit_plans::export::export_diff_in(
                (a.wire(), before.1),
                (b.wire(), after.1),
                catalogs,
                format,
                options,
                &export::exported_at(),
                plan_io::scope(self.roster()),
            )
        })
        .map(Disclosed::exported)
    }

    fn bind_comparison_operands<'a>(
        &'a self,
        operands: &'a [ComparisonOperand<'a>; 2],
    ) -> Result<([PlanView<'a>; 2], CompareCatalogs<'a>)> {
        self.require_comparison_routes(operands)?;
        let [a, b] = plan_io::open_pair(operands[0].plan(), operands[1].plan(), self.roster())?;
        let bind = |operand: &ComparisonOperand<'a>, view: PlanView<'a>| {
            if let ComparisonOperand::Selected(selection) = operand
                && let SelectedOperand::Report { snapshot, .. } = &selection.operand
                && view.id() == snapshot.server.engine
            {
                return self.admit_comparison_catalog(view.wire(), snapshot).map(|(_, catalog)| Some(catalog));
            }
            Ok(None)
        };
        Ok(([a, b], CompareCatalogs::new(bind(&operands[0], a)?, bind(&operands[1], b)?)))
    }

    pub fn diff_comparison_operands(&self, operands: [ComparisonOperand<'_>; 2], names: [&str; 2]) -> Result<PlanDiff> {
        let ([a, b], catalogs) = self.bind_comparison_operands(&operands)?;
        let diff = plan_io::compare((a.wire(), names[0]), (b.wire(), names[1]), catalogs, self.roster())?;
        self.require_comparison_routes(&operands)?;
        Ok(diff)
    }

    pub fn export_comparison_operands(
        &self,
        operands: [ComparisonOperand<'_>; 2],
        names: [&str; 2],
        format: ExportFormat,
        options: &ExportOptions,
    ) -> Result<Disclosed<ExportFile>> {
        let ([a, b], catalogs) = self.bind_comparison_operands(&operands)?;
        let file = culprit_plans::export::export_diff_in(
            (a.wire(), names[0]),
            (b.wire(), names[1]),
            catalogs,
            format,
            options,
            &export::exported_at(),
            plan_io::scope(self.roster()),
        )?;
        self.require_comparison_routes(&operands)?;
        Ok(Disclosed::exported(file))
    }

    fn require_comparison_routes(&self, operands: &[ComparisonOperand<'_>; 2]) -> Result<()> {
        let connections = self.connections();
        for route in operands.iter().filter_map(ComparisonOperand::route) {
            connections.require_current_route(route)?;
        }
        Ok(())
    }

    /// Export the plan with the workload and native context of the selected saved scan.
    pub async fn export_query_plan(
        &self,
        name: &str,
        request: crate::QueryPlanRequest<'_>,
        format: ExportFormat,
        options: &ExportOptions,
    ) -> Result<Disclosed<ExportFile>> {
        let connections = self.connections();
        let connection = connections.select(name)?;
        self.export_query_plan_for(&connection, request, format, options).await
    }

    /// Export the query plan on the displayed connection's verified route.
    pub async fn export_query_plan_for(
        &self,
        connection: &crate::SelectedConnection<'_>,
        request: crate::QueryPlanRequest<'_>,
        format: ExportFormat,
        options: &ExportOptions,
    ) -> Result<Disclosed<ExportFile>> {
        let route = connection.route()?;
        self.export_query_plan_on(&route, request, format, options).await
    }

    async fn export_query_plan_on(
        &self,
        route: &SavedRoute,
        request: crate::QueryPlanRequest<'_>,
        format: ExportFormat,
        options: &ExportOptions,
    ) -> Result<Disclosed<ExportFile>> {
        let plan = self.execution().query_plan_on(route, request).await?;
        let exported = self.export_prepared_query_plan(plan, request, format, options)?;
        self.connections().require_current_route(route)?;
        Ok(exported)
    }

    fn export_prepared_query_plan(
        &self,
        plan: crate::PreparedPlan,
        request: crate::QueryPlanRequest<'_>,
        format: ExportFormat,
        options: &ExportOptions,
    ) -> Result<Disclosed<ExportFile>> {
        let title = match request.plan_id {
            Some(id) => t!("engine.share.plan_of_query_id", plan = id, query = request.query_id),
            None => t!("engine.share.plan_of_query", query = request.query_id),
        };
        self.export_plan_in(plan.view(), &title, format, options)
    }

    /// Re-scan and compare the selected saved report. An exact selection never falls back to the latest report.
    pub async fn verify(&self, name: &str, options: VerifyOptions<'_>) -> Result<Verification> {
        let connections = self.connections();
        let connection = Box::new(Self::select_verification(&connections, name, options.report_id)?);
        self.verify_for(&connection, options).await
    }

    pub async fn verify_for(
        &self,
        connection: &crate::SelectedConnection<'_>,
        options: VerifyOptions<'_>,
    ) -> Result<Verification> {
        let route = Box::new(connection.route()?);
        let (verified, _) = self.verify_for_owner(&route, options).await?;
        Ok(verified.verification)
    }

    /// Keep the identifiers issued by the selected scans, including findings that are now fixed.
    pub async fn verify_redacted(&self, name: &str, options: VerifyOptions<'_>) -> Result<Verification> {
        let connections = self.connections();
        let connection = Box::new(Self::select_verification(&connections, name, options.report_id)?);
        self.verify_redacted_for(&connection, options).await
    }

    pub async fn verify_redacted_for(
        &self,
        connection: &crate::SelectedConnection<'_>,
        options: VerifyOptions<'_>,
    ) -> Result<Verification> {
        let route = Box::new(connection.route()?);
        let (mut verified, route) = self.verify_for_owner(&route, options).await?;
        crate::presentation::disclosure::redact_verification(&mut verified.verification, Some(&verified.identities));
        self.connections().require_current_route(&route)?;
        Ok(verified.verification)
    }

    async fn verify_for_owner(
        &self,
        route: &SavedRoute,
        options: VerifyOptions<'_>,
    ) -> Result<(crate::agent::AgentVerification, SavedRoute)> {
        let (verified, successor) = Box::pin(self.verify_on(route, options, true)).await?;
        Ok((verified?, successor))
    }

    fn select_verification<'a>(
        connections: &'a crate::Connections<'a>,
        name: &'a str,
        report_id: Option<&str>,
    ) -> Result<crate::SelectedConnection<'a>> {
        connections.select(name).map_err(|error| {
            if error.code == culprit_model::error::ErrorCode::NotFound {
                report_id.map_or_else(|| verify_unscanned(name), |id| crate::reporting::no_saved_report_id(name, id))
            } else {
                error
            }
        })
    }

    pub(crate) async fn verify_on(
        &self,
        route: &crate::connection::SavedRoute,
        options: VerifyOptions<'_>,
        allows_original: bool,
    ) -> Result<(Result<crate::agent::AgentVerification>, crate::connection::SavedRoute)> {
        let VerifyOptions { report_id, finding_ids: ids } = options;
        let connections = self.connections();
        connections.require_current_route(route)?;
        let name = route.name.as_str();
        let selection = route.clone();
        let report_id = report_id.map(str::to_owned);
        let before = self
            .reports()
            .background(move |reports| {
                Ok(reports.report_on(&selection, report_id.as_deref(), None, None)?.map(Box::new))
            })
            .await?
            .ok_or_else(|| verify_unscanned(name))?;
        let owner = self.roster().require(&before.snapshot.server.engine)?;
        let mut options = before.snapshot.options.clone().unwrap_or_else(SnapshotOptions::default);
        if let Some(population) = before.snapshot.workload.as_ref().and_then(|workload| workload.population.clone()) {
            options.workload_population = Some(population);
        }
        let observation = self.begin_provider_read(culprit_protocol::provider_observation::ProviderReadKind::Scan)?;
        let (result, successor) = match Box::pin(self.scan_observation_and_route(
            route,
            &options,
            None,
            None,
            observation.operation()?,
        ))
        .await
        {
            Ok(outcome) => outcome,
            Err(error) => (Err(error), route.clone()),
        };
        let verification = match observation.finish_call(result).into_result() {
            Ok(after) => {
                let targets = ids.to_vec();
                self.blocking()
                    .run(move || {
                        let (identities, resolved_ids) =
                            crate::presentation::disclosure::VerificationIdentities::resolve(
                                owner,
                                &before,
                                &after.requested,
                                &targets,
                                allows_original,
                            );
                        Ok(crate::agent::AgentVerification {
                            verification: compare_reports(&before, &after.requested, &resolved_ids),
                            identities,
                        })
                    })
                    .await
            }
            Err(error) => Err(error),
        };
        let verification = connections.require_current_route(&successor).and(verification);
        Ok((verification, successor))
    }
}

fn verify_unscanned(name: &str) -> Error {
    Error::not_found(t!("engine.share.verify_unscanned", name = name))
        .with_hint(t!("engine.share.verify_unscanned_hint", name = name))
}

pub(crate) fn finding_index(report: crate::ReportSelection<'_>, name: &str, id: &str) -> Result<usize> {
    report.finding_index(id).ok_or_else(|| {
        Error::not_found(t!("engine.share.no_finding", id = id, name = name))
            .with_hint(t!("engine.share.no_finding_hint", name = name))
    })
}

pub(crate) fn finding_export(
    report: &culprit_core::Report,
    roster: &culprit_model::Roster,
    index: usize,
    format: ExportFormat,
    options: &ExportOptions,
) -> Result<Disclosed<ExportFile>> {
    let finding = &report.findings[index];
    let report = crate::resolve_report(report, roster)?;
    export::finding_file_in(&report, finding, format, options).map(Disclosed::exported)
}

/// `name` has no saved scan to export.
pub(crate) fn not_scanned(name: &str) -> Error {
    Error::not_found(t!("engine.share.not_scanned", name = name)).with_hint(t!("engine.scan_first", name = name))
}

fn comparison_row<'a>(
    snapshot: &'a culprit_core::SnapshotDraft,
    source: &PlanComparisonSource,
) -> Option<&'a culprit_core::model::QueryStat> {
    snapshot.workload.as_ref()?.query(&source.query_id)
}

fn required_comparison_row<'a>(
    snapshot: &'a culprit_core::SnapshotDraft,
    source: &PlanComparisonSource,
) -> Result<&'a culprit_core::model::QueryStat> {
    comparison_row(snapshot, source).ok_or_else(|| comparison_query_missing(source))
}

fn required_comparison_plan<'a>(
    snapshot: &'a culprit_core::SnapshotDraft,
    source: &PlanComparisonSource,
) -> Result<&'a Plan> {
    let row = required_comparison_row(snapshot, source)?;
    selected_comparison_plan(row, source.plan_id.as_deref()).ok_or_else(|| comparison_plan_missing(source))
}

pub(crate) fn comparison_query_missing(source: &PlanComparisonSource) -> Error {
    Error::not_found(t!("engine.execution.no_query", query = &source.query_id, name = source.target.name()))
}

pub(crate) fn comparison_plan_missing(source: &PlanComparisonSource) -> Error {
    match &source.plan_id {
        Some(id) => Error::not_found(t!("engine.execution.no_stored_plan", plan = id, query = &source.query_id)),
        None => culprit_model::EngineRefusal::InvalidSource.into(),
    }
}

fn selected_comparison_plan<'a>(row: &'a culprit_core::model::QueryStat, plan_id: Option<&str>) -> Option<&'a Plan> {
    let retained = row
        .plan_history
        .as_ref()
        .and_then(|history| history.captured_plan_id.as_deref().zip(history.captured_plan.as_ref()));
    select_comparison_plan(plan_id, row.plan.as_ref(), row.plan_id.as_deref(), retained)
}

/// Select the same body during wire preflight and after typed decoding.
pub(crate) fn select_comparison_plan<'a, T: ?Sized>(
    requested: Option<&str>,
    current: Option<&'a T>,
    current_id: Option<&str>,
    retained: Option<(&str, &'a T)>,
) -> Option<&'a T> {
    let Some(id) = requested else { return current };
    retained
        .filter(|(candidate, _)| *candidate == id)
        .map(|(_, plan)| plan)
        .or_else(|| current_id.filter(|candidate| *candidate == id).and(current))
}

// The desktop strips raw text. Check that the selected report still has the expected portable body;
// this consistency check does not confer any catalog authority on the submitted plan.
fn same_comparison_body(a: &Plan, b: &Plan) -> bool {
    fn original(plan: &Plan) -> Option<serde_json::Value> {
        let mut plan = plan.clone();
        plan.edit_portable(|plan| {
            plan.raw = None;
            plan.view = None;
            plan.insights = None;
            Ok(())
        })
        .ok()?;
        plan.clear_recorded_text();
        serde_json::to_value(plan).ok()
    }
    original(a).zip(original(b)).is_some_and(|(a, b)| a == b)
}

impl crate::LocalSavedReport<'_> {
    pub fn export_finding(
        &self,
        target: crate::ReportTarget<'_>,
        id: &str,
        format: ExportFormat,
        options: &ExportOptions,
    ) -> Result<Disclosed<ExportFile>> {
        self.read_current(|reports, source| reports.export_finding_from(source, target, id, format, options))
    }
}

impl crate::Reports<'_> {
    /// Select a stable finding ID within the requested scan before admitting any unused evidence.
    pub fn export_finding(
        &self,
        name: &str,
        target: crate::ReportTarget<'_>,
        id: &str,
        format: ExportFormat,
        options: &ExportOptions,
    ) -> Result<Disclosed<ExportFile>> {
        self.export_finding_from(ReportSource::Archive(name), target, id, format, options)
    }

    fn export_finding_from(
        &self,
        source: ReportSource<'_>,
        target: crate::ReportTarget<'_>,
        id: &str,
        format: ExportFormat,
        options: &ExportOptions,
    ) -> Result<Disclosed<ExportFile>> {
        let (report, index) = self
            .select_item(source, target, |selection| finding_index(selection, source.name(), id))?
            .ok_or_else(|| not_scanned(source.name()))?;
        finding_export(&report, self.roster, index, format, options)
    }

    /// Every finding of the latest scan.
    pub fn export_report(
        &self,
        name: &str,
        format: ExportFormat,
        options: &ExportOptions,
    ) -> Result<Disclosed<ExportFile>> {
        let report = self.latest(name, crate::ReportOptions::default())?.ok_or_else(|| not_scanned(name))?;
        let report = crate::resolve_report(&report, self.roster)?;
        Ok(Disclosed::exported(match format {
            ExportFormat::Html => ExportFile {
                name: "culprit-report.html".into(),
                contents: export::report_html_in(&report, options)?,
                format,
            },
            _ => ExportFile {
                name: "culprit-report.md".into(),
                contents: export::report_markdown_in(&report, options)?,
                format: ExportFormat::Markdown,
            },
        }))
    }
}

#[cfg(test)]
mod tests;
