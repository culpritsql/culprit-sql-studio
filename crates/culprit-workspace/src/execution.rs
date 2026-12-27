//! Database operations and their execution policy. Connections resolve providers and credentials; Reports supplies
//! the selected scan for context. This service keeps confirmation, production and read-only guards in one place.

use culprit_model::reports::dashboard::Dashboard;
use std::borrow::Cow;

use crate::{
    ConnectionInfo, catalog,
    connection::{Connections, SavedRoute, SelectedConnection},
    deadlocks,
    reporting::Reports,
};
use culprit_core::{LiveState, Report, ResolvedSnapshot};
use culprit_model::{
    PlanPolicy, SessionAction,
    deadlock::DeadlockReport,
    engine_access::EngineAccess,
    error::{Error, ErrorCode, Result},
    i18n::{Message, MessageValue},
    interactive::{ExplainMode, ResultSet},
    message, t,
    workload::{QueryMatch, select_query},
};
use culprit_portable_roster::BuiltinPlan as Plan;
use culprit_portable_roster::PlanView;
use culprit_protocol::{ActivityWaitOwner, SessionActionRequest};
use culprit_protocol::{SessionActionOutcome, SessionActionTarget};

mod live_evidence;
pub(crate) mod lock_lists;
pub(crate) use lock_lists::Look;

pub(crate) mod approval;
pub(crate) mod dashboard_binding;

#[cfg(test)]
thread_local! {
    pub(crate) static CENSUS_PRESENTATIONS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

pub struct Execution<'a> {
    pub(crate) connections: Connections<'a>,
    pub(crate) reports: Reports<'a>,
    pub(crate) saved: &'a crate::saved::SavedQueries,
    pub(crate) run_approvals: &'a approval::Approvals,
    pub(crate) dashboard_bindings: &'a dashboard_binding::DashboardBindings,
}

/// The displayed tiles and their source findings come from one replay. A live read may
/// overlap another scan, so publication must never reopen the latest report for its links.
pub struct PreparedDashboard {
    engine: culprit_model::Engine,
    dashboard: Dashboard,
    /// The report behind the tiles also holds a plan of another engine, which no grant for this one covers.
    holds_another_engine: bool,
}

impl PreparedDashboard {
    pub fn engine(&self) -> culprit_model::Engine {
        self.engine
    }

    /// What `policy` lets a reader see of the report behind the tiles.
    pub fn policy_for(
        &self,
        policy: culprit_model::disclosure::SqlDisclosure,
    ) -> culprit_model::disclosure::SqlDisclosure {
        if self.holds_another_engine {
            culprit_model::disclosure::SqlDisclosure::redacted(self.engine)
        } else {
            policy.for_owner(self.engine)
        }
    }

    pub fn present(mut self, policy: culprit_model::disclosure::SqlDisclosure) -> Result<Dashboard> {
        let policy = self.policy_for(policy);
        crate::presentation::dashboard::project(&mut self.dashboard, self.engine, policy)?;
        Ok(self.dashboard)
    }
}

/// One admitted live read. Use the same engine for session counts and disclosure even if
/// the saved connection is changed after acquisition.
pub struct PreparedLive {
    engine: culprit_model::Engine,
    live: LiveState,
}

impl std::fmt::Debug for PreparedLive {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.debug_struct("PreparedLive").finish_non_exhaustive()
    }
}

impl PreparedLive {
    pub fn engine(&self) -> culprit_model::Engine {
        self.engine
    }

    pub fn view(&self) -> &LiveState {
        &self.live
    }

    pub fn into_live(self) -> LiveState {
        self.live
    }

    pub fn active_session_count(&self) -> usize {
        self.live
            .sessions
            .iter()
            .filter(|s| s.activity_in(self.engine.spec()) == culprit_model::profile::SessionActivity::Running)
            .count()
    }
}

/// Select one query and optional native variant in the latest or exact saved report.
#[derive(Clone, Copy, Debug)]
pub struct QueryPlanRequest<'a> {
    pub query_id: &'a str,
    pub plan_id: Option<&'a str>,
    pub report_id: Option<&'a str>,
}

/// Bind the query once, before any provider can be opened. An absent query can still
/// have a native variant, but an ambiguous selector cannot authorize that fallback.
#[derive(Clone, Copy)]
struct SavedPlanQuery<'a> {
    snapshot: &'a culprit_core::SnapshotDraft,
    query: &'a culprit_core::QueryStat,
}

impl<'a> SavedPlanQuery<'a> {
    fn select(route: &SavedRoute, report: Option<&'a Report>, id: &str) -> Result<Option<Self>> {
        let snapshot = report.map(|report| &report.snapshot);
        let rows = snapshot.map(|snapshot| snapshot.queries()).unwrap_or_default();
        match select_query(rows, id, |query| &query.id) {
            QueryMatch::Unique(query) => Ok(snapshot.map(|snapshot| Self { snapshot, query })),
            QueryMatch::Missing => Ok(None),
            QueryMatch::Invalid => Err(missing_query(route, id)),
        }
    }
}

pub(crate) struct QueryPlanSelection {
    pub plan: Plan,
    pub policy: PlanPolicy,
    pub from_report: bool,
}

/// A checked plan and the presentation Workspace prepared for its acquisition.
/// The wire plan is immutable here, so annotations cannot be replaced after preparation.
pub struct PreparedPlan {
    plan: Plan,
    policy: PlanPolicy,
}

impl std::fmt::Debug for PreparedPlan {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.debug_struct("PreparedPlan").finish_non_exhaustive()
    }
}

impl PreparedPlan {
    /// Transfer the wire plan after the caller has finished using its bound presentation.
    pub fn into_plan(self) -> Plan {
        self.plan
    }

    pub fn view(&self) -> PlanView<'_> {
        PlanView::open(&self.plan, self.policy).expect("the prepared plan is held immutably")
    }

    pub fn insights(&self) -> &culprit_model::plan::PlanInsights {
        self.plan.insights.as_ref().expect("Workspace prepares the insights before publication")
    }

    pub fn stated_share(&self, insight: &culprit_model::plan::PlanInsight) -> Option<f64> {
        let index = self.insights().items.iter().position(|item| std::ptr::eq(item, insight))?;
        self.plan.view.as_ref()?.insights.get(index)?.share
    }
}

impl Execution<'_> {
    pub async fn preview_table(
        &self,
        connection: &SelectedConnection<'_>,
        options: &culprit_model::sql::TablePreviewOptions,
    ) -> Result<culprit_model::sql::TablePreview> {
        let route = connection.route()?;
        let (_, engine) = self.connections.connection_at_route_in(&route, self.reports.roster)?;
        let sql = culprit_model::sql::table_preview_sql_for_grammar(engine.grammar(), options)?;
        let result = self
            .read_on(
                &route.name,
                Some(&route),
                &sql,
                options.limit.clamp(1, culprit_model::limits::MAX_RESULT_ROWS),
                true,
            )
            .await
            .map_err(|error| {
                if error.code == ErrorCode::Timeout {
                    error.with_hint(format!(
                        "{} {}",
                        t!("engine.execution.preview_timeout"),
                        t!("engine.execution.preview_timeout_editor")
                    ))
                } else {
                    error
                }
            })?;
        Ok(culprit_model::sql::TablePreview { sql, result })
    }

    /// The dashboard for a connection's latest report (the one scanned with a window of `window_minutes`, when given).
    /// With `live`, sessions are read once too; if that fails, the "right now" tile says why and the rest still comes
    /// back.
    pub async fn dashboard(&self, name: &str, window_minutes: Option<u32>, live: bool) -> Result<Dashboard> {
        let route = self.connections.saved_route(name)?;
        Ok(self.dashboard_on(&route, window_minutes, live).await?.dashboard)
    }

    pub(crate) async fn dashboard_on(
        &self,
        route: &SavedRoute,
        window_minutes: Option<u32>,
        live: bool,
    ) -> Result<PreparedDashboard> {
        self.connections.require_current_route(route)?;
        let selection = route.clone();
        let target = crate::ReportTarget::Latest(crate::ReportOptions::window(window_minutes));
        let mut selected =
            self.reports.background(move |reports| saved_dashboard(&reports, &selection, target)).await?;
        // An engine without sessions (SQLite) has none to read; its tile says so already.
        self.connections.require_current_route(route)?;
        if live && selected.engine.spec().abilities().sessions {
            selected.dashboard = self.dashboard_live_on(route, selected.dashboard).await?.dashboard;
        }
        Ok(selected)
    }

    /// Bind the selected dashboard to the same route for later live refreshes.
    pub fn select_dashboard(&self, name: &str, target: crate::ReportTarget<'_>) -> Result<(Dashboard, Option<String>)> {
        let Some(route) = self.connections.optional_saved_route(name)? else {
            // The desktop also displays independent offline replays, which have no live route.
            let crate::ReportTarget::Latest(options) = target else {
                return Err(crate::store::connection_not_found(name));
            };
            let report = self.reports.latest(name, options)?.ok_or_else(|| crate::reporting::no_saved_report(name))?;
            let mut dashboard = crate::dashboard_report_in(&crate::resolve_report(&report, self.reports.roster)?);
            dashboard.connection = name.into();
            return Ok((dashboard, None));
        };
        self.select_dashboard_on(&route, target)
    }

    /// Bind the selected dashboard to the displayed connection's verified route.
    pub fn select_dashboard_for(
        &self,
        connection: &SelectedConnection<'_>,
        target: crate::ReportTarget<'_>,
    ) -> Result<(Dashboard, Option<String>)> {
        let route = connection.route()?;
        self.select_dashboard_on(&route, target)
    }

    pub(crate) fn select_dashboard_on(
        &self,
        route: &SavedRoute,
        target: crate::ReportTarget<'_>,
    ) -> Result<(Dashboard, Option<String>)> {
        let dashboard =
            self.connections.while_current(route, || saved_dashboard(&self.reports, route, target))?.dashboard;
        let binding = self.dashboard_bindings.issue(route, &dashboard)?;
        Ok((dashboard, Some(binding)))
    }

    /// The display selection authenticates both the route and the exact report used for live refresh.
    pub async fn dashboard_live(
        &self,
        name: &str,
        report_id: &str,
        binding: &str,
    ) -> Result<culprit_core::DashboardLive> {
        let route = self.connections.saved_route(name)?;
        self.dashboard_live_bound_on(&route, report_id, binding).await
    }

    /// Refresh live dashboard sessions on the displayed connection's verified route.
    pub async fn dashboard_live_for(
        &self,
        connection: &SelectedConnection<'_>,
        report_id: &str,
        binding: &str,
    ) -> Result<culprit_core::DashboardLive> {
        let route = connection.route()?;
        self.dashboard_live_bound_on(&route, report_id, binding).await
    }

    pub(crate) async fn dashboard_live_bound_on(
        &self,
        route: &SavedRoute,
        report_id: &str,
        binding: &str,
    ) -> Result<culprit_core::DashboardLive> {
        let board = self.dashboard_bindings.board(route, report_id, binding)?;
        self.dashboard_live_on(route, board).await
    }

    async fn dashboard_live_on(&self, route: &SavedRoute, dashboard: Dashboard) -> Result<culprit_core::DashboardLive> {
        self.connections.require_current_route(route)?;
        if dashboard.connection != route.name || dashboard.engine != route.stored.engine {
            return Err(Error::invalid(t!("engine.execution.live_elsewhere")));
        }
        let engine = self.reports.roster.require(&route.stored.engine)?;
        if !engine.spec().abilities().sessions {
            return Ok(culprit_core::DashboardLive { dashboard, live: None, error: None });
        }
        let live = self.live_on(route, Look::Refresh).await;
        self.connections.require_current_route(route)?;
        let reply =
            culprit_core::analysis::dashboard::refresh(engine.spec(), dashboard, live.map(PreparedLive::into_live));
        validate_dashboard_live(self.reports.roster, &reply)?;
        Ok(reply)
    }

    /// Explain without running the statement, or measure it with Analyze. Production measurements only run proven reads.
    pub async fn explain(&self, connection: &SelectedConnection<'_>, sql: &str, mode: ExplainMode) -> Result<Plan> {
        let route = connection.route()?;
        self.explain_on(&route, sql, mode).await
    }

    pub(crate) async fn explain_on(&self, route: &SavedRoute, sql: &str, mode: ExplainMode) -> Result<Plan> {
        let (info, engine) = self.connections.connection_at_route_in(route, self.reports.roster)?;
        // One statement only: Analyze runs it inside a transaction that's rolled back, and a second statement
        // (`… COMMIT …` on SQL Server, which needs no semicolons) could end that transaction early.
        culprit_model::sql::single_statement_for_grammar(sql, engine.grammar())?;
        guard_execution_in(&info, sql, mode == ExplainMode::Analyze, engine)?;
        let observed = self.connections.observed_provider_at_route_in(route, self.reports.roster).await?;
        let provider = observed.provider();
        let result = crate::operation::statement(
            if mode == ExplainMode::Analyze {
                culprit_model::limits::QUERY_TIMEOUT
            } else {
                culprit_model::limits::OBSERVE_TIMEOUT
            },
            async {
                // A measured run executes the text inside a rolled-back transaction: the server must see one statement (and on
                // production, one read), or a second statement could end the transaction.
                if mode == ExplainMode::Analyze
                    && let Some(types) = self.connections.forget_rejected(route, provider.statement_types(sql).await)?
                {
                    let seen = reads_as(&types);
                    if types.len() != 1 {
                        return Err(Error::invalid(t!("engine.execution.one_statement")).with_hint(seen));
                    }
                    if info.environment.is_production() && !types[0].reads_only {
                        let message = t!("engine.execution.analyze_production", name = &info.name);
                        return Err(Error::new(ErrorCode::PermissionDenied, message)
                            .with_hint(format!("{seen} {}", t!("engine.execution.analyze_production_hint"))));
                    }
                }
                self.connections.require_current_route(route)?;
                let plan = self.connections.forget_rejected(route, provider.explain(sql, mode).await)?;
                let (mut plan, policy) = self.bind_plan(route, plan)?;
                present_explained_plan(&mut plan, policy)?;
                Ok(plan)
            },
        )
        .await;
        observed.finish(result).await
    }

    /// Estimated plan of `sql` with one or more virtual indexes (`CREATE INDEX ...`) in planner memory (`hypopg`).
    pub(crate) async fn explain_hypothetical_on(
        &self,
        route: &SavedRoute,
        sql: &str,
        indexes: &[String],
    ) -> Result<Plan> {
        let (_, engine) = self.connections.connection_at_route_in(route, self.reports.roster)?;
        culprit_model::sql::single_statement_for_grammar(sql, engine.grammar())?;
        for idx in indexes {
            culprit_model::sql::single_statement_for_grammar(idx, engine.grammar())?;
            if !culprit_model::sql::creates_index_for_grammar(idx, engine.grammar()) {
                return Err(Error::invalid(t!("engine.execution.not_an_index")));
            }
        }
        let observed = self.connections.observed_provider_at_route_in(route, self.reports.roster).await?;
        let provider = observed.provider();
        let result = crate::operation::within(culprit_model::limits::OBSERVE_TIMEOUT, async {
            let plan = self.connections.forget_rejected(route, provider.explain_hypothetical(sql, indexes).await)?;
            let (mut plan, policy) = self.bind_plan(route, plan)?;
            present_explained_plan(&mut plan, policy)?;
            Ok(plan)
        })
        .await;
        observed.finish(result).await
    }

    /// The actual plan of a query's last run as the engine kept it (SQL Server 2019+ with LAST_QUERY_PLAN_STATS).
    /// Never runs the query; other engines say why they can't and how to measure it instead.
    pub async fn last_actual_plan(&self, name: &str, request: QueryPlanRequest<'_>) -> Result<PreparedPlan> {
        let route = self.connections.saved_route(name)?;
        self.last_actual_plan_on(&route, request).await
    }

    /// The retained actual plan on the displayed connection's verified route.
    pub async fn last_actual_plan_for(
        &self,
        connection: &SelectedConnection<'_>,
        request: QueryPlanRequest<'_>,
    ) -> Result<PreparedPlan> {
        let route = connection.route()?;
        self.last_actual_plan_on(&route, request).await
    }

    pub(crate) async fn last_actual_plan_on(
        &self,
        route: &SavedRoute,
        request: QueryPlanRequest<'_>,
    ) -> Result<PreparedPlan> {
        let QueryPlanRequest { query_id, plan_id, report_id } = request;
        self.connections.require_current_route(route)?;
        let engine = self.reports.roster.require(&route.stored.engine)?;
        if !engine.spec().abilities().has(culprit_model::Ability::LastActualPlan) {
            return Err(EngineAccess::admitted(engine).refused(culprit_model::Ability::LastActualPlan));
        }
        let report_owned = report_id.is_some();
        let report = self.query_report_on(route, report_id).await?;
        if report.as_ref().is_some_and(|report| {
            let snapshot = &report.snapshot;
            snapshot.options.as_ref().is_some_and(|options| options.workload_population.is_some())
                || snapshot.workload.as_ref().is_some_and(|workload| {
                    workload.population.is_some()
                        || workload.population_catalog.as_ref().is_some_and(|catalog| catalog.partitioned)
                })
                || snapshot.runtime_populations.as_ref().is_some_and(|catalog| catalog.partitioned)
        }) {
            // The current native API returns connected-cache XML without execution-group provenance. Native
            // query/plan IDs cannot attach that execution or its table/workload context to another population.
            return Err(Error::new(ErrorCode::Unsupported, t!("engine.execution.actual_population_unverified"))
                .with_hint(t!("engine.execution.actual_population_unverified_hint"))
                .with_detail(culprit_model::error::ErrorDetail::ActualPlanExecutionPopulationUnverified));
        }
        let saved = SavedPlanQuery::select(route, report.as_ref(), query_id)?;
        if report_owned && saved.is_none() {
            return Err(missing_query(route, query_id));
        }
        let request = Self::retained_request(saved, query_id, plan_id)?;
        request.validate()?;
        let observed = self.connections.observed_provider_at_route_in(route, self.reports.roster).await?;
        let provider = observed.provider();
        let result = crate::operation::within(culprit_model::limits::OBSERVE_TIMEOUT, async {
            let retained = self.connections.forget_rejected(route, provider.last_actual_plan(&request).await)?;
            if !retained.matches_request(&request) {
                return Err(culprit_model::error_detail::CollectionStop::SourceChanged.error());
            }
            let (mut plan, policy) = self.bind_plan(route, retained.plan)?;
            // Exact current statement identity is not a proof of the earlier execution's population or schema.
            culprit_core::analysis::present_retained_plan_in(
                &mut plan,
                message!("engine.execution.retained.actual_independent").into(),
                policy,
            )?;
            Ok(PreparedPlan { plan, policy })
        })
        .await;
        observed.finish(result).await
    }

    fn retained_request(
        saved: Option<SavedPlanQuery<'_>>,
        query_id: &str,
        plan_id: Option<&str>,
    ) -> Result<culprit_protocol::RetainedActualPlanRequest> {
        let mut request = culprit_protocol::RetainedActualPlanRequest {
            query_id: query_id.into(),
            plan_id: plan_id.map(str::to_owned),
            expected_target: None,
            expected_query: None,
            expected_plan: None,
        };
        let Some(SavedPlanQuery { snapshot, query }) = saved else {
            return Ok(request);
        };
        let unverified = || {
            Error::new(ErrorCode::Unsupported, t!("engine.execution.actual_identity_unverified"))
                .with_hint(t!("engine.execution.actual_identity_unverified_hint"))
                .with_detail(culprit_model::error::ErrorDetail::ActualPlanIdentityUnverified)
        };
        let native = query.native_identity.as_ref().ok_or_else(unverified)?;
        let target = snapshot.identity.clone().ok_or_else(unverified)?;
        request.query_id.clone_from(&native.query_id);
        request.expected_query = Some(native.clone());
        request.expected_target = Some(target.into());
        if let Some(plan_id) = plan_id {
            let native_plan = query
                .plans
                .iter()
                .find(|plan| plan.id == plan_id)
                .and_then(|plan| plan.native_identity.as_ref())
                .or_else(|| query.native_plan_identity.as_ref().filter(|_| query.plan_id.as_deref() == Some(plan_id)))
                .ok_or_else(unverified)?;
            request.plan_id = Some(native_plan.plan_id.clone());
            request.expected_plan = Some(native_plan.clone());
        }
        Ok(request)
    }

    /// How far along a session's running statement is: per-operator progress on SQL Server, the estimated plan with
    /// elapsed time and command/stage progress on Postgres and MySQL, with native read limits and scope qualifications.
    pub async fn query_progress(
        &self,
        connection: &SelectedConnection<'_>,
        session: &str,
        with_plan: bool,
    ) -> Result<culprit_core::QueryProgress> {
        self.query_progress_on(connection.route()?, session, with_plan).await
    }

    pub(crate) async fn query_progress_on(
        &self,
        route: SavedRoute,
        session: &str,
        with_plan: bool,
    ) -> Result<culprit_core::QueryProgress> {
        let (_, engine) = self.connections.connection_at_route_in(&route, self.reports.roster)?;
        engine.spec().validate_session_id(session)?;
        let observed = self.connections.observed_provider_at_route_in(&route, self.reports.roster).await?;
        let provider = observed.provider();
        let result = crate::operation::within(culprit_model::limits::OBSERVE_TIMEOUT, async {
            let progress =
                self.connections.forget_rejected(&route, provider.query_progress(session, with_plan).await)?;
            self.connections.require_current_route(&route)?;
            crate::progress_presentation::present_in(progress, session, engine, self.reports.roster)
        })
        .await;
        let progress = observed.finish(result).await?;
        #[cfg(all(test, feature = "collector"))]
        let progress = crate::provider_reads::tests::progress_before_publication(progress);
        crate::admit_progress_reply(self.reports.roster, route.stored.engine.clone(), &progress)?;
        Ok(progress)
    }

    /// A plan for a query from the latest report: the stored plan when the engine keeps them (Query Store), otherwise an
    /// estimated plan of the query text. Never executes the statement.
    pub async fn query_plan(&self, name: &str, request: QueryPlanRequest<'_>) -> Result<PreparedPlan> {
        let route = self.connections.saved_route(name)?;
        self.query_plan_on(&route, request).await
    }

    /// A query plan on the displayed connection's verified route.
    pub async fn query_plan_for(
        &self,
        connection: &SelectedConnection<'_>,
        request: QueryPlanRequest<'_>,
    ) -> Result<PreparedPlan> {
        let route = connection.route()?;
        self.query_plan_on(&route, request).await
    }

    pub(crate) async fn query_plan_on(
        &self,
        route: &SavedRoute,
        request: QueryPlanRequest<'_>,
    ) -> Result<PreparedPlan> {
        let report = self.query_report_on(route, request.report_id).await?;
        let selection = self.select_query_plan_on(route, report.as_ref(), request.query_id, request.plan_id).await?;
        Ok(PreparedPlan { plan: selection.plan, policy: selection.policy })
    }

    async fn query_report_on(&self, route: &SavedRoute, report_id: Option<&str>) -> Result<Option<Report>> {
        self.connections.require_current_route(route)?;
        let selection = route.clone();
        let report_id = report_id.map(str::to_owned);
        self.reports.background(move |reports| reports.plan_report_on(&selection, report_id.as_deref())).await
    }

    pub(crate) async fn select_query_plan_on(
        &self,
        route: &SavedRoute,
        report: Option<&Report>,
        query_id: &str,
        plan_id: Option<&str>,
    ) -> Result<QueryPlanSelection> {
        self.connections.require_current_route(route)?;
        if let Some(report) = report {
            let engine = self.reports.roster.require(&route.stored.engine)?;
            EngineAccess::admitted(engine).require_owner(&report.snapshot.server.engine)?;
        }
        let saved = SavedPlanQuery::select(route, report, query_id)?;
        if plan_id.is_none() && report.is_none() {
            return Err(Error::not_found(t!("engine.execution.no_report", name = &route.name)));
        }
        let result = self.query_plan_from(route, query_id, plan_id, saved).await;
        self.connections.require_current_route(route)?;
        let mut selected = self.connections.forget_rejected(route, result)?;
        selected.plan = self.contextual_plan(selected.plan, selected.policy, saved, plan_id)?;
        self.connections.require_current_route(route)?;
        Ok(selected)
    }

    fn contextual_plan(
        &self,
        mut plan: Plan,
        policy: PlanPolicy,
        saved: Option<SavedPlanQuery<'_>>,
        plan_id: Option<&str>,
    ) -> Result<Plan> {
        #[cfg(all(test, feature = "collector"))]
        CONTEXTUAL_PLAN_ENTERED.set(true);
        if let Some(execution) = &plan.facts.recorded_execution {
            let note = message!(
                "engine.execution.retained.sample",
                start = MessageValue::Timestamp(execution.start.clone()),
                end = MessageValue::Timestamp(execution.end.clone())
            );
            culprit_core::analysis::present_retained_plan_in(&mut plan, note.into(), policy)?;
            return Ok(plan);
        }
        if let Some(SavedPlanQuery { snapshot, query: q }) = saved {
            if let Some(history) = q.plan_history.as_ref().filter(|h| {
                h.kind == culprit_model::workload::PlanHistoryKind::Cache
                    && plan_id.is_some()
                    && h.captured_plan_id.as_deref() == plan_id
            }) {
                culprit_core::analysis::present_retained_plan_in(&mut plan, (&history.note).into(), policy)?;
                return Ok(plan);
            }
            // Catalog context belongs to the selected query; its workload timings belong to an exact plan.
            let engine = self.reports.roster.require(&snapshot.server.engine)?;
            let admitted = ResolvedSnapshot::open(snapshot, self.reports.roster, engine)?;
            let view = PlanView::open(&plan, policy)?;
            if view.id() == engine.id() {
                plan = culprit_core::analysis::plan_catalog::mark_report_plan_in(view, admitted, q)?;
                if plan_id.is_none_or(|id| {
                    q.plan_history_matches_workload()
                        && (q.plan_id.as_deref() == Some(id) || q.plans.iter().any(|p| p.id == id))
                }) {
                    let mut measured = q.clone();
                    if let Some(id) = plan_id {
                        measured.plan_id = Some(id.into());
                    }
                    let insights = culprit_core::analysis::query_plan_insights_with_policies(
                        snapshot,
                        &measured,
                        plan_input(&plan, policy)?,
                        Some(EngineAccess::admitted(engine)),
                        admitted.policies(),
                    );
                    plan.edit_portable(|plan| {
                        plan.insights = Some(insights);
                        Ok(())
                    })?;
                    present_plan_in(&mut plan, policy, Some((&measured, engine.plan_policy().read_unit())))?;
                    return Ok(plan);
                }
            } else {
                plan = culprit_core::analysis::plan_catalog::mark_plan_in(view, admitted)?;
            }
        }
        let items = culprit_core::analysis::plan_presentation::insights_in(plan_input(&plan, policy)?)?.items;
        let note = if plan.facts().constants_redacted {
            Message::paragraph(vec![
                message!("engine.execution.retained.independent"),
                message!("engine.execution.retained.unmeasured"),
                message!("engine.execution.retained.structural"),
            ])
        } else {
            Message::paragraph(vec![
                message!("engine.execution.retained.no_match"),
                message!("engine.execution.retained.structural"),
            ])
        };
        let fallback = culprit_plans::insights::structural_fallback_insights(items, note);
        plan.edit_portable(|plan| {
            plan.insights = Some(fallback);
            Ok(())
        })?;
        present_plan_in(&mut plan, policy, None)?;
        Ok(plan)
    }

    fn bind_plan(&self, route: &SavedRoute, plan: Plan) -> Result<(Plan, PlanPolicy)> {
        self.connections.require_current_route(route)?;
        if plan.depth() > usize::from(culprit_model::engine_owners::MAX_OWNER_DEPTH - 1) {
            return Err(culprit_model::plan::too_deep());
        }
        culprit_model::OwnerVisitor::walk(&plan, &mut |owner| *owner == route.stored.engine)
            .map_err(|_| Error::invalid(t!("collection.invalid_source")))?;
        let engine = self.reports.roster.require(&route.stored.engine)?;
        Ok((plan, engine.plan_policy()))
    }

    async fn query_plan_from(
        &self,
        route: &SavedRoute,
        query_id: &str,
        plan_id: Option<&str>,
        saved: Option<SavedPlanQuery<'_>>,
    ) -> Result<QueryPlanSelection> {
        let bind = |plan, from_report| {
            self.bind_plan(route, plan).map(|(plan, policy)| QueryPlanSelection { plan, policy, from_report })
        };
        if let Some(id) = plan_id
            && let Some(history) = saved.and_then(|saved| saved.query.plan_history.as_ref())
            && history.captured_plan_id.as_deref() == Some(id)
            && let Some(plan) = &history.captured_plan
        {
            return bind(plan.clone(), true);
        }
        let observed = self.connections.observed_provider_at_route_in(route, self.reports.roster).await?;
        let provider = observed.provider();
        let result = crate::operation::within(culprit_model::limits::OBSERVE_TIMEOUT, async {
            if let Some(plan_id) = plan_id {
                let plan = provider.stored_plan(query_id, plan_id).await?.ok_or_else(|| {
                    Error::not_found(t!(
                        "engine.execution.no_stored_plan",
                        plan = route.selector_for_error(plan_id),
                        query = route.selector_for_error(query_id)
                    ))
                })?;
                return bind(plan, false);
            }
            let SavedPlanQuery { snapshot, query } = saved.ok_or_else(|| missing_query(route, query_id))?;
            if let Some(plan_id) = query.plan_id.as_ref().or_else(|| query.plans.first().map(|p| &p.id))
                && query.plan_history_matches_workload()
                && let Some(plan) = provider.stored_plan(query_id, plan_id).await?
            {
                return bind(plan, false);
            }
            self.connections.require_current_route(route)?;
            if let Some(target) = snapshot.identity.as_ref()
                && let Some(plan) = provider.sampled_execution_plan(target, query).await?
            {
                return bind(plan, false);
            }
            let query_log = snapshot
                .workload
                .as_ref()
                .is_some_and(|workload| workload.kind == Some(culprit_model::WorkloadKind::QueryLog));
            let statement = if query_log {
                culprit_protocol::RecordedStatement::unscoped(&query.text)
            } else {
                culprit_protocol::RecordedStatement::new(&query.text, &query.id, query.native_identity.as_ref())
            };
            self.connections.require_current_route(route)?;
            match (provider.explain_recorded(statement).await, &query.plan) {
                (Ok(plan), _) => bind(plan, false),
                // Normalized text (`WHERE id = ?`) can't be planned again; the scan planned a real sample of it.
                (Err(e), Some(captured)) if e.code != ErrorCode::AuthFailed && !culprit_read::shutdown_unknown(&e) => {
                    bind(captured.clone(), true)
                }
                (Err(e), _) => {
                    let hint =
                        e.hint_source().unwrap_or_else(|| culprit_model::message!("engine.execution.needs_values"));
                    Err(e.with_hint(hint))
                }
            }
        })
        .await;
        observed.finish(result).await
    }

    /// What the server waits on right now: a sample `seconds` long (`1..=60`). Reads statistics views only.
    pub async fn wait_sample(
        &self,
        connection: &SelectedConnection<'_>,
        seconds: u32,
    ) -> Result<culprit_core::WaitSample> {
        let duration = crate::window::WaitSampleDuration::local(seconds)?;
        self.wait_sample_on(&connection.route()?, duration).await
    }

    pub(crate) async fn wait_sample_on(
        &self,
        route: &SavedRoute,
        duration: crate::window::WaitSampleDuration,
    ) -> Result<culprit_core::WaitSample> {
        let seconds = duration.seconds();
        self.connections.require_current_route(route)?;
        let owner = EngineAccess::admitted(self.reports.roster.require(&route.stored.engine)?);
        let observed = self.connections.observed_provider_at_route_in(route, self.reports.roster).await?;
        let provider = observed.provider();
        let result = crate::operation::within(std::time::Duration::from_secs(u64::from(seconds) + 15), async {
            let mut sample = self.connections.forget_rejected(route, provider.wait_sample(seconds).await)?;
            owner.require_owner(&sample.engine)?;
            for signal in &mut sample.signals {
                signal.render_messages();
            }
            Ok(sample)
        })
        .await;
        observed.finish(result).await
    }

    /// Sessions, blocking and waits, plus what Live may do to other sessions here (nothing on production).
    ///
    /// A list of locks that cost the server much is shown again for a while. `live_now` always reads a new one.
    pub async fn live(&self, connection: &SelectedConnection<'_>) -> Result<PreparedLive> {
        self.live_on(&connection.route()?, Look::Refresh).await
    }

    /// The same for a person who asks for it.
    pub async fn live_now(&self, connection: &SelectedConnection<'_>) -> Result<PreparedLive> {
        self.live_on(&connection.route()?, Look::Asked).await
    }

    pub(crate) async fn live_on(&self, route: &SavedRoute, look: Look) -> Result<PreparedLive> {
        let engine = self.reports.roster.require(&route.stored.engine)?;
        let owner = EngineAccess::admitted(engine);
        let observed = self.connections.observed_provider_at_route_in(route, self.reports.roster).await?;
        let provider = observed.provider();
        let result = crate::operation::within(culprit_model::limits::OBSERVE_TIMEOUT, async {
            let (mut live, database) = self.connections.forget_rejected(route, provider.live_with_database().await)?;
            {
                let frame = live.activity_census.as_deref().map(|read| read.live_frame()).transpose()?;
                if let Some(read) = live.activity_census.as_deref() {
                    culprit_model::OwnerVisitor::walk(read, &mut |_| true).map_err(|error| match error {
                        culprit_model::OwnerWalkError::DepthLimit => culprit_model::EngineRefusal::DepthLimit,
                        _ => culprit_model::EngineRefusal::InvalidSource,
                    })?;
                    owner.require_owner(read.source.target.engine())?;
                    live_evidence::require_census_route(read, database.as_ref(), route, engine)?;
                }
                if let Some(census) = live.session_census.as_deref() {
                    owner.require_owner(census.context.target.engine())?;
                }
                for session in &live.sessions {
                    live_evidence::require_session_owner(session, owner)?;
                }
                if let Some(blocking) = &live.blocking {
                    live_evidence::require_blocking_owner(blocking, owner)?;
                }
                if let Some(read) = live.activity_census.as_deref() {
                    self.reports.roster.admit_value(read)?;
                }
                live.session_census = frame
                    .as_ref()
                    .map(|frame| {
                        #[cfg(test)]
                        CENSUS_PRESENTATIONS.with(|count| count.set(count.get() + 1));
                        culprit_core::analysis::session_census::explain_frame(frame).map(Box::new)
                    })
                    .transpose()?;
                crate::progress_presentation::qualify_live_in(&mut live.sessions, frame.as_ref(), engine);
            }
            // Lock details are read only when someone waits, so a quiet server costs one query per refresh.
            if live.blocking.is_none() && live.sessions.iter().any(|s| s.blocked_by.is_some()) {
                self.connections.require_current_route(route)?;
                let lists = self.connections.lock_lists;
                let now = tokio::time::Instant::now();
                let (locks, note) = match lists.last(look, &route.revision, engine.spec(), &live.sessions, now) {
                    Some(last) => (last.locks, Some(last.note)),
                    None => {
                        let listed = self.connections.forget_rejected(route, provider.lock_waits().await);
                        let read = (now, tokio::time::Instant::now());
                        (lists.keep(look, &route.revision, &live.taken_at, listed, read), None)
                    }
                };
                let locks = match locks {
                    Ok(locks) => locks,
                    Err(error) if culprit_read::shutdown_unknown(&error) => {
                        return Err(error);
                    }
                    Err(error) => {
                        live.notes = live_evidence::without_lock_details(live.notes, &error);
                        Vec::new()
                    }
                };
                for lock in &locks {
                    live_evidence::require_lock_owner(lock, owner)?;
                }
                let observed = live.activity_census.iter().flat_map(|read| &read.observations);
                let unresolved = observed
                    .flat_map(|row| {
                        let session = &row.key.session;
                        let unmatched = (!row.has_session_generation_authority_for_profile(engine.spec())).then(|| {
                            let id = engine.spec().live_session_id(&session.id, &session.generation);
                            ActivityWaitOwner::Session { id, generation: None }
                        });
                        let transactions = row.wait.iter().flat_map(|wait| &wait.owners);
                        let transactions =
                            transactions.filter(|owner| matches!(owner, ActivityWaitOwner::Transaction { .. }));
                        unmatched.into_iter().chain(transactions.cloned())
                    })
                    .collect::<Vec<_>>();
                live.blocking = culprit_core::blocking::analyze_in(engine.spec(), &live.sessions, &locks, &unresolved)
                    .map(|blocking| culprit_core::Blocking { note, ..blocking });
            }
            self.connections.require_current_route(route)?;
            if route.stored.environment.is_production() {
                live.session_actions = Vec::new();
                live.session_actions_note = Some(t!("engine.execution.production_sessions"));
                live.session_action_route = None;
                for session in &mut live.sessions {
                    session.action_target = None;
                }
                if let Some(blocking) = &mut live.blocking {
                    live_evidence::clear_blocking_targets(blocking);
                }
            } else {
                let supported = provider.session_actions();
                live.session_actions.retain(|action| {
                    supported.contains(action)
                        && live.sessions.iter().any(|session| {
                            session.action_target.as_ref().is_some_and(|target| target.is_valid_for(*action))
                        })
                });
                live.session_action_route = (!live.session_actions.is_empty()).then(|| route.action_route());
                if !live.sessions.is_empty()
                    && !supported.is_empty()
                    && live.session_actions.is_empty()
                    && live.session_actions_note.is_none()
                {
                    live.session_actions_note = Some(t!("model.session_action.unavailable"));
                }
            }
            Ok(live)
        })
        .await;
        observed.finish(result).await.map(|mut live| {
            live.finish_read(engine.spec());
            PreparedLive { engine, live }
        })
    }

    /// Recent deadlocks on the connection (newest first, explained), with fixes linked to the latest report's findings.
    pub async fn deadlocks(&self, connection: &SelectedConnection<'_>, since_hours: f64) -> Result<DeadlockReport> {
        self.deadlocks_on(&connection.route()?, since_hours).await
    }

    pub(crate) async fn deadlocks_on(&self, route: &SavedRoute, since_hours: f64) -> Result<DeadlockReport> {
        let since_hours = crate::window::validate_since_hours(since_hours)?;
        self.connections.require_current_route(route)?;
        let observed = self.connections.observed_provider_at_route_in(route, self.reports.roster).await?;
        let provider = observed.provider();
        let result = crate::operation::within(culprit_model::limits::OBSERVE_TIMEOUT, async {
            let engine = self.reports.roster.require(&route.stored.engine)?;
            let mut report = self.connections.forget_rejected(
                route,
                provider.deadlocks_in(since_hours, culprit_model::engine_access::EngineAccess::admitted(engine)).await,
            )?;
            self.connections.require_current_route(route)?;
            let selection = route.clone();
            let latest = self
                .reports
                .background(move |reports| reports.report_on(&selection, None, None, None))
                .await
                .ok()
                .flatten();
            deadlocks::link_findings(&mut report, latest.as_ref());
            Ok(report)
        })
        .await;
        observed.finish(result).await
    }

    /// Revalidate the original saved route and native target before signalling. Production always refuses.
    pub async fn interrupt_session(&self, request: &SessionActionRequest) -> Result<SessionActionOutcome> {
        let name = &request.route.connection;
        let route = self.connections.saved_route(name)?;
        if route.stored.environment.is_production() {
            return Err(Error::new(
                ErrorCode::PermissionDenied,
                t!("engine.execution.interrupt_production", name = name),
            )
            .with_hint(t!("engine.execution.interrupt_production_hint")));
        }
        request.validate_in(self.reports.roster)?;
        if route.revision != request.route.revision || route.stored.engine != request.target.context.target.engine() {
            return Err(SessionActionTarget::changed());
        }
        let owner = self.reports.roster.require(&route.stored.engine)?;
        let observed = self.connections.observed_provider_at_route_in(&route, self.reports.roster).await?;
        let provider = observed.provider();
        let action = request.action;
        let result = crate::operation::within(culprit_model::limits::OBSERVE_TIMEOUT, async {
            if !provider.session_actions().contains(&action) {
                return Err(Error::new(
                    ErrorCode::Unsupported,
                    match action {
                        SessionAction::Cancel => {
                            t!("engine.execution.no_cancel", engine = owner.label())
                        }
                        SessionAction::Terminate => {
                            t!("engine.execution.no_terminate", engine = owner.label())
                        }
                    },
                )
                .with_hint(match action {
                    SessionAction::Cancel => t!("engine.execution.no_cancel_hint"),
                    SessionAction::Terminate => t!("engine.execution.no_terminate_hint"),
                }));
            }
            self.connections.require_current_route(&route)?;
            self.connections.forget_rejected(&route, provider.interrupt_session(&request.target, action).await)
        })
        .await;
        observed.finish_effect(result).await
    }

    /// `confirmed` is the caller's explicit, per-action consent to execute on production.
    /// Run a statement. Reads (as Culprit's classifier proves them) run in a read-only transaction and never ask.
    /// Anything else commits; on production only when the person confirmed it, otherwise this returns
    /// `ConfirmationRequired` with what the statement does, for the question to ask.
    async fn run_with_immediate_consent<T>(
        &self,
        name: &str,
        sql: &str,
        limit: usize,
        confirmed: bool,
        publish: impl FnOnce(ResultSet) -> Result<T>,
    ) -> Result<T> {
        let route = self.connections.saved_route(name)?;
        self.run_and_publish(&route, sql, limit, confirmed, || route.changed_error(), publish).await
    }

    async fn run_and_publish<T>(
        &self,
        route: &SavedRoute,
        sql: &str,
        limit: usize,
        confirmed: bool,
        changed: impl FnOnce() -> Error,
        publish: impl FnOnce(ResultSet) -> Result<T>,
    ) -> Result<T> {
        let mut dispatched = false;
        let result = self.run_on(route, sql, limit, confirmed, &mut dispatched).await;
        let routes = self.connections.durable_routes();
        let _current =
            routes.lock_current(route).map_err(|_| if dispatched { approval::result_withheld() } else { changed() })?;
        publish(result?)
    }

    async fn run_on(
        &self,
        route: &SavedRoute,
        sql: &str,
        limit: usize,
        confirmed: bool,
        dispatched: &mut bool,
    ) -> Result<ResultSet> {
        let name = &route.name;
        let limit = limit.min(culprit_model::limits::MAX_RESULT_ROWS);
        let (info, engine) = self.connections.connection_at_route_in(route, self.reports.roster)?;
        let check = culprit_model::sql::check_for_grammar(sql, engine);
        // Text that isn't exactly one statement never runs, confirmed or not: on SQL Server, statements need no
        // semicolon between them, so `SELECT 1 COMMIT CREATE TABLE …` would otherwise run all three.
        if let Some(problem) = check.problem {
            let hint = if check.problem_kind.is_some_and(culprit_model::error_detail::StatementProblem::is_unclosed) {
                t!("engine.execution.unclosed_hint")
            } else {
                t!("engine.execution.one_at_a_time_hint")
            };
            let mut error = Error::invalid(problem).with_hint(hint);
            if let Some(kind) = check.problem_kind {
                error = error.with_detail(culprit_model::error::ErrorDetail::Statement(kind));
            }
            return Err(error);
        }
        if check.reads_only {
            return self.read_on_with_dispatch(name, Some(route), sql, limit, false, dispatched).await;
        }
        // An engine Culprit only reads (a SQLite file, opened read-only) never changes: say so before asking anyone to
        // confirm.
        if !engine.spec().abilities().writes {
            return self.execute_on(route, sql, limit, dispatched).await;
        }
        if info.environment.is_production() && !confirmed {
            // A read-shaped statement Culprit can't prove reads (a locking read, a function call) may write; a verb
            // that writes does.
            let verb = check.verb.as_str();
            let message = match (verb.is_empty(), check.is_read_shaped()) {
                (true, _) => t!("engine.execution.confirm.statement", name = &info.name),
                (false, true) => t!("engine.execution.confirm.may_change", verb = verb, name = &info.name),
                (false, false) => t!("engine.execution.confirm.changes", verb = verb, name = &info.name),
            };
            return Err(Error::new(ErrorCode::ConfirmationRequired, message)
                .with_hint(check.warning.unwrap_or_else(|| t!("engine.execution.confirm_hint"))));
        }
        self.execute_on(route, sql, limit, dispatched).await
    }

    async fn execute_on(
        &self,
        route: &SavedRoute,
        sql: &str,
        limit: usize,
        dispatched: &mut bool,
    ) -> Result<ResultSet> {
        let observed = self.connections.observed_provider_at_route_in(route, self.reports.roster).await?;
        let provider = observed.provider();
        let result = self.connections.forget_rejected(
            route,
            crate::operation::statement(culprit_model::limits::QUERY_TIMEOUT, async {
                *dispatched = true;
                provider.execute(sql, limit).await
            })
            .await,
        );
        observed.finish_effect(result).await
    }

    /// Run a statement that must only read (agents, previews, the editor's reads). Refused unless Culprit's classifier
    /// proves it reads; Postgres and MySQL run it in a read-only transaction, and SQL Server, which has none, inside a
    /// transaction that is always rolled back.
    pub async fn run_read(&self, name: &str, sql: &str, limit: usize) -> Result<ResultSet> {
        self.read(name, sql, limit, false).await
    }

    async fn read(&self, name: &str, sql: &str, limit: usize, preview: bool) -> Result<ResultSet> {
        self.read_on(name, None, sql, limit, preview).await
    }

    pub(crate) async fn read_on(
        &self,
        name: &str,
        route: Option<&SavedRoute>,
        sql: &str,
        limit: usize,
        preview: bool,
    ) -> Result<ResultSet> {
        self.read_on_with_dispatch(name, route, sql, limit, preview, &mut false).await
    }

    async fn read_on_with_dispatch(
        &self,
        name: &str,
        route: Option<&SavedRoute>,
        sql: &str,
        limit: usize,
        preview: bool,
        dispatched: &mut bool,
    ) -> Result<ResultSet> {
        let limit = limit.min(culprit_model::limits::MAX_RESULT_ROWS);
        let route = self.execution_route(name, route)?;
        let (_, engine) = self.connections.connection_at_route_in(&route, self.reports.roster)?;
        let statement = culprit_model::sql::read_only_statement_for_grammar(sql, engine)?;
        let observed = self.connections.observed_provider_at_route_in(&route, self.reports.roster).await?;
        let provider = observed.provider();
        let result = crate::operation::statement(
            if preview { culprit_model::limits::PREVIEW_TIMEOUT } else { culprit_model::limits::QUERY_TIMEOUT },
            async {
                // The server's own parser has the last word where it can give one (SQL Server compiles the text under SHOWPLAN):
                // exactly one statement, and a read.
                let spec = engine.spec();
                let server_checked =
                    match self.connections.forget_rejected(&route, provider.statement_types(statement).await)? {
                        Some(types) if !(types.len() == 1 && types[0].reads_only) => {
                            return Err(Error::new(ErrorCode::PermissionDenied, t!("engine.execution.reads_only"))
                                .with_hint(reads_as(&types)));
                        }
                        Some(_) => true,
                        None => false,
                    };
                self.connections.require_current_route(&route)?;
                // Every built-in Provider::run / preview enforces its own read-only session or rolled-back transaction.
                crate::RequestOperation::begin_commit()?;
                *dispatched = true;
                crate::RequestOperation::statement_dispatched();
                let read = if preview {
                    provider.preview(statement, limit).await
                } else {
                    provider.run(statement, limit).await
                };
                let read = crate::RequestOperation::record_result(read, crate::EffectReceipt::ApprovedReadCompleted);
                let mut result = self.connections.forget_rejected(&route, read)?;
                // Say so when the second opinion couldn't be asked for: the person (or the agent's approver) should know.
                if !server_checked && spec.validates_statements_on_server() {
                    result.messages.push(t!("engine.execution.no_showplan", engine = spec.label()));
                }
                Ok(result)
            },
        )
        .await;
        observed.finish(result).await
    }

    fn execution_route<'r>(&self, name: &str, route: Option<&'r SavedRoute>) -> Result<Cow<'r, SavedRoute>> {
        Ok(match route {
            Some(route) => Cow::Borrowed(route),
            None => Cow::Owned(self.connections.saved_route(name)?),
        })
    }

    /// Databases, tables, views and columns for editor completion, read live through the read-only run path.
    pub async fn catalog(&self, connection: &SelectedConnection<'_>) -> Result<catalog::Catalog> {
        let route = connection.route()?;
        let observed = self.connections.observed_provider_at_route_in(&route, self.reports.roster).await?;
        let provider = observed.provider();
        let result = crate::operation::within(culprit_model::limits::OBSERVE_TIMEOUT, async {
            let queries = provider
                .editor_catalog_queries()
                .ok_or_else(|| Error::new(ErrorCode::Unsupported, t!("collection.unsupported")))?;
            let columns = self.connections.forget_rejected(&route, catalog::columns(provider, queries).await)?;
            let databases = match self.connections.forget_rejected(&route, provider.run(queries.databases, 500).await) {
                Ok(databases) => Some(databases),
                Err(error) if culprit_read::shutdown_unknown(&error) => {
                    return Err(error);
                }
                Err(_) => None,
            };
            Ok(catalog::fold(columns, databases))
        })
        .await;
        observed.finish(result).await
    }
}

fn missing_query(route: &SavedRoute, query_id: &str) -> Error {
    Error::not_found(t!("engine.execution.no_query", query = route.selector_for_error(query_id), name = &route.name))
}

fn saved_dashboard(
    reports: &Reports<'_>,
    route: &SavedRoute,
    target: crate::ReportTarget<'_>,
) -> Result<PreparedDashboard> {
    let (report_id, options) = match target {
        crate::ReportTarget::Exact(id) => (Some(id), crate::ReportOptions::default()),
        crate::ReportTarget::Latest(options) => (None, options),
    };
    let report =
        reports.report_on(route, report_id, options.window_minutes, options.population)?.ok_or_else(
            || match report_id {
                Some(id) => crate::reporting::no_saved_report_id(&route.name, route.selector_for_error(id)),
                None => crate::reporting::no_saved_report(&route.name),
            },
        )?;
    let engine = reports.roster.require(&route.stored.engine)?;
    EngineAccess::admitted(engine).require_owner(&report.snapshot.server.engine)?;
    let admitted = crate::resolve_report(&report, reports.roster)?;
    let mut dashboard = crate::dashboard_report_in(&admitted);
    dashboard.connection = route.name.clone();
    let holds_another_engine = crate::presentation::disclosure::holds_another_engine(&report);
    Ok(PreparedDashboard { engine, dashboard, holds_another_engine })
}

/// "The server reads this text as: select, insert.": the statement types the server's own parser reported.
fn reads_as(types: &[crate::ServerStatement]) -> String {
    let labels: Vec<&str> = types.iter().map(|s| s.label.as_str()).collect();
    t!("engine.execution.reads_as", types = labels.join(", ").to_lowercase())
}

/// Explain Analyze executes the statement. On production it only does that for a statement Culprit's classifier proves
/// reads (SQL Server has no read-only transactions, so the classifier is the whole guard there); a write is never
/// executed just to measure it.
fn guard_execution_in(info: &ConnectionInfo, sql: &str, executes: bool, engine: culprit_model::Engine) -> Result<()> {
    if !executes || !info.environment.is_production() || culprit_model::sql::reads_only_for_grammar(sql, engine) {
        return Ok(());
    }
    Err(Error::new(ErrorCode::PermissionDenied, t!("engine.execution.analyze_production", name = &info.name))
        .with_hint(t!("engine.execution.analyze_production_hint")))
}

fn present_explained_plan(plan: &mut Plan, policy: PlanPolicy) -> Result<()> {
    let input = plan_input(plan, policy)?;
    let insights = culprit_plans::insights::PlanInsights {
        scan_context: Some(false),
        items: culprit_core::analysis::plan_presentation::insights_in(input)?.items,
        note: culprit_plans::insights::coverage_note_in(input.portable()),
    };
    plan.edit_portable(|plan| {
        plan.insights = Some(insights);
        Ok(())
    })?;
    present_plan_in(plan, policy, None)
}

fn plan_input(plan: &Plan, policy: PlanPolicy) -> Result<culprit_core::analysis::plan_presentation::PlanInput<'_>> {
    Ok(culprit_core::analysis::plan_presentation::PlanInput::from_view(PlanView::open(plan, policy)?))
}

#[cfg(all(test, feature = "collector"))]
thread_local! {
    pub(crate) static CONTEXTUAL_PLAN_ENTERED: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

fn present_plan_in(
    plan: &mut Plan,
    policy: PlanPolicy,
    query: Option<(&culprit_core::QueryStat, culprit_model::ReadUnit)>,
) -> Result<()> {
    let view = culprit_core::analysis::plan_presentation::project_in(
        plan_input(plan, policy)?,
        query,
        plan.insights.as_ref(),
    )?;
    plan.edit_portable(|plan| {
        plan.view = Some(view);
        Ok(())
    })
}

impl Execution<'_> {
    /// Run one statement with immediate consent. Interactive approval uses the route-bound editor API.
    /// Proven reads use a read-only transaction. Production writes require explicit confirmation.
    pub async fn run(&self, name: &str, sql: &str, limit: usize, confirmed: bool) -> Result<ResultSet> {
        self.run_with_immediate_consent(name, sql, limit, confirmed, Ok).await
    }

    /// Run a saved query on `connection` (default: the one it was saved for), with the same rules as `run`.
    pub async fn run_saved(
        &self,
        name: &str,
        connection: Option<&str>,
        limit: usize,
        confirmed: bool,
    ) -> Result<ResultSet> {
        let query = self.saved.get(name)?;
        let target = connection.or(query.connection.as_deref()).ok_or_else(|| {
            Error::invalid(culprit_model::t!("engine.workspace.query_without_connection", name = &query.name))
                .with_hint(culprit_model::t!("engine.workspace.query_without_connection_hint"))
        })?;
        self.run_with_immediate_consent(target, &query.sql, limit, confirmed, |result| {
            self.saved.touch(&query.name)?;
            Ok(result)
        })
        .await
    }

    /// Capture the connection on screen and the exact ordered statements before the editor asks for consent.
    pub fn prepare_run_approval(
        &self,
        connection: &SelectedConnection<'_>,
        statements: &[String],
    ) -> Result<Option<String>> {
        let route = connection.route()?;
        let (info, engine) = self.connections.connection_at_route_in(&route, self.reports.roster)?;
        let needs_approval = info.environment.is_production()
            && engine.spec().abilities().writes
            && statements.iter().any(|sql| {
                let check = culprit_model::sql::check_for_grammar(sql, engine);
                !check.reads_only && check.problem.is_none()
            });
        if !needs_approval {
            return Ok(None);
        }
        self.connections.require_current_route(&route)?;
        self.run_approvals.issue(&route, statements).map(Some)
    }

    /// Run one editor statement after consuming its approval. The next batch step gets a fresh token on success.
    pub async fn run_editor_statement(
        &self,
        connection: &SelectedConnection<'_>,
        sql: &str,
        limit: usize,
        token: Option<&str>,
    ) -> Result<(ResultSet, Option<String>)> {
        let route = connection.route()?;
        let Some(token) = token else {
            return self
                .run_and_publish(&route, sql, limit, false, || route.changed_error(), |result| Ok((result, None)))
                .await;
        };
        let approved = self.run_approvals.consume(&route, token, sql)?;
        self.run_and_publish(&route, sql, limit, true, approval::refused, |result| {
            let next = self.run_approvals.next(approved).map_err(|_| approval::continuation_failed())?;
            Ok((result, next))
        })
        .await
    }
}

/// Admit a [`culprit_core::DashboardLive`] reply under `roster` and reject any `activity_census` or
/// `session_census` whose target engine disagrees with `reply.dashboard.engine` (`D10`).
pub fn validate_dashboard_live(roster: &culprit_model::Roster, reply: &culprit_core::DashboardLive) -> Result<()> {
    roster.admit_value(reply)?;
    if let Some(live) = &reply.live {
        let expected = &reply.dashboard.engine;
        let targets = [
            live.activity_census.as_ref().map(|census| &census.source.target),
            live.session_census.as_ref().map(|census| &census.context.target),
        ];
        if targets.into_iter().flatten().any(|target| &target.engine() != expected) {
            return Err(Error::invalid(t!("collection.invalid_source")));
        }
    }
    Ok(())
}

#[cfg(test)]
fn guard_execution(info: &ConnectionInfo, sql: &str, executes: bool) -> Result<()> {
    guard_execution_in(info, sql, executes, culprit_portable_roster::builtin_roster().require(&info.engine)?)
}

#[cfg(test)]
mod tests {
    use culprit_portable_roster::engine_ids;

    use super::*;

    use crate::ServerStatement;
    use culprit_model::{AuthKind, EngineId, Environment};

    fn info(engine: EngineId, environment: Environment) -> ConnectionInfo {
        ConnectionInfo {
            save_warning: None,
            preference_scope: "test-shop".into(),
            security: None,
            name: "shop".into(),
            engine,
            environment,
            host: "db.example.com".into(),
            port: None,
            database: None,
            user: None,
            auth: AuthKind::PASSWORD,
            has_secret: true,
            display: String::new(),
            last_report: None,
            last_report_error: None,
            agent_access: Default::default(),
            query_log: None,
            ssh: None,
        }
    }

    #[test]
    fn reads_are_the_select_types_showplan_reports() {
        let owner = crate::fixture_admission::fixture_engine(engine_ids::MSSQL);
        for t in ["SELECT", "select", "SELECT WITHOUT QUERY", "XML SELECT", "JSON SELECT"] {
            assert!(ServerStatement::for_engine(owner, t).reads_only, "{t}");
        }
        for t in ["SELECT INTO", "INSERT", "UPDATE", "DELETE", "MERGE", "EXECUTE PROC", "COND", "SELECT INTO XML", ""] {
            assert!(!ServerStatement::for_engine(owner, t).reads_only, "{t}");
        }
    }

    #[test]
    fn production_analyze_only_measures_reads() {
        let prod = info(engine_ids::MSSQL, Environment::Production);
        assert!(guard_execution(&prod, "SELECT * FROM t", true).is_ok());
        assert!(guard_execution(&prod, "DELETE FROM t", true).is_err());
        assert!(guard_execution(&prod, "SELECT 1; DELETE FROM t", true).is_err());
        assert!(guard_execution(&prod, "SELECT * INTO copy FROM t", true).is_err());
        // Estimated plans don't execute, so they are never gated.
        assert!(guard_execution(&prod, "DELETE FROM t", false).is_ok());
        let dev = info(engine_ids::POSTGRES, Environment::Development);
        assert!(guard_execution(&dev, "DELETE FROM t", true).is_ok());
    }

    #[test]
    fn report_for_ui_and_validate_dashboard_live_enforce_workspace_ui_and_census_invariants() {
        let roster = culprit_portable_roster::builtin_roster();
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../fixtures/postgres-demo.json");
        let mut report = crate::reading::open_in(&path, &roster).unwrap();
        assert!(report.evidence.is_some());
        for plan in report.snapshot.workload.as_mut().unwrap().queries.iter_mut().filter_map(|q| q.plan.as_mut()) {
            plan.edit_portable(|fields| {
                fields.raw = Some("RAW_PLAN_PAYLOAD".into());
                Ok(())
            })
            .unwrap();
        }
        let ui = crate::report_for_ui(report.clone()).unwrap();
        assert!(ui.evidence.is_none());
        assert!(ui.snapshot.queries().iter().filter_map(|q| q.plan.as_ref()).all(|p| p.raw.is_none()));

        let admitted = crate::resolve_report(&report, &roster).unwrap();
        let dashboard = crate::dashboard_report_in(&admitted);
        let census_path =
            std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../fixtures/session-census.native.json");
        let mssql_census = serde_json::from_slice(&std::fs::read(census_path).unwrap()).unwrap();
        let live = culprit_core::LiveState {
            finished: Default::default(),
            activity_census: Some(Box::new(mssql_census)),
            session_census: None,
            notes: vec![],
            taken_at: "2020-01-01T12:00:00Z".into(),
            sessions: vec![],
            waits: vec![],
            session_actions: vec![],
            session_actions_note: None,
            session_action_route: None,
            blocking: None,
        };
        let mismatched = culprit_core::DashboardLive { dashboard: dashboard.clone(), live: Some(live), error: None };
        let err = validate_dashboard_live(&roster, &mismatched).unwrap_err();
        assert_eq!(err.message, culprit_model::t!("collection.invalid_source"));

        let clean = culprit_core::DashboardLive { dashboard, live: None, error: None };
        assert!(validate_dashboard_live(&roster, &clean).is_ok());
    }
}
