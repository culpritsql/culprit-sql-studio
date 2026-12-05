//! Database operations and their execution policy. Connections resolve providers and credentials; Reports supplies
//! the selected scan for context. This service keeps confirmation, production and read-only guards in one place.

#[cfg(test)]
use culprit_core::engine_ids;
use std::borrow::Cow;

use crate::{
    ConnectionInfo, catalog,
    connection::{Connections, SavedRoute},
    deadlocks,
    reporting::Reports,
};
use culprit_core::{
    CheckEngines, DeadlockReport, EngineAccess, Error, ErrorCode, ExplainMode, LiveState, Plan, PlanPolicy, Report,
    ResolvedSnapshot, Result, ResultSet, SessionAction, SessionActionOutcome, SessionActionRequest,
    SessionActionTarget, engines::PlanView, t,
};

mod live_evidence;

pub(crate) mod approval;
pub(crate) mod dashboard_binding;

#[cfg(test)]
thread_local! {
    pub(crate) static CENSUS_PRESENTATIONS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

pub struct Execution<'a> {
    pub(crate) connections: Connections<'a>,
    pub(crate) reports: Reports<'a>,
    pub(crate) previews: &'a tokio::sync::Semaphore,
}

pub(crate) struct QueryPlanSelection {
    pub plan: Plan,
    pub policy: PlanPolicy,
    pub from_report: bool,
    retained: bool,
}

/// A checked plan and the presentation Workspace prepared for its acquisition.
/// The wire plan is immutable here, so annotations cannot be replaced after preparation.
pub struct PreparedPlan {
    plan: Plan,
    policy: PlanPolicy,
    retained: bool,
}

impl PreparedPlan {
    fn open(plan: Plan, roster: &culprit_core::Roster, retained: bool) -> Result<Self> {
        let policy = PlanView::resolve(&plan, roster)?.policy();
        Ok(Self { plan, policy, retained })
    }

    pub fn view(&self) -> PlanView<'_> {
        PlanView::open(&self.plan, self.policy).expect("the prepared plan is held immutably")
    }

    pub fn insights(&self) -> &culprit_core::PlanInsights {
        self.plan.insights.as_ref().expect("Workspace prepares the insights before publication")
    }

    pub fn stated_share(&self, insight: &culprit_core::PlanInsight) -> Option<f64> {
        let index = self.insights().items.iter().position(|item| std::ptr::eq(item, insight))?;
        self.plan.view.as_ref()?.insights.get(index)?.share
    }

    pub fn acquisition_note(&self) -> Option<&str> {
        self.retained.then(|| self.insights().note.as_deref()).flatten()
    }
}

impl Execution<'_> {
    pub(crate) async fn preview_table(
        &self,
        name: &str,
        options: &culprit_core::TablePreviewOptions,
    ) -> Result<culprit_core::TablePreview> {
        let _permit = self.previews.try_acquire().map_err(|_| {
            Error::new(ErrorCode::QueryFailed, t!("engine.execution.preview_running"))
                .with_hint(t!("engine.execution.preview_running_hint"))
        })?;
        let route = self.connections.saved_route(name)?;
        let (_, engine) = self.connections.connection_at_route_in(&route, self.reports.roster)?;
        let sql = culprit_core::sql::table_preview_sql_for_grammar(engine.grammar(), options)?;
        let result = self
            .read_on(name, Some(&route), &sql, options.limit.clamp(1, culprit_core::limits::MAX_RESULT_ROWS), true)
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
        Ok(culprit_core::TablePreview { sql, result })
    }

    /// The dashboard for a connection's latest report (the one scanned with a window of `window_minutes`, when given).
    /// With `live`, sessions are read once too; if that fails, the "right now" tile says why and the rest still comes
    /// back.
    pub(crate) async fn dashboard(
        &self,
        name: &str,
        window_minutes: Option<u32>,
        live: bool,
    ) -> Result<culprit_core::Dashboard> {
        let route = self.connections.saved_route(name)?;
        self.dashboard_on(&route, window_minutes, live).await
    }

    pub(crate) async fn dashboard_on(
        &self,
        route: &SavedRoute,
        window_minutes: Option<u32>,
        live: bool,
    ) -> Result<culprit_core::Dashboard> {
        self.connections.require_current_route(route)?;
        let selection = route.clone();
        let (dashboard, sessions) = self
            .reports
            .background(move |reports| {
                let (dashboard, engine) = saved_dashboard(&reports, &selection, None, window_minutes)?;
                Ok((dashboard, engine.spec().abilities().sessions))
            })
            .await?;
        // An engine without sessions (SQLite) has none to read; its tile says so already.
        self.connections.require_current_route(route)?;
        if live && sessions {
            return Ok(self.dashboard_live_on(route, dashboard).await?.dashboard);
        }
        Ok(dashboard)
    }

    /// The dashboard for the report already displayed by the caller, even if a newer scan was saved in the meantime.
    pub(crate) fn dashboard_for_report(&self, name: &str, report_id: &str) -> Result<culprit_core::Dashboard> {
        let route = self.connections.saved_route(name)?;
        self.dashboard_selected(&route, Some(report_id), None)
    }

    pub(crate) fn dashboard_selected(
        &self,
        route: &SavedRoute,
        report_id: Option<&str>,
        window_minutes: Option<u32>,
    ) -> Result<culprit_core::Dashboard> {
        self.connections.require_current_route(route)?;
        let (dashboard, _) = saved_dashboard(&self.reports, route, report_id, window_minutes)?;
        self.connections.require_current_route(route)?;
        Ok(dashboard)
    }

    /// The display selection authenticates both the route and the exact report used for live refresh.
    pub(crate) async fn dashboard_live(
        &self,
        name: &str,
        report_id: &str,
        binding: &str,
        bindings: &dashboard_binding::DashboardBindings,
    ) -> Result<culprit_core::DashboardLive> {
        let route = self.connections.saved_route(name)?;
        let board = bindings.board(&route, report_id, binding)?;
        self.dashboard_live_on(&route, board).await
    }

    async fn dashboard_live_on(
        &self,
        route: &SavedRoute,
        dashboard: culprit_core::Dashboard,
    ) -> Result<culprit_core::DashboardLive> {
        self.connections.require_current_route(route)?;
        if dashboard.connection != route.name || dashboard.engine != route.stored.engine {
            return Err(Error::invalid(t!("engine.execution.live_elsewhere")));
        }
        let engine = self.reports.roster.require(&route.stored.engine)?;
        if !engine.spec().abilities().sessions {
            return Ok(culprit_core::DashboardLive { dashboard, live: None, error: None });
        }
        let live = self.live_on(route).await;
        self.connections.require_current_route(route)?;
        Ok(culprit_core::analysis::dashboard::refresh(dashboard, live))
    }

    /// Explain without running the statement, or measure it with Analyze. Production measurements only run proven reads.
    pub(crate) async fn explain(&self, name: &str, sql: &str, mode: ExplainMode, confirmed: bool) -> Result<Plan> {
        self.explain_on(name, None, sql, mode, confirmed).await
    }

    pub(crate) async fn explain_on(
        &self,
        name: &str,
        route: Option<&SavedRoute>,
        sql: &str,
        mode: ExplainMode,
        _confirmed: bool,
    ) -> Result<Plan> {
        let route = self.execution_route(name, route)?;
        let (info, engine) = self.connections.connection_at_route_in(&route, self.reports.roster)?;
        // One statement only: Analyze runs it inside a transaction that's rolled back, and a second statement
        // (`… COMMIT …` on SQL Server, which needs no semicolons) could end that transaction early.
        culprit_core::sql::single_statement_for_grammar(sql, engine.grammar())?;
        guard_execution_in(&info, sql, mode == ExplainMode::Analyze, engine)?;
        let observed = self.connections.observed_provider_at_route_in(&route, self.reports.roster).await?;
        let provider = observed.provider();
        let result = crate::operation::within(
            if mode == ExplainMode::Analyze {
                culprit_core::limits::QUERY_TIMEOUT
            } else {
                culprit_core::limits::OBSERVE_TIMEOUT
            },
            async {
                // A measured run executes the text inside a rolled-back transaction: the server must see one statement (and on
                // production, one read), or a second statement could end the transaction.
                if mode == ExplainMode::Analyze
                    && let Some(types) =
                        self.connections.forget_rejected_on(name, Some(&route), provider.statement_types(sql).await)?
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
                self.connections.require_current_route(&route)?;
                let plan =
                    self.connections.forget_rejected_on(name, Some(&route), provider.explain(sql, mode).await)?;
                let (mut plan, policy) = self.bind_plan(&route, plan)?;
                present_explained_plan(&mut plan, policy)?;
                Ok(plan)
            },
        )
        .await;
        observed.finish(result).await
    }

    /// Estimated plan of `sql` with one or more virtual indexes (`CREATE INDEX ...`) in planner memory (`hypopg`).
    pub(crate) async fn explain_hypothetical(&self, name: &str, sql: &str, indexes: &[String]) -> Result<Plan> {
        self.explain_hypothetical_on(name, None, sql, indexes).await
    }

    pub(crate) async fn explain_hypothetical_on(
        &self,
        name: &str,
        route: Option<&SavedRoute>,
        sql: &str,
        indexes: &[String],
    ) -> Result<Plan> {
        let route = self.execution_route(name, route)?;
        let (_, engine) = self.connections.connection_at_route_in(&route, self.reports.roster)?;
        culprit_core::sql::single_statement_for_grammar(sql, engine.grammar())?;
        for idx in indexes {
            culprit_core::sql::single_statement_for_grammar(idx, engine.grammar())?;
            if !culprit_core::sql::creates_index_for_grammar(idx, engine.grammar()) {
                return Err(Error::invalid(t!("engine.execution.not_an_index")));
            }
        }
        let observed = self.connections.observed_provider_at_route_in(&route, self.reports.roster).await?;
        let provider = observed.provider();
        let result = crate::operation::within(culprit_core::limits::OBSERVE_TIMEOUT, async {
            let plan = self.connections.forget_rejected_on(
                name,
                Some(&route),
                provider.explain_hypothetical(sql, indexes).await,
            )?;
            let (mut plan, policy) = self.bind_plan(&route, plan)?;
            present_explained_plan(&mut plan, policy)?;
            Ok(plan)
        })
        .await;
        observed.finish(result).await
    }

    /// Compare a statement's current estimated plan against its estimated plan with one or more virtual indexes
    /// (`CREATE INDEX ...`) in planner memory (`hypopg`), returning both plans, their structural diff, and whether
    /// the virtual index was chosen.
    pub(crate) async fn verify_index(
        &self,
        name: &str,
        sql: &str,
        indexes: &[String],
    ) -> Result<culprit_plans::HypotheticalIndexVerification<culprit_core::AnyNativePlan>> {
        if indexes.is_empty() {
            return Err(Error::invalid(t!("engine.execution.no_index")));
        }
        let route = self.connections.saved_route(name)?;
        let hypothetical = self.explain_hypothetical_on(name, Some(&route), sql, indexes).await?;
        let baseline = self.explain_on(name, Some(&route), sql, ExplainMode::Estimated, false).await?;
        culprit_plans::verify_hypothetical_index_in(baseline, hypothetical, crate::plan_io::scope(self.reports.roster))
    }

    /// The actual plan of a query's last run as the engine kept it (SQL Server 2019+ with LAST_QUERY_PLAN_STATS).
    /// Never runs the query; other engines say why they can't and how to measure it instead.
    pub(crate) async fn last_actual_plan(&self, name: &str, query_id: &str, plan_id: Option<&str>) -> Result<Plan> {
        let route = self.connections.saved_route(name)?;
        self.last_actual_plan_on(&route, query_id, plan_id).await
    }

    pub(crate) async fn last_actual_plan_at(
        &self,
        name: &str,
        query_id: &str,
        plan_id: Option<&str>,
        report_id: Option<&str>,
    ) -> Result<Plan> {
        let route = self.connections.saved_route(name)?;
        self.last_actual_plan_at_on(&route, query_id, plan_id, report_id).await
    }

    pub(crate) async fn last_actual_plan_on(
        &self,
        route: &SavedRoute,
        query_id: &str,
        plan_id: Option<&str>,
    ) -> Result<Plan> {
        self.last_actual_plan_at_on(route, query_id, plan_id, None).await
    }

    async fn last_actual_plan_at_on(
        &self,
        route: &SavedRoute,
        query_id: &str,
        plan_id: Option<&str>,
        report_id: Option<&str>,
    ) -> Result<Plan> {
        self.connections.require_current_route(route)?;
        let name = route.name.as_str();
        let engine = self.reports.roster.require(&route.stored.engine)?;
        if !engine.spec().abilities().has(culprit_core::Ability::LastActualPlan) {
            return Err(EngineAccess::admitted(engine).refused(culprit_core::Ability::LastActualPlan));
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
                .with_detail(culprit_core::ErrorDetail::ActualPlanExecutionPopulationUnverified));
        }
        if report_owned
            && !report.as_ref().is_some_and(|report| report.snapshot.queries().iter().any(|query| query.id == query_id))
        {
            return Err(Error::not_found(t!("engine.execution.no_query", query = query_id, name = name)));
        }
        let request = Self::retained_request(report.as_ref(), query_id, plan_id)?;
        request.validate()?;
        let observed = self.connections.observed_provider_at_route_in(route, self.reports.roster).await?;
        let provider = observed.provider();
        let result = crate::operation::within(culprit_core::limits::OBSERVE_TIMEOUT, async {
            let retained =
                self.connections.forget_rejected_on(name, Some(route), provider.last_actual_plan(&request).await)?;
            if !retained.matches_request(&request) {
                return Err(culprit_core::telemetry::CollectionStop::SourceChanged.error());
            }
            let (mut plan, policy) = self.bind_plan(route, retained.plan)?;
            // Exact current statement identity is not a proof of the earlier execution's population or schema.
            culprit_core::analysis::present_retained_plan_in(
                &mut plan,
                &t!("engine.execution.retained.actual_independent"),
                policy,
            )?;
            Ok(plan)
        })
        .await;
        let result = observed.finish(result).await;
        self.connections.require_current_route(route)?;
        result
    }

    fn retained_request(
        report: Option<&Report>,
        query_id: &str,
        plan_id: Option<&str>,
    ) -> Result<culprit_core::telemetry::RetainedActualPlanRequest> {
        let query = report.and_then(|report| report.snapshot.queries().iter().find(|query| query.id == query_id));
        let mut request = culprit_core::telemetry::RetainedActualPlanRequest {
            query_id: query_id.into(),
            plan_id: plan_id.map(str::to_owned),
            expected_target: None,
            expected_query: None,
            expected_plan: None,
        };
        let Some(query) = query else {
            return Ok(request);
        };
        let unverified = || {
            Error::new(ErrorCode::Unsupported, t!("engine.execution.actual_identity_unverified"))
                .with_hint(t!("engine.execution.actual_identity_unverified_hint"))
                .with_detail(culprit_core::ErrorDetail::ActualPlanIdentityUnverified)
        };
        let native = query.native_identity.as_ref().ok_or_else(unverified)?;
        let target = report.and_then(|report| report.snapshot.identity.clone()).ok_or_else(unverified)?;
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
    pub(crate) async fn query_progress(
        &self,
        name: &str,
        session: &str,
        with_plan: bool,
    ) -> Result<culprit_core::QueryProgress> {
        let route = self.connections.saved_route(name)?;
        self.query_progress_on(route, session, with_plan).await
    }

    pub(crate) async fn query_progress_on(
        &self,
        route: SavedRoute,
        session: &str,
        with_plan: bool,
    ) -> Result<culprit_core::QueryProgress> {
        let name = route.name.as_str();
        let (_, engine) = self.connections.connection_at_route_in(&route, self.reports.roster)?;
        engine.spec().validate_session_id(session)?;
        let observed = self.connections.observed_provider_at_route_in(&route, self.reports.roster).await?;
        let provider = observed.provider();
        let result = crate::operation::within(culprit_core::limits::OBSERVE_TIMEOUT, async {
            let progress = self.connections.forget_rejected_on(
                name,
                Some(&route),
                provider.query_progress(session, with_plan).await,
            )?;
            self.connections.require_current_route(&route)?;
            crate::progress_presentation::present_in(progress, session, engine, self.reports.roster)
        })
        .await;
        let progress = observed.finish(result).await;
        self.connections.require_current_route(&route)?;
        let progress = progress?;
        #[cfg(all(test, feature = "collector"))]
        let progress = crate::provider_reads::tests::progress_before_publication(progress);
        crate::admit_progress_reply(self.reports.roster, route.stored.engine.clone(), &progress)?;
        Ok(progress)
    }

    /// A plan for a query from the latest report: the stored plan when the engine keeps them (Query Store), otherwise an
    /// estimated plan of the query text. Never executes the statement.
    pub(crate) async fn query_plan(&self, name: &str, query_id: &str, plan_id: Option<&str>) -> Result<Plan> {
        self.query_plan_at(name, query_id, plan_id, None).await
    }

    /// Fetch a plan using the exact report/window the caller is displaying.
    pub(crate) async fn query_plan_at(
        &self,
        name: &str,
        query_id: &str,
        plan_id: Option<&str>,
        report_id: Option<&str>,
    ) -> Result<Plan> {
        self.query_plan_at_in(name, query_id, plan_id, report_id).await.map(|(plan, _)| plan)
    }

    pub(crate) async fn query_plan_at_in(
        &self,
        name: &str,
        query_id: &str,
        plan_id: Option<&str>,
        report_id: Option<&str>,
    ) -> Result<(Plan, PlanPolicy)> {
        let route = self.connections.saved_route(name)?;
        self.query_plan_at_on(&route, query_id, plan_id, report_id).await
    }

    pub(crate) async fn query_plan_at_on(
        &self,
        route: &SavedRoute,
        query_id: &str,
        plan_id: Option<&str>,
        report_id: Option<&str>,
    ) -> Result<(Plan, PlanPolicy)> {
        let report = self.query_report_on(route, report_id).await?;
        self.query_plan_on(route, report.as_ref(), query_id, plan_id).await
    }

    pub(crate) async fn query_plan_for_display_on(
        &self,
        route: &SavedRoute,
        query_id: &str,
        plan_id: Option<&str>,
    ) -> Result<PreparedPlan> {
        let report = self.query_report_on(route, None).await?;
        let selection = self.select_query_plan_on(route, report.as_ref(), query_id, plan_id).await?;
        PreparedPlan::open(selection.plan, self.reports.roster, selection.retained)
    }

    pub(crate) async fn last_actual_plan_for_display_on(
        &self,
        route: &SavedRoute,
        query_id: &str,
        plan_id: Option<&str>,
    ) -> Result<PreparedPlan> {
        let plan = self.last_actual_plan_on(route, query_id, plan_id).await?;
        PreparedPlan::open(plan, self.reports.roster, true)
    }

    async fn query_report_on(&self, route: &SavedRoute, report_id: Option<&str>) -> Result<Option<Report>> {
        self.connections.require_current_route(route)?;
        let selection = route.clone();
        let report_id = report_id.map(str::to_owned);
        self.reports.background(move |reports| reports.plan_report_on(&selection, report_id.as_deref())).await
    }

    pub(crate) async fn query_plan_on(
        &self,
        route: &SavedRoute,
        report: Option<&Report>,
        query_id: &str,
        plan_id: Option<&str>,
    ) -> Result<(Plan, PlanPolicy)> {
        let selected = self.select_query_plan_on(route, report, query_id, plan_id).await?;
        Ok((selected.plan, selected.policy))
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
        let result = self.query_plan_from(route, query_id, plan_id, report).await;
        self.connections.require_current_route(route)?;
        let mut selected = self.connections.forget_rejected_on(&route.name, Some(route), result)?;
        (selected.plan, selected.retained) =
            self.contextual_plan(selected.plan, selected.policy, report.map(|r| &r.snapshot), query_id, plan_id)?;
        self.connections.require_current_route(route)?;
        Ok(selected)
    }

    fn contextual_plan(
        &self,
        mut plan: Plan,
        policy: PlanPolicy,
        snapshot: Option<&culprit_core::SnapshotDraft>,
        query_id: &str,
        plan_id: Option<&str>,
    ) -> Result<(Plan, bool)> {
        #[cfg(all(test, feature = "collector"))]
        CONTEXTUAL_PLAN_ENTERED.set(true);
        if let Some(execution) = &plan.facts.recorded_execution {
            let note = t!("engine.execution.retained.sample", start = &execution.start, end = &execution.end);
            culprit_core::analysis::present_retained_plan_in(&mut plan, &note, policy)?;
            return Ok((plan, true));
        }
        if let Some(snapshot) = snapshot
            && let Some(q) = snapshot.queries().iter().find(|q| q.id == query_id)
        {
            if let Some(history) = q.plan_history.as_ref().filter(|h| {
                h.kind == culprit_core::PlanHistoryKind::Cache
                    && plan_id.is_some()
                    && h.captured_plan_id.as_deref() == plan_id
            }) {
                culprit_core::analysis::present_retained_plan_in(&mut plan, history.note.text(), policy)?;
                return Ok((plan, true));
            }
            // Catalog context belongs to the selected query; its workload timings belong to an exact plan.
            let engine = self.reports.roster.require(&snapshot.server.engine)?;
            let admitted = ResolvedSnapshot::open(snapshot, self.reports.roster, engine)?;
            let view = PlanView::open(&plan, policy)?;
            if view.id() == engine.id() {
                plan = culprit_core::analysis::plan_catalog::mark_report_plan_in(view, admitted, q)?;
                culprit_core::analysis::plan_catalog::mark_query_in(&mut plan, &q.text, policy)?;
                if plan_id.is_none_or(|id| {
                    q.plan_history_matches_workload()
                        && (q.plan_id.as_deref() == Some(id) || q.plans.iter().any(|p| p.id == id))
                }) {
                    let mut measured = q.clone();
                    if let Some(id) = plan_id {
                        measured.plan_id = Some(id.into());
                    }
                    let insights = culprit_core::analysis::query_plan_insights_in(
                        snapshot,
                        &measured,
                        plan_input(&plan, policy)?,
                        Some(EngineAccess::admitted(engine)),
                    );
                    plan.edit_portable(|plan| {
                        plan.insights = Some(insights);
                        Ok(())
                    })?;
                    present_plan_in(&mut plan, policy, Some((&measured, engine.plan_policy().read_unit())))?;
                    return Ok((plan, false));
                }
            } else {
                plan = culprit_core::analysis::plan_catalog::mark_plan_in(view, admitted)?;
            }
        }
        let mut items = culprit_core::analysis::plan_presentation::insights_in(plan_input(&plan, policy)?)?.items;
        for i in &mut items {
            i.severity = culprit_core::Severity::Low;
            i.fix_sql = None;
        }
        let note = if plan.facts().constants_redacted {
            [
                t!("engine.execution.retained.independent"),
                t!("engine.execution.retained.unmeasured"),
                t!("engine.execution.retained.structural"),
            ]
            .join(" ")
        } else {
            [t!("engine.execution.retained.no_match"), t!("engine.execution.retained.structural")].join(" ")
        };
        plan.edit_portable(|plan| {
            plan.insights =
                Some(culprit_plans::insights::PlanInsights { scan_context: Some(true), items, note: Some(note) });
            Ok(())
        })?;
        present_plan_in(&mut plan, policy, None)?;
        Ok((plan, false))
    }

    fn bind_plan(&self, route: &SavedRoute, plan: Plan) -> Result<(Plan, PlanPolicy)> {
        self.connections.require_current_route(route)?;
        if plan.depth() > usize::from(culprit_core::MAX_OWNER_DEPTH - 1) {
            return Err(culprit_core::too_deep());
        }
        culprit_core::OwnerVisitor::walk(&plan, &mut |owner| *owner == route.stored.engine)
            .map_err(|_| Error::invalid(t!("collection.invalid_source")))?;
        let engine = self.reports.roster.require(&route.stored.engine)?;
        Ok((plan, engine.plan_policy()))
    }

    async fn query_plan_from(
        &self,
        route: &SavedRoute,
        query_id: &str,
        plan_id: Option<&str>,
        report: Option<&Report>,
    ) -> Result<QueryPlanSelection> {
        let name = route.name.as_str();
        let bind = |plan, from_report| {
            self.bind_plan(route, plan).map(|(plan, policy)| QueryPlanSelection {
                plan,
                policy,
                from_report,
                retained: false,
            })
        };
        if let Some(id) = plan_id
            && let Some(history) = report
                .and_then(|r| r.snapshot.queries().iter().find(|q| q.id == query_id))
                .and_then(|q| q.plan_history.as_ref())
            && history.captured_plan_id.as_deref() == Some(id)
            && let Some(plan) = &history.captured_plan
        {
            return bind(plan.clone(), true);
        }
        let observed = self.connections.observed_provider_at_route_in(route, self.reports.roster).await?;
        let provider = observed.provider();
        let result = crate::operation::within(culprit_core::limits::OBSERVE_TIMEOUT, async {
            if let Some(plan_id) = plan_id {
                let plan = provider.stored_plan(query_id, plan_id).await?.ok_or_else(|| {
                    Error::not_found(t!("engine.execution.no_stored_plan", plan = plan_id, query = query_id))
                })?;
                return bind(plan, false);
            }
            let query = report
                .ok_or_else(|| Error::not_found(t!("engine.execution.no_report", name = name)))?
                .snapshot
                .workload
                .as_ref()
                .and_then(|w| w.query(query_id))
                .ok_or_else(|| Error::not_found(t!("engine.execution.no_query", query = query_id, name = name)))?;
            if let Some(plan_id) = query.plan_id.as_ref().or_else(|| query.plans.first().map(|p| &p.id))
                && query.plan_history_matches_workload()
                && let Some(plan) = provider.stored_plan(query_id, plan_id).await?
            {
                return bind(plan, false);
            }
            self.connections.require_current_route(route)?;
            if let Some(target) = report.and_then(|report| report.snapshot.identity.as_ref())
                && let Some(plan) = provider.sampled_execution_plan(target, query).await?
            {
                return bind(plan, false);
            }
            let query_log = report
                .and_then(|report| report.snapshot.workload.as_ref())
                .is_some_and(|workload| workload.kind == Some(culprit_core::WorkloadKind::QueryLog));
            let statement = if query_log {
                culprit_core::RecordedStatement::unscoped(&query.text)
            } else {
                culprit_core::RecordedStatement::new(&query.text, &query.id, query.native_identity.as_ref())
            };
            self.connections.require_current_route(route)?;
            match (provider.explain_recorded(statement).await, &query.plan) {
                (Ok(plan), _) => bind(plan, false),
                // Normalized text (`WHERE id = ?`) can't be planned again; the scan planned a real sample of it.
                (Err(e), Some(captured))
                    if e.code != ErrorCode::AuthFailed && !crate::source_operation::native_shutdown_uncertain(&e) =>
                {
                    bind(captured.clone(), true)
                }
                (Err(e), _) => {
                    let hint =
                        e.hint_source().unwrap_or_else(|| culprit_core::message!("engine.execution.needs_values"));
                    Err(e.with_hint(hint))
                }
            }
        })
        .await;
        observed.finish(result).await
    }

    /// What the server waits on right now: a sample `seconds` long (capped at 60). Reads statistics views only.
    pub(crate) async fn wait_sample(&self, name: &str, seconds: u32) -> Result<culprit_core::WaitSample> {
        let route = self.connections.saved_route(name)?;
        self.wait_sample_on(&route, seconds).await
    }

    pub(crate) async fn wait_sample_on(&self, route: &SavedRoute, seconds: u32) -> Result<culprit_core::WaitSample> {
        self.connections.require_current_route(route)?;
        let seconds = seconds.clamp(1, 60);
        let owner = EngineAccess::admitted(self.reports.roster.require(&route.stored.engine)?);
        let observed = self.connections.observed_provider_at_route_in(route, self.reports.roster).await?;
        let provider = observed.provider();
        let result = crate::operation::within(std::time::Duration::from_secs(u64::from(seconds) + 15), async {
            let sample =
                self.connections.forget_rejected_on(&route.name, Some(route), provider.wait_sample(seconds).await)?;
            owner.require_owner(&sample.engine)?;
            Ok(sample)
        })
        .await;
        let result = observed.finish(result).await;
        self.connections.require_current_route(route)?;
        result
    }

    /// Sessions, blocking and waits, plus what Live may do to other sessions here (nothing on production).
    pub(crate) async fn live(&self, name: &str) -> Result<LiveState> {
        let route = self.connections.saved_route(name)?;
        self.live_on(&route).await
    }

    pub(crate) async fn live_at_agent_route(&self, route: &SavedRoute) -> Result<LiveState> {
        self.live_on(route).await
    }

    async fn live_on(&self, route: &SavedRoute) -> Result<LiveState> {
        let name = &route.name;
        let engine = self.reports.roster.require(&route.stored.engine)?;
        let owner = EngineAccess::admitted(engine);
        let observed = self.connections.observed_provider_at_route_in(route, self.reports.roster).await?;
        let provider = observed.provider();
        let result = crate::operation::within(culprit_core::limits::OBSERVE_TIMEOUT, async {
            let (mut live, database) =
                self.connections.forget_rejected_on(name, Some(route), provider.live_with_database().await)?;
            {
                let frame = live.activity_census.as_deref().map(|read| read.live_frame()).transpose()?;
                if let Some(read) = live.activity_census.as_deref() {
                    culprit_core::OwnerVisitor::walk(read, &mut |_| true).map_err(|error| match error {
                        culprit_core::OwnerWalkError::DepthLimit => culprit_core::EngineRefusal::DepthLimit,
                        _ => culprit_core::EngineRefusal::InvalidSource,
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
                let locks = match self.connections.forget_rejected_on(name, Some(route), provider.lock_waits().await) {
                    Ok(locks) => locks,
                    Err(error) if crate::source_operation::native_shutdown_uncertain(&error) => {
                        return Err(error);
                    }
                    Err(error) => {
                        live.notes.push(t!("engine.execution.no_lock_details", why = &error.message));
                        Vec::new()
                    }
                };
                for lock in &locks {
                    live_evidence::require_lock_owner(lock, owner)?;
                }
                let unqualified_owners = live
                    .activity_census
                    .iter()
                    .flat_map(|read| &read.observations)
                    .filter(|row| !row.has_session_generation_authority())
                    .map(|row| {
                        let session = &row.key.session;
                        engine.spec().live_session_id(&session.id, &session.generation)
                    })
                    .collect::<Vec<_>>();
                live.blocking =
                    culprit_core::blocking::analyze_in(engine.spec(), &live.sessions, &locks, &unqualified_owners);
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
        observed.finish(result).await
    }

    /// Recent deadlocks on `name` (newest first, explained), with fixes linked to the latest report's findings.
    pub(crate) async fn deadlocks(&self, name: &str, since_hours: f64) -> Result<DeadlockReport> {
        let route = self.connections.saved_route(name)?;
        self.deadlocks_on(&route, since_hours).await
    }

    pub(crate) async fn deadlocks_on(&self, route: &SavedRoute, since_hours: f64) -> Result<DeadlockReport> {
        self.connections.require_current_route(route)?;
        let observed = self.connections.observed_provider_at_route_in(route, self.reports.roster).await?;
        let provider = observed.provider();
        let result = crate::operation::within(culprit_core::limits::OBSERVE_TIMEOUT, async {
            let engine = self.reports.roster.require(&route.stored.engine)?;
            let mut report = self.connections.forget_rejected_on(
                &route.name,
                Some(route),
                provider
                    .deadlocks_in(since_hours.clamp(1.0, 24.0 * 30.0), culprit_core::EngineAccess::admitted(engine))
                    .await,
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
        let result = observed.finish(result).await;
        self.connections.require_current_route(route)?;
        result
    }

    /// Revalidate the original saved route and native target before signalling. Production always refuses.
    pub(crate) async fn interrupt_session(&self, request: &SessionActionRequest) -> Result<SessionActionOutcome> {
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
        let result = crate::operation::within(culprit_core::limits::OBSERVE_TIMEOUT, async {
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
            self.connections.forget_rejected(name, provider.interrupt_session(&request.target, action).await)
        })
        .await;
        observed.finish(result).await
    }

    /// `confirmed` is the caller's explicit, per-action consent to execute on production.
    /// Run a statement. Reads (as Culprit's classifier proves them) run in a read-only transaction and never ask.
    /// Anything else commits; on production only when the person confirmed it, otherwise this returns
    /// `ConfirmationRequired` with what the statement does, for the question to ask.
    pub(crate) async fn run_with_immediate_consent<T>(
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
        let limit = limit.min(culprit_core::limits::MAX_RESULT_ROWS);
        let (info, engine) = self.connections.connection_at_route_in(route, self.reports.roster)?;
        let check = culprit_core::sql::check_for_grammar(sql, engine);
        // Text that isn't exactly one statement never runs, confirmed or not: on SQL Server, statements need no
        // semicolon between them, so `SELECT 1 COMMIT CREATE TABLE …` would otherwise run all three.
        if let Some(problem) = check.problem {
            let hint = if check.problem_kind.is_some_and(culprit_core::sql::StatementProblem::is_unclosed) {
                t!("engine.execution.unclosed_hint")
            } else {
                t!("engine.execution.one_at_a_time_hint")
            };
            let mut error = Error::invalid(problem).with_hint(hint);
            if let Some(kind) = check.problem_kind {
                error = error.with_detail(culprit_core::ErrorDetail::Statement(kind));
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
            let reads_like = matches!(verb, "SELECT" | "WITH" | "TABLE" | "VALUES" | "SHOW" | "EXPLAIN");
            let message = match (verb.is_empty(), reads_like) {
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
        let result = self.connections.forget_rejected_on(
            &route.name,
            Some(route),
            crate::operation::run(async {
                *dispatched = true;
                provider.execute(sql, limit).await
            })
            .await,
        );
        observed.finish(result).await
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
        let limit = limit.min(culprit_core::limits::MAX_RESULT_ROWS);
        let route = self.execution_route(name, route)?;
        let (_, engine) = self.connections.connection_at_route_in(&route, self.reports.roster)?;
        let statement = culprit_core::sql::read_only_statement_for_grammar(sql, engine)?;
        let observed = self.connections.observed_provider_at_route_in(&route, self.reports.roster).await?;
        let provider = observed.provider();
        let result = crate::operation::within(
            if preview { culprit_core::limits::PREVIEW_TIMEOUT } else { culprit_core::limits::QUERY_TIMEOUT },
            async {
                // The server's own parser has the last word where it can give one (SQL Server compiles the text under SHOWPLAN):
                // exactly one statement, and a read.
                let spec = engine.spec();
                let server_checked = match self.connections.forget_rejected_on(
                    name,
                    Some(&route),
                    provider.statement_types(statement).await,
                )? {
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
                let mut result = self.connections.forget_rejected_on(name, Some(&route), read)?;
                // Say so when the second opinion couldn't be asked for: the person (or the agent's approver) should know.
                if !server_checked && spec.validates_statements_on_server() {
                    result.messages.push(t!("engine.execution.no_showplan"));
                }
                Ok(result)
            },
        )
        .await;
        let result = observed.finish(result).await;
        self.connections.require_current_route(&route)?;
        result
    }

    fn execution_route<'r>(&self, name: &str, route: Option<&'r SavedRoute>) -> Result<Cow<'r, SavedRoute>> {
        Ok(match route {
            Some(route) => Cow::Borrowed(route),
            None => Cow::Owned(self.connections.saved_route(name)?),
        })
    }

    /// Databases, tables, views and columns for editor completion, read live through the read-only run path.
    pub(crate) async fn catalog(&self, name: &str) -> Result<catalog::Catalog> {
        let observed = self.connections.observed_provider_in(name, self.reports.roster).await?;
        let provider = observed.provider();
        let result = crate::operation::within(culprit_core::limits::OBSERVE_TIMEOUT, async {
            let queries = provider
                .editor_catalog_queries()
                .ok_or_else(|| Error::new(ErrorCode::Unsupported, t!("collection.unsupported")))?;
            let columns = self.connections.forget_rejected(name, catalog::columns(provider, queries).await)?;
            let databases = match self.connections.forget_rejected(name, provider.run(queries.databases, 500).await) {
                Ok(databases) => Some(databases),
                Err(error) if crate::source_operation::native_shutdown_uncertain(&error) => {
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

fn saved_dashboard(
    reports: &Reports<'_>,
    route: &SavedRoute,
    report_id: Option<&str>,
    window_minutes: Option<u32>,
) -> Result<(culprit_core::Dashboard, culprit_core::ResolvedEngine)> {
    let report = reports.report_on(route, report_id, window_minutes, None)?.ok_or_else(|| match report_id {
        Some(id) => crate::reporting::no_saved_report_id(&route.name, id),
        None => crate::reporting::no_saved_report(&route.name),
    })?;
    let engine = reports.roster.require(&route.stored.engine)?;
    let mut dashboard = culprit_core::analysis::dashboard_in(
        &report,
        EngineAccess::admitted(engine),
        CheckEngines::Admitted(reports.roster).plans(),
    )?;
    dashboard.connection = route.name.clone();
    Ok((dashboard, engine))
}

/// "The server reads this text as: select, insert.": the statement types the server's own parser reported.
fn reads_as(types: &[culprit_core::ServerStatement]) -> String {
    let labels: Vec<&str> = types.iter().map(|s| s.label.as_str()).collect();
    t!("engine.execution.reads_as", types = labels.join(", ").to_lowercase())
}

/// Explain Analyze executes the statement. On production it only does that for a statement Culprit's classifier proves
/// reads (SQL Server has no read-only transactions, so the classifier is the whole guard there); a write is never
/// executed just to measure it.
fn guard_execution_in(
    info: &ConnectionInfo,
    sql: &str,
    executes: bool,
    engine: culprit_core::ResolvedEngine,
) -> Result<()> {
    if !executes || !info.environment.is_production() || culprit_core::sql::reads_only_for_grammar(sql, engine) {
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
    query: Option<(&culprit_core::QueryStat, culprit_core::engines::ReadUnit)>,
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

impl crate::Workspace {
    /// Fetch and present a query plan without discarding its checked acquisition context.
    pub async fn query_plan_for_display(
        &self,
        name: &str,
        query_id: &str,
        plan_id: Option<&str>,
    ) -> Result<PreparedPlan> {
        let execution = self.execution_service();
        let route = execution.connections.saved_route(name)?;
        execution.query_plan_for_display_on(&route, query_id, plan_id).await
    }

    /// The last actual plan with its independently retained execution presentation.
    pub async fn last_actual_plan_for_display(
        &self,
        name: &str,
        query_id: &str,
        plan_id: Option<&str>,
    ) -> Result<PreparedPlan> {
        let execution = self.execution_service();
        let route = execution.connections.saved_route(name)?;
        execution.last_actual_plan_for_display_on(&route, query_id, plan_id).await
    }

    /// Capture the saved route and exact ordered statements before the editor asks for consent.
    pub fn prepare_run_approval(&self, name: &str, statements: &[String]) -> Result<Option<String>> {
        let execution = self.execution_service();
        let route = execution.connections.saved_route(name)?;
        let (info, engine) = execution.connections.connection_at_route_in(&route, execution.reports.roster)?;
        let needs_approval = info.environment.is_production()
            && engine.spec().abilities().writes
            && statements.iter().any(|sql| {
                let check = culprit_core::sql::check_for_grammar(sql, engine);
                !check.reads_only && check.problem.is_none()
            });
        if !needs_approval {
            return Ok(None);
        }
        execution.connections.require_current_route(&route)?;
        self.run_approvals.issue(&route, statements).map(Some)
    }

    /// Run one editor statement after consuming its approval. The next batch step gets a fresh token on success.
    pub async fn run_editor_statement(
        &self,
        name: &str,
        sql: &str,
        limit: usize,
        token: Option<&str>,
    ) -> Result<(ResultSet, Option<String>)> {
        let execution = self.execution_service();
        let Some(token) = token else {
            return execution.run_with_immediate_consent(name, sql, limit, false, |result| Ok((result, None))).await;
        };
        let route = execution.connections.saved_route(name).map_err(|_| approval::refused())?;
        let approved = self.run_approvals.consume(&route, token, sql)?;
        execution
            .run_and_publish(&route, sql, limit, true, approval::refused, |result| {
                let next = self.run_approvals.next(approved).map_err(|_| approval::continuation_failed())?;
                Ok((result, next))
            })
            .await
    }
}

#[cfg(test)]
fn guard_execution(info: &ConnectionInfo, sql: &str, executes: bool, _confirmed: bool) -> Result<()> {
    guard_execution_in(info, sql, executes, culprit_portable_roster::builtin_roster().require(&info.engine)?)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn one_preview_per_workspace_is_enforced_before_opening_another_connection() {
        let home = std::env::temp_dir().join(format!("culprit-preview-gate-{}", std::process::id()));
        let ws = crate::Workspace::open_in(&home, std::sync::Arc::new(culprit_portable_roster::builtin_roster()));
        let options = culprit_core::TablePreviewOptions {
            schema: "public".into(),
            table: "orders".into(),
            filter: None,
            order: None,
            limit: 100,
        };
        let permit = ws.previews.try_acquire().unwrap();
        let error = ws.preview_table("missing", &options).await.unwrap_err();
        assert_eq!(error.message, "A table preview is already running");
        drop(permit);
        assert_eq!(ws.preview_table("missing", &options).await.unwrap_err().code, ErrorCode::NotFound);
        let _ = std::fs::remove_dir_all(home);
    }
    use culprit_core::{AuthKind, EngineId, Environment, ServerStatement};

    fn info(engine: EngineId, environment: Environment) -> ConnectionInfo {
        ConnectionInfo {
            save_warning: None,
            security: None,
            name: "shop".into(),
            engine,
            environment,
            host: "db.example.com".into(),
            port: None,
            database: None,
            user: None,
            auth: AuthKind::Password,
            has_secret: true,
            display: String::new(),
            last_report: None,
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
        assert!(guard_execution(&prod, "SELECT * FROM t", true, true).is_ok());
        assert!(guard_execution(&prod, "SELECT * FROM t", true, false).is_ok());
        assert!(guard_execution(&prod, "DELETE FROM t", true, true).is_err());
        assert!(guard_execution(&prod, "SELECT 1; DELETE FROM t", true, true).is_err());
        assert!(guard_execution(&prod, "SELECT * INTO copy FROM t", true, true).is_err());
        // Estimated plans don't execute, so they are never gated.
        assert!(guard_execution(&prod, "DELETE FROM t", false, false).is_ok());
        let dev = info(engine_ids::POSTGRES, Environment::Development);
        assert!(guard_execution(&dev, "DELETE FROM t", true, false).is_ok());
    }
}
