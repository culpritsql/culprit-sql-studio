//! Sharing and the verify loop on top of the workspace: compare plans with what the latest scan knows, export findings,
//! reports, plans and comparisons, and check whether fixes worked.

use crate::plan_io;
#[cfg(test)]
use culprit_core::engine_ids;
use culprit_core::engines::PlanView;
use culprit_core::{Error, Plan, Result, SnapshotOptions, Verification, compare_reports, t};
use culprit_plans::PlanReadError;
use culprit_plans::{CompareCatalog, CompareCatalogs, PlanDiff};

use crate::Workspace;
use crate::connection::SavedRoute;
use crate::export::{self, ExportFile, ExportFormat, ExportOptions};

/// Select the stored operand. The associated wire plan can check selection drift and supply redacted presentation.
#[derive(Clone, Debug, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PlanComparisonSource {
    pub connection: String,
    pub report_id: String,
    pub query_id: String,
    pub plan_id: Option<String>,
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
        let execution = self.execution_service();
        let route = execution.connections.saved_route(connection)?;
        execution.connections.require_current_route(&route)?;
        let captured = route.clone();
        let report = execution.reports.background(move |reports| reports.latest_comparison_report(&captured)).await?;
        let selected = execution.select_query_plan_on(&route, report.as_ref(), query_id, plan_id).await?;
        let operand = if selected.from_report {
            let report = report.ok_or(culprit_core::EngineRefusal::InvalidSource)?;
            let source = PlanComparisonSource {
                connection: connection.into(),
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
        sources: [Option<&PlanComparisonSource>; 2],
        preserve_operands: bool,
        render: impl FnOnce([PlanView<'_>; 2], CompareCatalogs<'_>) -> Result<T>,
    ) -> Result<T> {
        let connections = self.connection_service();
        let a_route =
            sources[0].map(|source| connections.optional_saved_route(&source.connection)).transpose()?.flatten();
        let same_alias = sources[0].zip(sources[1]).is_some_and(|(a, b)| a.connection == b.connection);
        let b_route = if same_alias {
            a_route.clone()
        } else {
            sources[1].map(|source| connections.optional_saved_route(&source.connection)).transpose()?.flatten()
        };
        let load = |source: &PlanComparisonSource, route: Option<&SavedRoute>| {
            self.report_service().comparison_snapshot(&source.connection, &source.report_id, route, Some(source))
        };
        let mut first = sources[0].map(|source| load(source, a_route.as_ref())).transpose()?;
        let same_report =
            sources[0].zip(sources[1]).is_some_and(|(a, b)| a.connection == b.connection && a.report_id == b.report_id);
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
        let invalid = || Error::from(culprit_core::EngineRefusal::InvalidSource);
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
        sources: [Option<&PlanComparisonSource>; 2],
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
    ) -> Result<ExportFile> {
        culprit_plans::export_plan_in(
            plan.wire(),
            title,
            format,
            options,
            &export::exported_at(),
            plan_io::scope(self.roster()),
        )
    }

    /// Export a comparison computed from these plans and their separately selected catalogs.
    pub fn export_diff_in(
        &self,
        before: (PlanView<'_>, &str),
        after: (PlanView<'_>, &str),
        sources: [Option<&PlanComparisonSource>; 2],
        format: ExportFormat,
        options: &ExportOptions,
    ) -> Result<ExportFile> {
        self.export_diff_from_plans((before.0.wire(), before.1), (after.0.wire(), after.1), sources, format, options)
    }

    pub fn export_diff_from_plans(
        &self,
        before: (&Plan, &str),
        after: (&Plan, &str),
        sources: [Option<&PlanComparisonSource>; 2],
        format: ExportFormat,
        options: &ExportOptions,
    ) -> Result<ExportFile> {
        self.with_comparison_catalogs([before.0, after.0], sources, options.redact, |[a, b], catalogs| {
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
    ) -> Result<ExportFile> {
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
        Ok(file)
    }

    fn require_comparison_routes(&self, operands: &[ComparisonOperand<'_>; 2]) -> Result<()> {
        let connections = self.connection_service();
        for route in operands.iter().filter_map(ComparisonOperand::route) {
            connections.require_current_route(route)?;
        }
        Ok(())
    }

    /// A finding from the latest scan as Markdown (for a PR) or a self-contained HTML page.
    pub fn export_finding(
        &self,
        name: &str,
        id: &str,
        format: ExportFormat,
        options: &ExportOptions,
    ) -> Result<ExportFile> {
        let (report, index) = self
            .select_from_latest(name, None, |report| finding_index(report, name, id))?
            .ok_or_else(|| not_scanned(name))?;
        finding_export(&report, self.roster(), index, format, options)
    }

    /// Export from the exact report displayed by a client. Stable finding IDs do not select a population or window.
    pub fn export_finding_at(
        &self,
        name: &str,
        report_id: &str,
        id: &str,
        format: ExportFormat,
        options: &ExportOptions,
    ) -> Result<ExportFile> {
        let (report, index) = self.select_from_report_at(name, report_id, |report| finding_index(report, name, id))?;
        finding_export(&report, self.roster(), index, format, options)
    }

    /// Every finding of the latest scan.
    pub fn export_report(&self, name: &str, format: ExportFormat, options: &ExportOptions) -> Result<ExportFile> {
        let report = self.latest_report(name, None)?.ok_or_else(|| not_scanned(name))?;
        let report = crate::resolve_report(&report, self.roster())?;
        Ok(match format {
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
        })
    }

    /// A plan of a query from the latest scan, with the original plan text when the engine keeps it (Query Store).
    pub async fn export_query_plan(
        &self,
        name: &str,
        query_id: &str,
        plan_id: Option<&str>,
        format: ExportFormat,
        options: &ExportOptions,
    ) -> Result<ExportFile> {
        self.export_selected_query_plan(name, query_id, plan_id, None, format, options).await
    }

    /// Export the plan selected from this exact report, including its native query/plan and workload context.
    pub async fn export_query_plan_at(
        &self,
        name: &str,
        report_id: &str,
        query_id: &str,
        plan_id: Option<&str>,
        format: ExportFormat,
        options: &ExportOptions,
    ) -> Result<ExportFile> {
        self.export_selected_query_plan(name, query_id, plan_id, Some(report_id), format, options).await
    }

    async fn export_selected_query_plan(
        &self,
        name: &str,
        query_id: &str,
        plan_id: Option<&str>,
        report_id: Option<&str>,
        format: ExportFormat,
        options: &ExportOptions,
    ) -> Result<ExportFile> {
        let (plan, policy) = self.execution_service().query_plan_at_in(name, query_id, plan_id, report_id).await?;
        let view = PlanView::open(&plan, policy)?;
        let title = match plan_id {
            Some(id) => t!("engine.share.plan_of_query_id", plan = id, query = query_id),
            None => t!("engine.share.plan_of_query", query = query_id),
        };
        self.export_plan_in(view, &title, format, options)
    }

    /// Re-scan `name` with the same window as its latest scan and compare, finding by finding. `ids` empty checks every
    /// finding the earlier scan had.
    pub async fn verify(&self, name: &str, ids: &[String]) -> Result<Verification> {
        let route = self.verification_route(name, None)?;
        Box::pin(self.verify_on(&route, ids, true)).await?.0.map(|verified| verified.verification)
    }

    /// Re-scan and compare the exact saved report's native population and window, without a default-report fallback.
    pub async fn verify_at(&self, name: &str, report_id: &str, ids: &[String]) -> Result<Verification> {
        let route = self.verification_route(name, Some(report_id))?;
        Box::pin(self.verify_observation_on(&route, Some(report_id), ids, true))
            .await?
            .0
            .map(|verified| verified.verification)
    }

    fn verification_route(&self, name: &str, report_id: Option<&str>) -> Result<crate::connection::SavedRoute> {
        self.connection_service().saved_route(name).map_err(|error| {
            if error.code == culprit_core::ErrorCode::NotFound {
                report_id.map_or_else(|| verify_unscanned(name), |id| crate::reporting::no_saved_report_id(name, id))
            } else {
                error
            }
        })
    }

    pub(crate) async fn verify_on(
        &self,
        route: &crate::connection::SavedRoute,
        ids: &[String],
        allows_original: bool,
    ) -> Result<(Result<crate::agent::AgentVerification>, crate::connection::SavedRoute)> {
        Box::pin(self.verify_observation_on(route, None, ids, allows_original)).await
    }

    async fn verify_observation_on(
        &self,
        route: &crate::connection::SavedRoute,
        report_id: Option<&str>,
        ids: &[String],
        allows_original: bool,
    ) -> Result<(Result<crate::agent::AgentVerification>, crate::connection::SavedRoute)> {
        let connections = self.connection_service();
        connections.require_current_route(route)?;
        let name = route.name.as_str();
        let selection = route.clone();
        let report_id = report_id.map(str::to_owned);
        let before = self
            .report_service()
            .background(move |reports| {
                Ok(reports.report_on(&selection, report_id.as_deref(), None, None)?.map(Box::new))
            })
            .await?
            .ok_or_else(|| verify_unscanned(name))?;
        let mut options = before.snapshot.options.clone().unwrap_or_else(SnapshotOptions::default);
        if let Some(population) = before.snapshot.workload.as_ref().and_then(|workload| workload.population.clone()) {
            options.workload_population = Some(population);
        }
        let observation = self.begin_provider_read(culprit_core::ProviderReadKind::Scan)?;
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
                let findings = before.findings.iter().chain(&after.requested.findings);
                let masker = self.identity_masker_for_route(route).with_findings(findings.clone());
                let masked_finding_ids: std::collections::BTreeMap<String, String> = findings
                    .clone()
                    .map(|finding| {
                        (
                            finding.id.to_string(),
                            crate::presentation::mask::mask_finding_id_for_redaction(finding, &masker),
                        )
                    })
                    .collect();
                let resolved_ids: Vec<String> = ids
                    .iter()
                    .map(|requested| {
                        crate::presentation::mask::unique_finding_match(
                            findings.clone(),
                            requested,
                            allows_original,
                            &masker,
                        )
                        .map(|(_, finding)| finding.id.to_string())
                        .unwrap_or_else(|| if allows_original { requested.clone() } else { "[unknown]".to_owned() })
                    })
                    .collect();
                crate::run_blocking(move || {
                    Ok(crate::agent::AgentVerification {
                        verification: compare_reports(before.as_ref(), after.requested.as_ref(), &resolved_ids),
                        masked_finding_ids,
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
    roster: &culprit_core::Roster,
    index: usize,
    format: ExportFormat,
    options: &ExportOptions,
) -> Result<ExportFile> {
    let finding = &report.findings[index];
    let report = crate::resolve_report(report, roster)?;
    export::finding_file_in(&report, finding, format, options)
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
    Error::not_found(t!("engine.execution.no_query", query = &source.query_id, name = &source.connection))
}

pub(crate) fn comparison_plan_missing(source: &PlanComparisonSource) -> Error {
    match &source.plan_id {
        Some(id) => Error::not_found(t!("engine.execution.no_stored_plan", plan = id, query = &source.query_id)),
        None => culprit_core::EngineRefusal::InvalidSource.into(),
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

#[cfg(test)]
mod context_tests {
    use super::*;

    #[test]
    fn scoped_comparison_uses_each_plans_owner() {
        let dir = tempfile::tempdir().unwrap();
        let workspace = Workspace::open_in(dir.path(), std::sync::Arc::new(culprit_portable_roster::builtin_roster()));
        let before = crate::fixture_admission::parse_plan_fixture(
            r#"{"Plan":{"Node Type":"Seq Scan","Relation Name":"orders"}}"#,
        )
        .unwrap();
        let after = crate::fixture_admission::parse_plan_fixture("QUERY PLAN\n`--SCAN orders").unwrap();
        assert_ne!(before.engine, after.engine);
        let before_view = workspace.plan_view(&before).unwrap();
        let after_view = workspace.plan_view(&after).unwrap();
        assert_eq!((before_view.id(), after_view.id()), (before.engine.clone(), after.engine.clone()));
        let expected = crate::fixture_admission::fixture_plan_diff(&before, "Before", &after, "After");
        let scoped = workspace.diff_plans_in(before_view, "Before", after_view, "After", [None; 2]).unwrap();
        assert_eq!(serde_json::to_vec(&expected).unwrap(), serde_json::to_vec(&scoped).unwrap());
        assert!(!scoped.comparable);
        assert!(scoped.cost_ratio.is_none());
        assert!(scoped.headlines[0].contains("different engines"));
    }

    fn comparison_plan() -> Plan {
        crate::fixture_admission::parse_plan_fixture(
            r#"[{"Plan":{"Node Type":"Seq Scan","Schema":"public","Relation Name":"orders","Total Cost":12.5,"Plan Rows":1,"Actual Rows":2000,"Actual Loops":1,"Actual Total Time":25}}]"#,
        )
        .unwrap()
    }

    #[test]
    fn selected_comparison_context_propagates_owner_and_read_refusals() {
        let dir = tempfile::tempdir().unwrap();
        let roster = culprit_portable_roster::builtin_subset(&[engine_ids::POSTGRES]).unwrap();
        let workspace = Workspace::open_in(dir.path(), std::sync::Arc::new(roster));
        let report: culprit_core::Report =
            serde_json::from_str(include_str!("../../../fixtures/mssql-demo.report.json")).unwrap();
        let connection = &report.snapshot.connection;
        crate::reports::save(&workspace.paths().reports_dir(connection), &report).unwrap();
        let expected: Error = culprit_core::EngineRefusal::UnknownEngine { tag: "mssql".into() }.into();

        let plan = comparison_plan();
        let view = workspace.plan_view(&plan).unwrap();
        let source = PlanComparisonSource {
            connection: connection.clone(),
            report_id: report.snapshot.id.clone(),
            query_id: report.snapshot.queries().iter().find(|row| row.plan.is_some()).unwrap().id.clone(),
            plan_id: None,
        };
        let error = workspace.diff_plans_in(view, "Before", view, "After", [Some(&source), None]).unwrap_err();
        assert_eq!(serde_json::to_value(error).unwrap(), serde_json::to_value(expected).unwrap());
        let full = Workspace::open_in(dir.path(), std::sync::Arc::new(culprit_portable_roster::builtin_roster()));
        for workspace in [&workspace, &full] {
            let absent = PlanComparisonSource { query_id: "missing-query".into(), ..source.clone() };
            let error = workspace
                .diff_plans_in(
                    workspace.plan_view(&plan).unwrap(),
                    "Before",
                    workspace.plan_view(&plan).unwrap(),
                    "After",
                    [Some(&absent), None],
                )
                .unwrap_err();
            assert_eq!(error.code, culprit_core::ErrorCode::NotFound);
            assert!(error.message.contains("missing-query"));
            let absent = PlanComparisonSource { plan_id: Some("missing-plan".into()), ..source.clone() };
            let error = workspace
                .diff_plans_in(
                    workspace.plan_view(&plan).unwrap(),
                    "Before",
                    workspace.plan_view(&plan).unwrap(),
                    "After",
                    [Some(&absent), None],
                )
                .unwrap_err();
            assert_eq!(error.code, culprit_core::ErrorCode::NotFound);
            assert!(error.message.contains("missing-plan"));
        }
        let missing = PlanComparisonSource { report_id: "missing".into(), ..source };
        let error = workspace.diff_plans_in(view, "Before", view, "After", [Some(&missing), None]).unwrap_err();
        assert_eq!(error.code, culprit_core::ErrorCode::NotFound);
    }

    #[test]
    fn comparison_statistics_are_attached_only_to_the_selected_side() {
        culprit_core::i18n::scope("en", || {
            let dir = tempfile::tempdir().unwrap();
            let workspace =
                Workspace::open_in(dir.path(), std::sync::Arc::new(culprit_portable_roster::builtin_roster()));
            let mut report: culprit_core::Report =
                serde_json::from_str(include_str!("../../../fixtures/pg-demo.report.json")).unwrap();
            report.snapshot.statistics = vec![culprit_core::model::StatisticsInfo {
                schema: "public".into(),
                table: "orders".into(),
                name: "orders_status_idx".into(),
                last_updated: None,
                rows: Some(1000.0),
                rows_sampled: None,
                modifications: Some(500.0),
                auto_created: false,
            }];
            let before = comparison_plan();
            let query = &mut report.snapshot.workload.as_mut().unwrap().queries[0];
            query.plan = Some(before.clone());
            let source = PlanComparisonSource {
                connection: report.snapshot.connection.clone(),
                report_id: report.snapshot.id.clone(),
                query_id: query.id.clone(),
                plan_id: None,
            };
            crate::reports::save(&workspace.paths().reports_dir(&source.connection), &report).unwrap();

            let mut unrelated = before.clone();
            unrelated
                .edit_portable(|plan_fields| {
                    plan_fields.total_cost += 1.0;
                    Ok(())
                })
                .unwrap();
            let bad_before = workspace.plan_view(&unrelated).unwrap();
            let valid = workspace.plan_view(&before).unwrap();
            assert!(workspace.diff_plans_in(bad_before, "Before", valid, "After", [Some(&source), None]).is_err());
            let snapshot = workspace
                .report_service()
                .comparison_snapshot(&source.connection, &source.report_id, None, None)
                .unwrap();
            let acquired = required_comparison_plan(&snapshot, &source).unwrap();
            // The report writer omits the derived plan view. Every retained field is still present.
            let mut retained = before.clone();
            retained
                .edit_portable(|plan_fields| {
                    plan_fields.view = None;
                    Ok(())
                })
                .unwrap();
            assert_eq!(serde_json::to_value(acquired).unwrap(), serde_json::to_value(&retained).unwrap());

            for second_owner in [engine_ids::POSTGRES, engine_ids::MSSQL] {
                let after = crate::fixture_admission::plan_with_owner(&before, second_owner);
                let diff = workspace
                    .diff_plans_in(
                        workspace.plan_view(&before).unwrap(),
                        "Before",
                        workspace.plan_view(&after).unwrap(),
                        "After",
                        [Some(&source), None],
                    )
                    .unwrap();
                let mut estimates = diff.scenarios.iter().filter(|s| s.kind == culprit_plans::ScenarioKind::Estimates);
                let before = estimates.find(|s| s.a.is_some()).unwrap();
                let after = diff
                    .scenarios
                    .iter()
                    .find(|s| s.kind == culprit_plans::ScenarioKind::Estimates && s.b.is_some())
                    .unwrap();
                let stale = "Statistics on orders are stale: 50% of the table changed since they were updated.";
                assert_eq!(before.detail.as_deref(), Some(stale));
                assert!(!after.detail.as_deref().unwrap().contains("Statistics on"), "{after:?}");
            }
        });
    }

    #[test]
    fn comparison_keeps_an_exact_report_after_alias_replacement() {
        culprit_core::i18n::scope("en", || {
            let dir = tempfile::tempdir().unwrap();
            let workspace =
                Workspace::open_in(dir.path(), std::sync::Arc::new(culprit_portable_roster::builtin_roster()));
            let mut first: culprit_core::Report =
                serde_json::from_str(include_str!("../../../fixtures/pg-demo.report.json")).unwrap();
            let a = comparison_plan();
            let b = a.clone();
            first.snapshot.statistics = vec![culprit_core::model::StatisticsInfo {
                schema: "public".into(),
                table: "orders".into(),
                name: "orders_stats".into(),
                last_updated: None,
                rows: Some(1000.0),
                rows_sampled: None,
                modifications: Some(500.0),
                auto_created: false,
            }];
            let write = |mut report: culprit_core::Report, plan| {
                let row = &mut report.snapshot.workload.as_mut().unwrap().queries[0];
                row.plan = Some(plan);
                let source = PlanComparisonSource {
                    connection: report.snapshot.connection.clone(),
                    report_id: report.snapshot.id.clone(),
                    query_id: row.id.clone(),
                    plan_id: None,
                };
                crate::reports::save(&workspace.paths().reports_dir(&source.connection), &report).unwrap();
                source
            };
            let mut second = first.clone();
            let source_a = write(first, a.clone());
            second.snapshot.server.database = "another_database".into();
            second.snapshot.identity.as_mut().unwrap().database.clone_from(&second.snapshot.server.database);
            second.snapshot.id = "20261122T123000.000Z".into();
            second.snapshot.taken_at = "2026-11-22T12:30:00Z".into();
            second.snapshot.statistics[0].modifications = Some(250.0);
            let source_b = write(second, b.clone());
            let [a_view, b_view] = [workspace.plan_view(&a).unwrap(), workspace.plan_view(&b).unwrap()];
            for ([a, b], [left, right], expected) in [
                ([a_view, b_view], [&source_a, &source_b], [50, 25]),
                ([b_view, a_view], [&source_b, &source_a], [25, 50]),
            ] {
                let difference = workspace.diff_plans_in(a, "Before", b, "After", [Some(left), Some(right)]).unwrap();
                for (left, percentage) in [true, false].into_iter().zip(expected) {
                    let scenario = difference
                        .scenarios
                        .iter()
                        .find(|scenario| {
                            scenario.kind == culprit_plans::ScenarioKind::Estimates
                                && if left { scenario.a.is_some() } else { scenario.b.is_some() }
                        })
                        .unwrap();
                    assert_eq!(scenario.detail.as_deref(), Some(
                        format!("Statistics on orders are stale: {percentage}% of the table changed since they were updated.").as_str()
                    ));
                }
            }

            let snapshot = workspace
                .report_service()
                .comparison_snapshot(&source_a.connection, &source_a.report_id, None, None)
                .unwrap();
            let checked = crate::resolve_snapshot(&snapshot, workspace.roster()).unwrap();
            let plan = comparison_row(&snapshot, &source_a).unwrap().plan.as_ref().unwrap();
            let recorded = workspace.plan_view(plan).unwrap();
            let catalog = culprit_core::analysis::plan_catalog::compare_catalog_in(recorded, checked).unwrap();
            let expected: Error = culprit_core::EngineRefusal::InvalidSource.into();
            let refusal = crate::plan_io::compare(
                (recorded.wire(), "Before"),
                (b_view.wire(), "After"),
                CompareCatalogs::new(Some(catalog.clone()), Some(catalog)),
                workspace.roster(),
            )
            .unwrap_err();
            assert_eq!(refusal.message, expected.message);
        });
    }

    #[test]
    fn replacing_a_report_cannot_share_catalogs_across_acquired_revisions() {
        culprit_core::i18n::scope("en", || {
            let directory = tempfile::tempdir().unwrap();
            let workspace =
                Workspace::open_in(directory.path(), std::sync::Arc::new(culprit_portable_roster::builtin_roster()));
            let mut report: culprit_core::Report =
                serde_json::from_str(include_str!("../../../fixtures/pg-demo.report.json")).unwrap();
            let before = comparison_plan();
            let mut after = before.clone();
            after
                .edit_portable(|plan_fields| {
                    plan_fields.root.est_rows = 2000.0;
                    Ok(())
                })
                .unwrap();
            let rows = &mut report.snapshot.workload.as_mut().unwrap().queries;
            rows[0].plan = Some(before);
            rows[1].plan = Some(after);
            let ids = [rows[0].id.clone(), rows[1].id.clone()];
            let connection = report.snapshot.connection.clone();
            workspace
                .add_connection(crate::NewConnection {
                    name: connection.clone(),
                    input: "postgres://reader@reports.invalid/demo".into(),
                    auth: Some(culprit_core::AuthKind::NONE),
                    ..Default::default()
                })
                .unwrap();
            let route = workspace.connection_service().saved_route(&connection).unwrap();
            let saved = workspace.paths().reports_dir(&route.stored.id);
            report.snapshot.statistics = vec![culprit_core::model::StatisticsInfo {
                schema: "public".into(),
                table: "orders".into(),
                name: "orders_stats".into(),
                rows: Some(1000.0),
                modifications: Some(500.0),
                rows_sampled: None,
                last_updated: None,
                auto_created: false,
            }];
            crate::reports::save(&saved, &report).unwrap();
            let acquire = |query: &str| {
                let source = PlanComparisonSource {
                    connection: connection.clone(),
                    report_id: report.snapshot.id.clone(),
                    query_id: query.into(),
                    plan_id: None,
                };
                let snapshot = workspace
                    .report_service()
                    .comparison_snapshot(&connection, &source.report_id, Some(&route), None)
                    .unwrap();
                SelectedPlanComparison {
                    route: route.clone(),
                    operand: SelectedOperand::Report { source, snapshot: Box::new(snapshot) },
                }
            };
            let first = acquire(&ids[0]);
            let original_second = acquire(&ids[1]);
            // Replace the exact report without changing its id, database identity or clock.
            report.snapshot.statistics[0].modifications = Some(250.0);
            crate::reports::save(&saved, &report).unwrap();
            let replaced_second = acquire(&ids[1]);
            let compare = |second: &SelectedPlanComparison| {
                workspace
                    .diff_comparison_operands(
                        [ComparisonOperand::Selected(&first), ComparisonOperand::Selected(second)],
                        ["Before", "After"],
                    )
                    .unwrap()
            };
            let detail = |diff: PlanDiff| {
                diff.scenarios
                    .into_iter()
                    .find(|s| s.kind == culprit_plans::ScenarioKind::Estimates && s.a.is_some() && s.b.is_some())
                    .unwrap()
                    .detail
                    .unwrap()
            };
            assert_eq!(
                detail(compare(&original_second)),
                "Statistics on orders are stale: 50% of the table changed since they were updated. The two plans may have been compiled before and after an update."
            );
            assert_eq!(
                detail(compare(&replaced_second)),
                "Different row estimates lead the optimizer to different joins and access paths. They come from different parameter values, newer statistics or a different estimator."
            );
        });
    }

    #[test]
    fn comparisons_refuse_a_foreign_report_or_a_replaced_saved_route() {
        let directory = tempfile::tempdir().unwrap();
        let workspace =
            Workspace::open_in(directory.path(), std::sync::Arc::new(culprit_portable_roster::builtin_roster()));
        workspace
            .add_connection(crate::NewConnection {
                name: "saved".into(),
                input: "postgres://reader@reports.invalid/demo".into(),
                auth: Some(culprit_core::AuthKind::NONE),
                ..Default::default()
            })
            .unwrap();
        let route = workspace.connection_service().saved_route("saved").unwrap();
        let mut report: culprit_core::Report =
            serde_json::from_str(include_str!("../../../fixtures/pg-demo.report.json")).unwrap();
        let mut foreign: culprit_core::Report =
            serde_json::from_str(include_str!("../../../fixtures/mssql-demo.report.json")).unwrap();
        // The valid report written below must advance the saved route's latest pointer.
        foreign.snapshot.taken_at = "2026-10-10T12:00:00Z".into();
        foreign.snapshot.id = "20261010T120000.000Z".into();
        let plan = comparison_plan();
        let save = |report: &mut culprit_core::Report, stored_id| {
            report.snapshot.connection = "saved".into();
            crate::reports::save(&workspace.paths().reports_dir(stored_id), report).unwrap();
        };
        save(&mut foreign, &route.stored.id);
        let error = workspace.report_service().latest_comparison_report(&route).err().unwrap();
        let expected: Error = culprit_core::EngineRefusal::InvalidSource.into();
        assert_eq!(error.message, expected.message);

        save(&mut report, &route.stored.id);
        let mut replacement = route.stored.clone();
        replacement.id = crate::store::new_connection_id().unwrap();
        report.snapshot.server.database = "replacement".into();
        save(&mut report, &replacement.id);
        let writer = crate::store::Store::new(workspace.paths());
        crate::reporting::comparison_read_test::replace_once(move || writer.put("saved", replacement).unwrap());
        let selected = workspace.report_service().latest_comparison_report(&route).unwrap().unwrap();
        assert_eq!(selected.snapshot.id, report.snapshot.id);
        assert_ne!(selected.snapshot.server.database, "replacement");
        let operand = SelectedPlanComparison { route, operand: SelectedOperand::Provider(Box::new(plan.clone())) };
        let pair = [ComparisonOperand::Selected(&operand), ComparisonOperand::Submitted(&plan)];
        let error = workspace.diff_comparison_operands(pair, ["Before", "After"]).unwrap_err();
        assert_eq!(error.message, culprit_core::SessionActionTarget::changed().message);
    }

    #[test]
    fn redacted_comparison_keeps_both_parent_documents_without_catalog_wording() {
        culprit_core::i18n::scope("en", || {
            let dir = tempfile::tempdir().unwrap();
            let workspace =
                Workspace::open_in(dir.path(), std::sync::Arc::new(culprit_portable_roster::builtin_roster()));
            let mut report: culprit_core::Report =
                serde_json::from_str(include_str!("../../../fixtures/pg-demo.report.json")).unwrap();
            report.snapshot.statistics = vec![culprit_core::model::StatisticsInfo {
                schema: "public".into(),
                table: "orders".into(),
                name: "orders_stats".into(),
                last_updated: None,
                rows: Some(1000.0),
                rows_sampled: None,
                modifications: Some(500.0),
                auto_created: false,
            }];
            let a = comparison_plan();
            let b = crate::fixture_admission::parse_plan_fixture(
                r#"{"Plan":{"Node Type":"Seq Scan","Schema":"public","Relation Name":"orders","Total Cost":13,"Plan Rows":2000,"Actual Rows":2000,"Actual Loops":1,"Actual Total Time":26}}"#,
            ).unwrap();
            let rows = &mut report.snapshot.workload.as_mut().unwrap().queries;
            rows[0].plan = Some(a.clone());
            rows[1].plan = Some(b.clone());
            let [first_id, second_id] = [rows[0].id.clone(), rows[1].id.clone()];
            let source = |query_id| PlanComparisonSource {
                connection: report.snapshot.connection.clone(),
                report_id: report.snapshot.id.clone(),
                query_id,
                plan_id: None,
            };
            let first = source(first_id);
            let second = source(second_id);
            crate::reports::save(&workspace.paths().reports_dir(&first.connection), &report).unwrap();

            let [a_view, b_view] = [workspace.plan_view(&a).unwrap(), workspace.plan_view(&b).unwrap()];
            let scoped =
                workspace.diff_plans_in(a_view, "Before", b_view, "After", [Some(&first), Some(&second)]).unwrap();
            assert!(scoped.scenarios.iter().any(|scenario| {
                scenario.detail.as_deref().is_some_and(|s| s.contains("Statistics on orders are stale"))
            }));

            workspace
                .with_comparison_catalogs([&a, &b], [Some(&first), Some(&second)], true, |[a, b], catalogs| {
                    for (format, parent_digest) in [
                        (ExportFormat::Markdown, "f20c5c2f583c02ba575d288d809e985f1265cab8bd608dbb3f2fd758a78b4ba0"),
                        (ExportFormat::Html, "540d795e14fb325dbff8e77ce7751cc8d8a2e6deb2e20df3f3f634f01bfdde60"),
                    ] {
                        let safe = ExportOptions::default();
                        let expected = culprit_plans::export::export_diff_in(
                            (a.wire(), "Before"),
                            (b.wire(), "After"),
                            CompareCatalogs::default(),
                            format,
                            &safe,
                            "2026-10-01T00:00:00Z",
                            plan_io::scope(workspace.roster()),
                        )?;
                        let actual = culprit_plans::export::export_diff_in(
                            (a.wire(), "Before"),
                            (b.wire(), "After"),
                            catalogs.clone(),
                            format,
                            &safe,
                            "2026-10-01T00:00:00Z",
                            plan_io::scope(workspace.roster()),
                        )?;
                        assert!(!expected.contents.contains("Statistics on orders are stale"));
                        assert_eq!(actual.contents.as_bytes(), expected.contents.as_bytes(), "{format:?}");
                        assert_eq!(culprit_core::telemetry::digest(actual.contents.as_bytes()), parent_digest);
                    }
                    Ok(())
                })
                .unwrap();
            let raw = ExportOptions { redact: false, ..Default::default() };
            for format in [ExportFormat::Markdown, ExportFormat::Html] {
                let unredacted = workspace
                    .export_diff_in((a_view, "Before"), (b_view, "After"), [Some(&first), Some(&second)], format, &raw)
                    .unwrap();
                assert!(unredacted.contents.contains("Statistics on orders are stale"));
            }
        });
    }

    #[test]
    fn redacted_native_comparison_keeps_the_submitted_plan_without_original_text() {
        culprit_core::i18n::scope("en", || {
            let directory = tempfile::tempdir().unwrap();
            let workspace =
                Workspace::open_in(directory.path(), std::sync::Arc::new(culprit_portable_roster::builtin_roster()));
            let mut report: culprit_core::Report =
                serde_json::from_str(include_str!("../../../fixtures/mssql-demo.report.json")).unwrap();
            let native = [
                include_str!("../tests/insights/mssql-grant.sqlplan"),
                include_str!("../tests/insights/mssql-parallel.sqlplan"),
            ]
            .map(|xml| crate::fixture_admission::parse_plan_fixture(xml).unwrap());
            let [before, after] = native.clone().map(|mut plan| {
                plan.edit_portable(|plan_fields| {
                    plan_fields.raw = None;
                    Ok(())
                })
                .unwrap();
                plan
            });
            let rows = &mut report.snapshot.workload.as_mut().unwrap().queries;
            let ids = [rows[0].id.clone(), rows[1].id.clone()];
            for (row, plan) in rows.iter_mut().zip(native) {
                assert!(plan.raw.is_some());
                row.plan = Some(plan);
            }
            let [left, right] = ids.map(|query_id| PlanComparisonSource {
                connection: report.snapshot.connection.clone(),
                report_id: report.snapshot.id.clone(),
                query_id,
                plan_id: None,
            });
            crate::reports::save(&workspace.paths().reports_dir(&left.connection), &report).unwrap();
            workspace
                .with_comparison_catalogs([&before, &after], [Some(&left), Some(&right)], true, |[a, b], catalogs| {
                    assert!(a.wire().raw.is_none() && b.wire().raw.is_none());
                    for (format, parent_digest) in [
                        (ExportFormat::Markdown, "bd740e9eeb795348e7f62fefdb70f06a7988e03a4eca8765d0d4fd2086be3eba"),
                        (ExportFormat::Html, "ab6bae505bc6b83930d31678374c4ab19bbc58e5f12121d50bd3abbaa4975086"),
                    ] {
                        let file = culprit_plans::export::export_diff_in(
                            (a.wire(), "Before"),
                            (b.wire(), "After"),
                            catalogs.clone(),
                            format,
                            &ExportOptions::default(),
                            "2026-10-01T00:00:00Z",
                            plan_io::scope(workspace.roster()),
                        )?;
                        assert!(!file.contents.contains("OPTION ("));
                        if matches!(format, ExportFormat::Html) {
                            assert!(file.contents.contains("….[shop].[orders].[customer_id]"));
                            assert!(!file.contents.contains("culprit_demo"));
                        }
                        assert_eq!(
                            culprit_core::telemetry::digest(file.contents.as_bytes()),
                            parent_digest,
                            "{format:?}"
                        );
                    }
                    Ok(())
                })
                .unwrap();
        });
    }

    #[test]
    fn comparisons_read_prepared_statistics_without_replaying_retained_evidence() {
        let dir = std::env::temp_dir().join(format!("culprit-compare-context-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let workspace = Workspace::open_in(&dir, std::sync::Arc::new(culprit_portable_roster::builtin_roster()));
        let mut report: culprit_core::Report =
            serde_json::from_str(include_str!("../../../fixtures/mssql-demo.report.json")).unwrap();
        assert!(!report.snapshot.statistics.is_empty(), "the comparison must retain actual prepared statistics");
        report.evidence = Some(culprit_core::ReportEvidence {
            input: Box::new(report.snapshot.clone()),
            collected: None,
            recorded_changes: vec![],
        });
        let saved = workspace.paths().reports_dir(&report.snapshot.connection);
        crate::reports::save(&saved, &report).unwrap();
        let path = saved.join(format!("{}.json", report.snapshot.id));
        assert!(crate::reports::load(&path).is_ok());
        assert!(crate::reports::load_analysis_input(&path).is_ok());
        let mut value: serde_json::Value = serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
        let version = value["_culprit_store"]["version"].clone();
        assert!(version.is_number(), "the current writer supplies the encoding version");
        value["_culprit_store"]["input"]["changes"].as_array_mut().unwrap().push(serde_json::json!({
            "kind": "set", "path": ["statistics"], "value": "not-a-statistics-array"
        }));
        assert_eq!(value["_culprit_store"]["version"], version);
        assert_eq!(value["snapshot"]["statistics"], serde_json::to_value(&report.snapshot.statistics).unwrap());
        std::fs::write(&path, serde_json::to_vec(&value).unwrap()).unwrap();
        assert!(crate::reports::load(&path).is_err());
        assert!(crate::reports::load_analysis_input(&path).is_err());
        assert!(workspace.latest_report(&report.snapshot.connection, None).is_err());
        let snapshot = workspace
            .report_service()
            .comparison_snapshot(&report.snapshot.connection, &report.snapshot.id, None, None)
            .unwrap();
        assert_eq!(snapshot.taken_at, report.snapshot.taken_at);
        assert_eq!(
            serde_json::to_value(snapshot.statistics).unwrap(),
            serde_json::to_value(&report.snapshot.statistics).unwrap()
        );
        assert!(
            workspace.report_service().comparison_snapshot(&report.snapshot.connection, "missing", None, None).is_err()
        );
        std::fs::write(&path, "not a report").unwrap();
        assert!(
            workspace
                .report_service()
                .comparison_snapshot(&report.snapshot.connection, &report.snapshot.id, None, None)
                .is_err()
        );
        std::fs::remove_dir_all(dir).unwrap();
    }
}

#[cfg(test)]
mod finding_export_tests {
    use super::*;

    #[test]
    fn finding_file_names_are_built_from_fixed_check_identity() {
        let mut report: culprit_core::Report =
            serde_json::from_str(include_str!("../../../fixtures/mariadb-demo.report.json")).unwrap();
        let roster = culprit_portable_roster::builtin_roster();
        let title = r#"Observed SELECT "sample-marker" / café \ log"#;
        report.findings[0].title = title.into();
        let check_stem = culprit_plans::export::file_stem(&report.findings[0].check);
        let safe = ExportOptions::default();
        let raw = ExportOptions { redact: false, ..Default::default() };
        for (format, ext) in [(ExportFormat::Html, "html"), (ExportFormat::Markdown, "md")] {
            let builtin = finding_export(&report, &roster, 0, format, &safe).unwrap();
            assert_eq!(builtin.name, format!("{check_stem}.{ext}"));
        }
        // A plug-in can claim the check field of an actual built-in result.
        report.findings[0].id = culprit_model::FindingId::parse("external-check:orders").unwrap();
        for (format, ext) in [(ExportFormat::Html, "html"), (ExportFormat::Markdown, "md")] {
            let unredacted = finding_export(&report, &roster, 0, format, &raw).unwrap();
            assert_eq!(unredacted.name, format!("observed-select-sample-marker-caf-log.{ext}"));
            for title in [title, "'sample-marker'", "…"] {
                report.findings[0].title = title.into();
                assert_eq!(finding_export(&report, &roster, 0, format, &safe).unwrap().name, format!("finding.{ext}"));
            }
            report.findings[0].title = title.into();
        }
    }
}
