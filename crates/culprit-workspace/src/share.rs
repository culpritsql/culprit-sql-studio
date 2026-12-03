//! Sharing and the verify loop on top of the workspace: compare plans with what the latest scan knows, export findings,
//! reports, plans and comparisons, and check whether fixes worked.

use culprit_core::engines::PlanView;
use culprit_core::{Error, Plan, Result, SnapshotOptions, Verification, compare_reports, t};
use culprit_plans::admission::PlanReadError;
use culprit_plans::{CompareContext, PlanDiff};

use crate::Workspace;
use crate::export::{self, ExportFile, ExportFormat, ExportOptions};

impl Workspace {
    /// What the latest scan of `name` knows that explains plan differences (optimizer statistics). Empty when there's
    /// no scan.
    pub fn compare_context(&self, name: &str) -> CompareContext {
        match self.latest_snapshot(name) {
            Ok(Some(snapshot)) => CompareContext { statistics: snapshot.statistics, taken_at: Some(snapshot.taken_at) },
            _ => CompareContext::default(),
        }
    }

    /// Compare two plans; with `connection`, scenarios can name stale statistics from its latest scan.
    pub fn diff_plans(&self, a: &Plan, name_a: &str, b: &Plan, name_b: &str, connection: Option<&str>) -> PlanDiff {
        let context = connection.map(|c| self.compare_context(c)).unwrap_or_default();
        culprit_plans::compare_plans(a, name_a, b, name_b, &context)
    }

    /// Bind a plan to its own engine in this workspace's roster.
    pub fn plan_view<'p>(&self, plan: &'p Plan) -> Result<PlanView<'p>> {
        PlanView::resolve(plan, self.roster()).map_err(|error| PlanReadError::from(error).into_error())
    }

    /// Compare plans admitted by this workspace's roster.
    pub fn diff_plans_in(
        &self,
        a: PlanView<'_>,
        name_a: &str,
        b: PlanView<'_>,
        name_b: &str,
        connection: Option<&str>,
    ) -> Result<PlanDiff> {
        let context = connection.map(|c| self.compare_context(c)).unwrap_or_default();
        culprit_plans::compare_plans_in(a, name_a, b, name_b, &context, self.roster())
    }

    /// Export a bound plan using the workspace's share timestamp.
    pub fn export_plan_in(
        &self,
        plan: PlanView<'_>,
        title: &str,
        format: ExportFormat,
        options: &ExportOptions,
    ) -> Result<ExportFile> {
        culprit_plans::export::export_plan_in(plan, title, format, options, &export::exported_at())
    }

    /// Export two independently bound plans using the workspace's share timestamp.
    pub fn export_diff_in(
        &self,
        before: (PlanView<'_>, &str),
        after: (PlanView<'_>, &str),
        diff: &PlanDiff,
        format: ExportFormat,
        options: &ExportOptions,
    ) -> Result<ExportFile> {
        culprit_plans::export::export_diff_in(
            before,
            after,
            diff,
            format,
            options,
            &export::exported_at(),
            self.roster(),
        )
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
        Box::pin(self.verify_on(&route, ids)).await
    }

    /// Re-scan and compare the exact saved report's native population and window, without a default-report fallback.
    pub async fn verify_at(&self, name: &str, report_id: &str, ids: &[String]) -> Result<Verification> {
        let route = self.verification_route(name, Some(report_id))?;
        Box::pin(self.verify_observation_on(&route, Some(report_id), ids)).await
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
    ) -> Result<Verification> {
        Box::pin(self.verify_observation_on(route, None, ids)).await
    }

    async fn verify_observation_on(
        &self,
        route: &crate::connection::SavedRoute,
        report_id: Option<&str>,
        ids: &[String],
    ) -> Result<Verification> {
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
        let result = Box::pin(self.scan_observation_on(route, &options, None, None, observation.operation()?)).await;
        let after = observation.finish_call(result).into_result()?.requested;
        let ids = ids.to_vec();
        let verification =
            crate::run_blocking(move || Ok(compare_reports(before.as_ref(), after.as_ref(), &ids))).await;
        connections.require_current_route(route)?;
        verification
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

/// A plan as Markdown, HTML, or its own text (.sqlplan, EXPLAIN JSON or text) when it kept it.
pub fn export_plan(plan: &Plan, title: &str, format: ExportFormat, options: &ExportOptions) -> Result<ExportFile> {
    culprit_plans::export::export_plan(plan, title, format, options, &export::exported_at())
}

/// Two plans compared, as Markdown or HTML.
pub fn export_diff(
    a: &Plan,
    b: &Plan,
    diff: &PlanDiff,
    name_a: &str,
    name_b: &str,
    format: ExportFormat,
    options: &ExportOptions,
) -> Result<ExportFile> {
    let comparison = culprit_plans::export::DiffExport {
        before: a,
        after: b,
        difference: diff,
        before_name: name_a,
        after_name: name_b,
    };
    culprit_plans::export::export_diff(&comparison, format, options, &export::exported_at())
}

#[cfg(test)]
mod context_tests {
    use super::*;

    #[test]
    fn scoped_comparison_uses_each_plans_owner() {
        let dir = tempfile::tempdir().unwrap();
        let workspace = Workspace::open_in(dir.path(), std::sync::Arc::new(culprit_core::builtin_roster()));
        let before =
            culprit_plans::parse_plan(r#"{"Plan":{"Node Type":"Seq Scan","Relation Name":"orders"}}"#).unwrap();
        let after = culprit_plans::parse_plan("QUERY PLAN\n`--SCAN orders").unwrap();
        assert_ne!(before.engine, after.engine);
        let before_view = workspace.plan_view(&before).unwrap();
        let after_view = workspace.plan_view(&after).unwrap();
        assert_eq!((before_view.id(), after_view.id()), (before.engine, after.engine));
        let raw = workspace.diff_plans(&before, "Before", &after, "After", None);
        let scoped = workspace.diff_plans_in(before_view, "Before", after_view, "After", None).unwrap();
        assert_eq!(serde_json::to_vec(&raw).unwrap(), serde_json::to_vec(&scoped).unwrap());
    }

    #[test]
    fn comparisons_read_prepared_statistics_without_replaying_retained_evidence() {
        let dir = std::env::temp_dir().join(format!("culprit-compare-context-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let workspace = Workspace::open_in(&dir, std::sync::Arc::new(culprit_core::builtin_roster()));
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
        let context = workspace.compare_context(&report.snapshot.connection);
        assert_eq!(context.taken_at.as_deref(), Some(report.snapshot.taken_at.as_str()));
        assert_eq!(
            serde_json::to_value(context.statistics).unwrap(),
            serde_json::to_value(&report.snapshot.statistics).unwrap()
        );
        assert!(workspace.compare_context("missing").taken_at.is_none());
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
        let roster = culprit_core::builtin_roster();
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
        report.findings[0].id = "external-check:orders".into();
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
