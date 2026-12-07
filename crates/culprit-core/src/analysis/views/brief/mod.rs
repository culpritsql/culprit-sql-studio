//! Concrete Core adapter binding `ResolvedReport` and engine `BriefRules` to `culprit_checks::views::brief`.

#[cfg(test)]
use crate::SnapshotDraft as Snapshot;
use crate::analysis::plan_presentation::PlanInput;
use crate::analysis::support::check_query_plan;
use crate::{CheckEngines, Finding, PlanNode, QueryRef, QueryStat, Report, ResolvedReport, Workload};
use culprit_checks::views::brief::{self as portable, BriefInput};
use culprit_model::Metric;

/// Metrics that total a wait, by key: said to the second under an hour, matching their findings' titles and summaries.
pub const TOTAL_WAIT_METRICS: &[&str] = &[
    culprit_mssql_portable::TOTAL_WAIT_METRICS[0],
    culprit_mssql_portable::TOTAL_WAIT_METRICS[1],
    culprit_mysql_portable::TOTAL_WAIT_METRICS[0],
];

pub fn agent_brief_in(report: &ResolvedReport<'_>, finding: &Finding) -> crate::Result<String> {
    let snapshot = report.snapshot();
    let owner = snapshot.engine();
    let profile = owner.spec();
    let plans = CheckEngines::Admitted(snapshot.roster()).plans();
    let s = &report.wire().snapshot;
    let (owner_rules, all_rules) = snapshot.policies().brief_rules_with_owner(owner);
    let input = BriefInput {
        connection: &s.connection,
        product: &s.server.product,
        database: &s.server.database,
        environment: s.environment,
        taken_at: s.taken_at.as_str(),
        workload: s.workload.as_ref(),
        foreign_keys: &s.foreign_keys,
        profile,
        owner: Some(owner),
        owner_rules,
        all_rules: &all_rules,
        plan_for_query: &|q| check_query_plan(q, Some(plans)).map(PlanInput::portable),
        no_share_reason: &|_plan, q, node| {
            let input = check_query_plan(q, Some(plans))?;
            let view = input.admitted_view();
            let runs = crate::analysis::plan_runs::WorkloadPlan::open(view, *snapshot, q);
            culprit_plans::export::finding_no_share_reason_in(
                input.portable(),
                node,
                runs.as_ref().map(crate::analysis::plan_runs::WorkloadPlan::context),
            )
        },
        idle_kind: &|q| crate::analysis::queries::idle_kind_in(s, q, profile),
    };
    Ok(portable::render_agent_brief(&input, &finding.base))
}

/// Whether a re-scan can show the finding gone (`culprit verify`, the step every export adds after *How to verify*).
pub fn gone_after_rescan(report: &Report, finding: &Finding) -> bool {
    portable::gone_after_rescan(report.snapshot.workload.is_some(), &finding.base)
}

/// The share of database time a finding's statement is said to take, on every surface that lists its statements.
pub fn query_share(workload: &Workload, finding: &Finding, q: &QueryStat) -> f64 {
    portable::query_share(workload, &finding.base, q)
}

/// A finding's metric as its *Evidence* line says it, on every surface that lists one (the brief, the exports).
pub fn metric_text(m: &Metric) -> String {
    let rules = crate::engines::builtin_analysis_policies().all_brief_rules();
    portable::metric_text(m, &rules)
}

pub fn finding_step_in<'a>(
    finding: &Finding,
    r: &QueryRef,
    view: crate::engines::PlanView<'a>,
) -> Option<&'a PlanNode> {
    portable::finding_step_with(&finding.base, r, PlanInput::from_view(view).portable())
}

pub fn finding_step_share_in(view: crate::engines::PlanView<'_>, node: &PlanNode) -> Option<f64> {
    portable::finding_step_share(PlanInput::from_view(view).portable(), node)
}

#[cfg(test)]
mod tests {
    use super::{Metric, QueryRef, Report, ResolvedReport, Snapshot, agent_brief_in, metric_text};
    use crate::{AdviceDisposition, ApplicationAdvice};
    use culprit_checks::views::brief::{FixSql, word_codebase_for_finding};
    use culprit_model::finding::{Category, FindingRole, Subject, SubjectKind};
    use culprit_model::{Fix, Unit, format};

    #[test]
    fn a_postgres_brief_matches_the_saved_transcript() {
        let wire: Report =
            serde_json::from_str(include_str!("../../../../../../fixtures/pg-demo.report.json")).unwrap();
        let finding = &wire.findings[0];
        assert_eq!(finding.id, "big-result:9065391607317686058");
        // The parent transcript records the saved reader's brief. Remove the transcript's
        // four-space indent and its separator before the next finding.
        let transcript = include_str!("../../../../../../fixtures/golden/pg-demo.report.txt");
        let (_, finding_text) = transcript.split_once("=== finding big-result:9065391607317686058\n").unwrap();
        let (_, brief) = finding_text.split_once("\nbrief:\n").unwrap();
        let (brief, _) = brief.split_once("\n\n=== finding ").unwrap();
        let expected =
            brief.lines().map(|line| line.strip_prefix("    ").unwrap_or(line)).collect::<Vec<_>>().join("\n") + "\n";
        for roster in [
            culprit_portable_roster::builtin_subset(&[crate::engine_ids::POSTGRES]).unwrap(),
            culprit_portable_roster::builtin_roster(),
        ] {
            let report = ResolvedReport::resolve(&wire, &roster).unwrap();
            assert_eq!(agent_brief_in(&report, finding).unwrap(), expected);
        }
    }

    #[test]
    fn a_brief_renders_a_foreign_plan_only_under_a_roster_admitting_its_owner() {
        use culprit_model::EngineRefusal;

        let mut wire: Report =
            serde_json::from_str(include_str!("../../../../../../fixtures/pg-demo.report.json")).unwrap();
        let mysql: Snapshot = serde_json::from_str(include_str!("../../../../../../fixtures/mysql-demo.json")).unwrap();
        let mut plan = mysql.queries().iter().find_map(|query| query.plan.clone()).unwrap();
        crate::analysis::plan_fixture::edit(&mut plan, |plan| plan.root.op = "Fixture foreign plan step".into());
        let query = &mut wire.snapshot.workload.as_mut().unwrap().queries[0];
        let mut finding = wire.findings[0].clone();
        finding.queries = vec![QueryRef { id: query.id.clone(), plan_node: Some(plan.root.id), note: None }];
        query.plan = Some(plan);

        let both =
            culprit_portable_roster::builtin_subset(&[crate::engine_ids::POSTGRES, crate::engine_ids::MYSQL]).unwrap();
        let report = ResolvedReport::resolve(&wire, &both).unwrap();
        let brief = agent_brief_in(&report, &finding).unwrap();
        assert!(brief.contains("`Fixture foreign plan step`"));

        let excluded = culprit_portable_roster::builtin_subset(&[crate::engine_ids::POSTGRES]).unwrap();
        assert_eq!(
            ResolvedReport::resolve(&wire, &excluded).err(),
            Some(EngineRefusal::UnknownEngine { tag: "mysql".into() })
        );
        let wrong = culprit_portable_roster::builtin_subset(&[crate::engine_ids::SQLITE]).unwrap();
        assert_eq!(
            ResolvedReport::resolve(&wire, &wrong).err(),
            Some(EngineRefusal::UnknownEngine { tag: "postgres".into() })
        );
    }

    // A metric that totals a wait is said to the second by what it is, whatever language its label is in.
    #[test]
    fn a_total_wait_is_said_to_the_second_in_another_language() {
        crate::i18n::scope("fr", || {
            let waited = Metric::said(crate::key!("check.row_lock_waits.metric.time"), 152_000.0, Unit::Ms);
            assert_ne!(waited.label, "Time waiting since start");
            assert_eq!(metric_text(&waited), crate::analysis::signals::total_wait(152_000.0));
            assert_ne!(metric_text(&waited), format::duration(152_000.0));
        });
    }

    #[test]
    fn the_brief_only_mentions_a_fallback_when_the_advice_includes_sql() {
        let report: Report =
            serde_json::from_str(include_str!("../../../../../../fixtures/pg-demo.report.json")).unwrap();
        let roster = culprit_portable_roster::builtin_subset(&[crate::engine_ids::POSTGRES]).unwrap();
        let admitted = ResolvedReport::resolve(&report, &roster).unwrap();
        let mut finding = report.findings[0].clone();
        finding.queries.clear();
        finding.category = Category::Queries;
        finding.facts.advice.disposition = AdviceDisposition::Change;
        finding.facts.advice.application = ApplicationAdvice::Preferred;
        finding.fix =
            Some(Fix { summary: "Change the calling code.".into(), sql: Some("SELECT 1".into()), cost: None });
        let fallback = "The fix's SQL is only the fallback it names";
        let preferred = "The change the fix prefers is in the application's code";

        let shown = agent_brief_in(&admitted, &finding).unwrap();
        assert!(shown.contains(preferred) && shown.contains(fallback), "{shown}");

        let mut plugin_finding = finding.clone();
        plugin_finding.fix.as_mut().unwrap().sql = None;
        let mut shared_finding = crate::redact::redact_finding_in(&finding, admitted.snapshot()).unwrap();
        shared_finding.fix.as_mut().unwrap().sql = None;
        for no_sql in [&plugin_finding, &shared_finding] {
            let shown = agent_brief_in(&admitted, no_sql).unwrap();
            assert!(shown.contains(preferred), "{shown}");
            assert!(!shown.contains(fallback), "{shown}");
        }
    }

    #[test]
    fn tier_limit_brief_uses_the_workload_advice_even_for_an_extension_id() {
        let roster = culprit_portable_roster::builtin_roster();
        let owner = roster.require(&crate::engine_ids::SQLITE).unwrap();
        let profile = owner.spec();
        let rules = crate::engines::builtin_analysis_policies().brief_rules_for(owner);
        let guidance = |check: &str, batch_writes: bool| {
            let mut finding = crate::analysis::support::finding(
                check,
                "log-write",
                Category::Configuration,
                Subject { kind: SubjectKind::Database, name: "sample".into() },
            );
            finding.facts.refine_role = Some(FindingRole::TierLimit);
            finding.facts.advice.batch_writes_before_capacity_change = batch_writes.then_some(true);
            word_codebase_for_finding(&finding.base, &FixSql::default(), profile, rules)
        };
        assert!(guidance("extension-capacity", true).contains("batch small writes into fewer transactions"));
        assert!(!guidance("tier-limit", false).contains("batch small writes into fewer transactions"));
        assert!(guidance("tier-limit", false).contains("ship any index changes as migrations"));
    }

    #[test]
    fn brief_sql_classification_and_diagnostic_notice_ignore_comments_strings_and_over_bound_input() {
        let mut pg_report: Report =
            serde_json::from_str(include_str!("../../../../../../fixtures/pg-demo.report.json")).unwrap();
        let pg_roster = culprit_portable_roster::builtin_subset(&[crate::engine_ids::POSTGRES]).unwrap();
        let pg_admitted = ResolvedReport::resolve(&pg_report, &pg_roster).unwrap();
        let mut pg_finding = pg_report.findings[0].clone();
        pg_finding.queries.clear();
        pg_finding.inactive = false;
        pg_finding.actionability = crate::Actionability::NeedsAttention;
        pg_finding.facts.fix_kind = None;
        for sql in [
            "/* ALTER DATABASE prod SET work_mem = '64MB'; */ SELECT 1;",
            "SELECT 'a; ALTER DATABASE prod SET work_mem = ''64MB''';",
        ] {
            pg_finding.fix = Some(Fix { summary: "Check query.".into(), sql: Some(sql.into()), cost: None });
            let brief = agent_brief_in(&pg_admitted, &pg_finding).unwrap();
            assert!(
                !brief.contains("kept in this database alone"),
                "commented or quoted ALTER DATABASE must not classify as a database setting: {brief}"
            );
        }

        let oversized_db_setting = format!(
            "ALTER DATABASE prod SET work_mem = '64MB'; {}",
            " ".repeat(culprit_checks::sql_lint::MAX_LINT_SQL_BYTES)
        );
        pg_finding.fix = Some(Fix { summary: "Oversized fix.".into(), sql: Some(oversized_db_setting), cost: None });
        let oversized_brief = agent_brief_in(&pg_admitted, &pg_finding).unwrap();
        assert!(
            !oversized_brief.contains("kept in this database alone"),
            "over-bound fix SQL must fail closed rather than parsing unboundedly: {oversized_brief}"
        );

        pg_report.snapshot.server.engine = crate::engine_ids::MSSQL;
        pg_report.snapshot.workload = None;
        let mssql_roster = culprit_portable_roster::builtin_subset(&[crate::engine_ids::MSSQL]).unwrap();
        let mssql_admitted = ResolvedReport::resolve(&pg_report, &mssql_roster).unwrap();
        let mut obs = pg_report.findings[0].clone();
        obs.queries.clear();
        obs.inactive = false;
        obs.actionability = crate::Actionability::Information;
        for sql in [
            "-- Optional note: CREATE EVENT SESSION trace_me ON SERVER;",
            "/* CREATE EVENT SESSION trace_me ON SERVER; */ SELECT 1;",
            "SELECT 'CREATE EVENT SESSION trace_me ON SERVER';",
        ] {
            obs.fix = Some(Fix { summary: "Inspect first.".into(), sql: Some(sql.into()), cost: None });
            let brief = agent_brief_in(&mssql_admitted, &obs).unwrap();
            assert!(
                !brief.contains("optional diagnostic event session"),
                "commented or quoted CREATE EVENT SESSION must not trigger diagnostic session notice: {brief}"
            );
        }
        obs.fix = Some(Fix {
            summary: "Inspect first.".into(),
            sql: Some("CREATE EVENT SESSION trace_me ON SERVER;".into()),
            cost: None,
        });
        let real_event_session = agent_brief_in(&mssql_admitted, &obs).unwrap();
        assert!(
            real_event_session.contains("optional diagnostic event session"),
            "real CREATE EVENT SESSION must still trigger diagnostic session notice: {real_event_session}"
        );

        let mut guarded = pg_report.findings[0].clone();
        guarded.queries.clear();
        guarded.inactive = false;
        guarded.actionability = crate::Actionability::NeedsAttention;
        guarded.facts.fix_kind = None;
        guarded.fix = Some(Fix {
            summary: "Add index.".into(),
            sql: Some(
                "IF NOT EXISTS (SELECT 1 FROM sys.indexes WHERE name = 'ix)') CREATE INDEX ix ON orders (id);".into(),
            ),
            cost: None,
        });
        let guarded_brief = agent_brief_in(&mssql_admitted, &guarded).unwrap();
        assert!(
            guarded_brief.contains("migration"),
            "guarded T-SQL CREATE INDEX with ')' inside string literal must still classify as schema migration: {guarded_brief}"
        );
    }
}
