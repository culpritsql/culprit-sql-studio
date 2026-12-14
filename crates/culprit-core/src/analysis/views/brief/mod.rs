//! Concrete Core adapter binding `ResolvedReport` and engine `BriefRules` to `culprit_checks::views::brief`.

#[cfg(test)]
use crate::SnapshotDraft as Snapshot;
use crate::analysis::plan_presentation::PlanInput;
use crate::analysis::support::check_query_plan;
use crate::{Finding, QueryStat, Report, ResolvedReport, Workload};
use culprit_checks::views::brief::{self as portable, BriefInput};
use culprit_model::{CheckEngines, Metric};
use culprit_model::{finding::QueryRef, plan::PlanNode};

pub fn agent_brief_in(report: &ResolvedReport<'_>, finding: &Finding) -> culprit_model::error::Result<String> {
    let snapshot = report.snapshot();
    let owner = snapshot.engine();
    let profile = owner.spec();
    let plans = CheckEngines::Admitted(snapshot.roster()).plans();
    let s = &report.wire().snapshot;
    let wait_source =
        crate::native_spec(owner).waits().history.wait_source(s.workload.as_ref().and_then(Workload::kind));
    let (owner_rules, all_rules) = snapshot.policies().brief_rules_with_owner(owner);
    let input = BriefInput {
        connection: &s.connection,
        product: &s.server.product,
        database: &s.server.database,
        environment: s.environment,
        taken_at: s.taken_at.as_str(),
        workload: s.workload.as_ref(),
        foreign_keys: &s.foreign_keys,
        table_target: &|schema, table| crate::analysis::support::table_target(s, schema, table),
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
        idle_kind: &|q| {
            culprit_checks::heavy_query::idle_time(wait_source, q, profile.statement_metrics().reads)
                .map(|idle| idle.kind())
        },
    };
    // The local brief is a private view. An enclosing publication may impose a stricter disclosure.
    let disclosure =
        culprit_model::advice_sql::active_presentation_disclosure().unwrap_or(culprit_model::AdviceDisclosure::Granted);
    portable::render_agent_brief(&input, &finding.base, disclosure)
}

/// Whether a re-scan can show the finding gone (`culprit verify`, the step every export adds after *How to verify*).
pub fn gone_after_rescan(report: &Report, finding: &Finding) -> bool {
    portable::gone_after_rescan(report.snapshot.workload.is_some(), &finding.base)
}

/// The share of database time a finding's statement is said to take, on every surface that lists its statements.
pub fn query_share(workload: &Workload, finding: &Finding, q: &QueryStat) -> f64 {
    portable::query_share(workload, &finding.base, q)
}

/// A finding's metric as its *Evidence* line says it, using the admitted roster's engine policies.
pub fn metric_text_in(m: &Metric, policies: &culprit_check_kit::engine_policy::AnalysisPolicies) -> String {
    let rules = policies.all_brief_rules();
    portable::metric_text(m, &rules)
}

/// A finding's metric as its *Evidence* line says it, on every surface that lists one (the brief, the exports).
pub fn metric_text(m: &Metric) -> String {
    metric_text_in(m, crate::engines::builtin_analysis_policies())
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
    use culprit_checks::views::brief::{FixSql, word_codebase_for_finding};
    use culprit_model::finding::{AdviceDisposition, ApplicationAdvice};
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
            culprit_portable_roster::builtin_subset(&[culprit_portable_roster::engine_ids::POSTGRES]).unwrap(),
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

        let both = culprit_portable_roster::builtin_subset(&[
            culprit_portable_roster::engine_ids::POSTGRES,
            culprit_portable_roster::engine_ids::MYSQL,
        ])
        .unwrap();
        let report = ResolvedReport::resolve(&wire, &both).unwrap();
        let brief = agent_brief_in(&report, &finding).unwrap();
        assert!(brief.contains("`Fixture foreign plan step`"));

        let excluded =
            culprit_portable_roster::builtin_subset(&[culprit_portable_roster::engine_ids::POSTGRES]).unwrap();
        assert_eq!(
            ResolvedReport::resolve(&wire, &excluded).err(),
            Some(EngineRefusal::UnknownEngine { tag: "mysql".into() })
        );
        let wrong = culprit_portable_roster::builtin_subset(&[culprit_portable_roster::engine_ids::SQLITE]).unwrap();
        assert_eq!(
            ResolvedReport::resolve(&wire, &wrong).err(),
            Some(EngineRefusal::UnknownEngine { tag: "postgres".into() })
        );
    }

    // A metric that totals a wait is said to the second by what it is, whatever language its label is in.
    #[test]
    fn a_total_wait_is_said_to_the_second_in_another_language() {
        culprit_model::i18n::scope("fr", || {
            let waited = Metric::said(culprit_model::key!("check.row_lock_waits.metric.time"), 152_000.0, Unit::Ms);
            assert_ne!(waited.label, "Time waiting since start");
            assert_eq!(metric_text(&waited), culprit_check_kit::workload_finding::total_wait(152_000.0));
            assert_ne!(metric_text(&waited), format::duration(152_000.0));
        });
    }

    #[test]
    fn the_brief_only_mentions_a_fallback_when_the_advice_includes_sql() {
        let report: Report =
            serde_json::from_str(include_str!("../../../../../../fixtures/pg-demo.report.json")).unwrap();
        let roster = culprit_portable_roster::builtin_subset(&[culprit_portable_roster::engine_ids::POSTGRES]).unwrap();
        let admitted = ResolvedReport::resolve(&report, &roster).unwrap();
        let mut finding = report.findings[0].clone();
        finding.queries.clear();
        finding.category = Category::Queries;
        finding.facts.advice.disposition = AdviceDisposition::Change;
        finding.facts.advice.application = ApplicationAdvice::Preferred;
        finding.fix = Some(Fix {
            summary: "Change the calling code.".into(),
            sql: Some(culprit_model::SuggestedSql::user_statement("SELECT 1")),
            cost: None,
        });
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
        let owner = roster.require(&culprit_portable_roster::engine_ids::SQLITE).unwrap();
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
        let pg_report: Report =
            serde_json::from_str(include_str!("../../../../../../fixtures/pg-demo.report.json")).unwrap();
        let pg_roster =
            culprit_portable_roster::builtin_subset(&[culprit_portable_roster::engine_ids::POSTGRES]).unwrap();
        let pg_admitted = ResolvedReport::resolve(&pg_report, &pg_roster).unwrap();
        let mut pg_finding = pg_report.findings[0].clone();
        pg_finding.queries.clear();
        pg_finding.inactive = false;
        pg_finding.actionability = culprit_model::finding::Actionability::NeedsAttention;
        pg_finding.facts.fix_kind = None;
        for sql in [
            "/* ALTER DATABASE prod SET work_mem = '64MB'; */ SELECT 1;",
            "SELECT 'a; ALTER DATABASE prod SET work_mem = ''64MB''';",
        ] {
            pg_finding.fix = Some(Fix {
                summary: "Check query.".into(),
                sql: Some(culprit_model::SuggestedSql::user_statement(sql)),
                cost: None,
            });
            let brief = agent_brief_in(&pg_admitted, &pg_finding).unwrap();
            assert!(
                !brief.contains("kept in this database alone"),
                "commented or quoted ALTER DATABASE must not classify as a database setting: {brief}"
            );
        }

        let oversized_db_setting = format!(
            "ALTER DATABASE prod SET work_mem = '64MB'; {}",
            " ".repeat(culprit_check_kit::sql_lint::MAX_LINT_SQL_BYTES)
        );
        pg_finding.fix = Some(Fix {
            summary: "Oversized fix.".into(),
            sql: Some(culprit_model::SuggestedSql::user_statement(oversized_db_setting)),
            cost: None,
        });
        let oversized_brief = agent_brief_in(&pg_admitted, &pg_finding).unwrap();
        assert!(
            !oversized_brief.contains("kept in this database alone"),
            "over-bound fix SQL must fail closed rather than parsing unboundedly: {oversized_brief}"
        );

        let mssql_report: Report =
            serde_json::from_str(include_str!("../../../../../../fixtures/mssql-demo.report.json")).unwrap();
        let mssql_roster =
            culprit_portable_roster::builtin_subset(&[culprit_portable_roster::engine_ids::MSSQL]).unwrap();
        let mssql_admitted = ResolvedReport::resolve(&mssql_report, &mssql_roster).unwrap();
        let mut obs = mssql_report.findings[0].clone();
        obs.queries.clear();
        obs.inactive = false;
        obs.actionability = culprit_model::finding::Actionability::Information;
        for sql in [
            "-- Optional note: CREATE EVENT SESSION trace_me ON SERVER;",
            "/* CREATE EVENT SESSION trace_me ON SERVER; */ SELECT 1;",
            "SELECT 'CREATE EVENT SESSION trace_me ON SERVER';",
        ] {
            obs.fix = Some(Fix {
                summary: "Inspect first.".into(),
                sql: Some(culprit_model::SuggestedSql::user_statement(sql)),
                cost: None,
            });
            let brief = agent_brief_in(&mssql_admitted, &obs).unwrap();
            assert!(
                !brief.contains("optional diagnostic event session"),
                "commented or quoted CREATE EVENT SESSION must not trigger diagnostic session notice: {brief}"
            );
        }
        obs.fix = Some(Fix {
            summary: "Inspect first.".into(),
            sql: Some(culprit_model::SuggestedSql::user_statement("CREATE EVENT SESSION trace_me ON SERVER;")),
            cost: None,
        });
        let real_event_session = agent_brief_in(&mssql_admitted, &obs).unwrap();
        assert!(
            real_event_session.contains("optional diagnostic event session"),
            "real CREATE EVENT SESSION must still trigger diagnostic session notice: {real_event_session}"
        );

        let mut guarded = mssql_report.findings[0].clone();
        guarded.queries.clear();
        guarded.inactive = false;
        guarded.actionability = culprit_model::finding::Actionability::NeedsAttention;
        guarded.facts.fix_kind = None;
        guarded.fix = Some(Fix {
            summary: "Add index.".into(),
            sql: Some(culprit_model::SuggestedSql::user_statement(
                "IF NOT EXISTS (SELECT 1 FROM sys.indexes WHERE name = 'ix)') CREATE INDEX ix ON orders (id);",
            )),
            cost: None,
        });
        let guarded_brief = agent_brief_in(&mssql_admitted, &guarded).unwrap();
        assert!(
            guarded_brief.contains("migration"),
            "guarded T-SQL CREATE INDEX with ')' inside string literal must still classify as schema migration: {guarded_brief}"
        );
    }

    #[test]
    fn custom_analysis_policies_drive_brief_drift_and_history_diff_without_builtins() {
        use culprit_check_kit::engine_policy::{AnalysisPolicies, EngineAnalysisPolicy};
        use culprit_model::finding::BriefRules;

        static PG_ID: culprit_model::EngineId = culprit_portable_roster::engine_ids::POSTGRES;
        static CUSTOM_BRIEF: BriefRules =
            BriefRules { total_wait_metrics: &["custom.total.wait.metric"], ..BriefRules::EMPTY };
        static CUSTOM_PG_POLICY: EngineAnalysisPolicy = EngineAnalysisPolicy {
            brief_rules: &CUSTOM_BRIEF,
            non_config_settings: &["custom_non_config_metric"],
            ..EngineAnalysisPolicy::default_for(&PG_ID)
        };
        let policies = AnalysisPolicies::new([
            &CUSTOM_PG_POLICY as &'static dyn culprit_check_kit::engine_policy::EngineAnalysisPolicyProvider
        ])
        .unwrap();

        let custom_wait = Metric::new("Custom wait", 152_000.0, Unit::Ms).keyed("custom.total.wait.metric");
        assert_eq!(
            super::metric_text_in(&custom_wait, &policies),
            culprit_check_kit::workload_finding::total_wait(152_000.0)
        );
        assert_ne!(metric_text(&custom_wait), culprit_check_kit::workload_finding::total_wait(152_000.0));

        let mut report_a: Report =
            serde_json::from_str(include_str!("../../../../../../fixtures/pg-demo.report.json")).unwrap();
        report_a.snapshot.taken_at = "2026-04-01T10:00:00Z".into();
        report_a.snapshot.settings.push(culprit_model::catalog::Setting {
            name: "custom_non_config_metric".into(),
            value: "10".into(),
            default_value: None,
            scope: String::new(),
        });
        let mut report_b = report_a.clone();
        report_b.snapshot.taken_at = "2026-04-01T11:00:00Z".into();
        report_b.snapshot.settings.last_mut().unwrap().value = "20".into();
        let roster = culprit_portable_roster::builtin_subset(&[culprit_portable_roster::engine_ids::POSTGRES]).unwrap();
        let owner = roster.require(&culprit_portable_roster::engine_ids::POSTGRES).unwrap();
        let access = culprit_model::engine_access::EngineAccess::admitted(owner);
        let default_drift = crate::analysis::drift_with_policies(
            &report_a,
            &report_b,
            access,
            access,
            crate::engines::builtin_analysis_policies(),
        );
        assert!(
            default_drift.items.iter().any(|item| item.subject == "custom_non_config_metric"),
            "default policy must report custom_non_config_metric as changed"
        );
        let drift = crate::analysis::drift_with_policies(&report_a, &report_b, access, access, &policies);
        assert!(
            drift.items.iter().all(|item| item.subject != "custom_non_config_metric"),
            "custom non_config_settings policy must filter out custom_non_config_metric from drift"
        );
        let default_events = crate::analysis::history_diff::diff_with_policies(
            Some(&report_a.snapshot),
            &report_b.snapshot,
            Vec::new(),
            access,
            crate::engines::builtin_analysis_policies(),
        );
        assert!(
            default_events.iter().any(|event| event.object.as_deref() == Some("custom_non_config_metric")),
            "default policy must emit a history_diff event for custom_non_config_metric"
        );
        let events = crate::analysis::history_diff::diff_with_policies(
            Some(&report_a.snapshot),
            &report_b.snapshot,
            Vec::new(),
            access,
            &policies,
        );
        assert!(
            events.iter().all(|event| event.object.as_deref() != Some("custom_non_config_metric")),
            "custom non_config_settings policy must filter out custom_non_config_metric from history_diff"
        );

        report_a.snapshot.settings.last_mut().unwrap().name.make_ascii_uppercase();
        let drift = crate::analysis::drift_with_policies(&report_a, &report_b, access, access, &policies);
        assert!(
            drift.items.iter().all(|item| !item.subject.eq_ignore_ascii_case("custom_non_config_metric")),
            "measurement exclusions apply to both spellings of a matched setting"
        );
    }

    #[test]
    fn brief_unwraps_guards_for_owner_only_and_classifies_clickhouse_analyze_as_upkeep() {
        let report: Report =
            serde_json::from_str(include_str!("../../../../../../fixtures/pg-demo.report.json")).unwrap();
        let all_roster = culprit_portable_roster::builtin_roster();
        let pg_admitted = ResolvedReport::resolve(&report, &all_roster).unwrap();
        let mut pg_finding = report.findings[0].clone();
        pg_finding.queries.clear();
        pg_finding.inactive = false;
        pg_finding.actionability = culprit_model::finding::Actionability::NeedsAttention;
        pg_finding.facts.fix_kind = None;
        pg_finding.fix = Some(Fix {
            summary: "Guarded non-owner DDL.".into(),
            sql: Some(culprit_model::SuggestedSql::user_statement(
                "IF NOT EXISTS (SELECT 1 FROM sys.indexes WHERE name = 'ix') CREATE INDEX ix ON public.orders (id);",
            )),
            cost: None,
        });
        let pg_brief = agent_brief_in(&pg_admitted, &pg_finding).unwrap();
        assert!(
            !pg_brief.contains("migration"),
            "non-owner IF NOT EXISTS guard unwrapper must not unwrap SQL for PostgreSQL: {pg_brief}"
        );

        let sqlite = all_roster.require(&culprit_portable_roster::engine_ids::SQLITE).unwrap();
        let sqlite_rules = crate::engines::builtin_analysis_policies().brief_rules_for(sqlite);
        assert!(
            (sqlite_rules.classify_fix_statement)(&["PRAGMA".into(), "OPTIMIZE".into()])
                .is_some_and(|class| class.upkeep)
        );
        pg_finding.fix = Some(Fix {
            summary: "Foreign maintenance advice.".into(),
            sql: Some(culprit_model::SuggestedSql::user_statement("PRAGMA optimize;")),
            cost: None,
        });
        let pg_brief = agent_brief_in(&pg_admitted, &pg_finding).unwrap();
        assert!(
            !pg_brief.contains("upkeep of the database"),
            "SQLite maintenance syntax must not classify a PostgreSQL fix, even with both engines registered: {pg_brief}"
        );

        let ch_snapshot: Snapshot =
            serde_json::from_str(include_str!("../../../../../../fixtures/clickhouse-demo.json")).unwrap();
        let ch_roster =
            culprit_portable_roster::builtin_subset(&[culprit_portable_roster::engine_ids::CLICKHOUSE]).unwrap();
        let ch_owner = ch_roster.require(&culprit_portable_roster::engine_ids::CLICKHOUSE).unwrap();
        let ch_rules = crate::engines::builtin_analysis_policies().brief_rules_for(ch_owner);
        assert!(
            (ch_rules.classify_fix_statement)(&["ANALYZE".into(), "TABLE".into(), "DEFAULT.EVENTS".into()])
                .is_some_and(|class| class.upkeep),
            "ClickHouse's own BriefRules must classify ANALYZE as upkeep"
        );
        let ch_report = crate::analysis::analyze_admitted(ch_snapshot, &[], &ch_roster, ch_owner).unwrap();
        let ch_admitted = ResolvedReport::resolve(&ch_report, &ch_roster).unwrap();
        let mut ch_finding = ch_report.findings[0].clone();
        ch_finding.queries.clear();
        ch_finding.inactive = false;
        ch_finding.actionability = culprit_model::finding::Actionability::NeedsAttention;
        ch_finding.facts.fix_kind = None;
        ch_finding.fix = Some(Fix {
            summary: "Refresh table statistics.".into(),
            sql: Some(culprit_model::SuggestedSql::user_statement("ANALYZE TABLE default.events;")),
            cost: None,
        });
        let ch_brief = agent_brief_in(&ch_admitted, &ch_finding).unwrap();
        assert!(
            ch_brief.contains("upkeep of the database"),
            "ClickHouse owner brief rules must classify ANALYZE as database upkeep: {ch_brief}"
        );
    }
}
