//! Attach admitted native catalog and plan evidence to the portable statistics rule.

use super::{
    Capability, Category, CheckInfo, Finding, Severity, amount_severity_of, app_queries_in, first_verb, main_statement,
    query_impact, t,
};
use crate::QueryStat;
use crate::SnapshotDraft as Snapshot;
use crate::analysis::evidence::Requirement as Evidence;
use culprit_check_kit::{Contributed, Scan};
use culprit_checks::stale_statistics::{self, StaleStatsDiagnosis, StatisticsEvidence, StatisticsReading};
use culprit_model::{CheckId, SnapshotBase};
use culprit_portable_roster::BuiltinPlanExt;

const ID: &str = "stale-stats";

pub fn stale_stats_info(engines: crate::CheckEngines<'_>) -> CheckInfo {
    CheckInfo {
        id: CheckId::parse(ID).expect("declared check ID"),
        title: t!("check.stale_stats.info.title"),
        category: Category::Maintenance,
        engines: engines.where_supported(|support| support.stale_stats),
        requires: vec![Capability::Statistics],
        description: t!("check.stale_stats.info.description"),
    }
}

check!(StaleStatsCheck: stale_stats_info, kit = run, evidence = &[Evidence::Statistics]);

pub(crate) fn bind(source: crate::ResolvedSnapshot<'_>, base: &SnapshotBase) -> StaleStatsDiagnosis {
    let snapshot = source.wire();
    let access = culprit_model::engine_access::EngineAccess::admitted(source.engine());
    let plans = crate::CheckEngines::Admitted(source.roster()).plans();
    let assessment = crate::engines::builtin_analysis_policies().assess_statistics(source.engine(), base);
    let automatic_updates = assessment.automatic_updates;
    let readings = stale_statistics::highest_change_ratios(assessment.stale)
        .map(|statistic| {
            let (schema, table) = (&statistic.schema, &statistic.table);
            let referencing_queries = if automatic_updates {
                saved_plans_referencing(snapshot, access, plans, schema, table, &statistic.names)
                    .into_iter()
                    .map(|query| query.id.clone())
                    .collect()
            } else {
                Vec::new()
            };
            let heavy_reads = !automatic_updates && heavy_reads(snapshot, access, plans, schema, table);
            StatisticsReading { statistic, referencing_queries, heavy_reads }
        })
        .collect();
    StaleStatsDiagnosis::bind(
        CheckId::parse(ID).expect("declared check ID"),
        Contributed::new(
            crate::analysis::portable::scan_origin(source, base),
            StatisticsEvidence { automatic_updates, readings },
        ),
    )
}

fn run(source: crate::ResolvedSnapshot<'_>, scan: &Scan<'_>) -> culprit_model::error::Result<Vec<Finding>> {
    Ok(culprit_checks::analyze(scan, source.roster(), &[&bind(source, scan.base())])?
        .into_iter()
        .map(Finding::from)
        .collect())
}

#[cfg(test)]
pub(crate) fn stale_stats(snapshot: &Snapshot) -> Vec<Finding> {
    let roster = culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
    let source = crate::ResolvedSnapshot::resolve(snapshot, &roster).unwrap();
    let inputs = crate::analysis::portable::ScanInputs::new(source).unwrap();
    let contributions = culprit_check_kit::Contributions::default();
    run(source, &inputs.scan(&contributions).unwrap()).unwrap()
}

/// Saved plans that name a statistic. Their XML describes the captured compilation, which may predate both the
/// current catalog statistics and later compilations of the same query. It does not prove current use or harm.
fn saved_plans_referencing<'a>(
    snapshot: &'a Snapshot,
    access: culprit_model::engine_access::EngineAccess,
    plans: culprit_model::engine_access::CheckPlans<'_>,
    schema: &str,
    table: &str,
    names: &[String],
) -> Vec<&'a QueryStat> {
    let catalog = crate::analysis::indexes::IndexCatalogRows::from_snapshot(snapshot);
    let target = crate::analysis::support::table_target(snapshot, schema, table);
    app_queries_in(snapshot, access)
        .filter(|q| crate::analysis::query_stopped(snapshot, q).is_none())
        .filter(|q| {
            let Some(plan) = crate::analysis::support::check_query_plan(q, Some(plans)).map(|p| p.wire()) else {
                return false;
            };
            access.require_owner(plan.engine_id()).is_ok()
                && plan.mssql_facts().is_some_and(|facts| {
                    stale_statistics::references_statistic(
                        &catalog,
                        plan.portable(),
                        &target,
                        names,
                        facts.statistics.iter().map(|statistic| (&statistic.relation, &statistic.name)),
                    )
                })
        })
        .collect()
}

/// Whether statements that read `schema.table`, not the monitoring tools' and each a material share of database time
/// ([`culprit_checks::plan_insights::MIN_SHARE`]), are in the workload.
fn heavy_reads(
    snapshot: &Snapshot,
    access: culprit_model::engine_access::EngineAccess,
    plans: culprit_model::engine_access::CheckPlans<'_>,
    schema: &str,
    table: &str,
) -> bool {
    crate::analysis::support::check_queries_touching(snapshot, schema, table, access.grammar(), Some(plans)).any(
        |row| {
            let q = row.query;
            !crate::analysis::support::check_monitoring_query(q, row.plan, access.profile())
                && first_verb(main_statement(&q.text)).is_some_and(|(_, verb)| verb == "select")
                && query_impact(snapshot, &[q]).is_some_and(|i| {
                    i.share >= culprit_checks::plan_insights::MIN_SHARE
                        && amount_severity_of(snapshot, &[q], i.share) >= Severity::Medium
                })
        },
    )
}

#[cfg(test)]
mod tests {
    use super::{Finding, Snapshot, stale_stats};
    use culprit_model::catalog::{Setting, StatisticsInfo};

    fn stale_products(settings: &[(&str, &str)]) -> Finding {
        let mut s = crate::analysis::waits::snapshot_with(culprit_portable_roster::engine_ids::MSSQL);
        s.statistics = vec![StatisticsInfo {
            schema: "shop".into(),
            table: "products".into(),
            name: "st_products".into(),
            last_updated: Some("2026-10-01T00:00:00Z".into()),
            rows: Some(20_000.0),
            rows_sampled: Some(20_000.0),
            modifications: Some(15_000.0),
            auto_created: true,
        }];
        for (name, value) in settings {
            s.settings.retain(|x| x.name != *name);
            s.settings.push(Setting {
                name: (*name).into(),
                value: (*value).into(),
                default_value: None,
                scope: "database".into(),
            });
        }
        stale_stats(&s).into_iter().find(|f| f.id == "stale-stats:shop.products").expect("finding")
    }

    // A staging SQL Server reading: "its row estimates drift, and with them join choices and memory grants" next to "no query has
    // used it since it fell behind", a fix to enable AUTO_UPDATE_STATISTICS_ASYNC (which only lets a compile go on
    // without waiting for the update) and no way to verify.
    #[test]
    fn auto_updates_and_saved_plans_do_not_request_an_immediate_refresh() {
        for asynchronous in ["0", "1"] {
            let f =
                stale_products(&[("is_auto_update_stats_on", "1"), ("is_auto_update_stats_async_on", asynchronous)]);
            assert_eq!(f.actionability, culprit_model::finding::Actionability::Information);
            assert!(f.summary.contains("captured compilation"));
            assert!(f.fix.as_ref().unwrap().sql.is_none());
            assert!(f.verify[0].contains("newly compiled plan"));
        }
        let f = stale_products(&[("is_auto_update_stats_on", "0")]);
        assert!(f.is_actionable());
        assert!(f.fix.as_ref().unwrap().sql.is_some());
        assert!(f.summary.contains("Check current estimates against actual rows"));
    }

    const PRODUCTS_STATISTIC: &str = r#"<StatisticsInfo LastUpdate="2026-10-01T00:00:00.00" ModificationCount="10" SamplingPercent="100" Statistics="[st_products]" Table="[products]" Schema="[shop]" Database="[culprit_demo]" />"#;

    fn products_statement(hash: &str, statistics: &str) -> String {
        format!(
            r#"<StmtSimple QueryHash="{hash}" StatementText="SELECT * FROM shop.products"><QueryPlan>
            <OptimizerStatsUsage>{statistics}</OptimizerStatsUsage>
            <RelOp NodeId="1" PhysicalOp="Index Scan" LogicalOp="Index Scan" EstimateRows="10">
                <IndexScan><Object Database="[culprit_demo]" Schema="[shop]" Table="[products]" /></IndexScan>
            </RelOp></QueryPlan></StmtSimple>"#
        )
    }

    fn compiled_products(statistics: &str, other_statement: &str) -> Snapshot {
        let mut s = crate::analysis::waits::snapshot_with(culprit_portable_roster::engine_ids::MSSQL);
        s.statistics = vec![StatisticsInfo {
            schema: "shop".into(),
            table: "products".into(),
            name: "st_products".into(),
            last_updated: Some("2026-10-01T00:00:00Z".into()),
            rows: Some(20_000.0),
            rows_sampled: Some(20_000.0),
            modifications: Some(15_000.0),
            auto_created: true,
        }];
        let q =
            s.workload.as_mut().unwrap().queries.iter_mut().find(|q| q.id == "6").expect("the demo's read of products");
        let xml = format!("<ShowPlanXML>{other_statement}{}</ShowPlanXML>", products_statement("0x01", statistics));
        q.plan = Some(crate::analysis::mssql_plan_capture::parse_native_statement(&xml, Some("0x01")).unwrap());
        s
    }

    fn references_products(s: &Snapshot) -> bool {
        stale_stats(s)
            .into_iter()
            .find(|f| f.id == "stale-stats:shop.products")
            .unwrap()
            .queries
            .iter()
            .any(|r| r.id == "6")
    }

    #[test]
    fn only_the_selected_compilation_can_witness_a_statistics_reference() {
        let other = products_statement("0x02", PRODUCTS_STATISTIC);
        assert!(references_products(&compiled_products(PRODUCTS_STATISTIC, &other)));
        assert!(!references_products(&compiled_products("", &other)));
        assert!(!references_products(&compiled_products(&format!("<!-- {PRODUCTS_STATISTIC} -->"), "")));
    }

    #[test]
    fn statistics_references_must_identify_the_captured_catalog_and_schema() {
        for statistic in [
            PRODUCTS_STATISTIC.replace("[culprit_demo]", "[another_database]"),
            PRODUCTS_STATISTIC.replace(r#"Database="[culprit_demo]""#, ""),
            PRODUCTS_STATISTIC.replace(r#"Schema="[shop]""#, ""),
            PRODUCTS_STATISTIC.replace("[shop]", "[other]"),
            PRODUCTS_STATISTIC.replace("[products]", "[orders]"),
            PRODUCTS_STATISTIC.replace("[st_products]", "[other_stat]"),
        ] {
            assert!(!references_products(&compiled_products(&statistic, "")), "{statistic}");
        }
    }

    #[test]
    fn statistics_references_do_not_survive_sharing_or_come_from_raw_plan_text() {
        let mut s = compiled_products(PRODUCTS_STATISTIC, "");
        let roster = culprit_portable_roster::builtin_subset(std::slice::from_ref(&s.server.engine)).unwrap();
        let q = s.workload.as_mut().unwrap().queries.iter_mut().find(|q| q.id == "6").unwrap();
        let plan = q.plan.as_mut().unwrap();
        let shared = crate::redact::redact_plan_in(crate::test_support::plan(&roster, plan));
        assert!(plan.native().is_some());
        assert!(shared.native().is_none());
        plan.set_native(None).unwrap();
        assert!(plan.raw.as_deref().unwrap().contains(PRODUCTS_STATISTIC));
        assert!(!references_products(&s));
    }

    // A staging SQL Server reading: "no query has used it since it fell behind" for a statistic a plan that ran 6.3K
    // times in the window lists in its StatisticsInfo. A cached plan reused doesn't compile, so it runs on with the
    // statistic as it was; "No update is needed" was wrong for it.
    #[test]
    fn a_saved_statistics_reference_does_not_prove_current_use() {
        let mut s = compiled_products(PRODUCTS_STATISTIC, "");
        let q = s.workload.as_mut().unwrap().queries.iter_mut().find(|q| q.id == "6").unwrap();
        crate::analysis::plan_fixture::edit(q.plan.as_mut().unwrap(), |plan| {
            plan.root.seek_predicate = Some("[id] > [@P1]".into())
        });
        let f = stale_stats(&s).into_iter().find(|f| f.id == "stale-stats:shop.products").expect("finding");
        assert!(f.summary.contains("captured compilation"), "{}", f.summary);
        assert!(f.queries.iter().any(|r| r.id == "6"));
        assert_eq!(f.actionability, culprit_model::finding::Actionability::Information);
        assert!(f.fix.as_ref().unwrap().sql.is_none());
        // A unique equality lookup's cardinality doesn't depend on the statistic named in its stored XML.
        let q = s.workload.as_mut().unwrap().queries.iter_mut().find(|q| q.id == "6").unwrap();
        let plan = q.plan.as_mut().unwrap();
        crate::analysis::plan_fixture::edit(plan, |plan| {
            plan.root.kind = culprit_model::plan::NodeKind::Seek;
            plan.root.object = Some("shop.products".into());
            plan.root.index = Some("[pk_products]".into());
            plan.root.seek_predicate = Some("[shop].[products].[id]=[@P1]".into());
            plan.root.children.clear();
        });
        let index = s.indexes.iter_mut().find(|i| i.schema == "shop" && i.table == "products").unwrap();
        index.name = "pk_products".into();
        index.columns = vec!["id".into()];
        index.is_unique = true;
        let f = stale_stats(&s).into_iter().find(|f| f.id == "stale-stats:shop.products").unwrap();
        assert!(f.queries.is_empty());
        assert!(f.fix.as_ref().unwrap().sql.is_none());

        // Losing the typed identity or the catalog proof removes the unique-key exemption.
        let mut stale_label = s.clone();
        let q = stale_label.workload.as_mut().unwrap().queries.iter_mut().find(|q| q.id == "6").unwrap();
        crate::analysis::plan_fixture::edit(q.plan.as_mut().unwrap(), |plan| {
            plan.root.names.index = Some(culprit_model::SqlIdent::new("different_index").unwrap());
        });
        assert!(references_products(&stale_label), "the display label cannot establish a unique access path");

        let mut duplicate = s.indexes.iter().find(|index| index.name == "pk_products").unwrap().clone();
        duplicate.is_unique = false;
        s.indexes.push(duplicate);
        assert!(references_products(&s), "competing definitions cannot prove uniqueness");
        s.indexes.reverse();
        assert!(references_products(&s));
    }

    // A staging SQL Server reading: "26K rows changed (2026-09-08)" for two statistics, the count and the date of one of
    // them, and the other updated on Oct 13 with 3.9K changes.
    #[test]
    fn the_count_and_the_date_are_one_statistics() {
        let mut s = crate::analysis::waits::snapshot_with(culprit_portable_roster::engine_ids::MSSQL);
        let stat = |name: &str, at: &str, mods: f64| StatisticsInfo {
            schema: "shop".into(),
            table: "products".into(),
            name: name.into(),
            last_updated: Some(at.into()),
            rows: Some(20_000.0),
            rows_sampled: Some(20_000.0),
            modifications: Some(mods),
            auto_created: true,
        };
        s.statistics =
            vec![stat("st_a", "2026-10-13T09:00:00Z", 8_000.0), stat("st_b", "2026-09-08T02:00:00Z", 26_000.0)];
        let f = stale_stats(&s).into_iter().find(|f| f.id == "stale-stats:shop.products").expect("finding");
        assert!(
            f.summary.starts_with("26K changes to shop.products (20K rows) since st_b was last updated (2026-09-08), and 8.0K since st_a was (2026-10-13)."),
            "{}",
            f.summary
        );
        assert!(f.title.contains("26K recorded changes"), "{}", f.title);
        assert_eq!(f.impact.label, "26K changes");

        // A different statistic can have its own older row estimate. It is not the
        // denominator for the statistic whose changes and timestamp we report.
        s.statistics[0].rows = Some(30_000.0);
        for _ in 0..2 {
            let reordered = stale_stats(&s).into_iter().find(|f| f.id == "stale-stats:shop.products").unwrap();
            assert_eq!(reordered.summary, f.summary);
            assert_eq!(reordered.impact.score, f.impact.score);
            s.statistics.reverse();
        }
    }
}
