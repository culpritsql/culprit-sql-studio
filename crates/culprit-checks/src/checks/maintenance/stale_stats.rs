//! The `stale-stats` check: Tables whose optimizer statistics are far behind their data, which leads to bad row estimates and plans.

use super::*;
use crate::evidence::Requirement as Evidence;
use culprit_core::{QueryStat, key, t};

pub fn stale_stats_info(engines: culprit_core::CheckEngines<'_>) -> CheckInfo {
    CheckInfo {
        id: culprit_core::CheckId::parse("stale-stats").expect("declared check ID"),
        title: t!("check.stale_stats.info.title"),
        category: Category::Maintenance,
        engines: engines.where_supported(|s| s.stale_stats),
        requires: vec![Capability::Statistics],
        description: t!("check.stale_stats.info.description"),
    }
}

check!(
    StaleStatsCheck: stale_stats_info, select = roster,
    decide = stale_tables, policy = plans,
    render = stale_stats_finding,
    case<'s> = StaleTable<'s>,
    evidence = &[Evidence::Statistics],
);

/// The stale-stats findings of `snapshot`: its cases, each worded.
#[cfg(test)]
pub(crate) fn stale_stats(snapshot: &Snapshot) -> Vec<Finding> {
    {
        let snapshot: &culprit_core::SnapshotDraft = snapshot;
        let roster = culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
        let owner = roster.require(&snapshot.server.engine).unwrap();
        culprit_core::Check::run_in(
            &StaleStatsCheck,
            snapshot,
            culprit_core::EngineAccess::admitted(owner),
            culprit_core::CheckEngines::Admitted(&roster).plans(),
        )
    }
}

/// The metric counting the changes since the statistics were updated (SQL Server's modification counter and
/// PostgreSQL's n_mod_since_analyze count changes: a row updated twice is two), as refine finds it.
pub(crate) const CHANGES_SINCE_UPDATE: &str = key!("check.stale_stats.metric.changes");

pub struct Stale {
    pub(crate) schema: String,
    pub(crate) table: String,
    pub(crate) rows: f64,
    /// The most changes counted since any of its statistics was updated, and when that one was.
    pub(crate) modifications: f64,
    pub(crate) last_updated: Option<String>,
    pub(crate) names: Vec<String>,
    /// Each statistic past its threshold (SQL Server): its name, its changes and when it was last updated, the most
    /// changed first. Empty where the engine counts per table (PostgreSQL).
    pub(crate) each: Vec<(String, f64, Option<String>)>,
}

pub(crate) fn new_stale(
    schema: String,
    table: String,
    rows: f64,
    modifications: f64,
    last_updated: Option<String>,
    names: Vec<String>,
    each: Vec<(String, f64, Option<String>)>,
) -> Stale {
    Stale { schema, table, rows, modifications, last_updated, names, each }
}

/// A table whose statistics are far behind its data, and what the scan establishes about it.
pub struct StaleTable<'s> {
    access: culprit_core::EngineAccess,
    stale: Stale,
    /// Changes for each of its rows.
    ratio: f64,
    /// SQL Server updates the statistics itself (AUTO_UPDATE_STATISTICS on, or not reported off): the counts are
    /// information, not a request to refresh them.
    auto_update: bool,
    /// Saved plans that name one of its statistics (where SQL Server updates them itself).
    in_use: Vec<&'s QueryStat>,
    /// Heavy reads of the table are in this workload (where nothing updates the statistics by itself).
    hot: bool,
    severity: Severity,
}

/// Saved plans that name a statistic. Their XML describes the captured compilation, which may predate both the
/// current catalog statistics and later compilations of the same query. It does not prove current use or harm.
fn saved_plans_referencing<'a>(
    snapshot: &'a Snapshot,
    access: culprit_core::EngineAccess,
    plans: culprit_core::CheckPlans<'_>,
    schema: &str,
    table: &str,
    names: &[String],
) -> Vec<&'a QueryStat> {
    app_queries_in(snapshot, access)
        .filter(|q| crate::query_stopped(snapshot, q).is_none())
        .filter(|q| {
            let Some(plan) = crate::support::check_query_plan(q, Some(plans)).map(|p| p.wire()) else { return false };
            !only_unique_lookups(snapshot, plan, schema, table)
                && plan_statistics(plan).into_iter().any(|s| {
                    s.schema.eq_ignore_ascii_case(schema)
                        && s.table.eq_ignore_ascii_case(table)
                        && names.iter().any(|n| n.eq_ignore_ascii_case(&s.name))
                })
        })
        .collect()
}

fn stale_tables<'s>(
    snapshot: &'s Snapshot,
    access: culprit_core::EngineAccess,
    plans: culprit_core::CheckPlans<'_>,
) -> Vec<StaleTable<'s>> {
    let mut stale = Vec::new();
    stale.extend(crate::checks::mssql::stale_stats::stale_tables(snapshot, access.id()));
    stale.extend(crate::checks::postgres::stale_stats::stale_tables(snapshot, access.id()));
    stale.sort_by(|a, b| (b.modifications / b.rows.max(1.0)).total_cmp(&(a.modifications / a.rows.max(1.0))));
    stale
        .into_iter()
        .take(8)
        .map(|s| {
            let ratio = s.modifications / s.rows.max(1.0);
            let auto_update = crate::checks::mssql::stale_stats::auto_update_enabled(snapshot, access.id());
            let in_use = if auto_update {
                saved_plans_referencing(snapshot, access, plans, &s.schema, &s.table, &s.names)
            } else {
                Vec::new()
            };
            let hot = !auto_update && heavy_reads(snapshot, access, plans, &s.schema, &s.table);
            let severity = if hot && ratio >= 0.5 { Severity::Medium } else { Severity::Low };
            StaleTable { access, stale: s, ratio, auto_update, in_use, hot, severity }
        })
        .collect()
}

fn stale_stats_finding(_snapshot: &Snapshot, case: StaleTable<'_>) -> Finding {
    let s = &case.stale;
    let table_name = format!("{}.{}", s.schema, s.table);
    let mut f = finding("stale-stats", &table_name, Category::Maintenance, subject(SubjectKind::Table, &table_name));
    f.facts.cause = Some(culprit_core::FindingCause::TableStatistics);
    f.facts
        .catalog_refs
        .push(culprit_core::CatalogObjectRef::Table { schema: s.schema.clone(), table: s.table.clone() });
    if s.names.is_empty() {
        f.facts.catalog_refs.push(culprit_core::CatalogObjectRef::Statistics {
            schema: s.schema.clone(),
            table: s.table.clone(),
            name: s.table.clone(),
        });
    } else {
        for stat_name in &s.names {
            f.facts.catalog_refs.push(culprit_core::CatalogObjectRef::Statistics {
                schema: s.schema.clone(),
                table: s.table.clone(),
                name: stat_name.clone(),
            });
        }
    }
    // The modification counter counts changes (a row updated twice is two), not rows.
    let changes = format::count(s.modifications);
    f.title = if case.auto_update {
        t!("check.stale_stats.title.recorded", table = &s.table, changes = &changes)
    } else {
        t!(
            "check.stale_stats.title.stale",
            table = &s.table,
            changes = &changes,
            share = format::percent(case.ratio.min(9.99))
        )
    };
    let mut summary = vec![t!(
        "check.stale_stats.summary.changes",
        changes = &changes,
        table = &table_name,
        rows = format::count(s.rows),
        since = since_updated(s)
    )];
    summary.push(if case.auto_update {
        t!("check.stale_stats.summary.auto_update")
    } else {
        t!("check.stale_stats.summary.estimates")
    });
    if case.hot {
        summary.push(t!("check.stale_stats.summary.heavy_reads"));
    }
    f.summary = summary.join(" ");
    f.severity = case.severity;
    if case.auto_update {
        f.actionability = culprit_core::Actionability::Information;
        f.caveats.push(t!("check.stale_stats.caveat.auto_update"));
    }
    f.impact.score = base_score(f.severity) + case.ratio.min(2.0) * 3.0;
    f.impact.set_label(t!("check.stale_stats.impact", changes = &changes));
    f.confidence = Confidence::Medium;
    f.queries = query_refs(&case.in_use);
    f.metrics.push(Metric::said(CHANGES_SINCE_UPDATE, s.modifications, Unit::Count));
    f.metrics.push(Metric::said(culprit_core::key!("check.stale_stats.metric.rows"), s.rows, Unit::Rows));
    if !s.names.is_empty() {
        f.metrics
            .push(Metric::said_text(culprit_core::key!("check.stale_stats.metric.statistics"), format::list(&s.names)));
    }
    let profile = case.access.profile();
    let target = profile.dialect().qualified(&[&s.schema, &s.table]);
    f.fix = Some(if case.auto_update {
        Fix { summary: t!("check.stale_stats.fix.auto_update"), sql: None, cost: None }
    } else {
        profile.refresh_statistics(&target)
    });
    f.verify = vec![if case.auto_update {
        t!("check.stale_stats.verify.auto_update")
    } else {
        t!("check.stale_stats.verify.estimates", table = &s.table)
    }];
    f
}

/// Since when the changes were counted: the count and the date said together are one statistic's, the most changed
/// one, with the others' beside it.
fn since_updated(s: &Stale) -> String {
    let date = |at: &Option<String>| at.as_deref().map(short_date);
    match s.each.as_slice() {
        [] | [_] => match date(&s.last_updated) {
            Some(date) => t!("check.stale_stats.since.table_on", date = date),
            None => t!("check.stale_stats.since.table"),
        },
        [(name, _, at), (other, n, other_at)] => {
            let count = format::count(*n);
            match (date(at), date(other_at)) {
                (Some(date), Some(other_date)) => t!(
                    "check.stale_stats.since.two_both_on",
                    name = name,
                    date = date,
                    count = count,
                    other = other,
                    other_date = other_date
                ),
                (Some(date), None) => {
                    t!("check.stale_stats.since.two_first_on", name = name, date = date, count = count, other = other)
                }
                (None, Some(other_date)) => t!(
                    "check.stale_stats.since.two_other_on",
                    name = name,
                    count = count,
                    other = other,
                    other_date = other_date
                ),
                (None, None) => t!("check.stale_stats.since.two", name = name, count = count, other = other),
            }
        }
        [(name, _, at), rest @ ..] => match date(at) {
            Some(date) => {
                t!("check.stale_stats.since.many_on", name = name, date = date, others = rest.len().to_string())
            }
            None => t!("check.stale_stats.since.many", name = name, others = rest.len().to_string()),
        },
    }
}

/// A full equality on a unique key finds at most one row independently of its statistics. The stored plan's list of
/// statistics alone is no reason to refresh them for that access path.
fn only_unique_lookups(snapshot: &Snapshot, plan: &culprit_core::Plan, schema: &str, table: &str) -> bool {
    let nodes: Vec<_> = plan
        .nodes()
        .into_iter()
        .filter(|n| n.object.as_deref().is_some_and(|o| names_table(o, schema, table)))
        .collect();
    !nodes.is_empty()
        && nodes.iter().all(|n| {
            if n.kind != culprit_core::NodeKind::Seek {
                return false;
            }
            let Some(index) = n.index.as_deref() else { return false };
            let name = index.rsplit('.').next().unwrap_or(index).trim_matches(['[', ']', '"']);
            let equality = predicate_columns(n.seek_predicate.as_deref().unwrap_or_default()).equality;
            snapshot.indexes_on(schema, table).any(|i| {
                i.is_unique
                    && i.name.eq_ignore_ascii_case(name)
                    && !i.columns.is_empty()
                    && i.key_names().iter().all(|c| equality.iter().any(|e| e.eq_ignore_ascii_case(c)))
            })
        })
}

/// Whether statements that read `schema.table`, not the monitoring tools' and each a material share of database time
/// ([`crate::queries::MIN_SHARE`]), are in the workload.
fn heavy_reads(
    snapshot: &Snapshot,
    access: culprit_core::EngineAccess,
    plans: culprit_core::CheckPlans<'_>,
    schema: &str,
    table: &str,
) -> bool {
    crate::support::check_queries_touching(snapshot, schema, table, access.grammar(), Some(plans)).any(|(q, plan)| {
        !crate::support::check_monitoring_query(q, plan)
            && first_verb(main_statement(&q.text)).is_some_and(|(_, verb)| verb == "select")
            && query_impact(snapshot, &[q]).is_some_and(|i| {
                i.share >= crate::queries::MIN_SHARE && amount_severity_of(snapshot, &[q], i.share) >= Severity::Medium
            })
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use culprit_core::{Setting, StatisticsInfo};

    fn stale_products(settings: &[(&str, &str)]) -> Finding {
        let mut s = crate::waits::snapshot_with(culprit_core::engine_ids::MSSQL);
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
            assert_eq!(f.actionability, culprit_core::Actionability::Information);
            assert!(f.summary.contains("captured compilation"));
            assert!(f.fix.unwrap().sql.is_none());
            assert!(f.verify[0].contains("newly compiled plan"));
        }
        let f = stale_products(&[("is_auto_update_stats_on", "0")]);
        assert!(f.is_actionable());
        assert!(f.fix.unwrap().sql.is_some());
        assert!(f.summary.contains("Check current estimates against actual rows"));
    }

    // A staging SQL Server reading: "no query has used it since it fell behind" for a statistic a plan that ran 6.3K
    // times in the window lists in its StatisticsInfo. A cached plan reused doesn't compile, so it runs on with the
    // statistic as it was; "No update is needed" was wrong for it.
    #[test]
    fn a_saved_statistics_reference_does_not_prove_current_use() {
        let mut s = crate::waits::snapshot_with(culprit_core::engine_ids::MSSQL);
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
        crate::plan_fixture::edit(q.plan.as_mut().unwrap(), |plan| {
            plan.root.seek_predicate = Some("[id] > [@P1]".into())
        });
        crate::plan_fixture::edit(q.plan.as_mut().expect("a plan"), |plan| {
            plan.raw = Some(
            r#"<ShowPlanXML><StatisticsInfo LastUpdate="2026-10-01T00:00:00.00" ModificationCount="10" SamplingPercent="100" Statistics="[st_products]" Table="[products]" Schema="[shop]" Database="[culprit_demo]" /></ShowPlanXML>"#.into(),
        )
        });
        let f = stale_stats(&s).into_iter().find(|f| f.id == "stale-stats:shop.products").expect("finding");
        assert!(f.summary.contains("captured compilation"), "{}", f.summary);
        assert!(f.queries.iter().any(|r| r.id == "6"));
        assert_eq!(f.actionability, culprit_core::Actionability::Information);
        assert!(f.fix.unwrap().sql.is_none());
        // A unique equality lookup's cardinality doesn't depend on the statistic named in its stored XML.
        let q = s.workload.as_mut().unwrap().queries.iter_mut().find(|q| q.id == "6").unwrap();
        let plan = q.plan.as_mut().unwrap();
        crate::plan_fixture::edit(plan, |plan| {
            plan.root.kind = culprit_core::NodeKind::Seek;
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
        assert!(f.fix.unwrap().sql.is_none());
    }

    // A staging SQL Server reading: "26K rows changed (2026-09-08)" for two statistics, the count and the date of one of
    // them, and the other updated on Oct 13 with 3.9K changes.
    #[test]
    fn the_count_and_the_date_are_one_statistics() {
        let mut s = crate::waits::snapshot_with(culprit_core::engine_ids::MSSQL);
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
    }
}
