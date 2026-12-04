//! The `stale-stats` check: Tables whose optimizer statistics are far behind their data, which leads to bad row estimates and plans.

use std::sync::LazyLock;

use super::kit::{Bound, kit_entry, legacy_info, native_assessment, number};
use super::*;
use crate::QueryStat;
use crate::analysis::evidence::Requirement as UpperEvidence;
use culprit_check_kit::{
    Applicability, CheckDecl, Decision, Diagnosis, Evidence, ImpactEvidence, Scan, ScoreBasis, Verdict, Wording, Words,
    evidence::Requirement,
};
use culprit_model::{
    CheckId, FindingFacts, Result,
    finding::{Actionability, FindingRole, Subject},
};
use culprit_model::{key, t};

static DECLARATION: LazyLock<CheckDecl> = LazyLock::new(|| {
    let mut decl = CheckDecl::new(CheckId::parse("stale-stats").expect("a valid check id"), Category::Maintenance);
    decl.applicability = Applicability::Where(|engine| engine.spec().check_support().stale_stats);
    decl.capabilities = &[Capability::Statistics];
    decl.requires = &[Requirement::Observed(native_assessment)];
    decl.refine_role = Some(FindingRole::StaleStats);
    decl
});

pub fn stale_stats_info(engines: crate::CheckEngines<'_>) -> CheckInfo {
    legacy_info(&DECLARATION, engines, t!("check.stale_stats.info.title"), t!("check.stale_stats.info.description"))
}

kit_entry!(StaleStatsCheck: stale_stats_info, decide = prepare_stale_stats, evidence = &[UpperEvidence::Statistics]);

pub(crate) struct StaleStatsDiagnosis<'a> {
    tables: Bound<'a, Vec<StaleTable<'a>>>,
}

pub(crate) fn prepare_stale_stats<'a>(
    snapshot: &'a Snapshot,
    access: crate::EngineAccess,
    plans: crate::CheckPlans<'_>,
    base: &'a culprit_model::SnapshotBase,
) -> StaleStatsDiagnosis<'a> {
    StaleStatsDiagnosis { tables: Bound::new(base, stale_tables(snapshot, access, plans)) }
}

impl<'a> Diagnosis for StaleStatsDiagnosis<'a> {
    type Case<'s> = StaleTable<'a>;

    fn declaration(&self) -> &CheckDecl {
        &DECLARATION
    }

    fn decide<'s>(&self, scan: &Scan<'s>) -> Result<Vec<Decision<Self::Case<'s>>>> {
        self.tables.get(scan).into_iter().flatten().cloned().map(decision).collect()
    }

    fn verdict(&self, case: &Self::Case<'_>) -> Verdict {
        judge(case)
    }

    fn word(&self, wording: &Wording<'_>, case: &Self::Case<'_>) -> Words {
        words(wording, case)
    }
}

culprit_check_kit::diagnose!(StaleStatsDiagnosis<'_>);

/// The stale-stats findings of `snapshot`: its cases, each worded.
#[cfg(test)]
pub(crate) fn stale_stats(snapshot: &Snapshot) -> Vec<Finding> {
    {
        let snapshot: &crate::SnapshotDraft = snapshot;
        let roster = culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
        let owner = roster.require(&snapshot.server.engine).unwrap();
        crate::Check::run_in(
            &StaleStatsCheck,
            snapshot,
            crate::EngineAccess::admitted(owner),
            crate::CheckEngines::Admitted(&roster).plans(),
        )
    }
}

/// The metric counting the changes since the statistics were updated (SQL Server's modification counter and
/// PostgreSQL's n_mod_since_analyze count changes: a row updated twice is two), as refine finds it.
pub(crate) const CHANGES_SINCE_UPDATE: &str = key!("check.stale_stats.metric.changes");

#[derive(Clone)]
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
#[derive(Clone)]
pub struct StaleTable<'s> {
    access: crate::EngineAccess,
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
}

/// Saved plans that name a statistic. Their XML describes the captured compilation, which may predate both the
/// current catalog statistics and later compilations of the same query. It does not prove current use or harm.
fn saved_plans_referencing<'a>(
    snapshot: &'a Snapshot,
    access: crate::EngineAccess,
    plans: crate::CheckPlans<'_>,
    schema: &str,
    table: &str,
    names: &[String],
) -> Vec<&'a QueryStat> {
    app_queries_in(snapshot, access)
        .filter(|q| crate::analysis::query_stopped(snapshot, q).is_none())
        .filter(|q| {
            let Some(plan) = crate::analysis::support::check_query_plan(q, Some(plans)).map(|p| p.wire()) else {
                return false;
            };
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
    access: crate::EngineAccess,
    plans: crate::CheckPlans<'_>,
) -> Vec<StaleTable<'s>> {
    let mut stale = Vec::new();
    stale.extend(crate::analysis::checks::mssql::stale_stats::stale_tables(snapshot, access.id()));
    stale.extend(crate::analysis::checks::postgres::stale_stats::stale_tables(snapshot, access.id()));
    stale.sort_by(|a, b| (b.modifications / b.rows.max(1.0)).total_cmp(&(a.modifications / a.rows.max(1.0))));
    stale
        .into_iter()
        .take(8)
        .map(|s| {
            let ratio = s.modifications / s.rows.max(1.0);
            let auto_update = crate::analysis::checks::mssql::stale_stats::auto_update_enabled(snapshot, access.id());
            let in_use = if auto_update {
                saved_plans_referencing(snapshot, access, plans, &s.schema, &s.table, &s.names)
            } else {
                Vec::new()
            };
            let hot = !auto_update && heavy_reads(snapshot, access, plans, &s.schema, &s.table);
            StaleTable { access, stale: s, ratio, auto_update, in_use, hot }
        })
        .collect()
}

fn decision(case: StaleTable<'_>) -> Result<Decision<StaleTable<'_>>> {
    use culprit_model::finding::QueryRef;
    let s = &case.stale;
    let table_name = format!("{}.{}", s.schema, s.table);
    let mut facts =
        FindingFacts { cause: Some(culprit_model::finding::FindingCause::TableStatistics), ..Default::default() };
    facts
        .catalog_refs
        .push(culprit_model::finding::CatalogObjectRef::Table { schema: s.schema.clone(), table: s.table.clone() });
    let names = if s.names.is_empty() { std::slice::from_ref(&s.table) } else { &s.names };
    for name in names {
        facts.catalog_refs.push(culprit_model::finding::CatalogObjectRef::Statistics {
            schema: s.schema.clone(),
            table: s.table.clone(),
            name: name.clone(),
        });
    }
    let mut metrics = vec![
        number(CHANGES_SINCE_UPDATE, s.modifications, Unit::Count)?,
        number("check.stale_stats.metric.rows", s.rows, Unit::Rows)?,
    ];
    if !s.names.is_empty() {
        metrics.push(number("check.stale_stats.metric.statistics", 0.0, Unit::Text)?);
    }
    let queries = case.in_use.iter().map(|q| QueryRef { id: q.id.clone(), plan_node: None, note: None }).collect();
    let score = base_score(judge(&case).severity) + case.ratio.min(2.0) * 3.0;
    Ok(Decision {
        subject_key: table_name.clone(),
        subject: Subject { kind: SubjectKind::Table, name: table_name },
        evidence: Evidence {
            impact: ImpactEvidence { score: ScoreBasis::Explicit(score), ..Default::default() },
            metrics,
            queries,
            verification_basis: culprit_model::finding::VerificationBasis::Rescan,
            ..Default::default()
        },
        facts,
        rate_basis: Default::default(),
        tense: culprit_check_kit::Tense::Current,
        case,
    })
}

fn judge(case: &StaleTable<'_>) -> Verdict {
    Verdict {
        severity: if case.hot && case.ratio >= 0.5 { Severity::Medium } else { Severity::Low },
        actionability: if case.auto_update { Actionability::Information } else { Actionability::OptionalImprovement },
        confidence: Confidence::Medium,
        category: Category::Maintenance,
    }
}

fn words(wording: &Wording<'_>, case: &StaleTable<'_>) -> Words {
    let s = &case.stale;
    let table_name = format!("{}.{}", s.schema, s.table);
    // The modification counter counts changes (a row updated twice is two), not rows.
    let changes = format::count(s.modifications);
    let title = if case.auto_update {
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

    let mut metric_labels = vec![t!("check.stale_stats.metric.changes"), t!("check.stale_stats.metric.rows")];
    let mut metric_texts = vec![None; metric_labels.len()];
    if !s.names.is_empty() {
        metric_labels.push(t!("check.stale_stats.metric.statistics"));
        metric_texts.push(Some(format::list(&s.names)));
    }
    let fix = if case.auto_update {
        Fix { summary: t!("check.stale_stats.fix.auto_update"), sql: None, cost: None }
    } else {
        let target = wording.qualified_name(&[&s.schema, &s.table]);
        case.access.profile().refresh_statistics(&target)
    };
    Words {
        title,
        summary: summary.join(" "),
        impact_label: t!("check.stale_stats.impact", changes = &changes),
        caveats: if case.auto_update { vec![t!("check.stale_stats.caveat.auto_update")] } else { Vec::new() },
        metric_labels,
        metric_texts,
        fix: Some(fix),
        verify: vec![if case.auto_update {
            t!("check.stale_stats.verify.auto_update")
        } else {
            t!("check.stale_stats.verify.estimates", table = &s.table)
        }],
        ..Default::default()
    }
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
fn only_unique_lookups(snapshot: &Snapshot, plan: &crate::Plan, schema: &str, table: &str) -> bool {
    let nodes: Vec<_> = plan
        .nodes()
        .into_iter()
        .filter(|n| n.object.as_deref().is_some_and(|o| names_table(o, schema, table)))
        .collect();
    !nodes.is_empty()
        && nodes.iter().all(|n| {
            if n.kind != crate::NodeKind::Seek {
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
    access: crate::EngineAccess,
    plans: crate::CheckPlans<'_>,
    schema: &str,
    table: &str,
) -> bool {
    crate::analysis::support::check_queries_touching(snapshot, schema, table, access.grammar(), Some(plans)).any(
        |(q, plan)| {
            !crate::analysis::support::check_monitoring_query(q, plan)
                && first_verb(main_statement(&q.text)).is_some_and(|(_, verb)| verb == "select")
                && query_impact(snapshot, &[q]).is_some_and(|i| {
                    i.share >= crate::analysis::queries::MIN_SHARE
                        && amount_severity_of(snapshot, &[q], i.share) >= Severity::Medium
                })
        },
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Setting, StatisticsInfo};

    fn stale_products(settings: &[(&str, &str)]) -> Finding {
        let mut s = crate::analysis::waits::snapshot_with(crate::engine_ids::MSSQL);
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
            assert_eq!(f.actionability, crate::Actionability::Information);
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
        let mut s = crate::analysis::waits::snapshot_with(crate::engine_ids::MSSQL);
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
        crate::analysis::plan_fixture::edit(q.plan.as_mut().unwrap(), |plan| {
            plan.root.seek_predicate = Some("[id] > [@P1]".into())
        });
        crate::analysis::plan_fixture::edit(q.plan.as_mut().expect("a plan"), |plan| {
            plan.raw = Some(
            r#"<ShowPlanXML><StatisticsInfo LastUpdate="2026-10-01T00:00:00.00" ModificationCount="10" SamplingPercent="100" Statistics="[st_products]" Table="[products]" Schema="[shop]" Database="[culprit_demo]" /></ShowPlanXML>"#.into(),
        )
        });
        let f = stale_stats(&s).into_iter().find(|f| f.id == "stale-stats:shop.products").expect("finding");
        assert!(f.summary.contains("captured compilation"), "{}", f.summary);
        assert!(f.queries.iter().any(|r| r.id == "6"));
        assert_eq!(f.actionability, crate::Actionability::Information);
        assert!(f.fix.unwrap().sql.is_none());
        // A unique equality lookup's cardinality doesn't depend on the statistic named in its stored XML.
        let q = s.workload.as_mut().unwrap().queries.iter_mut().find(|q| q.id == "6").unwrap();
        let plan = q.plan.as_mut().unwrap();
        crate::analysis::plan_fixture::edit(plan, |plan| {
            plan.root.kind = crate::NodeKind::Seek;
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
        let mut s = crate::analysis::waits::snapshot_with(crate::engine_ids::MSSQL);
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
