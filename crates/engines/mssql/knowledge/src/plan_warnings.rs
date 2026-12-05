//! Native compilation warnings and their initial capture evidence.

use culprit_check_kit::{
    MetricEvidence, MetricValue, Wording, Words,
    plan_warnings::{NativeWarning, NativeWarnings, WarningAuthority},
};
use culprit_model::plan::PortablePlan;
use culprit_model::{
    Fix, MetricKey, Unit,
    catalog::{StatisticsInfo, TableStat},
    finding::Confidence,
    format, key,
    plan::{PlanInsight, PlanWarning, PortablePlan},
    t,
};
use culprit_mssql_portable::{
    PLAN_POLICY,
    plan::{
        ConversionEffect, ConversionEvidence, MismatchAdvice, MssqlPlanRule, StaleIndexStatistics, conversion_evidence,
        stale_index_statistics, stale_index_statistics_detail,
    },
};
use std::sync::Arc;

pub fn read(
    plan: &PortablePlan,
    query_id: &str,
    query_text: &str,
    parameters: Option<&str>,
    insights: &[PlanInsight],
    statistics: &[StatisticsInfo],
    tables: &[TableStat],
) -> NativeWarnings {
    let conversion =
        conversion_evidence(plan, &PLAN_POLICY).filter(ConversionEvidence::has_native_warning).map(|evidence| {
            let conversion = Conversion {
                column: Some(evidence.column().to_owned()),
                target: Some(evidence.target().to_owned()),
                blocks_seek: evidence.blocks_seek(),
                effect: evidence.effect(),
                expression: Some(evidence.expression().to_owned()),
                parameters: parameters.map(str::to_owned),
                advice: MismatchAdvice::from_evidence(&evidence),
            };
            let subject_key = conversion.subject_key(query_id, query_text);
            let warning: Arc<dyn NativeWarning> = Arc::new(ConvertedColumn { conversion, subject_key });
            (evidence.node().map(|node| node.id), warning)
        });
    let statistics =
        insights.iter().find(|insight| insight.rule == MssqlPlanRule::MissingStatistics.id()).map(|insight| {
            let stale = stale_index_statistics(plan, &PLAN_POLICY);
            let now = stale.as_ref().and_then(|stale| statistics_now(statistics, tables, stale));
            Arc::new(MissingStatistics(StatisticsWarning { insight: Some(insight.clone()), stale, now }))
                as Arc<dyn NativeWarning>
        });
    let feedback = insights.iter().find(|insight| insight.rule == MssqlPlanRule::MemoryGrantFeedback.id()).cloned();
    NativeWarnings { conversion, statistics, feedback }
}

#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId, fixed = crate::ID)]
struct ConvertedColumn {
    conversion: Conversion,
    subject_key: Option<String>,
}

impl NativeWarning for ConvertedColumn {
    fn meaning(&self) -> WarningAuthority {
        let c = &self.conversion;
        WarningAuthority {
            warning: PlanWarning::ImplicitConversion,
            subject: c.column.clone(),
            subject_key: self.subject_key.clone(),
            grades_elapsed: c.blocks_seek,
            informational: matches!(c.effect, ConversionEffect::SeekObserved | ConversionEffect::OtherWarning),
            confidence: if c.blocks_seek { Confidence::High } else { Confidence::Medium },
        }
    }
    fn metrics(&self) -> Vec<MetricEvidence> {
        self.conversion
            .column
            .iter()
            .map(|column| MetricEvidence {
                key: Some(MetricKey::parse(key!("check.plan_warnings.metric.column")).expect("declared metric key")),
                value: MetricValue::Text(column.clone()),
            })
            .collect()
    }
    fn alternate_title(&self, column: &str) -> Option<String> {
        self.conversion.effect.warning_title(column)
    }
    fn word(&self, _: &Wording<'_>, query: &str, tense: &str) -> Words {
        let mut f = Words::default();
        let conversion = &self.conversion;
        {
            f.title = conversion.effect.warning_title(conversion.column.as_deref().unwrap_or_default()).unwrap_or_else(
                || match &conversion.column {
                    Some(c) if conversion.blocks_seek => {
                        t!("check.plan_warnings.title.conversion_stops_seek", column = c, query = query, tense = tense)
                    }
                    Some(c) => t!("check.plan_warnings.title.conversion", column = c, query = query, tense = tense),
                    None => t!("check.plan_warnings.title.conversion_unknown", query = query, tense = tense),
                },
            );
            f.summary = conversion_summary(conversion);
            f.fix = Some(Fix {
                summary: conversion.advice.fix(conversion.column.as_deref(), conversion.target.as_deref()),
                sql: None,
                cost: None,
            });
            if let Some(verification) = conversion.advice.verification() {
                f.verify.push(verification);
            }
            if conversion.column.is_some() {
                f.metric_labels.push(t!("check.plan_warnings.metric.column"));
            }
        }

        f
    }
}

#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId, fixed = crate::ID)]
struct MissingStatistics(StatisticsWarning);

impl NativeWarning for MissingStatistics {
    fn meaning(&self) -> WarningAuthority {
        WarningAuthority {
            warning: PlanWarning::MissingStatistics,
            subject: None,
            subject_key: None,
            grades_elapsed: false,
            informational: true,
            confidence: Confidence::Medium,
        }
    }
    fn metrics(&self) -> Vec<MetricEvidence> {
        Vec::new()
    }
    fn word(&self, wording: &Wording<'_>, query: &str, _: &str) -> Words {
        let mut f = Words::default();
        {
            let StatisticsWarning { insight, stale, now } = &self.0;
            f.title = t!("check.plan_warnings.title.statistics", query = query);
            f.summary = t!("check.plan_warnings.summary.statistics");
            f.fix = Some(match insight {
                Some(i) => {
                    f.summary = i.detail.clone();
                    if let Some(stale) = stale {
                        f.title = t!(
                            "check.plan_warnings.title.statistics_on",
                            query = query,
                            columns = format::list(&stale.columns)
                        );
                        if let Some(now) = now {
                            f.summary = stale_index_statistics_detail(
                                stale,
                                Some(&statistics_now_said(wording.taken_at().as_str(), now)),
                            );
                        }
                    }
                    Fix { summary: i.fix.clone(), sql: i.fix_sql.clone(), cost: None }
                }
                None => Fix { summary: t!("check.plan_warnings.fix.statistics"), sql: None, cost: None },
            });
        }

        f
    }
}

/// A compilation-time statistics warning, and what reads it.
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId)]
struct StatisticsWarning {
    /// The plan's own reading of the warning.
    insight: Option<PlanInsight>,
    /// The index keys it names, where every column it names is one.
    stale: Option<StaleIndexStatistics>,
    /// What the catalog says of those statistics now.
    now: Option<StatisticsNow>,
}

/// A type mismatch: the database converts a column to compare it with a parameter of another type.
#[derive(Clone, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId)]
struct Conversion {
    /// The column converted, and the type it is converted to, where the plan says.
    column: Option<String>,
    target: Option<String>,
    /// SQL Server says the conversion stops a seek ("Seek Plan"), not only that it affects estimates.
    blocks_seek: bool,
    effect: ConversionEffect,
    /// The conversion as the plan writes it.
    expression: Option<String>,
    /// The parameters the application declares.
    parameters: Option<String>,
    /// The original plan's qualified input contract, independent of wording and merged query impact.
    advice: MismatchAdvice,
}

impl Conversion {
    fn subject_key(&self, query_id: &str, query_text: &str) -> Option<String> {
        Some(match &self.advice {
            MismatchAdvice::TableValuedParameter { input, column, target } => {
                let identity = serde_json::to_vec(&(query_id, query_text, input, column, target))
                    .expect("the conversion identity contains only strings");
                format!("implicit-conversion:tvp:{}", culprit_model::plan::digest(&identity))
            }
            MismatchAdvice::TableValuedParameterCounterpart {
                input,
                input_reference,
                column_reference,
                target,
                ..
            } => {
                let identity =
                    serde_json::to_vec(&(query_id, query_text, input, input_reference, column_reference, target))
                        .expect("the comparison identity contains only native strings");
                format!("implicit-conversion:tvp-counterpart:{}", culprit_model::plan::digest(&identity))
            }
            MismatchAdvice::ColumnTypes => format!("implicit-conversion:{}", self.column.as_ref()?),
        })
    }
}

/// What the catalog says now of the statistics a plan warned held nothing usable.
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId)]
struct StatisticsNow {
    indexes: Vec<IndexStatistics>,
    /// The table's rows when the plan was compiled, and now.
    table_then: Option<f64>,
    table_now: Option<f64>,
}

#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId)]
struct IndexStatistics {
    index: String,
    updated: String,
    /// The table's rows when they were updated, and the changes counted since.
    rows: Option<f64>,
    changes: Option<f64>,
}

/// What a type mismatch makes the database do, what SQL Server says it costs, and what the application declares.
fn conversion_summary(c: &Conversion) -> String {
    let column = c.column.clone().unwrap_or_else(|| t!("check.plan_warnings.summary.a_column"));
    let consequence = c.effect.consequence().unwrap_or_else(|| {
        if c.blocks_seek {
            t!("check.plan_warnings.summary.blocks_seek")
        } else {
            t!("check.plan_warnings.summary.estimates")
        }
    });
    if let Some(summary) = c.advice.summary() {
        return format!("{summary} {consequence}");
    }
    let mut summary = vec![
        match &c.expression {
            Some(expression) => t!(
                "check.plan_warnings.summary.convert_expression",
                column = column,
                expression = truncate(expression, 140)
            ),
            None => t!("check.plan_warnings.summary.convert", column = column),
        },
        consequence,
    ];
    let unicode = c.target.as_deref().is_some_and(|t| t.to_ascii_lowercase().starts_with("nvarchar"));
    summary.extend(match &c.parameters {
        Some(p) if p.to_ascii_lowercase().contains("nvarchar") => {
            Some(t!("check.plan_warnings.summary.parameters_unicode", parameters = truncate(p, 120)))
        }
        Some(p) => Some(t!("check.plan_warnings.summary.parameters", parameters = truncate(p, 120))),
        None if unicode => Some(t!("check.plan_warnings.summary.unicode")),
        None => None,
    });
    summary.join(" ")
}

/// What the catalog says now of the statistics a plan warned held nothing usable: when each was last updated, from how
/// many rows, and the changes counted since, with the table's rows when the plan was compiled and now. None when the
/// scan read none of them.
fn statistics_now(
    statistics: &[StatisticsInfo],
    tables: &[TableStat],
    stale: &StaleIndexStatistics,
) -> Option<StatisticsNow> {
    let (schema, table) = match stale.table.rsplit_once('.') {
        Some((schema, table)) => (schema.rsplit('.').next(), table),
        None => (None, stale.table.as_str()),
    };
    let same_table =
        |s: &str, t: &str| t.eq_ignore_ascii_case(table) && schema.is_none_or(|schema| s.eq_ignore_ascii_case(schema));
    let indexes: Vec<IndexStatistics> = stale
        .indexes
        .iter()
        .filter_map(|index| {
            let st = statistics
                .iter()
                .find(|st| same_table(&st.schema, &st.table) && st.name.eq_ignore_ascii_case(index))?;
            Some(IndexStatistics {
                index: index.clone(),
                updated: st.last_updated.clone()?,
                rows: st.rows,
                changes: st.modifications,
            })
        })
        .collect();
    if indexes.is_empty() {
        return None;
    }
    let table_now = tables.iter().find(|t| same_table(&t.schema, &t.name)).and_then(|t| t.rows);
    Some(StatisticsNow { indexes, table_then: stale.table_rows, table_now })
}

/// [`StatisticsNow`] in a sentence: each index's statistics, then the table's rows.
fn statistics_now_said(taken_at: &str, now: &StatisticsNow) -> String {
    let rows = |n: f64| t!("check.plan_warnings.statistics.rows", n = n, count = format::count(n));
    let mut clauses: Vec<String> = now
        .indexes
        .iter()
        .map(|st| {
            let (index, date) = (&st.index, format::friendly_date(&st.updated, taken_at));
            let changes = |m: f64| t!("check.plan_warnings.statistics.changes", n = m, count = format::count(m));
            match (st.rows, st.changes) {
                (Some(n), Some(m)) if m > 0.0 => t!(
                    "check.plan_warnings.statistics.updated_rows_changes",
                    index = index,
                    date = date,
                    rows = rows(n),
                    changes = changes(m)
                ),
                (Some(n), Some(_)) => {
                    t!(
                        "check.plan_warnings.statistics.updated_rows_unchanged",
                        index = index,
                        date = date,
                        rows = rows(n)
                    )
                }
                (Some(n), None) => {
                    t!("check.plan_warnings.statistics.updated_rows", index = index, date = date, rows = rows(n))
                }
                (None, Some(m)) if m > 0.0 => t!(
                    "check.plan_warnings.statistics.updated_changes",
                    index = index,
                    date = date,
                    changes = changes(m)
                ),
                (None, Some(_)) => t!("check.plan_warnings.statistics.updated_unchanged", index = index, date = date),
                (None, None) => t!("check.plan_warnings.statistics.updated", index = index, date = date),
            }
        })
        .collect();
    clauses.extend(match (now.table_then, now.table_now) {
        (Some(then), Some(now)) => {
            Some(t!("check.plan_warnings.statistics.table_then_now", then = rows(then), now = format::count(now)))
        }
        (Some(then), None) => Some(t!("check.plan_warnings.statistics.table_then", then = rows(then))),
        (None, Some(now)) => Some(t!("check.plan_warnings.statistics.table_now", now = rows(now))),
        (None, None) => None,
    });
    clauses.join(" ")
}

fn truncate(s: &str, max: usize) -> String {
    if s.chars().count() <= max {
        return s.to_owned();
    }
    s.chars().take(max).collect::<String>() + "…"
}
