//! Words and evidence for the configuration check on an admitted portable scan.
use std::sync::LazyLock;

use culprit_check_kit::{
    Applicability, Check, CheckDecl, Contributed, Decision, Diagnosis, Evidence, MetricEvidence, MetricValue, Scan,
    Tense, Verdict, Wording, Words, first_few,
};
use culprit_model::{
    Capability, Fix, MetricKey, SectionProvenance, Severity, Unit,
    finding::{Actionability, Category, Confidence, SubjectKind},
    format, t,
};

use super::{ConfigCase, ConfigInput, decide_config, subject};
use crate::foreign_keys::{BrokenForeignKey, BrokenForeignKeys};

/// Keys that the finding lists row by row. Its fix asks SQLite for all of them.
const KEYS_LISTED: usize = 5;

static DECLARATION: LazyLock<CheckDecl> = LazyLock::new(|| CheckDecl {
    applicability: Applicability::Engines(super::APPLICABLE_ENGINES),
    ..(*culprit_check_kit::settings::CONFIGURATION).clone()
});

pub fn bind_config<'a>(origin: SectionProvenance, broken: Option<&'a BrokenForeignKeys>) -> impl Check + 'a {
    ConfigDiagnosis(Contributed::new(origin, broken))
}

struct ConfigDiagnosis<'a>(Contributed<Option<&'a BrokenForeignKeys>>);

impl Diagnosis for ConfigDiagnosis<'_> {
    type Case<'s> = ConfigCase<'s>;

    fn declaration(&self) -> &CheckDecl {
        &DECLARATION
    }

    fn decide<'s>(&self, scan: &Scan<'s>) -> culprit_model::Result<Vec<Decision<Self::Case<'s>>>> {
        let fields = scan.base().fields();
        let number = |name| {
            fields
                .settings
                .iter()
                .find(|setting| setting.name == name)
                .and_then(|setting| setting.value.trim().parse::<f64>().ok())
        };
        let input = ConfigInput {
            has_statistics: scan.server().has(Capability::Statistics),
            tables: &fields.tables,
            indexes: &fields.indexes,
            pages: number("page_count"),
            free_pages: number("freelist_count"),
            page_size: number("page_size"),
            auto_vacuum: (number("auto_vacuum") == Some(2.0)).then_some(2),
            broken_foreign_keys: scan.contribution(&self.0)?.map_or(&[], |broken| &broken.keys),
        };
        Ok(decide_config(&input).into_iter().map(|case| evidence(case, &scan.server().database)).collect())
    }

    fn verdict(&self, case: &Self::Case<'_>) -> Verdict {
        match case {
            // Data that is already wrong, not a setting that could be better.
            ConfigCase::BrokenForeignKeys(_) => {
                Verdict { severity: Severity::Medium, actionability: Actionability::NeedsAttention, ..VERDICT }
            }
            _ => VERDICT,
        }
    }

    fn word(&self, _: &Wording<'_>, case: &Self::Case<'_>) -> Words {
        words(case)
    }
}

culprit_check_kit::diagnose!(ConfigDiagnosis<'_>);

fn numeric(key: &str, value: f64, unit: Unit) -> MetricEvidence {
    metric(key, MetricValue::Number { value, unit })
}

fn text(key: &str, value: String) -> MetricEvidence {
    metric(key, MetricValue::Text(value))
}

fn metric(key: &str, value: MetricValue) -> MetricEvidence {
    MetricEvidence { key: Some(MetricKey::parse(key).expect("registered metric key")), value }
}

const VERDICT: Verdict = Verdict {
    category: Category::Maintenance,
    severity: Severity::Low,
    confidence: Confidence::High,
    actionability: Actionability::OptionalImprovement,
};

fn evidence<'s>(case: ConfigCase<'s>, database: &str) -> Decision<ConfigCase<'s>> {
    use culprit_model::finding::CatalogObjectRef;
    let (key, subject, metrics, catalog_refs) = match &case {
        ConfigCase::NoStatistics { secondary, .. } => (
            "sqlite-statistics".into(),
            subject(SubjectKind::Database, database),
            vec![numeric("check.config.sqlite_statistics.metric.secondary", *secondary as f64, Unit::Count)],
            Vec::new(),
        ),
        ConfigCase::FreePages { free_bytes, share, .. } => (
            "sqlite-free-pages".into(),
            subject(SubjectKind::Database, database),
            vec![
                numeric("check.config.sqlite_free_pages.metric.free_pages", *free_bytes, Unit::Bytes),
                numeric("check.config.sqlite_free_pages.metric.share", *share, Unit::Ratio),
            ],
            Vec::new(),
        ),
        ConfigCase::BrokenForeignKeys(keys) => (
            "sqlite-foreign-keys".into(),
            subject(SubjectKind::Database, database),
            first_few(KEYS_LISTED, keys.iter()).into_iter().flat_map(row_metrics).collect(),
            keys.iter()
                .map(|key| CatalogObjectRef::Table { schema: "main".into(), table: key.table.clone() })
                .collect(),
        ),
        ConfigCase::IndexStatistics { table, missing } => {
            let mut refs = vec![CatalogObjectRef::Table { schema: table.schema.clone(), table: table.name.clone() }];
            refs.extend(missing.iter().map(|index| CatalogObjectRef::Index {
                schema: table.schema.clone(),
                table: table.name.clone(),
                index: index.name.clone(),
            }));
            (
                format!("sqlite-statistics:{}", table.qualified()),
                subject(SubjectKind::Table, table.qualified()),
                vec![text(
                    "check.config.sqlite_index_statistics.metric.indexes",
                    missing.iter().map(|index| index.name.as_str()).collect::<Vec<_>>().join(", "),
                )],
                refs,
            )
        }
    };
    let upkeep = matches!(case, ConfigCase::NoStatistics { .. });
    let mut decision = Decision {
        case,
        subject_key: key,
        subject,
        evidence: Evidence::default(),
        facts: Default::default(),
        rate_basis: Default::default(),
        tense: Tense::Current,
    };
    decision.facts.catalog_refs = catalog_refs;
    decision.facts.advice.upkeep_on_connection_close = upkeep;
    decision.evidence.metrics = metrics;
    decision
}

/// How many rows a key has, and which. A shared copy keeps the number and hides the row IDs, as it does with every text
/// that isn't a name.
fn row_metrics(key: &BrokenForeignKey) -> Vec<MetricEvidence> {
    let mut metrics = vec![numeric("check.config.sqlite_foreign_keys.metric.rows", f64::from(key.rows), Unit::Count)];
    if !key.row_ids.is_empty() {
        let more = if key.row_ids.len() < key.rows as usize { ", …" } else { "" };
        metrics.push(text("check.config.sqlite_foreign_keys.metric.row_ids", key.row_ids.join(", ") + more));
    }
    metrics
}

fn row_labels(key: &BrokenForeignKey) -> Vec<String> {
    let columns = key.columns.join(", ");
    let rows = if key.more {
        t!(
            "check.config.sqlite_foreign_keys.metric.rows_at_least",
            table = &key.table,
            columns = &columns,
            parent = &key.parent
        )
    } else {
        t!("check.config.sqlite_foreign_keys.metric.rows", table = &key.table, columns = &columns, parent = &key.parent)
    };
    let row_ids = t!("check.config.sqlite_foreign_keys.metric.row_ids", table = &key.table, columns = &columns);
    std::iter::once(rows).chain((!key.row_ids.is_empty()).then_some(row_ids)).collect()
}

pub(crate) fn words(case: &ConfigCase<'_>) -> Words {
    use culprit_model::{AdviceIdentifierQuote, AdviceSql, SuggestedSql};
    use culprit_sqlite_portable::advice_fragments as frag;
    match *case {
        ConfigCase::NoStatistics { secondary, rows_known } => {
            let mut summary = vec![t!(
                "check.config.sqlite_statistics.summary",
                n = secondary,
                count = format::digits(secondary.to_string())
            )];
            if !rows_known {
                summary.push(t!("check.config.sqlite_statistics.sizes_unknown"));
            }
            Words {
                title: t!("check.config.sqlite_statistics.title"),
                summary: summary.join(" "),
                impact_label: t!("check.config.sqlite_statistics.impact"),
                metric_labels: vec![t!("check.config.sqlite_statistics.metric.secondary")],
                fix: Some(Fix {
                    summary: t!("check.config.sqlite_statistics.fix"),
                    sql: Some(SuggestedSql::from_fragment(frag::ANALYZE_ALL)),
                    cost: Some(t!("check.config.sqlite_statistics.fix_cost")),
                }),
                verify: vec![t!("check.config.sqlite_statistics.verify")],
                ..Words::default()
            }
        }
        ConfigCase::FreePages { free_bytes, share, incremental } => {
            let size = format::bytes(free_bytes);
            Words {
                title: t!("check.config.sqlite_free_pages.title", size = &size, share = format::percent(share)),
                summary: t!("check.config.sqlite_free_pages.summary"),
                impact_label: t!("check.config.sqlite_free_pages.impact", size = &size),
                metric_labels: vec![
                    t!("check.config.sqlite_free_pages.metric.free_pages"),
                    t!("check.config.sqlite_free_pages.metric.share"),
                ],
                fix: Some(if incremental {
                    Fix {
                        summary: t!("check.config.sqlite_free_pages.fix.incremental"),
                        sql: Some(SuggestedSql::from_fragment(frag::INCREMENTAL_VACUUM)),
                        cost: None,
                    }
                } else {
                    Fix {
                        summary: t!("check.config.sqlite_free_pages.fix.vacuum"),
                        sql: Some(SuggestedSql::from_fragment(frag::ENABLE_INCREMENTAL_VACUUM)),
                        cost: Some(t!("check.config.sqlite_free_pages.fix_cost.vacuum")),
                    }
                }),
                verify: vec![t!("check.config.sqlite_free_pages.verify")],
                ..Words::default()
            }
        }
        ConfigCase::BrokenForeignKeys(ref keys) => {
            let count = |n: usize| format::digits(n.to_string());
            let rows = keys.iter().map(|key| key.rows as usize).sum();
            let impact = if keys.iter().any(|key| key.more) {
                t!("check.config.sqlite_foreign_keys.impact_at_least", n = rows, count = count(rows))
            } else {
                t!("check.config.sqlite_foreign_keys.impact", n = rows, count = count(rows))
            };
            Words {
                title: t!("check.config.sqlite_foreign_keys.title", n = keys.len(), count = count(keys.len())),
                summary: t!("check.config.sqlite_foreign_keys.summary"),
                impact_label: impact,
                metric_labels: first_few(KEYS_LISTED, keys.iter()).into_iter().flat_map(row_labels).collect(),
                fix: Some(Fix {
                    summary: t!("check.config.sqlite_foreign_keys.fix"),
                    sql: Some(SuggestedSql::from_fragment(frag::CHECK_FOREIGN_KEYS)),
                    cost: None,
                }),
                verify: vec![t!("check.config.sqlite_foreign_keys.verify")],
                ..Words::default()
            }
        }
        ConfigCase::IndexStatistics { table, ref missing } => {
            let count = format::digits(missing.len().to_string());
            Words {
                title: t!(
                    "check.config.sqlite_index_statistics.title",
                    table = &table.name,
                    n = missing.len(),
                    count = &count
                ),
                summary: t!("check.config.sqlite_index_statistics.summary"),
                impact_label: t!("check.config.sqlite_index_statistics.impact", n = missing.len(), count = &count),
                metric_labels: vec![t!("check.config.sqlite_index_statistics.metric.indexes")],
                fix: Some(Fix {
                    summary: t!("check.config.sqlite_index_statistics.fix"),
                    sql: {
                        let mut sql = AdviceSql::builder();
                        sql.fragment(frag::ANALYZE)
                            .qualified_object(
                                &[&table.schema, &table.name],
                                &frag::ADVICE_SYNTAX,
                                AdviceIdentifierQuote::Engine,
                            )
                            .fragment(frag::SEMICOLON);
                        Some(SuggestedSql::advice(sql.build()))
                    },
                    cost: Some(t!("check.config.sqlite_index_statistics.fix_cost")),
                }),
                verify: vec![t!("check.config.sqlite_index_statistics.verify")],
                ..Words::default()
            }
        }
    }
}
