//! Decision and metric inputs shared by index diagnoses.

use std::borrow::Cow;

use crate::{
    Decision, Evidence, ImpactEvidence, MetricEvidence, MetricValue, ScoreBasis, Tense, Verdict, Words,
    evidence::RateBasis,
};
use culprit_model::dialect::{Dialect, IndexKeys, NewIndex, Online};
use culprit_model::finding::{Actionability, Category, Confidence, Subject, SubjectKind};
use culprit_model::{FindingFacts, MetricKey, Profile, ServerInfo, Severity, Unit, i18n::Message};

pub struct IndexDecision {
    subject_key: String,
    subject: Subject,
    pub facts: FindingFacts,
    pub evidence: Evidence,
    pub severity: Severity,
    pub confidence: Confidence,
    pub actionability: Actionability,
    pub rate_basis: RateBasis,
    pub tense: Tense,
    pub metrics: Vec<IndexMetric>,
}

impl IndexDecision {
    pub fn new(key: impl Into<String>, subject: Subject) -> Self {
        Self {
            subject_key: key.into(),
            subject,
            facts: FindingFacts::default(),
            evidence: Evidence::default(),
            severity: Severity::Low,
            confidence: Confidence::Medium,
            actionability: Actionability::default(),
            rate_basis: RateBasis::Unknown,
            tense: Tense::Current,
            metrics: Vec::new(),
        }
    }

    pub fn set_query_impact(&mut self, share: f64, time_ms_per_day: Option<f64>) {
        self.evidence.impact =
            ImpactEvidence { score: ScoreBasis::DatabaseTimeShare(share), db_time_share: Some(share), time_ms_per_day };
    }

    pub fn finish<C>(mut self, value: C) -> Decision<IndexCase<C>> {
        let (metrics, labels) = self.metrics.into_iter().map(|metric| (metric.evidence, metric.label)).unzip();
        self.evidence.metrics = metrics;
        Decision {
            case: IndexCase {
                value,
                verdict: Verdict {
                    severity: self.severity,
                    confidence: self.confidence,
                    actionability: self.actionability,
                    category: Category::Indexes,
                },
                labels,
            },
            subject_key: self.subject_key,
            subject: self.subject,
            evidence: self.evidence,
            facts: self.facts,
            rate_basis: self.rate_basis,
            tense: self.tense,
        }
    }
}

pub struct IndexCase<C> {
    pub value: C,
    pub verdict: Verdict,
    labels: Vec<Message>,
}

impl<C> IndexCase<C> {
    pub fn words(&self, word: impl FnOnce(&C) -> Words) -> Words {
        let mut words = word(&self.value);
        words.metric_labels = self.labels.iter().map(Message::render).collect();
        words
    }
}

pub struct IndexMetric {
    evidence: MetricEvidence,
    label: Message,
}

impl IndexMetric {
    pub fn said(key: culprit_model::i18n::CatalogKey<'static>, value: f64, unit: Unit) -> Self {
        Self::keyed(key, MetricValue::Number { value, unit })
    }

    pub fn said_text(key: culprit_model::i18n::CatalogKey<'static>, value: String) -> Self {
        Self::keyed(key, MetricValue::Text(value))
    }

    fn keyed(key: culprit_model::i18n::CatalogKey<'static>, value: MetricValue) -> Self {
        Self {
            evidence: MetricEvidence {
                key: Some(MetricKey::parse(culprit_model::i18n::catalog_key_text(key)).expect("literal metric key")),
                value,
            },
            label: Message::catalog(key, &[]),
        }
    }

    pub fn unkeyed(label: Message, value: f64, unit: Unit) -> Self {
        Self { evidence: MetricEvidence { key: None, value: MetricValue::Number { value, unit } }, label }
    }
}

pub fn subject(kind: SubjectKind, name: impl Into<String>) -> Subject {
    Subject { kind, name: name.into() }
}

/// Ranking score for findings measured in database time: sqrt(share) keeps a 4% query above a 1% one without letting
/// one giant query flatten everything else.
pub fn score_for_share(share: f64) -> f64 {
    crate::share_score(share).min(100.0)
}

pub fn lower_set(items: &[String]) -> Vec<String> {
    let mut v: Vec<String> = items.iter().map(|s| s.to_ascii_lowercase()).collect();
    v.sort();
    v.dedup();
    v
}

pub fn qualified_in(dialect: &dyn Dialect, schema: &str, name: &str) -> String {
    dialect.qualified(&[schema, name])
}

pub fn index_name(table: &str, columns: &[String]) -> String {
    let mut name = format!("IX_{table}");
    for c in columns {
        name.push('_');
        name.push_str(&c.replace(' ', ""));
    }
    name.chars().filter(|c| c.is_alphanumeric() || *c == '_').take(60).collect()
}

pub fn supports_online_index_in(server: &ServerInfo, profile: &Profile) -> bool {
    profile.supports_online_rebuild(profile.server_policy(server))
}

/// Create an index that holds only the rows `filter` keeps.
#[allow(clippy::too_many_arguments)]
pub fn create_filtered_index_sql_in(
    server: &ServerInfo,
    table_kind: Option<&str>,
    schema: &str,
    table: &str,
    keys: &[String],
    include: &[String],
    filter: &str,
    profile: &Profile,
) -> Option<String> {
    index_sql(server, profile, IndexSqlTarget::Catalog { schema, table, table_kind }, keys, include, Some(filter))
}

#[allow(clippy::too_many_arguments)]
pub fn create_statement_index_sql_in(
    server: &ServerInfo,
    table_schema: &str,
    table_name: &str,
    table_kind: Option<&str>,
    token: &str,
    columns: &[String],
    keys: &[&str],
    profile: &Profile,
) -> Option<String> {
    index_sql(
        server,
        profile,
        IndexSqlTarget::Statement { table_schema, table_name, table_kind, token, keys },
        columns,
        &[],
        None,
    )
}

enum IndexSqlTarget<'a> {
    Catalog {
        schema: &'a str,
        table: &'a str,
        table_kind: Option<&'a str>,
    },
    Statement {
        table_schema: &'a str,
        table_name: &'a str,
        table_kind: Option<&'a str>,
        token: &'a str,
        keys: &'a [&'a str],
    },
}

fn index_sql(
    server: &ServerInfo,
    profile: &Profile,
    target: IndexSqlTarget<'_>,
    keys: &[String],
    include: &[String],
    filter: Option<&str>,
) -> Option<String> {
    let (table, dialect, target, key_source) = match target {
        IndexSqlTarget::Catalog { schema, table, table_kind } => {
            let dialect = profile.table_dialect(table_kind);
            (table, dialect, Cow::Owned(dialect.qualified(&[schema, table])), IndexKeys::Catalog)
        }
        IndexSqlTarget::Statement { table_schema, table_name, table_kind, token, keys } => {
            let dialect = profile.table_dialect(table_kind);
            (table_name, dialect, Cow::Borrowed(token), IndexKeys::Statement { keys, table_schema })
        }
    };
    let name = index_name(table, keys);
    let name = if profile.preserves_generated_index_name_case() { name } else { name.to_ascii_lowercase() };
    let online = if supports_online_index_in(server, profile) { Online::Yes } else { Online::No };
    let index = NewIndex { target: &target, unique: false, name: &name, keys, include, filter, online };
    dialect.create_index_with_keys(&index, key_source)
}

pub fn drop_index_for_table_in(
    table_kind: Option<&str>,
    schema: &str,
    table: &str,
    index: &str,
    profile: &Profile,
) -> String {
    profile.table_dialect(table_kind).drop_index(schema, table, index)
}

/// Inserts, updates and deletes on a table since its counters started, and the days they cover (at least an hour).
pub fn measured_table_writes(
    primary_index_writes: Option<f64>,
    table_row_writes: Option<f64>,
    uptime_hours: Option<f64>,
) -> Option<(f64, f64)> {
    let writes = primary_index_writes.or(table_row_writes)?;
    let days = crate::settings::counter_days_for_rate(uptime_hours)?;
    Some((writes, days))
}

/// Inserts, updates and deletes a day on a table, over at least 20 hours of counters.
pub fn table_writes_per_day(
    primary_index_writes: Option<f64>,
    table_row_writes: Option<f64>,
    uptime_hours: Option<f64>,
) -> Option<f64> {
    let writes = primary_index_writes.or(table_row_writes)?;
    let days = crate::settings::counter_days(uptime_hours).filter(|d| crate::settings::per_day_is_measured(*d))?;
    Some(writes / days)
}
