//! Schema-neutral plan and finding values.

use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use ts_rs::TS;

pub type Properties = BTreeMap<String, String>;

#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
#[serde(rename_all = "lowercase")]
#[derive(crate::EngineOwners)]
#[engine_owners(api = crate)]
pub enum Severity {
    Low,
    Medium,
    High,
}

#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
#[derive(crate::EngineOwners)]
#[engine_owners(api = crate)]
pub enum Unit {
    Ms,
    Count,
    Bytes,
    Ratio,
    Rows,
    Pages,
    Days,
    Text,
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, crate::EngineOwners)]
#[engine_owners(api = crate)]
pub struct Metric {
    pub label: String,
    pub value: f64,
    pub unit: Unit,
    pub text: Option<String>,
    /// What the metric is: the catalog key its label is said from (`check.stale_stats.metric.changes`). Code that
    /// looks for a metric finds it by this, never by its label, which is words in the reader's language. Empty for a
    /// metric said without one (a plugged-in check's).
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub key: String,
}

impl Metric {
    pub fn new(label: impl Into<String>, value: f64, unit: Unit) -> Self {
        Metric { label: label.into(), value, unit, text: None, key: String::new() }
    }

    pub fn text(label: impl Into<String>, text: impl Into<String>) -> Self {
        Metric { label: label.into(), value: 0.0, unit: Unit::Text, text: Some(text.into()), key: String::new() }
    }

    /// The metric `key` names (`catalog_key!("common.metric.runs")`), labelled with that message.
    pub fn said(key: crate::i18n::CatalogKey<'_>, value: f64, unit: Unit) -> Self {
        Metric::new(crate::i18n::t(key, &[]), value, unit).keyed(crate::i18n::catalog_key_text(key))
    }

    /// The text metric `key` names, labelled with that message.
    pub fn said_text(key: crate::i18n::CatalogKey<'_>, text: impl Into<String>) -> Self {
        Metric::text(crate::i18n::t(key, &[]), text).keyed(crate::i18n::catalog_key_text(key))
    }

    /// This metric as the one `key` names: for a label said with arguments (`t!(key, n = ..)`).
    pub fn keyed(mut self, key: &str) -> Self {
        self.key = key.to_string();
        self
    }

    /// Whether this is the metric `key` names.
    pub fn is(&self, key: &str) -> bool {
        self.key == key
    }
}

/// A span of time, UTC ISO 8601, as the source could actually measure it (snapped to Query Store intervals or scans).
#[derive(Serialize, Deserialize, TS, Clone, Debug, Default, PartialEq, crate::EngineOwners)]
#[engine_owners(api = crate)]
pub struct Period {
    pub start: String,
    pub end: String,
}

impl Period {
    pub fn hours(&self) -> f64 {
        // Subtract instants before converting the elapsed time. Rounding epoch seconds can
        // otherwise promote an interval just short of an hour into a rate measurement.
        let (Some(start), Some(end)) = (crate::format::timestamp(&self.start), crate::format::timestamp(&self.end))
        else {
            return 0.0;
        };
        (end - start).to_std().map_or(0.0, |span| span.as_secs_f64() / 3600.0)
    }
}

#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
#[derive(crate::EngineOwners)]
#[engine_owners(api = crate)]
pub enum PlanTemporaryTableUse {
    Grouping,
    DuplicateRemoval,
    Ordering,
    Materialization,
    Unknown,
}
