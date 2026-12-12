//! A measurement is publishable only when its producer supplied a catalog key and a numeric formatter.

use culprit_model::{
    EngineOwners, format,
    i18n::{self, CatalogKey},
    t,
};

#[derive(Clone, Debug, PartialEq)]
pub struct TileMetricOutput {
    pub key: String,
    pub label: String,
    pub value: Option<f64>,
    pub text: String,
    pub definition: Option<MetricDefinition>,
}

impl TileMetricOutput {
    /// External text is useful in a local view, but is never evidence for publication.
    pub fn new(key: &str, label: &str, value: Option<f64>, text: impl Into<String>) -> Self {
        Self { key: key.into(), label: label.into(), value, text: text.into(), definition: None }
    }

    /// The same catalog and formatter produce the local and the public measurement.
    pub fn measured(key: &'static str, label: CatalogKey<'static>, value: Option<f64>, format: MetricFormat) -> Self {
        MetricDefinition { key, label, format }.render(value)
    }
}

/// A producer's rendering instructions. No display strings are copied into this definition.
#[derive(Clone, Copy, Debug, PartialEq, Eq, EngineOwners)]
#[engine_owners(api = culprit_model)]
pub struct MetricDefinition {
    key: &'static str,
    label: CatalogKey<'static>,
    format: MetricFormat,
}

impl MetricDefinition {
    pub fn render(self, value: Option<f64>) -> TileMetricOutput {
        let value = match self.format {
            MetricFormat::AtLeast(_) => None,
            _ => value.filter(|v| v.is_finite()),
        };
        TileMetricOutput {
            key: self.key.into(),
            label: i18n::t(self.label, &[]),
            value,
            text: self.format.render(value),
            definition: Some(self),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, EngineOwners)]
#[engine_owners(api = culprit_model)]
pub enum MetricFormat {
    Integer,
    IntegerOr(CatalogKey<'static>),
    /// An incomplete live read provides a lower bound, never an exact count.
    AtLeast(usize),
    Count,
    Duration,
    Percent,
    StorageLatency,
    Bytes,
    Hours,
}

impl MetricFormat {
    fn render(self, value: Option<f64>) -> String {
        match (self, value) {
            (Self::AtLeast(count), _) => t!("view.dashboard.now.at_least", count = count.to_string()),
            (Self::Integer | Self::IntegerOr(_), Some(v)) => v.to_string(),
            (Self::Count, Some(v)) => format::count(v),
            (Self::Duration, Some(v)) => format::duration(v),
            (Self::Percent, Some(v)) => format::percent(v),
            (Self::StorageLatency, Some(v)) => format::storage_latency(v),
            (Self::Bytes, Some(v)) => format::bytes(v),
            (Self::Hours, Some(v)) => super::span(v),
            (Self::IntegerOr(label), None) => i18n::t(label, &[]),
            (_, None) => t!("view.dashboard.unavailable"),
        }
    }
}
