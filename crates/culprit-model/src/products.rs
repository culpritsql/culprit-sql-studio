use serde::{Deserialize, Serialize};
use ts_rs::TS;

use crate::TextSpec;

/// The database product a provider identified. Product branding does not select an execution provider.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[serde(transparent)]
// The roster owns this declaration. Keep the type reference free of an automatic export test.
#[ts(type = "DatabaseProduct")]
pub struct DatabaseProduct(std::borrow::Cow<'static, str>);

impl DatabaseProduct {
    pub const fn from_static(tag: &'static str) -> Self {
        Self(std::borrow::Cow::Borrowed(tag))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// Product identity and policy owned by its engine.
#[derive(Clone, Copy, Debug)]
pub struct ProductDescriptor {
    pub id: &'static str,
    pub label: &'static str,
    /// Message key: the native plan formats a person can open without a connection.
    pub plan_format: &'static str,
    /// Named variants match this recorded product prefix; a primary product has no prefix.
    pub prefix: Option<&'static str>,
    pub wait_history_override: Option<&'static str>,
    pub index_visibility: Option<IndexVisibility>,
    pub allows_set_persist: bool,
    pub sequence_advice: Option<TextSpec>,
    pub histogram: Option<HistogramStrategy>,
    pub slow_log_table_lock_time_counts_run: bool,
    pub has_userstat_index_counters: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IndexVisibility {
    Invisible,
    Ignored,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HistogramStrategy {
    AnalyzeUpdateHistogram,
    AnalyzePersistent,
}

/// The same product identities and recognition rules consumed by the UI.
#[derive(Serialize, Deserialize, TS, Clone, Debug)]
pub struct ProductFacts {
    pub id: DatabaseProduct,
    pub label: String,
    /// Message key: the native plan formats a person can open without a connection.
    pub plan_format: String,
    pub prefix: Option<String>,
    pub wait_history_override: Option<String>,
}

impl From<&ProductDescriptor> for ProductFacts {
    fn from(product: &ProductDescriptor) -> Self {
        Self {
            id: DatabaseProduct::from_static(product.id),
            label: product.label.into(),
            plan_format: product.plan_format.into(),
            prefix: product.prefix.map(str::to_owned),
            wait_history_override: product.wait_history_override.map(str::to_owned),
        }
    }
}
