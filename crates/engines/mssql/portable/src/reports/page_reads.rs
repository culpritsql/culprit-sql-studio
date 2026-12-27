//! SQL Server page reads records shared by interpretation and presentation.
use super::compilation::{QueryStoreDefinitionRead, QueryStoreStatementExplanation};
use culprit_model::{
    Metric, NativeIdentity, NativePlanIdentity, SourceState, runtime_measurement::NativeMeasurementKey,
};
use serde::{Deserialize, Serialize};
use ts_rs::TS;

/// These reads come with the history that Query Store keeps of each plan.
pub const PAGE_SERVER_READS_SOURCE: &str = "query_store";

#[derive(Serialize, Deserialize, TS, Clone, Debug)]
#[ts(export)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
pub struct PageServerReadExplanation {
    pub availability: PageServerReadAvailability,
    pub title: String,
    pub summary: String,
    pub metrics: Vec<Metric>,
    pub limitations: Vec<String>,
    pub investigate: String,
    pub verify: String,
}

#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, Default, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
#[ts(export)]
pub enum PageServerReadAvailability {
    Available,
    NotApplicable,
    /// The native profile is Hyperscale, but the required fields were not positively visible.
    Unavailable,
    #[default]
    Unknown,
}

/// Statistics in 8-KiB pages. Native fragment averages/deviations preserve float precision and last/min/max
/// preserve bigint. A separately tagged derived summary admits only its same-plan population's supported subset.
#[derive(Serialize, Deserialize, TS, Clone, Debug, Default, PartialEq)]
#[serde(deny_unknown_fields)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, fixed = crate::ID)]
#[ts(export)]
pub struct PageServerReadStatistics {
    pub availability: PageServerReadAvailability,
    pub average_pages: Option<f64>,
    pub last_pages: Option<String>,
    pub minimum_pages: Option<String>,
    pub maximum_pages: Option<String>,
    pub standard_deviation_pages: Option<f64>,
}
impl PageServerReadStatistics {
    pub const BYTES_PER_PAGE: u32 = 8192;

    pub fn is_valid(&self) -> bool {
        [self.average_pages, self.standard_deviation_pages]
            .into_iter()
            .flatten()
            .all(|value| value.is_finite() && value >= 0.0)
            && [&self.last_pages, &self.minimum_pages, &self.maximum_pages]
                .into_iter()
                .flatten()
                .all(|value| PageServerReadStatistics::native_count(value).is_some())
            && (self.availability == PageServerReadAvailability::Available || !self.has_values())
    }
    pub fn has_values(&self) -> bool {
        self.average_pages.is_some()
            || self.last_pages.is_some()
            || self.minimum_pages.is_some()
            || self.maximum_pages.is_some()
            || self.standard_deviation_pages.is_some()
    }
}

/// A scan retains per-plan statistics within its selected execution group/window. It never averages plans or
/// replica groups. Multiple native fragments authorize no representative last or pooled standard deviation.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq)]
#[serde(tag = "kind", rename_all = "kebab-case", deny_unknown_fields)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, fixed = crate::ID)]
#[ts(export)]
pub enum PageServerReadSummary {
    NativeFragment {
        /// Original native readers retain this identity. Sharing removes lookup authority while preserving
        /// independently valid statistics; it never creates a new original runtime reference.
        native: Option<NativeIdentity>,
        executions: String,
        statistics: Box<PageServerReadStatistics>,
    },
    Derived {
        native_fragments: String,
        executions: String,
        /// None means the existing plan summary contains different native execution outcomes. It authorizes
        /// no combined remote-read statistic; the original fragments remain independently readable.
        execution_type: Option<String>,
        statistics: Box<PageServerReadStatistics>,
    },
}
impl PageServerReadSummary {
    pub fn executions(&self) -> &str {
        match self {
            Self::NativeFragment { executions, .. } | Self::Derived { executions, .. } => executions,
        }
    }
    pub fn statistics(&self) -> &PageServerReadStatistics {
        match self {
            Self::NativeFragment { statistics, .. } | Self::Derived { statistics, .. } => statistics,
        }
    }
    pub fn is_valid(&self) -> bool {
        self.statistics().is_valid()
            && PageServerReadStatistics::native_count(self.executions()).is_some()
            && match self {
                Self::NativeFragment { native, .. } => native.as_ref().is_none_or(NativeIdentity::is_valid),
                Self::Derived { native_fragments, execution_type, statistics, .. } => {
                    PageServerReadStatistics::native_count(native_fragments).is_some_and(|count| count >= 2)
                        && execution_type.as_deref().is_none_or(|value| {
                            PageServerReadStatistics::native_count(value).is_some_and(|kind| kind <= u8::MAX as i64)
                        })
                        && (execution_type.is_some() || !statistics.has_values())
                        && statistics.last_pages.is_none()
                        && statistics.standard_deviation_pages.is_none()
                }
            }
    }
}

impl PageServerReadStatistics {
    /// Canonical nonnegative native bigint, without floating-point conversion.
    pub fn native_count(value: &str) -> Option<i64> {
        culprit_model::Counter::parse_i64(value)
    }
}

impl culprit_model::runtime_measurement::RuntimePageStatistics for PageServerReadStatistics {
    fn is_valid(&self) -> bool {
        self.is_valid()
    }
}

#[derive(Serialize, Deserialize, TS, Clone, Debug)]
#[serde(tag = "kind", rename_all = "kebab-case")]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
#[ts(export)]
pub enum PageServerReadEntryIdentity<Ref> {
    RuntimeFragment {
        reference: Box<Ref>,
        native: Box<NativeMeasurementKey>,
    },
    RecordedPlan {
        query_label: String,
        plan_label: String,
        native_plan: Option<Box<NativePlanIdentity>>,
        native_fragment: Option<Box<NativeIdentity>>,
        native_fragments: String,
        execution_type: Option<String>,
    },
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
#[ts(export)]
pub struct PageServerReadEntry<Ref, Evidence> {
    pub identity: PageServerReadEntryIdentity<Ref>,
    pub executions: String,
    pub explanation: PageServerReadExplanation,
    /// Optional independently authenticated original query definition; native statistics remain unchanged.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub statement: Option<Box<QueryStoreStatementExplanation<Evidence>>>,
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
#[ts(export)]
pub struct PageServerReadReport<Ref, Read, Evidence, Coverage> {
    pub source: String,
    /// Original source capability, distinct from whether any selected execution rows exist.
    pub availability: Option<PageServerReadAvailability>,
    /// Archive completeness is limited to the selected retained rows; scan completeness to its retained plans.
    pub read_complete: bool,
    pub selected_rows: Option<u32>,
    pub observed_rows: u32,
    pub presentation_limited: bool,
    pub source_state: Option<SourceState>,
    pub source_reason: Option<culprit_model::i18n::ReportText>,
    pub title: culprit_model::i18n::ReportText,
    pub summary: String,
    pub limitations: Vec<String>,
    pub entries: Vec<PageServerReadEntry<Ref, Evidence>>,
    /// Original runtime capture/source and stream counts, retained once for all captured row positions.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub runtime_read: Option<Box<Read>>,
    /// Original semantic/native reference coverage, independent of this archive body's read completeness.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub reference_coverage: Option<Box<Coverage>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub definition_read: Option<Box<QueryStoreDefinitionRead>>,
}

#[cfg(test)]
mod tests;
