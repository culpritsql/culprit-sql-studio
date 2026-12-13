//! Native remote-page statistics never become local-cache misses, elapsed time or physical-member demand.
mod decode;
pub mod report;
use culprit_model::{
    NativeIdentity,
    derived_diagnosis::{CollectedAnalysisLimit, CollectedAnalysisLimitation},
    runtime_measurement::RuntimeMeasurement,
};
use culprit_protocol::ExportedRecord;
pub use decode::{decode, decode_availability, decode_summary};
use serde::{Deserialize, Serialize};
use ts_rs::TS;

pub use culprit_mssql_portable::reports::page_reads::PageServerReadAvailability;
pub trait PageServerProperty: Sized {
    const PROPERTY: &'static str;
    fn native_property(self) -> &'static str;
    fn from_native_property(value: &str) -> Option<Self>;
}

impl PageServerProperty for PageServerReadAvailability {
    const PROPERTY: &str = "page_server_reads";

    fn native_property(self) -> &'static str {
        match self {
            Self::Available => "native_hyperscale_statistics",
            Self::NotApplicable => "not_applicable",
            Self::Unavailable => "native_columns_unavailable",
            Self::Unknown => "availability_unknown",
        }
    }
    fn from_native_property(value: &str) -> Option<Self> {
        [Self::Available, Self::NotApplicable, Self::Unavailable, Self::Unknown]
            .into_iter()
            .find(|availability| availability.native_property() == value)
    }
}

/// Statistics in 8-KiB pages. Native fragment averages/deviations preserve float precision and last/min/max
/// preserve bigint. A separately tagged derived summary admits only its same-plan population's supported subset.
#[derive(Serialize, Deserialize, TS, Clone, Debug, Default, PartialEq)]
#[serde(deny_unknown_fields)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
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
#[engine_owners(api = culprit_model)]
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
    /// A native distribution describes one original runtime fragment. Combining fragments
    /// does not establish a representative last execution or a pooled deviation.
    pub fn retained<Row>(
        rows: &[(&ExportedRecord<Row>, &RuntimeMeasurement<PageServerReadStatistics>)],
        limitations: &mut Vec<CollectedAnalysisLimitation>,
    ) -> Option<Box<Self>> {
        if !rows.iter().any(|(_, row)| row.page_server_reads.is_some()) {
            return None;
        }
        if let [(_, row)] = rows {
            let summary = Self::NativeFragment {
                native: Some(row.key.native.clone()),
                executions: row.executions.clone(),
                statistics: row.page_server_reads.clone()?,
            };
            if summary.is_valid() {
                return Some(Box::new(summary));
            }
        }
        limitations.push(CollectedAnalysisLimitation::new(
            rows.first().and_then(|(record, _)| record.record_id.clone()),
            CollectedAnalysisLimit::MetricNotProjected,
        ));
        None
    }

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
