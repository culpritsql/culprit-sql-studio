//! Interval aggregates carry their actual units. Missing measurements remain absent.
use super::CollectionDescription;

mod page_server_reads;
pub use page_server_reads::{PageServerReadAvailability, PageServerReadStatistics, PageServerReadSummary};
#[cfg(test)]
mod cohort_tests;
#[cfg(test)]
mod runtime_fragment_tests;
#[cfg(test)]
mod wait_fragment_tests;

pub use culprit_model::runtime_measurement::{
    MAX_NATIVE_WAIT_DESCRIPTION_UNITS, MAX_STATEMENT_METRICS, MeasurementValue, NativeMeasurementKey, RuntimeMetric,
    RuntimeMetricKey, RuntimeMetricUnit, WaitMeasurement,
};

pub type RuntimeMeasurement = culprit_model::runtime_measurement::RuntimeMeasurement<PageServerReadStatistics>;

/// Match this installed source's declared page-server capability to the original fragment.
pub trait RuntimeMeasurementExt {
    fn page_server_reads_match_source(&self, source: &CollectionDescription) -> bool;
}
impl RuntimeMeasurementExt for RuntimeMeasurement {
    fn page_server_reads_match_source(&self, source: &CollectionDescription) -> bool {
        let declared = source.query_history().and_then(|history| {
            history.native_properties.get(PageServerReadAvailability::PROPERTY).map(String::as_str)
        });
        match (declared, self.page_server_reads.as_deref()) {
            (None, None) => true,
            (Some(declared), Some(statistics)) => {
                PageServerReadAvailability::from_native_property(declared) == Some(statistics.availability)
            }
            _ => false,
        }
    }
}
