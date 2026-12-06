//! Portable scan requests and their source opt-ins. These values grant no native access.
use crate::{
    Error, ErrorCode, Result,
    resources::{PopulationIntent, ScanRequestSummary},
};
use serde::{Deserialize, Serialize};
use ts_rs::TS;

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq, crate::EngineOwners)]
#[engine_owners(api = crate)]
pub struct SnapshotOptions {
    /// An exact execution population offered by the selected native workload source. This selects statistics,
    /// not a physical replica route, and does not enable an optional collector or weaken production admission.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub workload_population: Option<crate::NativeIdentity>,
    /// How far back to read workload history where the engine keeps it (Query Store), in minutes: `--window 6h` is
    /// 360, the default week 10080.
    pub window_minutes: u32,
    /// How many of the heaviest queries to keep in the snapshot.
    pub top_queries: u32,
    /// How many of the heaviest queries to fetch and parse plans for.
    pub plans: u32,
    /// Explicit opt-in to detailed shared-resource readers that require separate production load qualification.
    #[serde(default)]
    #[ts(optional = nullable)]
    pub collect_shared_resources: bool,
    /// Explicit opt-in to current request-memory participants. Native source cost requires separate qualification.
    #[serde(default)]
    #[ts(optional = nullable)]
    pub collect_request_memory: bool,
    /// Explicit opt-in to retained native memory-failure buffers. Absence of rows does not establish healthy history.
    #[serde(default)]
    #[ts(optional = nullable)]
    pub collect_memory_failures: bool,
    /// Explicit opt-in to bounded native failure diagnostics, including supported Timescale and SQL Server Agent job state/history.
    /// Free-form diagnostic messages remain omitted; each source retains its own scope and coverage.
    #[serde(default)]
    #[ts(optional = nullable)]
    pub collect_native_failures: bool,
    /// Explicit opt-in to native tracked session allocations, distinct from per-request execution grants.
    #[serde(default)]
    #[ts(optional = nullable)]
    pub collect_session_memory: bool,
    /// Explicit opt-in to bounded page-header metadata for already observed waits; separate cost qualification.
    #[serde(default)]
    #[ts(optional = nullable)]
    pub collect_page_wait_targets: bool,
    /// Explicit opt-in to current task allocation/deallocation counters, without inferring their allocating SQL.
    #[serde(default)]
    #[ts(optional = nullable)]
    pub collect_task_space: bool,
}

impl Default for SnapshotOptions {
    fn default() -> Self {
        SnapshotOptions {
            workload_population: None,
            window_minutes: 7 * crate::window::MINUTES_PER_DAY,
            top_queries: 60,
            plans: 25,
            collect_shared_resources: false,
            collect_request_memory: false,
            collect_memory_failures: false,
            collect_native_failures: false,
            collect_session_memory: false,
            collect_page_wait_targets: false,
            collect_task_space: false,
        }
    }
}

impl SnapshotOptions {
    pub fn summary(&self) -> ScanRequestSummary {
        let population =
            if self.workload_population.is_some() { PopulationIntent::Explicit } else { PopulationIntent::Default };
        ScanRequestSummary {
            window_minutes: self.window_minutes,
            top_queries: self.top_queries,
            plans: self.plans,
            population,
            collect_shared_resources: self.collect_shared_resources,
            collect_request_memory: self.collect_request_memory,
            collect_memory_failures: self.collect_memory_failures,
            collect_native_failures: self.collect_native_failures,
            collect_session_memory: self.collect_session_memory,
            collect_page_wait_targets: self.collect_page_wait_targets,
            collect_task_space: self.collect_task_space,
        }
    }

    /// Sources with no execution-population selection must reject an explicit selector before starting native work.
    pub fn require_default_workload_population(&self) -> Result<()> {
        if self.workload_population.is_some() {
            return Err(Error::new(ErrorCode::Unsupported, crate::t!("model.workload.population_unavailable")));
        }
        Ok(())
    }

    /// The history window in minutes, a minute at least.
    pub fn window_in_minutes(&self) -> u32 {
        self.window_minutes.max(1)
    }

    /// These options with a bounded workload history window (`MIN_WINDOW_MINUTES..=MAX_WINDOW_MINUTES`).
    /// Rejects zero, negative, and above-ceiling values with [`ErrorCode::InvalidInput`] instead of clamping.
    pub fn with_window_minutes(self, minutes: impl TryInto<i128> + std::fmt::Display) -> Result<Self> {
        let label = format!("{minutes}m");
        let value =
            minutes.try_into().map_err(|_| Error::invalid(crate::t!("model.window_input.too_long", text = &label)))?;
        if value < 0 {
            return Err(Error::invalid(crate::t!("model.window_input.invalid", text = &label)));
        }
        if value < i128::from(crate::window::MIN_WINDOW_MINUTES) {
            return Err(Error::invalid(crate::t!("model.window_input.empty", text = &label)));
        }
        if value > i128::from(crate::window::MAX_WINDOW_MINUTES) {
            return Err(Error::invalid(crate::t!("model.window_input.too_long", text = &label)));
        }
        Ok(SnapshotOptions { window_minutes: value as u32, ..self })
    }
}

#[cfg(test)]
mod tests {
    use super::{ErrorCode, SnapshotOptions, TS};

    #[test]
    fn with_window_minutes_enforces_one_minute_to_ninety_days_without_clamping() {
        for minutes in [crate::window::MIN_WINDOW_MINUTES, 360, crate::window::MAX_WINDOW_MINUTES] {
            let options = SnapshotOptions::default().with_window_minutes(minutes).unwrap();
            assert_eq!(options.window_minutes, minutes, "minutes={minutes}");
        }
        let zero = SnapshotOptions::default().with_window_minutes(0u32).unwrap_err();
        assert_eq!(zero.code, ErrorCode::InvalidInput);
        assert!(zero.message.contains("empty window"), "{zero:?}");

        for negative in [-1i32, -60, i32::MIN] {
            let err = SnapshotOptions::default().with_window_minutes(negative).unwrap_err();
            assert_eq!(err.code, ErrorCode::InvalidInput, "negative={negative}");
            assert!(err.message.contains("isn't a window"), "{err:?}");
        }
        assert_eq!(SnapshotOptions::default().with_window_minutes(i64::MIN).unwrap_err().code, ErrorCode::InvalidInput);

        for too_long in [u64::from(crate::window::MAX_WINDOW_MINUTES) + 1, u64::from(u32::MAX), u64::MAX] {
            let err = SnapshotOptions::default().with_window_minutes(too_long).unwrap_err();
            assert_eq!(err.code, ErrorCode::InvalidInput, "too_long={too_long}");
            assert!(err.message.contains("longer than the 90 days"), "{err:?}");
        }
        assert_eq!(
            SnapshotOptions::default().with_window_minutes(u128::MAX).unwrap_err().code,
            ErrorCode::InvalidInput
        );
    }

    #[test]
    fn a_window_is_kept_in_minutes_a_minute_at_least() {
        let six_hours = SnapshotOptions::default().with_window_minutes(360).unwrap();
        assert_eq!(six_hours.window_minutes, 360);
        assert_eq!(SnapshotOptions::default().window_in_minutes(), 7 * crate::window::MINUTES_PER_DAY);
        assert_eq!(SnapshotOptions { window_minutes: 0, ..Default::default() }.window_in_minutes(), 1);
    }
    #[test]
    fn shared_resource_collection_requires_an_explicit_request() {
        assert!(!SnapshotOptions::default().collect_shared_resources);
        let request = serde_json::json!({"window_minutes":60,"top_queries":20,"plans":0});
        let options: SnapshotOptions = serde_json::from_value(request.clone()).unwrap();
        assert!(!options.collect_shared_resources);
        let mut request = request;
        request["collect_shared_resources"] = true.into();
        let options: SnapshotOptions = serde_json::from_value(request).unwrap();
        assert!(options.with_window_minutes(90).unwrap().collect_shared_resources);
        assert!(SnapshotOptions::decl(&ts_rs::Config::default()).contains("collect_shared_resources?: boolean"));
    }
    #[test]
    fn request_memory_collection_requires_its_own_explicit_request() {
        assert!(!SnapshotOptions::default().collect_request_memory);
        let mut request = serde_json::json!({"window_minutes":60,"top_queries":20,"plans":0});
        let options: SnapshotOptions = serde_json::from_value(request.clone()).unwrap();
        assert!(!options.collect_request_memory);
        request["collect_request_memory"] = true.into();
        let options: SnapshotOptions = serde_json::from_value(request).unwrap();
        assert!(!options.collect_shared_resources);
        assert!(options.with_window_minutes(90).unwrap().collect_request_memory);
        assert!(SnapshotOptions::decl(&ts_rs::Config::default()).contains("collect_request_memory?: boolean"));
    }
    #[test]
    fn memory_failures_require_an_independent_explicit_request() {
        assert!(!SnapshotOptions::default().collect_memory_failures);
        let mut request = serde_json::json!({
            "window_minutes":60,"top_queries":20,"plans":0,
            "collect_request_memory":true,"collect_shared_resources":true
        });
        let options: SnapshotOptions = serde_json::from_value(request.clone()).unwrap();
        assert!(!options.collect_memory_failures, "other opt-ins do not enable another native source");
        request["collect_memory_failures"] = true.into();
        let options: SnapshotOptions = serde_json::from_value(request).unwrap();
        assert!(options.with_window_minutes(90).unwrap().collect_memory_failures);
        assert!(SnapshotOptions::decl(&ts_rs::Config::default()).contains("collect_memory_failures?: boolean"));
    }
}
