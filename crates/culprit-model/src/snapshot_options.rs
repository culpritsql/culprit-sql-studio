//! Portable scan requests and their source opt-ins. These values grant no native access.
use crate::{
    Error, ErrorCode, Result,
    resources::{PopulationIntent, ScanRequestSummary},
    window::WindowMinutes,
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
    #[ts(as = "u32")]
    pub window_minutes: WindowMinutes,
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
            window_minutes: WindowMinutes::WEEK,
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
            window_minutes: self.window_in_minutes(),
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
        self.window_minutes.minutes()
    }

    /// These options with a bounded workload history window (`MIN_WINDOW_MINUTES..=MAX_WINDOW_MINUTES`).
    /// Rejects zero, negative, and above-ceiling values with [`ErrorCode::InvalidInput`] instead of clamping.
    pub fn with_window_minutes(self, minutes: impl TryInto<i128> + std::fmt::Display) -> Result<Self> {
        Ok(Self { window_minutes: WindowMinutes::checked(minutes)?, ..self })
    }
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
pub struct RecordedScanRequest {
    // The summary is a required wire property even when this snapshot has no recorded request.
    #[serde(deserialize_with = "Option::deserialize")]
    pub scan_request: Option<ScanRequestSummary>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub native_workload_selector: Option<crate::NativeIdentity>,
}

impl RecordedScanRequest {
    pub fn from_options(options: Option<&SnapshotOptions>) -> Self {
        let native_workload_selector = options.and_then(|options| options.workload_population.clone());
        let scan_request = options.map(SnapshotOptions::summary);
        Self { scan_request, native_workload_selector }
    }

    pub fn into_options(self) -> std::result::Result<Option<SnapshotOptions>, String> {
        if self.scan_request.as_ref().is_some_and(|summary| summary.population == PopulationIntent::Explicit)
            != self.native_workload_selector.is_some()
        {
            return Err("the recorded population intent does not match the native workload selector".into());
        }

        let Some(summary) = self.scan_request else { return Ok(None) };
        Ok(Some(SnapshotOptions {
            workload_population: self.native_workload_selector,
            window_minutes: WindowMinutes::from_minutes(summary.window_minutes)?,
            top_queries: summary.top_queries,
            plans: summary.plans,
            collect_shared_resources: summary.collect_shared_resources,
            collect_request_memory: summary.collect_request_memory,
            collect_memory_failures: summary.collect_memory_failures,
            collect_native_failures: summary.collect_native_failures,
            collect_session_memory: summary.collect_session_memory,
            collect_page_wait_targets: summary.collect_page_wait_targets,
            collect_task_space: summary.collect_task_space,
        }))
    }
}

pub mod recorded_scan_request {
    use super::{RecordedScanRequest, SnapshotOptions};
    use serde::{Deserialize, Deserializer, Serialize, Serializer};

    pub fn serialize<S: Serializer>(
        options: &Option<SnapshotOptions>,
        output: S,
    ) -> std::result::Result<S::Ok, S::Error> {
        RecordedScanRequest::from_options(options.as_ref()).serialize(output)
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(input: D) -> std::result::Result<Option<SnapshotOptions>, D::Error> {
        RecordedScanRequest::deserialize(input)?.into_options().map_err(serde::de::Error::custom)
    }
}

#[cfg(test)]
mod tests {
    use super::{
        ErrorCode, SnapshotOptions, TS,
        recorded_scan_request::{deserialize, serialize},
    };
    use crate::NativeIdentity;
    use serde_json::json;

    #[test]
    fn scan_request_round_trips_absent_default_and_explicit_population_intent() {
        let cases = [
            None,
            Some(SnapshotOptions::default()),
            Some(SnapshotOptions {
                workload_population: Some(NativeIdentity::new("local-population")),
                collect_task_space: true,
                ..SnapshotOptions::default()
            }),
        ];
        for (options, population) in cases.into_iter().zip([None, Some("default"), Some("explicit")]) {
            let encoded = serialize(&options, serde_json::value::Serializer).unwrap();
            assert!(encoded.get("options").is_none());
            assert_eq!(encoded["scan_request"]["population"].as_str(), population);
            assert_eq!(encoded.get("native_workload_selector").is_some(), population == Some("explicit"));
            let restored = deserialize(encoded.clone()).unwrap();
            assert_eq!(serialize(&restored, serde_json::value::Serializer).unwrap(), encoded);
        }
    }

    #[test]
    fn a_recorded_window_is_checked_before_it_can_be_replayed() {
        let request = serialize(&Some(SnapshotOptions::default()), serde_json::value::Serializer).unwrap();
        for bad in [0, crate::window::MAX_WINDOW_MINUTES + 1, u32::MAX] {
            let mut invalid = request.clone();
            invalid["scan_request"]["window_minutes"] = json!(bad);
            assert!(deserialize(invalid).is_err());
        }
    }

    #[test]
    fn a_saved_population_selector_must_match_recorded_intent() {
        let mut default = serialize(&Some(SnapshotOptions::default()), serde_json::value::Serializer).unwrap();
        default["scan_request"]["population"] = json!("explicit");
        assert!(deserialize(default).is_err());
        assert!(
            deserialize(json!({"scan_request": null, "native_workload_selector": {"id": "test", "qualifiers": {}}}))
                .is_err()
        );
        assert!(deserialize(json!({})).is_err());
    }

    #[test]
    fn with_window_minutes_enforces_one_minute_to_ninety_days_without_clamping() {
        for minutes in [crate::window::MIN_WINDOW_MINUTES, 360, crate::window::MAX_WINDOW_MINUTES] {
            let options = SnapshotOptions::default().with_window_minutes(minutes).unwrap();
            assert_eq!(options.window_in_minutes(), minutes, "minutes={minutes}");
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
        assert_eq!(six_hours.window_in_minutes(), 360);
        assert_eq!(SnapshotOptions::default().window_in_minutes(), 7 * crate::window::MINUTES_PER_DAY);
        let encoded = serde_json::to_value(&six_hours).unwrap();
        assert_eq!(encoded["window_minutes"], 360);
        assert_eq!(serde_json::from_value::<SnapshotOptions>(encoded.clone()).unwrap(), six_hours);
        for bad in [0, crate::window::MAX_WINDOW_MINUTES + 1, u32::MAX] {
            let mut invalid = encoded.clone();
            invalid["window_minutes"] = serde_json::json!(bad);
            assert!(serde_json::from_value::<SnapshotOptions>(invalid).is_err());
        }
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
