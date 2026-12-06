//! The saved request has a portable summary and a separate native selector.

use culprit_model::{
    NativeIdentity,
    resources::{PopulationIntent, ScanRequestSummary},
};
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use ts_rs::TS;

use crate::provider::SnapshotOptions;

#[derive(Serialize, Deserialize, TS)]
pub(super) struct RecordedScanRequest {
    // The summary is a required wire property even when this snapshot has no recorded request.
    #[serde(deserialize_with = "Option::deserialize")]
    pub(super) scan_request: Option<ScanRequestSummary>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub(super) native_workload_selector: Option<NativeIdentity>,
}

impl RecordedScanRequest {
    pub(super) fn from_options(options: Option<&SnapshotOptions>) -> Self {
        let native_workload_selector = options.and_then(|options| options.workload_population.clone());
        let population =
            if native_workload_selector.is_some() { PopulationIntent::Explicit } else { PopulationIntent::Default };
        let scan_request = options.map(|options| ScanRequestSummary {
            window_minutes: options.window_minutes,
            top_queries: options.top_queries,
            plans: options.plans,
            population,
            collect_shared_resources: options.collect_shared_resources,
            collect_request_memory: options.collect_request_memory,
            collect_memory_failures: options.collect_memory_failures,
            collect_native_failures: options.collect_native_failures,
            collect_session_memory: options.collect_session_memory,
            collect_page_wait_targets: options.collect_page_wait_targets,
            collect_task_space: options.collect_task_space,
        });
        Self { scan_request, native_workload_selector }
    }

    pub(super) fn into_options(self) -> Result<Option<SnapshotOptions>, &'static str> {
        if self.scan_request.as_ref().is_some_and(|summary| summary.population == PopulationIntent::Explicit)
            != self.native_workload_selector.is_some()
        {
            return Err("the recorded population intent does not match the native workload selector");
        }

        Ok(self.scan_request.map(|summary| SnapshotOptions {
            workload_population: self.native_workload_selector,
            window_minutes: summary.window_minutes,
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

pub(super) fn serialize<S: Serializer>(options: &Option<SnapshotOptions>, output: S) -> Result<S::Ok, S::Error> {
    RecordedScanRequest::from_options(options.as_ref()).serialize(output)
}

pub(super) fn deserialize<'de, D: Deserializer<'de>>(input: D) -> Result<Option<SnapshotOptions>, D::Error> {
    RecordedScanRequest::deserialize(input)?.into_options().map_err(serde::de::Error::custom)
}

#[cfg(test)]
mod tests {
    use super::{
        Deserialize, Deserializer, NativeIdentity, PopulationIntent, RecordedScanRequest, ScanRequestSummary,
        Serialize, Serializer, SnapshotOptions, TS, deserialize, serialize,
    };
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
}
