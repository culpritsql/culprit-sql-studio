//! A database observed on a known process, with a writable role and ordered read times.
use culprit_model::{DatabaseIdentity, NativeIdentity, SharedResourceIdentity, SharedResourceKind};
use culprit_protocol::{
    CollectionSubject, DatasetFields, NativeDatasetRules, NativeReadContext, RetainedPointFamily, SourcePartition,
    TelemetryStream,
};

mod capture;
pub(crate) use capture::{Capture, Domain};

#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId)]
pub(crate) enum NoNativeDataset {}

impl NativeDatasetRules for NoNativeDataset {
    fn validate_plain_subject(self, _: &CollectionSubject) -> culprit_model::Result<()> {
        match self {}
    }
    fn streams(self) -> &'static [TelemetryStream] {
        match self {}
    }
    fn repeats_every(self) -> Option<u32> {
        match self {}
    }
    fn permits_plain_capture(self) -> bool {
        match self {}
    }
    fn retained_point_family(self) -> Option<RetainedPointFamily> {
        match self {}
    }
}

pub(crate) type Dataset = DatasetFields<NoNativeDataset>;

pub(super) fn context(from: u32, until: u32) -> NativeReadContext {
    NativeReadContext {
        target: DatabaseIdentity::server(
            culprit_model::EngineId::from_static("test-owner"),
            "orders",
            "db.example",
            5432,
            None,
        )
        .into(),
        partition: SourcePartition::InstanceLocal {
            member: Some(SharedResourceIdentity {
                engine: culprit_model::EngineId::from_static("test-owner"),
                kind: SharedResourceKind::Instance,
                namespace: NativeIdentity::new("instance"),
                native: NativeIdentity::new("primary"),
            }),
            epoch: Some("first-generation".into()),
        },
        observed_from: format!("2026-10-01T{from:02}:00:00Z"),
        observed_until: format!("2026-10-01T{until:02}:00:00Z"),
        database_writable: Some(true),
    }
}

pub(super) fn history(hour: u32) -> culprit_protocol::QueryHistoryDescription {
    use culprit_model::TelemetryInterval;
    use culprit_protocol::{IntervalRecording, QueryHistoryPopulationBinding, QueryIdGeneration};
    culprit_protocol::QueryHistoryDescription {
        recording: IntervalRecording::Throughout,
        query_ids: QueryIdGeneration::InTarget,
        acquisition_owner: None,
        population_binding: QueryHistoryPopulationBinding::Unpartitioned,
        population_catalog: None,
        interval: TelemetryInterval {
            native_id: format!("interval-{hour}"),
            from: format!("2030-05-06T{hour:02}:00:00Z"),
            until: format!("2030-05-06T{:02}:00:00Z", hour + 1),
        },
        waits: None,
        unlisted: vec![],
        dimensions: Default::default(),
        native_properties: Default::default(),
    }
}
