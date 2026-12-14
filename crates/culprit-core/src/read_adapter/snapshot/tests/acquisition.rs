use super::{
    BuiltinCaptureFiles, CaptureSource, CollectionBudget, CollectionDescription, CollectionRead, CollectionRequest,
    CollectionSelection, CollectionStop, CollectionSubject, DatabaseIdentity, FROM, MeasurementScope, NativeIdentity,
    NativePagedCapture, PageBinding, PagedSnapshotDescription, ReadBatch, ReadWorkMetrics, Reader, Result, Row,
    SnapshotDataset, SnapshotRecheck, SnapshotRecord, SnapshotSource, SourceCompletion, SourceObservation,
    SourcePartition, SourceShutdown, TelemetryRecord, TelemetryStream, UNTIL, batch,
};
use crate::telemetry::{NativeSettingsContext, NativeSettingsFormat};
use culprit_model::{SharedResourceIdentity, SharedResourceKind};
use culprit_portable_roster::engine_ids;
use culprit_protocol::NativeReadContext;
use culprit_protocol::settings::{SettingDefaultSource, SettingNature, SettingObservation};

struct Acquired {
    inner: Reader,
    execution: NativeReadContext,
    final_owner: Option<NativeReadContext>,
    final_settings: Option<NativeSettingsContext>,
}
fn execution() -> NativeReadContext {
    NativeReadContext {
        target: DatabaseIdentity::server(engine_ids::POSTGRES, "fixture", "fixture.invalid", 5432, None).into(),
        partition: SourcePartition::InstanceLocal {
            member: Some(SharedResourceIdentity {
                engine: engine_ids::POSTGRES,
                kind: SharedResourceKind::Instance,
                namespace: NativeIdentity::new("42"),
                native: NativeIdentity::new("127.0.0.1").qualified("port", "5432"),
            }),
            epoch: Some("native-process".into()),
        },
        observed_from: FROM.into(),
        observed_until: FROM.into(),
        database_writable: Some(true),
    }
}
struct SettingBinding {
    value: Option<String>,
}

impl PageBinding<BuiltinCaptureFiles, Acquired> for SettingBinding {
    fn description(&self, header: &CollectionDescription) -> Result<CollectionDescription> {
        Ok(header.clone())
    }

    fn record(&self, row: Row, _: &CollectionDescription, _: &CollectionDescription) -> Result<SnapshotRecord> {
        Ok(SnapshotRecord {
            source: row.source.into(),
            complete_scope: row.complete_scope,
            record: TelemetryRecord::Setting(SettingObservation {
                source: row.source.into(),
                namespace: "fixture".into(),
                name: format!("setting{}", row.value),
                scope: MeasurementScope::Server,
                nature: SettingNature::Configuration,
                value: None,
                value_in_use: self.value.clone().or_else(|| Some(row.value.to_string())),
                value_for_secondary: None,
                unit: None,
                native_context: None,
                native_source: None,
                pending_restart: None,
                native_is_default: None,
                default_value: None,
                default_source: SettingDefaultSource::Unknown,
            }),
        })
    }
}

#[async_trait::async_trait]
impl NativePagedCapture for Acquired {
    type Header = CollectionDescription;
    type Settings = NativeSettingsContext;
    type Work = ReadWorkMetrics;
    type Row = Row;
    async fn describe(&mut self) -> Result<CollectionDescription> {
        let mut source = self.inner.describe().await?;
        source.observation = SourceObservation::paged_acquisition(
            PagedSnapshotDescription {
                dataset: SnapshotDataset::Settings,
                observed_from: FROM.into(),
                sources: vec!["fixture".into()],
            },
            Box::new(self.execution.clone()),
            Some(NativeSettingsContext { format: NativeSettingsFormat::PostgresSettings, version: "180006".into() }),
        );
        Ok(source)
    }
    async fn begin(&mut self) -> Result<()> {
        self.inner.begin().await
    }
    async fn next_batch(&mut self) -> Result<ReadBatch<Row>> {
        self.inner.next_batch().await
    }
    async fn recheck(&mut self) -> Result<SnapshotRecheck> {
        let mut recheck = self.inner.recheck().await?;
        recheck.execution = self.final_owner.clone().map(Box::new);
        recheck.settings_context = self.final_settings.clone();
        Ok(recheck)
    }
    fn query_count(&self) -> u32 {
        self.inner.query_count()
    }
    fn read_metrics(&self) -> Option<ReadWorkMetrics> {
        self.inner.read_metrics()
    }
    async fn close(&mut self) -> SourceShutdown {
        self.inner.close().await
    }
}
#[tokio::test]
async fn same_snapshot_pager_requires_typed_final_owner_and_keeps_data_namespace_separate() {
    for case in ["complete", "missing", "changed", "restart", "wrong-end", "missing-format", "changed-format"] {
        let initial = execution();
        let mut final_owner = initial.clone();
        final_owner.observed_until = UNTIL.into();
        match case {
            "changed" => final_owner.database_writable = Some(false),
            "restart" => {
                let SourcePartition::InstanceLocal { epoch, .. } = &mut final_owner.partition else { panic!() };
                *epoch = Some("new-native-process".into());
            }
            "wrong-end" => final_owner.observed_until = FROM.into(),
            _ => {}
        }
        let reader = Acquired {
            inner: Reader::new([batch(&[1], true)]),
            execution: initial,
            final_owner: (case != "missing").then_some(final_owner),
            final_settings: (case != "missing-format").then(|| NativeSettingsContext {
                format: NativeSettingsFormat::PostgresSettings,
                version: if case == "changed-format" { "180007" } else { "180006" }.into(),
            }),
        };
        let request = CollectionRequest {
            subject: CollectionSubject::Database,
            selection: CollectionSelection::plain_snapshot(SnapshotDataset::Settings),
            budget: CollectionBudget::default(),
        };
        let mut source = SnapshotSource::new(reader, SettingBinding { value: None }, &request).unwrap();
        let original = source.describe().await.unwrap();
        let CollectionRead::Page { records, next_cursor } =
            source.read_page(TelemetryStream::SettingObservations, None).await.unwrap()
        else {
            panic!()
        };
        assert_eq!(records.len(), 1);
        assert_eq!(next_cursor, None);
        let completion = source.finish().await;
        match case {
            "complete" => {
                let completed = original.completed(completion.unwrap()).unwrap().unwrap();
                assert!(completed.observation.snapshot_acquisition_context().is_some());
                assert_eq!(completed.partition, SourcePartition::Target);
            }
            "missing" | "wrong-end" | "missing-format" | "changed-format" => assert!(completion.is_err(), "{case}"),
            "changed" | "restart" => assert_eq!(completion.unwrap(), SourceCompletion::Changed, "{case}"),
            _ => unreachable!(),
        }
        assert!(source.finish().await.is_err(), "a finished native read cannot be checked again");
        assert_eq!(source.close().await, SourceShutdown::Quiescent);
    }
}

#[tokio::test]
async fn oversized_setting_cannot_seal_or_trigger_final_native_work() {
    let reader = Acquired {
        inner: Reader::new([batch(&[1], true)]),
        execution: execution(),
        final_owner: None,
        final_settings: None,
    };
    let request = CollectionRequest {
        subject: CollectionSubject::Database,
        selection: CollectionSelection::plain_snapshot(SnapshotDataset::Settings),
        budget: CollectionBudget {
            page_bytes: 2048,
            total_bytes: 4096,
            max_sql_bytes: 2048,
            max_plan_bytes: 2048,
            ..Default::default()
        },
    };
    let calls = reader.inner.calls.clone();
    let mut source = SnapshotSource::new(reader, SettingBinding { value: Some("x".repeat(8192)) }, &request).unwrap();
    source.describe().await.unwrap();
    let error = source.read_page(TelemetryStream::SettingObservations, None).await.unwrap_err();
    assert_eq!(CollectionStop::from_error(&error), CollectionStop::ByteLimit);
    assert!(source.finish().await.is_err());
    assert_eq!(source.close().await, SourceShutdown::Quiescent);
    assert_eq!(*calls.lock().unwrap(), ["describe", "begin", "next", "close"]);
}
