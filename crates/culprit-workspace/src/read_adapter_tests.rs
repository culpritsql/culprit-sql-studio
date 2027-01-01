//! Runtime `FrozenSource` and `SnapshotSource` tests over `BuiltinCaptureFiles`, moved from `culprit-core`.

mod history_completion_tests {
    use culprit_core::{
        read_adapter::FrozenObservation,
        telemetry::{
            BuiltinCaptureFiles, CaptureSource, CollectionDescription, CollectionRead, CollectionRequest,
            CollectionSelection, ReadWorkMetrics, SourceCompletion, SourceObservation, TelemetryCollection,
        },
    };
    use culprit_model::{
        Result,
        error_detail::CollectionStop,
        identity::{NativeIdentity, SharedResourceIdentity, SharedResourceKind},
        time::{SourceContinuity, TelemetryInterval},
    };
    use culprit_portable_roster::engine_ids;
    use culprit_protocol::{
        CollectionBudget, CollectionSubject, CollectionTarget, NativeReadContext, QueryHistoryDescription,
        QueryHistoryPopulationBinding, SourcePartition, SourceShutdown, TelemetryStream,
    };
    use culprit_read::{FrozenSource, ObservationReader};
    use std::sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    };

    type BuiltinFrozenSource = FrozenSource<BuiltinCaptureFiles>;

    struct Reader {
        source: CollectionDescription,
        unchanged: bool,
        reads: u32,
        verifications: u32,
        held: Arc<AtomicBool>,
    }
    #[async_trait::async_trait]
    impl ObservationReader<BuiltinCaptureFiles> for Reader {
        fn check_lifetime(&self) -> Result<()> {
            self.held
                .load(Ordering::Acquire)
                .then_some(())
                .ok_or_else(|| culprit_protocol::CollectionStop::SourceChanged.error())
        }
        async fn observe(&mut self, _: &CollectionRequest) -> Result<FrozenObservation> {
            self.reads += 1;
            Ok(FrozenObservation { description: self.source.clone(), records: vec![] })
        }
        async fn verify(&mut self, source: &CollectionDescription) -> Result<bool> {
            self.verifications += 1;
            Ok(self.unchanged && source == &self.source)
        }
        fn query_count(&self) -> u32 {
            self.reads + self.verifications
        }
        fn read_metrics(&self) -> Option<ReadWorkMetrics> {
            None
        }
        fn stopped_read(&self) -> Option<culprit_model::error::StoppedRead> {
            None
        }
        async fn close(&mut self) -> SourceShutdown {
            SourceShutdown::Quiescent
        }
    }
    fn source(owner: bool, unchanged: bool) -> (BuiltinFrozenSource, Arc<AtomicBool>) {
        let mut database = culprit_model::identity::DatabaseIdentity::server(
            engine_ids::MSSQL,
            "controlled-db",
            "fixture.invalid",
            1433,
            None,
        );
        database.incarnation = Some("controlled-logical-database".into());
        let target = CollectionTarget::Database(database);
        let context = NativeReadContext {
            target: target.clone(),
            partition: SourcePartition::InstanceLocal {
                member: Some(SharedResourceIdentity {
                    engine: engine_ids::MSSQL,
                    kind: SharedResourceKind::Instance,
                    namespace: NativeIdentity::new("controlled-server"),
                    native: NativeIdentity::new("controlled-member"),
                }),
                epoch: Some("controlled-process".into()),
            },
            observed_from: "2020-01-01T08:00:00Z".into(),
            observed_until: "2020-01-01T08:00:01Z".into(),
            database_writable: Some(true),
        };
        let description = CollectionDescription {
            target,
            partition: SourcePartition::Target,
            source: "controlled-query-history".into(),
            continuity: SourceContinuity::Unverified,
            observation: SourceObservation::QueryHistory(QueryHistoryDescription {
                interval: TelemetryInterval {
                    native_id: "original-interval".into(),
                    from: "2020-01-01T06:00:00Z".into(),
                    until: "2020-01-01T07:00:00Z".into(),
                },
                recording: culprit_protocol::IntervalRecording::Throughout,
                query_ids: culprit_protocol::QueryIdGeneration::InTarget,
                acquisition_owner: owner.then_some(Box::new(context)),
                population_catalog: None,
                population_binding: QueryHistoryPopulationBinding::Unknown,
                waits: None,
                unlisted: vec![],
                dimensions: Default::default(),
                native_properties: Default::default(),
            }),
        };
        let request = CollectionRequest {
            subject: CollectionSubject::Database,
            selection: CollectionSelection::QueryHistory {
                from: "2020-01-01T06:00:00Z".into(),
                until: "2020-01-01T07:00:00Z".into(),
            },
            budget: CollectionBudget::default(),
        };
        let held = Arc::new(AtomicBool::new(true));
        let reader = Reader { source: description, unchanged, reads: 0, verifications: 0, held: Arc::clone(&held) };
        (FrozenSource::new(reader, &request).unwrap(), held)
    }
    async fn drain(source: &mut BuiltinFrozenSource) {
        for stream in TelemetryCollection::QueryHistory.source_streams() {
            assert!(matches!(
                source.read_page(*stream, None).await.unwrap(),
                CollectionRead::Page { next_cursor: None, .. }
            ));
        }
    }
    #[tokio::test]
    async fn all_four_original_streams_and_the_same_reader_verify_preserve_the_exact_typed_history_witness() {
        for owner in [false, true] {
            let (mut source, _) = source(owner, true);
            let original = source.describe().await.unwrap();
            if owner {
                assert!(original.completed(SourceCompletion::Verified).is_err());
            }
            drain(&mut source).await;
            let completion = source.finish().await.unwrap();
            assert_eq!(matches!(completion, SourceCompletion::QueryHistory(_)), owner);
            assert_eq!(original.completed(completion).unwrap(), Some(original.clone()));
            assert_eq!(source.query_count(), 2);
            assert_eq!(source.close().await, SourceShutdown::Quiescent);
        }
    }
    #[tokio::test]
    async fn expired_reader_is_never_asked_to_open_a_frozen_observation() {
        let (mut source, held) = source(true, true);
        held.store(false, Ordering::Release);
        let error = source.describe().await.expect_err("expired session");
        assert_eq!(CollectionStop::from_error(&error), CollectionStop::SourceChanged);
        assert_eq!(source.query_count(), 0);
        held.store(true, Ordering::Release);
        assert!(source.describe().await.is_err());
        assert_eq!(source.close().await, SourceShutdown::Quiescent);
    }

    #[tokio::test]
    async fn losing_the_held_reader_fences_buffered_pages_and_the_final_native_recheck() {
        for before_finish in [false, true] {
            let (mut source, held) = source(true, true);
            source.describe().await.unwrap();
            if before_finish {
                drain(&mut source).await;
            }
            held.store(false, Ordering::Release);
            let lost = if before_finish {
                source.finish().await.err()
            } else {
                source.read_page(TelemetryStream::QueryRuntime, None).await.err()
            };
            assert_eq!(
                CollectionStop::from_error(&lost.expect("the held session changed")),
                CollectionStop::SourceChanged
            );
            held.store(true, Ordering::Release);
            assert!(source.finish().await.is_err());
            assert!(source.read_page(TelemetryStream::QueryRuntime, None).await.is_err());
            assert_eq!(source.query_count(), 1);
            assert_eq!(source.close().await, SourceShutdown::Quiescent);
        }
    }

    #[tokio::test]
    async fn missing_stream_or_changed_original_never_produces_a_verified_history_header() {
        let (mut undrained, _) = source(true, true);
        undrained.describe().await.unwrap();
        undrained.read_page(TelemetryStream::QueryRuntime, None).await.unwrap();
        assert!(undrained.finish().await.is_err());
        assert_eq!(undrained.query_count(), 1);
        let (mut changed, _) = source(true, false);
        let original = changed.describe().await.unwrap();
        drain(&mut changed).await;
        let completion = changed.finish().await.unwrap();
        assert!(!completion.is_verified());
        assert_eq!(original.completed(completion).unwrap(), None);
        assert_eq!(changed.query_count(), 2);
    }
}

mod snapshot_tests {
    use culprit_core::{
        Observation, ObservationBody,
        read_adapter::{SnapshotRecheck, SnapshotRecord},
        telemetry::{
            BuiltinCaptureFiles, CaptureSource, CollectionDescription, CollectionRead, CollectionRequest,
            CollectionSelection, NativeSettingsContext, PagedSnapshotDescription, ReadWorkMetrics, SnapshotDataset,
            SourceCompletion, SourceObservation, TelemetryRecord,
        },
    };
    use culprit_model::{
        ErrorCode, MeasurementScope, Result, SharedResourceIdentity, SharedResourceKind,
        coverage::SourceState,
        error_detail::CollectionStop,
        identity::{DatabaseIdentity, NativeIdentity},
        native_counters::{CounterUnit, NativeCounterSample, NativeCounterSet},
        time::SourceContinuity,
    };
    use culprit_portable_roster::engine_ids;
    use culprit_postgres_knowledge::settings::cohort::PostgresSettingsFormat;
    use culprit_protocol::{
        CollectionBudget, CollectionSubject, NativeReadContext, SnapshotScope, SourcePartition, SourceShutdown,
        TelemetryStream, invalid_source,
        settings::{SettingDefaultSource, SettingNature, SettingObservation},
    };
    use culprit_read::{NativePagedCapture, PageBinding, ReadBatch, SettingsBinding, SnapshotBuffer, SnapshotSource};
    use std::{
        collections::{BTreeMap, VecDeque},
        sync::{
            Arc, Mutex,
            atomic::{AtomicBool, Ordering},
        },
    };

    type BuiltinSnapshotSource<R, B> = SnapshotSource<BuiltinCaptureFiles, R, B>;

    const FROM: &str = "2026-11-01T00:00:00Z";
    const UNTIL: &str = "2026-11-01T00:00:01Z";
    const STREAM: TelemetryStream = TelemetryStream::OperationalSamples;

    struct Row {
        value: u64,
        source: &'static str,
        complete_scope: bool,
    }
    fn row(value: u64) -> Row {
        Row { value, source: "fixture", complete_scope: true }
    }
    fn batch(values: &[u64], complete: bool) -> Result<ReadBatch<Row>> {
        Ok(ReadBatch { rows: values.iter().copied().map(row).collect(), complete })
    }
    struct Reader {
        calls: Arc<Mutex<Vec<&'static str>>>,
        batches: VecDeque<Result<ReadBatch<Row>>>,
        scopes: Vec<SnapshotScope>,
        changed: bool,
        expired: AtomicBool,
        expire_during_recheck: bool,
        block_begin: bool,
        shutdown: SourceShutdown,
    }
    impl Reader {
        fn new(batches: impl IntoIterator<Item = Result<ReadBatch<Row>>>) -> Self {
            Self {
                calls: Arc::default(),
                batches: batches.into_iter().collect(),
                scopes: vec![SnapshotScope::complete("fixture")],
                changed: false,
                expired: AtomicBool::new(false),
                expire_during_recheck: false,
                block_begin: false,
                shutdown: SourceShutdown::Quiescent,
            }
        }
        fn called(&self, name: &'static str) {
            self.calls.lock().unwrap().push(name);
        }
    }
    struct CounterBinding;

    impl PageBinding<BuiltinCaptureFiles, CollectionDescription, Row> for CounterBinding {
        fn description(&self, header: &CollectionDescription) -> Result<CollectionDescription> {
            Ok(header.clone())
        }

        fn record(&self, row: Row, _: &CollectionDescription, _: &CollectionDescription) -> Result<SnapshotRecord> {
            let counters = NativeCounterSet {
                ratios: Vec::new(),
                ratio_gaps: Vec::new(),
                identity: NativeIdentity::new(row.value.to_string()),
                scope: MeasurementScope::Database,
                counters: vec![NativeCounterSample::gauge(
                    "count",
                    row.value,
                    CounterUnit::Count,
                    MeasurementScope::Database,
                    "fixture",
                    "count",
                )],
                properties: BTreeMap::new(),
            };
            Ok(SnapshotRecord {
                source: row.source.into(),
                complete_scope: row.complete_scope,
                record: TelemetryRecord::Operational(Observation::sample(
                    row.source,
                    counters.key()?,
                    ObservationBody::CounterSet(Box::new(counters)),
                )),
            })
        }
    }

    impl SettingsBinding<NativeSettingsContext, NativeSettingsContext> for CounterBinding {
        fn settings(&self, settings: NativeSettingsContext) -> NativeSettingsContext {
            settings
        }
    }

    #[async_trait::async_trait]
    impl NativePagedCapture for Reader {
        type Header = CollectionDescription;
        type Settings = NativeSettingsContext;
        type Work = ReadWorkMetrics;
        type Row = Row;
        async fn describe(&mut self) -> Result<CollectionDescription> {
            self.called("describe");
            Ok(CollectionDescription {
                partition: SourcePartition::Target,
                target: DatabaseIdentity::server(engine_ids::POSTGRES, "fixture", "fixture.invalid", 5432, None).into(),
                source: "scripted-native-source".into(),
                continuity: SourceContinuity::Unverified,
                observation: SourceObservation::paged(PagedSnapshotDescription {
                    dataset: SnapshotDataset::Operational,
                    observed_from: FROM.into(),
                    sources: vec!["fixture".into()],
                }),
            })
        }
        async fn begin(&mut self) -> Result<()> {
            self.called("begin");
            if self.block_begin {
                std::future::pending::<()>().await;
            }
            Ok(())
        }
        async fn next_batch(&mut self) -> Result<ReadBatch<Row>> {
            self.called("next");
            self.batches.pop_front().expect("the script must declare every native batch")
        }
        async fn recheck(&mut self) -> Result<SnapshotRecheck> {
            self.called("recheck");
            if self.expire_during_recheck {
                self.expired.store(true, Ordering::Release);
            }
            Ok(SnapshotRecheck {
                settings_context: None,
                execution: None,
                unchanged: !self.changed,
                observed_until: UNTIL.into(),
                scopes: std::mem::take(&mut self.scopes),
            })
        }
        fn check_lifetime(&self) -> Result<()> {
            if self.expired.load(Ordering::Acquire) {
                return Err(CollectionStop::SourceChanged.error());
            }
            Ok(())
        }
        fn query_count(&self) -> u32 {
            0
        }
        fn read_metrics(&self) -> Option<ReadWorkMetrics> {
            None
        }
        fn stopped_read(&self) -> Option<culprit_model::error::StoppedRead> {
            None
        }
        async fn close(&mut self) -> SourceShutdown {
            self.called("close");
            self.shutdown
        }
    }
    fn request() -> CollectionRequest {
        CollectionRequest {
            subject: CollectionSubject::Database,
            selection: CollectionSelection::plain_snapshot(SnapshotDataset::Operational),
            budget: CollectionBudget { page_rows: 1, max_snapshot_rows: 2, ..Default::default() },
        }
    }
    fn source(reader: Reader) -> BuiltinSnapshotSource<Reader, CounterBinding> {
        SnapshotSource::new(reader, CounterBinding, &request()).unwrap()
    }
    async fn read_empty(source: &mut BuiltinSnapshotSource<Reader, CounterBinding>) {
        source.describe().await.unwrap();
        assert!(matches!(
            source.read_page(STREAM, None).await.unwrap(),
            CollectionRead::Page { next_cursor: None, .. }
        ));
    }

    #[tokio::test]
    async fn construction_is_offline_and_finish_requires_native_eof_before_recheck() {
        let reader = Reader::new([batch(&[u64::MAX], false), batch(&[9_007_199_254_740_993], true)]);
        let calls = reader.calls.clone();
        let mut source = source(reader);
        assert!(calls.lock().unwrap().is_empty());
        source.describe().await.unwrap();
        assert_eq!(*calls.lock().unwrap(), ["describe"]);
        let CollectionRead::Page { records, next_cursor } = source.read_page(STREAM, None).await.unwrap() else {
            panic!()
        };
        assert_eq!(next_cursor.as_deref(), Some("1"));
        assert!(serde_json::to_string(&records).unwrap().contains(&u64::MAX.to_string()));
        let CollectionRead::Page { records, next_cursor } = source.read_page(STREAM, Some("1")).await.unwrap() else {
            panic!()
        };
        assert!(next_cursor.is_none());
        assert!(serde_json::to_string(&records).unwrap().contains("9007199254740993"));
        let SourceCompletion::Snapshot { snapshot: completion, header: None } = source.finish().await.unwrap() else {
            panic!()
        };
        assert_eq!(completion.records, 2);
        assert_eq!(completion.sources[0].records, 2);
        assert_eq!(*calls.lock().unwrap(), ["describe", "begin", "next", "next", "recheck"]);
        assert!(source.finish().await.is_err());
        assert_eq!(source.close().await, SourceShutdown::Quiescent);
    }

    #[tokio::test]
    async fn an_empty_complete_source_is_distinct_from_not_applicable() {
        for scope in [SnapshotScope::complete("fixture"), SnapshotScope::NotApplicable { source: "fixture".into() }] {
            let expected = if matches!(scope, SnapshotScope::NotApplicable { .. }) {
                SourceState::NotApplicable
            } else {
                SourceState::Empty
            };
            let mut reader = Reader::new([batch(&[], true)]);
            reader.scopes = vec![scope];
            let mut source = source(reader);
            read_empty(&mut source).await;
            let SourceCompletion::Snapshot { snapshot: completion, header: None } = source.finish().await.unwrap()
            else {
                panic!()
            };
            assert_eq!(completion.sources[0].state, expected);
            assert_eq!(completion.records, 0);
        }
    }

    #[tokio::test]
    async fn losing_the_session_before_the_first_page_never_starts_native_work() {
        let mut source = source(Reader::new([batch(&[], true)]));
        source.describe().await.unwrap();
        source.reader().expired.store(true, Ordering::Release);
        let error = source.read_page(STREAM, None).await.expect_err("expired session");
        assert_eq!(CollectionStop::from_error(&error), CollectionStop::SourceChanged);
        assert_eq!(*source.reader().calls.lock().unwrap(), ["describe"]);
        assert_eq!(source.close().await, SourceShutdown::Quiescent);
    }

    #[tokio::test]
    async fn an_expired_drained_session_cannot_request_a_final_native_witness() {
        let mut source = source(Reader::new([batch(&[], true)]));
        read_empty(&mut source).await;
        source.reader().expired.store(true, Ordering::Release);
        let error = source.finish().await.expect_err("expired session");
        assert_eq!(CollectionStop::from_error(&error), CollectionStop::SourceChanged);
        assert!(!source.reader().calls.lock().unwrap().contains(&"recheck"));
        assert_eq!(source.close().await, SourceShutdown::Quiescent);
    }

    #[tokio::test]
    async fn losing_the_session_during_verification_withholds_the_provisional_rows() {
        let mut reader = Reader::new([batch(&[1], true)]);
        reader.expire_during_recheck = true;
        let mut source = source(reader);
        source.describe().await.unwrap();
        source.read_page(STREAM, None).await.unwrap();
        let error = source.finish().await.expect_err("expired while reading the final header");
        assert_eq!(CollectionStop::from_error(&error), CollectionStop::SourceChanged);
        assert!(source.finish().await.is_err());
        assert_eq!(source.close().await, SourceShutdown::Quiescent);
    }

    #[tokio::test]
    async fn invalid_cursors_and_streams_never_start_or_replace_native_work() {
        for (stream, cursor) in [(STREAM, Some("1")), (TelemetryStream::SettingObservations, None)] {
            let mut source = source(Reader::new([]));
            source.describe().await.unwrap();
            assert!(source.read_page(stream, cursor).await.is_err());
            assert_eq!(*source.reader().calls.lock().unwrap(), ["describe"]);
            assert!(source.read_page(STREAM, None).await.is_err());
        }
        let mut source = source(Reader::new([batch(&[1], false)]));
        source.describe().await.unwrap();
        source.read_page(STREAM, None).await.unwrap();
        assert!(source.read_page(STREAM, None).await.is_err());
        assert!(source.finish().await.is_err());
    }

    #[tokio::test]
    async fn a_late_native_error_keeps_earlier_pages_provisional_and_preserves_shutdown_uncertainty() {
        let mut reader = Reader::new([batch(&[1], false), Err(invalid_source())]);
        reader.shutdown = SourceShutdown::Unconfirmed;
        let mut source = source(reader);
        source.describe().await.unwrap();
        source.read_page(STREAM, None).await.unwrap();
        assert!(source.read_page(STREAM, Some("1")).await.is_err());
        assert!(source.finish().await.is_err());
        assert!(!source.reader().calls.lock().unwrap().contains(&"recheck"));
        assert_eq!(source.close().await, SourceShutdown::Unconfirmed);
        assert!(source.describe().await.is_err());
    }

    #[tokio::test]
    async fn a_capture_that_reaches_its_row_limit_ends_in_good_order_and_says_that_there_are_more() {
        let mut source = source(Reader::new([batch(&[1], false), batch(&[2], false), batch(&[3], true)]));
        source.describe().await.unwrap();
        source.read_page(STREAM, None).await.unwrap();
        source.read_page(STREAM, Some("1")).await.unwrap();
        let Ok(CollectionRead::Page { records, next_cursor: None }) = source.read_page(STREAM, Some("2")).await else {
            panic!("the end of the capture")
        };
        assert!(records.is_empty());
        let SourceCompletion::Snapshot { snapshot, .. } = source.finish().await.unwrap() else { panic!("a snapshot") };
        assert_eq!((snapshot.records, snapshot.sources[0].records), (2, 2));
        assert_eq!(snapshot.sources[0].stopped, Some(CollectionStop::RowLimit));
        assert!(!snapshot.sources[0].fully_observed());
    }

    #[tokio::test]
    async fn final_identity_changes_invalidate_the_observation() {
        let mut reader = Reader::new([batch(&[], true)]);
        reader.changed = true;
        let mut source = source(reader);
        read_empty(&mut source).await;
        assert!(matches!(source.finish().await.unwrap(), SourceCompletion::Changed));
    }

    #[tokio::test]
    async fn unavailable_sources_are_explicit_and_cannot_hide_observed_rows() {
        let mut reader = Reader::new([batch(&[], true)]);
        reader.scopes =
            vec![SnapshotScope::Unavailable { source: "fixture".into(), failure: ErrorCode::PermissionDenied.into() }];
        let mut empty = source(reader);
        read_empty(&mut empty).await;
        let SourceCompletion::Snapshot { snapshot: completion, header: None } = empty.finish().await.unwrap() else {
            panic!()
        };
        assert_eq!(completion.sources[0].state, SourceState::Unavailable);
        assert_eq!(completion.sources[0].error_code, Some(ErrorCode::PermissionDenied));
        assert!(!completion.sources[0].complete_scope);

        let mut reader = Reader::new([batch(&[1], true)]);
        reader.scopes =
            vec![SnapshotScope::Unavailable { source: "fixture".into(), failure: ErrorCode::PermissionDenied.into() }];
        let mut observed = source(reader);
        read_empty(&mut observed).await;
        assert!(observed.finish().await.is_err());
    }

    #[tokio::test]
    async fn undeclared_native_sources_and_duplicate_completion_sources_cannot_publish() {
        let mut unexpected = row(1);
        unexpected.source = "unexpected";
        let mut source = source(Reader::new([Ok(ReadBatch { rows: vec![unexpected], complete: true })]));
        source.describe().await.unwrap();
        assert!(source.read_page(STREAM, None).await.is_err());
        assert!(source.finish().await.is_err());
        let mut reader = Reader::new([batch(&[], true)]);
        reader.scopes.push(SnapshotScope::complete("fixture"));
        let mut duplicate: BuiltinSnapshotSource<Reader, CounterBinding> =
            SnapshotSource::new(reader, CounterBinding, &request()).unwrap();
        read_empty(&mut duplicate).await;
        assert!(duplicate.finish().await.is_err());
    }

    #[tokio::test]
    async fn partial_native_scope_survives_an_otherwise_successful_read() {
        let mut partial = row(1);
        partial.complete_scope = false;
        let mut source = source(Reader::new([Ok(ReadBatch { rows: vec![partial], complete: true })]));
        source.describe().await.unwrap();
        source.read_page(STREAM, None).await.unwrap();
        let SourceCompletion::Snapshot { snapshot: completion, header: None } = source.finish().await.unwrap() else {
            panic!()
        };
        assert_eq!(completion.sources[0].state, SourceState::Partial);
        assert!(!completion.sources[0].complete_scope);
    }

    #[tokio::test]
    async fn dropping_a_pending_read_cannot_admit_another_read() {
        let mut reader = Reader::new([]);
        reader.block_begin = true;
        reader.shutdown = SourceShutdown::Unconfirmed;
        let mut source = source(reader);
        source.describe().await.unwrap();
        {
            let read = source.read_page(STREAM, None);
            tokio::pin!(read);
            assert!(futures_util::poll!(&mut read).is_pending());
        }
        assert!(source.read_page(STREAM, None).await.is_err());
        assert!(source.finish().await.is_err());
        assert_eq!(source.close().await, SourceShutdown::Unconfirmed);
        assert_eq!(*source.reader().calls.lock().unwrap(), ["describe", "begin", "close"]);
    }

    #[tokio::test]
    async fn materialized_native_rows_honor_page_rows_and_single_record_byte_limits() {
        let mut reader = Reader::new([]);
        let description = reader.describe().await.unwrap();
        let records = (0..3).map(|n| CounterBinding.record(row(n), &description, &description).unwrap()).collect();
        let mut buffer =
            SnapshotBuffer::new(records, &CollectionBudget { page_rows: 1, ..Default::default() }).unwrap();
        for index in 0..3 {
            let batch = buffer.next_batch().unwrap();
            assert_eq!(batch.rows.len(), 1);
            assert_eq!(batch.complete, index == 2);
        }
        let record = CounterBinding.record(row(1), &description, &description).unwrap();
        let mut buffer =
            SnapshotBuffer::new(vec![record], &CollectionBudget { page_bytes: 1024, ..Default::default() }).unwrap();
        assert_eq!(CollectionStop::from_error(&buffer.next_batch().err().unwrap()), CollectionStop::ByteLimit);
    }

    #[tokio::test]
    async fn one_native_batch_keeps_emitted_cursors_until_all_sized_records_are_delivered() {
        let reader = Reader::new([batch(&[1, 2], true)]);
        let calls = reader.calls.clone();
        let mut source = source(reader);
        source.describe().await.unwrap();
        let CollectionRead::Page { records, next_cursor } = source.read_page(STREAM, None).await.unwrap() else {
            panic!()
        };
        assert_eq!(records.len(), 1);
        assert_eq!(next_cursor.as_deref(), Some("1"));
        assert!(source.finish().await.is_err(), "native EOF cannot skip buffered records");
        assert_eq!(*calls.lock().unwrap(), ["describe", "begin", "next"]);
        let CollectionRead::Page { records, next_cursor } = source.read_page(STREAM, Some("1")).await.unwrap() else {
            panic!()
        };
        assert_eq!(records.len(), 1);
        assert_eq!(next_cursor, None);
        let SourceCompletion::Snapshot { snapshot: completed, header: None } = source.finish().await.unwrap() else {
            panic!()
        };
        assert_eq!(completed.records, 2);
        assert_eq!(completed.sources[0].records, 2);
        assert_eq!(*calls.lock().unwrap(), ["describe", "begin", "next", "recheck"]);
        assert_eq!(source.close().await, SourceShutdown::Quiescent);
    }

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

    impl PageBinding<BuiltinCaptureFiles, CollectionDescription, Row> for SettingBinding {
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

    impl SettingsBinding<NativeSettingsContext, NativeSettingsContext> for SettingBinding {
        fn settings(&self, settings: NativeSettingsContext) -> NativeSettingsContext {
            settings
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
                Some(NativeSettingsContext {
                    format: PostgresSettingsFormat::PostgresSettings.into(),
                    version: "180006".into(),
                }),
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
        fn stopped_read(&self) -> Option<culprit_model::error::StoppedRead> {
            self.inner.stopped_read()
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
                    format: PostgresSettingsFormat::PostgresSettings.into(),
                    version: if case == "changed-format" { "180007" } else { "180006" }.into(),
                }),
            };
            let request = CollectionRequest {
                subject: CollectionSubject::Database,
                selection: CollectionSelection::plain_snapshot(SnapshotDataset::Settings),
                budget: CollectionBudget::default(),
            };
            let mut source: BuiltinSnapshotSource<_, _> =
                SnapshotSource::new(reader, SettingBinding { value: None }, &request).unwrap();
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
        let mut source: BuiltinSnapshotSource<_, _> =
            SnapshotSource::new(reader, SettingBinding { value: Some("x".repeat(8192)) }, &request).unwrap();
        source.describe().await.unwrap();
        let error = source.read_page(TelemetryStream::SettingObservations, None).await.unwrap_err();
        assert_eq!(CollectionStop::from_error(&error), CollectionStop::ByteLimit);
        assert!(source.finish().await.is_err());
        assert_eq!(source.close().await, SourceShutdown::Quiescent);
        assert_eq!(*calls.lock().unwrap(), ["describe", "begin", "next", "close"]);
    }
}
