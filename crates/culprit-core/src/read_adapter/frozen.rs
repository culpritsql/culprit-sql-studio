//! Bind the installed union's final history witness to the shared frozen reader.
use crate::telemetry::{
    BuiltinCaptureFiles, CollectionDescription, CollectionRequest, SourceCompletion, SourceObservation,
};
use culprit_model::{error::Result, error_detail::CollectionStop};

pub type FrozenObservation = culprit_read::FrozenObservation<BuiltinCaptureFiles>;
pub type FrozenSource = culprit_read::FrozenSource<BuiltinCaptureFiles>;

impl culprit_read::FrozenDomain for BuiltinCaptureFiles {
    fn frozen_completion(description: CollectionDescription, unchanged: bool) -> SourceCompletion {
        if !unchanged {
            return SourceCompletion::Changed;
        }
        match description.observation {
            SourceObservation::QueryHistory(history) if history.acquisition_owner.is_some() => {
                SourceCompletion::QueryHistory(Box::new(history))
            }
            _ => SourceCompletion::Verified,
        }
    }
}

impl CollectionDescription {
    pub(super) fn require_frozen_request(&self, request: &CollectionRequest) -> Result<()> {
        self.matches_request(request)
            .map_err(|mismatch| CollectionStop::SourceChanged.error().with_diagnostic_from(&mismatch))
    }
}

#[cfg(test)]
mod history_completion_tests {
    use super::{CollectionStop, FrozenObservation, FrozenSource, Result};
    use crate::telemetry::{
        BuiltinCaptureFiles, CaptureSource, CollectionDescription, CollectionRead, CollectionRequest,
        CollectionSelection, ReadWorkMetrics, SourceCompletion, SourceObservation, TelemetryCollection,
    };
    use culprit_model::{
        identity::{NativeIdentity, SharedResourceIdentity, SharedResourceKind},
        time::{SourceContinuity, TelemetryInterval},
    };
    use culprit_portable_roster::engine_ids;
    use culprit_protocol::{
        CollectionBudget, CollectionSubject, CollectionTarget, NativeReadContext, QueryHistoryDescription,
        QueryHistoryPopulationBinding, SourcePartition, SourceShutdown, TelemetryStream,
    };
    use culprit_read::ObservationReader;
    use std::sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    };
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
        async fn close(&mut self) -> SourceShutdown {
            SourceShutdown::Quiescent
        }
    }
    fn source(owner: bool, unchanged: bool) -> (FrozenSource, Arc<AtomicBool>) {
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
                acquisition_owner: owner.then_some(Box::new(context)),
                population_catalog: None,
                population_binding: QueryHistoryPopulationBinding::Unknown,
                waits: None,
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
    async fn drain(source: &mut FrozenSource) {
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
        let error = source.describe().await.err().expect("expired session");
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
