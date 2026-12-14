//! Paging an already observed, bounded frame never knows a native driver or a database family.

use super::invalid_source;
use crate::telemetry::*;
use culprit_model::{error::Result, error_detail::CollectionStop};
use culprit_protocol::{SourceShutdown, TelemetryStream};
use culprit_read::PagedProgress;
use culprit_read::{FrozenStream, NativeFrozenCapture, RecordEnvelope};

pub struct FrozenObservation {
    pub description: CollectionDescription,
    pub records: Vec<TelemetryRecord>,
}
impl CollectionDescription {
    pub(super) fn require_frozen_request(&self, request: &CollectionRequest) -> Result<()> {
        self.matches_request(request)
            .map_err(|mismatch| CollectionStop::SourceChanged.error().with_diagnostic_from(&mismatch))
    }
}
impl FrozenObservation {
    pub(super) fn for_request(self, request: &CollectionRequest) -> Result<Self> {
        self.description.require_frozen_request(request)?;
        Ok(self)
    }
}

#[async_trait::async_trait]
pub trait ObservationReader: Send {
    fn check_lifetime(&self) -> Result<()> {
        Ok(())
    }
    async fn observe(&mut self, request: &CollectionRequest) -> Result<FrozenObservation>;
    async fn verify(&mut self, description: &CollectionDescription) -> Result<bool>;
    fn query_count(&self) -> u32;
    fn read_metrics(&self) -> Option<ReadWorkMetrics>;
    async fn close(&mut self) -> SourceShutdown;
}
/// Attach the installed host's wire representation at the boundary of a native capture.
pub struct BoundFrozenReader<F, W> {
    native: Box<dyn NativeFrozenCapture<Frame = F, Work = W>>,
    frame: fn(F, &CollectionRequest) -> Result<FrozenObservation>,
}

impl<F: Send, W: Send> BoundFrozenReader<F, W> {
    pub fn new(
        native: Box<dyn NativeFrozenCapture<Frame = F, Work = W>>,
        frame: fn(F, &CollectionRequest) -> Result<FrozenObservation>,
    ) -> Self {
        Self { native, frame }
    }
}

#[async_trait::async_trait]
impl<F: Send, W: Send + Into<ReadWorkMetrics>> ObservationReader for BoundFrozenReader<F, W> {
    fn check_lifetime(&self) -> Result<()> {
        self.native.check_lifetime()
    }
    async fn observe(&mut self, request: &CollectionRequest) -> Result<FrozenObservation> {
        (self.frame)(self.native.observe().await?, request)
    }

    async fn verify(&mut self, _: &CollectionDescription) -> Result<bool> {
        self.native.verify().await
    }

    fn query_count(&self) -> u32 {
        self.native.query_count()
    }

    fn read_metrics(&self) -> Option<ReadWorkMetrics> {
        self.native.read_metrics().map(Into::into)
    }

    async fn close(&mut self) -> SourceShutdown {
        self.native.close().await
    }
}

pub struct FrozenSource<R: ObservationReader> {
    envelope: RecordEnvelope,
    reader: R,
    request: CollectionRequest,
    description: Option<CollectionDescription>,
    streams: Vec<FrozenStream<TelemetryRecord>>,
    progress: PagedProgress,
}
impl<R: ObservationReader> FrozenSource<R> {
    pub fn new(reader: R, request: &CollectionRequest) -> Result<Self> {
        Self::with_envelope(reader, request, RecordEnvelope::default())
    }
    pub fn with_envelope(reader: R, request: &CollectionRequest, envelope: RecordEnvelope) -> Result<Self> {
        request.validate()?;
        Ok(Self {
            envelope,
            reader,
            request: request.clone(),
            description: None,
            streams: vec![],
            progress: PagedProgress::new(request.collection().source_streams()),
        })
    }
}
#[async_trait::async_trait]
impl<R: ObservationReader> TelemetrySource for FrozenSource<R> {
    async fn describe(&mut self) -> Result<CollectionDescription> {
        let pending = self.progress.describing()?;
        let frame = self.reader.observe(&self.request).await?;
        if let Err(mismatch) = frame.description.matches_request(&self.request) {
            return Err(invalid_source().with_diagnostic_from(&mismatch));
        }
        let mut streams: Vec<_> = self
            .request
            .collection()
            .source_streams()
            .iter()
            .map(|stream| FrozenStream::with_envelope(*stream, vec![], self.envelope))
            .collect();
        for record in frame.records {
            let stream =
                streams.iter_mut().find(|stream| stream.stream() == record.stream()).ok_or_else(invalid_source)?;
            stream.push(record);
        }
        self.streams = streams;
        self.description = Some(frame.description.clone());
        pending.accept();
        Ok(frame.description)
    }
    fn query_count(&self) -> u32 {
        self.reader.query_count()
    }
    fn read_metrics(&self) -> Option<ReadWorkMetrics> {
        self.reader.read_metrics()
    }
    async fn read_page(&mut self, stream: TelemetryStream, cursor: Option<&str>) -> Result<CollectionRead> {
        let pending = self.progress.reading(stream, cursor)?;
        self.reader.check_lifetime()?;
        let result = self
            .streams
            .iter_mut()
            .find(|family| family.stream() == stream)
            .ok_or_else(invalid_source)?
            .page(cursor, &self.request.budget);
        pending.deliver(result)
    }
    async fn finish(&mut self) -> Result<SourceCompletion> {
        self.progress.verifying()?;
        let description = self.description.as_ref().ok_or_else(invalid_source)?;
        let unchanged = self.reader.verify(description).await?;
        if !unchanged || !self.streams.iter().all(FrozenStream::is_drained) {
            return Ok(SourceCompletion::Changed);
        }
        // A frozen history reader verifies this exact original acquisition header. Keep its typed final
        // witness rather than using generic Verified, which cannot attest an acquisition owner.
        Ok(match &description.observation {
            SourceObservation::QueryHistory(history) if history.acquisition_owner.is_some() => {
                SourceCompletion::QueryHistory(Box::new(history.clone()))
            }
            _ => SourceCompletion::Verified,
        })
    }
    async fn close(&mut self) -> SourceShutdown {
        self.progress.close();
        self.streams.clear();
        self.description = None;
        self.reader.close().await
    }
}
#[cfg(test)]
mod tests {
    use super::{CollectionRead, FrozenStream};
    use culprit_protocol::{CollectionBudget, TelemetryStream};
    #[test]
    fn empty_frozen_stream_finishes_and_rejects_a_second_read() {
        let mut stream =
            FrozenStream::<crate::telemetry::TelemetryRecord>::new(TelemetryStream::ActivityObservations, vec![]);
        assert!(matches!(
            stream.page(None, &CollectionBudget::default()).unwrap(),
            CollectionRead::Page { next_cursor: None, .. }
        ));
        assert!(stream.page(None, &CollectionBudget::default()).is_err());
    }
}

#[cfg(test)]
mod history_completion_tests {
    use super::{
        CollectionDescription, CollectionRead, CollectionRequest, CollectionSelection, FrozenObservation, FrozenSource,
        ObservationReader, ReadWorkMetrics, Result, SourceCompletion, SourceObservation, TelemetryCollection,
        TelemetrySource,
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
    struct Reader {
        source: CollectionDescription,
        unchanged: bool,
        reads: u32,
        verifications: u32,
        held: bool,
    }
    #[async_trait::async_trait]
    impl ObservationReader for Reader {
        fn check_lifetime(&self) -> Result<()> {
            self.held.then_some(()).ok_or_else(|| culprit_protocol::CollectionStop::SourceChanged.error())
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
    fn source(owner: bool, unchanged: bool) -> FrozenSource<Reader> {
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
        FrozenSource::new(Reader { source: description, unchanged, reads: 0, verifications: 0, held: true }, &request)
            .unwrap()
    }
    async fn drain(source: &mut FrozenSource<Reader>) {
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
            let mut source = source(owner, true);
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
    async fn losing_the_held_reader_fences_buffered_pages_and_the_final_native_recheck() {
        use culprit_protocol::CollectionStop;

        for before_finish in [false, true] {
            let mut source = source(true, true);
            source.describe().await.unwrap();
            if before_finish {
                drain(&mut source).await;
            }
            source.reader.held = false;
            let lost = if before_finish {
                source.finish().await.err()
            } else {
                source.read_page(TelemetryStream::QueryRuntime, None).await.err()
            };
            assert_eq!(
                CollectionStop::from_error(&lost.expect("the held session changed")),
                CollectionStop::SourceChanged
            );
            source.reader.held = true;
            assert!(source.finish().await.is_err());
            assert!(source.read_page(TelemetryStream::QueryRuntime, None).await.is_err());
            assert_eq!(source.reader.verifications, 0);
            assert_eq!(source.close().await, SourceShutdown::Quiescent);
        }
    }

    #[tokio::test]
    async fn missing_stream_or_changed_original_never_produces_a_verified_history_header() {
        let mut undrained = source(true, true);
        undrained.describe().await.unwrap();
        undrained.read_page(TelemetryStream::QueryRuntime, None).await.unwrap();
        assert!(undrained.finish().await.is_err());
        assert_eq!(undrained.reader.verifications, 0);
        let mut changed = source(true, false);
        let original = changed.describe().await.unwrap();
        drain(&mut changed).await;
        let completion = changed.finish().await.unwrap();
        assert!(!completion.is_verified());
        assert_eq!(original.completed(completion).unwrap(), None);
        assert_eq!(changed.reader.verifications, 1);
    }
}
