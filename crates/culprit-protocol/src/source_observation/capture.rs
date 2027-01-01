//! Constructors for completed captures and provisional pages.
use super::*;
impl<Dataset, Settings, Request, Blocking, Scope, Fact> From<StateSnapshotDescription<Dataset>>
    for SourceObservation<Dataset, Settings, Request, Blocking, Scope, Fact>
{
    fn from(snapshot: StateSnapshotDescription<Dataset>) -> Self {
        Self::plain_snapshot(snapshot)
    }
}

impl<Dataset, Settings, Request, Blocking, Scope, Fact> From<PagedSnapshotDescription<Dataset>>
    for SourceObservation<Dataset, Settings, Request, Blocking, Scope, Fact>
{
    fn from(snapshot: PagedSnapshotDescription<Dataset>) -> Self {
        Self::paged(snapshot)
    }
}

impl<Dataset, Settings, Request, Blocking, Scope, Fact> From<ActivitySnapshotDescription>
    for SourceObservation<Dataset, Settings, Request, Blocking, Scope, Fact>
{
    fn from(snapshot: ActivitySnapshotDescription) -> Self {
        Self::plain_activity(snapshot)
    }
}

impl<Dataset, Settings, Request, Blocking, Scope, Fact> From<SampleHistoryDescription>
    for SourceObservation<Dataset, Settings, Request, Blocking, Scope, Fact>
{
    fn from(history: SampleHistoryDescription) -> Self {
        Self::retained_samples(history)
    }
}

impl<Dataset, Settings, Request, Blocking, Scope, Fact> From<EventHistoryDescription>
    for SourceObservation<Dataset, Settings, Request, Blocking, Scope, Fact>
{
    fn from(history: EventHistoryDescription) -> Self {
        Self::event_history(history)
    }
}

impl<Dataset, Settings, Request, Blocking, Scope, Fact>
    SourceObservation<Dataset, Settings, Request, Blocking, Scope, Fact>
{
    pub fn plain_snapshot(snapshot: StateSnapshotDescription<Dataset>) -> Self {
        Self::Snapshot { snapshot, header: None, scope: None }
    }

    pub fn engine_snapshot(snapshot: StateSnapshotDescription<Dataset>, scope: impl Into<Fact>) -> Self {
        Self::Snapshot { snapshot, header: None, scope: Some(scope.into()) }
    }

    pub fn snapshot_acquisition(
        snapshot: StateSnapshotDescription<Dataset>,
        execution: impl Into<Box<NativeReadContext>>,
        settings_context: Option<Settings>,
    ) -> Self {
        Self::Snapshot {
            snapshot,
            header: Some(SnapshotCaptureHeader::Acquisition { execution: execution.into(), settings_context }),
            scope: None,
        }
    }

    /// A completed snapshot with the role of its database, if it has one and the reader knows it.
    pub fn snapshot_with_role(snapshot: StateSnapshotDescription<Dataset>, database_writable: Option<bool>) -> Self {
        match database_writable {
            Some(writable) => Self::local_resource(snapshot, writable),
            None => Self::plain_snapshot(snapshot),
        }
    }

    pub fn local_resource(snapshot: StateSnapshotDescription<Dataset>, database_writable: bool) -> Self {
        Self::Snapshot {
            snapshot,
            header: Some(SnapshotCaptureHeader::LocalResource { database_writable, shared_with: None }),
            scope: None,
        }
    }

    /// The same capture, and whose process answered it. Only the read of a database can say that.
    pub fn shared_with(mut self, process: Option<SourcePartition>) -> Self {
        if let Self::Snapshot { header: Some(SnapshotCaptureHeader::LocalResource { shared_with, .. }), .. } = &mut self
        {
            *shared_with = process.map(Box::new);
        }
        self
    }

    pub fn source_read(
        snapshot: StateSnapshotDescription<Dataset>,
        question: Fact::Question,
        focus_key: String,
        execution: impl Into<Box<NativeReadContext>>,
    ) -> Self
    where
        Fact: ReadScope,
    {
        let execution = execution.into();
        let scope = Fact::for_question(question, execution.target.engine());
        Self::Snapshot {
            snapshot,
            header: Some(SnapshotCaptureHeader::SourceRead(SourceReadHeader { focus_key, execution })),
            scope,
        }
    }

    /// What one request is doing: its own work or its maintenance, whichever the snapshot's dataset names.
    pub fn focused_request(snapshot: StateSnapshotDescription<Dataset>, result: impl Into<Box<Request>>) -> Self {
        let header = SnapshotCaptureHeader::FocusedRequest { result: result.into() };
        Self::Snapshot { snapshot, header: Some(header), scope: None }
    }

    pub fn paged(snapshot: PagedSnapshotDescription<Dataset>) -> Self {
        Self::PagedSnapshot { snapshot, header: None, scope: None }
    }

    pub fn paged_acquisition(
        snapshot: PagedSnapshotDescription<Dataset>,
        execution: impl Into<Box<NativeReadContext>>,
        settings_context: Option<Settings>,
    ) -> Self {
        Self::PagedSnapshot {
            snapshot,
            header: Some(PagedCaptureHeader::Acquisition { execution: execution.into(), settings_context }),
            scope: None,
        }
    }

    pub fn paged_source_read(
        snapshot: PagedSnapshotDescription<Dataset>,
        question: Fact::Question,
        focus_key: String,
        execution: impl Into<Box<NativeReadContext>>,
    ) -> Self
    where
        Fact: ReadScope,
    {
        let execution = execution.into();
        let scope = Fact::for_question(question, execution.target.engine());
        Self::PagedSnapshot {
            snapshot,
            header: Some(PagedCaptureHeader::SourceRead(SourceReadHeader { focus_key, execution })),
            scope,
        }
    }

    pub fn plain_activity(snapshot: ActivitySnapshotDescription) -> Self {
        Self::Activity { snapshot, header: None, scope: None }
    }

    pub fn focused_blocking(
        snapshot: ActivitySnapshotDescription,
        result: impl Into<Box<Blocking>>,
        scope: Option<Fact>,
    ) -> Self {
        Self::Activity {
            snapshot,
            header: Some(ActivityCaptureHeader::FocusedBlocking { result: result.into() }),
            scope,
        }
    }

    pub fn activity_source_read(
        snapshot: ActivitySnapshotDescription,
        focus_key: String,
        execution: impl Into<Box<NativeReadContext>>,
        scope: impl Into<Fact>,
    ) -> Self {
        Self::Activity {
            snapshot,
            header: Some(ActivityCaptureHeader::SourceRead(SourceReadHeader {
                focus_key,
                execution: execution.into(),
            })),
            scope: Some(scope.into()),
        }
    }

    pub fn retained_samples(history: SampleHistoryDescription) -> Self {
        Self::SampleHistory { header: SampleHistoryHeader::Retained(history), scope: None }
    }

    pub fn engine_retained_samples(history: SampleHistoryDescription, scope: impl Into<Fact>) -> Self {
        Self::SampleHistory { header: SampleHistoryHeader::Retained(history), scope: Some(scope.into()) }
    }

    pub fn bounded_samples(
        from: String,
        until: String,
        observed_at: String,
        coverage: StateSourceCoverage,
        scope: impl Into<Fact>,
    ) -> Self {
        Self::SampleHistory {
            header: SampleHistoryHeader::BoundedSource { from, until, observed_at, coverage: Box::new(coverage) },
            scope: Some(scope.into()),
        }
    }

    pub fn event_history(history: EventHistoryDescription) -> Self {
        Self::EventHistory { history, scope: None }
    }
}

impl<D, Settings, Request, Blocking, Scope, Fact>
    SourceObservation<DatasetFields<D>, Settings, Request, Blocking, Scope, Fact>
{
    /// The coverage that the engine reported says how many rows there are.
    pub fn from_request_read(
        dataset: DatasetFields<D>,
        result: impl Into<Box<Request>>,
        observed_from: String,
        observed_until: String,
        coverage: StateSourceCoverage,
    ) -> Self {
        let snapshot = StateSnapshotDescription {
            dataset,
            observed_from,
            observed_until,
            records: coverage.records,
            sources: vec![coverage],
        };
        Self::focused_request(snapshot, result)
    }

    pub fn maintenance_progress_result(&self) -> Option<(&StateSnapshotDescription<DatasetFields<D>>, &Request)> {
        self.request_result().filter(|(snapshot, _)| matches!(snapshot.dataset, DatasetFields::MaintenanceProgress))
    }

    pub fn current_request_work_result(&self) -> Option<(&StateSnapshotDescription<DatasetFields<D>>, &Request)> {
        self.request_result().filter(|(snapshot, _)| matches!(snapshot.dataset, DatasetFields::CurrentRequestWork))
    }
}
