//! Family-specific admission and cardinality of completed observations.
use super::*;
use crate::source_read::ReadQuestion;
impl<D: NativeDatasetRules, Settings, Profile, Request, Blocking, Scope, Fact>
    SourceObservation<DatasetFields<D>, Settings, Profile, Request, Blocking, Scope, Fact>
{
    pub fn collection(&self) -> TelemetryCollection<DatasetFields<D>>
    where
        Fact: SnapshotProof<DatasetFields<D>>,
    {
        match self {
            Self::QueryHistory(_) => TelemetryCollection::QueryHistory,
            Self::SampleHistory { .. } => TelemetryCollection::ResourceHistory,
            Self::EventHistory { .. } => TelemetryCollection::DeadlockHistory,
            Self::Activity { .. } => TelemetryCollection::Activity,
            Self::Snapshot { snapshot, header: None, scope: Some(scope) } => scope.snapshot_collection(snapshot),

            Self::Snapshot {
                header: Some(SnapshotCaptureHeader::FocusedRequest(FocusedSnapshotHeader { profile: None, .. })),
                ..
            } => TelemetryCollection::Snapshot(DatasetFields::MaintenanceProgress),
            Self::Snapshot {
                header: Some(SnapshotCaptureHeader::FocusedRequest(FocusedSnapshotHeader { profile: Some(_), .. })),
                ..
            } => TelemetryCollection::Snapshot(DatasetFields::CurrentRequestWork),
            Self::Diagnostics(_) => TelemetryCollection::Diagnostics,
            Self::DerivedDiagnosis(_) => TelemetryCollection::DerivedDiagnosis,
            Self::CollectorConnection(_) => TelemetryCollection::CollectorConnections,
            Self::Snapshot { snapshot, .. } => TelemetryCollection::Snapshot(snapshot.dataset),
            Self::PagedSnapshot { snapshot, .. } => TelemetryCollection::Snapshot(snapshot.dataset),
        }
    }
    pub fn matches_file_counts(&self, files: &[CollectedFile]) -> bool {
        let count =
            |stream| files.iter().filter(|file| file.stream == stream).map(|file| u64::from(file.rows)).sum::<u64>();
        match self.envelope() {
            SourceObservationEnvelope::CollectorConnection(_) => count(TelemetryStream::CollectorConnections) == 1,
            SourceObservationEnvelope::QueryHistory(_) => true,
            SourceObservationEnvelope::EventHistory(history) => {
                history.unavailable_error.is_none() || count(TelemetryStream::DeadlockEvents) == 0
            }
            SourceObservationEnvelope::SampleHistory(header) => {
                count(TelemetryStream::ResourceSamples) == u64::from(header.expected_records())
            }
            SourceObservationEnvelope::Activity(snapshot) => {
                count(TelemetryStream::ActivityObservations) == u64::from(snapshot.observations)
            }
            SourceObservationEnvelope::DerivedDiagnosis(description) => {
                count(TelemetryStream::DerivedIncidents) == u64::from(description.counts.incidents)
                    && count(TelemetryStream::DerivedFindings) == u64::from(description.counts.findings)
                    && count(TelemetryStream::DerivedChanges) == u64::from(description.counts.changes)
            }
            SourceObservationEnvelope::Diagnostics(description) => {
                count(TelemetryStream::OperationalSamples) == u64::from(description.records)
                    && count(TelemetryStream::DiagnosticCheckpoints) == u64::from(description.checkpoint_records)
            }
            SourceObservationEnvelope::StateSnapshot(snapshot) => {
                count(snapshot.dataset.stream()) == u64::from(snapshot.records)
            }
            SourceObservationEnvelope::PagedSnapshot(_) => false,
        }
    }

    pub fn covers_request(&self) -> bool
    where
        D: PartialEq + AcquisitionPolicy<Settings>,
        Fact: ReadScope + SnapshotProof<DatasetFields<D>> + SampleScope + ActivityScope<Blocking>,
        Fact::Question: ReadQuestion<Dataset = DatasetFields<D>>,
        Blocking: BlockingReceipt,
        Request: RequestReceipt<DatasetFields<D>, Profile>,
        Scope: DiagnosticScopeKey,
    {
        match self {
            Self::DerivedDiagnosis(description) => description.is_valid(),
            Self::CollectorConnection(description) => description.is_valid(),
            Self::Snapshot { snapshot, header: Some(SnapshotCaptureHeader::FileFeed(range)), scope: None } => {
                snapshot.is_valid()
                    && snapshot.sources.iter().all(|source| source.complete_scope)
                    && range.bytes_read().is_some_and(|bytes| u64::from(snapshot.records) <= bytes)
            }
            Self::Snapshot { snapshot, header: Some(SnapshotCaptureHeader::LocalResource { .. }), scope: None } => {
                D::accepts_local_resource(snapshot)
            }
            Self::Snapshot {
                snapshot,
                header: Some(SnapshotCaptureHeader::Acquisition { execution, settings_context }),
                scope: None,
            } => snapshot.acquisition_namespace(execution, settings_context.as_ref()).is_some(),
            Self::Snapshot { snapshot, header: Some(SnapshotCaptureHeader::SourceRead(header)), scope: Some(_) } => {
                self.covers_snapshot_read(snapshot, header)
            }
            Self::QueryHistory(history) => history.is_valid(),
            Self::SampleHistory { header: SampleHistoryHeader::Retained(history), scope: None } => {
                history.covers_request()
            }
            Self::SampleHistory { header: SampleHistoryHeader::BoundedSource { .. }, scope: None } => false,
            Self::SampleHistory { header, scope: Some(scope) } => {
                scope.sample_proof(header).is_some_and(|history| history.covers_request())
            }
            // This proves a complete retained-source read; historical completeness is a separate explicit fact.
            Self::EventHistory { scope: None, .. } => true,
            Self::EventHistory { scope: Some(_), .. } => false,
            Self::Activity { snapshot, header: None, scope: None } => snapshot.is_valid(),
            Self::Activity { header: None, scope: Some(_), .. } => false,
            Self::Activity { snapshot, header: Some(ActivityCaptureHeader::FocusedBlocking { result }), scope } => {
                result.accepts_header(snapshot)
                    && scope.as_ref().is_none_or(|scope| scope.is_valid_focused_blocking_scope(snapshot, result))
            }
            Self::Activity { snapshot, header: Some(ActivityCaptureHeader::SourceRead(header)), scope } => {
                scope.as_ref().is_some_and(|scope| scope.is_valid_activity_source_read_header(snapshot))
                    && self.matches_execution(
                        header,
                        None,
                        std::iter::once(snapshot.coverage.source.as_str()),
                        &snapshot.observed_from,
                        Some(&snapshot.observed_until),
                    )
            }
            Self::Snapshot { snapshot, header: None, scope: Some(scope) } => {
                scope.snapshot_scope_covers_request(snapshot)
            }
            Self::Snapshot {
                snapshot,
                header: Some(SnapshotCaptureHeader::FocusedRequest(FocusedSnapshotHeader { profile: None, result })),
                scope: None,
            } => snapshot.dataset == DatasetFields::MaintenanceProgress && result.accepts_header(snapshot, None),
            Self::Snapshot {
                snapshot,
                header:
                    Some(SnapshotCaptureHeader::FocusedRequest(FocusedSnapshotHeader { profile: Some(profile), result })),
                scope: None,
            } => {
                snapshot.dataset == DatasetFields::CurrentRequestWork && result.accepts_header(snapshot, Some(profile))
            }

            Self::Diagnostics(description) => description.is_valid(),
            Self::Snapshot { snapshot, header: None, scope: None } => {
                snapshot.dataset.permits_plain_capture() && snapshot.is_valid()
            }
            Self::Snapshot { header: Some(_), .. } | Self::PagedSnapshot { .. } => false,
        }
    }
    pub(super) fn covers_snapshot_read(
        &self,
        snapshot: &StateSnapshotDescription<DatasetFields<D>>,
        header: &SourceReadHeader,
    ) -> bool
    where
        Fact: ReadScope,
        Fact::Question: ReadQuestion<Dataset = DatasetFields<D>>,
    {
        snapshot.is_valid()
            && self.matches_execution(
                header,
                Some(snapshot.dataset),
                snapshot.sources.iter().map(|source| source.source.as_str()),
                &snapshot.observed_from,
                Some(&snapshot.observed_until),
            )
    }

    pub(super) fn matches_execution<'a>(
        &self,
        header: &SourceReadHeader,
        dataset: Option<DatasetFields<D>>,
        names: impl Iterator<Item = &'a str>,
        from: &str,
        until: Option<&str>,
    ) -> bool
    where
        Fact: ReadScope,
        Fact::Question: ReadQuestion<Dataset = DatasetFields<D>>,
    {
        let Some(question) = self.source_read_question() else { return false };
        valid_digest(&header.focus_key)
            && question.execution_for(dataset, names, &header.execution).is_ok()
            && same_time(from, &header.execution.observed_from)
            && until.is_none_or(|end| same_time(end, &header.execution.observed_until))
    }
}
