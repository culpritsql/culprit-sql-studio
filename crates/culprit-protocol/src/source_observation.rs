//! An observation records the native answer. Ownership of the answer and its range follows the
//! original scope and headers, independent of the collector and the wire transport.

use crate::{
    ActivityCaptureHeader, ActivitySnapshotDescription, CollectedFile, DatasetFields, DiagnosticCaptureDescription,
    DiagnosticScopeKey, EventHistoryDescription, FileFeedRange, FocusedSnapshotHeader, NativeDatasetRules,
    NativeReadContext, PagedCaptureHeader, PagedSnapshotDescription, QueryHistoryDescription, SampleHistoryDescription,
    SampleHistoryHeader, SnapshotCaptureHeader, SourceReadHeader, StateSnapshotDescription, TelemetryCollection,
    TelemetryRange, TelemetryStream, connection_control::CollectorConnectionDescription,
    derived_diagnosis::DerivedDiagnosisDescription, subject::same_time,
};
use culprit_model::{Result, coverage::StateSourceCoverage, error_detail::CollectionStop, valid_digest};
use serde::{Deserialize, Serialize};
use ts_rs::TS;

mod acquisition;
mod activity;
mod admission;
mod binding;
mod capture;
mod completion;
mod derived;
mod failures;
mod identity;
mod partition;
mod publication;
mod range;
mod request_match;
mod response;
mod statements;
mod window;
pub use binding::*;
pub use failures::FailureAcquisition;
pub use identity::RecordKey;
pub use publication::{PublishedReadKeys, PublishedScope, ScopedRead, published};
pub const DIAGNOSTICS_SOURCE: &str = "culprit-diagnostics";

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq)]
#[serde(tag = "kind", content = "data", rename_all = "kebab-case")]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId)]
#[serde(bound(
    deserialize = "Dataset: Deserialize<'de>, Settings: Deserialize<'de>, Profile: Deserialize<'de>, Request: Deserialize<'de>, Blocking: Deserialize<'de>, Scope: Deserialize<'de>, Fact: Deserialize<'de>"
))]
pub enum SourceObservation<Dataset, Settings, Profile, Request, Blocking, Scope, Fact> {
    Snapshot {
        snapshot: StateSnapshotDescription<Dataset>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        #[ts(optional)]
        header: Option<SnapshotCaptureHeader<Settings, Profile, Request>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        #[ts(optional)]
        scope: Option<Fact>,
    },
    PagedSnapshot {
        snapshot: PagedSnapshotDescription<Dataset>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        #[ts(optional)]
        header: Option<PagedCaptureHeader<Settings>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        #[ts(optional)]
        scope: Option<Fact>,
    },
    Activity {
        snapshot: ActivitySnapshotDescription,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        #[ts(optional)]
        header: Option<ActivityCaptureHeader<Blocking>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        #[ts(optional)]
        scope: Option<Fact>,
    },
    SampleHistory {
        header: SampleHistoryHeader,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        #[ts(optional)]
        scope: Option<Fact>,
    },
    EventHistory {
        history: EventHistoryDescription,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        #[ts(optional)]
        scope: Option<Fact>,
    },
    QueryHistory(QueryHistoryDescription),
    Diagnostics(DiagnosticCaptureDescription<Scope>),
    DerivedDiagnosis(Box<DerivedDiagnosisDescription>),
    CollectorConnection(CollectorConnectionDescription),
}

/// Closed envelope classification of [`SourceObservation`] so generic envelope, count, and timestamp consumers
/// match the structural observation families once instead of duplicating per-engine snapshot arms.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum SourceObservationEnvelope<'a, Dataset, Scope> {
    StateSnapshot(&'a StateSnapshotDescription<Dataset>),
    PagedSnapshot(&'a PagedSnapshotDescription<Dataset>),
    Activity(&'a ActivitySnapshotDescription),
    SampleHistory(&'a SampleHistoryHeader),
    EventHistory(&'a EventHistoryDescription),
    CollectorConnection(&'a CollectorConnectionDescription),
    DerivedDiagnosis(&'a DerivedDiagnosisDescription),
    Diagnostics(&'a DiagnosticCaptureDescription<Scope>),
    QueryHistory(&'a QueryHistoryDescription),
}

impl<Dataset, Settings, Profile, Request, Blocking, Scope, Fact>
    SourceObservation<Dataset, Settings, Profile, Request, Blocking, Scope, Fact>
{
    pub fn file_feed_range(&self) -> Option<&FileFeedRange> {
        match self {
            Self::Snapshot { header: Some(SnapshotCaptureHeader::FileFeed(range)), scope: None, .. } => Some(range),
            _ => None,
        }
    }

    pub fn envelope(&self) -> SourceObservationEnvelope<'_, Dataset, Scope> {
        match self {
            Self::Snapshot { snapshot, .. } => SourceObservationEnvelope::StateSnapshot(snapshot),
            Self::PagedSnapshot { snapshot, .. } => SourceObservationEnvelope::PagedSnapshot(snapshot),
            Self::Activity { snapshot, .. } => SourceObservationEnvelope::Activity(snapshot),
            Self::SampleHistory { header, .. } => SourceObservationEnvelope::SampleHistory(header),
            Self::EventHistory { history, .. } => SourceObservationEnvelope::EventHistory(history),
            Self::CollectorConnection(description) => SourceObservationEnvelope::CollectorConnection(description),
            Self::DerivedDiagnosis(description) => SourceObservationEnvelope::DerivedDiagnosis(description),
            Self::Diagnostics(description) => SourceObservationEnvelope::Diagnostics(description),
            Self::QueryHistory(description) => SourceObservationEnvelope::QueryHistory(description),
        }
    }

    pub fn engine_scope(&self) -> Option<&Fact> {
        match self {
            Self::Snapshot { scope, .. }
            | Self::PagedSnapshot { scope, .. }
            | Self::Activity { scope, .. }
            | Self::SampleHistory { scope, .. }
            | Self::EventHistory { scope, .. } => scope.as_ref(),
            _ => None,
        }
    }

    pub fn activity_header(&self) -> Option<&ActivityCaptureHeader<Blocking>> {
        match self {
            Self::Activity { header, .. } => header.as_ref(),
            _ => None,
        }
    }

    pub fn source_read_question(&self) -> Option<Fact::Question>
    where
        Fact: ReadScope,
    {
        let owner = self.source_read_header()?.execution.target.engine();
        self.engine_scope()?.question_for(owner)
    }

    pub fn source_read_header(&self) -> Option<&SourceReadHeader> {
        match self {
            Self::Snapshot { header: Some(SnapshotCaptureHeader::SourceRead(header)), .. }
            | Self::PagedSnapshot { header: Some(PagedCaptureHeader::SourceRead(header)), .. }
            | Self::Activity { header: Some(ActivityCaptureHeader::SourceRead(header)), .. } => Some(header),
            _ => None,
        }
    }

    pub fn focused_blocking_result(&self) -> Option<(&ActivitySnapshotDescription, &Blocking)> {
        match self {
            Self::Activity { snapshot, header: Some(ActivityCaptureHeader::FocusedBlocking { result }), .. } => {
                Some((snapshot, result))
            }
            _ => None,
        }
    }

    pub fn maintenance_progress_result(&self) -> Option<(&StateSnapshotDescription<Dataset>, &Request)> {
        match self {
            Self::Snapshot {
                snapshot,
                header: Some(SnapshotCaptureHeader::FocusedRequest(FocusedSnapshotHeader { profile: None, result })),
                scope: None,
            } => Some((snapshot, result)),
            _ => None,
        }
    }

    pub fn current_request_work_result(&self) -> Option<(Profile, &StateSnapshotDescription<Dataset>, &Request)>
    where
        Profile: Copy,
    {
        match self {
            Self::Snapshot {
                snapshot,
                header:
                    Some(SnapshotCaptureHeader::FocusedRequest(FocusedSnapshotHeader { profile: Some(profile), result })),
                scope: None,
            } => Some((*profile, snapshot, result)),
            _ => None,
        }
    }

    pub fn local_resource_writable(&self) -> Option<(&StateSnapshotDescription<Dataset>, bool)> {
        match self {
            Self::Snapshot {
                snapshot,
                header: Some(SnapshotCaptureHeader::LocalResource { database_writable }),
                scope: None,
            } => Some((snapshot, *database_writable)),
            _ => None,
        }
    }

    /// The header of every history of samples, also of one whose source gives only a part.
    pub fn samples(&self) -> Option<&SampleHistoryHeader> {
        match self.envelope() {
            SourceObservationEnvelope::SampleHistory(header) => Some(header),
            _ => None,
        }
    }

    /// Whether the capture of a state says nothing more about its reading, or only whether its database was writable.
    pub fn is_plain_state(&self) -> bool {
        match self {
            Self::Snapshot { header, scope: None, .. } => {
                matches!(header, None | Some(SnapshotCaptureHeader::LocalResource { .. }))
            }
            Self::PagedSnapshot { header, scope: None, .. } => header.is_none(),
            _ => false,
        }
    }

    /// The same retained-window semantics serve ordinary and explicitly scoped readable-member histories.
    pub fn sample_history(&self) -> Option<&SampleHistoryDescription> {
        match self {
            Self::SampleHistory { header: SampleHistoryHeader::Retained(history), .. } => Some(history),
            _ => None,
        }
    }

    pub fn events(&self) -> Option<&EventHistoryDescription> {
        match self.envelope() {
            SourceObservationEnvelope::EventHistory(history) => Some(history),
            _ => None,
        }
    }

    pub fn activity(&self) -> Option<&ActivitySnapshotDescription> {
        match self.envelope() {
            SourceObservationEnvelope::Activity(snapshot) => Some(snapshot),
            _ => None,
        }
    }

    /// Both snapshot transports carry the same dataset authority.
    pub fn snapshot_dataset(&self) -> Option<Dataset>
    where
        Dataset: Copy,
    {
        match self.envelope() {
            SourceObservationEnvelope::StateSnapshot(snapshot) => Some(snapshot.dataset),
            SourceObservationEnvelope::PagedSnapshot(snapshot) => Some(snapshot.dataset),
            _ => None,
        }
    }

    pub fn snapshot(&self) -> Option<&StateSnapshotDescription<Dataset>> {
        match self.envelope() {
            SourceObservationEnvelope::StateSnapshot(snapshot) => Some(snapshot),
            _ => None,
        }
    }

    pub fn paged_snapshot(&self) -> Option<&PagedSnapshotDescription<Dataset>> {
        match self.envelope() {
            SourceObservationEnvelope::PagedSnapshot(snapshot) => Some(snapshot),
            _ => None,
        }
    }

    pub fn accepts_snapshot_record(&self, stream: TelemetryStream, source: &str) -> bool
    where
        Dataset: crate::SnapshotStreams,
    {
        match self.envelope() {
            SourceObservationEnvelope::StateSnapshot(snapshot) => snapshot.accepts(stream, source),
            SourceObservationEnvelope::PagedSnapshot(snapshot) => snapshot.accepts(stream, source),
            SourceObservationEnvelope::Diagnostics(_) => {
                stream == TelemetryStream::OperationalSamples && source == DIAGNOSTICS_SOURCE
            }
            _ => false,
        }
    }

    pub fn is_source_read_result(&self) -> bool {
        matches!(
            self,
            Self::Snapshot { header: Some(SnapshotCaptureHeader::SourceRead(_)), scope: Some(_), .. }
                | Self::Activity { header: Some(ActivityCaptureHeader::SourceRead(_)), .. }
        )
    }
    pub fn execution_context(&self) -> Option<&NativeReadContext> {
        self.source_read_header().map(|header| header.execution.as_ref())
    }

    /// Completed original acquisition facts only. The caller still authenticates this source and its rows;
    /// public projections, pending headers and matching keys do not restore this private native context.
    pub fn snapshot_acquisition_context(&self) -> Option<&NativeReadContext> {
        match self {
            Self::Snapshot {
                header: Some(SnapshotCaptureHeader::Acquisition { execution, .. }), scope: None, ..
            } => Some(execution),
            _ => None,
        }
    }
    /// Original completed native decoder metadata only, independent of read ownership and public labels.
    pub fn snapshot_settings_context(&self) -> Option<&Settings> {
        match self {
            Self::Snapshot {
                header: Some(SnapshotCaptureHeader::Acquisition { settings_context, .. }),
                scope: None,
                ..
            } => settings_context.as_ref(),
            _ => None,
        }
    }
}
