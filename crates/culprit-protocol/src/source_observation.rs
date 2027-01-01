//! An observation records the native answer. Ownership of the answer and its range follows the
//! original scope and headers, independent of the collector and the wire transport.

use crate::{
    ActivityCaptureHeader, ActivitySnapshotDescription, CollectedFile, DatasetFields, DiagnosticCaptureDescription,
    DiagnosticScopeKey, EventHistoryDescription, FileFeedRange, NativeDatasetRules, NativeReadContext,
    PagedCaptureHeader, PagedSnapshotDescription, QueryHistoryDescription, SampleHistoryDescription,
    SampleHistoryHeader, SnapshotCaptureHeader, SourcePartition, SourceReadHeader, StateSnapshotDescription,
    TelemetryCollection, TelemetryRange, TelemetryStream, connection_control::CollectorConnectionDescription,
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
pub use publication::{PublishedLogRead, PublishedReadKeys, PublishedScope, ScopedRead, published};
pub const DIAGNOSTICS_SOURCE: &str = "culprit-diagnostics";

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq)]
#[serde(tag = "kind", content = "data", rename_all = "kebab-case")]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId)]
#[serde(bound(
    deserialize = "Dataset: Deserialize<'de>, Settings: Deserialize<'de>, Request: Deserialize<'de>, Blocking: Deserialize<'de>, Scope: Deserialize<'de>, Fact: Deserialize<'de>"
))]
#[expect(clippy::large_enum_variant, reason = "a capture has one")]
pub enum SourceObservation<Dataset, Settings, Request, Blocking, Scope, Fact> {
    Snapshot {
        snapshot: StateSnapshotDescription<Dataset>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        #[ts(optional)]
        header: Option<SnapshotCaptureHeader<Settings, Request>>,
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

/// The read of a state, finished or with pages to come.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct StateRead<'a, Dataset> {
    pub dataset: &'a Dataset,
    pub observed_from: &'a str,
    /// `None` while pages are still to come.
    pub observed_until: Option<&'a str>,
    /// What it says if its server hides when it was started. An open page doesn't say that yet.
    pub hidden_start: Option<&'a culprit_model::coverage::HiddenStart>,
    pub says: ReadSays<'a>,
}

/// What a read recorded about itself besides what it read and when.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum ReadSays<'a> {
    Nothing,
    /// Only whether its database was writable.
    DatabaseRole,
    /// It answered a question, and ran there.
    Question(&'a NativeReadContext),
    /// Anything else.
    More,
}

impl<Dataset> StateRead<'_, Dataset> {
    pub fn is_plain(&self) -> bool {
        matches!(self.says, ReadSays::Nothing | ReadSays::DatabaseRole)
    }
}

impl<Dataset, Settings, Request, Blocking, Scope, Fact>
    SourceObservation<Dataset, Settings, Request, Blocking, Scope, Fact>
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

    /// What a read of one request recorded, whichever question it answers.
    pub fn request_result(&self) -> Option<(&StateSnapshotDescription<Dataset>, &Request)> {
        match self {
            Self::Snapshot {
                snapshot,
                header: Some(SnapshotCaptureHeader::FocusedRequest { result }),
                scope: None,
            } => Some((snapshot, result)),
            _ => None,
        }
    }

    pub fn local_resource_writable(&self) -> Option<(&StateSnapshotDescription<Dataset>, bool)> {
        match self {
            Self::Snapshot {
                snapshot,
                header: Some(SnapshotCaptureHeader::LocalResource { database_writable, .. }),
                scope: None,
            } => Some((snapshot, *database_writable)),
            _ => None,
        }
    }

    /// The process that this database shares with others, as the reads of what they share name it.
    pub fn shared_process(&self) -> Option<&SourcePartition> {
        match self {
            Self::Snapshot { header: Some(SnapshotCaptureHeader::LocalResource { shared_with, .. }), .. } => {
                shared_with.as_deref()
            }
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

    /// `None` if the capture isn't the state of something at one time.
    pub fn state_read(&self) -> Option<StateRead<'_, Dataset>> {
        let (dataset, observed_from, observed_until, says) = match self {
            Self::Snapshot { snapshot, header, scope } => {
                let says = match (header, scope) {
                    (None, None) => ReadSays::Nothing,
                    (Some(SnapshotCaptureHeader::LocalResource { .. }), None) => ReadSays::DatabaseRole,
                    (Some(SnapshotCaptureHeader::SourceRead(read)), Some(_)) => ReadSays::Question(&read.execution),
                    _ => ReadSays::More,
                };
                (&snapshot.dataset, &snapshot.observed_from, Some(snapshot.observed_until.as_str()), says)
            }
            Self::PagedSnapshot { snapshot, header, scope } => {
                let says = match (header, scope) {
                    (None, None) => ReadSays::Nothing,
                    (Some(PagedCaptureHeader::SourceRead(read)), Some(_)) => ReadSays::Question(&read.execution),
                    _ => ReadSays::More,
                };
                (&snapshot.dataset, &snapshot.observed_from, None, says)
            }
            _ => return None,
        };
        Some(StateRead { dataset, observed_from, observed_until, hidden_start: self.hidden_start(), says })
    }

    /// Whether the capture of a state says nothing more about its reading, or only whether its database was writable.
    pub fn is_plain_state(&self) -> bool {
        self.state_read().is_some_and(|read| read.is_plain())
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

    /// What one of its sources says about the start of a server that hides it.
    pub fn hidden_start(&self) -> Option<&culprit_model::coverage::HiddenStart> {
        let of_state = self.snapshot().into_iter().flat_map(|snapshot| &snapshot.sources);
        let of_sessions = self.activity().map(|sessions| &sessions.coverage);
        of_state.chain(of_sessions).find_map(|source| source.hidden_start.as_deref())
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

#[cfg(test)]
mod state_read_tests;

impl<D, Settings, Request, Blocking, Scope, Fact>
    SourceObservation<DatasetFields<D>, Settings, Request, Blocking, Scope, Fact>
{
    /// Opening timestamp of a valid operational paged snapshot (plain or scoped source read).
    pub fn opening_operational_window(&self) -> Option<&str> {
        match self {
            Self::PagedSnapshot { snapshot, header: None, scope: None }
            | Self::PagedSnapshot { snapshot, header: Some(PagedCaptureHeader::SourceRead(_)), scope: Some(_) }
                if matches!(snapshot.dataset, DatasetFields::Operational) && snapshot.is_valid() =>
            {
                Some(snapshot.observed_from.as_str())
            }
            _ => None,
        }
    }
}
