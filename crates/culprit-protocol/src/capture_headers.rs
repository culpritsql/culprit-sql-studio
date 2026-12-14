//! Header shape is shared by all readers. Profile, settings and focused-result evidence belong to their owners.
use crate::{FileFeedRange, NativeReadContext, SourceCompletionFields};
use serde::{Deserialize, Serialize};
use ts_rs::TS;

/// The dataset keeps its logical namespace. Execution is the original source-owned native read owner,
/// separate from query/compile population identities and from the private incident retained in lineage.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId)]
pub struct SourceReadHeader {
    pub focus_key: String,
    pub execution: Box<NativeReadContext>,
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId)]
pub struct FocusedSnapshotHeader<Profile, Request> {
    #[serde(deserialize_with = "Option::deserialize", bound(deserialize = "Profile: Deserialize<'de>"))]
    pub profile: Option<Profile>,
    pub result: Box<Request>,
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(tag = "kind", content = "data", rename_all = "kebab-case")]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId)]
pub enum SnapshotCaptureHeader<Settings, Profile, Request> {
    FileFeed(Box<FileFeedRange>),
    /// Completed ordinary snapshot with its original read owner, independent of the data namespace.
    Acquisition {
        execution: Box<NativeReadContext>,
        // A missing context cannot establish an acquisition. Explicit null is meaningful.
        #[serde(deserialize_with = "Option::deserialize", bound(deserialize = "Settings: Deserialize<'de>"))]
        settings_context: Option<Settings>,
    },
    /// Existing held local readers retain their actual native role; identity/bounds stay in the source/snapshot.
    LocalResource {
        database_writable: bool,
    },
    SourceRead(SourceReadHeader),
    FocusedRequest(FocusedSnapshotHeader<Profile, Request>),
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(tag = "kind", content = "data", rename_all = "kebab-case")]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId)]
pub enum PagedCaptureHeader<Settings> {
    /// Provisional ordinary snapshot. This actual read owner supplies no global data incarnation.
    Acquisition {
        execution: Box<NativeReadContext>,
        // A missing context cannot establish an acquisition. Explicit null is meaningful.
        #[serde(deserialize_with = "Option::deserialize", bound(deserialize = "Settings: Deserialize<'de>"))]
        settings_context: Option<Settings>,
    },
    SourceRead(SourceReadHeader),
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(tag = "kind", content = "data", rename_all = "kebab-case")]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId)]
pub enum ActivityCaptureHeader<Blocking> {
    FocusedBlocking { result: Box<Blocking> },
    SourceRead(SourceReadHeader),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SnapshotCompletionHeader<Settings> {
    /// Ordinary bounded data retains its actual read owner separately from the data namespace.
    Acquisition {
        execution: Box<NativeReadContext>,
        settings_context: Option<Settings>,
    },
    /// A local catalog closes through the same snapshot worker with its final native acquisition owner.
    LocalResource {
        execution: Box<NativeReadContext>,
    },
    SourceRead {
        execution: Box<NativeReadContext>,
    },
}

impl<Q, S, Settings> SourceCompletionFields<Q, S, SnapshotCompletionHeader<Settings>> {
    /// On successful completion the native header takes precedence over the original execution.
    /// A changed reader cannot attest either context.
    pub fn verified_execution<'a>(&'a self, original: &'a NativeReadContext) -> Option<&'a NativeReadContext> {
        match self {
            Self::Changed => None,
            Self::Snapshot { header: Some(header), .. } => Some(match header {
                SnapshotCompletionHeader::SourceRead { execution }
                | SnapshotCompletionHeader::LocalResource { execution }
                | SnapshotCompletionHeader::Acquisition { execution, .. } => execution.as_ref(),
            }),
            Self::Verified | Self::QueryHistory(_) | Self::Snapshot { header: None, .. } => Some(original),
        }
    }

    pub fn snapshot_acquisition(
        snapshot: S,
        execution: impl Into<Box<NativeReadContext>>,
        settings_context: Option<Settings>,
    ) -> Self {
        Self::Snapshot {
            snapshot,
            header: Some(SnapshotCompletionHeader::Acquisition { execution: execution.into(), settings_context }),
        }
    }

    pub fn local_resource(snapshot: S, execution: impl Into<Box<NativeReadContext>>) -> Self {
        Self::Snapshot {
            snapshot,
            header: Some(SnapshotCompletionHeader::LocalResource { execution: execution.into() }),
        }
    }

    pub fn source_read(snapshot: S, execution: impl Into<Box<NativeReadContext>>) -> Self {
        Self::Snapshot { snapshot, header: Some(SnapshotCompletionHeader::SourceRead { execution: execution.into() }) }
    }
}
