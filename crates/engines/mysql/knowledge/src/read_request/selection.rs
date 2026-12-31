//! A registration chooses the dataset and subject once. Focused requests must also
//! carry the original native statement and, for metadata tickets, a local reader.
use super::{BlockingRequest, CaptureSelection, ReadKind};
use crate::{
    blocking_capture::BlockingDetail,
    capture_dataset::MysqlCaptureDataset,
    conflict_losers::ConflictRequest,
    invalid,
    member_log::MemberLogRequest,
    reads::capture::{conflict_losers::ConflictLosersRead, member_log::MemberLog},
    source_question::{MysqlMetadataLockFocus, MysqlPrerequisite},
};
use culprit_model::Result;
use culprit_protocol::{
    CollectionRequestFields, CollectionSubject, DatasetFields, LocalResourceReadScope,
    activity::{ActivityLock, ActivityRequestFocus, AskedChain, RequestPoint, RequestSession},
    collection_selection::CollectionSelection,
    source_read::{AsksAboutRequest, SelectedRead, SourceReadExecutionScope},
};

type Selection<D, Row, Target, Focus> = CollectionSelection<D, Row, Target, Focus, SourceReadExecutionScope>;

type Request<D, N, L, Target, Focus> = CollectionRequestFields<Selection<D, RequestPoint<N, L>, Target, Focus>>;

impl ReadKind {
    /// `own_proof` gives what MySQL recorded about why a question is asked, if the question is one of its own.
    pub fn capture_selection<D, N, L, Target, Focus>(
        self,
        request: &Request<D, N, L, Target, Focus>,
        own_proof: impl FnOnce(&Focus) -> Option<&MysqlPrerequisite<ActivityRequestFocus<RequestPoint<N, L>>>>,
    ) -> Result<CaptureSelection>
    where
        D: Copy + PartialEq + From<MysqlCaptureDataset>,
        N: RequestSession,
        L: ActivityLock,
        Focus: SelectedRead<Dataset = D> + AsksAboutRequest<RequestPoint<N, L>>,
    {
        if !self.accepts_subject(&request.subject) || self.collection() != request.selection.collection() {
            return Err(invalid());
        }
        let selection = &request.selection;
        match (self, selection) {
            (Self::Activity, CollectionSelection::Activity { focus: None, .. }) => Ok(CaptureSelection::Activity),
            (Self::DeadlockHistory, CollectionSelection::DeadlockHistory { from, until, after: None }) => {
                Ok(CaptureSelection::DeadlockHistory { from: from.clone(), until: until.clone() })
            }
            (Self::Blocking, _) => BlockingDetail::Blocking.selection(selection).ok_or_else(invalid)?.capture(),
            (Self::MetadataLocks, _) => {
                BlockingDetail::MetadataLocks.selection(selection).ok_or_else(invalid)?.capture()
            }
            (Self::GroupMemberLog, CollectionSelection::SourceRead { focus, .. }) => {
                let loss = own_proof(focus).and_then(MysqlPrerequisite::member_loss).ok_or_else(invalid)?;
                let CollectionSubject::Shared { resource } = &request.subject else { return Err(invalid()) };
                let asked = MemberLogRequest::about(loss).ok_or_else(invalid)?;
                Ok(CaptureSelection::GroupMemberLog(Box::new(MemberLog { server: resource.clone(), asked })))
            }
            (Self::ConflictLosers, CollectionSelection::SourceRead { focus, .. }) => {
                let interval = own_proof(focus).and_then(MysqlPrerequisite::given_up_writes).ok_or_else(invalid)?;
                let CollectionSubject::Shared { resource } = &request.subject else { return Err(invalid()) };
                let asked = ConflictRequest::about(interval).ok_or_else(invalid)?;
                Ok(CaptureSelection::ConflictLosers(Box::new(ConflictLosersRead { server: resource.clone(), asked })))
            }
            (Self::ReplicaWriters, CollectionSelection::SourceRead { focus, .. }) => {
                own_proof(focus).and_then(MysqlPrerequisite::stopped_channel).ok_or_else(invalid)?;
                Ok(CaptureSelection::ReplicaWriters)
            }
            (Self::CurrentRequestWork, _) => {
                let focus = selection.database_request_focus(DatasetFields::CurrentRequestWork).ok_or_else(invalid)?;
                if !focus.is_valid()
                    || focus.target.engine() != crate::ID
                    || !focus.statement_identity.as_ref().is_some_and(|statement| {
                        crate::request_work::matches_identity(&focus.original.key, focus.original.scope, statement)
                    })
                {
                    return Err(invalid());
                }
                Ok(CaptureSelection::CurrentRequestWork(Box::new(focus.request_origin().into_owned())))
            }
            (kind, CollectionSelection::Snapshot { input: None, .. }) => kind.plain_snapshot(&request.subject),
            _ => Err(invalid()),
        }
    }

    fn plain_snapshot(self, subject: &CollectionSubject) -> Result<CaptureSelection> {
        match self {
            Self::RuntimeDistributions => Ok(CaptureSelection::RuntimeDistributions),
            Self::Jobs => Ok(CaptureSelection::Jobs),
            Self::Snapshot(kind) => Ok(CaptureSelection::Paged(kind)),
            Self::Instance(read) => {
                let CollectionSubject::Shared { resource } = subject else { return Err(invalid()) };
                Ok(CaptureSelection::Instance { identity: resource.clone(), read })
            }
            _ => Err(invalid()),
        }
    }
}

/// A question about metadata locks names nobody but the request itself.
static NOBODY: AskedChain = AskedChain::none();

/// Acquisition and publication open the same parent and local execution pair.
pub struct BlockingSelection<'a, Row, Focus> {
    pub focus: &'a ActivityRequestFocus<Row>,
    pub chain: &'a AskedChain,
    pub metadata: Option<(&'a Focus, &'a LocalResourceReadScope)>,
}

impl BlockingDetail {
    pub fn selection<D, N, L, Target, Focus>(
        self,
        selection: &Selection<D, RequestPoint<N, L>, Target, Focus>,
    ) -> Option<BlockingSelection<'_, RequestPoint<N, L>, Focus>>
    where
        N: RequestSession,
        L: ActivityLock,
        Focus: AsksAboutRequest<RequestPoint<N, L>>,
    {
        match (self, selection) {
            (Self::Blocking, CollectionSelection::Activity { focus: Some(focus), chain }) => {
                Some(BlockingSelection { focus, chain, metadata: None })
            }
            (Self::MetadataLocks, CollectionSelection::SourceRead { focus, execution }) => {
                let SourceReadExecutionScope::Local(local) = execution.as_ref() else { return None };
                let request = focus.asked_request().filter(|request| request.is_metadata_lock_focus())?;
                Some(BlockingSelection { focus: request, chain: &NOBODY, metadata: Some((focus, local)) })
            }
            _ => None,
        }
    }
}

impl<N: RequestSession, L: ActivityLock, Focus> BlockingSelection<'_, RequestPoint<N, L>, Focus> {
    fn capture(self) -> Result<CaptureSelection> {
        let focus = self.focus;
        if !focus.is_blocking_focus() {
            return Err(invalid());
        }
        let execution = self.metadata.map(|(_, local)| local.clone());
        let request = BlockingRequest::from_origin(&focus.source, focus.request_origin(), execution)?;
        Ok(CaptureSelection::Blocking(Box::new(request)))
    }
}
