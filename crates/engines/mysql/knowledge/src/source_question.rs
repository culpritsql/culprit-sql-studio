//! The follow-up questions that only MySQL has, what justifies each and what it finds.
use crate::{
    capture_dataset::MysqlCaptureDataset,
    conflict_losers::{CONFLICT_LOSERS_SOURCE, ConflictLosersAnswer},
    facts::MysqlFact,
    incidents::MysqlChannelFailure,
    member_history::ReplicationMemberInterval,
    member_log::{MEMBER_LOG_SOURCE, MemberLogAnswer},
    member_loss::GroupMemberLoss,
    metadata_locks::queue::{MetadataQueueCandidate, valid_projection},
    replica_writers::{REPLICA_WRITERS_SOURCE, ReplicaWritersAnswer},
};
use culprit_model::{ActivityKey, NativeIdentity, SharedResourceKind, SourceState, i18n::Message, message};
use culprit_protocol::activity::{ActivityLock, ActivityRequestFocus, RequestPoint, RequestSession};
use culprit_protocol::blocking::queue::MetadataQueueEvidence;
use culprit_protocol::own_datasets::OwnQuestions;
use culprit_protocol::source_read::{
    QuestionDefinition, ReadAuthority, ReadPolicy, ReadSource, SameAs, SnapshotQuestion, SnapshotReceipts, SnapshotRows,
};
use culprit_protocol::{
    CollectionStop, DatasetFields, DiagnosticCaptureRef, DiagnosticEvidenceRef, MAX_BLOCKING_PARTICIPANTS,
    NativeReadContext, NativeRecordIdentity, TelemetryStream,
};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use ts_rs::TS;

mod answers;
mod followups;
mod reasons;
mod scopes;

pub const MYSQL_METADATA_LOCK_CONTEXT_SOURCE: &str = "mysql-metadata-lock-context";

#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq, culprit_model::EngineOwners)]
#[serde(rename_all = "kebab-case")]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId, fixed = crate::ID)]
pub enum MysqlQuestion {
    MetadataLockContext,
    /// What the server logged about a member that its group lacks.
    GroupMemberLog,
    /// Which logins have changed rows on a replica whose rows aren't its source's.
    ReplicaWriters,
    /// Whose changes a group or a cluster gave up.
    ConflictLosers,
}

impl<Row, Read, Focus> OwnQuestions for MysqlFact<Row, Read, Focus> {
    const QUESTIONS: &'static [MysqlQuestion] = &[
        MysqlQuestion::MetadataLockContext,
        MysqlQuestion::GroupMemberLog,
        MysqlQuestion::ReplicaWriters,
        MysqlQuestion::ConflictLosers,
    ];

    fn definition(question: MysqlQuestion) -> QuestionDefinition<DatasetFields<MysqlCaptureDataset>> {
        match question {
            MysqlQuestion::MetadataLockContext => QuestionDefinition::Activity(ReadPolicy {
                order: 9,
                authority: ReadAuthority::Local,
                needs_same: SameAs::Run,
                source: ReadSource::Selected(MYSQL_METADATA_LOCK_CONTEXT_SOURCE),
                needs_live_episode: true,
                prompt: None,
                missing_right: None,
                without_answer: |why| message!("view.metadata_lock.without_answer", why = why),
            }),
            MysqlQuestion::GroupMemberLog => QuestionDefinition::Snapshot(SnapshotQuestion {
                dataset: DatasetFields::Native(MysqlCaptureDataset::GroupMemberLog),
                rows: SnapshotRows::Restricted,
                policy: ReadPolicy {
                    order: 11,
                    authority: ReadAuthority::LocalOrShared(&[SharedResourceKind::Instance]),
                    needs_same: SameAs::Run,
                    source: ReadSource::Selected(MEMBER_LOG_SOURCE),
                    // The entries stay in the log when the member is back.
                    needs_live_episode: false,
                    prompt: Some(|| message!("incident.mysql.group.log.question")),
                    missing_right: Some(|| message!("incident.mysql.group.log.missing_right")),
                    without_answer: |why| message!("incident.mysql.group.log.without_answer", why = why),
                },
            }),
            MysqlQuestion::ReplicaWriters => QuestionDefinition::Snapshot(SnapshotQuestion {
                dataset: DatasetFields::Native(MysqlCaptureDataset::ReplicaWriters),
                rows: SnapshotRows::Restricted,
                policy: ReadPolicy {
                    order: 14,
                    authority: ReadAuthority::Local,
                    needs_same: SameAs::Run,
                    source: ReadSource::Selected(REPLICA_WRITERS_SOURCE),
                    // The server counts on when the channel runs again.
                    needs_live_episode: false,
                    prompt: Some(|| message!("incident.mysql.replica_writers.question")),
                    missing_right: Some(|| message!("incident.mysql.replica_writers.missing_right")),
                    without_answer: |why| message!("incident.mysql.replica_writers.without_answer", why = why),
                },
            }),
            MysqlQuestion::ConflictLosers => QuestionDefinition::Snapshot(SnapshotQuestion {
                dataset: DatasetFields::Native(MysqlCaptureDataset::ConflictLosers),
                rows: SnapshotRows::Restricted,
                policy: ReadPolicy {
                    order: 15,
                    authority: ReadAuthority::LocalOrShared(&[SharedResourceKind::Instance]),
                    needs_same: SameAs::Run,
                    source: ReadSource::Selected(CONFLICT_LOSERS_SOURCE),
                    // The changes are over when somebody counts them, and the server keeps whose they were.
                    needs_live_episode: false,
                    prompt: Some(|| message!("incident.mysql.conflict_losers.question")),
                    missing_right: Some(|| message!("incident.mysql.conflict_losers.missing_right")),
                    without_answer: |why| message!("incident.mysql.conflict_losers.without_answer", why = why),
                },
            }),
        }
    }

    fn admit_before(_: MysqlQuestion) -> Option<MysqlQuestion> {
        None
    }

    fn history_reuse(_: MysqlQuestion) -> Option<(Message, [Message; 2])> {
        None
    }
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq, culprit_model::EngineOwners)]
#[serde(tag = "kind", rename_all = "kebab-case", deny_unknown_fields)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId, fixed = crate::ID)]
pub enum MysqlPrerequisite<Focus> {
    ObservedMetadataLockWait {
        request: Box<Focus>,
    },
    /// Two lists in a row lack the member.
    MemberGone {
        loss: Box<GroupMemberLoss>,
    },
    /// A change of the source didn't fit the rows of the replica.
    ReplicaDiffers {
        failure: Box<MysqlChannelFailure>,
    },
    /// A member had to give up changes between two reads.
    WritesGivenUp {
        interval: Box<ReplicationMemberInterval>,
    },
}

impl<Focus> MysqlPrerequisite<Focus> {
    pub fn question(&self) -> MysqlQuestion {
        match self {
            Self::ObservedMetadataLockWait { .. } => MysqlQuestion::MetadataLockContext,
            Self::MemberGone { .. } => MysqlQuestion::GroupMemberLog,
            Self::ReplicaDiffers { .. } => MysqlQuestion::ReplicaWriters,
            Self::WritesGivenUp { .. } => MysqlQuestion::ConflictLosers,
        }
    }

    /// The request that waits for the metadata lock.
    pub fn waiting_request(&self) -> Option<&Focus> {
        if let Self::ObservedMetadataLockWait { request } = self { Some(request) } else { None }
    }

    pub fn member_loss(&self) -> Option<&GroupMemberLoss> {
        if let Self::MemberGone { loss } = self { Some(loss) } else { None }
    }

    pub fn stopped_channel(&self) -> Option<&MysqlChannelFailure> {
        if let Self::ReplicaDiffers { failure } = self { Some(failure) } else { None }
    }

    pub fn given_up_writes(&self) -> Option<&ReplicationMemberInterval> {
        if let Self::WritesGivenUp { interval } = self { Some(interval) } else { None }
    }
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId, fixed = crate::ID)]
pub struct MetadataLockContextAnswer {
    pub basis: DiagnosticEvidenceRef,
    pub basis_context: NativeReadContext,
    pub result: DiagnosticCaptureRef,
    pub result_context: NativeReadContext,
    pub source_state: SourceState,
    /// Whole authenticated selected Activity cohort, including zero rows for an ended original.
    pub observations: Vec<DiagnosticEvidenceRef>,
    pub evidence: MetadataQueueEvidence<MetadataQueueCandidate>,
}

impl culprit_protocol::source_read::SeenWork for MetadataLockContextAnswer {
    /// It is about the locks of one session.
    fn saw_work_at(&self) -> Option<&str> {
        None
    }
}

impl MetadataLockContextAnswer {
    pub fn is_valid(&self) -> bool {
        let NativeRecordIdentity::Activity(subject) = &self.basis.native_key else { return false };
        let mut record_ids = BTreeSet::new();
        let mut cohort = BTreeSet::new();
        let authority = ReadAuthority::Local;
        self.result.follows_local_read(crate::ID, authority, &self.basis, &self.basis_context, &self.result_context)
            && self.basis.stream == TelemetryStream::ActivityObservations
            && self.observations.len() <= MAX_BLOCKING_PARTICIPANTS as usize
            && self.observations.iter().enumerate().all(|(ordinal, reference)| {
                reference.is_valid()
                    && reference.stream == TelemetryStream::ActivityObservations
                    && reference.belongs_to(&self.result)
                    && reference.row_ordinal as usize == ordinal
                    && record_ids.insert(&reference.record_id)
                    && matches!(&reference.native_key, NativeRecordIdentity::Activity(actor) if cohort.insert(actor))
            })
            && valid_projection(&self.evidence, &self.result.source_scope_id, subject, &cohort)
    }

    pub fn from_receipts(
        read: SnapshotReceipts,
        declared_rows: u32,
        observations: Vec<DiagnosticEvidenceRef>,
        evidence: MetadataQueueEvidence<MetadataQueueCandidate>,
    ) -> culprit_model::Result<Self> {
        if declared_rows > MAX_BLOCKING_PARTICIPANTS {
            return Err(culprit_model::locate_error!(CollectionStop::InvalidPage.error()));
        }
        let answer = Self {
            basis: read.basis,
            basis_context: read.basis_context,
            result: read.result,
            result_context: read.result_context,
            source_state: read.source_state,
            observations,
            evidence,
        };
        if !answer.is_valid() {
            return Err(culprit_model::locate_error!(CollectionStop::InvalidPage.error()));
        }
        Ok(answer)
    }
}

impl MetadataLockContextAnswer {
    pub fn references(&self) -> impl Iterator<Item = &DiagnosticEvidenceRef> {
        std::iter::once(&self.basis).chain(&self.observations)
    }

    pub fn matches_sparse_ordinal(&self, reference: &DiagnosticEvidenceRef) -> bool {
        self.observations.get(reference.row_ordinal as usize) == Some(reference)
    }
}

culprit_protocol::own_answers! {
    #[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq, culprit_model::EngineOwners)]
    #[serde(tag = "kind", content = "answer", rename_all = "kebab-case", deny_unknown_fields)]
    #[engine_owners(api = culprit_model, id = culprit_model::EngineId, fixed = crate::ID)]
    pub enum MysqlAnswer to MysqlQuestion {
        MetadataLockContext(MetadataLockContextAnswer) => MetadataLockContext,
        GroupMemberLog(MemberLogAnswer) => GroupMemberLog,
        ReplicaWriters(ReplicaWritersAnswer) => ReplicaWriters,
        ConflictLosers(ConflictLosersAnswer) => ConflictLosers,
    }
    {
        /// They are about a request that waits for a lock, a member of the group, the rows of a replica and changes that
        /// are over.
        fn came_too_late(&self) -> bool {
            false
        }

        fn next_step(&self) -> Option<Message> {
            None
        }

        fn history(&self) -> Vec<Message> {
            match self {
                Self::MetadataLockContext(_) => vec![crate::incident_history::metadata_lock_context()],
                Self::GroupMemberLog(answer) => vec![answer.words()],
                Self::ReplicaWriters(answer) => answer.words(),
                Self::ConflictLosers(answer) => answer.words(),
            }
        }

        /// The others have what the server said.
        fn without_capture(&self) -> Option<Message> {
            match self {
                Self::MetadataLockContext(_) => Some(crate::incident_history::missing_metadata_lock_context()),
                Self::GroupMemberLog(_) | Self::ReplicaWriters(_) | Self::ConflictLosers(_) => None,
            }
        }
    }
}

pub trait MysqlMetadataLockFocus {
    fn is_metadata_lock_focus(&self) -> bool;
}

impl<N: RequestSession, L: ActivityLock> MysqlMetadataLockFocus for ActivityRequestFocus<RequestPoint<N, L>> {
    fn is_metadata_lock_focus(&self) -> bool {
        self.is_blocking_focus()
            && self.statement_identity.as_ref().is_some_and(|statement| {
                is_selected_metadata_wait(
                    &self.target.engine(),
                    &self.source,
                    &self.original.key,
                    statement,
                    self.original.wait.as_ref().and_then(|wait| wait.native_type.as_deref()),
                )
            })
    }
}

/// Validate the native wait status and exact statement event before nominating the follow-up.
fn is_selected_metadata_wait(
    owner: &culprit_model::EngineId,
    source: &str,
    key: &ActivityKey,
    statement: &NativeIdentity,
    wait: Option<&str>,
) -> bool {
    crate::read_request::accepts_blocking_statement(owner, source, key, statement)
        && wait.is_some_and(|native| native.eq_ignore_ascii_case("Waiting for table metadata lock"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use culprit_model::{EngineId, NativeActivityIdentity};

    #[test]
    fn metadata_lock_question_requires_a_session_the_blocking_reader_can_select() {
        let request = NativeActivityIdentity { id: "9".into(), generation: "0".into() };
        for (session_id, supported) in [(u64::from(u32::MAX), true), (u64::from(u32::MAX) + 1, false)] {
            let session = NativeActivityIdentity { id: session_id.to_string(), generation: "5".into() };
            let statement = crate::activity::activity_statement_identity(&session, &request).unwrap();
            let key = ActivityKey { session, request: Some(request.clone()), transaction: None };
            assert_eq!(
                is_selected_metadata_wait(
                    &crate::ID,
                    crate::activity::SOURCE,
                    &key,
                    &statement,
                    Some("Waiting for table metadata lock")
                ),
                supported,
                "session {session_id}"
            );
        }
    }

    #[test]
    fn metadata_lock_question_requires_the_observed_native_wait_and_exact_statement() {
        let session = NativeActivityIdentity { id: "2".into(), generation: "5".into() };
        let request = NativeActivityIdentity { id: "9".into(), generation: "10".into() };
        let statement = crate::activity::activity_statement_identity(&session, &request).unwrap();
        let mut key = ActivityKey { session, request: Some(request), transaction: None };
        let wait = Some("Waiting for table metadata lock");
        let source = crate::activity::SOURCE;
        assert!(is_selected_metadata_wait(&crate::ID, source, &key, &statement, wait));
        assert!(!is_selected_metadata_wait(&crate::ID, source, &key, &statement, None));
        let other_owner = EngineId::from_static("other");
        assert!(!is_selected_metadata_wait(&other_owner, source, &key, &statement, wait));
        key.request.as_mut().unwrap().id = "11".into();
        assert!(!is_selected_metadata_wait(&crate::ID, source, &key, &statement, wait));
    }
}
