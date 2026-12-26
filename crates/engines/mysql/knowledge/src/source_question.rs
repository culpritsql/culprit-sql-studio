//! The native follow-up question and the typed witness it publishes.
use crate::{
    capture_dataset::MysqlCaptureDataset,
    facts::MysqlFact,
    metadata_locks::queue::{MetadataQueueCandidate, valid_projection},
};
use culprit_model::{ActivityKey, NativeIdentity, SourceState, i18n::Message};
use culprit_protocol::activity::{ActivityLock, ActivityRequestFocus, RequestPoint, RequestSession};
use culprit_protocol::blocking::queue::MetadataQueueEvidence;
use culprit_protocol::own_datasets::OwnQuestions;
use culprit_protocol::source_read::{QuestionDefinition, ReadAuthority, ReadPolicy, ReadSource, SnapshotReceipts};
use culprit_protocol::{
    CollectionStop, DatasetFields, DiagnosticCaptureRef, DiagnosticEvidenceRef, MAX_BLOCKING_PARTICIPANTS,
    NativeReadContext, NativeRecordIdentity, TelemetryStream,
};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use ts_rs::TS;

pub const MYSQL_METADATA_LOCK_CONTEXT_SOURCE: &str = "mysql-metadata-lock-context";

#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq, culprit_model::EngineOwners)]
#[serde(rename_all = "kebab-case")]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId, fixed = crate::ID)]
pub enum MysqlQuestion {
    MetadataLockContext,
}

impl<Row, Read, Focus> OwnQuestions for MysqlFact<Row, Read, Focus> {
    const QUESTIONS: &'static [MysqlQuestion] = &[MysqlQuestion::MetadataLockContext];

    fn definition(question: MysqlQuestion) -> QuestionDefinition<DatasetFields<MysqlCaptureDataset>> {
        match question {
            MysqlQuestion::MetadataLockContext => QuestionDefinition::Activity(ReadPolicy {
                order: 9,
                authority: ReadAuthority::Local,
                source: ReadSource::Selected(MYSQL_METADATA_LOCK_CONTEXT_SOURCE),
                needs_live_episode: true,
                prompt: None,
                missing_right: None,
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
    ObservedMetadataLockWait { request: Box<Focus> },
}

impl<Focus> MysqlPrerequisite<Focus> {
    pub fn request(&self) -> &Focus {
        match self {
            Self::ObservedMetadataLockWait { request } => request,
        }
    }
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId, fixed = crate::ID)]
pub struct MetadataLockContextAnswer<Evidence> {
    pub basis: DiagnosticEvidenceRef,
    pub basis_context: NativeReadContext,
    pub result: DiagnosticCaptureRef,
    pub result_context: NativeReadContext,
    pub source_state: SourceState,
    /// Whole authenticated selected Activity cohort, including zero rows for an ended original.
    pub observations: Vec<DiagnosticEvidenceRef>,
    pub evidence: Evidence,
}

impl<Evidence> culprit_protocol::source_read::SeenWork for MetadataLockContextAnswer<Evidence> {
    /// It is about the locks of one session.
    fn saw_work_at(&self) -> Option<&str> {
        None
    }
}

impl<Resource> MetadataLockContextAnswer<MetadataQueueEvidence<Resource, MetadataQueueCandidate>> {
    pub fn is_valid(&self) -> bool {
        let NativeRecordIdentity::Activity(subject) = &self.basis.native_key else { return false };
        let mut record_ids = BTreeSet::new();
        let mut cohort = BTreeSet::new();
        self.result.follows_local_read(crate::ID, &self.basis, &self.basis_context, &self.result_context)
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
        evidence: MetadataQueueEvidence<Resource, MetadataQueueCandidate>,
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

impl<Evidence> MetadataLockContextAnswer<Evidence> {
    pub fn references(&self) -> impl Iterator<Item = &DiagnosticEvidenceRef> {
        std::iter::once(&self.basis).chain(&self.observations)
    }

    pub fn matches_sparse_ordinal(&self, reference: &DiagnosticEvidenceRef) -> bool {
        self.observations.get(reference.row_ordinal as usize) == Some(reference)
    }
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq, culprit_model::EngineOwners)]
#[serde(tag = "kind", content = "answer", rename_all = "kebab-case", deny_unknown_fields)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId, fixed = crate::ID)]
pub enum MysqlAnswer<Evidence> {
    MetadataLockContext(Box<MetadataLockContextAnswer<Evidence>>),
}

impl<Evidence> MysqlAnswer<Evidence> {
    pub fn question(&self) -> MysqlQuestion {
        match self {
            Self::MetadataLockContext(_) => MysqlQuestion::MetadataLockContext,
        }
    }

    pub fn metadata_lock(&self) -> &MetadataLockContextAnswer<Evidence> {
        match self {
            Self::MetadataLockContext(answer) => answer,
        }
    }

    pub fn history_reason(&self) -> Message {
        match self {
            Self::MetadataLockContext(_) => crate::incident_history::metadata_lock_context(),
        }
    }
}

/// Only the owner of the source-read union can open a checked metadata-lock prerequisite.
pub trait MetadataLockSelection<Row> {
    fn metadata_lock_request(&self) -> Option<&ActivityRequestFocus<Row>>;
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
