//! Finite source questions keep logical data identity separate from the qualified execution/cost owner.
use super::{
    ActivityCaptureHeader, ActivityRequestFocus, CollectionDescription, CollectionStop, CollectionTarget,
    CompilationAdmissionReport, DatabaseIdentity, DatabaseIdentityExt, Deserialize, DiagnosticEvidenceRef, Error,
    ExportedRecord, MssqlPrerequisite, MysqlPrerequisite, NativeReadContext, NativeRecordIdentity, Observation,
    PostgresPrerequisite, Result, Serialize, SharedResourceKind, SnapshotCaptureHeader, SourceObservation,
    SourcePartition, SourceReadQuestion, TS, TelemetryRecord, TelemetryStream, canonical_time, digest,
};
use crate::telemetry::MssqlDataset;
use crate::telemetry::PostgresDataset;

mod question;
#[macro_use]
mod answer;
pub use answer::SourceReadAnswer;
use answer::SourceReadOriginals;
mod stage;
pub(in crate::telemetry) use stage::ObservationOrdinal;
pub use stage::{SourceReadStage, SourceReadStageState};
mod stages;
pub use stages::{MAX_SOURCE_READ_STAGES, MAX_TRANSACTION_METADATA_OBSERVATIONS, SourceReadStages};
mod followup;
mod lifecycle;
mod scope;
pub use scope::{LocalResourceReadScope, SourceReadExecutionScope};
mod mssql;
mod mysql;
use mysql::MysqlPrerequisiteReceipts;
mod postgres;
mod preference;
pub use preference::SourceReadContextReuse;
mod readable_secondary_recovery;
pub use mssql::{
    CurrentExecutionPrerequisite, CurrentExecutionProfileAnswer, MssqlAnswer, MssqlPrerequisite, MssqlQuestion,
    OutputGrantRetentionAnswer, OutputGrantRetentionReport, OutputGrantRetentionStatus, QueryCompilationAnswer,
    QueryCompilationGap, QueryCompilationSelection, RelationalInputAnswer, RelationalInputGap,
    RelationalInputSelection, SharedResourceReadScope, TemporaryResourceAnswer, TemporaryResourceContribution,
    TemporaryResourceMechanism, WorkerStarvationAnswer,
};
pub use mysql::{
    MYSQL_METADATA_LOCK_CONTEXT_SOURCE, MetadataLockContextAnswer, MysqlAnswer, MysqlPrerequisite, MysqlQuestion,
    reopen_mysql_metadata_lock_answer,
};
pub use postgres::{
    PostgresAnswer, PostgresPrerequisite, PostgresQuestion, TransactionMetadataAnswer, TransactionMetadataContinuation,
};
pub use readable_secondary_recovery::ReadableSecondaryRecoveryAnswer;

/// Native updateability qualifies this exact execution expectation. It names neither a replica role nor a
/// query/execution population, and cannot supply a member or process identity that the source did not report.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
#[ts(export)]
#[derive(crate::EngineOwners)]
pub struct NativeSourceReadScope {
    pub target: crate::DatabaseIdentity,
    pub partition: SourcePartition,
    pub database_writable: bool,
}
impl NativeSourceReadScope {
    pub fn from_context(context: &NativeReadContext) -> Result<Self> {
        let CollectionTarget::Database(target) = &context.target else { return Err(crate::locate_error!(invalid())) };
        let value = Self {
            target: target.clone(),
            partition: context.partition.clone(),
            database_writable: context.database_writable.ok_or_else(|| crate::locate_error!(invalid()))?,
        };
        if !context.is_valid() || !value.is_valid() {
            return Err(crate::locate_error!(invalid()));
        }
        Ok(value)
    }
    pub fn is_valid(&self) -> bool {
        let target = CollectionTarget::Database(self.target.clone());
        target.is_valid()
            && self.target.incarnation.as_ref().is_some_and(|identity| !identity.is_empty())
            && self.partition.is_valid_for(&target)
            && matches!(&self.partition, SourcePartition::InstanceLocal { member: Some(_), epoch: Some(_) })
            && self.partition.is_qualified()
    }
    pub fn key(&self) -> Result<String> {
        if !self.is_valid() {
            return Err(crate::locate_error!(invalid()));
        }
        hash(&("native-source-read-scope-v1", self.target.telemetry_id()?, &self.partition, self.database_writable))
    }
    pub fn matches_context(&self, context: &NativeReadContext) -> bool {
        self.is_valid() && Self::from_context(context).is_ok_and(|actual| actual.key().ok() == self.key().ok())
    }
    pub fn matches_target(&self, target: &CollectionTarget) -> bool {
        self.is_valid() && target.database().is_some() && target.telemetry_id().ok() == self.target.telemetry_id().ok()
    }
}

pub use question::SourceReadQuestion;
/// Only compilation history requires a prior gateway answer. A native log-governance wait is itself the
/// original incident evidence; it cannot borrow or manufacture a compilation prerequisite.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(tag = "kind", content = "proof", rename_all = "kebab-case", deny_unknown_fields)]
#[ts(export)]
#[derive(crate::EngineOwners)]
#[engine_owners(owner = Self::admission_owner)]
pub enum SourceReadPrerequisite {
    ObservedReadableSecondaryReader { request: Box<ActivityRequestFocus> },
    Mssql(MssqlPrerequisite),
    Postgres(PostgresPrerequisite),
    Mysql(MysqlPrerequisite),
}
impl SourceReadPrerequisite {
    fn admission_owner(&self) -> Option<crate::EngineId> {
        match self {
            Self::Mssql(_) => Some(crate::engines::admission_ids::MSSQL),
            Self::Mysql(_) => Some(crate::engines::admission_ids::MYSQL),
            Self::Postgres(_) => Some(crate::engines::admission_ids::POSTGRES),
            Self::ObservedReadableSecondaryReader { .. } => None,
        }
    }

    pub fn references(&self) -> impl Iterator<Item = &DiagnosticEvidenceRef> {
        let references = match self {
            Self::ObservedReadableSecondaryReader { request } => vec![&request.parent],
            Self::Mssql(proof) => proof.references(),
            Self::Postgres(proof) => proof.references(),
            Self::Mysql(_) => Vec::new(),
        };
        references.into_iter()
    }

    /// The same canonical parent owner authenticates either implemented detail prerequisite.
    pub fn observation(&self) -> Option<&DiagnosticEvidenceRef> {
        match self {
            Self::Mssql(proof) => proof.observation(),
            Self::Postgres(proof) => proof.continuation().map(|continuation| &continuation.previous),
            Self::ObservedReadableSecondaryReader { .. } | Self::Mysql(_) => None,
        }
    }

    /// A prior selected metadata point has its own completed canonical source proof, not an Activity focus.
    /// Other existing native prerequisites must still authenticate their actual focused participant.
    pub fn activity_participant<'a>(
        &self,
        source: &'a CollectionDescription,
    ) -> Result<Option<&'a ActivityRequestFocus>> {
        match self {
            Self::Postgres(proof) => proof.activity_participant(source),
            _ => source.observation.focus().map(Some).ok_or_else(|| crate::locate_error!(invalid())),
        }
    }

    pub fn compilation_admission(&self) -> Option<&CompilationAdmissionReport> {
        match self {
            Self::Mssql(proof) => proof.compilation_admission(),
            _ => None,
        }
    }
    fn is_valid_for(&self, question: SourceReadQuestion) -> bool {
        match (self, question) {
            (Self::ObservedReadableSecondaryReader { request }, SourceReadQuestion::ReadableSecondaryRecovery) => {
                request.is_readable_secondary_recovery_focus()
            }
            (Self::Mssql(proof), SourceReadQuestion::Mssql(question)) => proof.is_valid_for(question),
            (Self::Postgres(proof), SourceReadQuestion::Postgres(question)) => proof.is_valid_for(question),
            (Self::Mysql(proof), SourceReadQuestion::Mysql(question)) => proof.is_valid_for(question),
            _ => false,
        }
    }
}

/// An exact genuine incident receipt justifies one finite context question. No Activity/request/SQL
/// envelope is invented for source-global evidence. The caller authenticates the original independently.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
#[ts(export)]
#[derive(crate::EngineOwners)]
#[engine_owners(owner = Self::admission_owner)]
pub struct SourceReadFocus {
    pub basis: Box<DiagnosticEvidenceRef>,
    /// Logical dataset namespace. An admitted native execution partition never replaces it.
    pub target: CollectionTarget,
    pub question: SourceReadQuestion,
    pub prerequisite: SourceReadPrerequisite,
}
fn basis_is_activity(basis: &DiagnosticEvidenceRef) -> bool {
    basis.stream == TelemetryStream::ActivityObservations
        && matches!(basis.native_key, NativeRecordIdentity::Activity(_))
}
fn basis_is_operational(basis: &DiagnosticEvidenceRef) -> bool {
    basis.stream == TelemetryStream::OperationalSamples
        && matches!(basis.native_key, NativeRecordIdentity::Operational { .. })
}
impl SourceReadFocus {
    fn admission_owner(&self) -> Option<crate::EngineId> {
        Some(self.target.engine())
    }

    pub fn references(&self) -> impl Iterator<Item = &DiagnosticEvidenceRef> {
        std::iter::once(self.basis.as_ref()).chain(self.prerequisite.references())
    }

    pub fn is_valid(&self) -> bool {
        self.basis.is_valid()
            && self.target.is_valid()
            && self.prerequisite.is_valid_for(self.question)
            && (self.target.database().is_some()
                || self.question.authority() == question::ReadAuthority::LocalOrShared
                    && matches!(&self.target, CollectionTarget::Shared(resource)
                        if matches!(resource.kind, SharedResourceKind::Instance | SharedResourceKind::Node)))
            && match &self.prerequisite {
                SourceReadPrerequisite::Mssql(proof) => proof.accepts_basis(&self.basis, &self.target),
                SourceReadPrerequisite::Postgres(proof) => proof.accepts_basis(&self.basis, &self.target),
                SourceReadPrerequisite::ObservedReadableSecondaryReader { request } => {
                    self.matches_request_basis(request)
                }
                SourceReadPrerequisite::Mysql(proof) => self.matches_request_basis(proof.request()),
            }
    }
    fn matches_request_basis(&self, request: &ActivityRequestFocus) -> bool {
        basis_is_activity(&self.basis) && request.parent == *self.basis && request.target == self.target
    }
    pub fn key(&self) -> Result<String> {
        if !self.is_valid() {
            return Err(crate::locate_error!(invalid()));
        }
        hash(&("source-read-focus-v1", &self.basis, self.target.telemetry_id()?, self.question, &self.prerequisite))
    }
    /// Consistency over separately caller-authenticated original bodies. The existing native request key
    /// compares full source/request/statement ownership, without using display SQL, IDs alone or poll clocks.
    pub fn matches_prerequisite_input<'a>(
        &self,
        original_source: &CollectionDescription,
        original_row: &ExportedRecord,
        source: &CollectionDescription,
        rows: impl IntoIterator<Item = (&'a DiagnosticEvidenceRef, &'a crate::Observation)>,
    ) -> bool {
        match &self.prerequisite {
            SourceReadPrerequisite::Mssql(proof) => {
                proof.matches_input(self, original_source, original_row, source, rows)
            }
            SourceReadPrerequisite::Postgres(proof) => proof.continuation().is_some_and(|continuation| {
                continuation.matches_input(self, original_source, original_row, source, rows)
            }),
            SourceReadPrerequisite::Mysql(_) | SourceReadPrerequisite::ObservedReadableSecondaryReader { .. } => false,
        }
    }
    /// Only closed, bounded answer families materialize their original rows for offline diagnosis.
    pub fn retains_result_rows(&self) -> bool {
        match &self.prerequisite {
            SourceReadPrerequisite::Mssql(proof) => proof.retains_result_rows(),
            SourceReadPrerequisite::ObservedReadableSecondaryReader { .. }
            | SourceReadPrerequisite::Postgres(_)
            | SourceReadPrerequisite::Mysql(_) => true,
        }
    }
    /// The existing canonical reader verifies every original row and byte before retaining this selection.
    /// Query-number candidates include changed incarnations, which the answer must explicitly refuse.
    pub fn retains_result_record(&self, record: &TelemetryRecord) -> bool {
        match &self.prerequisite {
            SourceReadPrerequisite::Mssql(proof) => proof.retains_result_record(record),
            _ => self.retains_result_rows(),
        }
    }
    pub fn selects_result_rows(&self) -> bool {
        matches!(&self.prerequisite, SourceReadPrerequisite::Mssql(proof) if proof.selects_result_rows())
    }
    pub fn original_context(&self, source: &CollectionDescription) -> Result<NativeReadContext> {
        match &self.prerequisite {
            SourceReadPrerequisite::Mssql(proof) => proof.original_context(source),
            _ => source.activity_read_context(),
        }
    }
    fn original_condition_matches(&self, source: &CollectionDescription, row: &TelemetryRecord) -> bool {
        match &self.prerequisite {
            SourceReadPrerequisite::Mssql(proof) => proof.original_matches(self, source, row),
            SourceReadPrerequisite::Postgres(proof) => proof.original_matches(self, source, row),
            SourceReadPrerequisite::Mysql(proof) => {
                matches!(row, TelemetryRecord::Activity(original) if proof.request().matches_parent(source,original,&self.basis))
            }
            SourceReadPrerequisite::ObservedReadableSecondaryReader { request } => {
                matches!(row, TelemetryRecord::Activity(original) if original.as_ref() == &request.original && request.matches_parent(source,original,&self.basis))
            }
        }
    }
    /// Bind the exact original row without classifying its native wait.
    pub fn matches_original_structure(&self, source: &CollectionDescription, row: &ExportedRecord) -> bool {
        self.is_valid()
            && source.target.telemetry_id().ok() == self.target.telemetry_id().ok()
            && self.original_condition_matches(source, &row.record)
            && self.basis.validate_canonical_record(source, &row.record).is_ok()
            && self.basis.capture == row.capture
            && row.batch_id == self.basis.batch_id
            && row.payload_sha256().is_ok_and(|digest| digest == self.basis.payload_sha256)
    }

    fn matches_original_with(
        &self,
        source: &CollectionDescription,
        row: &ExportedRecord,
        output_wait: impl FnOnce(&ActivityRequestFocus) -> bool,
    ) -> bool {
        self.matches_original_structure(source, row)
            && match &self.prerequisite {
                SourceReadPrerequisite::Mssql(proof) => proof.original_policy_matches(output_wait),
                _ => true,
            }
    }

    /// Authenticate the exact retained prerequisite before interpreting its wait.
    pub fn matches_original(&self, source: &CollectionDescription, row: &ExportedRecord) -> bool {
        self.matches_original_with(source, row, ActivityRequestFocus::is_output_memory_focus)
    }

    pub fn matches_original_in(
        &self,
        source: &CollectionDescription,
        row: &ExportedRecord,
        owner: crate::ResolvedEngine,
    ) -> bool {
        owner.id() == source.target.engine()
            && self.matches_original_with(source, row, |request| request.is_output_memory_focus_in(owner))
    }

    /// Check the exact row and its execution scope before interpreting the original wait.
    pub fn matches_basis_structure(
        &self,
        source: &CollectionDescription,
        row: &ExportedRecord,
        execution: &SourceReadExecutionScope,
    ) -> bool {
        self.matches_original_structure(source, row) && self.matches_execution_scope(source, execution)
    }

    pub fn matches_basis(
        &self,
        source: &CollectionDescription,
        row: &ExportedRecord,
        execution: &SourceReadExecutionScope,
    ) -> bool {
        self.matches_original(source, row) && self.matches_execution_scope(source, execution)
    }

    fn matches_execution_scope(&self, source: &CollectionDescription, execution: &SourceReadExecutionScope) -> bool {
        execution.matches_target(&self.target)
            && execution.accepts_question(self.question)
            && self.original_context(source).is_ok_and(|context| execution.matches_original_context(&context))
    }
}

/// The completed waiter/gateway answer stays immutable. This separately owed question transitions only through
/// revision/event history, and retains one successful capture rather than a per-row compiler roster.
impl SourceObservation {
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
}
pub(in crate::telemetry) fn same_time(left: &str, right: &str) -> bool {
    canonical_time(left).ok().zip(canonical_time(right).ok()).is_some_and(|(left, right)| left == right)
}
fn hash(value: &impl Serialize) -> Result<String> {
    serde_json::to_vec(value).map(|bytes| digest(&bytes)).map_err(|_| crate::locate_error!(invalid()))
}
fn invalid() -> Error {
    CollectionStop::InvalidPage.error()
}

impl SourceReadFocus {
    pub(in crate::telemetry) fn matches_activity_capture_scope(&self, scope: &crate::facts::EngineFact) -> bool {
        match &self.prerequisite {
            SourceReadPrerequisite::Mysql(proof) => proof.matches_capture_scope(self, scope),
            SourceReadPrerequisite::Mssql(_)
            | SourceReadPrerequisite::Postgres(_)
            | SourceReadPrerequisite::ObservedReadableSecondaryReader { .. } => false,
        }
    }
    pub fn requires_original_for_enrollment(&self) -> bool {
        match &self.prerequisite {
            SourceReadPrerequisite::Mssql(proof) => proof.requires_latest_original(),
            SourceReadPrerequisite::Postgres(proof) => proof.continuation().is_some(),
            _ => false,
        }
    }
}

#[cfg(test)]
pub(super) mod tests;
