//! A closed answer preserves one source family's interpretation without a generic payload or second lifecycle.
use super::{
    CollectionDescription, Deserialize, DiagnosticEvidenceRef, ExportedRecord, MssqlAnswer, MysqlAnswer,
    PostgresAnswer, ReadableSecondaryRecoveryAnswer, Result, Serialize, SourceReadExecutionScope, SourceReadFocus,
    SourceReadPrerequisite, SourceReadQuestion, SourceReadStageState, TS, invalid, mysql::MysqlQuestionReceipts,
};
use crate::telemetry::{DiagnosticEpisode, DiagnosticFocus, DiagnosticInvestigationIntent};
use culprit_model::i18n::Message;
use culprit_protocol::DiagnosticCaptureRef;
use culprit_protocol::source_read::ReadQuestion;

pub(super) mod snapshot;

macro_rules! native_answers {
    ($name:ident, $question:ident, capture_only = [$($capture_only:ident),*],
        $( $variant:ident($body:ty) => $identity:ident($reader:ident) ),+ $(,)?) => {
        #[derive(serde::Serialize, serde::Deserialize, ts_rs::TS, Clone, Debug, PartialEq)]
        #[serde(tag = "kind", content = "answer", rename_all = "kebab-case", deny_unknown_fields)]
        #[ts(export)]
        #[derive(culprit_model::EngineOwners)]
        pub enum $name { $( $variant(Box<$body>), )+ }

        impl $name {
            pub(in crate::telemetry::source_read) fn from_originals(
                question: $question,
                originals: &$crate::telemetry::source_read::SourceReadOriginals<'_>,
            ) -> culprit_model::Result<Self> {
                let $crate::telemetry::source_read::SourceReadOriginals {
                    focus, original_source, original, source, capture, rows,
                } = *originals;
                match question {
                    $( $question::$identity => focus.$reader(original_source, original, source, capture, rows)
                        .map(|answer| Self::$variant(Box::new(answer))), )+
                    $( $question::$capture_only => Err(culprit_model::locate_error!($crate::telemetry::source_read::invalid())), )*
                }
            }

            pub(in crate::telemetry::source_read) fn is_valid(&self) -> bool {
                match self {
                    $( Self::$variant(value) => value.is_valid(), )+
                }
            }
            pub(in crate::telemetry::source_read) fn question(&self) -> $question {
                match self {
                    $( Self::$variant(_) => $question::$identity, )+
                }
            }
            pub(in crate::telemetry::source_read) fn original(
                &self,
            ) -> (&culprit_protocol::DiagnosticEvidenceRef, &culprit_protocol::NativeReadContext) {
                match self {
                    $( Self::$variant(value) => (&value.basis, &value.basis_context), )+
                }
            }
            pub(in crate::telemetry::source_read) fn result(&self) -> &culprit_protocol::DiagnosticCaptureRef {
                match self {
                    $( Self::$variant(value) => &value.result, )+
                }
            }
            pub(in crate::telemetry::source_read) fn response(&self) -> (&culprit_protocol::NativeReadContext, culprit_model::SourceState) {
                match self { $( Self::$variant(value) => (&value.result_context, value.source_state), )+ }
            }
            pub(in crate::telemetry::source_read) fn references(&self) -> std::vec::IntoIter<&culprit_protocol::DiagnosticEvidenceRef> {
                match self { $( Self::$variant(value) => value.references().collect::<Vec<_>>().into_iter(), )+ }
            }
        }
    };
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq)]
#[serde(tag = "kind", content = "answer", rename_all = "kebab-case", deny_unknown_fields)]
#[ts(export)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(owner = Self::admission_owner)]
pub enum SourceReadAnswer {
    ReadableSecondaryRecovery(Box<ReadableSecondaryRecoveryAnswer>),
    Mssql(MssqlAnswer),
    Postgres(PostgresAnswer),
    Mysql(MysqlAnswer),
}
impl SourceReadAnswer {
    fn admission_owner(&self) -> Option<culprit_model::EngineId> {
        self.question().admission_owner()
    }

    pub fn is_valid(&self) -> bool {
        match self {
            Self::ReadableSecondaryRecovery(value) => value.is_valid(),
            Self::Mssql(answer) => answer.is_valid(),
            Self::Postgres(answer) => answer.is_valid(),
            Self::Mysql(answer) => answer.metadata_lock().is_valid(),
        }
    }
    pub fn question(&self) -> SourceReadQuestion {
        match self {
            Self::ReadableSecondaryRecovery(_) => SourceReadQuestion::ReadableSecondaryRecovery,
            Self::Mssql(answer) => SourceReadQuestion::Mssql(answer.question()),
            Self::Postgres(answer) => SourceReadQuestion::Postgres(answer.question()),
            Self::Mysql(answer) => SourceReadQuestion::Mysql(answer.question()),
        }
    }
    fn original(&self) -> (&DiagnosticEvidenceRef, &culprit_protocol::NativeReadContext) {
        match self {
            Self::ReadableSecondaryRecovery(value) => (&value.basis, &value.basis_context),
            Self::Mssql(answer) => answer.original(),
            Self::Postgres(answer) => answer.original(),
            Self::Mysql(answer) => {
                let value = answer.metadata_lock();
                (&value.basis, &value.basis_context)
            }
        }
    }

    pub fn basis(&self) -> &DiagnosticEvidenceRef {
        self.original().0
    }

    pub fn result(&self) -> &DiagnosticCaptureRef {
        match self {
            Self::ReadableSecondaryRecovery(value) => &value.result,
            Self::Mssql(answer) => answer.result(),
            Self::Postgres(answer) => answer.result(),
            Self::Mysql(answer) => &answer.metadata_lock().result,
        }
    }
    pub fn references(&self) -> std::vec::IntoIter<&DiagnosticEvidenceRef> {
        match self {
            Self::ReadableSecondaryRecovery(value) => value.references().collect::<Vec<_>>().into_iter(),
            Self::Mssql(answer) => answer.references(),
            Self::Postgres(answer) => answer.references(),
            Self::Mysql(answer) => answer.metadata_lock().references().collect::<Vec<_>>().into_iter(),
        }
    }
    /// Reopened result metadata is authoritative even when the triggering record is unavailable.
    /// Use the native population state, independently of any gaps reading back the archive.
    pub(crate) fn retained_execution(
        &self,
        focus: &SourceReadFocus,
        source: &CollectionDescription,
    ) -> Result<Option<SourceReadExecutionScope>> {
        if !self.matches_focus(focus) {
            return Ok(None);
        }
        let (context, expected) = self.response();
        focus.response_scope(source, context, expected)
    }

    fn response(&self) -> (&culprit_protocol::NativeReadContext, culprit_model::SourceState) {
        match self {
            Self::ReadableSecondaryRecovery(value) => (&value.result_context, value.source_state),
            Self::Mssql(value) => value.response(),
            Self::Postgres(value) => value.response(),
            Self::Mysql(answer) => {
                let value = answer.metadata_lock();
                (&value.result_context, value.source_state)
            }
        }
    }

    pub fn matches_focus(&self, focus: &SourceReadFocus) -> bool {
        let (basis, context) = self.original();
        self.question() == focus.question
            && basis == focus.basis.as_ref()
            && focus.is_valid()
            && self.is_valid()
            && context.target.same_resource(&focus.target)
            && focus
                .prerequisite
                .stored_request()
                .is_none_or(|request| request.matches_original_capture(basis, context))
            && match self {
                Self::ReadableSecondaryRecovery(_) | Self::Mysql(_) => true,
                Self::Mssql(answer) => answer.matches_participant(focus),
                Self::Postgres(answer) => answer.matches_participant(focus),
            }
    }
}

impl SourceReadFocus {
    /// A response must belong to this precise question and request, including the
    /// acquisition clock and native coverage before any gaps during archive replay.
    pub(crate) fn response_scope(
        &self,
        source: &CollectionDescription,
        context: &culprit_protocol::NativeReadContext,
        expected: culprit_model::SourceState,
    ) -> Result<Option<SourceReadExecutionScope>> {
        if source.observation.source_read_question() != Some(self.question) || !source.observation.covers_request() {
            return Ok(None);
        }
        let (header, state) = match self.question {
            SourceReadQuestion::Mysql(_) => {
                let Some((frame, header, result)) = source.metadata_lock_context() else { return Ok(None) };
                if !source.partition_is_consistent() || self.metadata_lock_request() != Some(&result.request.focus) {
                    return Ok(None);
                }
                (header, frame.coverage.state)
            }
            SourceReadQuestion::ReadableSecondaryRecovery
            | SourceReadQuestion::Mssql(_)
            | SourceReadQuestion::Postgres(_) => {
                let Some((snapshot, header)) = source.bound_read_snapshot(self.question) else { return Ok(None) };
                (header, snapshot.coverage_state()?)
            }
        };
        if header.focus_key != self.key()? || header.execution.as_ref() != context || state != expected {
            return Ok(None);
        }
        Ok(SourceReadExecutionScope::from_context(self.question, context)
            .ok()
            .filter(|scope| scope.matches_target(&self.target)))
    }
}

impl SourceReadPrerequisite {
    /// Some native questions originate in a signal alone. A question that retains
    /// the request cannot substitute a different acquisition for that exact point.
    fn stored_request(&self) -> Option<&super::ActivityRequestFocus> {
        match self {
            Self::ObservedReadableSecondaryReader { request } => Some(request),
            Self::Mysql(proof) => Some(proof.request()),
            Self::Postgres(proof) => proof.continuation().map(|next| next.request.as_ref()),
            Self::Mssql(proof) => proof.recorded_execution_request().or_else(|| proof.output_wait_request()),
        }
    }
}

impl DiagnosticEpisode {
    /// One closed answer dispatcher serves offline analysis and the canonical journal recheck.
    pub fn complete_source_read_from_originals(
        &self,
        intent: &DiagnosticInvestigationIntent,
        original_source: &CollectionDescription,
        original: &ExportedRecord,
        source: &CollectionDescription,
        capture: &DiagnosticCaptureRef,
        rows: &[(&DiagnosticEvidenceRef, &ExportedRecord)],
    ) -> Result<Self> {
        let DiagnosticFocus::SourceRead { focus } = &intent.focus else {
            return Err(culprit_model::locate_error!(invalid()));
        };
        if !intent.matches_parent_record(original_source, original) {
            return Err(culprit_model::locate_error!(invalid()));
        }
        if !focus.retains_result_rows() {
            if !rows.is_empty() {
                return Err(culprit_model::locate_error!(invalid()));
            }
            return self.complete_source_read(intent, source, capture);
        }
        if !self.accepts_source_read_result(intent, source) {
            return Err(culprit_model::locate_error!(invalid()));
        }
        let answer = focus.answer_from_originals(original_source, original, source, capture, rows)?;
        self.transition_source_read(focus, SourceReadStageState::Answered { answer: Box::new(answer) })
    }
}

impl SourceReadFocus {
    /// Live completion and replay use the same interpretation of a complete result.
    /// The caller authenticates the basis and preserves each selected row's native ordinal.
    pub(crate) fn answer_from_originals(
        &self,
        original_source: &CollectionDescription,
        original: &ExportedRecord,
        source: &CollectionDescription,
        capture: &DiagnosticCaptureRef,
        rows: &[(&DiagnosticEvidenceRef, &ExportedRecord)],
    ) -> Result<SourceReadAnswer> {
        let originals = SourceReadOriginals { focus: self, original_source, original, source, capture, rows };
        Ok(match self.question {
            SourceReadQuestion::Mssql(question) => {
                SourceReadAnswer::Mssql(MssqlAnswer::from_originals(question, &originals)?)
            }
            SourceReadQuestion::Mysql(question) => SourceReadAnswer::Mysql(question.answer(&originals)?),
            SourceReadQuestion::Postgres(question) => {
                SourceReadAnswer::Postgres(PostgresAnswer::from_originals(question, &originals)?)
            }
            SourceReadQuestion::ReadableSecondaryRecovery => {
                SourceReadAnswer::ReadableSecondaryRecovery(Box::new(ReadableSecondaryRecoveryAnswer::from_originals(
                    self,
                    original_source,
                    original,
                    source,
                    capture,
                    rows,
                )?))
            }
        })
    }
}

/// A verified parent and the exact result rows supplied to the selected native reader.
pub(super) struct SourceReadOriginals<'a> {
    pub(super) focus: &'a SourceReadFocus,
    pub(super) original_source: &'a CollectionDescription,
    pub(super) original: &'a ExportedRecord,
    pub(super) source: &'a CollectionDescription,
    pub(super) capture: &'a DiagnosticCaptureRef,
    pub(super) rows: &'a [(&'a DiagnosticEvidenceRef, &'a ExportedRecord)],
}

impl SourceReadAnswer {
    pub(crate) fn history_next_step(&self) -> Option<Message> {
        match self {
            Self::Mssql(value) => value.history_next_step(),
            _ => None,
        }
    }

    pub(crate) fn append_history(&self, reasons: &mut Vec<Message>) {
        match self {
            Self::Mssql(value) => value.append_history(reasons),
            Self::Postgres(value) => reasons.extend(value.history_reasons()),
            Self::Mysql(value) => reasons.push(value.history_reason()),
            Self::ReadableSecondaryRecovery(value) => {
                reasons.extend(culprit_checks::views::secondary_recovery::answer_reasons(value.observation.is_some()))
            }
        }
    }
}
