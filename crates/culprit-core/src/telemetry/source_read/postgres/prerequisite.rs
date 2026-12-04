use super::*;
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(tag = "kind", rename_all = "kebab-case", deny_unknown_fields)]
#[ts(export)]
#[derive(crate::EngineOwners)]
pub enum PostgresPrerequisite {
    ObservedTransactionMetadataWait {
        key: ActivityKey,
        statement_identity: NativeIdentity,
        mechanism: TransactionMetadataWait,
    },
    ObservedTransactionMetadataContinuation {
        continuation: Box<TransactionMetadataContinuation>,
    },
}

impl PostgresPrerequisite {
    pub(in crate::telemetry::source_read) fn is_valid_for(&self, question: PostgresQuestion) -> bool {
        match (self, question) {
            (Self::ObservedTransactionMetadataContinuation { continuation }, PostgresQuestion::TransactionMetadata) => {
                continuation.is_valid()
            }
            (
                Self::ObservedTransactionMetadataWait { key, statement_identity, .. },
                PostgresQuestion::TransactionMetadata,
            ) => key.is_valid() && key.request.is_some() && statement_identity.is_valid(),
        }
    }
}

impl PostgresQuestion {
    pub(in crate::telemetry::source_read) fn nomination(self, episode: &DiagnosticEpisode) -> Option<SourceReadFocus> {
        let (question, prerequisite) = match (&episode.signal, &episode.report) {
            (
                DiagnosticSignal::TransactionMetadataWait { key, statement_identity: Some(statement), mechanism },
                None,
            ) => (
                SourceReadQuestion::Postgres(PostgresQuestion::TransactionMetadata),
                SourceReadPrerequisite::Postgres(PostgresPrerequisite::ObservedTransactionMetadataWait {
                    key: key.clone(),
                    statement_identity: statement.clone(),
                    mechanism: *mechanism,
                }),
            ),
            _ => return None,
        };
        if question != SourceReadQuestion::Postgres(self) {
            return None;
        }
        Some(SourceReadFocus {
            question,
            prerequisite,
            target: episode.scope.target.clone(),
            basis: Box::new(episode.first.clone()),
        })
    }
}

impl PostgresPrerequisite {
    pub(in crate::telemetry::source_read) fn continuation(&self) -> Option<&TransactionMetadataContinuation> {
        match self {
            Self::ObservedTransactionMetadataContinuation { continuation } => Some(continuation),
            Self::ObservedTransactionMetadataWait { .. } => None,
        }
    }
    pub(in crate::telemetry::source_read) fn references(&self) -> Vec<&DiagnosticEvidenceRef> {
        self.continuation().map_or_else(Vec::new, |c| vec![&c.previous, &c.request.parent])
    }
    pub(in crate::telemetry::source_read) fn accepts_basis(
        &self,
        basis: &DiagnosticEvidenceRef,
        target: &CollectionTarget,
    ) -> bool {
        basis_is_activity(basis)
            && self.continuation().is_none_or(|c| c.request.parent == *basis && c.request.target == *target)
    }
    pub(in crate::telemetry::source_read) fn activity_participant<'a>(
        &self,
        source: &'a CollectionDescription,
    ) -> Result<Option<&'a ActivityRequestFocus>> {
        if self.continuation().is_none() {
            return source.observation.focus().map(Some).ok_or_else(|| crate::locate_error!(invalid()));
        }
        let question = SourceReadQuestion::Postgres(PostgresQuestion::TransactionMetadata);
        if source.observation.source_read_question() == Some(question)
            && source.observation.snapshot().is_some_and(|snapshot| Some(snapshot.dataset) == question.dataset())
        {
            Ok(None)
        } else {
            Err(crate::locate_error!(invalid()))
        }
    }
}

impl PostgresPrerequisite {
    pub(in crate::telemetry::source_read) fn original_matches(
        &self,
        focus: &SourceReadFocus,
        source: &CollectionDescription,
        row: &TelemetryRecord,
    ) -> bool {
        let TelemetryRecord::Activity(original) = row else { return false };
        match self {
            Self::ObservedTransactionMetadataContinuation { continuation } => {
                continuation.request.matches_parent(source, original, &focus.basis)
            }
            Self::ObservedTransactionMetadataWait { key, statement_identity, mechanism } => {
                original.has_session_generation_authority()
                    && matches!(
                        original.scope,
                        ActivityScopeBasis::RequestDatabase | ActivityScopeBasis::SessionDatabase
                    )
                    && original.key == *key
                    && original.statement_identity.as_ref() == Some(statement_identity)
                    && original.wait.as_ref().is_some_and(|wait| wait.class == Some(mechanism.class()))
            }
        }
    }
}

impl PostgresPrerequisite {
    pub(in crate::telemetry::source_read) fn matches_episode(&self, episode: &DiagnosticEpisode) -> bool {
        match (&episode.signal, self, &episode.report) {
            (
                DiagnosticSignal::TransactionMetadataWait { .. },
                Self::ObservedTransactionMetadataContinuation { continuation },
                None,
            ) => continuation.matches_episode(episode),
            (
                DiagnosticSignal::TransactionMetadataWait { key, statement_identity: Some(statement), mechanism },
                Self::ObservedTransactionMetadataWait { key: expected, statement_identity, mechanism: expected_kind },
                None,
            ) => key == expected && statement == statement_identity && mechanism == expected_kind,
            _ => false,
        }
    }
}

impl PostgresQuestion {
    pub(in crate::telemetry::source_read) fn nominate_followup(
        self,
        episode: &DiagnosticEpisode,
        source: &CollectionDescription,
        reference: &DiagnosticEvidenceRef,
        row: &ExportedRecord,
    ) -> Result<Option<SourceReadFocus>> {
        match self {
            Self::TransactionMetadata => {
                SourceReadFocus::from_transaction_metadata_continuation(episode, source, reference, row)
            }
        }
    }
}

#[cfg(feature = "telemetry")]
impl PostgresPrerequisite {
    pub(crate) fn append_history(&self, reasons: &mut Vec<String>) {
        if matches!(self, Self::ObservedTransactionMetadataContinuation { .. }) {
            reasons.extend(culprit_postgres_knowledge::incident_history::transaction_metadata_prerequisite());
        }
    }
}
