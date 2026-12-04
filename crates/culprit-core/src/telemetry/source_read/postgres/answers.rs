use super::*;

native_answers!(PostgresAnswer, PostgresQuestion,
    TransactionMetadata(TransactionMetadataAnswer) => TransactionMetadata,
);

impl PostgresAnswer {
    pub(in crate::telemetry::source_read) fn matches_participant(&self, focus: &SourceReadFocus) -> bool {
        match self {
            Self::TransactionMetadata(answer) => focus.transaction_metadata_participant().is_some_and(|(key, _, mechanism)| answer.mechanism == mechanism && matches!(&answer.basis.native_key, NativeRecordIdentity::Activity(original) if original == key)),
        }
    }
}

impl PostgresQuestion {
    pub(in crate::telemetry::source_read) fn complete(
        self,
        episode: &DiagnosticEpisode,
        originals: &SourceReadOriginals<'_>,
    ) -> Result<DiagnosticEpisode> {
        match self {
            Self::TransactionMetadata => episode.complete_transaction_metadata_read(
                originals.intent,
                originals.original_source,
                originals.original,
                originals.source,
                originals.capture,
                originals.rows,
            ),
        }
    }
}

#[cfg(feature = "telemetry")]
impl PostgresAnswer {
    pub(crate) fn history_reasons(&self) -> Vec<String> {
        let Self::TransactionMetadata(value) = self;
        let overflowed =
            (value.is_valid() && value.observation.is_some()).then(|| value.overflowed_backends.len() as u32);
        culprit_postgres_knowledge::incident_history::transaction_metadata(overflowed)
    }
}
