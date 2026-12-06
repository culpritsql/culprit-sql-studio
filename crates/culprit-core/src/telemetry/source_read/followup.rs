//! One closed nomination owner consumes existing authenticated followup rows; no native work is admitted here.
use super::{
    CollectionDescription, DiagnosticEvidenceRef, ExportedRecord, Result, SourceReadFocus, SourceReadQuestion,
    mysql::MysqlQuestionReceipts, postgres::PostgresQuestionReceipts,
};
use crate::telemetry::DiagnosticEpisode;

impl SourceReadFocus {
    pub fn from_followup_input(
        question: SourceReadQuestion,
        episode: &DiagnosticEpisode,
        source: &CollectionDescription,
        reference: &DiagnosticEvidenceRef,
        row: &ExportedRecord,
    ) -> Result<Option<Self>> {
        match question {
            SourceReadQuestion::Mssql(question) => episode.nominate_mssql_followup(question, source, reference, row),
            SourceReadQuestion::Mysql(question) => question.nominate_followup(episode, source, reference, row),
            SourceReadQuestion::Postgres(question) => question.nominate_followup(episode, source, reference, row),
            SourceReadQuestion::ReadableSecondaryRecovery => {
                Self::from_readable_secondary(episode, source, reference, row)
            }
        }
    }
}
