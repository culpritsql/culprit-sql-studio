use super::*;
pub(super) fn append(answer: &PostgresAnswer, reasons: &mut Vec<String>) {
    match answer {
        PostgresAnswer::TransactionMetadata(value) => {
            reasons.extend(crate::analysis::views::transaction_metadata::answer_reasons(value))
        }
    }
}
pub(super) fn append_prerequisite(proof: &SourceReadPrerequisite, reasons: &mut Vec<String>) {
    if matches!(
        proof,
        SourceReadPrerequisite::Postgres(PostgresPrerequisite::ObservedTransactionMetadataContinuation { .. })
    ) {
        reasons.push(t!("view.transaction_metadata.continuation.question"));
        reasons.push(t!("view.transaction_metadata.continuation.limit"));
    }
}
