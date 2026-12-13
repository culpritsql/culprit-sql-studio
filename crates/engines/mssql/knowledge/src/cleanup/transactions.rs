use culprit_model::cleanup_report::{CleanupExplanation, CleanupMechanism, CleanupReference};
use culprit_model::{Metric, t};
use culprit_model::{
    i18n::{Message, ReportText},
    message,
};

pub struct TransactionReading<'a> {
    pub snapshot_isolation: Option<bool>,
    pub row_version_participant: bool,
    pub session_id: Option<&'a str>,
    pub session_generation: Option<&'a str>,
    pub transaction_id: Option<&'a str>,
    pub transaction_generation: Option<&'a str>,
    pub observed_time_without_offset: Option<&'a str>,
    pub age_seconds: Option<&'a str>,
    pub log_record_count: Option<&'a str>,
    pub log_bytes_used: Option<&'a str>,
    pub begin_lsn: Option<&'a str>,
    pub transaction_sequence_number: Option<&'a str>,
    pub versioning_age_seconds: Option<&'a str>,
}

pub fn transactions(
    reference: CleanupReference,
    confirmed: Option<&TransactionReading<'_>>,
    versioning: Option<&TransactionReading<'_>>,
) -> CleanupExplanation {
    let mut mechanisms = Vec::new();
    let mut explanation = Vec::new();
    let mut metrics = Vec::new();
    let mut investigation = vec![message!("view.cleanup.transaction.investigate")];
    if let Some(transaction) = confirmed {
        let transaction_context = DatabaseTransactionContext::classify(transaction);
        mechanisms.push(CleanupMechanism::ConfirmedDatabaseTransaction);
        explanation.push(message!("view.cleanup.transaction.confirmed"));
        explanation.push(transaction_context.explanation());
        investigation.push(transaction_context.investigation());
        context(transaction, TransactionRole::Confirmed, &mut metrics);
    }
    if let Some(transaction) = versioning {
        mechanisms.push(CleanupMechanism::UnattributedVersioning);
        explanation.push(message!("view.cleanup.transaction.unattributed"));
        context(transaction, TransactionRole::Unattributed, &mut metrics);
    }
    if mechanisms.is_empty() {
        explanation.push(message!("view.cleanup.transaction.empty"));
    }
    CleanupExplanation {
        reference,
        mechanisms,
        title: ReportText::from(message!("view.cleanup.transaction.title")),
        explanation: Message::paragraph(explanation).into(),
        metrics,
        investigation: Message::paragraph(investigation).into(),
        verify: ReportText::from(message!("view.cleanup.transaction.verify")),
    }
}

#[derive(Clone, Copy)]
enum DatabaseTransactionContext {
    SnapshotWithoutLoggedWork,
    SnapshotWithLoggedWork,
    SnapshotWithUnknownLoggedWork,
    LoggedVersioningParticipant,
    LoggedWork,
}

impl DatabaseTransactionContext {
    /// The caller has validated this original row's database qualification and native membership.
    fn classify(transaction: &TransactionReading<'_>) -> Self {
        if transaction.snapshot_isolation == Some(true) {
            match transaction.log_record_count.and_then(|value| value.parse::<u64>().ok()) {
                Some(0) => Self::SnapshotWithoutLoggedWork,
                Some(_) => Self::SnapshotWithLoggedWork,
                None => Self::SnapshotWithUnknownLoggedWork,
            }
        } else if transaction.row_version_participant {
            Self::LoggedVersioningParticipant
        } else {
            Self::LoggedWork
        }
    }

    fn explanation(self) -> Message {
        match self {
            Self::SnapshotWithoutLoggedWork => message!("view.cleanup.transaction.context.snapshot_zero_log"),
            Self::SnapshotWithLoggedWork => message!("view.cleanup.transaction.context.snapshot_logged"),
            Self::SnapshotWithUnknownLoggedWork => message!("view.cleanup.transaction.context.snapshot_unknown_log"),
            Self::LoggedVersioningParticipant => message!("view.cleanup.transaction.context.logged_versioning"),
            Self::LoggedWork => message!("view.cleanup.transaction.context.logged"),
        }
    }

    fn investigation(self) -> Message {
        match self {
            Self::SnapshotWithoutLoggedWork | Self::SnapshotWithUnknownLoggedWork => {
                message!("view.cleanup.transaction.investigate_snapshot")
            }
            Self::SnapshotWithLoggedWork => message!("view.cleanup.transaction.investigate_snapshot_logged"),
            Self::LoggedVersioningParticipant | Self::LoggedWork => {
                message!("view.cleanup.transaction.investigate_logged")
            }
        }
    }
}

#[derive(Clone, Copy)]
enum TransactionRole {
    Confirmed,
    Unattributed,
}

impl TransactionRole {
    fn prefix(self) -> &'static str {
        match self {
            Self::Confirmed => "confirmed",
            Self::Unattributed => "unattributed",
        }
    }
    fn label(self) -> String {
        match self {
            Self::Confirmed => t!("view.cleanup.transaction.confirmed_role"),
            Self::Unattributed => t!("view.cleanup.transaction.unattributed_role"),
        }
    }
}

fn context(transaction: &TransactionReading<'_>, role: TransactionRole, metrics: &mut Vec<Metric>) {
    let role_label = role.label();
    for (field, value) in [
        ("session_id", transaction.session_id),
        ("session_generation", transaction.session_generation),
        ("transaction_id", transaction.transaction_id),
        ("transaction_generation", transaction.transaction_generation),
        ("observed_time_without_offset", transaction.observed_time_without_offset),
        ("transaction_age_seconds", transaction.age_seconds),
        ("log_record_count", transaction.log_record_count),
        ("log_bytes_used", transaction.log_bytes_used),
        ("begin_lsn", transaction.begin_lsn),
        ("transaction_sequence_number", transaction.transaction_sequence_number),
        ("versioning_age_seconds", transaction.versioning_age_seconds),
    ] {
        if let Some(value) = value {
            metrics.push(
                Metric::text(t!("view.cleanup.metric.transaction", role = &role_label, field = field), value)
                    .keyed(&format!("{}:{field}", role.prefix())),
            );
        }
    }
}
