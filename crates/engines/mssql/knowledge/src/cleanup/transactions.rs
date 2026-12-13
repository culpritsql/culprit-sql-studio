use culprit_model::cleanup_report::{CleanupExplanation, CleanupMechanism, CleanupReference};
use culprit_model::{Metric, t};
use culprit_model::{
    i18n::{Message, ReportText},
    message,
};

use crate::operations::transactions::{MssqlCleanupHorizon, MssqlCleanupTransaction};

impl MssqlCleanupHorizon {
    pub fn cleanup_explanation(&self, reference: CleanupReference) -> CleanupExplanation {
        let mut mechanisms = Vec::new();
        let mut explanation = Vec::new();
        let mut metrics = Vec::new();
        let mut investigation = vec![message!("view.cleanup.transaction.investigate")];
        if let Some(transaction) = self.oldest_confirmed.as_deref() {
            let transaction_context = DatabaseTransactionContext::classify(transaction);
            mechanisms.push(CleanupMechanism::ConfirmedDatabaseTransaction);
            explanation.push(message!("view.cleanup.transaction.confirmed"));
            explanation.push(transaction_context.explanation());
            investigation.push(transaction_context.investigation());
            context(transaction, TransactionRole::Confirmed, &mut metrics);
        }
        if let Some(transaction) = self.oldest_unattributed_versioning.as_deref() {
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
    fn classify(transaction: &MssqlCleanupTransaction) -> Self {
        if transaction.snapshot_isolation == Some(true) {
            match transaction.log_record_count.as_deref().and_then(|value| value.parse::<u64>().ok()) {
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

fn context(transaction: &MssqlCleanupTransaction, role: TransactionRole, metrics: &mut Vec<Metric>) {
    let role_label = role.label();
    for (field, value) in [
        ("session_id", Some(transaction.session.id.as_str())),
        ("session_generation", Some(transaction.session.generation.as_str())),
        ("transaction_id", Some(transaction.transaction.id.as_str())),
        ("transaction_generation", Some(transaction.transaction.generation.as_str())),
        ("observed_time_without_offset", Some(transaction.observed_time_without_offset.as_str())),
        ("transaction_age_seconds", transaction.age_seconds.as_deref()),
        ("log_record_count", transaction.log_record_count.as_deref()),
        ("log_bytes_used", transaction.log_bytes_used.as_deref()),
        ("begin_lsn", transaction.begin_lsn.as_deref()),
        ("transaction_sequence_number", transaction.transaction_sequence_number.as_deref()),
        ("versioning_age_seconds", transaction.versioning_age_seconds.as_deref()),
    ] {
        if let Some(value) = value {
            metrics.push(
                Metric::text(t!("view.cleanup.metric.transaction", role = &role_label, field = field), value)
                    .keyed(&format!("{}:{field}", role.prefix())),
            );
        }
    }
}
