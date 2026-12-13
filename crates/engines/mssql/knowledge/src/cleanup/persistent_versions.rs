use culprit_model::cleanup_report::{CleanupExplanation, CleanupMechanism, CleanupReference};
use culprit_model::{Metric, t};
use culprit_model::{
    i18n::{Message, MessageValue, ReportText},
    message,
};

use crate::operations::persistent_versions::MssqlPersistentVersionStore;

struct RecordedSkip<'a> {
    pages: &'a str,
    mechanism: CleanupMechanism,
    explanation: &'static str,
    investigation: &'static str,
}

fn recorded_skips(store: &MssqlPersistentVersionStore) -> impl Iterator<Item = RecordedSkip<'_>> {
    [
        (
            store.pages_skipped_for_secondaries.as_deref(),
            CleanupMechanism::SecondaryLowWatermark,
            culprit_model::key!("view.cleanup.pvs.secondary"),
            culprit_model::key!("view.cleanup.pvs.investigate.secondary"),
        ),
        (
            store.pages_skipped_for_oldest_active_transaction.as_deref(),
            CleanupMechanism::OldestActiveTransaction,
            culprit_model::key!("view.cleanup.pvs.active"),
            culprit_model::key!("view.cleanup.pvs.investigate.active"),
        ),
        (
            store.pages_skipped_for_long_snapshot_scan.as_deref(),
            CleanupMechanism::LongSnapshotScan,
            culprit_model::key!("view.cleanup.pvs.snapshot_scan"),
            culprit_model::key!("view.cleanup.pvs.investigate.snapshot_scan"),
        ),
        (
            store.pages_skipped_for_online_index_rebuild.as_deref(),
            CleanupMechanism::OnlineIndexRebuild,
            culprit_model::key!("view.cleanup.pvs.online_rebuild"),
            culprit_model::key!("view.cleanup.pvs.investigate.online_rebuild"),
        ),
        (
            store.pages_skipped_for_oldest_aborted_transaction.as_deref(),
            CleanupMechanism::OldestAbortedTransaction,
            culprit_model::key!("view.cleanup.pvs.aborted"),
            culprit_model::key!("view.cleanup.pvs.investigate.aborted"),
        ),
    ]
    .into_iter()
    .filter_map(|(pages, mechanism, explanation, investigation)| {
        let pages = pages.filter(|pages| pages.parse::<u64>().is_ok_and(|value| value > 0))?;
        Some(RecordedSkip { pages, mechanism, explanation, investigation })
    })
}

impl MssqlPersistentVersionStore {
    pub fn cleanup_explanation(&self, reference: CleanupReference) -> CleanupExplanation {
        let mut mechanisms = vec![CleanupMechanism::PersistentVersionStore];
        let mut explanation = vec![message!("view.cleanup.pvs.off_row")];
        let mut investigation = Vec::new();
        for skip in recorded_skips(self) {
            mechanisms.push(skip.mechanism);
            explanation
                .push(Message::catalog(skip.explanation, &[("pages", MessageValue::Digits(skip.pages.to_owned()))]));
            investigation.push(Message::catalog(skip.investigation, &[]));
        }
        if mechanisms.len() == 1 {
            explanation.push(message!("view.cleanup.pvs.no_recorded_cause"));
        }
        if self.pages_skipped_for_aborted_transactions.is_some() {
            explanation.push(message!("view.cleanup.pvs.threshold"));
        }
        let metrics = self
            .recorded_columns()
            .map(|(field, value)| Metric::text(t!("view.cleanup.metric.native", field = field), value).keyed(field))
            .collect();
        CleanupExplanation {
            reference,
            mechanisms,
            title: ReportText::from(message!("view.cleanup.pvs.title")),
            explanation: Message::paragraph(explanation).into(),
            metrics,
            investigation: if investigation.is_empty() {
                ReportText::from(message!("view.cleanup.pvs.investigate"))
            } else {
                Message::paragraph(investigation).into()
            },
            verify: ReportText::from(message!("view.cleanup.pvs.verify")),
        }
    }
}
