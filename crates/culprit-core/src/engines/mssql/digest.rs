//! Comparison of native escalation and index evidence across reports.

use super::Mssql;
use crate::engines::{DigestEventComparer, NativeDigest, NativeDigestIndexes};
use culprit_mssql::catalog::index_operations::contention::history::events::EscalationEvent;

impl NativeDigest for Mssql {
    fn event_count(&self, facts: &crate::FindingFacts, metrics: &[culprit_model::Metric]) -> Option<f64> {
        EscalationEvent::recorded(facts, metrics).map(|event| event.count())
    }

    fn event_comparer<'a>(&self, snapshot: &'a crate::SnapshotDraft) -> DigestEventComparer<'a> {
        let counters = std::cell::OnceCell::new();
        Box::new(move |finding, prior, previous| {
            let current = EscalationEvent::recorded(&finding.facts, &finding.metrics)?;
            let earlier = EscalationEvent::recorded(&prior.facts, &prior.metrics)?;
            current.increase_since(
                &earlier,
                previous,
                snapshot.mssql()?.escalations_before.as_ref()?,
                counters.get_or_init(|| snapshot.index_counters()),
            )
        })
    }

    fn indexes(
        &self,
        snapshot: &crate::SnapshotDraft,
        indexes: &[culprit_model::catalog::IndexStat],
        findings: &[crate::Finding],
    ) -> Option<NativeDigestIndexes> {
        let tuning = snapshot.mssql()?.tuning.as_ref()?;
        let (creates, drops) = tuning.digest_indexes(indexes, findings.iter().map(|finding| &finding.base));
        Some(NativeDigestIndexes { creates, drops })
    }
}
