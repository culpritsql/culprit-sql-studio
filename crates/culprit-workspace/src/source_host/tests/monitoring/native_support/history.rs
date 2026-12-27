//! Working checkpoints may retire resolved episodes. Acceptance follows retained authenticated revisions.

use super::archive::RetainedRevision;
use super::*;
use culprit_model::{error::Result, error_detail::DeliveryProblem};
use culprit_protocol::{DiagnosticEvidenceRef, EpisodeRevision};
use std::collections::{BTreeMap, BTreeSet};

pub(in crate::source_host::tests::monitoring) struct NativeHistory {
    pub first: Box<DiagnosticEpisode>,
    pub latest: Box<DiagnosticEpisode>,
    pub references: Vec<DiagnosticEvidenceRef>,
    /// Those of them that tell a reader something new.
    news: Vec<DiagnosticEvidenceRef>,
}
impl NativeHistory {
    /// The journal keeps every step of an incident, and only a step with news gets an analysis.
    #[track_caller]
    pub fn has_an_analysis_of_each_news_and_of_nothing_else(&self, incidents: &[DerivedIncident]) {
        let of_this_one = incidents.iter().filter(|incident| incident.entry.episode_id == self.first.id);
        let mut analyzed: Vec<_> = of_this_one.map(|incident| incident.revision_reference.key().unwrap()).collect();
        let mut news: Vec<_> = self.news.iter().map(|reference| reference.key().unwrap()).collect();
        analyzed.sort_unstable();
        news.sort_unstable();
        assert_eq!(analyzed, news, "of {} steps", self.references.len());
    }
}
pub(in crate::source_host::tests::monitoring) fn for_episode(
    rows: &[RetainedRevision],
    episode_id: &str,
    first: &DiagnosticEvidenceRef,
) -> Result<NativeHistory> {
    let mut ordered = BTreeMap::new();
    let mut references = BTreeSet::new();
    for row in rows.iter().filter(|row| row.revision.episode.id == episode_id && row.revision.episode.first == *first) {
        let revision = &row.revision;
        if !revision.is_valid()
            || !references.insert(row.reference.key()?)
            || ordered.insert(revision.episode.revision, row).is_some()
        {
            return Err(invalid());
        }
    }
    let first_row = ordered.get(&EpisodeRevision::FIRST).ok_or_else(invalid)?;
    let mut previous = None;
    for (number, row) in &ordered {
        if row.revision.previous_revision != previous {
            return Err(invalid());
        }
        previous = Some(*number);
    }
    let latest = ordered.last_key_value().ok_or_else(invalid)?.1;
    Ok(NativeHistory {
        first: Box::new(first_row.revision.episode.clone()),
        latest: Box::new(latest.revision.episode.clone()),
        references: ordered.values().map(|row| row.reference.clone()).collect(),
        news: ordered.values().filter(|row| row.revision.episode.is_news()).map(|row| row.reference.clone()).collect(),
    })
}
fn invalid() -> culprit_model::error::Error {
    DeliveryProblem::Integrity.error()
}

#[cfg(test)]
mod tests {
    use culprit_protocol::DiagnosticLifecycle;

    use super::*;
    use crate::collected_evidence::RetainedEvidenceFixture;

    use crate::capture_fixtures::incident_history::IncidentHistoryCase;

    #[tokio::test]
    async fn retained_resolved_history_keeps_first_and_resolution_when_no_terminal_episode_is_in_the_working_set() {
        let (source, records) =
            crate::capture_fixtures::incident_history::incident_history_evidence(IncidentHistoryCase::Resolved);
        let fixture = RetainedEvidenceFixture::new(source, records).await;
        let capture =
            fixture.read_families(&[culprit_evidence::analytical::evidence::EvidenceFamily::OperationalSamples]).await;
        let original = capture.verified_original().unwrap();
        let mut revisions = Vec::new();
        for (position, row) in original.records().iter().enumerate() {
            let TelemetryRecord::Operational(culprit_core::Observation {
                body: culprit_core::ObservationBody::DiagnosticRevision(revision),
                ..
            }) = &row.row().record
            else {
                continue;
            };
            revisions.push(RetainedRevision {
                reference: original.reference(position).unwrap(),
                revision: revision.clone(),
            });
        }
        let first = revisions[0].revision.episode.first.clone();
        let episode_id = revisions[0].revision.episode.id.clone();
        let history = for_episode(&revisions, &episode_id, &first).unwrap();
        assert_eq!(history.first.revision, EpisodeRevision::FIRST);
        assert_eq!(history.latest.lifecycle, DiagnosticLifecycle::Resolved);
        assert!(!history.latest.retained_in_checkpoint());
        assert_eq!(history.latest.first, first);
        assert!(history.latest.recovery.is_some());
        assert_eq!(history.references.len(), 3);
        let mut missing = revisions.clone();
        missing.remove(1);
        assert!(for_episode(&missing, &episode_id, &first).is_err());
        let mut duplicate = revisions.clone();
        duplicate.push(revisions[0].clone());
        assert!(for_episode(&duplicate, &episode_id, &first).is_err());
    }
}
