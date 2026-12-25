//! Distinguish the period a history covers from the clock of a current observation.
use super::SourceObservationEnvelope;
use crate::{PublishedResourceCoverage, WindowNativeClock, derived_diagnosis::DerivedDiagnosisDescription};

impl<'a, Dataset, Scope> SourceObservationEnvelope<'a, Dataset, Scope> {
    pub fn resource_coverage(&self) -> PublishedResourceCoverage {
        match self {
            Self::StateSnapshot(snapshot) => PublishedResourceCoverage::Snapshot { sources: snapshot.sources.clone() },
            Self::Activity(activity) => PublishedResourceCoverage::Activity { coverage: activity.coverage.clone() },
            _ => PublishedResourceCoverage::Unknown,
        }
    }

    pub fn diagnosis(&self) -> Option<&'a DerivedDiagnosisDescription> {
        match self {
            Self::DerivedDiagnosis(description) => Some(description),
            _ => None,
        }
    }

    fn history_bounds(&self) -> Option<(&'a str, &'a str)> {
        match self {
            Self::QueryHistory(history) => Some((&history.interval.from, &history.interval.until)),
            Self::SampleHistory(header) => Some((header.from(), header.until())),
            Self::EventHistory(history) => Some((&history.from, &history.until)),
            _ => None,
        }
    }

    pub fn snapshot_or_activity_bounds(&self) -> Option<(&'a str, &'a str)> {
        match self {
            Self::StateSnapshot(snapshot) => Some((&snapshot.observed_from, &snapshot.observed_until)),
            Self::Activity(activity) => Some((&activity.observed_from, &activity.observed_until)),
            _ => None,
        }
    }

    /// A pending page has a start for scheduling, but no completed observation for a warehouse window.
    pub fn observation_window(&self) -> Option<(&'a str, &'a str)> {
        if let Self::PagedSnapshot(snapshot) = self {
            return Some((&snapshot.observed_from, &snapshot.observed_from));
        }
        self.history_bounds().or_else(|| self.snapshot_or_activity_bounds())
    }

    pub fn native_clock(&self) -> WindowNativeClock {
        if let Some((from, until)) = self.history_bounds() {
            WindowNativeClock::from_bounds(from, until, true)
        } else if let Some((from, until)) = self.snapshot_or_activity_bounds() {
            WindowNativeClock::from_bounds(from, until, false)
        } else {
            WindowNativeClock::Unknown
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{SourceObservationEnvelope, WindowNativeClock};
    use crate::{EventHistoryDescription, PagedSnapshotDescription, StateSnapshotDescription};
    type Envelope<'a> = SourceObservationEnvelope<'a, (), ()>;
    const FROM: &str = "2020-01-01T12:00:00Z";
    const UNTIL: &str = "2020-01-01T12:00:01Z";

    #[test]
    fn pending_pages_never_claim_a_completed_native_observation() {
        let pending =
            PagedSnapshotDescription { dataset: (), observed_from: FROM.into(), sources: vec!["fixture".into()] };
        let page = Envelope::PagedSnapshot(&pending);
        assert_eq!(page.observation_window(), Some((FROM, FROM)));
        assert_eq!(page.snapshot_or_activity_bounds(), None);
        assert!(matches!(page.native_clock(), WindowNativeClock::Unknown));

        let captured = StateSnapshotDescription {
            dataset: (),
            observed_from: FROM.into(),
            observed_until: UNTIL.into(),
            records: 0,
            sources: vec![culprit_model::StateSourceCoverage::collected("fixture".into(), 0)],
        };
        let snapshot = Envelope::StateSnapshot(&captured);
        assert_eq!(snapshot.observation_window(), Some((FROM, UNTIL)));
        assert!(matches!(snapshot.native_clock(), WindowNativeClock::Observation { .. }));
    }

    #[test]
    fn a_retained_window_uses_the_native_interval_even_if_collection_happens_later() {
        let history = EventHistoryDescription {
            from: FROM.into(),
            until: UNTIL.into(),
            observed_at: "2020-01-02T12:00:00Z".into(),
            history_complete: false,
            retained_from: None,
            read_until: None,
            next: None,
            unavailable_error: None,
        };
        let events = Envelope::EventHistory(&history);
        assert_eq!(events.observation_window(), Some((FROM, UNTIL)));
        assert_eq!(events.snapshot_or_activity_bounds(), None);
        let WindowNativeClock::Interval { from, until } = events.native_clock() else {
            panic!("expected a history interval")
        };
        assert_eq!(from, culprit_model::UtcInstant::parse(FROM).unwrap());
        assert_eq!(until, culprit_model::UtcInstant::parse(UNTIL).unwrap());
    }
}
