//! Bounds and availability from one retained source history.
use crate::CollectionStop;
use culprit_model::{
    ObservationBounds,
    coverage::{SourceState, StateSourceCoverage},
    parse_utc_instant,
};
use serde::{Deserialize, Serialize};
use ts_rs::TS;

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
pub struct SampleHistoryDescription {
    pub from: String,
    pub until: String,
    pub observed_at: String,
    /// Retained native timestamp bounds observed before paging. They do not prove continuity between samples.
    pub available_from: Option<String>,
    pub available_until: Option<String>,
    pub expected_samples: u32,
    /// None when the native source does not promise a sampling period.
    pub nominal_period_ms: Option<u32>,
}
impl SampleHistoryDescription {
    /// A delayed native head is recoverable; only a proven missing lower bound establishes retention loss.
    pub fn coverage_stop(&self) -> Option<CollectionStop> {
        if !self.is_valid() {
            return Some(CollectionStop::InvalidPage);
        }
        let (Some(first), Some(last)) = (&self.available_from, &self.available_until) else {
            return Some(CollectionStop::SourceNotReady);
        };
        if ObservationBounds::new(first, &self.from).is_none() {
            Some(CollectionStop::RetentionGap)
        } else if ObservationBounds::new(&self.until, last).is_none() {
            Some(CollectionStop::SourceNotReady)
        } else {
            None
        }
    }

    pub fn covers_request(&self) -> bool {
        self.coverage_stop().is_none()
    }

    pub fn is_valid(&self) -> bool {
        valid_sample_window(&self.from, &self.until, &self.observed_at)
            && self.nominal_period_ms != Some(0)
            && match (&self.available_from, &self.available_until) {
                (Some(first), Some(last)) => {
                    ObservationBounds::new(first, last).is_some()
                        && ObservationBounds::new(last, &self.observed_at).is_some()
                }
                (None, None) => self.expected_samples == 0,
                _ => false,
            }
    }
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(tag = "kind", content = "data", rename_all = "kebab-case")]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
pub enum SampleHistoryHeader {
    Retained(SampleHistoryDescription),
    BoundedSource { from: String, until: String, observed_at: String, coverage: Box<StateSourceCoverage> },
}

impl SampleHistoryHeader {
    pub fn from(&self) -> &str {
        match self {
            Self::Retained(history) => &history.from,
            Self::BoundedSource { from, .. } => from,
        }
    }

    pub fn until(&self) -> &str {
        match self {
            Self::Retained(history) => &history.until,
            Self::BoundedSource { until, .. } => until,
        }
    }

    pub fn observed_at(&self) -> &str {
        match self {
            Self::Retained(history) => &history.observed_at,
            Self::BoundedSource { observed_at, .. } => observed_at,
        }
    }

    pub fn retained(&self) -> Option<&SampleHistoryDescription> {
        match self {
            Self::Retained(history) => Some(history),
            Self::BoundedSource { .. } => None,
        }
    }

    pub fn expected_records(&self) -> u32 {
        match self {
            Self::Retained(history) => history.expected_samples,
            Self::BoundedSource { coverage, .. } => coverage.records,
        }
    }

    pub fn is_valid(&self) -> bool {
        match self {
            Self::Retained(history) => history.is_valid(),
            Self::BoundedSource { from, until, observed_at, coverage } => {
                valid_sample_window(from, until, observed_at) && coverage.is_valid()
            }
        }
    }

    /// Adjacent reads share one boundary. A sample at the upper end belongs to the next read.
    pub fn accepts_sample(&self, at: &str) -> bool {
        matches!(
            (parse_utc_instant(self.from()), parse_utc_instant(at), parse_utc_instant(self.until())),
            (Ok(from), Ok(at), Ok(until)) if from <= at && at < until
        )
    }

    /// Keeping a bounded prefix cannot authorize the scheduler to skip the unread suffix.
    pub fn can_advance_history_window(&self) -> bool {
        match self {
            Self::Retained(history) => history.covers_request(),
            Self::BoundedSource { coverage, .. } => {
                self.is_valid() && coverage.state == SourceState::Collected && coverage.stopped.is_none()
            }
        }
    }
}

fn valid_sample_window(from: &str, until: &str, observed_at: &str) -> bool {
    matches!(
        (parse_utc_instant(from), parse_utc_instant(until), parse_utc_instant(observed_at)),
        (Ok(from), Ok(until), Ok(at)) if from < until && until <= at
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bounded_samples_keep_half_open_windows_and_require_complete_coverage_to_advance() {
        let header = SampleHistoryHeader::BoundedSource {
            from: "2020-01-01T00:00:00Z".into(),
            until: "2020-01-01T00:00:01Z".into(),
            observed_at: "2020-01-01T01:00:01+01:00".into(),
            coverage: Box::new(StateSourceCoverage::collected("native".into(), 1)),
        };
        let wire = serde_json::to_value(&header).unwrap();
        assert_eq!(wire["kind"], "bounded-source");
        assert_eq!(serde_json::from_value::<SampleHistoryHeader>(wire).unwrap(), header);
        assert!(header.is_valid());
        assert!(header.accepts_sample(header.from()));
        assert!(header.accepts_sample("2020-01-01T00:00:00.999999999Z"));
        assert!(!header.accepts_sample(header.until()));
        assert!(!header.accepts_sample("2020-01-01T00:00:00.9999999991Z"));
        assert!(header.can_advance_history_window());
        let mut partial = header;
        let SampleHistoryHeader::BoundedSource { coverage, .. } = &mut partial else { unreachable!() };
        **coverage = StateSourceCoverage::observed("native".into(), 1, false);
        assert!(partial.is_valid());
        assert!(!partial.can_advance_history_window());
    }

    #[test]
    fn retained_range_alone_cannot_validate_a_future_sample_or_malformed_clock() {
        let mut history = SampleHistoryDescription {
            from: "2020-01-01T00:00:00Z".into(),
            until: "2020-01-01T00:00:01Z".into(),
            observed_at: "2020-01-01T00:00:01Z".into(),
            available_from: Some("2020-01-01T00:00:00Z".into()),
            available_until: Some("2020-01-01T00:00:01Z".into()),
            expected_samples: 1,
            nominal_period_ms: None,
        };
        assert!(history.covers_request());
        for malformed in ["2020-01-01T00:00:00Z", "2020-01-01T00:00:01.0000000001Z"] {
            history.observed_at = malformed.into();
            assert_eq!(history.coverage_stop(), Some(CollectionStop::InvalidPage));
            assert!(!history.covers_request());
        }
    }
}
