//! Bounds and availability from one retained source history.
use crate::CollectionStop;
use chrono::DateTime;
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
        if self.covers_request() {
            return None;
        }
        let Ok(from) = DateTime::parse_from_rfc3339(&self.from) else {
            return Some(CollectionStop::InvalidPage);
        };
        if self
            .available_from
            .as_deref()
            .and_then(|value| DateTime::parse_from_rfc3339(value).ok())
            .is_some_and(|first| first > from)
        {
            Some(CollectionStop::RetentionGap)
        } else {
            Some(CollectionStop::SourceNotReady)
        }
    }
    pub fn covers_request(&self) -> bool {
        let parse = |value: &str| DateTime::parse_from_rfc3339(value).ok();
        match (
            parse(&self.from),
            parse(&self.until),
            self.available_from.as_deref().and_then(parse),
            self.available_until.as_deref().and_then(parse),
        ) {
            (Some(from), Some(until), Some(first), Some(last)) => first <= from && from < until && until <= last,
            _ => false,
        }
    }
    pub fn is_valid(&self) -> bool {
        let time = |value: &str| value.len() <= 64 && DateTime::parse_from_rfc3339(value).is_ok();
        time(&self.from)
            && time(&self.until)
            && time(&self.observed_at)
            && self.available_from.as_deref().is_none_or(time)
            && self.available_until.as_deref().is_none_or(time)
            && self.available_from.is_some() == self.available_until.is_some()
            && self.nominal_period_ms != Some(0)
            && DateTime::parse_from_rfc3339(&self.from).ok() < DateTime::parse_from_rfc3339(&self.until).ok()
            && DateTime::parse_from_rfc3339(&self.until).ok() <= DateTime::parse_from_rfc3339(&self.observed_at).ok()
            && match (&self.available_from, &self.available_until) {
                (Some(from), Some(until)) => {
                    DateTime::parse_from_rfc3339(from).ok() <= DateTime::parse_from_rfc3339(until).ok()
                        && DateTime::parse_from_rfc3339(until).ok()
                            <= DateTime::parse_from_rfc3339(&self.observed_at).ok()
                }
                _ => self.expected_samples == 0,
            }
    }
}
