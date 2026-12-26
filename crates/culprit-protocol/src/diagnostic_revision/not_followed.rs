//! An incident whose steps keep breaking a rule of Culprit itself. It would stay open for ever with nothing new in it,
//! so after a few samples nobody follows it any more, and it says so. `culprit-checks` decides after how many.
use super::EpisodeHistory;
use crate::DiagnosticLifecycle;
use culprit_model::{UtcInstant, valid_digest};
use serde::{Deserialize, Serialize};
use ts_rs::TS;

/// For so long, a new incident about the same trouble names the one that nobody follows any more.
pub const HOURS_TO_NAME_THE_EARLIER: i64 = 24;

/// Why and since when nobody follows an incident. Whether its trouble is over isn't known.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
pub struct NotFollowed {
    /// The rule that its last step broke. `None` if the error named none.
    pub rule: Option<String>,
    /// On the collector's clock.
    pub since: UtcInstant,
}

/// The incident about the same trouble that nobody follows any more.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
pub struct EarlierIncident {
    pub id: String,
    pub first_seen_at: UtcInstant,
    pub not_followed_since: UtcInstant,
}

impl EarlierIncident {
    /// Whether it ended so short a time ago that this is still the same trouble.
    pub fn is_recent(&self, at: &UtcInstant) -> bool {
        is_recent(&self.not_followed_since, at)
    }
}

fn is_recent(since: &UtcInstant, at: &UtcInstant) -> bool {
    at.datetime() - since.datetime() <= chrono::TimeDelta::hours(HOURS_TO_NAME_THE_EARLIER)
}

impl<Source, Signal, Report, Stages> EpisodeHistory<Source, Signal, Report, Stages> {
    /// What a new incident about the same trouble says about this one. `None` if this one is followed, or if it ended
    /// too long ago.
    pub(super) fn as_earlier(&self, at: &UtcInstant) -> Option<EarlierIncident> {
        let ended = self.not_followed.as_ref().filter(|ended| is_recent(&ended.since, at))?;
        Some(EarlierIncident {
            id: self.id.clone(),
            first_seen_at: self.first_seen_at.clone(),
            not_followed_since: ended.since.clone(),
        })
    }

    /// Whether a new incident says the truth about this one.
    pub(crate) fn is_named_by(&self, link: &EarlierIncident) -> bool {
        self.id == link.id
            && self.first_seen_at == link.first_seen_at
            && self.not_followed.as_ref().is_some_and(|ended| ended.since == link.not_followed_since)
    }

    /// Only such an incident says why nobody follows it, and none comes after itself. Only an uncertain one says why
    /// nobody sees its end.
    pub fn following_is_consistent(&self) -> bool {
        self.not_followed.is_some() == (self.lifecycle == DiagnosticLifecycle::NotFollowed)
            && (self.unseen_end.is_none() || self.lifecycle == DiagnosticLifecycle::Uncertain)
            && self.earlier.as_ref().is_none_or(|earlier| valid_digest(&earlier.id) && earlier.id != self.id)
    }
}
