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

/// The incident about the same trouble that ended without a proof that the trouble was over.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
pub struct EarlierIncident {
    pub id: String,
    pub first_seen_at: UtcInstant,
    /// How it ended.
    pub lifecycle: DiagnosticLifecycle,
    pub ended_at: UtcInstant,
}

impl EarlierIncident {
    /// Whether it ended so short a time ago that this is still the same trouble.
    pub fn is_recent(&self, at: &UtcInstant) -> bool {
        is_recent(&self.ended_at, at)
    }
}

fn is_recent(since: &UtcInstant, at: &UtcInstant) -> bool {
    at.datetime() - since.datetime() <= chrono::TimeDelta::hours(HOURS_TO_NAME_THE_EARLIER)
}

impl<Source, Signal, Report, Stages> EpisodeHistory<Source, Signal, Report, Stages> {
    /// When it ended without a proof, if a new incident about the same trouble says so. One whose database nobody reads
    /// any more has no such time, because the next read may come much later.
    pub(super) fn ended_unproven_at(&self) -> Option<&UtcInstant> {
        match self.lifecycle {
            DiagnosticLifecycle::NotFollowed => self.not_followed.as_ref().map(|ended| &ended.since),
            DiagnosticLifecycle::NoLongerObserved => self.unseen_end.as_ref().and_then(|unseen| unseen.until.as_ref()),
            DiagnosticLifecycle::Active
            | DiagnosticLifecycle::Uncertain
            | DiagnosticLifecycle::Resolved
            | DiagnosticLifecycle::Happened => None,
        }
    }

    /// What a new incident about the same trouble says about this one. `None` if this one goes on or was over, or if it
    /// ended too long ago.
    pub(super) fn as_earlier(&self, at: &UtcInstant) -> Option<EarlierIncident> {
        let ended_at = self.ended_unproven_at().filter(|ended| is_recent(ended, at))?;
        Some(EarlierIncident {
            id: self.id.clone(),
            first_seen_at: self.first_seen_at.clone(),
            lifecycle: self.lifecycle,
            ended_at: ended_at.clone(),
        })
    }

    /// Whether a new incident says the truth about this one.
    pub(crate) fn is_named_by(&self, link: &EarlierIncident) -> bool {
        self.id == link.id
            && self.first_seen_at == link.first_seen_at
            && self.lifecycle == link.lifecycle
            && self.ended_unproven_at() == Some(&link.ended_at)
    }

    /// Only such an incident says why nobody follows it, and none comes after itself. One whose end nobody can see says
    /// why, and it ends that way only after the last read that anybody waited for.
    pub fn following_is_consistent(&self) -> bool {
        let says_what_it_is = self.unseen_end.as_ref().is_none_or(|unseen| {
            unseen.is_valid()
                && match self.lifecycle {
                    DiagnosticLifecycle::Uncertain => true,
                    DiagnosticLifecycle::NoLongerObserved => unseen.until.is_some(),
                    DiagnosticLifecycle::Active
                    | DiagnosticLifecycle::Resolved
                    | DiagnosticLifecycle::NotFollowed
                    | DiagnosticLifecycle::Happened => false,
                }
        });
        self.not_followed.is_some() == (self.lifecycle == DiagnosticLifecycle::NotFollowed)
            && says_what_it_is
            && self.earlier.as_ref().is_none_or(|earlier| {
                valid_digest(&earlier.id) && earlier.id != self.id && earlier.lifecycle.ended_without_proof()
            })
    }
}
