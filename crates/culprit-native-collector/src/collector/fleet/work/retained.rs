//! Where the source's history begins, from its own answers and on its own clock. The collector's clock only measures
//! how much time has passed since an answer.

use super::parse_time;
use chrono::{DateTime, TimeDelta, Utc};
use culprit_model::Result;
use culprit_protocol::SampleHistoryDescription;
use serde::{Deserialize, Serialize};

/// A full history loses more while the next read is on its way: one sample, and the time to reach the source.
const EXPIRY_MARGIN: TimeDelta = TimeDelta::seconds(30);

/// What the source last said about its own history.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(in crate::collector::fleet) struct Retained {
    pub(super) begins: String,
    /// How far back that was at the time of the answer.
    seconds: i64,
    /// Set when the window had expired, for the read that follows.
    pub(super) expired: Option<Expired>,
}

#[derive(Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "kebab-case", deny_unknown_fields)]
pub(super) enum Expired {
    /// The history is full, so its beginning moves on with the time since this moment on the collector's clock.
    Moving { since: String },
    /// The history began anew, for example after a failover. It loses nothing until it is full.
    BeganAnew,
}

impl Retained {
    /// None when the source holds no samples. Then nobody knows where its history begins.
    pub(super) fn answered(
        history: &SampleHistoryDescription,
        before: Option<&Self>,
        expired_at: Option<DateTime<Utc>>,
    ) -> Result<Option<Self>> {
        let Some(begins) = &history.available_from else { return Ok(None) };
        let seconds = (parse_time(&history.observed_at)? - parse_time(begins)?).num_seconds();
        let expired = expired_at.map(|now| match before {
            // How much a source retains varies a little. Only a far shorter history has begun anew.
            Some(before) if seconds < before.seconds / 2 => Expired::BeganAnew,
            _ => Expired::Moving { since: now.to_rfc3339() },
        });
        Ok(Some(Self { begins: begins.clone(), seconds, expired }))
    }

    /// After an expiry, the oldest moment that a read starting now can rely on.
    pub(in crate::collector::fleet) fn survives(&self, now: DateTime<Utc>) -> Result<Option<DateTime<Utc>>> {
        let begins = parse_time(&self.begins)?;
        Ok(match &self.expired {
            None => None,
            Some(Expired::BeganAnew) => Some(begins),
            Some(Expired::Moving { since }) => {
                Some(begins + (now - parse_time(since)?).max(TimeDelta::zero()) + EXPIRY_MARGIN)
            }
        })
    }
}
