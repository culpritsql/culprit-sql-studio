//! Incidents that come and go. `culprit-checks` decides what is still the same one.
use super::{EpisodeHistory, HOURS_TO_NAME_THE_EARLIER};
use crate::{
    DiagnosticLifecycle, DiagnosticRecoveryProof,
    blocking::{LongRuns, WaitRecurrence},
};
use culprit_model::{UtcInstant, valid_digest, workload::family::StatementId};
use serde::{Deserialize, Serialize};
use ts_rs::TS;

/// So many statements whose incident has ended can still be named by a later one.
pub const MAX_ENDED_STATEMENTS: usize = 16;
/// The last pauses of an incident. How many there were is counted apart.
const MAX_PAUSES: usize = 8;
/// An ended incident that can come back stays in the checkpoint for so long after its last quiet hour. That is a day more
/// than it can use, because hours are read late.
pub const HOURS_TO_COME_BACK: i64 = 48;

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(tag = "kind", rename_all = "kebab-case", deny_unknown_fields)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
pub enum Recurrence {
    /// Single waits that polls see now and then.
    Wait(WaitRecurrence),
    /// The work of a statement that was over and started again.
    Statement(StatementRecurrence),
    /// Requests that took too long.
    Runs(LongRuns),
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, Default, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
pub struct StatementRecurrence {
    /// How often this incident was over and came back.
    pub times: u32,
    /// The last of these pauses, the newest at the end.
    pub pauses: Vec<StatementPause>,
    /// The last incident of the same statement that was over before this one began.
    pub earlier: Option<EndedStatement>,
}

/// From the first quiet hour to the hour in which the statement needed that much again.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
pub struct StatementPause {
    pub from: UtcInstant,
    pub until: UtcInstant,
}

/// The incident of a statement that is over.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
pub struct EndedStatement {
    pub id: String,
    /// The key of the diagnostic scope of its history.
    pub scope: String,
    pub statement: StatementId,
    pub last_seen_at: UtcInstant,
}

impl Recurrence {
    pub fn is_valid(&self) -> bool {
        match self {
            Self::Wait(seen) => seen.is_valid(),
            Self::Statement(returned) => returned.is_valid(),
            Self::Runs(runs) => runs.is_valid(),
        }
    }

    pub(super) fn statement(&self) -> Option<&StatementRecurrence> {
        match self {
            Self::Statement(returned) => Some(returned),
            Self::Wait(_) | Self::Runs(_) => None,
        }
    }
}

impl StatementRecurrence {
    fn is_valid(&self) -> bool {
        let kept = usize::try_from(self.times).map_or(MAX_PAUSES, |times| times.min(MAX_PAUSES));
        self.pauses.len() == kept
            && self.pauses.iter().all(|pause| pause.from < pause.until)
            && self.pauses.windows(2).all(|two| two[0].until < two[1].from)
            && (self.times > 0 || self.earlier.is_some())
            && self.earlier.as_ref().is_none_or(EndedStatement::is_valid)
    }

    fn after(mut self, pause: StatementPause) -> Self {
        if self.pauses.len() >= MAX_PAUSES {
            self.pauses.remove(0);
        }
        self.pauses.push(pause);
        Self { times: self.times.saturating_add(1), ..self }
    }
}

impl EndedStatement {
    fn is_valid(&self) -> bool {
        valid_digest(&self.id) && valid_digest(&self.scope)
    }
}

/// The oldest one goes when there are too many. An incident that ended again is the newest one.
pub(super) fn remember(ended: &mut Vec<EndedStatement>, one: EndedStatement) {
    ended.retain(|other| other.id != one.id);
    if ended.len() >= MAX_ENDED_STATEMENTS {
        ended.remove(0);
    }
    ended.push(one);
}

pub(crate) fn are_valid(ended: &[EndedStatement]) -> bool {
    ended.len() <= MAX_ENDED_STATEMENTS && ended.iter().all(EndedStatement::is_valid)
}

impl<Source, Signal, Report, Stages> EpisodeHistory<Source, Signal, Report, Stages> {
    /// How often the polls saw the wait that this is about, if it is one that comes and goes.
    pub fn seen_waits(&self) -> Option<&WaitRecurrence> {
        match self.recurrence.as_ref()? {
            Recurrence::Wait(seen) => Some(seen),
            Recurrence::Statement(_) | Recurrence::Runs(_) => None,
        }
    }

    /// The requests that this is about, if they only took too long.
    pub fn long_runs(&self) -> Option<&LongRuns> {
        match self.recurrence.as_ref()? {
            Recurrence::Runs(runs) => Some(runs),
            Recurrence::Wait(_) | Recurrence::Statement(_) => None,
        }
    }

    /// When the work of its statement last started again after a pause.
    pub fn came_back_at(&self) -> Option<&UtcInstant> {
        let returned = self.recurrence.as_ref().and_then(Recurrence::statement)?;
        returned.pauses.last().map(|pause| &pause.until)
    }

    /// The quiet hours that ended it. Only an incident with this proof can come back.
    pub fn quiet_hours(&self) -> Option<StatementPause> {
        match &self.recovery {
            Some(DiagnosticRecoveryProof::QuietHours { since, until, .. })
                if self.lifecycle == DiagnosticLifecycle::Resolved =>
            {
                Some(StatementPause { from: since.clone(), until: until.clone() })
            }
            _ => None,
        }
    }

    /// When it ended and for how many hours a later sample can still use it. It may come back, or a new incident may
    /// name it. `None` if it goes on, or if nobody needs it any more.
    fn used_after_its_end(&self) -> Option<(UtcInstant, i64)> {
        let not_followed = self.not_followed.as_ref().map(|ended| (ended.since.clone(), HOURS_TO_NAME_THE_EARLIER));
        not_followed.or_else(|| self.quiet_hours().map(|quiet| (quiet.until, HOURS_TO_COME_BACK)))
    }

    /// When it ended, if it has a place in the checkpoint nevertheless.
    pub(crate) fn ended_but_kept(&self) -> Option<UtcInstant> {
        self.used_after_its_end().map(|(ended, _)| ended)
    }

    /// Whether too many hours have gone by since it ended.
    pub(super) fn is_over_for_good(&self, at: &UtcInstant) -> bool {
        self.used_after_its_end()
            .is_some_and(|(ended, hours)| at.datetime() - ended.datetime() > chrono::TimeDelta::hours(hours))
    }

    /// What this incident says after a pause that ends with this time. `None` if it wasn't over by then.
    pub(super) fn returned(&self, until: &UtcInstant) -> Option<Recurrence> {
        let quiet = self.quiet_hours().filter(|quiet| quiet.until <= *until)?;
        let before = self.recurrence.as_ref().and_then(Recurrence::statement).cloned().unwrap_or_default();
        Some(Recurrence::Statement(before.after(StatementPause { from: quiet.from, until: until.clone() })))
    }
}

#[cfg(test)]
mod tests;
