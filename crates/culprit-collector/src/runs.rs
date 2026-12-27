//! How often the collector has started lately, and how its last run ended. One that starts again and again loses the
//! history that it had no time to read, although each start alone looks healthy.
use crate::{
    ending::{Ended, Ending},
    failing::rule_of,
};
use culprit_model::Error;
use serde::{Deserialize, Serialize};

const HOUR_MS: i64 = 60 * 60_000;
/// Somebody who changes the configuration needs two or three starts.
const OFTEN: usize = 4;
/// One every fifteen seconds. More are no news.
const MAX_STARTS: usize = 240;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum EndReason {
    Stopped,
    OwnerLost,
    JournalBroken,
    WorkUnconfirmed,
    /// It never began to work, because somebody stopped it, it was killed or something failed.
    StartUnfinished,
    /// The process was killed, or it couldn't write down why it ended.
    Unknown,
}
impl EndReason {
    pub const ALL: [Self; 6] = [
        Self::Stopped,
        Self::OwnerLost,
        Self::JournalBroken,
        Self::WorkUnconfirmed,
        Self::StartUnfinished,
        Self::Unknown,
    ];
    pub fn word(self) -> &'static str {
        match self {
            Self::Stopped => "stopped",
            Self::OwnerLost => "owner-lost",
            Self::JournalBroken => "journal-broken",
            Self::WorkUnconfirmed => "work-unconfirmed",
            Self::StartUnfinished => "start-unfinished",
            Self::Unknown => "unknown",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct End {
    pub reason: EndReason,
    /// The place in the code that reported the error.
    pub rule: Option<String>,
}
impl End {
    fn bare(reason: EndReason) -> Self {
        Self { reason, rule: None }
    }
    pub fn of<T>(result: &Result<T, Ended>) -> Self {
        let Err(ended) = result else { return Self::bare(EndReason::Stopped) };
        let reason = match ended.ending() {
            Some(Ending::OwnerLost) => EndReason::OwnerLost,
            Some(Ending::JournalBroken) => EndReason::JournalBroken,
            Some(Ending::WorkUnconfirmed) => EndReason::WorkUnconfirmed,
            None => EndReason::StartUnfinished,
        };
        Self { reason, rule: Some(rule_of(ended.error())) }
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
enum Phase {
    #[default]
    Over,
    Starting {
        /// Where its last try failed.
        rule: Option<String>,
    },
    Running,
}

/// It outlives a restart, so each start learns about the ones before it.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Runs {
    starts_ms: Vec<i64>,
    phase: Phase,
    last_end: Option<End>,
}
impl Runs {
    /// A start can take several tries. All of them have the time at which the process began.
    pub fn starts(&mut self, began_ms: i64) {
        if matches!(self.phase, Phase::Starting { .. }) && self.starts_ms.last() == Some(&began_ms) {
            return;
        }
        match std::mem::take(&mut self.phase) {
            Phase::Over => {}
            Phase::Starting { rule } => self.last_end = Some(End { reason: EndReason::StartUnfinished, rule }),
            Phase::Running => self.last_end = Some(End::bare(EndReason::Unknown)),
        }
        self.starts_ms.retain(|start| start.abs_diff(began_ms) < HOUR_MS.unsigned_abs());
        self.starts_ms.push(began_ms);
        let too_many = self.starts_ms.len().saturating_sub(MAX_STARTS);
        self.starts_ms.drain(..too_many);
        self.phase = Phase::Starting { rule: None };
    }
    /// The next start names the place, unless another try of this one gets further.
    pub fn start_failed(&mut self, error: &Error) {
        if let Phase::Starting { rule } = &mut self.phase {
            *rule = Some(rule_of(error));
        }
    }
    pub fn runs(&mut self) {
        self.phase = Phase::Running;
    }
    pub fn ends(&mut self, end: End) {
        (self.phase, self.last_end) = (Phase::Over, Some(end));
    }
    pub fn starts_within_an_hour(&self, now_ms: i64) -> usize {
        self.starts_ms.iter().filter(|start| start.abs_diff(now_ms) < HOUR_MS.unsigned_abs()).count()
    }
    /// The number of starts, if they are too many to be on purpose.
    pub fn starts_too_often(&self, now_ms: i64) -> Option<usize> {
        Some(self.starts_within_an_hour(now_ms)).filter(|starts| *starts >= OFTEN)
    }
    /// How the run before this one ended. None if this is the first one that anybody knows of.
    pub fn last_end(&self) -> Option<&End> {
        self.last_end.as_ref()
    }
}

#[cfg(test)]
mod tests;
