//! How much of what ran short somebody had. Without it, 300 MB and 3 MB of the same memory look alike.
use super::{DerivedParticipant, DerivedParticipantStatement, DerivedStatementSupport, utc};
use culprit_model::Counter;
use serde::{Deserialize, Serialize};
use ts_rs::TS;

/// The part that a participant had of what ran short.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(tag = "kind", content = "data", rename_all = "kebab-case", deny_unknown_fields)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
pub enum DerivedHolding {
    /// It had some of it, and nothing says how much.
    NotMeasured,
    Measured(HeldAmount),
    /// The server says how much it had. That it was part of what ran short follows from something else that the server says,
    /// so it's likely and not proven.
    Concluded(HeldAmount),
    /// It was at work on the object that the trouble is about, at the time of the trouble. An open transaction that writes to
    /// the same table is one example. Nothing says that it was this one, so it's likely and not proven.
    OnAffectedObject,
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
pub struct HeldAmount {
    pub amount: Counter,
    /// All that there was of it, for everybody together. `None` if it wasn't read, or doesn't fit the amount.
    pub total: Option<Counter>,
    pub unit: HeldUnit,
}

#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
pub enum HeldUnit {
    Bytes,
    /// Threads that run requests. The total counts those of all requests that were checked, not all that a server can have.
    Workers,
}

/// Those who had so little of what ran short, beside others who had much more, that none of them stands out.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
pub struct DerivedSmallHolders {
    pub observed_at: String,
    pub holders: u32,
    /// Nobody of them had more.
    pub most_each: Counter,
    pub together: HeldAmount,
}

impl HeldAmount {
    /// A server counts the parts and the whole one after the other. A whole that is smaller than its part says nothing.
    pub fn new(amount: Counter, total: Option<Counter>, unit: HeldUnit) -> Self {
        Self { amount, total: total.filter(|total| *total >= amount), unit }
    }

    /// The part of all that there was, from 0 to 1.
    pub fn ratio(&self) -> Option<f64> {
        let total = self.total.filter(|total| total.get() > 0)?;
        Some(self.amount.get() as f64 / total.get() as f64)
    }

    pub(super) fn is_valid(&self) -> bool {
        self.total.is_none_or(|total| total >= self.amount)
    }
}

impl DerivedHolding {
    pub fn measured(&self) -> Option<&HeldAmount> {
        match self {
            Self::NotMeasured | Self::OnAffectedObject => None,
            Self::Measured(held) | Self::Concluded(held) => Some(held),
        }
    }

    pub(super) fn is_valid(&self) -> bool {
        self.measured().is_none_or(HeldAmount::is_valid)
    }
}

impl DerivedSmallHolders {
    pub(super) fn is_valid(&self) -> bool {
        utc(&self.observed_at) && self.holders > 0 && self.most_each <= self.together.amount && self.together.is_valid()
    }
}

impl DerivedParticipant {
    /// All that speaks against it is that it was at work on the object that the trouble is about.
    pub fn was_only_at_affected_object(&self) -> bool {
        let mut held = self.sightings.iter().filter_map(|seen| seen.held.as_ref()).peekable();
        held.peek().is_some() && held.all(|held| *held == DerivedHolding::OnAffectedObject)
    }

    /// It had a part of what ran short at the look that shows it. Whoever says so also says how much that was, or that
    /// nothing measures it.
    pub fn holding(mut self, held: DerivedHolding) -> Self {
        for seen in &mut self.sightings {
            seen.held = Some(held.clone());
        }
        self
    }

    /// Nobody can compare a holder if the case is silent about how much it had.
    pub(super) fn says_how_much_it_held(&self) -> bool {
        let reasons = self.statements.iter().filter_map(|known| match known {
            DerivedParticipantStatement::Supported { support, .. } => Some(support),
            _ => None,
        });
        let held = reasons.flatten().filter(|reason| reason.why == DerivedStatementSupport::HeldScarceResource);
        held.flat_map(|reason| &reason.relations).all(|relation| {
            let mut then = self.sightings.iter().filter(|seen| relation.when.is_look_at(&seen.observed_at));
            then.all(|seen| seen.held.is_some())
        })
    }
}

#[cfg(test)]
mod tests;
