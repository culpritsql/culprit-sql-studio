//! A case lists only a few of those who were the end of a wait at one look. If there were 160, it still has to say 160.
use super::{DerivedParticipants, DerivedRolesAt, DerivedWhen, HeldAmount};
use culprit_model::{Counter, derived_diagnosis::DerivedParticipantRole as Role};
use serde::{Deserialize, Serialize};
use ts_rs::TS;

/// Everybody who was the end of a wait at one look, counted before some of them had to go.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
pub struct DerivedEndCount {
    pub when: DerivedWhen,
    pub role: Role,
    pub count: u32,
    /// What all of them had of what ran short. `None` if that isn't known of each.
    pub together: Option<HeldAmount>,
    /// There were even more. The server has a list of its own, and that one ended at its limit.
    pub at_least: bool,
    /// Nobody of those who aren't listed had more. `None` if that isn't known.
    pub most_unlisted: Option<Counter>,
}

impl DerivedParticipants {
    /// How many who had this part at that look are listed.
    pub fn listed_at(&self, role: Role, when: &DerivedWhen) -> usize {
        let had = |at: &DerivedRolesAt| at.when == *when && at.roles.contains(&role);
        self.entries.iter().filter(|entry| entry.roles.iter().any(had)).count()
    }

    /// Whether the list and the count can be about the same look. If all of them are listed, the list says it already.
    pub fn lists_a_part_of(&self, counted: &DerivedEndCount) -> bool {
        let listed = self.listed_at(counted.role, &counted.when);
        counted.role.had_part()
            && counted.role != Role::IntermediateBlocker
            && listed > 0
            && usize::try_from(counted.count).is_ok_and(|count| count > listed)
            && counted.together.as_ref().is_none_or(HeldAmount::is_valid)
            && counted.most_unlisted.is_none_or(|most| counted.together.as_ref().is_some_and(|all| most <= all.amount))
    }
}

#[cfg(test)]
mod tests;
