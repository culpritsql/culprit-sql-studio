//! The replay scope binds an original's recorded owner to its installed policy.
use culprit_model::{Engine, EngineId, Result, Roster};

#[derive(Clone, Copy)]
pub struct RetainedAccess<'a> {
    owner: Engine,
    roster: &'a Roster,
}

impl<'a> RetainedAccess<'a> {
    pub fn resolve(roster: &'a Roster, owner: &EngineId) -> Result<Self> {
        Ok(Self { owner: roster.require(owner)?, roster })
    }

    pub fn owner(self) -> Engine {
        self.owner
    }

    pub fn roster(self) -> &'a Roster {
        self.roster
    }
}
