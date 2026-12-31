//! What a server hides about itself, as the sources of one read say it.
use super::Context;
use culprit_model::{NativeActivityIdentity, Result, StateSourceCoverage, UnplacedAnswer, coverage::HiddenStart};
use culprit_protocol::SourcePartition;

/// Nothing in it for a server that says which run of it answered.
#[derive(Clone, Default)]
pub struct HiddenServer {
    /// Only the start is hidden. Every row is there, and its sessions can be followed.
    start: Option<HiddenStart>,
    /// Nobody knows which run of which copy this is, so the rows count for their own time only.
    place: Option<UnplacedAnswer>,
}

impl HiddenServer {
    /// For a server whose rows aren't about sessions and say themselves when they happened.
    pub fn without_its_start(answer: UnplacedAnswer) -> Self {
        Self { start: Some(HiddenStart { answer, ran_since: None }), place: None }
    }

    /// For a server whose rows count for their own time only. `None` if it says which run of it answered.
    pub fn of_unknown_run(place: Option<UnplacedAnswer>) -> Self {
        Self { start: None, place }
    }

    pub fn start(&self) -> Option<&HiddenStart> {
        self.start.as_ref()
    }

    /// For a read that says it with its rows. The start comes first, because the rows can still be followed then.
    pub fn into_parts(self) -> (Option<Box<HiddenStart>>, Option<Box<UnplacedAnswer>>) {
        let place = self.place.filter(|_| self.start.is_none());
        (self.start.map(Box::new), place.map(Box::new))
    }

    pub fn mark(&self, source: StateSourceCoverage) -> StateSourceCoverage {
        let has_rows = source.complete_scope || source.records > 0;
        match &self.start {
            Some(start) if has_rows => source.with_hidden_start(Some(start.clone())),
            Some(_) => source,
            None => source.of_unknown_run(self.place.as_ref()),
        }
    }
}

impl Context {
    /// What a read hides that went from here to `after`, named these sessions and saves this partition.
    pub fn hides(
        &self,
        after: &Self,
        sessions: &[&NativeActivityIdentity],
        saved: &SourcePartition,
    ) -> Result<HiddenServer> {
        let place = if saved.is_qualified() { None } else { self.unplaced() };
        Ok(HiddenServer { start: self.hidden_start(after, sessions)?, place })
    }
}
