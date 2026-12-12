//! Choose a unique definition read or a preceding, disjoint counter roster.
//! Ties stay ambiguous regardless of the order in which the originals arrived.
use chrono::{DateTime, Utc};
use culprit_model::{Result, parse_utc_instant};
use culprit_protocol::NativeReadContext;

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Companion {
    Definitions,
    PrecedingCounters,
}

struct Candidate {
    clock: DateTime<Utc>,
    position: Option<usize>,
}

impl Candidate {
    fn offer(slot: &mut Option<Self>, clock: DateTime<Utc>, position: usize, better: impl Fn(DateTime<Utc>) -> bool) {
        match slot {
            Some(best) if clock == best.clock => best.position = None,
            Some(best) if !better(best.clock) => {}
            _ => *slot = Some(Self { clock, position: Some(position) }),
        }
    }
}

pub struct CompanionSelection<'a> {
    primary: &'a NativeReadContext,
    kind: Companion,
    cutoff: DateTime<Utc>,
    earlier: Option<Candidate>,
    later: Option<Candidate>,
}

impl<'a> CompanionSelection<'a> {
    pub fn new(primary: &'a NativeReadContext, kind: Companion) -> Result<Self> {
        let cutoff = match kind {
            Companion::Definitions => parse_utc_instant(&primary.observed_until)?,
            Companion::PrecedingCounters => parse_utc_instant(&primary.observed_from)?,
        };
        Ok(Self { primary, kind, cutoff, earlier: None, later: None })
    }

    pub fn offer(&mut self, position: usize, candidate: &NativeReadContext) -> Result<()> {
        if !self.primary.same_local_database_owner(candidate)
            || self.primary.database_writable.is_none()
            || self.primary.database_writable != candidate.database_writable
        {
            return Ok(());
        }
        let until = parse_utc_instant(&candidate.observed_until)?;
        if until <= self.cutoff {
            Candidate::offer(&mut self.earlier, until, position, |best| until > best);
        } else if self.kind == Companion::Definitions {
            let from = parse_utc_instant(&candidate.observed_from)?;
            Candidate::offer(&mut self.later, from, position, |best| from < best);
        }
        Ok(())
    }

    pub fn selected(self) -> Option<usize> {
        self.earlier.or(self.later).and_then(|best| best.position)
    }
}
