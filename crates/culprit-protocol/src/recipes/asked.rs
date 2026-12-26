//! What makes the collector open a read that isn't on its schedule. An engine says which of its reads a case asks for,
//! and names every other one with the reason. A read that nobody asks for would look like a working investigation.
use crate::RecipePurpose;
use std::collections::BTreeMap;

/// What can open a case on every engine. What only one engine has says for itself what it asks.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SharedTrigger {
    /// Sessions wait for a lock.
    LockWait,
    /// A request runs for long.
    LongRequest,
    /// A session waits until its client takes the result.
    ClientWait,
    /// The server ended a deadlock.
    Deadlock,
    /// A statement needed far more of an hour than it usually does.
    HeavyStatement,
    /// Far more runs of a statement failed in an hour than usually.
    FailingStatement,
}

impl SharedTrigger {
    pub const ALL: &'static [Self] = &[
        Self::LockWait,
        Self::LongRequest,
        Self::ClientWait,
        Self::Deadlock,
        Self::HeavyStatement,
        Self::FailingStatement,
    ];

    /// The name of the variant, as for a trigger that only one engine has.
    pub fn name(self) -> &'static str {
        match self {
            Self::LockWait => "LockWait",
            Self::LongRequest => "LongRequest",
            Self::ClientWait => "ClientWait",
            Self::Deadlock => "Deadlock",
            Self::HeavyStatement => "HeavyStatement",
            Self::FailingStatement => "FailingStatement",
        }
    }
}

/// What opened a case.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Trigger {
    Shared(SharedTrigger),
    /// Only one engine has it, and says at the trigger itself what it asks.
    Own(OwnTrigger),
}

impl Trigger {
    /// What kind of trouble opened the case. It never says anything about the database.
    pub fn name(self) -> &'static str {
        match self {
            Self::Shared(shared) => shared.name(),
            Self::Own((name, _)) => name,
        }
    }
}

/// What the collector asks the server about a case.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Asks {
    /// The reads with these recipe IDs, each as soon as it has the evidence that it needs.
    Reads(&'static [&'static str]),
    /// What opened the case is the whole story. Nothing on the server says more about it.
    OwnReport,
    /// This trouble also opens a case of the other kind, and that one asks.
    OtherCase(SharedTrigger),
    /// The server could say more, and nobody asks it.
    Nothing { reason: &'static str },
}

impl Asks {
    pub fn reads(self) -> &'static [&'static str] {
        match self {
            Self::Reads(reads) => reads,
            Self::OwnReport | Self::OtherCase(_) | Self::Nothing { .. } => &[],
        }
    }

    pub fn includes(self, recipe: &str) -> bool {
        self.reads().contains(&recipe)
    }
}

/// A trigger that only one engine has, by the name of its variant.
pub type OwnTrigger = (&'static str, Asks);

/// Which of an engine's reads a case asks for.
#[derive(Clone, Copy)]
pub struct Questions {
    pub shared: fn(SharedTrigger) -> Asks,
    /// One list for each type of trigger that only this engine has.
    pub own: &'static [&'static [OwnTrigger]],
    /// Reads for an investigation that no case asks for, by the reason.
    pub unasked: &'static [(&'static str, &'static [&'static str])],
}

/// A read as its engine registers it.
pub struct RegisteredRead<'a> {
    pub id: &'a str,
    pub purpose: RecipePurpose,
    /// Whether the engine's own safety policy admits it.
    pub approved: bool,
}

impl Questions {
    /// Of a source that the collector doesn't investigate.
    pub const NONE: Self = Self {
        shared: |_| Asks::Nothing { reason: "The collector investigates nothing in this source." },
        own: &[],
        unasked: &[],
    };

    pub fn of(&self, trigger: Trigger) -> Asks {
        match trigger {
            Trigger::Shared(shared) => (self.shared)(shared),
            Trigger::Own((_, asks)) => asks,
        }
    }

    /// Everything that a case can ask for.
    pub fn asked(&self) -> impl Iterator<Item = &'static str> {
        let shared = SharedTrigger::ALL.iter().map(|trigger| (self.shared)(*trigger));
        let own = self.own.iter().flat_map(|triggers| triggers.iter()).map(|(_, asks)| *asks);
        shared.chain(own).flat_map(Asks::reads).copied()
    }

    /// What this declaration and the registered reads say differently. Empty if each investigation is asked for and
    /// approved, or says why not.
    pub fn mistakes(&self, registered: &[RegisteredRead<'_>]) -> Vec<String> {
        let investigations: BTreeMap<_, _> = registered
            .iter()
            .filter(|read| read.purpose == RecipePurpose::Investigation)
            .map(|read| (read.id, read.approved))
            .collect();
        let excused: Vec<_> = self.unasked.iter().flat_map(|(_, reads)| reads.iter().copied()).collect();
        let asked: Vec<_> = self.asked().collect();
        let mut mistakes = Vec::new();
        for (read, approved) in &investigations {
            let mistake = match (asked.contains(read), excused.contains(read)) {
                (false, false) => "no case asks for it, and nothing says why",
                (true, true) => "a case asks for it, and it is listed as not asked for",
                (true, false) if !approved => "a case asks for it, and nobody has approved its cost",
                _ => continue,
            };
            mistakes.push(format!("{read}: {mistake}"));
        }
        for read in asked.iter().chain(&excused) {
            if !investigations.contains_key(read) {
                mistakes.push(format!("{read}: the engine registers no such investigation"));
            }
        }
        for trigger in SharedTrigger::ALL {
            if let Asks::OtherCase(other) = (self.shared)(*trigger)
                && (self.shared)(other).reads().is_empty()
            {
                mistakes.push(format!("{trigger:?}: the case that it leaves its questions to asks nothing"));
            }
        }
        mistakes
    }
}

/// Declares for each variant of a trigger what it asks. A new variant doesn't compile without its row.
#[macro_export]
macro_rules! asks {
    ($trigger:ty { $($variant:ident => $asks:expr),+ $(,)? }) => {
        impl $trigger {
            pub const ASKS: &'static [$crate::recipes::OwnTrigger] = &[$((stringify!($variant), $asks)),+];

            /// What the collector asks about a case that this opened.
            pub fn asks(&self) -> $crate::recipes::Asks {
                let (_, asks) = self.own_trigger();
                asks
            }

            pub fn own_trigger(&self) -> $crate::recipes::OwnTrigger {
                match self { $(Self::$variant { .. } => (stringify!($variant), $asks)),+ }
            }
        }
    };
}

#[cfg(test)]
mod tests;
