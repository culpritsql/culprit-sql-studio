//! What makes the collector open a read that isn't on its schedule. An engine says which of its reads a case asks for,
//! and names every other one with the reason. A read that nobody asks for would look like a working investigation.
use crate::RecipePurpose;
use culprit_model::Result;
use std::collections::{BTreeMap, BTreeSet};

/// Names what can open a case on every engine, each of them once.
macro_rules! shared_triggers {
    ($($(#[$doc:meta])+ $trigger:ident,)+) => {
        /// What can open a case on every engine. What only one engine has says for itself what it asks.
        #[derive(Clone, Copy, Debug, PartialEq, Eq)]
        pub enum SharedTrigger {
            $($(#[$doc])+ $trigger,)+
        }

        impl SharedTrigger {
            pub const ALL: &'static [Self] = &[$(Self::$trigger,)+];
            pub const NAMES: &'static [&'static str] = &[$(stringify!($trigger),)+];

            /// The name of the variant, as for a trigger that only one engine has.
            pub fn name(self) -> &'static str {
                match self {
                    $(Self::$trigger => stringify!($trigger),)+
                }
            }
        }
    };
}

shared_triggers! {
    /// Sessions wait for a lock.
    LockWait,
    /// A request runs for long.
    LongRequest,
    /// A session waits until its client takes the result.
    ClientWait,
    /// The server ended a deadlock.
    Deadlock,
    /// The server's log has a failure that counts once, or the same one again and again.
    LoggedFailure,
    /// A statement needed far more of an hour than it usually does.
    HeavyStatement,
    /// Far more runs of a statement failed in an hour than usually.
    FailingStatement,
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

mod first_rows;
pub use first_rows::First;

/// Where the first row about a trouble comes from.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Opener {
    /// The read with this recipe ID, and which rows it brings if there are more than it may bring.
    Read(&'static str, First),
    /// The server's log file. Only an operator knows where it is.
    LogFile,
    /// No case of this kind is opened on this engine.
    Nothing { reason: &'static str },
}

impl Opener {
    fn read(self) -> Option<&'static str> {
        if let Self::Read(read, _) = self { Some(read) } else { None }
    }
}

/// Which of an engine's reads a case asks for.
#[derive(Clone, Copy)]
pub struct Questions {
    pub shared: fn(SharedTrigger) -> Asks,
    /// One list for each type of trigger that only this engine has.
    pub own: &'static [&'static [OwnTrigger]],
    /// Reads for an investigation that no case asks for, by the reason.
    pub unasked: &'static [(&'static str, &'static [&'static str])],
    /// The kinds of cases by what opens them. Each kind is here, and more than once if several reads can show it.
    pub opened_by: &'static [(Opener, &'static [&'static str])],
    /// Everything that the read with this recipe ID can send, for each version of its server that the engine knows. It
    /// shows whether the read does what `opened_by` says about it.
    pub statements: fn(recipe: &str) -> Result<Vec<String>>,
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
        opened_by: &[(
            Opener::Nothing { reason: "The collector looks for no trouble in this source." },
            SharedTrigger::NAMES,
        )],
        statements: |_| Ok(vec![]),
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

    /// Each kind of case that an opener can't open, together with that opener. `is_scheduled` says whether the collector
    /// starts a read by itself, and `is_answered` whether a case gets it when it asks. What only the answer to another case
    /// shows is opened too, as long as that case is.
    pub fn unopened(
        &self,
        is_scheduled: impl Fn(&str) -> bool,
        is_answered: impl Fn(&str) -> bool,
    ) -> Vec<(Opener, &'static str)> {
        let mut read: BTreeSet<_> =
            self.opened_by.iter().filter_map(|(opener, _)| opener.read()).filter(|read| is_scheduled(read)).collect();
        loop {
            let opened = |opener: &Opener| opener.read().is_some_and(|id| read.contains(id));
            let kinds = self.opened_by.iter().filter(|(opener, _)| opened(opener)).flat_map(|(_, kinds)| kinds.iter());
            let answers: Vec<_> = kinds
                .flat_map(|kind| self.asked_by(kind))
                .copied()
                .filter(|id| !read.contains(id) && is_answered(id))
                .collect();
            if answers.is_empty() {
                break;
            }
            read.extend(answers);
        }
        let is_missing = |opener: &Opener| match opener {
            Opener::Read(id, _) => !read.contains(id),
            Opener::LogFile => true,
            Opener::Nothing { .. } => false,
        };
        let missing = self.opened_by.iter().filter(|(opener, _)| is_missing(opener));
        missing.flat_map(|(opener, kinds)| kinds.iter().map(|kind| (*opener, *kind))).collect()
    }

    /// The reads that open a case which asks for this one.
    pub fn openers_of(&self, asked: &str) -> BTreeSet<&'static str> {
        let asks = |kinds: &[&str]| kinds.iter().any(|kind| self.asked_by(kind).contains(&asked));
        self.opened_by.iter().filter(|(_, kinds)| asks(kinds)).filter_map(|(opener, _)| opener.read()).collect()
    }

    /// What a case of this kind asks for.
    fn asked_by(&self, kind: &str) -> &'static [&'static str] {
        let shared = SharedTrigger::ALL.iter().find(|trigger| trigger.name() == kind).map(|one| (self.shared)(*one));
        let own = || self.own.iter().flat_map(|triggers| triggers.iter()).find(|(name, _)| *name == kind);
        shared.or_else(|| own().map(|(_, asks)| *asks)).map_or(&[], Asks::reads)
    }

    /// What is wrong with the list of what opens each kind of case.
    fn mistaken_openers(&self, registered: &[RegisteredRead<'_>]) -> Vec<String> {
        let own = self.own.iter().flat_map(|triggers| triggers.iter()).map(|(name, _)| *name);
        let kinds: BTreeSet<_> = SharedTrigger::NAMES.iter().copied().chain(own).collect();
        let mut mistakes = Vec::new();
        for kind in &kinds {
            let openers: Vec<_> =
                self.opened_by.iter().filter(|(_, opened)| opened.contains(kind)).map(|(opener, _)| opener).collect();
            if openers.is_empty() {
                mistakes.push(format!("{kind}: nothing says what opens such a case"));
            } else if openers.len() > 1 && openers.iter().any(|opener| matches!(opener, Opener::Nothing { .. })) {
                mistakes.push(format!("{kind}: a read opens it, and it is listed as never opened"));
            }
        }
        for (opener, opened) in self.opened_by {
            for unknown in opened.iter().filter(|kind| !kinds.contains(**kind)) {
                mistakes.push(format!("{unknown}: the engine has no such kind of case"));
            }
            if let Some(read) = opener.read()
                && !registered.iter().any(|known| known.id == read)
            {
                mistakes.push(format!("{read}: the engine registers no such read"));
            }
        }
        mistakes
    }

    /// What this declaration and the registered reads say differently. Empty if each investigation is asked for and
    /// approved, or says why not, and if each kind of case says what opens it.
    pub fn mistakes(&self, registered: &[RegisteredRead<'_>]) -> Vec<String> {
        let investigations: BTreeMap<_, _> = registered
            .iter()
            .filter(|read| read.purpose == RecipePurpose::Investigation)
            .map(|read| (read.id, read.approved))
            .collect();
        let excused: Vec<_> = self.unasked.iter().flat_map(|(_, reads)| reads.iter().copied()).collect();
        let asked: Vec<_> = self.asked().collect();
        let mut mistakes = self.mistaken_openers(registered);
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

#[cfg(test)]
mod tests;
