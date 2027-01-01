//! What makes the collector open a read that isn't on its schedule. An engine says which of its reads a case asks for,
//! and names every other one with the reason. A read that nobody asks for would look like a working investigation.
use crate::RecipePurpose;
use culprit_model::Result;
use std::collections::{BTreeMap, BTreeSet};

/// Names what can open a case on every engine, each of them once.
macro_rules! shared_triggers {
    ($($(#[$doc:meta])+ $trigger:ident,)+) => {
        /// What can open a case on every engine. What only one engine has says for itself what opens it and what it asks.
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

/// What a kind of case has to do with the reads of its engine.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CaseReads {
    /// What can show it first.
    pub opened_by: &'static [Opener],
    pub asks: Asks,
}

/// A kind of case that only one engine has, by the name of its trigger.
pub type OwnCase = (&'static str, CaseReads);

mod first_rows;
pub use first_rows::First;

/// Where the first row about a trouble comes from.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Opener {
    /// The read with this recipe ID, and which rows it brings if there are more than it may bring.
    Read(&'static str, First),
    /// The server's log file. Only an operator knows where it is. If a read brings the same log, the case has that one too.
    LogFile,
    /// The engine doesn't have this trouble, or nothing on its server shows it.
    Nothing { reason: &'static str },
}

impl Opener {
    fn read(self) -> Option<&'static str> {
        if let Self::Read(read, _) = self { Some(read) } else { None }
    }

    pub fn opens_nothing(self) -> bool {
        matches!(self, Self::Nothing { .. })
    }
}

/// Which of an engine's reads a case asks for.
#[derive(Clone, Copy)]
pub struct Questions {
    pub shared: fn(SharedTrigger) -> CaseReads,
    /// One list for each type of trigger that only this engine has.
    pub own: &'static [&'static [OwnCase]],
    /// Reads for an investigation that no case asks for, by the reason.
    pub unasked: &'static [(&'static str, &'static [&'static str])],
    /// Every read of the engine. It shows whether a read does what an [`Opener`] says about it.
    pub sent: fn() -> Result<Vec<SentByRead>>,
}

/// Everything that the read with this recipe ID can send, for each version of its server that the engine knows.
pub struct SentByRead {
    pub id: &'static str,
    pub statements: Vec<String>,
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
        shared: |_| CaseReads {
            opened_by: &[Opener::Nothing { reason: "The collector looks for no trouble in this source." }],
            asks: Asks::Nothing { reason: "The collector investigates nothing in this source." },
        },
        own: &[],
        unasked: &[],
        sent: || Ok(vec![]),
    };

    pub fn of(&self, trigger: Trigger) -> Asks {
        match trigger {
            Trigger::Shared(shared) => (self.shared)(shared).asks,
            Trigger::Own((_, asks)) => asks,
        }
    }

    /// Every kind of case that the engine can have.
    fn cases(&self) -> impl Iterator<Item = OwnCase> {
        let shared = SharedTrigger::ALL.iter().map(|trigger| (trigger.name(), (self.shared)(*trigger)));
        shared.chain(self.own.iter().flat_map(|cases| cases.iter()).copied())
    }

    /// Everything that a case can ask for.
    pub fn asked(&self) -> impl Iterator<Item = &'static str> {
        self.cases().flat_map(|(_, case)| case.asks.reads()).copied()
    }

    /// Each opener together with the kind of case that says it.
    fn openers(&self) -> impl Iterator<Item = (Opener, &'static str)> {
        self.cases().flat_map(|(kind, case)| case.opened_by.iter().map(move |opener| (*opener, kind)))
    }

    /// The reads that can show a case first, each with the kinds that it shows.
    pub fn opening_reads(&self) -> BTreeMap<&'static str, BTreeSet<&'static str>> {
        let mut reads = BTreeMap::<_, BTreeSet<_>>::new();
        for (opener, kind) in self.openers() {
            if let Some(read) = opener.read() {
                reads.entry(read).or_default().insert(kind);
            }
        }
        reads
    }

    /// Each kind of case that an opener can't open, together with that opener. `is_scheduled` says whether the collector
    /// starts a read by itself, and `is_answered` whether a case gets it when it asks. What only the answer to another case
    /// shows is opened too, as long as that case is.
    pub fn unopened(
        &self,
        is_scheduled: impl Fn(&str) -> bool,
        is_answered: impl Fn(&str) -> bool,
    ) -> Vec<(Opener, &'static str)> {
        let mut read: BTreeSet<_> = self.opening_reads().into_keys().filter(|read| is_scheduled(read)).collect();
        loop {
            let is_read = |opener: &Opener| opener.read().is_some_and(|id| read.contains(id));
            let opened = self.cases().filter(|(_, case)| case.opened_by.iter().any(is_read));
            let answers: Vec<_> = opened
                .flat_map(|(_, case)| case.asks.reads())
                .copied()
                .filter(|id| !read.contains(id) && is_answered(id))
                .collect();
            if answers.is_empty() {
                break;
            }
            read.extend(answers);
        }
        let is_read = |opener: &Opener| opener.read().is_some_and(|id| read.contains(id));
        let is_missing = |case: &CaseReads, opener: &Opener| match opener {
            Opener::Read(..) => !is_read(opener),
            Opener::LogFile => !case.opened_by.iter().any(is_read),
            Opener::Nothing { .. } => false,
        };
        let missing = |(kind, case): OwnCase| {
            let of_the_case = case.opened_by.iter().filter(move |opener| is_missing(&case, opener));
            of_the_case.map(move |opener| (*opener, kind)).collect::<Vec<_>>()
        };
        self.cases().flat_map(missing).collect()
    }

    /// The reads that open a case which asks for this one.
    pub fn openers_of(&self, asked: &str) -> BTreeSet<&'static str> {
        let asking = self.cases().filter(|(_, case)| case.asks.includes(asked));
        asking.flat_map(|(_, case)| case.opened_by).filter_map(|opener| opener.read()).collect()
    }

    /// What is wrong with what is said to open each kind of case.
    fn mistaken_openers(&self, registered: &[RegisteredRead<'_>]) -> Vec<String> {
        let mut mistakes = Vec::new();
        for (kind, CaseReads { opened_by, .. }) in self.cases() {
            if opened_by.is_empty() {
                mistakes.push(format!("{kind}: nothing says what opens such a case"));
            } else if opened_by.len() > 1 && opened_by.iter().any(|opener| opener.opens_nothing()) {
                mistakes.push(format!("{kind}: a read opens it, and it also says that nothing does"));
            }
            // Whoever writes this knows of a list that nobody has checked, and no list of exceptions may hide that.
            let unchecked = opened_by.iter().filter(|opener| {
                matches!(opener, Opener::Read(_, First::All(says) | First::Anywhere(says)) if says.starts_with("Nobody has"))
            });
            mistakes.extend(unchecked.map(|opener| format!("{kind}: say which rows are missing, not {opener:?}")));
        }
        for read in self.opening_reads().keys().filter(|read| !registered.iter().any(|known| known.id == **read)) {
            mistakes.push(format!("{read}: the engine registers no such read"));
        }
        mistakes
    }

    /// What this declaration and the registered reads say differently. Empty if each investigation is asked for and
    /// approved, or says why not, and if each kind of case says what opens it.
    pub fn mistakes(&self, registered: &[RegisteredRead<'_>]) -> Vec<String> {
        let investigations: BTreeMap<_, _> = registered
            .iter()
            .filter(|read| read.purpose.serves(RecipePurpose::Investigation))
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
            if let Asks::OtherCase(other) = (self.shared)(*trigger).asks
                && (self.shared)(other).asks.reads().is_empty()
            {
                mistakes.push(format!("{trigger:?}: the case that it leaves its questions to asks nothing"));
            }
        }
        mistakes
    }
}

#[cfg(test)]
mod tests;
