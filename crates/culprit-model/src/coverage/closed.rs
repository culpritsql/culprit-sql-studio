//! What a scan is without because its login lacks a right. A server refuses each read for itself, so one missing right
//! can close twenty sources. A person wants to read that once.
use super::{Coverage, MissingRight, Source, SourceFailure, SourceState, same_source};
use crate::{
    Error, LocalizedText, SourceId, catalog_key,
    error::{DeclaredRight, Held, SourceRefusal},
    i18n::{Message, MessageValue},
    message,
};
use serde::{Deserialize, Serialize};
use ts_rs::TS;

/// Everything that one right keeps from this login.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, crate::EngineOwners)]
#[serde(deny_unknown_fields)]
#[engine_owners(api = crate)]
pub struct ClosedSources {
    pub right: MissingRight,
    pub sources: Vec<ClosedSource>,
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, crate::EngineOwners)]
#[serde(deny_unknown_fields)]
#[engine_owners(api = crate)]
pub struct ClosedSource {
    #[ts(type = "string")]
    pub source: SourceId,
    /// What it reads, for a person.
    pub reads: LocalizedText,
}

impl ClosedSources {
    /// The right, and everything that is missing without it.
    pub fn message(&self) -> Message {
        let reads: Vec<_> = self.sources.iter().map(|closed| closed.reads.message()).collect();
        let reads = Message::joined_list(&reads, catalog_key!("common.list.pair"));
        match self.right.names() {
            Some(right) => message!("model.source.closed", right = right, reads = reads),
            None => message!("model.source.closed_unknown", reads = reads),
        }
    }

    pub fn refresh_language(&mut self) {
        for closed in &mut self.sources {
            closed.reads.render();
        }
    }
}

/// A source that the server refused, before anybody knows which of its platforms' names for the right is the one here.
#[derive(Debug, Clone)]
pub(super) struct Refused {
    pub(super) source: Source,
    pub(super) right: RefusedRight,
}

impl Refused {
    /// Why the source, or a part of it, wasn't read.
    pub(super) fn reason(&self, platforms: &[&str]) -> Message {
        let reads = self.source.reads_message();
        match self.right.on(platforms).names() {
            Some(right) => message!("model.source.no_right_to_read", right = right, reads = reads),
            None => message!("model.source.no_permission_to_read", reads = reads),
        }
    }
}

#[derive(Debug, Clone)]
pub(super) enum RefusedRight {
    /// The refusal itself names it.
    Said(Vec<String>),
    /// The source does.
    Declared(&'static [DeclaredRight]),
}

impl RefusedRight {
    /// `None` if this error isn't about a right: it then says itself what was wrong.
    pub(super) fn of(needs: &'static [DeclaredRight], error: &Error) -> Option<Self> {
        let refusal = error.diagnostic().and_then(|diagnostic| diagnostic.refusal.as_ref());
        error.is_about_a_right().then(|| match refusal {
            Some(SourceRefusal::MissingRight { rights, .. }) => Self::Said(rights.clone()),
            _ => Self::Declared(needs),
        })
    }

    pub(super) fn has_a_name(&self) -> bool {
        match self {
            Self::Said(_) => true,
            Self::Declared(needs) => !needs.is_empty(),
        }
    }

    fn on(&self, platforms: &[&str]) -> MissingRight {
        match self {
            Self::Said(rights) => MissingRight::Named { rights: rights.clone() },
            Self::Declared(needs) => MissingRight::here(needs, platforms),
        }
    }
}

/// `source`, if it was read and its server may have left out rows without a word.
pub(super) fn unproven(source: &Source, state: SourceState) -> Option<Source> {
    (was_read(state) && source.needs.iter().any(|need| need.every_row.is_some())).then_some(*source)
}

/// Why the rows of a read may not be all of them, although the server didn't refuse it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HiddenRows {
    /// The login lacks this right.
    Lacks(&'static str),
    /// Nobody knows whether it has this right.
    NotKnown(&'static str),
}

impl HiddenRows {
    /// `None` if the login sees every row, or if a server on this platform refuses the read instead. `needs` is what the
    /// read declares, `held` what the login has of a right.
    pub fn of(needs: &[DeclaredRight], platforms: &[&str], held: impl Fn(&'static str) -> Held) -> Option<Self> {
        let declared =
            DeclaredRight::here(needs, platforms).or_else(|| needs.iter().find(|need| need.every_row.is_some()));
        let right = declared?.every_row?;
        match held(right) {
            Held::Yes => None,
            Held::No => Some(Self::Lacks(right)),
            Held::Lacks(other) => Some(Self::Lacks(other)),
            Held::NotKnown => Some(Self::NotKnown(right)),
        }
    }

    /// What the server would have refused if it did.
    pub fn failure(self) -> Option<SourceFailure> {
        match self {
            Self::Lacks(right) => Some(SourceFailure::missing(&[right])),
            Self::NotKnown(_) => None,
        }
    }

    pub fn unproven_right(self) -> Option<&'static str> {
        match self {
            Self::Lacks(_) => None,
            Self::NotKnown(right) => Some(right),
        }
    }

    pub fn message(self, source: &Source) -> Message {
        let reads = source.reads_message();
        match self {
            Self::Lacks(right) => {
                message!("model.source.no_right_to_read", right = MessageValue::name(right), reads = reads)
            }
            Self::NotKnown(right) => not_proven(right, reads),
        }
    }
}

pub(super) fn not_proven(right: &str, reads: Message) -> Message {
    message!("model.source.rows_not_proven", right = MessageValue::name(right), reads = reads)
}

fn was_read(state: SourceState) -> bool {
    matches!(state, SourceState::Collected | SourceState::Empty | SourceState::Partial)
}

impl Coverage {
    /// Some servers leave out the rows that a login may not see and say nothing. `held` is what this login has of a right,
    /// so one answer of the server serves every source of the scan. A source whose rows can be missing is partial. If a part
    /// of it failed too, it has both reasons: without the failure, the rows would still be missing.
    pub fn seen_with(mut self, held: impl Fn(&'static str) -> Held) -> Self {
        let mut seen: Vec<&str> = Vec::new();
        for source in std::mem::take(&mut self.unproven) {
            if seen.contains(&source.name) {
                continue;
            }
            seen.push(source.name);
            match HiddenRows::of(source.needs, self.platforms, &held) {
                None => {}
                Some(HiddenRows::Lacks(right)) => {
                    self.source_closed(&source, SourceState::Partial, RefusedRight::Said(vec![right.into()]));
                }
                Some(hidden @ HiddenRows::NotKnown(_)) => self.partial(&source, hidden.message(&source)),
            }
        }
        // What this said about them is the last word.
        self.unproven.clear();
        self
    }
}

/// The refused sources by their right, each in the order in which the scan asked for them.
pub(super) fn grouped(refused: &[Refused], platforms: &[&str]) -> Vec<ClosedSources> {
    let mut closed: Vec<ClosedSources> = Vec::new();
    for one in refused {
        // A source without a valid name has no outcome either.
        let Ok(source) = SourceId::parse(one.source.name) else { continue };
        let source = ClosedSource { source, reads: one.source.reads_message().into() };
        add(&mut closed, one.right.on(platforms), source);
    }
    closed
}

/// Two parts of a scan can meet the same missing right.
pub(super) fn merge(known: &mut Vec<ClosedSources>, later: Vec<ClosedSources>) {
    for ClosedSources { right, sources } in later {
        for source in sources {
            add(known, right.clone(), source);
        }
    }
}

/// This source is read again, and the new reading says for itself what it lacks.
pub(crate) fn forget(closed: &mut Vec<ClosedSources>, source: &str) {
    for one in closed.iter_mut() {
        one.sources.retain(|known| !same_source(&known.source, source));
    }
    closed.retain(|one| !one.sources.is_empty());
}

fn add(closed: &mut Vec<ClosedSources>, right: MissingRight, source: ClosedSource) {
    match closed.iter_mut().find(|known| known.right == right) {
        Some(known) if known.sources.iter().any(|other| same_source(&other.source, &source.source)) => {}
        Some(known) => known.sources.push(source),
        None => closed.push(ClosedSources { right, sources: vec![source] }),
    }
}

#[cfg(test)]
mod tests;
