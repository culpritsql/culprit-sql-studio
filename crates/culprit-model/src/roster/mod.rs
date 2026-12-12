//! An immutable set of admitted profiles and an independent comparison order.

use crate::{CheckSupport, Engine, EngineId, Profile};
use std::{
    cmp::Ordering,
    collections::{BTreeMap, BTreeSet},
};

mod value_admission;
pub use value_admission::{ValueAdmissionError, admit_claims, collect_claims};

pub type ResolveResult<T> = Result<T, EngineRefusal>;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EngineRefusal {
    UnknownEngine { tag: Box<str> },
    DriverNotInstalled { id: EngineId },
    ParserNotInstalled { id: EngineId },
    InvalidSource,
    DepthLimit,
}

impl EngineRefusal {
    pub fn unknown(tag: &str) -> Self {
        const MAX_TAG_CHARS: usize = 64;
        let tag = tag
            .chars()
            .take(MAX_TAG_CHARS)
            .filter(|&ch| {
                !ch.is_control()
                    && !matches!(
                        ch, '\\' | '\u{061c}' | '\u{200e}' | '\u{200f}'
                            | '\u{2028}'..='\u{202e}' | '\u{2066}'..='\u{2069}'
                    )
            })
            .collect();
        Self::UnknownEngine { tag }
    }
}

impl From<EngineRefusal> for crate::Error {
    fn from(refusal: EngineRefusal) -> Self {
        match refusal {
            EngineRefusal::UnknownEngine { tag } => {
                Self::invalid(crate::message!("engine.connection.unknown_engine")).with_hint(tag.into_string())
            }
            EngineRefusal::DriverNotInstalled { id } | EngineRefusal::ParserNotInstalled { id } => {
                Self::new(crate::ErrorCode::Unsupported, crate::message!("engine.plans.unrecognized.json"))
                    .with_hint(id.to_string())
            }
            EngineRefusal::InvalidSource | EngineRefusal::DepthLimit => crate::invalid_source(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RosterBuildError {
    DuplicateId(EngineId),
    MissingProduct(EngineId),
}

pub struct Roster {
    entries: Box<[Engine]>,
    comparison_rank: BTreeMap<EngineId, usize>,
}

impl Roster {
    /// Register the supplied profiles in presentation order. The comparison order may name uninstalled owners.
    /// An owner absent from the comparison order sorts after ranked IDs, by its raw tag.
    pub fn new(
        profiles: impl IntoIterator<Item = &'static Profile>,
        comparison_order: &[&EngineId],
    ) -> Result<Self, RosterBuildError> {
        let mut installed = BTreeSet::new();
        let entries = profiles
            .into_iter()
            .map(|profile| {
                if !installed.insert(profile.id) {
                    return Err(RosterBuildError::DuplicateId(profile.id.clone()));
                }
                if profile.products().is_empty() {
                    return Err(RosterBuildError::MissingProduct(profile.id.clone()));
                }
                Ok(Engine::from_profile(profile))
            })
            .collect::<Result<Box<[_]>, _>>()?;
        let mut comparison_rank = BTreeMap::new();
        for (rank, &id) in comparison_order.iter().enumerate() {
            if comparison_rank.insert(id.clone(), rank).is_some() {
                return Err(RosterBuildError::DuplicateId(id.clone()));
            }
        }
        Ok(Self { entries, comparison_rank })
    }

    pub fn resolve(&self, id: &EngineId) -> ResolveResult<Engine> {
        self.resolve_tag(id.as_str())
    }

    pub fn resolve_tag(&self, tag: &str) -> ResolveResult<Engine> {
        self.engines().find(|engine| engine.has_tag(tag)).ok_or_else(|| EngineRefusal::unknown(tag))
    }

    /// Admit each typed owner before interpreting native content or projecting it for display.
    pub fn admit_value<T: crate::EngineOwners<EngineId> + ?Sized>(&self, value: &T) -> Result<(), ValueAdmissionError> {
        value_admission::admit(self, value)
    }

    pub fn require(&self, id: &EngineId) -> crate::Result<Engine> {
        self.resolve(id).map_err(Into::into)
    }

    pub fn engines(&self) -> impl ExactSizeIterator<Item = Engine> + '_ {
        #[cfg(feature = "test-support")]
        crate::lookup_observer::roster();
        self.entries.iter().copied()
    }

    pub fn compare(&self, left: &EngineId, right: &EngineId) -> Ordering {
        let rank = |id: &EngineId| self.comparison_rank.get(id).copied().unwrap_or(usize::MAX);
        rank(left).cmp(&rank(right)).then_with(|| left.cmp(right))
    }

    pub fn engines_where(&self, applies: impl Fn(CheckSupport) -> bool) -> Vec<EngineId> {
        self.engines().filter(|engine| applies(engine.spec().check_support())).map(|engine| engine.id()).collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn comparison_uses_the_declared_order_and_then_the_raw_tag() {
        let first = EngineId::from_static("z-first");
        let second = EngineId::from_static("a-second");
        let lower = EngineId::from_static("b-unranked");
        let higher = EngineId::from_static("c-unranked");
        let roster = Roster::new([], &[&first, &second]).unwrap();
        assert_eq!(roster.compare(&first, &second), Ordering::Less);
        assert_eq!(roster.compare(&second, &lower), Ordering::Less);
        assert_eq!(roster.compare(&lower, &higher), Ordering::Less);
        assert_eq!(roster.engines().len(), 0);
        assert_eq!(Roster::new([], &[&first, &first]).err(), Some(RosterBuildError::DuplicateId(first)));
    }

    #[test]
    fn typed_owner_refusal_does_not_consult_an_uninstalled_profile() {
        let roster = Roster::new([], &[]).unwrap();
        let id = EngineId::from_static("fixture-owner");
        assert_eq!(roster.admit_value(&id), Err(ValueAdmissionError::Refused(EngineRefusal::unknown("fixture-owner"))));
    }
}
