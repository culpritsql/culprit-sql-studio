//! Compose the shipped portable owners without depending on Core or any driver.

use culprit_model::{EngineId, EngineRefusal, PlanPolicy, Roster, RosterBuildError};

mod entries;
pub use entries::PLAN_REGISTRATIONS;
use entries::{BUILTIN_PROFILES, COMPARISON_ORDER};

#[cfg(test)]
mod schema;

/// The independent plan facet of a built-in engine. Codecs are installed separately.
pub struct PlanRegistration {
    pub id: &'static EngineId,
    pub policy: &'static PlanPolicy,
}

/// All shipped portable profiles in presentation order, regardless of installed drivers.
pub fn builtin_roster() -> Roster {
    Roster::new(BUILTIN_PROFILES.iter().copied(), COMPARISON_ORDER)
        .expect("generated built-in profile registration must be valid")
}

#[derive(Debug)]
pub enum BuiltinSubsetError {
    UnknownEngine(EngineRefusal),
    InvalidRoster(RosterBuildError),
}

/// Admit only the requested built-ins, in presentation order. Comparisons keep the complete built-in order.
pub fn builtin_subset(ids: &[EngineId]) -> Result<Roster, BuiltinSubsetError> {
    let builtin = builtin_roster();
    let mut profiles = ids
        .iter()
        .map(|id| builtin.resolve(id).map(|engine| engine.spec()).map_err(BuiltinSubsetError::UnknownEngine))
        .collect::<Result<Vec<_>, _>>()?;
    profiles.sort_by_key(|profile| {
        BUILTIN_PROFILES.iter().position(|entry| entry.id == profile.id).expect("profile came from the built-in roster")
    });
    Roster::new(profiles, COMPARISON_ORDER).map_err(BuiltinSubsetError::InvalidRoster)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cmp::Ordering;

    #[test]
    fn plan_registration_ids_follow_builtin_presentation_order() {
        let roster = builtin_roster();
        assert!(
            roster
                .engines()
                .map(|engine| engine.id())
                .eq(PLAN_REGISTRATIONS.iter().map(|registration| registration.id.clone()))
        );
    }

    #[test]
    fn disjoint_subsets_keep_the_builtin_orders() {
        let [first, second, third, ..] = PLAN_REGISTRATIONS else { panic!("at least three built-in profiles") };
        let left = builtin_subset(&[third.id.clone(), first.id.clone()]).unwrap();
        let right = builtin_subset(std::slice::from_ref(second.id)).unwrap();
        assert!(left.engines().map(|engine| engine.id()).eq([first.id.clone(), third.id.clone()]));
        assert!(right.engines().map(|engine| engine.id()).eq([second.id.clone()]));
        assert!(left.resolve(second.id).is_err());
        assert!(right.resolve(first.id).is_err());
        for rank in COMPARISON_ORDER.windows(2) {
            assert_eq!(left.compare(rank[0], rank[1]), Ordering::Less);
            assert_eq!(right.compare(rank[0], rank[1]), Ordering::Less);
        }
    }

    #[test]
    fn subset_rejects_duplicate_and_unknown_ids() {
        let id = PLAN_REGISTRATIONS[0].id;
        assert!(matches!(
            builtin_subset(&[id.clone(), id.clone()]),
            Err(BuiltinSubsetError::InvalidRoster(RosterBuildError::DuplicateId(_)))
        ));
        let unknown: EngineId = serde_json::from_str(r#""unlisted""#).unwrap();
        assert!(matches!(
            builtin_subset(&[unknown]),
            Err(BuiltinSubsetError::UnknownEngine(EngineRefusal::UnknownEngine { .. }))
        ));
        assert_eq!(builtin_subset(&[]).unwrap().engines().len(), 0);
    }
}
