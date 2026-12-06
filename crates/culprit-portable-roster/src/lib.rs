//! Compose the shipped portable owners without depending on Core or any driver.

use culprit_model::{EngineId, EngineRefusal, Roster, RosterBuildError};

mod entries;
use entries::{BUILTIN_PROFILES, COMPARISON_ORDER};

#[cfg(test)]
mod schema;

mod plan_edit;
mod plan_entries;
mod plan_lift;
pub use culprit_model::plan::PlanRegistration;
pub use plan_entries::{AnyNativePlan, BuiltinPlan, BuiltinPlanExt, ExtendedEventsBatch, PLAN_REGISTRATIONS};

/// Recognize a pasted file connection before the selected workspace admits its owner.
pub fn file_connections() -> impl Iterator<Item = (&'static EngineId, &'static culprit_model::profile::FileConnection)>
{
    BUILTIN_PROFILES.iter().filter_map(|profile| profile.connection.connect.file.map(|file| (profile.id, file)))
}

/// Look up a built-in portable profile by engine ID without issuing an admission handle.
pub fn profile_for_id(id: &EngineId) -> Option<&'static culprit_model::Profile> {
    BUILTIN_PROFILES.iter().copied().find(|profile| profile.id == id)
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

impl std::fmt::Display for BuiltinSubsetError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::UnknownEngine(refusal) => std::fmt::Display::fmt(&culprit_model::Error::from(refusal.clone()), f),
            Self::InvalidRoster(RosterBuildError::DuplicateId(id)) => write!(f, "duplicate engine id: {id}"),
        }
    }
}

impl std::error::Error for BuiltinSubsetError {}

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
        assert_eq!(roster.engines().len(), PLAN_REGISTRATIONS.len());
        for (engine, registration) in roster.engines().zip(PLAN_REGISTRATIONS) {
            let from_profile = engine.plan_policy();
            let narrow = registration.policy;
            assert_eq!(registration.id, from_profile.id);
            assert_eq!(narrow.id, from_profile.id);
            assert!(std::ptr::eq(narrow.plan, from_profile.plan));
            assert!(std::ptr::eq(narrow.grammar, from_profile.grammar));
            assert!(std::ptr::eq(narrow.products, from_profile.products));
            assert_eq!(narrow.label, from_profile.label);
            assert_eq!(narrow.native_plan_extension, from_profile.native_plan_extension);
            assert_eq!(narrow.preserves_generated_index_name_case, from_profile.preserves_generated_index_name_case);
            assert_eq!(narrow.requires_sharding_for_index_catalog, from_profile.requires_sharding_for_index_catalog);
            assert_eq!(narrow.read_unit, from_profile.read_unit);
            assert_eq!(narrow.read_per_run_key, from_profile.read_per_run_key);
            assert_eq!(narrow.monitoring_relations, from_profile.monitoring_relations);
            assert_eq!(narrow.system_databases, from_profile.system_databases);
        }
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
    fn test_owned_engine_admits_its_wire_claim_in_only_its_own_roster() {
        static ID: EngineId = EngineId::from_static("test-engine");
        let shipped = builtin_roster();
        let base = shipped.engines().next().unwrap();
        let profile = Box::leak(Box::new(culprit_model::Profile { id: &ID, debug_name: "TestEngine", ..*base.spec() }));
        let other = Roster::new([&*profile], &[&ID]).unwrap();

        let decoded: EngineId = serde_json::from_str(r#""test-engine""#).unwrap();
        let owner = other.resolve(&decoded).unwrap();
        assert!(std::ptr::eq(owner.spec(), profile));
        assert_eq!(owner.id(), decoded);
        assert!(shipped.resolve(&decoded).is_err());
        assert!(other.resolve(&base.id()).is_err());
        assert!(other.admit_value(std::slice::from_ref(&decoded)).is_ok());
        assert!(shipped.admit_value(std::slice::from_ref(&decoded)).is_err());
        assert!(matches!(
            Roster::new([&*profile, &*profile], &[&ID]),
            Err(RosterBuildError::DuplicateId(id)) if id == ID
        ));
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
