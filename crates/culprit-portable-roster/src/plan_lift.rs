use culprit_model::plan::{NativePlanFacts, PlanWire, PortablePlan};
use culprit_model::{EngineId, EngineOwners, EngineRefusal, OwnerVisitor, OwnerWalkResult, Result};

use super::{AnyNativePlan, BuiltinPlan};

/// A plan that its own engine finished, as one of the plans of all engines.
pub fn lift_plan<Own: NativePlanFacts>(plan: PlanWire<Own>) -> Result<BuiltinPlan>
where
    AnyNativePlan: From<Own>,
{
    let (portable, native) = plan.into_parts();
    BuiltinPlan::from_parts(portable, native.map(AnyNativePlan::from))
}

/// Check a portable tree even when it has no native companion. The owner hooks describe producer facts.
pub(super) fn validate_portable(plan: &PortablePlan) -> Result<()> {
    #[derive(EngineOwners)]
    #[engine_owners(api = culprit_model, validate = Claims::check_producers)]
    struct Claims<'a>(
        #[engine_owners(ignore = "this pass checks only the facts claimed by registered codecs")] &'a PortablePlan,
    );

    impl Claims<'_> {
        fn check_producers(&self, visitor: &mut OwnerVisitor<'_, EngineId>) -> OwnerWalkResult {
            visitor.in_owner(Some(self.0.engine.clone()), |visitor| claim_portable_owners(self.0, visitor))
        }
    }

    let claims = culprit_model::roster::collect_claims(&Claims(plan))?;
    culprit_model::roster::admit_claims(claims, |id| {
        if id == &plan.engine { Ok(()) } else { Err(EngineRefusal::InvalidSource) }
    })?;
    Ok(())
}

pub(super) fn claim_portable_owners(plan: &PortablePlan, visitor: &mut OwnerVisitor<'_, EngineId>) -> OwnerWalkResult {
    // Omitting a decoder cannot allow its producer-only fields to be smuggled into
    // another owner's portable plan. The common wire recognizes those fields even
    // without the producer; each installed owner remains responsible for their values.
    let fields = plan.producer_fields();
    macro_rules! claim {
        ($feature:literal, $owner:ident, $present:expr) => {
            #[cfg(feature = $feature)]
            $owner::plan::claim_portable_plan(&fields, visitor)?;
            #[cfg(not(feature = $feature))]
            if $present {
                return Err(culprit_model::OwnerWalkError::InvalidContext);
            }
        };
    }

    claim!("mssql", culprit_mssql_portable, fields.has_showplan_fields());
    claim!("postgres", culprit_postgres_portable, fields.has_heap_measurements());
    claim!("yugabyte", culprit_yugabyte_portable, fields.has_hash_columns());
    claim!("mysql", culprit_mysql_portable, fields.has_filesort_fields());
    claim!("sqlite", culprit_sqlite_portable, fields.has_automatic_index());
    #[cfg(not(any(feature = "postgres", feature = "yugabyte")))]
    if fields.has_json_explain_fields() {
        return Err(culprit_model::OwnerWalkError::InvalidContext);
    }
    // Temporary tables are shared evidence. The enclosing plan already claimed
    // its source. Neither decoder has an exclusive claim on this field.
    if fields.has_temporary_table() {
        visitor.check_context(|id| *id == crate::engine_ids::MYSQL || *id == crate::engine_ids::SQLITE)?;
    }
    Ok(())
}

#[cfg(all(test, feature = "plan-codecs", feature = "sqlite"))]
mod tests {
    use culprit_model::plan::{PortablePlan, Probe};

    use crate::{BuiltinPlan, PLAN_REGISTRATIONS};

    fn sqlite_scan() -> PortablePlan {
        let input = "QUERY PLAN\n`--SCAN example";
        let probe = Probe::new(input, input, input, input, true).unwrap();
        let owner = PLAN_REGISTRATIONS.iter().find(|entry| *entry.id == culprit_sqlite_portable::ID).unwrap();
        (owner.codecs[0].codec.unwrap()).parse(&probe, owner.policy).unwrap().plan
    }

    #[test]
    fn a_foreign_execution_mode_is_invalid_even_when_its_decoder_is_absent() {
        let mut plan = sqlite_scan();
        assert!(BuiltinPlan::new(plan.clone()).is_ok());
        plan.root.facts.estimated_execution_mode = Some(culprit_model::plan::PlanExecutionMode::Row);
        assert!(BuiltinPlan::new(plan).is_err());
    }

    #[test]
    fn a_temporary_table_does_not_override_an_exclusive_producer_field() {
        let mut plan = sqlite_scan();
        plan.root.facts.temporary_table = Some(culprit_model::plan::PlanTemporaryTableUse::Grouping);
        assert!(BuiltinPlan::new(plan.clone()).is_ok());
        plan.root.facts.filesort = Some(false);
        assert!(BuiltinPlan::new(plan).is_err());
    }

    #[cfg(feature = "all-engines")]
    #[test]
    fn an_automatic_index_cannot_be_attached_to_the_other_temporary_table_producer() {
        let mut plan = sqlite_scan();
        plan.root.facts.automatic_index =
            Some(culprit_model::plan::PlanAutomaticIndex { on_catalog_table: Some(true), columns: vec!["id".into()] });
        assert!(BuiltinPlan::new(plan.clone()).is_ok());
        plan.engine = culprit_mysql_portable::ID;
        assert!(BuiltinPlan::new(plan).is_err());
    }

    #[cfg(feature = "all-engines")]
    #[test]
    fn portable_producer_claims_are_checked_without_a_companion() {
        use culprit_model::plan::PlanTemporaryTableUse;

        let plan = sqlite_scan();
        let mut forged = plan.clone();
        forged.root.facts.temporary_table = Some(PlanTemporaryTableUse::Grouping);
        assert!(BuiltinPlan::new(forged.clone()).is_ok());
        forged.engine = culprit_mysql_portable::ID;
        assert!(BuiltinPlan::new(forged.clone()).is_ok());
        forged.engine = culprit_clickhouse_portable::ID;
        assert!(BuiltinPlan::new(forged).is_err());

        let mut family = plan;
        family.engine = culprit_yugabyte_portable::ID;
        family.facts.jit_time_ms = Some(10.0);
        assert!(BuiltinPlan::new(family.clone()).is_ok());
        family.root.facts.heap_fetches = Some(1.0);
        assert!(BuiltinPlan::new(family.clone()).is_err());
        family.engine = culprit_postgres_portable::ID;
        assert!(BuiltinPlan::new(family).is_ok());
    }
}
