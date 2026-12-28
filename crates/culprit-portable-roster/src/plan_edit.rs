#[cfg(feature = "mssql")]
use culprit_model::{Error, Result, t};
#[cfg(feature = "mssql")]
use culprit_mssql_portable::plan::{MssqlCurrentTypeSchema, MssqlPlanFacts};
#[cfg(feature = "yugabyte")]
use culprit_yugabyte_portable::plan::YugabytePlanFacts;

#[cfg(feature = "mssql")]
use super::AnyNativePlan;
use super::BuiltinPlan;
#[cfg(any(feature = "mssql", feature = "yugabyte"))]
use super::plan_entries::Lift;

/// The built-in union’s typed companion accessors and atomic type-schema attachment.
pub trait BuiltinPlanExt: Sized {
    #[cfg(feature = "mssql")]
    fn mssql_facts(&self) -> Option<&MssqlPlanFacts>;
    #[cfg(feature = "yugabyte")]
    fn yugabyte_facts(&self) -> Option<&YugabytePlanFacts>;
    #[cfg(feature = "mssql")]
    fn set_current_type_schema(&mut self, schema: Option<Box<MssqlCurrentTypeSchema>>) -> Result<()>;
}

impl BuiltinPlanExt for BuiltinPlan {
    #[cfg(feature = "mssql")]
    fn mssql_facts(&self) -> Option<&MssqlPlanFacts> {
        super::plan_entries::MssqlLift::project(self.native()?)
    }

    #[cfg(feature = "yugabyte")]
    fn yugabyte_facts(&self) -> Option<&YugabytePlanFacts> {
        super::plan_entries::YugabyteLift::project(self.native()?)
    }

    #[cfg(feature = "mssql")]
    fn set_current_type_schema(&mut self, schema: Option<Box<MssqlCurrentTypeSchema>>) -> Result<()> {
        if self.engine_id() != &culprit_mssql_portable::ID {
            return Err(Error::invalid(t!("collection.invalid_source")));
        }
        let facts = MssqlPlanFacts::with_current_type_schema(self.mssql_facts(), schema);
        self.set_native(facts.map(|facts| AnyNativePlan::Mssql(Box::new(facts))))
    }
}
