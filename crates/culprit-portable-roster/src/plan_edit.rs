use culprit_model::{Error, Result, t};
use culprit_mssql_portable::plan::{MssqlCurrentTypeSchema, MssqlPlanFacts};
use culprit_yugabyte_portable::plan::YugabytePlanFacts;

use super::{AnyNativePlan, BuiltinPlan};

/// The built-in union’s typed companion accessors and atomic type-schema attachment.
pub trait BuiltinPlanExt: Sized {
    fn mssql_facts(&self) -> Option<&MssqlPlanFacts>;
    fn yugabyte_facts(&self) -> Option<&YugabytePlanFacts>;
    fn set_current_type_schema(&mut self, schema: Option<Box<MssqlCurrentTypeSchema>>) -> Result<()>;
}

impl BuiltinPlanExt for BuiltinPlan {
    fn mssql_facts(&self) -> Option<&MssqlPlanFacts> {
        match self.native()? {
            AnyNativePlan::Mssql(facts) => Some(facts),
            _ => None,
        }
    }

    fn yugabyte_facts(&self) -> Option<&YugabytePlanFacts> {
        match self.native()? {
            AnyNativePlan::Yugabyte(facts) => Some(facts),
            _ => None,
        }
    }

    fn set_current_type_schema(&mut self, schema: Option<Box<MssqlCurrentTypeSchema>>) -> Result<()> {
        if self.engine_id() != &culprit_mssql_portable::ID {
            return Err(Error::invalid(t!("collection.invalid_source")));
        }
        let facts = MssqlPlanFacts::with_current_type_schema(self.mssql_facts(), schema);
        self.set_native(facts.map(|facts| AnyNativePlan::Mssql(Box::new(facts))))
    }
}
