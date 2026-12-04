use culprit_clickhouse_portable::plan::ClickHousePlanFacts;
use culprit_model::plan::NativePlanFacts;
use culprit_model::{Error, Result, t};
use culprit_mssql_portable::plan::{MssqlCurrentTypeSchema, MssqlPlanFacts};
use culprit_yugabyte_portable::plan::YugabytePlanFacts;

use super::{AnyNativePlan, BuiltinPlan};

/// The built-in union’s typed companion accessors and atomic type-schema attachment.
pub trait BuiltinPlanExt {
    fn mssql_facts(&self) -> Option<&MssqlPlanFacts>;
    fn yugabyte_facts(&self) -> Option<&YugabytePlanFacts>;
    fn clickhouse_facts(&self) -> Option<&ClickHousePlanFacts>;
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

    fn clickhouse_facts(&self) -> Option<&ClickHousePlanFacts> {
        match self.native()? {
            AnyNativePlan::ClickHouse(facts) => Some(facts),
            _ => None,
        }
    }

    fn set_current_type_schema(&mut self, schema: Option<Box<MssqlCurrentTypeSchema>>) -> Result<()> {
        if self.engine_id() != &culprit_mssql_portable::ID {
            return Err(Error::invalid(t!("collection.invalid_source")));
        }
        let mut facts = self.mssql_facts().cloned().unwrap_or_default();
        facts.current_type_schema = schema;
        let attachment = AnyNativePlan::Mssql(Box::new(facts));
        self.set_native((!attachment.is_empty()).then_some(attachment))
    }
}
