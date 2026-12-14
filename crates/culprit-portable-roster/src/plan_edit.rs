use culprit_clickhouse_portable::plan::ClickHousePlanFacts;
use culprit_model::{EngineRefusal, Error, Result, plan::PlanWire, t};
use culprit_mssql_portable::plan::{MssqlCurrentTypeSchema, MssqlPlanFacts};
use culprit_yugabyte_portable::plan::YugabytePlanFacts;

use super::{AnyNativePlan, BuiltinPlan};

/// The built-in union’s typed companion accessors and atomic type-schema attachment.
pub trait BuiltinPlanExt: Sized {
    fn from_mssql_wire(plan: PlanWire<MssqlPlanFacts>) -> Result<Self>;
    fn from_postgres_wire(plan: PlanWire<culprit_postgres_portable::plan::OwnerFacts>) -> Result<Self>;
    fn from_yugabyte_wire(plan: PlanWire<YugabytePlanFacts>) -> Result<Self>;
    fn from_clickhouse_wire(plan: PlanWire<ClickHousePlanFacts>) -> Result<Self>;
    fn mssql_facts(&self) -> Option<&MssqlPlanFacts>;
    fn yugabyte_facts(&self) -> Option<&YugabytePlanFacts>;
    fn clickhouse_facts(&self) -> Option<&ClickHousePlanFacts>;
    fn set_current_type_schema(&mut self, schema: Option<Box<MssqlCurrentTypeSchema>>) -> Result<()>;
}

impl BuiltinPlanExt for BuiltinPlan {
    fn from_mssql_wire(plan: PlanWire<MssqlPlanFacts>) -> Result<Self> {
        if plan.engine_id() != &culprit_mssql_portable::ID {
            return Err(EngineRefusal::InvalidSource.into());
        }
        let (portable, native) = plan.into_parts();
        Self::from_parts(portable, native.map(|facts| AnyNativePlan::Mssql(Box::new(facts))))
    }

    fn from_postgres_wire(plan: PlanWire<culprit_postgres_portable::plan::OwnerFacts>) -> Result<Self> {
        if plan.engine_id() != &culprit_postgres_portable::ID {
            return Err(EngineRefusal::InvalidSource.into());
        }
        let (portable, _) = plan.into_parts();
        Self::new(portable)
    }

    fn from_yugabyte_wire(plan: PlanWire<YugabytePlanFacts>) -> Result<Self> {
        if plan.engine_id() != &culprit_yugabyte_portable::ID {
            return Err(EngineRefusal::InvalidSource.into());
        }
        let (portable, native) = plan.into_parts();
        Self::from_parts(portable, native.map(|facts| AnyNativePlan::Yugabyte(Box::new(facts))))
    }

    fn from_clickhouse_wire(plan: PlanWire<ClickHousePlanFacts>) -> Result<Self> {
        if plan.engine_id() != &culprit_clickhouse_portable::ID {
            return Err(EngineRefusal::InvalidSource.into());
        }
        let (portable, native) = plan.into_parts();
        Self::from_parts(portable, native.map(|facts| AnyNativePlan::ClickHouse(Box::new(facts))))
    }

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
        let facts = MssqlPlanFacts::with_current_type_schema(self.mssql_facts(), schema);
        self.set_native(facts.map(|facts| AnyNativePlan::Mssql(Box::new(facts))))
    }
}
