//! Stored plans carry a prepared view. Ad-hoc SQL must first be admitted by the selected engine.

use super::{
    Disclosed, ToolRead, ToolResult,
    arguments::{EngineAdmission, PlanSelector},
    view,
};
use culprit_model::{Result, disclosure::SqlDisclosure};
use culprit_portable_roster::BuiltinPlan;
use culprit_workspace::PreparedPlan;
use serde_json::Value;

impl ToolRead<'_> {
    pub(super) fn prepared_plan(&self, result: Result<PreparedPlan>) -> ToolResult<Disclosed<Value>> {
        let plan = self.authorized(result)?;
        Ok(self.disclose(|policy| view::prepared_plan(&plan, policy))?)
    }

    pub(super) async fn plan_insights(
        &self,
        selector: PlanSelector,
        admitted: EngineAdmission,
    ) -> ToolResult<Disclosed<Value>> {
        match selector {
            PlanSelector::Saved { id, plan } => {
                let plan = self.read.query_plan(&id, plan.as_deref()).await;
                let plan = self.authorized(plan)?;
                Ok(self.disclose(|policy| view::prepared_plan_insights(&plan, policy))?)
            }
            PlanSelector::Sql(text) => {
                let (plan, policy) = self.estimated_plan(&text, &[], admitted).await?;
                let view = self.server.ws.plan_view(&plan)?;
                Ok(Disclosed::under(policy, |policy| view::plan_insights_in(view, policy))?)
            }
        }
    }

    pub(super) async fn explain(
        &self,
        sql: &str,
        indexes: &[String],
        admitted: EngineAdmission,
    ) -> ToolResult<Disclosed<Value>> {
        let (plan, policy) = self.estimated_plan(sql, indexes, admitted).await?;
        let view = self.server.ws.plan_view(&plan)?;
        Ok(Disclosed::under(policy, |policy| view::plan_in(view, policy))?)
    }

    async fn estimated_plan(
        &self,
        sql: &str,
        indexes: &[String],
        admitted: EngineAdmission,
    ) -> ToolResult<(BuiltinPlan, SqlDisclosure)> {
        let engine = self.server.roster().require(&self.read.engine())?;
        let (statement, ()) = admitted.statement(&self.read, engine, sql, indexes, |_, _| ())?;
        let plan = self.read.explain_admitted(statement, indexes).await;
        let policy = self.policy()?;
        Ok((plan?, policy))
    }
}
