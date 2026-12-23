//! Historical reads use the latest grant to project the result. A named workload
//! population additionally requires a query grant before and after the read.
use super::{Disclosed, IdentityMasker, ToolRead, ToolResult, view};
use culprit_model::{
    Result,
    disclosure::SqlDisclosure,
    error::{Error, ErrorCode},
};
use culprit_workspace::changes::ChangeRequest;
use serde_json::Value;

impl ToolRead<'_> {
    pub(super) async fn changes(&self, request: ChangeRequest) -> ToolResult<Disclosed<Value>> {
        self.change_policy(&request)?;
        let result = self.read.changes(&request).await;
        let result = self.authorized(result)?;
        let policy = self.change_policy(&request)?;
        let masker = self.read.identity_masker()?;
        Ok(Disclosed::under(policy, |policy| view::changes(&result, policy, &masker, self.server.roster()))?)
    }

    fn change_policy(&self, request: &ChangeRequest) -> Result<SqlDisclosure> {
        let policy = self.policy()?;
        if !policy.allows_original() && request.workload_population.is_some() {
            return Err(Error::new(
                ErrorCode::PermissionDenied,
                culprit_model::message!("mcp.error.population_requires_query"),
            ));
        }
        Ok(policy)
    }

    pub(super) fn timeline<T>(
        &self,
        result: Result<T>,
        publish: impl FnOnce(&T, SqlDisclosure, &IdentityMasker<'_>) -> Result<Value>,
    ) -> ToolResult<Disclosed<Value>> {
        let result = self.authorized(result)?;
        let policy = self.policy()?;
        let masker = self.read.identity_masker()?;
        Ok(Disclosed::under(policy, |policy| publish(&result, policy, &masker))?)
    }
}
