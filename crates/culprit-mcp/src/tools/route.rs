//! A single admitted read fixes the alias used to check the grant again before publication.
//! Only a settled provider call may replace that read with its successor.

use super::{AgentRead, CulpritMcp, Report, Result, hidden_connection, not_scanned, saved_report_error};
use culprit_model::disclosure::SqlDisclosure;
use culprit_workspace::agent::AgentConnectionMetadata;
use culprit_workspace::presentation::disclosed::Disclosed;

pub(super) struct ToolRead<'a> {
    pub(super) server: &'a CulpritMcp,
    pub(super) name: &'a str,
    pub(super) read: AgentRead<'a>,
}

impl ToolRead<'_> {
    pub(super) fn successor<'a>(&'a self, read: AgentRead<'a>) -> ToolRead<'a> {
        ToolRead { server: self.server, name: self.name, read }
    }

    pub(super) fn current(&self) -> Result<AgentConnectionMetadata> {
        self.read
            .checked_current_grant_if(|name, access| self.server.grant_visible(name, access))
            .map_err(|error| self.server.agent_route_error(error, self.name))?
            .ok_or_else(|| hidden_connection(self.name))
    }

    /// A storage error already invalidates publication. Preserve it without a second store read.
    pub(super) fn authorized<T>(&self, result: Result<T>) -> Result<T> {
        if result.as_ref().is_err_and(culprit_workspace::store::is_connection_store_failure) {
            return result;
        }
        self.current()?;
        result
    }

    pub(super) fn require_current_query_grant(&self) -> Result<SqlDisclosure> {
        let policy = self.policy()?;
        if policy.allows_original() { Ok(policy) } else { Err(hidden_connection(self.name)) }
    }

    pub(super) fn policy(&self) -> Result<SqlDisclosure> {
        let current = self.current()?;
        let engine = self.server.roster().require(&self.read.engine())?;
        Ok(crate::disclosure::for_current_grant(engine, &current))
    }

    /// What the grant covers of a scan, for every answer worked out from one.
    pub(super) fn policy_for(&self, report: &culprit_core::ResolvedReport<'_>) -> Result<SqlDisclosure> {
        Ok(culprit_workspace::presentation::disclosure::policy_for(report, self.policy()?))
    }

    /// Check the grant, then answer with what it allows. A tool calls this once it has read everything.
    pub(super) fn disclose<T>(&self, mask: impl FnOnce(SqlDisclosure) -> Result<T>) -> Result<Disclosed<T>> {
        Disclosed::under(self.policy()?, mask)
    }

    /// As [`Self::disclose`], for an answer worked out from a scan.
    pub(super) fn disclose_scan<T>(
        &self,
        report: &culprit_core::ResolvedReport<'_>,
        mask: impl FnOnce(SqlDisclosure) -> Result<T>,
    ) -> Result<Disclosed<T>> {
        Disclosed::under(self.policy_for(report)?, mask)
    }

    pub(super) fn report(&self, window_minutes: Option<u32>, report_id: Option<&str>) -> Result<Report> {
        let report = self.read.report(window_minutes, report_id);
        self.authorized(report)
            .map_err(|error| saved_report_error(self.name, error))?
            .ok_or_else(|| not_scanned(self.name))
    }
}
