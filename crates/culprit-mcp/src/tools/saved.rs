//! The tools that answer from a saved scan, without asking the database.

use super::*;

impl CulpritMcp {
    pub(super) fn saved_findings(
        &self,
        input: CallArguments,
        connections: &AgentConnections,
    ) -> ToolResult<Disclosed<Value>> {
        let (a, window) = input.checked(with_window!(FindingsArgs))?;
        let source = self.start_agent_read(connections, &a.connection)?;
        #[cfg(test)]
        if let Some(probe) = &self.saved_report_probe {
            probe();
        }
        let report = source.report(window, a.report_id.as_deref())?;
        let admitted = culprit_workspace::resolve_report(&report, self.roster())?;
        Ok(source.disclose_scan(&admitted, |policy| {
            let min = a.min_severity.unwrap_or(Severity::Low);
            view::findings(&admitted, a.category, min, a.limit.unwrap_or(30).clamp(1, 100), policy)
        })?)
    }

    pub(super) fn saved_finding(
        &self,
        input: CallArguments,
        connections: &AgentConnections,
    ) -> ToolResult<Disclosed<Value>> {
        let (a, window) = input.checked(with_window!(FindingArgs))?;
        let source = self.start_agent_read(connections, &a.connection)?;
        let missing =
            missing_finding(&source.read, source.name, &a.id).with_hint(culprit_model::t!("mcp.error.no_finding_hint"));
        let result = source.read.select_report_finding(window, a.report_id.as_deref(), &a.id, missing);
        source.current()?;
        let (report, index) = result
            .map_err(|error| saved_report_error(&a.connection, error))?
            .ok_or_else(|| not_scanned(&a.connection))?;
        let admitted = culprit_workspace::resolve_report(&report, self.roster())?;
        Ok(source.disclose_scan(&admitted, |policy| view::finding(&admitted, index, policy))?)
    }

    pub(super) fn saved_top_queries(
        &self,
        input: CallArguments,
        connections: &AgentConnections,
    ) -> ToolResult<Disclosed<Value>> {
        let (a, window) = input.checked(with_window!(TopArgs))?;
        let source = self.start_agent_read(connections, &a.connection)?;
        let report = source.report(window, a.report_id.as_deref())?;
        let admitted = culprit_workspace::resolve_report(&report, self.roster())?;
        let (by, limit) = (a.by.unwrap_or_default(), a.limit.unwrap_or(15).clamp(1, 50));
        Ok(source.disclose_scan(&admitted, |policy| view::top_queries(&admitted, by, limit, policy))?)
    }

    pub(super) fn saved_query(
        &self,
        input: CallArguments,
        connections: &AgentConnections,
    ) -> ToolResult<Disclosed<Value>> {
        let (a, window) = input.checked(with_window!(QueryArgs))?;
        let source = self.start_agent_read(connections, &a.connection)?;
        let result = source.read.select_report_query(
            window,
            a.report_id.as_deref(),
            &a.query_id,
            view::missing_query(source.read.access().selector_for_error(&a.query_id)),
            view::no_query_history(),
        );
        let current = source.current()?;
        let (report, ()) = result
            .map_err(|error| saved_report_error(&a.connection, error))?
            .ok_or_else(|| not_scanned(&a.connection))?;
        let engine = self.roster().require(&source.read.engine())?;
        let policy = crate::disclosure::for_current_grant(engine, &current);
        Ok(Disclosed::under(policy, |policy| view::query_at_publication(&report, &a.query_id, policy, self.roster()))?)
    }

    /// `client` is the agent that wants the mark. The mark says who made it.
    pub(super) fn mark(
        &self,
        client: &str,
        input: CallArguments,
        connections: &AgentConnections,
    ) -> ToolResult<Disclosed<Value>> {
        let a = input.checked(|a: MarkArgs| {
            a.validate()?;
            Ok(a)
        })?;
        let source = self.start_agent_read(connections, &a.connection)?;
        #[cfg(test)]
        if let Some(probe) = &self.mark_probe {
            probe(false);
        }
        let mark = source.read.checked_mark(&a.text, a.at.as_deref(), client);
        #[cfg(test)]
        if let Some(probe) = &self.mark_probe {
            probe(true);
        }
        if matches!(&mark, Err(AgentRouteReadError::Store(_))) {
            return Err(self.store_unavailable().into());
        }
        source.current()?;
        let mark = mark.map_err(|error| self.agent_route_error(error, &a.connection))?;
        Ok(Disclosed::without_evidence(json!(mark)))
    }

    pub(super) fn saved_schema(
        &self,
        input: CallArguments,
        connections: &AgentConnections,
    ) -> ToolResult<Disclosed<Value>> {
        let (a, window) = input.checked(with_window!(SchemaArgs))?;
        let source = self.start_agent_read(connections, &a.connection)?;
        let report = source.report(window, a.report_id.as_deref())?;
        let admitted = culprit_workspace::resolve_report(&report, self.roster())?;
        let owner = self.roster().require(&source.read.engine())?;
        Ok(source.disclose_scan(&admitted, |policy| match a.table.as_deref() {
            Some(table) => view::table_at_publication(&admitted, table, owner, policy),
            None => view::tables(&admitted, policy),
        })?)
    }

    pub(super) fn saved_index_advice(
        &self,
        input: CallArguments,
        connections: &AgentConnections,
    ) -> ToolResult<Disclosed<Value>> {
        let (a, window) = input.checked(with_window!(IndexAdviceArgs))?;
        let source = self.start_agent_read(connections, &a.connection)?;
        let report = source.report(window, a.report_id.as_deref())?;
        let admitted = culprit_workspace::resolve_report(&report, self.roster())?;
        let mut advice = culprit_workspace::index_advice_in(&admitted);
        Ok(source.disclose_scan(&admitted, |policy| {
            culprit_workspace::presentation::disclosure::index_advice(&mut advice, policy, self.roster())?;
            culprit_model::with_presentation(policy.advice_presentation(), || response::value(advice))
        })?)
    }

    pub(super) fn saved_finding_export(
        &self,
        input: CallArguments,
        connections: &AgentConnections,
    ) -> ToolResult<Disclosed<Value>> {
        let (a, window) = input.checked(with_window!(ExportFindingArgs))?;
        let source = self.start_agent_read(connections, &a.connection)?;
        let redact = a.redact.unwrap_or(true);
        if !redact {
            require_query_grant(&a.connection, source.current()?.agent_access)?;
        }
        let missing = missing_finding(&source.read, source.name, &a.finding_id);
        let selected = source.read.select_report_finding(window, a.report_id.as_deref(), &a.finding_id, missing);
        let current = source.current()?;
        if !redact {
            require_query_grant(&a.connection, current.agent_access)?;
        }
        let (report, index) = selected
            .map_err(|error| saved_report_error(&a.connection, error))?
            .ok_or_else(|| not_scanned(&a.connection))?;
        let report = culprit_workspace::resolve_report(&report, self.roster())?;
        let engine = report.snapshot().engine();
        let policy = if redact {
            culprit_model::disclosure::SqlDisclosure::redacted(engine)
        } else {
            let granted = crate::disclosure::for_current_grant(engine, &current);
            culprit_workspace::presentation::disclosure::policy_for(&report, granted)
        };
        let markdown = Disclosed::under(policy, |policy| {
            crate::disclosure::finding_markdown(&report, &report.wire().findings[index], policy)
        })?;
        if policy.allows_original() {
            let current = source.current()?;
            require_query_grant(&a.connection, current.agent_access)?;
        }
        Ok(markdown.map(|markdown| json!({ "markdown": markdown, "redacted": !policy.allows_original() })))
    }

    pub(super) fn lint_against_the_saved_scan(
        &self,
        input: CallArguments,
        connections: &AgentConnections,
    ) -> ToolResult<Disclosed<Value>> {
        let a: SqlArgs = input.decode()?;
        let source = self.start_agent_read(connections, &a.connection)?;
        let report = source.report(None, None)?;
        let findings = self.lint_report(&report, &a.sql);
        #[cfg(test)]
        if let Some(probe) = &self.saved_report_probe {
            probe();
        }
        Ok(self.publish_lint_sql(&source, &a, &report, findings)?)
    }

    pub(super) fn drift_between_saved_scans(
        &self,
        input: CallArguments,
        connections: &AgentConnections,
    ) -> ToolResult<Disclosed<Value>> {
        let a = input.checked(|a: DriftArgs| {
            validate_argument("a", culprit_workspace::store::validate_name(&a.a))?;
            validate_argument("b", culprit_workspace::store::validate_name(&a.b))?;
            Ok(a)
        })?;
        let left = self.start_agent_read(connections, &a.a)?;
        let right = self.start_agent_read(connections, &a.b)?;
        let ra = left.report(None, None)?;
        let rb = right.report(None, None)?;
        let mut drift = culprit_workspace::drift_reports_in(&ra, &rb, self.roster())?;
        let left_policy = left.policy_for(&culprit_workspace::resolve_report(&ra, self.roster())?)?;
        let right_policy = right.policy_for(&culprit_workspace::resolve_report(&rb, self.roster())?)?;
        Ok(Disclosed::under(left_policy, |left_policy| {
            crate::disclosure::drift(&mut drift, left_policy, right_policy, self.roster())?;
            culprit_model::with_presentation(left_policy.advice_presentation(), || response::value(&drift))
        })?)
    }
}
