//! Live and replayed activity have different session selectors, budgets and disclosure rules.

use std::collections::BTreeMap;

use super::{
    Disclosed, IdentityMasker, ToolRead, ToolResult, arguments::EngineAdmission, saved_report_error, session_not_found,
    view,
};
use culprit_model::{Result, disclosure::SqlDisclosure};
use culprit_workspace::presentation::{records, waits::wire};
use serde_json::{Value, json};

impl ToolRead<'_> {
    pub(super) async fn live(
        &self,
        publish: impl FnOnce(&culprit_core::LiveState, SqlDisclosure) -> Result<Value>,
    ) -> ToolResult<Disclosed<Value>> {
        let live = self.read.live_admitted().await;
        let policy = self.policy()?;
        let masker = self.read.identity_masker()?;
        let mut live = live?;
        culprit_workspace::presentation::disclosure::live(&mut live, policy, &masker);
        Ok(Disclosed::under(policy, |policy| publish(&live, policy))?)
    }

    pub(super) async fn progress(&self, selector: String, admitted: EngineAdmission) -> ToolResult<Disclosed<Value>> {
        // A caller that has just lost its access learns nothing, not even that an ID is malformed.
        let policy = self.policy()?;
        // An ID that the engine can't have is refused before any read.
        let engine = self.server.roster().require(&self.read.engine())?;
        admitted.session_in(engine.spec(), &selector)?;
        let session = if policy.allows_original() {
            selector
        } else {
            // Only a session of this connection that is still there can be probed.
            self.resolve_session(&selector).await?
        };
        Ok(self.probe_progress(&session).await?)
    }

    async fn resolve_session(&self, selector: &str) -> Result<String> {
        let live = self.authorized(self.read.live().await)?;
        let matched = live.sessions.into_iter().find(|session| session.id == selector).map(|session| session.id);
        matched.ok_or_else(|| session_not_found(self.name))
    }

    pub(super) async fn probe_progress(&self, session: &str) -> Result<Disclosed<Value>> {
        let progress = self.read.query_progress(session).await;
        #[cfg(test)]
        if let Some(after) = &self.server.before_progress_publication {
            after();
        }
        if let Err(error) = &progress
            && culprit_workspace::store::is_connection_store_failure(error)
        {
            return Err(error.clone());
        }
        let current = self.current()?;
        let progress = progress?;
        let plan = progress.plan.as_ref().map(|plan| self.server.ws.plan_view(plan)).transpose()?;
        let engine = self.server.roster().require(&self.read.engine())?;
        let policy = crate::disclosure::for_current_grant(engine, &current);
        let masker = self.read.identity_masker()?;
        Disclosed::under(policy, |policy| {
            view::progress_at_publication(&progress, plan, policy, &masker, self.server.roster())
        })
    }

    pub(super) async fn deadlocks(&self, hours: f64) -> ToolResult<Disclosed<Value>> {
        let result = self.authorized(self.read.deadlocks(hours).await)?;
        let engine = self.server.roster().require(&self.read.engine())?;
        let policy = self.policy()?;
        let report = if policy.allows_original() {
            None
        } else {
            self.authorized(self.read.report(None, None)).map_err(|error| saved_report_error(self.name, error))?
        };
        let masker = self.read.identity_masker()?;
        let known = report.as_ref().map(public_finding_ids);
        Ok(Disclosed::under(policy, |policy| {
            crate::locks::deadlocks(&result, engine, policy, &masker, known.as_ref())
        })?)
    }

    pub(super) async fn sample_waits(&self, seconds: u32) -> ToolResult<Disclosed<Value>> {
        let sample = self.authorized(self.read.wait_sample(seconds).await)?;
        let engine = self.server.roster().require(&self.read.engine())?;
        let sample = wire::LiveSample::new(&sample, engine)?;
        let published = self.disclose(|policy| {
            let mut published = records::wait_sample(&sample.published(policy))?;
            records::shorten(&mut published, policy, view::TEXT_SHORT);
            Ok(published)
        });
        Ok(self.authorized(published)?)
    }

    pub(super) fn saved_waits(&self, window: Option<u32>, report_id: Option<&str>) -> Result<Disclosed<Value>> {
        let report = self.report(window, report_id)?;
        let report = culprit_workspace::resolve_report(&report, self.server.roster())?;
        let masker = IdentityMasker::for_report(report.wire());
        let projected = self.disclose_scan(&report, |policy| {
            let mut answer = wire::report_in_with(&report, policy, &masker)?;
            for part in ["waits", "pressure"] {
                records::shorten(&mut answer[part], policy, view::TEXT_SHORT);
            }
            if answer["waits"].is_null() {
                answer["next"] = json!(culprit_model::t!("mcp.waits.none_note"));
            }
            Ok(answer)
        });
        #[cfg(test)]
        if let Some(probe) = &self.server.saved_report_probe {
            probe();
        }
        self.authorized(projected)
    }
}

fn public_finding_ids(report: &culprit_core::Report) -> BTreeMap<String, String> {
    let masker = IdentityMasker::for_report(report);
    report
        .findings
        .iter()
        .map(|finding| {
            let public = culprit_workspace::presentation::mask::mask_finding_id_for_redaction(finding, &masker);
            (finding.id.to_string(), public)
        })
        .collect()
}
