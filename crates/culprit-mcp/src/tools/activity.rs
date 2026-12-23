//! Live and replayed activity have different session selectors, budgets and disclosure rules.

use std::collections::BTreeMap;

use super::{
    IdentityMasker, ToolRead, ToolResult, arguments::EngineAdmission, saved_report_error, session_not_found, view,
};
use culprit_model::{RedactionToken, Result, SensitiveKind, disclosure::SqlDisclosure};
use culprit_workspace::presentation::{records, waits::wire};
use serde_json::{Value, json};

impl ToolRead<'_> {
    pub(super) async fn live(
        &self,
        publish: impl FnOnce(&culprit_core::LiveState, SqlDisclosure) -> Result<Value>,
    ) -> ToolResult<Value> {
        let live = self.read.live_admitted().await;
        let policy = self.policy()?;
        let masker = self.read.identity_masker()?;
        let mut live = live?;
        culprit_workspace::presentation::disclosure::live(&mut live, policy, &masker);
        Ok(publish(&live, policy)?)
    }

    pub(super) async fn progress(&self, selector: String, admitted: EngineAdmission) -> ToolResult<Value> {
        let session = if self.policy()?.allows_original() {
            selector
        } else {
            // A Stats selector is only a token. Never probe a raw id or expose native session syntax.
            self.resolve_session(&selector).await?
        };
        let engine = self.server.roster().require(&self.read.engine())?;
        admitted.session_in(engine.spec(), &session)?;
        Ok(self.probe_progress(&session).await?)
    }

    async fn resolve_session(&self, selector: &str) -> Result<String> {
        let requested = RedactionToken::parse(selector).map_err(|_| session_not_found(self.name))?;
        let live = self.authorized(self.read.live().await)?;
        let masker = self.read.identity_masker()?;
        let mut matched = None;
        for session in &live.sessions {
            let candidate = masker.mask(SensitiveKind::SessionId, &session.id);
            if RedactionToken::parse(&candidate).is_ok_and(|token| token.ct_eq(&requested)) {
                matched = Some(session.id.clone());
            }
        }
        matched.ok_or_else(|| session_not_found(self.name))
    }

    pub(super) async fn probe_progress(&self, session: &str) -> Result<Value> {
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
        view::progress_at_publication(&progress, plan, policy, &masker, self.server.roster())
    }

    pub(super) async fn deadlocks(&self, hours: f64) -> ToolResult<Value> {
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
        Ok(crate::locks::deadlocks(&result, engine, policy, &masker, known.as_ref())?)
    }

    pub(super) async fn sample_waits(&self, seconds: u32) -> ToolResult<Value> {
        let sample = self.authorized(self.read.wait_sample(seconds).await)?;
        let engine = self.server.roster().require(&self.read.engine())?;
        let sample = wire::LiveSample::new(&sample, engine)?;
        let policy = self.policy()?;
        let mut published = records::wait_sample(&sample.published(policy))?;
        records::shorten(&mut published, policy, view::TEXT_SHORT);
        Ok(self.authorized(Ok(published))?)
    }

    pub(super) fn saved_waits(&self, window: Option<u32>, report_id: Option<&str>) -> Result<Value> {
        let report = self.report(window, report_id)?;
        let report = culprit_workspace::resolve_report(&report, self.server.roster())?;
        let policy = self.policy_for(&report)?;
        let masker = IdentityMasker::for_report(report.wire());
        let projected = wire::report_in_with(&report, policy, &masker).map(|mut answer| {
            for part in ["waits", "pressure"] {
                records::shorten(&mut answer[part], policy, view::TEXT_SHORT);
            }
            if answer["waits"].is_null() {
                answer["next"] = json!(culprit_model::t!("mcp.waits.none_note"));
            }
            answer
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
