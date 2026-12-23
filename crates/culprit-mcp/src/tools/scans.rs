//! A scan or verification may publish only through the successor of its original grant.
use super::{Disclosed, ToolOutput, ToolRead, ToolResult, next_tool, response, view};
use culprit_model::{Severity, snapshot_options::SnapshotOptions};
use culprit_workspace::ProviderOperationObservation;
use serde_json::Value;

impl ToolRead<'_> {
    pub(super) async fn scan(
        &self,
        window: Option<u32>,
        observation: Option<ProviderOperationObservation>,
    ) -> ToolResult<ToolOutput> {
        #[cfg(test)]
        super::scan_route_tests::after_grant();
        let defaults = SnapshotOptions::default();
        let options = defaults.clone().with_window_minutes(window.unwrap_or(defaults.window_in_minutes()))?;
        let observation = observation.ok_or_else(|| culprit_model::error_detail::DeliveryProblem::Integrity.error())?;
        let (call, successor) = match self.read.scan(&options, observation).await {
            Ok(result) => result,
            Err(error) => {
                if culprit_workspace::store::is_connection_store_failure(&error) {
                    return Ok(ToolOutput::HiddenScan(self.server.store_unavailable()));
                }
                if let Err(hidden) = self.current() {
                    return Ok(ToolOutput::HiddenScan(hidden));
                }
                return Err(error.into());
            }
        };
        let successor = self.successor(successor);
        let policy = match successor.policy() {
            Ok(policy) => policy,
            Err(hidden) => return Ok(ToolOutput::HiddenScan(hidden)),
        };
        let mut published = Ok(());
        let call = call?.map(|report| {
            culprit_workspace::resolve_report(&report, self.server.roster())
                .and_then(|report| {
                    let policy = culprit_workspace::presentation::disclosure::policy_for(&report, policy);
                    Disclosed::under(policy, |policy| view::findings(&report, None, Severity::Low, 30, policy))
                })
                .unwrap_or_else(|error| {
                    published = Err(error);
                    Disclosed::without_evidence(Value::Null)
                })
        });
        Ok(ToolOutput::ProviderScan(call.with_publication_check(published)))
    }

    pub(super) async fn verify(&self, ids: &[String]) -> ToolResult<Disclosed<Value>> {
        #[cfg(test)]
        super::scan_route_tests::after_grant();
        let (result, successor) = match self.read.verify(ids).await {
            Ok(settled) => settled,
            Err(error) => {
                self.current()?;
                return Err(error.into());
            }
        };
        let successor = self.successor(successor);
        let mut verified = successor.authorized(result)?;
        let policy = successor.policy()?;
        let masker = successor.read.identity_masker()?;
        Ok(Disclosed::under(policy, |policy| {
            culprit_workspace::presentation::disclosure::verification(
                &mut verified.verification,
                Some(&verified.identities),
                policy,
                &masker,
            );
            response::value(&verified.verification)
        })?)
    }

    pub(super) async fn dashboard(&self, window: Option<u32>, live: bool) -> ToolResult<Disclosed<Value>> {
        let result = self.read.dashboard(window, live).await;
        let selected = self.authorized(result)?;
        let engine = selected.engine();
        let policy = selected.policy_for(self.policy()?);
        Ok(Disclosed::under(policy, |policy| {
            let mut dashboard = selected.present(policy, || self.read.identity_masker())?;
            for tile in &mut dashboard.tiles {
                tile.next = next_tool(tile, engine.spec()).map(|tool| tool.name().to_owned());
            }
            culprit_model::with_presentation(policy.advice_presentation(), || response::value(&dashboard))
        })?)
    }
}
