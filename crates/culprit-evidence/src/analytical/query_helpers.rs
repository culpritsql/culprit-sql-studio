//! Configured query assets bind one actual archive namespace. They never authorize source reads or diagnose SQL.
use crate::{analytical::ranked_answers::AnalysisRules, delivery::contract::Contract};
use culprit_model::error_detail::DeliveryProblem;
use culprit_model::locate_error;
use culprit_model::{CheckId, ComponentVersion};
use culprit_model::{Result, valid_digest};
use culprit_protocol::DiagnosticLifecycle;
use serde::{Deserialize, Serialize};
pub mod operators;

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct QueryHelperPolicy {
    pub name: String,
    pub analyzer: ComponentVersion,
    pub rules_version: String,
    /// Earliest retained publication admitted by these helpers, not a claim of complete native history.
    pub history_from: String,
    /// The checks that the helpers for regressions select. The host takes them from its list of checks.
    pub regression_checks: Vec<CheckId>,
}
impl QueryHelperPolicy {
    /// Their analyses count first.
    pub fn rules(&self) -> AnalysisRules {
        AnalysisRules { analyzer: self.analyzer.clone(), version: self.rules_version.clone() }
    }
    pub fn validate(&self) -> Result<()> {
        let name = self.name.as_bytes();
        if name.is_empty()
            || name.len() > 48
            || !name[0].is_ascii_alphabetic()
            || !name.iter().all(|byte| byte.is_ascii_alphanumeric() || *byte == b'_')
            || !label(&self.analyzer.component)
            || !self.analyzer.version.as_deref().is_some_and(label)
            || self.analyzer.revision.as_deref().is_some_and(|revision| !label(revision))
            || !label(&self.rules_version)
            || !utc(&self.history_from)
            || self.regression_checks.is_empty()
        {
            return Err(locate_error!(invalid()));
        }
        Ok(())
    }
}
#[derive(Clone, Debug, Serialize)]
pub struct QueryHelperBinding {
    pub policy: QueryHelperPolicy,
    pub contract_id: String,
    pub schema_digest: String,
    pub recovery_store_id: String,
}
impl QueryHelperBinding {
    /// Only the actual selected root supplies recovery_store_id. No advertised warehouse row selects a namespace.
    pub fn new(policy: QueryHelperPolicy, contract: &Contract, recovery_store_id: &str) -> Result<Self> {
        let value = Self {
            policy,
            contract_id: contract.id()?,
            schema_digest: contract.schema_digest().into(),
            recovery_store_id: recovery_store_id.into(),
        };
        value.validate()?;
        Ok(value)
    }
    pub fn validate(&self) -> Result<()> {
        self.policy.validate()?;
        if [&self.contract_id, &self.schema_digest, &self.recovery_store_id].into_iter().any(|id| !valid_digest(id)) {
            return Err(locate_error!(invalid()));
        }
        Ok(())
    }
}
#[derive(Serialize)]
pub struct QueryHelperAssets {
    pub binding: QueryHelperBinding,
    pub commands: Vec<String>,
    /// Executable text belongs to the selected store; callers only choose text versus JSON output.
    pub script: String,
    pub examples: Vec<QueryExample>,
    pub operator: operators::OperatorDeploymentAssets,
}
#[derive(Serialize)]
pub struct QueryExample {
    pub name: &'static str,
    pub query: String,
}
/// The IDs as the values of a store's `in (...)`. `quoted` writes one text as the store does.
pub fn listed(checks: &[CheckId], quoted: impl Fn(&str) -> Result<String>) -> Result<String> {
    Ok(checks.iter().map(|check| quoted(check.as_str())).collect::<Result<Vec<_>>>()?.join(","))
}
/// The states of an incident, as text.
pub fn lifecycles(quoted: impl Fn(&str) -> Result<String>) -> Result<String> {
    names(DiagnosticLifecycle::ALL.iter(), quoted)
}
/// Those in which it no longer goes on.
pub fn ended_lifecycles(quoted: impl Fn(&str) -> Result<String>) -> Result<String> {
    names(DiagnosticLifecycle::ALL.iter().filter(|lifecycle| lifecycle.has_ended()), quoted)
}
/// Those of something that has no length, only a time at which it happened.
pub fn momentary_lifecycles(quoted: impl Fn(&str) -> Result<String>) -> Result<String> {
    names(DiagnosticLifecycle::ALL.iter().filter(|lifecycle| lifecycle.is_moment()), quoted)
}
/// What the rows of the warehouse call these values.
pub(super) fn names<T: Serialize>(
    values: impl Iterator<Item = T>,
    quoted: impl Fn(&str) -> Result<String>,
) -> Result<String> {
    let names = values.map(|value| {
        let name = serde_json::to_value(value).map_err(|_| locate_error!(invalid()))?;
        quoted(name.as_str().ok_or_else(|| locate_error!(invalid()))?)
    });
    Ok(names.collect::<Result<Vec<_>>>()?.join(","))
}
/// Substitute only markers in the original asset. Quoted policy text is never scanned for another marker.
pub fn render_friendly_query(template: &str, values: &[(&str, String)]) -> Result<String> {
    let mut output = String::new();
    let mut remainder = template;
    while let Some(position) = remainder.find('$') {
        output.push_str(&remainder[..position]);
        remainder = &remainder[position..];
        let (key, value) = values
            .iter()
            .filter(|(key, _)| remainder.starts_with(key))
            .max_by_key(|(key, _)| key.len())
            .ok_or_else(|| locate_error!(invalid()))?;
        output.push_str(value);
        remainder = &remainder[key.len()..];
    }
    output.push_str(remainder);
    Ok(output)
}
pub fn utc(value: &str) -> bool {
    culprit_model::parse_zero_offset(value).is_ok_and(|time| time.timestamp_nanos_opt().is_some())
}
fn label(value: &str) -> bool {
    !value.is_empty() && value.len() <= 1024 && !value.chars().any(char::is_control)
}
fn invalid() -> culprit_model::Error {
    DeliveryProblem::InvalidContract.error()
}
#[cfg(test)]
mod tests;
