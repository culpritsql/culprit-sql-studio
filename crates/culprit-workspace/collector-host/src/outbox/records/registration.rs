//! Stable identity and bounds for the local synthesis queue.
use culprit_model::{
    ComponentVersion, Result, Roster, error_detail::DeliveryProblem, locate_error, plan::digest, valid_digest,
};
use serde::{Deserialize, Serialize};
pub const SYNTHESIS_CONTEXT_POLICY_VERSION: u32 = 3;
pub const MAX_SYNTHESIS_CONTEXT_CAPTURES: usize = 16;
pub const MAX_PENDING_SYNTHESIS_JOBS: u32 = 128;
pub const MAX_SYNTHESIS_RETAINED_HEADS: u32 = 64;
pub const MAX_SYNTHESIS_RETAINED_VERSIONS: u32 = 2;
pub const MAX_SYNTHESIS_PLAN_BYTES: usize = 64 * 1024;
pub const MAX_SYNTHESIS_METADATA_BYTES: u64 = 4 * 1024 * 1024;
pub const SYNTHESIS_BACKFILL_PAGE: u32 = 32;

/// The immutable identity of one installed pure analyzer and its local context-selection policy.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct SynthesisRegistration {
    pub analyzer: ComponentVersion,
    pub rules_version: String,
    pub context_policy: u32,
    engines: SynthesisEngines,
}

/// Saved dispatch and a finite admitted roster are distinct replay policies.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "kind", rename_all = "kebab-case", deny_unknown_fields)]
enum SynthesisEngines {
    Saved,
    Admitted { owners_sha256: String },
}
impl SynthesisRegistration {
    pub fn new(analyzer: ComponentVersion, rules_version: &str, roster: Option<&Roster>) -> Result<Self> {
        let registration = Self {
            analyzer,
            rules_version: rules_version.into(),
            context_policy: SYNTHESIS_CONTEXT_POLICY_VERSION,
            engines: match roster {
                Some(roster) => {
                    let ids = roster.engines().map(|engine| engine.id()).collect::<Vec<_>>();
                    SynthesisEngines::Admitted { owners_sha256: synthesis_metadata_key(&ids)? }
                }
                None => SynthesisEngines::Saved,
            },
        };
        registration.validate()?;
        Ok(registration)
    }

    pub fn validate(&self) -> Result<()> {
        if !label(&self.analyzer.component)
            || self.analyzer.version.as_deref().is_none_or(|value| !label(value))
            || self.analyzer.revision.as_deref().is_some_and(|value| !label(value))
            || !label(&self.rules_version)
            || self.context_policy != SYNTHESIS_CONTEXT_POLICY_VERSION
            || matches!(&self.engines, SynthesisEngines::Admitted { owners_sha256 } if !valid_digest(owners_sha256))
        {
            return Err(locate_error!(DeliveryProblem::InvalidContract.error()));
        }
        Ok(())
    }
    pub fn key(&self) -> Result<String> {
        self.validate()?;
        synthesis_metadata_key(&("automatic-synthesis-policy-v2", self))
    }
    pub fn matches(&self, analyzer: &ComponentVersion, rules_version: &str) -> bool {
        &self.analyzer == analyzer && self.rules_version == rules_version
    }

    pub(crate) fn changes_only_roster(&self, previous: &Self) -> bool {
        self.analyzer == previous.analyzer
            && self.rules_version == previous.rules_version
            && self.context_policy == previous.context_policy
            && self.engines != previous.engines
    }
}
fn label(value: &str) -> bool {
    !value.is_empty() && value.len() <= 256 && !value.chars().any(char::is_control)
}

pub fn synthesis_metadata_key(value: &impl serde::Serialize) -> Result<String> {
    serde_json::to_vec(value)
        .map(|bytes| digest(&bytes))
        .map_err(|_| locate_error!(DeliveryProblem::InvalidContract.error()))
}
