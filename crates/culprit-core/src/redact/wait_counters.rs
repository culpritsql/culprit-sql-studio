//! Sharing masks unrecognized native labels without changing exact measurements or source/read qualification.

use crate::telemetry::WaitCounterSnapshot;
use culprit_check_kit::wait_policy::WaitPolicy;
use culprit_model::{EngineId, StampLookup, error::Result, i18n::CatalogKey};
use culprit_protocol::wait_semantics::WaitRules;

/// Keep the measured row even when its native label is untrusted. A broad
/// prefix match may classify a wait, but only a closed vocabulary can publish its name.
pub fn redact_wait_stat(wait: &mut crate::WaitStat, profile: &culprit_model::Profile) {
    let native = crate::engines::native_spec_for_id(profile.id);
    WaitVocabulary::new(native.wait_rules(), native.waits()).redact_stat(wait);
}

/// Whether a shared copy keeps a wait of this name.
pub(super) fn is_wait_name(name: &str, profile: &culprit_model::Profile) -> bool {
    let mut wait = crate::WaitStat {
        category: String::new(),
        wait_type: Some(name.to_owned()),
        wait_ms: None,
        tasks: None,
        mechanism: None,
    };
    redact_wait_stat(&mut wait, profile);
    wait.wait_type.is_some()
}

pub(super) struct WaitVocabulary {
    rules: &'static WaitRules,
    labels: &'static [CatalogKey<'static>],
}

impl WaitVocabulary {
    pub(super) fn new(rules: &'static WaitRules, policy: &'static WaitPolicy) -> Self {
        Self { rules, labels: policy.display_labels }
    }

    pub(super) fn redact_stat(&self, wait: &mut crate::WaitStat) {
        culprit_protocol::redact::redact_wait_stat(wait, self.rules, |name| {
            self.labels.iter().any(|&key| culprit_model::i18n::matches_catalog_phrase(key, name))
        });
    }

    pub(super) fn redact_counters(
        &self,
        read: Box<WaitCounterSnapshot>,
        owner: &EngineId,
        lookup: &StampLookup<'_>,
        sources: &mut super::SourceLabels<'_, '_>,
    ) -> Result<Box<WaitCounterSnapshot>> {
        culprit_protocol::redact::redact_wait_counters(read, owner, self.rules, lookup, |raw| sources.name(raw))
    }
}

#[cfg(test)]
mod tests;
