//! Keep unrelated detached identities apart inside one publication. Local ordinals do not
//! establish cross-capture equality and cannot be accepted as workspace-issued tokens.
use culprit_model::{REDACTED_PLACEHOLDER, SensitiveKind, StampLookup};
use std::collections::BTreeMap;

#[derive(Default)]
pub(super) struct DetachedLabels(BTreeMap<(SensitiveKind, String), usize>);

impl DetachedLabels {
    pub(super) fn len(&self) -> usize {
        self.0.len()
    }

    pub(super) fn truncate(&mut self, length: usize) {
        if self.0.len() > length {
            self.0.retain(|_, ordinal| *ordinal <= length);
        }
    }

    pub(super) fn distinct(&mut self, kind: SensitiveKind, label: &str, lookup: &StampLookup<'_>) -> String {
        let masked = lookup.mask(kind, label);
        if masked != REDACTED_PLACEHOLDER {
            return masked;
        }
        let next = self.0.len() + 1;
        let ordinal = self.0.entry((kind, label.to_owned())).or_insert(next);
        // Native qualifier keys are sorted. Lexical and traversal order must still agree past #9.
        format!("{}#{ordinal:08}", kind.sql_placeholder())
    }
}
