//! Keep unrelated detached identities apart inside one publication. Local ordinals do not
//! establish cross-capture equality and cannot be accepted as workspace-issued tokens.
use crate::{REDACTED_PLACEHOLDER, SensitiveKind, StampLookup};
use std::collections::BTreeMap;

#[derive(Default)]
pub struct DetachedLabels(BTreeMap<(SensitiveKind, String), usize>);

impl DetachedLabels {
    /// Record the current allocation before projecting a fallible read.
    pub fn checkpoint(&self) -> usize {
        self.0.len()
    }

    /// Discard just the labels introduced by a rejected read.
    pub fn rollback(&mut self, length: usize) {
        if self.0.len() > length {
            self.0.retain(|_, ordinal| *ordinal <= length);
        }
    }

    pub fn distinct(&mut self, kind: SensitiveKind, label: &str, lookup: &StampLookup<'_>) -> String {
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

#[cfg(test)]
mod tests {
    use super::{DetachedLabels, SensitiveKind, StampLookup};

    #[test]
    fn rejected_reads_release_only_their_own_ordinals() {
        let mut labels = DetachedLabels::default();
        let kind = SensitiveKind::PartitionId;
        let lookup = StampLookup::unstamped();
        let first = labels.distinct(kind, "first", &lookup);
        let before = labels.checkpoint();
        let rejected = labels.distinct(kind, "failed", &lookup);
        assert_eq!(labels.distinct(kind, "first", &lookup), first);
        labels.rollback(before);
        assert_eq!(labels.distinct(kind, "first", &lookup), first);
        assert_eq!(labels.distinct(kind, "accepted", &lookup), rejected);
        assert_ne!(labels.distinct(kind, "failed", &lookup), rejected);
        let next: Vec<_> = (0..12).map(|row| labels.distinct(kind, &format!("source-{row}"), &lookup)).collect();
        assert!(next.windows(2).all(|pair| pair[0] < pair[1]));
    }
}
