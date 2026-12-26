//! What many waited for at once in a recorded read. Nobody polls an instance or a pool that several databases share, so
//! this doesn't belong to what the polls saw.
use super::recurring::{MAX_SHORT_WAITS, WaitCrowd};
use culprit_model::valid_digest;
use serde::{Deserialize, Serialize};
use ts_rs::TS;

/// A crowd that a recorded read showed and no poll. Only the next read of the same scope can show that it goes on.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
pub struct RecordedCrowd {
    /// The digest of what the read covers.
    pub scope: String,
    pub crowd: WaitCrowd,
}

impl RecordedCrowd {
    pub(crate) fn are_valid(all: &[Self]) -> bool {
        all.len() <= MAX_SHORT_WAITS && all.iter().all(|one| valid_digest(&one.scope) && one.crowd.is_named())
    }

    /// The crowds of the newest read of `scope` replace those of the one before. The oldest ones go when there are too
    /// many.
    pub(crate) fn remember(all: &mut Vec<Self>, scope: &str, crowds: impl IntoIterator<Item = WaitCrowd>) {
        all.retain(|one| one.scope != scope);
        all.extend(crowds.into_iter().take(MAX_SHORT_WAITS).map(|crowd| Self { scope: scope.into(), crowd }));
        all.drain(..all.len().saturating_sub(MAX_SHORT_WAITS));
    }
}

#[cfg(test)]
mod tests {
    use super::{MAX_SHORT_WAITS, RecordedCrowd, WaitCrowd};
    use culprit_model::UtcInstant;

    fn crowd(trouble: &str) -> WaitCrowd {
        WaitCrowd { trouble: trouble.into(), at: UtcInstant::parse("2026-08-02T10:00:00Z").unwrap() }
    }

    fn kept(all: &[RecordedCrowd]) -> Vec<&str> {
        all.iter().map(|one| one.crowd.trouble.as_str()).collect()
    }

    #[test]
    fn a_recorded_read_replaces_only_what_the_one_before_it_showed_of_the_same_scope() {
        let mut all = Vec::new();
        let (one, other) = ("1".repeat(64), "2".repeat(64));
        RecordedCrowd::remember(&mut all, &one, [crowd("workers")]);
        RecordedCrowd::remember(&mut all, &other, [crowd("memory")]);
        assert_eq!(kept(&all), ["workers", "memory"]);
        RecordedCrowd::remember(&mut all, &one, []);
        assert_eq!(kept(&all), ["memory"], "nobody waits for a worker any more");
    }

    #[test]
    fn scopes_that_nobody_reads_any_more_never_keep_a_new_crowd_out() {
        let mut all = Vec::new();
        for start in 0..=MAX_SHORT_WAITS {
            RecordedCrowd::remember(&mut all, &format!("{start:064x}"), [crowd(&start.to_string())]);
        }
        assert_eq!(all.len(), MAX_SHORT_WAITS);
        assert_eq!((kept(&all)[0], *kept(&all).last().unwrap()), ("1", MAX_SHORT_WAITS.to_string().as_str()));
        assert!(RecordedCrowd::are_valid(&all));
        all[0].scope = "no digest".into();
        assert!(!RecordedCrowd::are_valid(&all));
    }
}
