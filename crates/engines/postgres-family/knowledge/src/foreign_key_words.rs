//! Wording for concurrent creation of foreign-key indexes.
use culprit_model::t;

pub fn concurrent_create() -> String {
    t!("check.unindexed_fk.fix.pattern_postgres")
}
