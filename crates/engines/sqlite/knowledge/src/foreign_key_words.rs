//! Wording for the file engine's foreign-key enforcement and plan output.
use culprit_model::t;

pub fn explain(n: usize, query: &str, child: &str, index: &str) -> String {
    t!("check.unindexed_fk.verify.explain", n = n, query = query, child = child, index = index, sqlite = "yes")
}

pub fn key_opt_in() -> String {
    t!("check.unindexed_fk.caveat.sqlite_key")
}

pub fn keys_opt_in() -> String {
    t!("check.unindexed_fk.caveat.sqlite_keys")
}
