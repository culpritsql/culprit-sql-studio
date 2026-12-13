//! Wording for the file engine's foreign-key enforcement and plan output.
use culprit_check_kit::engine_policy::ForeignKeyWords;
use culprit_model::t;

pub const FOREIGN_KEYS: ForeignKeyWords = ForeignKeyWords {
    explain: Some(explain),
    opt_in: Some(key_opt_in),
    pattern_opt_in: Some(keys_opt_in),
    ..ForeignKeyWords::NONE
};

fn explain(n: usize, query: &str, child: &str, index: &str) -> String {
    t!("check.unindexed_fk.sqlite.verify_explain", n = n, query = query, child = child, index = index)
}

fn key_opt_in() -> String {
    t!("check.unindexed_fk.caveat.sqlite_key")
}

fn keys_opt_in() -> String {
    t!("check.unindexed_fk.caveat.sqlite_keys")
}
