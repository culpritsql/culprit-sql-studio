//! The kinds of incidents that every engine can have and that no test causes in a running collector on this product yet, with
//! the reason. `dev/budgets.toml` counts them, and that number only goes down.

pub(super) const SHARED_WITHOUT_A_PROOF: &[(&str, &str, &[&str])] =
    &[("postgres", "Its log is a file, and only an operator knows where that is.", &["LoggedFailure"])];
