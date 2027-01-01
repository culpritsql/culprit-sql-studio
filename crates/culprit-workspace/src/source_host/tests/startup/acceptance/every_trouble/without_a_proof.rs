//! The kinds of incidents that only one engine has and no test causes in a running collector yet, with the reason. There is
//! none. `dev/budgets.toml` counts them, and that number only goes down.
use culprit_model::EngineId;

pub(super) const WITHOUT_A_PROOF: &[(EngineId, &str, &[&str])] = &[];
