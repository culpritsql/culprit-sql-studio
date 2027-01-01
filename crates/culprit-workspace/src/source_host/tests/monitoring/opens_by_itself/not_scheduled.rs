//! The kinds of cases that no scheduled read opens yet, by the read that would show them first and the reason why it doesn't
//! run by itself. `dev/budgets.toml` counts them, and that number only goes down.
use culprit_model::EngineId;
use culprit_portable_roster::engine_ids::YUGABYTE;

const NO_PATH: &str = "Only an operator knows where the files are.";

pub(in crate::source_host::tests::monitoring) const NOT_SCHEDULED: &[(EngineId, &str, &str, &[&str])] =
    &[(YUGABYTE, "the log file", NO_PATH, &["LoggedFailure"])];
