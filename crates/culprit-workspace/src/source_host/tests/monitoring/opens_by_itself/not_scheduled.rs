//! The kinds of cases that no scheduled read opens yet, by the read that would show them first and the reason why it doesn't
//! run by itself. `dev/budgets.toml` counts them, and that number only goes down.
use culprit_model::EngineId;
use culprit_portable_roster::engine_ids::{POSTGRES, YUGABYTE};

/// The server shows them, and no code opens a case about them.
pub(super) const NOTHING_YET: &str = "nothing yet";
const NO_LOG: &str = "Culprit doesn't read the log of a YugabyteDB node.";

pub(in crate::source_host::tests::monitoring) const NOT_SCHEDULED: &[(EngineId, &str, &str, &[&str])] = &[
    (POSTGRES, "the log file", "Only an operator knows where the files are.", &["LoggedFailure"]),
    (YUGABYTE, NOTHING_YET, NO_LOG, &["Deadlock", "LoggedFailure"]),
];
