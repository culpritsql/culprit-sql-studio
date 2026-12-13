//! Attach the resolved wire driver and actual telemetry session setup to a declared read.
mod drivers;
use culprit_model::Result;
pub use culprit_postgres_knowledge::reads::safety::{GuardedRead, TESTED_MAJOR};
use culprit_protocol::{CollectionBudget, declared_read_fingerprint};

pub fn fingerprint(read: GuardedRead, budget: &CollectionBudget) -> Result<String> {
    let setup = culprit_pgwire_host::read::telemetry_setup(budget);
    let templates = read.templates(budget)?;
    Ok(declared_read_fingerprint(drivers::DRIVERS, &[("session", &setup)], templates.iter().map(String::as_str)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeSet;

    #[test]
    fn statement_sets_and_session_deadlines_are_bound_to_each_policy() {
        use GuardedRead::*;
        let budget = CollectionBudget::default();
        let mut changed = budget.clone();
        changed.statement_timeout_ms += 1;
        let mut signatures = BTreeSet::new();
        for read in [
            Activity,
            Blocking,
            CurrentRequestWork,
            MaintenanceProgress,
            SecondaryRecovery,
            Settings,
            StatementCounters,
            TransactionMetadata,
        ] {
            let hash = fingerprint(read, &budget).unwrap();
            assert_ne!(hash, fingerprint(read, &changed).unwrap());
            assert!(signatures.insert(hash), "{read:?} reused a different recipe's templates");
        }
    }
}
