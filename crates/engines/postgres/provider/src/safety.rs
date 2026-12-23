//! Attach the resolved wire driver and actual telemetry session setup to a declared read.
mod drivers;
use culprit_model::Result;
use culprit_postgres_knowledge::reads::recipes::Registration;
pub use culprit_postgres_knowledge::reads::recipes::TESTED_MAJOR;
use culprit_protocol::declared_read_fingerprint;

pub fn fingerprint(read: &Registration) -> Result<String> {
    let setup = culprit_pgwire_host::read::telemetry_setup(&read.limit);
    let templates = read.guarded_templates()?;
    Ok(declared_read_fingerprint(drivers::DRIVERS, &[("session", &setup)], templates.iter().map(String::as_str)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use culprit_postgres_knowledge::reads::recipes::REGISTRATIONS;
    use std::collections::BTreeSet;

    #[test]
    fn statement_sets_and_session_deadlines_are_bound_to_each_policy() {
        let mut signatures = BTreeSet::new();
        for read in REGISTRATIONS.iter().filter(|read| read.guarded) {
            let hash = fingerprint(read).unwrap();
            let mut slower = read.clone();
            slower.limit.statement_timeout_ms += 1;
            assert_ne!(hash, fingerprint(&slower).unwrap());
            assert!(signatures.insert(hash), "{} reused a different recipe's templates", read.id);
        }
    }
}
