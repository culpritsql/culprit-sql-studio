//! Attach the resolved wire driver and actual telemetry session setup to a declared read.
use culprit_model::Result;
use culprit_postgres_knowledge::reads::recipes::Registration;

pub fn fingerprint(read: &Registration) -> Result<String> {
    Ok(culprit_pgwire_host::safety::fingerprint(&crate::wire::POLICY, &read.limit, &read.guarded_templates()?))
}

#[cfg(test)]
mod tests {
    use super::*;
    use culprit_postgres_knowledge::reads::recipes::REGISTRATIONS;
    use std::collections::BTreeSet;

    #[test]
    fn statement_sets_and_session_deadlines_are_bound_to_each_policy() {
        let mut signatures = BTreeSet::new();
        for read in REGISTRATIONS.iter().filter(|read| read.is_guarded()) {
            let hash = fingerprint(read).unwrap();
            let mut slower = read.clone();
            slower.limit.statement_timeout_ms += 1;
            assert_ne!(hash, fingerprint(&slower).unwrap());
            assert!(signatures.insert(hash), "{} reused a different recipe's templates", read.id);
        }
    }
}
