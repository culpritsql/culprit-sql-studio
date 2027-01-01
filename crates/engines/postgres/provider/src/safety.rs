//! Attach the resolved wire driver and actual telemetry session setup to a declared read.
use culprit_model::Result;
use culprit_postgres_knowledge::reads::Read;
use culprit_protocol::CollectionBudget;

pub fn fingerprint(read: Read) -> Result<String> {
    Ok(signature(&read.declared().limit, &read.guarded_templates()?))
}

fn signature(limit: &CollectionBudget, templates: &[String]) -> String {
    culprit_pgwire_host::safety::fingerprint(&crate::wire::POLICY, limit, templates)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeSet;

    #[test]
    fn statement_sets_and_session_deadlines_are_bound_to_each_policy() {
        let mut signatures = BTreeSet::new();
        for &read in Read::ALL.iter().filter(|read| read.declared().is_guarded()) {
            let (hash, limit) = (fingerprint(read).unwrap(), &read.declared().limit);
            let slower = CollectionBudget { statement_timeout_ms: limit.statement_timeout_ms + 1, ..limit.clone() };
            assert_ne!(hash, signature(&slower, &read.guarded_templates().unwrap()));
            assert!(signatures.insert(hash), "{} reused a different recipe's templates", read.declared().id);
        }
    }
}
