//! What an approval of a scheduled read signs besides its statements: the drivers, the setup of its session and what the
//! wire adds to each statement. What it puts in front of one is a part of that setup.
mod drivers;
use crate::WirePolicy;
use culprit_protocol::{CollectionBudget, declared_read_fingerprint};

pub fn fingerprint(policy: &WirePolicy, limit: &CollectionBudget, templates: &[String]) -> String {
    let setup = policy.with_own_setting(crate::read::telemetry_setup(limit));
    let session = [("session", setup.as_str())];
    let suffix = policy.statement_suffix.map(|suffix| ("suffix", suffix));
    let settings: Vec<_> = session.into_iter().chain(suffix).collect();
    declared_read_fingerprint(drivers::DRIVERS, &settings, templates.iter().map(String::as_str))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fixture::{POSTGRES, YUGABYTE};

    #[test]
    fn an_approval_signs_the_deadline_the_statements_and_what_the_engine_adds_to_a_session() {
        let limit = CollectionBudget { statement_timeout_ms: 1_000, ..CollectionBudget::upper_limits() };
        let slower = CollectionBudget { statement_timeout_ms: 1_001, ..limit.clone() };
        let (plain, own) = (crate::policy::fixture(POSTGRES), crate::policy::fixture(YUGABYTE));
        let sql = ["SELECT a".to_owned()];
        let signed = fingerprint(plain, &limit, &sql);
        assert_eq!(signed, fingerprint(plain, &limit, &sql));
        assert_ne!(signed, fingerprint(plain, &slower, &sql));
        assert_ne!(signed, fingerprint(plain, &limit, &["SELECT b".to_owned()]));
        assert_ne!(signed, fingerprint(own, &limit, &sql), "its own setting is a statement, too");
    }
}
