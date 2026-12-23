//! Bind the protocol settings and driver graph to the selected native statements.
mod drivers;
use culprit_model::Result;
pub use culprit_mssql_knowledge::capture_recipes::GuardedRead;
use culprit_protocol::CollectionBudget;

pub fn fingerprint(read: GuardedRead, budget: &CollectionBudget) -> Result<String> {
    let templates = read.templates(budget)?;
    Ok(culprit_protocol::declared_read_fingerprint(
        drivers::DRIVERS,
        &[("session", crate::conn::STATS_SESSION_SETUP)],
        templates.iter().map(String::as_str),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use culprit_mssql_knowledge::capture_recipes::DECLARED;

    #[test]
    fn read_profiles_bind_the_compiled_limits_and_cannot_admit_an_impossible_payload() {
        let budget = CollectionBudget::default();
        let lower_row_limit = CollectionBudget { max_snapshot_rows: 10, ..budget };
        let profile = GuardedRead::CurrentExecutionProfile;
        assert_ne!(fingerprint(profile, &budget).unwrap(), fingerprint(profile, &lower_row_limit).unwrap());
        let retained = GuardedRead::RetainedPlans;
        let lower_payload = CollectionBudget { max_plan_bytes: 4096, ..budget };
        assert_ne!(fingerprint(retained, &budget).unwrap(), fingerprint(retained, &lower_payload).unwrap());
        let impossible = CollectionBudget { page_bytes: 1, ..budget };
        assert!(fingerprint(retained, &impossible).is_err());
    }

    #[test]
    fn database_and_shared_targets_cannot_exchange_native_read_templates() {
        use GuardedRead::*;
        let budget = CollectionBudget::default();
        for (database, shared) in [
            (FocusedPageWait, FocusedSharedTempDbPageWait),
            (DeadlockHistory, SystemHealthDeadlocks),
            (Operational, SharedOperational),
            (WaitCounters, InstanceWaitCounters),
        ] {
            assert_ne!(fingerprint(database, &budget).unwrap(), fingerprint(shared, &budget).unwrap());
        }
        for (index, read) in DECLARED.iter().enumerate() {
            for other in DECLARED[index + 1..].iter().filter(|other| other.selects == read.selects) {
                assert_ne!(
                    fingerprint(Declared(&read.sql), &budget).unwrap(),
                    fingerprint(Declared(&other.sql), &budget).unwrap(),
                    "{} and {}",
                    read.id,
                    other.id
                );
            }
        }
    }
}
