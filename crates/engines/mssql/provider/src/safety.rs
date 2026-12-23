//! Bind the protocol settings and driver graph to the selected native statements.
mod drivers;
use culprit_model::Result;
use culprit_mssql_knowledge::safety::DeclaredSql;
use culprit_protocol::CollectionBudget;

pub fn fingerprint(sql: &DeclaredSql, budget: &CollectionBudget) -> Result<String> {
    let templates = sql.templates(budget)?;
    Ok(culprit_protocol::declared_read_fingerprint(
        drivers::DRIVERS,
        &[("session", crate::conn::STATS_SESSION_SETUP.as_str())],
        templates.iter().map(String::as_str),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use culprit_mssql_knowledge::capture_recipes::DECLARED;

    fn declared(id: &str) -> &'static DeclaredSql {
        &DECLARED.iter().find(|read| read.id == id).unwrap().sql
    }

    #[test]
    fn read_profiles_bind_the_compiled_limits_and_cannot_admit_an_impossible_payload() {
        let budget = CollectionBudget::default();
        let lower_row_limit = CollectionBudget { max_snapshot_rows: 10, ..budget };
        let profile = declared("mssql.current-execution-profile");
        assert_ne!(fingerprint(profile, &budget).unwrap(), fingerprint(profile, &lower_row_limit).unwrap());
        let retained = declared("mssql.retained-plans");
        let lower_payload = CollectionBudget { max_plan_bytes: 4096, ..budget };
        assert_ne!(fingerprint(retained, &budget).unwrap(), fingerprint(retained, &lower_payload).unwrap());
        let impossible = CollectionBudget { page_bytes: 1, ..budget };
        assert!(fingerprint(retained, &impossible).is_err());
    }

    #[test]
    fn database_and_shared_targets_cannot_exchange_native_read_templates() {
        let budget = CollectionBudget::default();
        for (index, read) in DECLARED.iter().enumerate() {
            for other in DECLARED[index + 1..].iter().filter(|other| other.selects == read.selects) {
                assert_ne!(
                    fingerprint(&read.sql, &budget).unwrap(),
                    fingerprint(&other.sql, &budget).unwrap(),
                    "{} and {}",
                    read.id,
                    other.id
                );
            }
        }
    }
}
