//! Physical SQL Server capture declarations. Workspace binds the host's selector and
//! subjects, and the driver charges session setup when the read excludes that work.
use culprit_protocol::CollectionBudget;

mod declared;
pub mod limits;
pub use declared::{CaptureRead, DECLARED, DECLARED_READS, Reader, Selects};

/// Source limits count the native queries before session setup. Inclusive limits
/// already constrain the complete request, including the driver's session batch.
#[derive(Clone, Copy)]
pub enum CaptureLimit {
    Source(fn(&CollectionBudget) -> CollectionBudget),
    Inclusive(fn(&CollectionBudget) -> CollectionBudget),
}

const SUSPECT_RECIPE: crate::declared_read::CaptureRecipe<crate::suspect_pages::SuspectPages> =
    crate::suspect_pages::READ.recipe;
const SUSPECT_EDITIONS: &[i64] = &{
    let mut editions = [0; SUSPECT_RECIPE.editions.len()];
    let mut index = 0;
    while index < editions.len() {
        editions[index] = SUSPECT_RECIPE.editions[index] as i64;
        index += 1;
    }
    editions
};

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dataset::MssqlDataset;
    use crate::platform::EngineEdition;
    use crate::read_use::ReadUse;
    use crate::source_read;
    use culprit_protocol::DatasetFields;

    /// A dataset without a recipe compiles, and only a user who asks for it learns that nothing reads it.
    #[test]
    fn every_dataset_has_a_recipe_that_fills_it() {
        let filled: Vec<_> = DECLARED
            .iter()
            .filter_map(|read| match read.selects {
                Selects::Dataset(DatasetFields::Native(dataset))
                | Selects::Source(DatasetFields::Native(dataset), _) => Some(dataset),
                Selects::Focused(kind) => Some(crate::focused_recipe::rules(kind).dataset),
                Selects::Question(question) => match source_read::definition(question).dataset {
                    DatasetFields::Native(dataset) => Some(dataset),
                    _ => None,
                },
                _ => None,
            })
            .map(|dataset| serde_json::to_string(&dataset).unwrap())
            .collect();
        let every = <MssqlDataset as ts_rs::TS>::inline(&ts_rs::Config::default());
        let unread: Vec<_> = every.split(" | ").filter(|name| !filled.iter().any(|dataset| dataset == name)).collect();
        assert!(every.contains(" | "), "{every}");
        assert_eq!(unread, [""; 0], "datasets that no recipe in declared.rs fills");
    }

    /// Such a read goes on while the log is full, so a new one needs a reason. One of these two asks what holds the log
    /// up, the other one who holds a lock, and they change nothing in the database.
    #[test]
    fn only_the_two_questions_about_the_log_say_that_they_write_none() {
        let says_something = DECLARED.iter().filter(|read| read.uses != ReadUse::UNDECLARED);
        let says_something: Vec<_> = says_something.map(|read| read.id).collect();
        assert_eq!(says_something, ["mssql.blocking", "mssql.hyperscale-log-components"]);
    }

    #[test]
    fn advertised_platforms_match_the_capabilities_of_their_native_owners() {
        let declared = |id| DECLARED.iter().find(|read| read.id == id).unwrap();
        let workers = declared("mssql.worker-starvation");
        let pool_settings = declared("mssql.resource-pool-settings");
        for code in [1, 2, 3, 4, 5, 6, 8, 11, 99] {
            let edition = EngineEdition::from_native(code).unwrap();
            for recipe in [
                declared("mssql.tables"),
                declared("mssql.index-operations"),
                workers,
                declared("mssql.cleanup"),
                declared("mssql.current-execution-profile"),
                declared("mssql.blocking"),
            ] {
                assert_eq!(recipe.advertised_on(code), edition.supports_catalog(), "{} [{code}]", recipe.id);
            }
            assert_eq!(declared("mssql.database-performance-counters").advertised_on(code), edition.is_boxed());
            assert_eq!(
                declared("mssql.suspect-pages").advertised_on(code),
                SUSPECT_RECIPE.editions.contains(&(code as u32))
            );
            assert_eq!(declared("mssql.instance-activity").advertised_on(code), edition.supports_instance());
            assert_eq!(declared("mssql.memory-failures").advertised_on(code), edition.is_managed());
            assert_eq!(pool_settings.advertised_on(code), edition.is_azure_database());
            assert_eq!(
                declared("mssql.managed-instance-resource-history").advertised_on(code),
                edition.is_managed_instance()
            );
        }
    }
}
