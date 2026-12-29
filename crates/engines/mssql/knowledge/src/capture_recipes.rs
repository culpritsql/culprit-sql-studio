//! Physical SQL Server capture declarations. Workspace binds the host's selector and
//! subjects, and the driver charges session setup when the read excludes that work.
use culprit_protocol::CollectionBudget;

mod declared;
pub mod limits;
mod uses;
pub use declared::{CaptureRead, DECLARED, DECLARED_READS, Reader, Selects};
pub use uses::{Most, Uses};

/// Source limits count the native queries before session setup. Inclusive limits
/// already constrain the complete request, including the driver's session batch.
/// A list counts as a source does, and it alone may take more than [`CollectionBudget::ordinary_read`].
#[derive(Clone, Copy)]
pub enum CaptureLimit {
    Source(fn(&CollectionBudget) -> CollectionBudget),
    Inclusive(fn(&CollectionBudget) -> CollectionBudget),
    List(fn(&CollectionBudget) -> CollectionBudget),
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
mod full_log;
#[cfg(test)]
mod tests {
    use super::*;
    use crate::platform::EngineEdition;

    /// A dataset without a recipe compiles, and only a user who asks for it learns that nothing reads it.
    #[ts_rs::writer]
    #[test]
    fn every_dataset_has_a_recipe_that_fills_it() {
        use crate::{dataset::MssqlDataset, source_read};
        use culprit_protocol::DatasetFields;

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
