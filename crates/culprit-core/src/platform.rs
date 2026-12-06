pub use culprit_model::platform::{PLATFORMS, Platform};

#[cfg(test)]
mod tests {
    use super::{PLATFORMS, Platform};

    #[test]
    fn a_platform_without_superuser_names_its_control() {
        assert!(Platform::AmazonRds.settings_control().unwrap().contains("parameter group"));
        assert!(Platform::GoogleCloudSql.settings_control().unwrap().contains("database flags"));
        assert_eq!(Platform::AzureSqlManagedInstance.settings_control(), None);
        assert!(Platform::Supabase.preload_library("pg_stat_statements").unwrap().contains("CREATE EXTENSION"));
    }
}
