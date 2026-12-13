//! Native settings advice uses the recorded service's control, when it has one.
use super::Platform;
use crate::{TextSpec, catalog_key};

impl Platform {
    /// A named control replaces a server-wide SQL command. Some managed services
    /// instead accept SQL or give their users no server-wide setting to change.
    pub const fn settings_control(self) -> Option<TextSpec> {
        let key = match self {
            Platform::AmazonRds => catalog_key!("model.platform.settings.amazon_rds"),
            Platform::AmazonAurora => catalog_key!("model.platform.settings.amazon_aurora"),
            Platform::AzureDatabase => catalog_key!("model.platform.settings.azure_database"),
            Platform::GoogleCloudSql => catalog_key!("model.platform.settings.google_cloud_sql"),
            Platform::GoogleAlloyDb => catalog_key!("model.platform.settings.google_alloydb"),
            Platform::Neon => catalog_key!("model.platform.settings.neon"),
            Platform::Supabase => catalog_key!("model.platform.settings.supabase"),
            Platform::TigerData => catalog_key!("model.platform.settings.tiger_data"),
            Platform::MariaDbCloud => catalog_key!("model.platform.settings.mariadb_cloud"),
            Platform::AzureSqlDatabase | Platform::AzureSqlManagedInstance => return None,
        };
        Some(TextSpec { key, args: &[] })
    }
}

#[cfg(test)]
mod tests {
    use super::Platform;

    #[test]
    fn a_platform_without_superuser_names_its_control() {
        assert!(Platform::AmazonRds.settings_control().unwrap().render().contains("parameter group"));
        assert!(Platform::GoogleCloudSql.settings_control().unwrap().render().contains("database flags"));
        assert!(Platform::AzureSqlManagedInstance.settings_control().is_none());
        assert!(Platform::AzureSqlDatabase.settings_control().is_none());
    }
}
